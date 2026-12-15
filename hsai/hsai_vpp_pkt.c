// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_pkt.c - HSAI packet 模块的 VPP 后端实现。
 *
 * 职责：
 *   - 把 HSAI 中性的分类/动作/发送请求转成 vpp_sdk_packet_* 调用；
 *   - 把 vpp_sdk 的上送回调转成 hsai_pkt_meta 形式交给上层。
 *
 * 关键点：
 *   - gport 就是 VPP 的 sw_if_index（与 hsai_if/nbr/route 一致），直通；
 *   - 上送回调运行在 vpp-sdk 的收包线程，这里只做字段转换；
 *   - 帧内容原样传递（不解析、不修改）。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_log.h"
#include "hsai/hsai_vpp_pkt.h"
#include "hsai/hsai_vpp_vlan.h"

#ifdef HSL_USE_VPP_SDK

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include "vpp_sdk.h"

/* 上层注册的回调（单例，与原 HSL 的"每类一个 consumer"兼容）。 */
static hsai_pkt_rx_cb g_hsai_pkt_cb;
static void *g_hsai_pkt_cookie;

/* VPP SDK 动作 <- HSAI 动作（数值与 VPP l2_punt_action 一致，显式映射）。 */
static enum vpp_sdk_pkt_action map_action(uint8_t a)
{
	switch (a) {
	case HSAI_PKT_ACTION_DISCARD:
		return VPP_SDK_PKT_DROP;
	case HSAI_PKT_ACTION_COPY:
		return VPP_SDK_PKT_COPY;
	case HSAI_PKT_ACTION_REDIRECT:
		return VPP_SDK_PKT_REDIRECT;
	case HSAI_PKT_ACTION_EXCEPTION:
		return VPP_SDK_PKT_EXCEPTION;
	case HSAI_PKT_ACTION_FORWARD_TO_CPU:
		return VPP_SDK_PKT_FORWARD_TO_CPU;
	/*
	 * HSAI_PKT_ACTION_FWD_CPU / IP_EXCEPTION 是 IP 路由 CPU nexthop 的
	 * 上送动作码，不能作为配置下发（SDK 对它们返回 -EINVAL）。
	 */
	case HSAI_PKT_ACTION_FWD_CPU:
	case HSAI_PKT_ACTION_IP_EXCEPTION:
	case HSAI_PKT_ACTION_FWD:
	default:
		return VPP_SDK_PKT_FWD;
	}
}

/*
 * 从以太帧里解析目的 MAC / 源 MAC / ethertype（含 802.3 LLC）。
 *
 * 为什么在这里解析而不是让 vpp-sdk 做：vpp_sdk_pkt_rx 只带
 * sw_if_index/action/len，没有 MAC/ethertype；而 HSL 的 meta 需要这些。
 */
static void parse_frame(const uint8_t *frame, size_t len,
			struct hsai_pkt_meta *meta)
{
	uint16_t type_or_len;

	if (!frame || len < 14)
		return;

	memcpy(meta->dst_mac, frame, 6);
	memcpy(meta->src_mac, frame + 6, 6);
	type_or_len = ((uint16_t)frame[12] << 8) | frame[13];

	if (type_or_len < 0x600) {
		/* 802.3 + LLC：DSAP 在 L2 头之后。 */
		if (len >= 15)
			meta->ethertype = frame[14];
	} else {
		meta->ethertype = type_or_len;
	}
}

/* 5 类控制报文 -> class（用于 reason 与 cls 回填）。 */
static uint8_t classify_ethertype(uint16_t et)
{
	switch (et) {
	case 0x8809:
		return HSAI_PKT_CLASS_LACP;
	case 0x888e:
		return HSAI_PKT_CLASS_EAPOL;
	case 0x88cc:
		return HSAI_PKT_CLASS_LLDP;
	case 0x88f7:
		return HSAI_PKT_CLASS_PTP;
	case 0x42:
		return HSAI_PKT_CLASS_BPDU;
	case 0x0806:
		return HSAI_PKT_CLASS_ARP;
	default:
		return HSAI_PKT_CLASS_OTHER;
	}
}

/*
 * vpp-sdk 收包回调的转换层。
 *
 * 运行在 vpp-sdk 的收包线程：这里只做字段填充，不做重活。
 */
static void vpp_pkt_cb(const struct vpp_sdk_pkt_rx *rx, const uint8_t *frame,
		       void *arg)
{
	struct hsai_pkt_meta meta;
	uint8_t cls;

	(void)arg;
	if (!g_hsai_pkt_cb)
		return;

	memset(&meta, 0, sizeof(meta));
	meta.gport = rx->sw_if_index;
	meta.len = rx->len;
	meta.action = rx->action;
	meta.outer_vlan = 0; /* vpp-sdk 暂不提供 VLAN；由上层按口配置推断 */

	parse_frame(frame, rx->len, &meta);
	cls = classify_ethertype(meta.ethertype);
	meta.cls = cls;
	if (rx->action == VPP_SDK_PKT_FWD_CPU)
		meta.action = HSAI_PKT_ACTION_FWD_CPU;
	else if (rx->action == VPP_SDK_PKT_IP_EXCEPTION)
		meta.action = HSAI_PKT_ACTION_IP_EXCEPTION;
	/*
	 * CPU reason：IP 路由 CPU nexthop 上送用 punt-policy reason
	 * 7=FWD_CPU / 8=IP_EXCEPTION；其余 VPP 后端用 class 占位。
	 */
	if (meta.action == HSAI_PKT_ACTION_FWD_CPU)
		meta.reason = HSAI_PKT_REASON_FWD_CPU;
	else if (meta.action == HSAI_PKT_ACTION_IP_EXCEPTION)
		meta.reason = HSAI_PKT_REASON_IP_EXCEPTION;
	else
		meta.reason = cls;

	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "vpp_pkt: rx gport=%u cls=%u action=%u reason=%u len=%u",
		 meta.gport, meta.cls, meta.action, meta.reason, meta.len);

	g_hsai_pkt_cb(&meta, frame, rx->len, g_hsai_pkt_cookie);
}

/*
 * 探测 VPP 是否支持 L2 报文上送（l2-punt 插件已加载）。
 *
 * 必须先通过 hsai_vpp_ready() 懒连接 VPP SDK：zebra 启动时 packet
 * 模块可能比任何 VLAN/接口调用先初始化，此时 SDK 尚未连接，
 * vpp_sdk_packet_supported() 会因 vpp_sdk_is_ready()==false 返回 false
 * （日志里表现为 "l2-punt plugin not available"）。
 */
bool hsai_vpp_pkt_supported(void)
{
	if (hsai_vpp_ready() != 0)
		return false;
	return vpp_sdk_packet_supported();
}

int hsai_vpp_pkt_init(hsai_pkt_rx_cb cb, void *cookie)
{
	int rv;

	if (!cb)
		return -EINVAL;
	if (hsai_vpp_ready() != 0)
		return -ENODEV;
	if (!vpp_sdk_packet_supported())
		return -ENOSYS;

	g_hsai_pkt_cb = cb;
	g_hsai_pkt_cookie = cookie;

	rv = vpp_sdk_packet_rx_start(vpp_pkt_cb, NULL);
	if (rv == -EBUSY)
		return -EBUSY; /* 已有客户端占用（独占语义） */
	if (rv == -ENOTSUP || rv == -ENOSYS)
		return -ENOSYS;
	if (rv != 0)
		return rv;

	HSAI_LOG(HSL_HSAI_DBG_PKT | HSAI_DBG_COMMON,
		 "hsai_vpp_pkt: rx started");
	return 0;
}

int hsai_vpp_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action)
{
	int rv;

	if (cls >= HSAI_PKT_CLASS_MAX)
		return -EINVAL;
	rv = vpp_sdk_packet_global_class_set((enum vpp_sdk_pkt_class)cls,
					     enable, map_action(action));
	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: global class %u enable=%d action=%u rv=%d",
		 cls, enable, action, rv);
	return rv;
}

int hsai_vpp_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action)
{
	int rv;

	if (!gport || cls >= HSAI_PKT_CLASS_MAX)
		return -EINVAL;
	rv = vpp_sdk_packet_port_action_set(gport, (enum vpp_sdk_pkt_class)cls,
					    map_action(action));
	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: port %u class %u action=%u rv=%d", gport, cls,
		 action, rv);
	return rv;
}

/*
 * per-port × reason 动作设置（VPP 后端 -> vpp_sdk_packet_port_reason_set）。
 *
 * 说明：
 *   - gport 为 VPP sw_if_index（必须非 0）；
 *   - reason 0..320（L2_PUNT / VPP_SDK_PKT_REASON_CUSTOM_MAX=321 开区间）；
 *   - action 为 enum hsai_pkt_action；HSAI_PKT_ACTION_FWD 表示清除该
 *     (port, reason) 规则（SDK 侧映射为 enable=false）。
 *   - 校验失败返回 -EINVAL，VPP 不可用 -ENODEV（hsai_map_rc -> NOTSUP）。
 */
int hsai_vpp_pkt_port_reason_set(uint32_t gport, uint16_t reason,
				 uint8_t action)
{
	int rv;

	if (!gport || reason >= VPP_SDK_PKT_REASON_CUSTOM_MAX ||
	    action >= HSAI_PKT_ACTION_MAX)
		return -EINVAL;
	rv = vpp_sdk_packet_port_reason_set(gport, reason,
					    map_action(action));
	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: port %u reason %u action=%u rv=%d", gport,
		 reason, action, rv);
	return rv;
}

int hsai_vpp_pkt_port_reason_del(uint32_t gport, uint16_t reason)
{
	int rv;

	if (!gport || reason >= VPP_SDK_PKT_REASON_CUSTOM_MAX)
		return -EINVAL;
	rv = vpp_sdk_packet_port_reason_del(gport, reason);
	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: port %u reason %u del rv=%d", gport, reason,
		 rv);
	return rv;
}

int hsai_vpp_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			       uint16_t ethertype)
{
	if (cls >= HSAI_PKT_CLASS_MAX || !dst_mac)
		return -EINVAL;
	return vpp_sdk_packet_class_dst_add((enum vpp_sdk_pkt_class)cls,
					    dst_mac, ethertype);
}

int hsai_vpp_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			       uint16_t ethertype)
{
	if (cls >= HSAI_PKT_CLASS_MAX || !dst_mac)
		return -EINVAL;
	return vpp_sdk_packet_class_dst_del((enum vpp_sdk_pkt_class)cls,
					    dst_mac, ethertype);
}

int hsai_vpp_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		    const void *data, size_t len)
{
	uint32_t sdk_flags = 0;
	int rv;

	if (!gport || !data || len == 0)
		return -EINVAL;

	/*
	 * flags 转换：
	 *   HSAI_PKT_TX_F_BYPASS -> VPP_SDK_PKT_TX_F_BYPASS；
	 *   其他位在 VPP 后端没有对应语义，忽略（不静默改写帧）。
	 */
	if (flags & HSAI_PKT_TX_F_BYPASS)
		sdk_flags |= VPP_SDK_PKT_TX_F_BYPASS;
	if (flags & ~HSAI_PKT_TX_F_BYPASS)
		HSAI_LOG(HSL_HSAI_DBG_PKT,
			 "hsai_vpp_pkt: tx flags 0x%x has unsupported bits",
			 flags);

	rv = vpp_sdk_packet_tx(gport, sdk_flags, data, len);
	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: tx gport=%u vlan=%u flags=0x%x len=%zu rv=%d",
		 gport, vlan, flags, len, rv);
	return rv;
}

int hsai_vpp_pkt_set_l2_inject_if(uint32_t gport)
{
	int rv = vpp_sdk_packet_set_l2_inject_if(gport);

	HSAI_LOG(HSL_HSAI_DBG_PKT,
		 "hsai_vpp_pkt: set l2 inject if gport=%u rv=%d", gport, rv);
	return rv;
}

#endif /* HSL_USE_VPP_SDK */
