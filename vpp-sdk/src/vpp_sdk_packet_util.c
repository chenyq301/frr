/*
 * vpp_sdk_packet_util.c - packet 模块的纯逻辑工具（可单测）。
 *
 * 为什么单独成文件：
 *   - 这些函数不接触 vapi / socket，可被 tests/test_packet.c 直接链接；
 *   - vpp_sdk_packet.c 依赖它们，但测试不需要 VPP 运行时。
 */
#include "vpp_sdk_packet.h"

#include <errno.h>
#include <string.h>

/*
 * 解析一条 punt 报文。
 *
 * 布局：struct vpp_pkt_desc（8 字节）+ 完整以太帧。
 */
int vpp_pkt_parse(const uint8_t *buf, size_t len, struct vpp_sdk_pkt_rx *out,
		  const uint8_t **frame, size_t *flen)
{
	uint32_t sw_if_index, action;
	size_t fl;

	if (!buf || !out || !frame || !flen)
		return -EINVAL;
	if (len < sizeof(struct vpp_pkt_desc))
		return -EINVAL;

	memcpy(&sw_if_index, buf, 4);
	memcpy(&action, buf + 4, 4);
	fl = len - sizeof(struct vpp_pkt_desc);

	out->sw_if_index = sw_if_index;
	out->action = (uint8_t)action;
	out->len = (uint16_t)(fl > 0xffff ? 0xffff : fl);
	*frame = buf + sizeof(struct vpp_pkt_desc);
	*flen = fl;
	return 0;
}

/*
 * 从以太帧解析目的 MAC + ethertype/LLC DSAP。
 *
 * 以太帧头 14 字节：dst(6) + src(6) + type/len(2)。
 * type/len < 0x600 表示 802.3，其后是 LLC 头，第 1 字节是 DSAP。
 */
int vpp_pkt_parse_ethertype(const uint8_t *frame, size_t flen,
			    uint8_t dst_mac[6], uint16_t *ethertype)
{
	uint16_t type_or_len;

	if (!frame || !dst_mac || !ethertype)
		return -EINVAL;
	if (flen < 14)
		return -EINVAL;

	memcpy(dst_mac, frame, 6);
	type_or_len = ((uint16_t)frame[12] << 8) | frame[13];

	if (type_or_len < 0x600) {
		/* 802.3 + LLC：DSAP 在 L2 头之后。 */
		if (flen < 15)
			return -EINVAL;
		*ethertype = frame[14];
	} else {
		*ethertype = type_or_len;
	}
	return 0;
}

/*
 * l2-punt 插件的 action 值 -> SDK 动作。
 *
 * 插件上送时 action 是"为什么上送"（与 l2_punt.api 的 l2_punt_action
 * 数值一致）：2=COPY、3=REDIRECT、4=EXCEPTION、5=FORWARD_TO_CPU；
 * 6=FWD_CPU、7=IP_EXCEPTION 为 IP 路由 CPU nexthop 上送（l2-punt 插件
 * l2-punt-cpu-tx 节点按 punt reason 填写）；其他值按 COPY 处理（防御）。
 */
enum vpp_sdk_pkt_action vpp_pkt_action_from_vpp(uint32_t vpp_action)
{
	switch (vpp_action) {
	case 3:
		return VPP_SDK_PKT_REDIRECT;
	case 4:
		return VPP_SDK_PKT_EXCEPTION;
	case 5:
		return VPP_SDK_PKT_FORWARD_TO_CPU;
	case 6:
		return VPP_SDK_PKT_FWD_CPU;
	case 7:
		return VPP_SDK_PKT_IP_EXCEPTION;
	case 2:
	default:
		return VPP_SDK_PKT_COPY;
	}
}
