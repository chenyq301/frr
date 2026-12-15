// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_pkt.h - HSAI packet 模块的 VPP 后端（内部头）。
 *
 * 调用链：
 *   hsl_sdk_ctc_pkt_*（HSL 边界）
 *     -> hsai_pkt_*（hsai.c 后端分发）
 *       -> hsai_vpp_pkt_*（本后端，hsai/hsai_vpp_pkt.c）
 *         -> vpp_sdk_packet_*（VPP SDK）
 *
 * 约定：
 *   - 本头不包含 <vapi/...>，也不暴露 vpp_sdk 类型；
 *   - 返回 0 成功，负 errno 失败；-ENODEV 表示 VPP 不可用。
 */

#ifndef HSAI_VPP_PKT_H
#define HSAI_VPP_PKT_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai_pkt.h"

#ifndef HSL_USE_VPP_SDK

/*
 * 非 VPP 构建：保留符号并统一返回 -1，
 * 让 hsai.c 的 NOTSUP 映射正常工作。
 */
static inline bool hsai_vpp_pkt_supported(void)
{
	return false;
}

static inline int hsai_vpp_pkt_init(hsai_pkt_rx_cb cb, void *cookie)
{
	(void)cb;
	(void)cookie;
	return -1;
}

static inline int hsai_vpp_pkt_global_class_set(uint8_t cls, bool enable,
						 uint8_t action)
{
	(void)cls;
	(void)enable;
	(void)action;
	return -1;
}

static inline int hsai_vpp_pkt_port_action_set(uint32_t gport, uint8_t cls,
					       uint8_t action)
{
	(void)gport;
	(void)cls;
	(void)action;
	return -1;
}

static inline int hsai_vpp_pkt_port_reason_set(uint32_t gport, uint16_t reason,
					       uint8_t action)
{
	(void)gport;
	(void)reason;
	(void)action;
	return -1;
}

static inline int hsai_vpp_pkt_port_reason_del(uint32_t gport, uint16_t reason)
{
	(void)gport;
	(void)reason;
	return -1;
}

static inline int hsai_vpp_pkt_class_dst_add(uint8_t cls,
					     const uint8_t dst_mac[6],
					     uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return -1;
}

static inline int hsai_vpp_pkt_class_dst_del(uint8_t cls,
					     const uint8_t dst_mac[6],
					     uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return -1;
}

static inline int hsai_vpp_pkt_tx(uint32_t gport, uint16_t vlan,
				  uint32_t flags, const void *data, size_t len)
{
	(void)gport;
	(void)vlan;
	(void)flags;
	(void)data;
	(void)len;
	return -1;
}

static inline int hsai_vpp_pkt_set_l2_inject_if(uint32_t gport)
{
	(void)gport;
	return -1;
}

#else /* HSL_USE_VPP_SDK：真实实现声明 */

bool hsai_vpp_pkt_supported(void);
int hsai_vpp_pkt_init(hsai_pkt_rx_cb cb, void *cookie);
int hsai_vpp_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action);
int hsai_vpp_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action);
int hsai_vpp_pkt_port_reason_set(uint32_t gport, uint16_t reason,
				 uint8_t action);
int hsai_vpp_pkt_port_reason_del(uint32_t gport, uint16_t reason);
int hsai_vpp_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			       uint16_t ethertype);
int hsai_vpp_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			       uint16_t ethertype);
int hsai_vpp_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		    const void *data, size_t len);
int hsai_vpp_pkt_set_l2_inject_if(uint32_t gport);

#endif /* HSL_USE_VPP_SDK */

#endif /* HSAI_VPP_PKT_H */
