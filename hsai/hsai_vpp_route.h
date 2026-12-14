// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_route.h - HSAI 路由模块的 VPP 后端（内部头）。
 *
 * 调用链：
 *   hsl_sdk_ctc_route_*（HSL 边界）
 *     -> hsai_route_*（hsai.c 后端分发）
 *       -> hsai_vpp_route_*（本后端，hsai/hsai_vpp_route.c）
 *         -> vpp_sdk_route_*（VPP SDK）
 *
 * 约定：
 *   - 本头不包含 <vapi/...>，也不暴露 vpp_sdk 类型；
 *   - 返回 0 成功，负 errno 失败；-ENODEV 表示 VPP 不可用。
 */

#ifndef HSAI_VPP_ROUTE_H
#define HSAI_VPP_ROUTE_H

#include <stdint.h>

#include "hsai/hsai_route.h"

#ifndef HSL_USE_VPP_SDK

/*
 * 非 VPP 构建（普通 FRR 构建不带 --with-vpp-sdk）：
 * 这些函数仍要有符号，统一返回 -1，让 hsai.c 的 NOTSUP 映射正常工作。
 */
static inline int hsai_vpp_route_add(uint16_t vrf_id, uint32_t prefix,
				     uint8_t len, uint32_t nh_ip,
				     uint8_t type, uint8_t flags)
{
	(void)vrf_id;
	(void)prefix;
	(void)len;
	(void)nh_ip;
	(void)type;
	(void)flags;
	return -1;
}

static inline int hsai_vpp_route_add_gport(uint16_t vrf_id, uint32_t prefix,
					   uint8_t len, uint32_t nh_ip,
					   uint8_t type, uint8_t flags,
					   uint32_t gport)
{
	(void)vrf_id; (void)prefix; (void)len; (void)nh_ip;
	(void)type; (void)flags; (void)gport;
	return -1;
}

static inline int hsai_vpp_route_del(uint16_t vrf_id, uint32_t prefix,
				     uint8_t len)
{
	(void)vrf_id;
	(void)prefix;
	(void)len;
	return -1;
}

static inline int hsai_vpp_route_get(uint16_t vrf_id, uint32_t prefix,
				     uint8_t len, bool *exists)
{
	(void)vrf_id;
	(void)prefix;
	(void)len;
	(void)exists;
	return -1;
}

#else /* HSL_USE_VPP_SDK：真实实现声明 */

int hsai_vpp_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		       uint32_t nh_ip, uint8_t type, uint8_t flags);
int hsai_vpp_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			     uint32_t nh_ip, uint8_t type, uint8_t flags,
			     uint32_t gport);
int hsai_vpp_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len);
int hsai_vpp_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		       bool *exists);

#endif /* HSL_USE_VPP_SDK */

#endif /* HSAI_VPP_ROUTE_H */
