// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_nbr.h - HSAI 邻居模块的 VPP 后端（内部头）。
 *
 * 调用链：
 *   hsl_sdk_ctc_host_*（HSL 边界）
 *     -> hsai_nbr_*（hsai.c 后端分发）
 *       -> hsai_vpp_nbr_*（本后端，hsai/hsai_vpp_nbr.c）
 *         -> vpp_sdk_nbr_*（VPP SDK）
 *
 * 约定：
 *   - 本头不包含 <vapi/...>，也不暴露 vpp_sdk 类型；
 *   - 返回 0 成功，负 errno 失败；-ENODEV 表示 VPP 不可用。
 */

#ifndef HSAI_VPP_NBR_H
#define HSAI_VPP_NBR_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai_nbr.h"

#ifndef HSL_USE_VPP_SDK

/*
 * 非 VPP 构建：保留符号并统一返回 -1，
 * 让 hsai.c 的 NOTSUP 映射正常工作。
 */
static inline int hsai_vpp_nbr_add(uint16_t vrf_id, uint32_t ip,
				   const uint8_t mac[6], uint32_t gport,
				   uint8_t flags, uint32_t *arp_id)
{
	(void)vrf_id;
	(void)ip;
	(void)mac;
	(void)gport;
	(void)flags;
	(void)arp_id;
	return -1;
}

static inline int hsai_vpp_nbr_del(uint16_t vrf_id, uint32_t ip,
				   uint32_t gport)
{
	(void)vrf_id;
	(void)ip;
	(void)gport;
	return -1;
}

static inline int hsai_vpp_nbr_get(uint16_t vrf_id, uint32_t ip,
				   uint32_t gport, bool *exists)
{
	(void)vrf_id;
	(void)ip;
	(void)gport;
	(void)exists;
	return -1;
}

#else /* HSL_USE_VPP_SDK：真实实现声明 */

int hsai_vpp_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		     uint32_t gport, uint8_t flags, uint32_t *arp_id);
int hsai_vpp_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport);
int hsai_vpp_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport,
		     bool *exists);

#endif /* HSL_USE_VPP_SDK */

#endif /* HSAI_VPP_NBR_H */
