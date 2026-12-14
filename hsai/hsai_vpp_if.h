// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_if.h - HSAI 接口模块的 VPP 后端（内部头）。
 *
 * 调用链：
 *   hsl_sdk_ctc_if_*（HSL 边界）
 *     -> hsai_if_*（hsai.c 后端分发）
 *       -> hsai_vpp_if_*（本后端，hsai/hsai_vpp_if.c）
 *         -> vpp_sdk_port_* / vpp_sdk_svi_*（VPP SDK）
 *
 * 约定：
 *   - 本头不包含 <vapi/...>，也不暴露 vpp_sdk 类型；
 *   - 返回 0 成功，负 errno 失败；-ENODEV 表示 VPP 不可用，
 *     -ENOSYS 表示当前 VPP 不支持该能力（由 hsai.c 映射为 NOTSUP）。
 */

#ifndef HSAI_VPP_IF_H
#define HSAI_VPP_IF_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai_if.h"

#ifndef HSL_USE_VPP_SDK

/*
 * 非 VPP 构建（普通 FRR 构建不带 --with-vpp-sdk）：
 * 这些函数仍然要有符号，统一返回 -ENODEV，
 * 让 hsai.c 的 NOTSUP 映射正常工作，避免 zebra 链接失败。
 */
static inline int hsai_vpp_if_port_set_admin(uint32_t ifindex, bool up)
{
	(void)ifindex;
	(void)up;
	return -1;
}

static inline int hsai_vpp_if_port_set_mtu(uint32_t ifindex, uint32_t mtu)
{
	(void)ifindex;
	(void)mtu;
	return -1;
}

static inline int hsai_vpp_if_addr_add_del(uint32_t gport,
					   const char *addr, bool is_add,
					   bool del_all)
{
	(void)gport;
	(void)addr;
	(void)is_add;
	(void)del_all;
	return -1;
}

static inline int hsai_vpp_if_port_get(uint32_t ifindex,
				       struct hsai_if_port_info *info)
{
	(void)ifindex;
	(void)info;
	return -1;
}

static inline int hsai_vpp_if_svi_create(uint16_t vlan, uint32_t ifindex,
					 const char *ifname, uint32_t *gport,
					 uint16_t *l3if_id)
{
	(void)vlan;
	(void)ifindex;
	(void)ifname;
	(void)gport;
	(void)l3if_id;
	return -1;
}

static inline int hsai_vpp_if_svi_delete(uint16_t vlan)
{
	(void)vlan;
	return -1;
}

static inline int hsai_vpp_if_svi_get(uint16_t vlan,
				      struct hsai_if_svi_info *info)
{
	(void)vlan;
	(void)info;
	return -1;
}

static inline int hsai_vpp_if_svi_add_addr(uint16_t vlan, const char *addr)
{
	(void)vlan;
	(void)addr;
	return -1;
}

static inline int hsai_vpp_if_svi_del_addr(uint16_t vlan, const char *addr)
{
	(void)vlan;
	(void)addr;
	return -1;
}

static inline int hsai_vpp_if_svi_set_admin(uint16_t vlan, bool up)
{
	(void)vlan;
	(void)up;
	return -1;
}

#else /* HSL_USE_VPP_SDK：真实实现声明 */

int hsai_vpp_if_port_set_admin(uint32_t ifindex, bool up);
int hsai_vpp_if_port_set_mtu(uint32_t ifindex, uint32_t mtu);
int hsai_vpp_if_port_get(uint32_t ifindex, struct hsai_if_port_info *info);
/*
 * 任意接口（物理口 / SVI）的 IP 地址增删。
 * gport 是逻辑端口（VPP 后端 = sw_if_index）。
 */
int hsai_vpp_if_addr_add_del(uint32_t gport, const char *addr, bool is_add,
			     bool del_all);
int hsai_vpp_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
			   uint32_t *gport, uint16_t *l3if_id);
int hsai_vpp_if_svi_delete(uint16_t vlan);
int hsai_vpp_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info);
int hsai_vpp_if_svi_add_addr(uint16_t vlan, const char *addr);
int hsai_vpp_if_svi_del_addr(uint16_t vlan, const char *addr);
int hsai_vpp_if_svi_set_admin(uint16_t vlan, bool up);

#endif /* HSL_USE_VPP_SDK */

#endif /* HSAI_VPP_IF_H */
