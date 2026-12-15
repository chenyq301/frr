// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_agg.h - HSAI 链路聚合（linkagg）的 VPP 后端（内部头）。
 *
 * 调用链：
 *   hsl_sdk_ctc_lag_*（HSL 边界）
 *     -> hsai_agg_*（hsai.c 后端分发）
 *       -> hsai_vpp_agg_*（本后端，hsai/hsai_vpp_agg.c）
 *         -> vpp_sdk_bond_*（VPP SDK）
 *
 * 约定：
 *   - 本头不包含 <vapi/...>，也不暴露 vpp_sdk 类型；
 *   - 返回 0 成功，负 errno 失败；-ENODEV 表示 VPP 不可用。
 */

#ifndef HSAI_VPP_AGG_H
#define HSAI_VPP_AGG_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai_agg.h"

#ifndef HSL_USE_VPP_SDK

/*
 * 非 VPP 构建（普通 FRR 构建不带 --with-vpp-sdk）：
 * 保留符号并统一返回 -1，让 hsai.c 的 NOTSUP 映射正常工作。
 */
static inline int hsai_vpp_agg_module_init(void)
{
	return -1;
}

static inline bool hsai_vpp_agg_lacp_supported(void)
{
	return false;
}

static inline int hsai_vpp_agg_group_create_ex(uint8_t tid, uint8_t mode,
					       uint8_t lb,
					       uint8_t *port_index,
					       uint32_t *gport)
{
	(void)tid; (void)mode; (void)lb; (void)port_index; (void)gport;
	return -1;
}

static inline int hsai_vpp_agg_group_destroy(uint8_t tid)
{
	(void)tid;
	return -1;
}

static inline int hsai_vpp_agg_group_get(uint8_t tid,
					 struct hsai_agg_group_info *out)
{
	(void)tid; (void)out;
	return -1;
}

static inline int hsai_vpp_agg_group_gport_get(uint8_t tid, uint32_t *gport)
{
	(void)tid; (void)gport;
	return -1;
}

static inline int hsai_vpp_agg_group_member_port_add_ex(uint8_t tid,
							uint32_t gport,
							bool passive,
							bool long_timeout)
{
	(void)tid; (void)gport; (void)passive; (void)long_timeout;
	return -1;
}

static inline int hsai_vpp_agg_group_member_port_del(uint8_t tid,
						     uint32_t gport)
{
	(void)tid; (void)gport;
	return -1;
}

static inline int hsai_vpp_agg_group_replace_ports(uint8_t tid,
						   const uint32_t *gports,
						   uint16_t count)
{
	(void)tid; (void)gports; (void)count;
	return -1;
}

static inline int hsai_vpp_agg_group_get_ports(uint8_t tid, uint32_t *gports,
					       uint16_t *count)
{
	(void)tid; (void)gports; (void)count;
	return -1;
}

static inline int hsai_vpp_agg_group_member_dump(uint8_t tid,
						 hsai_agg_member_cb cb,
						 void *arg)
{
	(void)tid; (void)cb; (void)arg;
	return -1;
}

static inline int hsai_vpp_agg_group_mtu_set(uint8_t tid, uint32_t mtu)
{
	(void)tid; (void)mtu;
	return -1;
}

static inline int hsai_vpp_agg_group_member_weight_set(uint8_t tid,
						       uint32_t gport,
						       uint32_t weight)
{
	(void)tid; (void)gport; (void)weight;
	return -1;
}

static inline int hsai_vpp_agg_group_mac_set(uint8_t tid,
					     const uint8_t mac[6])
{
	(void)tid; (void)mac;
	return -1;
}

static inline int hsai_vpp_agg_group_load_balance_set(uint8_t tid,
						      uint8_t lb)
{
	(void)tid; (void)lb;
	return -1;
}

static inline int hsai_vpp_agg_group_load_balance_get(uint8_t tid,
						      uint8_t *lb)
{
	(void)tid; (void)lb;
	return -1;
}

static inline int hsai_vpp_agg_group_global_load_balance_set(uint8_t lb)
{
	(void)lb;
	return -1;
}

static inline int hsai_vpp_agg_group_global_load_balance_get(uint8_t *lb)
{
	(void)lb;
	return -1;
}

static inline int hsai_vpp_agg_group_get_max_members(uint16_t *max_members)
{
	(void)max_members;
	return -1;
}

static inline int hsai_vpp_agg_group_set_admin(uint8_t tid, bool up)
{
	(void)tid; (void)up;
	return -1;
}

#else /* HSL_USE_VPP_SDK：真实实现声明 */

int hsai_vpp_agg_module_init(void);
bool hsai_vpp_agg_lacp_supported(void);
int hsai_vpp_agg_group_create_ex(uint8_t tid, uint8_t mode, uint8_t lb,
				 uint8_t *port_index, uint32_t *gport);
int hsai_vpp_agg_group_destroy(uint8_t tid);
int hsai_vpp_agg_group_get(uint8_t tid, struct hsai_agg_group_info *out);
int hsai_vpp_agg_group_gport_get(uint8_t tid, uint32_t *gport);
int hsai_vpp_agg_group_member_port_add_ex(uint8_t tid, uint32_t gport,
					  bool passive, bool long_timeout);
int hsai_vpp_agg_group_member_port_del(uint8_t tid, uint32_t gport);
int hsai_vpp_agg_group_replace_ports(uint8_t tid, const uint32_t *gports,
				     uint16_t count);
int hsai_vpp_agg_group_get_ports(uint8_t tid, uint32_t *gports,
				 uint16_t *count);
int hsai_vpp_agg_group_member_dump(uint8_t tid, hsai_agg_member_cb cb,
				   void *arg);
int hsai_vpp_agg_group_mtu_set(uint8_t tid, uint32_t mtu);
int hsai_vpp_agg_group_member_weight_set(uint8_t tid, uint32_t gport,
					 uint32_t weight);
int hsai_vpp_agg_group_mac_set(uint8_t tid, const uint8_t mac[6]);
int hsai_vpp_agg_group_load_balance_set(uint8_t tid, uint8_t lb);
int hsai_vpp_agg_group_load_balance_get(uint8_t tid, uint8_t *lb);
int hsai_vpp_agg_group_global_load_balance_set(uint8_t lb);
int hsai_vpp_agg_group_global_load_balance_get(uint8_t *lb);
int hsai_vpp_agg_group_get_max_members(uint16_t *max_members);
int hsai_vpp_agg_group_set_admin(uint8_t tid, bool up);

#endif /* HSL_USE_VPP_SDK */

#endif /* HSAI_VPP_AGG_H */
