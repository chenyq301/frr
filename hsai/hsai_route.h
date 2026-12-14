// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_route.h - HSAI 路由（FIB）边界（后端无关）。
 *
 * 分层：
 *   zebra / HSL
 *     -> hsl_sdk_ctc_route_*（HSL 的 HSAI 边界，hsl/hsl_sdk_ctc.c）
 *       -> hsai_route_*（本文件，后端分发）
 *         -> hsai_vpp_route_*（VPP 后端，hsai/hsai_vpp_route.c -> vpp_sdk_route_*）
 *         -> hsai_ctc_route_*（CTC 后端，预留）
 *
 * 设计原则（与 hsai_if 一致）：
 *   - 参数只用中性类型（VRF、前缀、下一跳 IP），不暴露 vpp_sdk 类型；
 *   - 接口幂等：重复添加=覆盖，重复删除=成功；
 *   - 返回值统一 HSAI_STATUS_*；
 *   - 后端不可用时返回 HSAI_STATUS_NOTSUP。
 *
 * 与邻居模块的关系：
 *   本模块只负责 FIB 下发。下一跳不可达时 VPP 会保持递归解析状态，
 *   邻居（ARP/ND）由 hsai_nbr_* 负责，后续独立实现。
 *
 * 设计文档：~/opencode/vpp-sdk/route/02-HSAI-route模块设计.md
 */

#ifndef HSAI_ROUTE_H
#define HSAI_ROUTE_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai.h"

/* 单条路由最多路径数（ECMP）。 */
#define HSAI_ROUTE_MAX_PATHS 8

/* 路由类型（与 HSL 的 hsl_route_type 对齐）。 */
enum hsai_route_type {
	HSAI_ROUTE_TYPE_DEFAULT = 0,	/* 普通单播 / ECMP */
	HSAI_ROUTE_TYPE_BLACKHOLE = 1,	/* 丢弃 */
	HSAI_ROUTE_TYPE_LOCAL = 2,	/* 本机地址（VPP 自动生成） */
};

/* 路由附加标志（与 HSL_ROUTE_F_* 对齐）。 */
enum hsai_route_flag {
	HSAI_ROUTE_F_NONE = 0,
	HSAI_ROUTE_F_BLACKHOLE = (1u << 0),
	HSAI_ROUTE_F_CONNECTED = (1u << 1),
	HSAI_ROUTE_F_LOCAL = (1u << 2),
	HSAI_ROUTE_F_HOST_ROUTE = (1u << 3),
};

/*
 * 下发/删除一条 IPv4 路由。
 *
 * @param vrf_id    VRF 表 ID（0 = 默认表）；
 * @param prefix    目的地址（**网络序** IPv4，与 HSL 一致）；
 * @param len       掩码长度 0..32；
 * @param nh_ip     下一跳地址（网络序）；为 0 且非 blackhole 时表示
 *                  connected/local 路由（无下一跳）；
 * @param type      enum hsai_route_type；
 * @param flags     enum hsai_route_flag 的按位或。
 *
 * 后端行为（VPP）：
 *   - type=BLACKHOLE 或 flags 含 BLACKHOLE -> path type DROP；
 *   - nh_ip=0 且非 blackhole -> 单路径 NORMAL（不指定下一跳，
 *     由 VPP 视为"经由内部地址"，主要用于 connected/local）；
 *   - 否则 -> 单路径 NORMAL + 下一跳 nh_ip。
 *
 * 注意：
 *   - 下一跳不可达**不会报错**，VPP 会保持 recursive 状态；
 *   - 本函数是 upsert：同一前缀重复添加等价于覆盖。
 *
 * @return HSAI_STATUS_*。
 */
int hsai_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   uint32_t nh_ip, uint8_t type, uint8_t flags);

/* 更新路由（与 add 相同语义，VPP 后端天然覆盖）。 */
int hsai_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		      uint32_t nh_ip, uint8_t type, uint8_t flags);

/*
 * 带下一跳出接口（gport）的路由下发。
 *
 * 为什么需要 gport：VPP 的 ip_route_add_del 路径里 sw_if_index=0 时，
 * 下一跳解析到 local0 并 dpo-drop；传入下一跳所在接口（邻居的 sw_if_index）
 * 后 VPP 才能关联邻居 adjacency（含 rewrite MAC）。
 *
 * @param gport 下一跳出接口（VPP = sw_if_index）；0 等价于不带 gport。
 */
int hsai_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			 uint32_t nh_ip, uint8_t type, uint8_t flags,
			 uint32_t gport);
int hsai_route_update_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			    uint32_t nh_ip, uint8_t type, uint8_t flags,
			    uint32_t gport);

/* 删除路由。不存在视为成功。 */
int hsai_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len);

/*
 * 查询路由是否存在。
 * @param exists 输出：true=存在。
 */
int hsai_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   bool *exists);

#endif /* HSAI_ROUTE_H */
