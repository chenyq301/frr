// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_nbr.h - HSAI 邻居（ARP / ND）边界（后端无关）。
 *
 * 分层：
 *   zebra / HSL
 *     -> hsl_sdk_ctc_host_*（HSL 的 HSAI 边界，hsl/hsl_sdk_ctc.c）
 *       -> hsai_nbr_*（本文件，后端分发）
 *         -> hsai_vpp_nbr_*（VPP 后端，hsai/hsai_vpp_nbr.c -> vpp_sdk_nbr_*）
 *
 * 设计原则（与 hsai_if / hsai_route 一致）：
 *   - 参数只用中性类型（VRF、网络序 IPv4、MAC、gport）；
 *   - 接口幂等：重复添加=覆盖，重复删除=成功；
 *   - 返回值统一 HSAI_STATUS_*；
 *   - 后端不可用返回 HSAI_STATUS_NOTSUP。
 *
 * 与路由模块的关系：
 *   邻居是路由的下一跳解析来源。HSL 在 host READY 之后才下发依赖它的
 *   路由（WAIT_HOST 状态机），因此本模块必须先于路由生效。
 *
 * 设计文档：~/opencode/vpp-sdk/route/02-HSAI-route模块设计.md
 */

#ifndef HSAI_NBR_H
#define HSAI_NBR_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai.h"

/* 邻居标志（与 HSL_HOST_F_* / VPP_SDK_NBR_F_* 对应）。 */
enum hsai_nbr_flag {
	HSAI_NBR_F_NONE = 0,
	HSAI_NBR_F_STATIC = (1u << 0),	/* 静态：接口 down 不清除 */
	HSAI_NBR_F_NO_FIB = (1u << 1),	/* 不生成主机路由 */
};

/*
 * 添加 / 更新一条 IPv4 邻居（ARP）。
 *
 * @param vrf_id  VRF 表 ID（0 = 默认表）；
 * @param ip      邻居地址（**网络序** IPv4，与 HSL 一致）；
 * @param mac     邻居 MAC（6 字节）；
 * @param gport   出接口逻辑端口（VPP 后端 = sw_if_index），必需；
 * @param flags   enum hsai_nbr_flag 的按位或；
 * @param arp_id  输出：后端侧的邻居标识（可选，可为 NULL）。
 *
 * 后端行为（VPP）：
 *   - gport 即 sw_if_index，直接作为 ip_neighbor 的 sw_if_index；
 *   - flags 映射为 STATIC / NO_FIB_ENTRY；
 *   - 本函数是 upsert。
 *
 * 注意：
 *   - gport 为 0 时返回 HSAI_STATUS_INVALID（VPP 无法定位接口）；
 *   - MAC 全 0 时返回 HSAI_STATUS_INVALID；
 *   - 接口未使能 IPv4 时 VPP 会返回错误，映射为 HSAI_STATUS_SDK。
 *
 * @return HSAI_STATUS_*。
 */
int hsai_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		 uint32_t gport, uint8_t flags, uint32_t *arp_id);

/* 更新邻居 MAC（与 add 相同语义，VPP 后端天然覆盖）。 */
int hsai_nbr_update(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		    uint32_t gport);

/* 删除邻居。gport 必需且须与添加时一致；不存在视为成功。 */
int hsai_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport);

/*
 * 查询邻居是否存在。
 * @param exists 输出：true=存在。
 */
int hsai_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport, bool *exists);

#endif /* HSAI_NBR_H */
