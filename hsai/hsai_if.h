// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_if.h - HSAI 端口 / SVI 接口边界（后端无关）。
 *
 * 分层：
 *   zebra / HSL
 *     -> hsl_sdk_ctc_if_*（HSL 的 HSAI 边界，hsl/hsl_sdk_ctc.c）
 *       -> hsai_if_*（本文件，后端分发）
 *         -> hsai_vpp_if_*（VPP 后端，hsai/hsai_vpp_if.c -> vpp_sdk_*）
 *         -> hsai_ctc_if_*（CTC 后端，预留）
 *
 * 设计原则：
 *   - 参数只用中性类型（Linux ifindex、VLAN、位图、布尔），
 *     不暴露 vpp_sdk 的 sw_if_index，也不暴露任何厂商类型；
 *   - 接口幂等：重复创建/删除返回 OK；
 *   - 返回值统一 HSAI_STATUS_*；
 *   - 后端不可用时返回 HSAI_STATUS_NOTSUP，由 HSL/zebra 决定是否回退。
 *
 * 与 VLAN 模块的关系：
 *   - VLAN（bridge domain）仍由 hsai_vlan_* 管理；
 *   - 本模块只负责“端口属性”和“SVI 三层口”，SVI 依赖对应 VLAN 已存在
 *     （hsai_vpp_if_svi_create 内部会幂等创建 BD）。
 */

#ifndef HSAI_IF_H
#define HSAI_IF_H

#include <stdbool.h>
#include <stdint.h>

#include "hsai/hsai.h"

/*
 * 端口信息（hsai_if_get）。
 *
 * 字段与交换芯片 SDK 的“端口属性”对齐，便于 CTC 后端后续补齐。
 */
struct hsai_if_port_info {
	uint32_t ifindex;	/* Linux ifindex */
	uint32_t gport;		/* 逻辑端口号（port-mapping.json 的 logic_port） */
	bool link_up;		/* 物理链路状态 */
	uint32_t mtu;		/* L3 MTU；0 表示未知 */
	bool is_l2;		/* 是否为 L2 成员（在 BD 中） */
	uint16_t vlan;		/* is_l2 时所属 PVID/VLAN */
	bool admin_up;		/* 管理态 */
};

/* SVI 信息（hsai_if_svi_get）。 */
struct hsai_if_svi_info {
	uint16_t vlan;		/* SVI VLAN */
	uint32_t ifindex;	/* Linux ifindex（zebra 视角） */
	uint32_t gport;		/* 逻辑端口（VPP 后端=BVI 的 sw_if_index） */
	uint16_t l3if_id;	/* 三层接口 id（VPP 后端沿用 HSL 合成值） */
	bool up;		/* 是否可转发（BVI admin up 且已入 BD） */
	uint8_t mac[6];		/* BVI 接口 MAC（VPP 后端 l2_address；zebra
				 * ARP 回复 SVI 地址时需用它，保证与 VPP BVI
				 * 的 MAC 一致，否则 BD 内 l2-fwd 反射丢弃） */
};

/* ---- 端口 ---- */

/*
 * 设置端口管理态（shutdown / no shutdown）。
 *
 * @param ifindex Linux ifindex；
 * @param up      true=enable，false=disable。
 */
int hsai_if_port_set_admin(uint32_t ifindex, bool up);

/* 设置端口 L3 MTU。 */
int hsai_if_port_set_mtu(uint32_t ifindex, uint32_t mtu);

/*
 * 查询端口信息（link/mtu/L2 归属等）。
 * 用于 show 命令与故障排查，不参与配置下发。
 */
int hsai_if_port_get(uint32_t ifindex, struct hsai_if_port_info *info);

/* ---- SVI ---- */

/*
 * 创建 SVI（VLAN 三层接口）。
 *
 * 后端行为（VPP）：
 *   1) 幂等创建 bridge domain（bd_id=vlan）；
 *   2) bvi_create 生成 BVI；
 *   3) BVI 以 BVI 角色加入 BD。
 *
 * @param vlan      1..4094；
 * @param ifindex   Linux ifindex（用于 HSL 映射，可为 0）；
 * @param ifname    接口名（日志用，可 NULL）；
 * @param gport     输出：逻辑端口号（VPP 后端为 BVI 的 sw_if_index）；
 * @param l3if_id   输出：三层接口 id。
 */
int hsai_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		       uint32_t *gport, uint16_t *l3if_id);

/* 删除 SVI（先清地址、移出 BD，再删 BVI）。 */
int hsai_if_svi_delete(uint16_t vlan);

/* 查询 SVI 状态。 */
int hsai_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info);

/*
 * 给 SVI 配置 IP 地址（CIDR 文本，如 "10.0.0.1/24"）。
 * 便于 CLI "interface vlan10 / ip address ..." 直接下发。
 */
int hsai_if_svi_add_addr(uint16_t vlan, const char *addr);
int hsai_if_svi_del_addr(uint16_t vlan, const char *addr);

/* 设置 SVI 管理态。 */
int hsai_if_svi_set_admin(uint16_t vlan, bool up);

#endif /* HSAI_IF_H */
