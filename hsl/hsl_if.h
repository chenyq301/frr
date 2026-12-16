// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL interface / SVI object layer.
 *
 * The Linux ifindex is the control-plane handle.  The SDK gport is the
 * forwarding-plane handle.  This module owns both directions of the mapping
 * and the SVI VLAN -> (ifindex, gport, l3if) object.
 *
 * It is intentionally independent of zebra: zebra_hal_if.c is the adapter
 * between FRR interfaces and this HSL object layer.
 */

#ifndef HSL_IF_H
#define HSL_IF_H

#include "hsl_sdk_ctc.h"
#include "hsl_types.h"
#include <stdbool.h>

#define HSL_IF_MAX_ENTRIES 512
#define HSL_IF_MIN_VLAN 1
#define HSL_IF_MAX_VLAN 4094
/* FRR pseudo SVIs have IFINDEX_INTERNAL (0); keep a stable synthetic key. */
#define HSL_IF_SYNTHETIC_IFINDEX_BASE 0x80000000u

enum hsl_if_type {
	HSL_IF_TYPE_PORT = 0,
	HSL_IF_TYPE_SVI = 1,
	/*
	 * 聚合口（aggN / VPP BondEthernetN）：
	 *   ifindex = zebra 里的 agg 接口索引（内核 bond ifindex / 合成 ifindex），
	 *   gport   = 转发面句柄（VPP = BondEthernet 的 sw_if_index）。
	 * 用途：
	 *   - 让 hsl_if_ifindex_by_gport(gport) 能反查回 agg 的 ifindex，
	 *     收包上送的 ARP（meta.gport=sw_if_index）才能定位到 zebra 的 agg1 接口；
	 *   - hsl_if_map_add() 像三层物理口一样注册 packet 端口并下发
	 *     ARP(reason 5)=EXCEPTION 规则（VPP l2-punt 的 arp 弧才会启用
	 *     l2-punt-input，ARP 才能上送 zebra 的 zebra_arp_rx_frame 学习）。
	 */
	HSL_IF_TYPE_AGG = 2,
};

struct hsl_if_entry {
	bool used;
	uint8_t type;
	uint16_t vlan;       /* SVI VLAN; 0 for physical ports */
	uint32_t ifindex;    /* Linux ifindex */
	uint32_t port_index; /* HSAI port index (defaults to ifindex) */
	uint32_t gport;      /* SDK global port */
	uint16_t l3if_id;    /* SDK L3 interface id; 0 if not applicable */
	char name[HSL_IFNAME_LEN];
};

void hsl_if_init(void);
void hsl_if_fini(void);

/*
 * Port mapping: board bring-up or if_add can register physical ports.
 */
int hsl_if_map_add(uint8_t type, uint32_t ifindex, uint32_t gport,
		   uint16_t vlan, uint16_t l3if_id, const char *name);
/*
 * 带初始 switchport 属性的端口注册（聚合口初始化直接带 L2/L3 属性用）。
 *
 * switchport:
 *   - 仅对 HSL_IF_TYPE_AGG 有意义（0=三层聚合口 L3，非 0=二层聚合口 L2）；
 *   - 物理口/SVI 忽略该参数（物理口默认 L3，后续由 hsl_vlan_port_apply
 *     切换；SVI 固定 SVI 角色）。
 *   - 聚合口按该属性直接初始化 packet 端口角色（L2 / SVI_MEMBER / L3），
 *     避免先按 L3 注册再切换的中间状态。L2 聚合口的 VLAN 成员关系
 *     （access VLAN 等）由后续 hsl_vlan_port_apply 下发，L2 角色在
 *     无 SVI 时为纯 L2，有 SVI 时由 hsl_vlan_port_apply 刷新为 SVI_MEMBER。
 * 其余参数语义同 hsl_if_map_add()。
 */
int hsl_if_map_add_attr(uint8_t type, uint32_t ifindex, uint32_t gport,
			uint16_t vlan, uint16_t l3if_id, const char *name,
			bool switchport);
int hsl_if_map_del(uint32_t ifindex);

/*
 * HSAI port_index is not always equal to the Linux ifindex.  Board bring-up
 * can override the default mapping (which is ifindex -> ifindex) after
 * hsl_if_map_add().  The mirror module uses this mapping to call
 * xnt_tl_mirror_*; LAG keeps its own compatibility map for now.
 */
int hsl_if_port_index_set(uint32_t ifindex, uint32_t port_index);
int hsl_if_port_index_by_ifindex(uint32_t ifindex, uint32_t *port_index);

/*
 * 物理端口 ifindex 重绑定（port-mapping 端口同步创建到内核后调用）。
 *
 * 功能：将 name 对应的 HSL_IF_TYPE_PORT 条目从旧 ifindex 迁移到
 *       new_ifindex，同步迁移 packet 端口键，保留 port_index/gport/vlan/
 *       l3if_id/name 以及 packet 端口角色与规则。
 * 注意：只处理 PORT 类型；目标 ifindex 已被占用时返回 HSL_ERR_EXIST。
 */
int hsl_if_map_rekey_ifindex(const char *name, uint32_t new_ifindex);

/* ifindex <-> gport forward/reverse lookup. */
int hsl_if_gport_by_ifindex(uint32_t ifindex, uint32_t *gport);
int hsl_if_ifindex_by_gport(uint32_t gport, uint32_t *ifindex);

/* SVI lifecycle.  gport is returned by the SDK/HSAI if_create path. */
int hsl_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		      uint32_t *gport, uint16_t *l3if_id);
int hsl_if_svi_delete(uint16_t vlan);
int hsl_if_svi_ifindex(uint16_t vlan, uint32_t *ifindex);
/* 取 SVI（VPP BVI）接口 MAC（zebra 的 SVI 接口 hw_addr 对齐用）。 */
int hsl_if_svi_mac(uint16_t vlan, uint8_t mac[6]);
struct hsl_if_entry *hsl_if_svi_lookup(uint16_t vlan);
struct hsl_if_entry *hsl_if_lookup_ifindex(uint32_t ifindex);
/*
 * 按接口名查找（物理口名如 to-h1，SVI 名如 vlan10）。
 *
 * 为什么需要：zebra 的 NB APPLY 阶段，伪接口（vlan<N>）的
 * struct interface.ifindex 可能还不是 HSL 记录的那个合成值
 * （mgmtd 里显示为 0），因此不能只靠 ifindex 反查。
 */
struct hsl_if_entry *hsl_if_lookup_by_name(const char *name);

/* Iteration / debug. */
void hsl_if_walk(void (*cb)(const struct hsl_if_entry *entry, void *arg),
		 void *arg);
void hsl_if_dump(void);
const char *hsl_if_type_str(uint8_t type);

#endif /* HSL_IF_H */
