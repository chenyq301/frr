// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI 后端无关接口（VPP / CTC 共用）。
 *
 * 分层：
 *
 *   zebra hal
 *     -> hsl/*（通用行为层，不感知具体硬件后端）
 *        -> hsai/hsai.h（本文件：后端无关的 HSAI 接口）
 *           -> hsai_vpp_*（VPP 后端，默认启用）
 *           -> hsai_ctc_*（CTC 后端，后续在 hsai/ 下独立整理）
 *
 * 设计原则：
 *   - hsl/ 只包含本头，不包含 vpp_sdk.h，也不包含任何厂商头文件；
 *   - 后端选择在 hsai/ 内部完成（当前默认 VPP）；
 *   - 返回值统一使用 HSAI_STATUS_*，与 HSL 状态码可一一映射；
 *   - 所有参数使用与后端无关的中性类型（vlan_id / ifindex / 位图）。
 *
 * 接口语义约定：
 *   - 所有接口幂等：重复创建/重复删除不报错；
 *   - 参数非法返回 HSAI_STATUS_INVALID；
 *   - 后端不可用（如 VPP 未运行）返回 HSAI_STATUS_NOTSUP，
 *     由HSL 决定是否回退 Linux bridge；
 *   - 任何接口都不允许阻塞超过 SDK 的超时（当前 5s）。
 */

#ifndef HSAI_H
#define HSAI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 统一返回码，与 hsl_status 一一对应。 */
enum hsai_status {
	HSAI_STATUS_OK = 0,
	HSAI_STATUS_INVALID = 1,	/* 参数非法 */
	HSAI_STATUS_EXIST = 2,		/* 对象冲突（如 VLAN 已被占用） */
	HSAI_STATUS_NOT_EXIST = 3,	/* 对象不存在 */
	HSAI_STATUS_NOTSUP = 4,		/* 后端不支持 / 不可用 */
	HSAI_STATUS_SDK = 5,		/* 后端下发失败 */
};

/* VLAN 位图（trunk allowed）字节数，512 = 4096 bit。 */
#define HSAI_VLAN_BITMAP_BYTES 512

/* 后端标识，供 show/日志使用。 */
const char *hsai_backend_name(void);
/* 后端是否可用（如 VPP API socket 存在且握手成功）。 */
bool hsai_backend_available(void);

/* ---- VLAN ---- */
int hsai_vlan_create(uint16_t vlan);
int hsai_vlan_delete(uint16_t vlan);

/*
 * 应用端口 switchport 状态。
 *
 * enabled : true=L2 switchport，false=回到 L3（清 VLAN 配置）
 * trunk   : true=trunk，false=access
 * access_vlan : access 模式 PVID（1..4094）
 * native_vlan : trunk native VLAN，0 表示无
 * allow_map   : length = HSAI_VLAN_BITMAP_BYTES 的位图，可为 NULL
 *
 * 注意：enabled=false 时后端应清除该端口所有 VLAN 状态
 *（access/native/子接口），与“物理口变 L3 口”语义一致。
 */
int hsai_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			 uint16_t access_vlan, uint16_t native_vlan,
			 const uint8_t *allow_map);

/*
 * 按逻辑端口（gport）下发端口 switchport 状态。
 *
 * 用途：LAG（聚合组）等没有 Linux ifindex 的 VPP 接口——
 *   HSL 把 PoN 的 ifindex 换成聚合组 gport（VPP = bond 的 sw_if_index）
 *   后调用本接口；VPP 后端按 bond 接口名（BondEthernetN）下发 switchport。
 *
 * 其他参数同 hsai_vlan_port_apply。
 */
int hsai_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
			       uint16_t access_vlan, uint16_t native_vlan,
			       const uint8_t *allow_map);

/* 查询 VLAN 是否存在及是否由本系统创建。 */
int hsai_vlan_probe(uint16_t vlan, bool *exists, bool *owned);

/* ---- 接口模块（port / SVI） ---- */

/*
 * 端口管理态 / MTU。
 * 由 zebra 的 interface shutdown、ip mtu 或 HSL 初始化流程调用。
 */
int hsai_if_port_set_admin(uint32_t ifindex, bool up);
int hsai_if_port_set_mtu(uint32_t ifindex, uint32_t mtu);

/*
 * SVI 生命周期与属性。
 *
 * gport 输出为后端逻辑端口号：VPP 后端返回 BVI 的 sw_if_index，
 * HSL 用它建立 gport <-> ifindex 双向映射；l3if_id 为三层接口 id。
 */
int hsai_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		       uint32_t *gport, uint16_t *l3if_id);
int hsai_if_svi_delete(uint16_t vlan);
int hsai_if_svi_add_addr(uint16_t vlan, const char *addr);
int hsai_if_svi_del_addr(uint16_t vlan, const char *addr);
int hsai_if_svi_set_admin(uint16_t vlan, bool up);

/*
 * 任意接口（物理口 / SVI）的 IP 地址增删。
 *
 * @param gport   逻辑端口（VPP 后端 = sw_if_index）；
 * @param addr    CIDR 文本，如 "10.0.0.1/24"；
 * @param is_add  true=添加，false=删除；
 * @param del_all true=删除该接口全部地址（忽略 addr）。
 *
 * 幂等：重复添加 / 重复删除均视为成功。
 */
int hsai_if_addr_add_del(uint32_t gport, const char *addr, bool is_add,
			 bool del_all);

/* ---- 邻居模块（ARP / ND） ---- */

/*
 * IPv4 邻居（ARP）下发/删除/查询。
 *
 * ip 为网络序 uint32（与 HSL 一致）；gport 是逻辑端口
 * （VPP 后端 = sw_if_index），必需。
 *
 * 语义：
 *   - add/update 都是 upsert；
 *   - 删除不存在的邻居视为成功；
 *   - 接口未使能 IPv4 时后端返回错误（映射为 HSAI_STATUS_SDK）。
 */
int hsai_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		 uint32_t gport, uint8_t flags, uint32_t *arp_id);
int hsai_nbr_update(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		    uint32_t gport);
int hsai_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport);
int hsai_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport, bool *exists);

/* ---- 报文模块（L2 控制面上送/下发） ---- */

/*
 * 初始化 packet 模块并注册上送回调。
 * 后端不支持（无 l2-punt 插件）返回 HSAI_STATUS_NOTSUP。
 */
/*
 * 前向声明：完整定义在 hsai_pkt.h（避免 hsai.h <-> hsai_pkt.h 循环包含）。
 */
struct hsai_pkt_meta;
typedef void (*hsai_pkt_rx_cb)(const struct hsai_pkt_meta *meta,
			       const uint8_t *data, size_t len, void *cookie);

bool hsai_pkt_supported(void);
int hsai_pkt_init(hsai_pkt_rx_cb cb, void *cookie);
int hsai_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action);
int hsai_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action);
/* per-port × reason 动作（reason 0..320；action 见 hsai_pkt.h；FWD=清除） */
int hsai_pkt_port_reason_set(uint32_t gport, uint16_t reason, uint8_t action);
int hsai_pkt_port_reason_del(uint32_t gport, uint16_t reason);
int hsai_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype);
int hsai_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype);
int hsai_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		const void *data, size_t len);
int hsai_pkt_set_l2_inject_if(uint32_t gport);

/* ---- 路由模块（FIB） ---- */

/*
 * IPv4 路由下发/删除。
 *
 * prefix / nh_ip 为网络序 uint32（与 HSL 一致）；len 为掩码长度。
 * type 见 enum hsai_route_type，flags 见 enum hsai_route_flag
 * （hsai/hsai_route.h）。
 *
 * 语义：
 *   - add/update 都是 upsert（VPP 后端天然覆盖）；
 *   - 下一跳不可达不报错，后端保持递归解析；
 *   - connected/local 由后端跳过（VPP 自动生成）。
 */
int hsai_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   uint32_t nh_ip, uint8_t type, uint8_t flags);
int hsai_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		      uint32_t nh_ip, uint8_t type, uint8_t flags);
int hsai_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len);
int hsai_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   bool *exists);

#endif /* HSAI_H */
