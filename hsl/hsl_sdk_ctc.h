// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI SDK boundary for the HSL ACL/QoS reference module.
 *
 * NOTE: the file name "hsl_sdk_ctc.c/.h" is retained for build and script
 * compatibility.  The implementation now targets HSAI, not raw CTC.
 *
 * The boundary now calls the HSAI north-bound API instead of the raw CTC
 * SDK.  HSAI is the vendor portability layer above CTC:
 *
 *   ACL: hsai_acl_group_add / hsai_acl_entry_add / hsai_acl_port_*_enable
 *   QoS: hsai_qos_domain_set / hsai_qos_port_queuen_map_add /
 *        hsai_qos_wred_profile_add / hsai_qos_queue_profile_* /
 *        hsai_qos_port_shape_set / hsai_qos_flow_policer_add
 *   IF : hsai_if_port_index_to_gport / hsai_if_info_search
 *
 * The real HSAI calls are intentionally kept commented in hsl_sdk_ctc.c:
 * this lets the HSL unit test and the FRR zebra build run on a host without
 * the HSAI/SDK libraries, while still exercising and logging the exact
 * HSAI call sequence.
 *
 * Board build:
 *   - define HSL_USE_REAL_HSAI
 *   - add the HSAI include path (xnt_app/hsai)
 *   - link the HSAI/SDK platform library
 *   - uncomment the hsai_* calls in hsl_sdk_ctc.c
 *
 * HSAI does not expose every CTC feature used by HSL (MAC/VLAN/EtherType
 * ACL, ACL stats action, port policer, default PCP, QoS stats).  Those are
 * declared as HSAI extension APIs below (hsl_hsai_ext_*).  The extensions
 * are meant to be added to HSAI, not implemented as a raw CTC fallback in
 * the HSL layer.
 */

#ifndef HSL_SDK_CTC_H
#define HSL_SDK_CTC_H

#include "hsl_types.h"

/* Minimal mirror of ctc_acl_key_type_e (ctc_acl.h). */
enum hsl_ctc_acl_key_type {
	HSL_CTC_ACL_KEY_MAC = 0,
	HSL_CTC_ACL_KEY_IPV4,
	HSL_CTC_ACL_KEY_MAC_IPV4,
	HSL_CTC_ACL_KEY_IPV6,
	HSL_CTC_ACL_KEY_MAC_IPV6,
};

/* Minimal mirror of ctc_acl_group_type_e. */
enum hsl_ctc_acl_group_type {
	HSL_CTC_ACL_GROUP_PORT_CLASS = 0,
	HSL_CTC_ACL_GROUP_VLAN_CLASS,
	HSL_CTC_ACL_GROUP_L3IF_CLASS,
	HSL_CTC_ACL_GROUP_PBR_CLASS,
};

/* Minimal mirror of ctc_acl_tcam_lkup_type_e (ctc_const.h). */
enum hsl_ctc_acl_tcam_type {
	HSL_CTC_ACL_TCAM_L2 = 0,
	HSL_CTC_ACL_TCAM_L2_L3 = 1,
	HSL_CTC_ACL_TCAM_L3 = 2,
	HSL_CTC_ACL_TCAM_L3_EXT = 4,
	HSL_CTC_ACL_TCAM_L2_L3_EXT = 5,
};

/* Minimal mirror of ctc_field_key_type_t used by this module. */
enum hsl_ctc_field_type {
	HSL_CTC_FIELD_KEY_MAC_SA = 0,
	HSL_CTC_FIELD_KEY_MAC_DA,
	HSL_CTC_FIELD_KEY_ETHER_TYPE,
	HSL_CTC_FIELD_KEY_SVLAN_ID,
	HSL_CTC_FIELD_KEY_CVLAN_ID,
	HSL_CTC_FIELD_KEY_STAG_COS,
	HSL_CTC_FIELD_KEY_CTAG_COS,
	HSL_CTC_FIELD_KEY_IP_SA,
	HSL_CTC_FIELD_KEY_IP_DA,
	HSL_CTC_FIELD_KEY_IP_PROTOCOL,
	HSL_CTC_FIELD_KEY_IP_DSCP,
	HSL_CTC_FIELD_KEY_L4_SRC_PORT,
	HSL_CTC_FIELD_KEY_L4_DST_PORT,
};

/* Minimal mirror of ctc_acl_field_action_type_e. */
enum hsl_ctc_acl_action_type {
	HSL_CTC_ACL_FIELD_ACTION_DISCARD = 0,
	HSL_CTC_ACL_FIELD_ACTION_MACRO_FLOW_POLICER,
	HSL_CTC_ACL_FIELD_ACTION_REDIRECT,
	HSL_CTC_ACL_FIELD_ACTION_REDIRECT_PORT,
	HSL_CTC_ACL_FIELD_ACTION_STATS,
	HSL_CTC_ACL_FIELD_ACTION_PRIORITY,
	HSL_CTC_ACL_FIELD_ACTION_COLOR,
};

/* ctc_direction_t */
enum hsl_ctc_direction {
	HSL_CTC_INGRESS = 0,
	HSL_CTC_EGRESS = 1,
};

/* ctc_qos_policer_type_e / ctc_qos_policer_mode_e */
enum hsl_ctc_policer_type {
	HSL_CTC_QOS_POLICER_PORT = 0,
	HSL_CTC_QOS_POLICER_FLOW,
};

enum hsl_ctc_policer_mode {
	HSL_CTC_QOS_POLICER_MODE_STBM = 0,
	HSL_CTC_QOS_POLICER_MODE_RFC2697,
	HSL_CTC_QOS_POLICER_MODE_RFC2698,
	HSL_CTC_QOS_POLICER_MODE_RFC4115,
};

/* ctc_qos_shape_type_e */
enum hsl_ctc_shape_type {
	HSL_CTC_QOS_SHAPE_PORT = 0,
	HSL_CTC_QOS_SHAPE_QUEUE,
	HSL_CTC_QOS_SHAPE_GROUP,
};

/* ctc_qos_sched_type_e / ctc_qos_sched_cfg_type_e */
enum hsl_ctc_sched_type {
	HSL_CTC_QOS_SCHED_QUEUE = 0,
	HSL_CTC_QOS_SCHED_GROUP,
};

enum hsl_ctc_sched_mode {
	HSL_CTC_QOS_SCHED_SP = 0,
	HSL_CTC_QOS_SCHED_DWRR,
};

/* Minimal mirror of ctc_qos_trust_type_e */
enum hsl_ctc_trust {
	HSL_CTC_QOS_TRUST_PORT = 0,
	HSL_CTC_QOS_TRUST_COS = 2,
	HSL_CTC_QOS_TRUST_DSCP = 3,
};

/* Minimal mirror of ctc_port_property_t values used by HSL QoS. */
enum hsl_ctc_port_property {
	HSL_CTC_PORT_PROP_QOS_POLICY = 1,
	HSL_CTC_PORT_PROP_REPLACE_STAG_COS = 2,
	HSL_CTC_PORT_PROP_REPLACE_CTAG_COS = 3,
	HSL_CTC_PORT_PROP_DEFAULT_PCP = 4,
	HSL_CTC_PORT_PROP_REPLACE_DSCP_EN = 5,
	HSL_CTC_PORT_PROP_DEFAULT_DSCP = 6,
};

/* Minimal mirror of ctc_port_direction_property_t values used by HSL QoS. */
enum hsl_ctc_port_dir_property {
	HSL_CTC_PORT_DIR_PROP_QOS_DOMAIN = 10,
};

/* Minimal mirror of ctc_qos_glb_cfg_type_t values used by HSL QoS. */
enum hsl_ctc_qos_glb_cfg {
	HSL_CTC_QOS_GLB_CFG_POLICER_EN = 0,
	HSL_CTC_QOS_GLB_CFG_QUE_SHAPE_EN,
	HSL_CTC_QOS_GLB_CFG_PORT_SHAPE_EN,
	HSL_CTC_QOS_GLB_CFG_QUE_STATS_EN,
	HSL_CTC_QOS_GLB_CFG_SCH_WRR_EN,
};

/* Minimal mirror of ctc_qos_domain_map_type_e used by HSL QoS. */
enum hsl_ctc_domain_map_type {
	HSL_CTC_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR = 0,
	HSL_CTC_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS,
};

/* ctc_qos_color_e */
enum hsl_ctc_color {
	HSL_CTC_QOS_COLOR_NONE = 0,
	HSL_CTC_QOS_COLOR_RED = 1,
	HSL_CTC_QOS_COLOR_YELLOW = 2,
	HSL_CTC_QOS_COLOR_GREEN = 3,
};

/* ctc_queue_type_e */
enum hsl_ctc_queue_type {
	HSL_CTC_QUEUE_TYPE_NETWORK_EGRESS = 1,
};

/* ctc_queue_drop_mode_t */
enum hsl_ctc_drop_mode {
	HSL_CTC_QUEUE_DROP_TAIL = 0,
	HSL_CTC_QUEUE_DROP_WTD,
	HSL_CTC_QUEUE_DROP_WRED,
};

/* Minimal mirror of ctc_field_key_t (ctc_field.h). */
struct hsl_ctc_field_key {
	uint16_t type;
	uint32_t data;
	uint32_t mask;
};

/* Minimal mirror of ctc_acl_field_action_t. */
struct hsl_ctc_acl_action_field {
	uint16_t type;
	uint32_t data0;
	uint32_t data1;
};

/* Minimal mirror of ctc_acl_group_info_t / ctc_acl_property_t. */
struct hsl_ctc_acl_group {
	uint32_t group_id;
	uint8_t type;
	uint8_t direction;
	uint8_t priority;
	uint16_t class_id;
	uint8_t key_type;
	uint16_t key_size;
};

struct hsl_ctc_acl_entry {
	uint32_t group_id;
	uint32_t entry_id;
	uint8_t key_type;
	uint8_t mode;
};

struct hsl_ctc_acl_property {
	uint32_t gport;
	uint8_t acl_en;
	uint8_t direction;
	uint8_t priority;
	uint8_t tcam_type;
	uint8_t class_id;
	/* HSAI needs to know whether the port ACL is IPv4 or IPv6:
	 * hsai_acl_port_ipv4_enable() and hsai_acl_port_ipv6_enable() are
	 * separate APIs.  Set from the HSL table key_type on bind/unbind.
	 */
	uint8_t key_type;
};

/* Minimal mirror of ctc_qos_policer_t. */
struct hsl_ctc_qos_policer {
	uint32_t policer_id;
	uint8_t type;
	uint8_t direction;
	uint8_t enable;
	uint8_t mode;
	uint32_t cir;
	uint32_t cbs;
	uint32_t pir;
	uint32_t pbs;
	uint8_t drop_color;
	uint32_t gport;
};

/* Minimal mirror of ctc_qos_shape_t. */
struct hsl_ctc_qos_shape {
	uint8_t type;
	uint32_t gport;
	uint16_t queue_id;
	uint8_t enable;
	uint32_t pir;
	uint32_t pbs;
	uint32_t cir;
	uint32_t cbs;
};

/* Minimal mirror of ctc_qos_domain_map_t. */
struct hsl_ctc_qos_domain_map {
	uint8_t domain_id;
	uint8_t type;
	uint8_t cos;
	uint8_t dei;
	uint8_t priority;
	uint8_t color;
};

/* Minimal mirror of ctc_qos_queue_cfg_t (PRI_MAP). */
struct hsl_ctc_qos_queue_map {
	uint32_t gport;
	uint8_t priority;
	uint8_t queue_select;
	uint8_t color;
	uint8_t drop_precedence;
};

/* Minimal mirror of ctc_qos_sched_t. */
struct hsl_ctc_qos_sched {
	uint8_t type;
	uint8_t mode; /* SP/DWRR */
	uint32_t gport;
	uint16_t queue_id;
	uint8_t queue_class;
	uint16_t weight;
	uint32_t pir;
};

/* Minimal mirror of ctc_qos_drop_t. */
struct hsl_ctc_qos_drop {
	uint32_t gport;
	uint16_t queue_id;
	uint8_t mode;
	uint32_t min_th[3];
	uint32_t max_th[3];
	uint16_t drop_prob[3];
	/* WRED profile name.  HSAI references WRED by profile name
	 * (hsai_qos_queue_info_t.wred_profile_name), so the HSL QoS layer must
	 * pass the configured drop-profile name down to the boundary.
	 */
	char name[HSL_ACL_QOS_NAME_LEN];
};

struct hsl_ctc_qos_stats {
	uint64_t packets;
	uint64_t bytes;
	uint64_t drops;
};

/* -------------------------------------------------------------------------
 * Packet / CPU exception SDK boundary
 *
 * HSAI today exposes:
 *   - xnt_tl_packet_rx_callback_registry()
 *   - xnt_tl_packet_tx()
 *   - xnt_tl_cpu_traffic_l2hdr_proto_*()  (custom EtherType only)
 *
 * HSL needs a slightly richer model:
 *   - BPDU/LACP/EAPOL/LLDP/PTP class + per-port action
 *   - RX metadata (VLAN/outer VLAN/gport/reason/timestamp)
 *   - TX flags (direct port / ingress / multicast / FROM_CPU)
 *
 * These are declared as HSAI extensions.  On a board they are implemented
 * in HSAI (hsai_ext.c); on the host reference build they are simulated so
 * the HSL object layer and zebra packet broker can be tested without an
 * ASIC or the HSAI/SDK libraries.
 * ------------------------------------------------------------------------- */

enum hsl_sdk_pkt_class {
	HSL_SDK_PKT_BPDU = 0,
	HSL_SDK_PKT_LACP,
	HSL_SDK_PKT_EAPOL,
	HSL_SDK_PKT_LLDP,
	HSL_SDK_PKT_PTP,
	HSL_SDK_PKT_ARP,	/* 0x0806：动态 ARP 学习需要上送 */
	HSL_SDK_PKT_OTHER,
	HSL_SDK_PKT_CLASS_MAX
};

/*
 * 动作枚举（数值与 VPP l2_punt_action / vpp-sdk / hsai 统一）：
 *   FWD=0、DISCARD=1（=VPP DROP）、COPY=2（COPY_TO_CPU）、REDIRECT=3、
 *   EXCEPTION=4（协议/异常报文上 CPU，受限速）、
 *   FORWARD_TO_CPU=5（普通上送 CPU，受限速）。
 */
enum hsl_sdk_pkt_action {
	HSL_SDK_PKT_ACTION_FWD = 0,
	HSL_SDK_PKT_ACTION_DISCARD = 1,
	HSL_SDK_PKT_ACTION_COPY = 2,
	HSL_SDK_PKT_ACTION_REDIRECT = 3,
	HSL_SDK_PKT_ACTION_EXCEPTION = 4,
	HSL_SDK_PKT_ACTION_FORWARD_TO_CPU = 5,
	/* IP 路由 CPU nexthop 上送（与 VPP l2_punt.api / vpp-sdk / hsai 一致） */
	HSL_SDK_PKT_ACTION_FWD_CPU = 6,
	HSL_SDK_PKT_ACTION_IP_EXCEPTION = 7,
	HSL_SDK_PKT_ACTION_MAX = 8,
};

enum hsl_sdk_pkt_tx_flags {
	HSL_SDK_PKT_TX_F_DIRECT_PORT = (1U << 0),
	HSL_SDK_PKT_TX_F_INGRESS = (1U << 1),
	HSL_SDK_PKT_TX_F_MCAST = (1U << 2),
	HSL_SDK_PKT_TX_F_FROM_CPU = (1U << 3),
};

struct hsl_sdk_pkt_meta {
	uint32_t port_index;
	uint32_t gport;
	uint16_t vlan;
	uint16_t outer_vlan;
	uint16_t ethertype;
	uint8_t reason;
	uint8_t cls;
	uint8_t flags;
	uint8_t action;		/* 上送动作（hsl_sdk_pkt_action） */
	uint16_t len;
	uint64_t timestamp_ns;
};

typedef void (*hsl_sdk_pkt_rx_cb)(const struct hsl_sdk_pkt_meta *meta,
				  const uint8_t *data, size_t len,
				  void *cookie);

int hsl_sdk_ctc_pkt_init(void);
int hsl_sdk_ctc_pkt_rx_register(hsl_sdk_pkt_rx_cb cb, void *cookie);
int hsl_sdk_ctc_pkt_port_add(uint32_t port_index, uint32_t gport,
			     const char *name);
int hsl_sdk_ctc_pkt_port_del(uint32_t port_index);
int hsl_sdk_ctc_pkt_class_set(uint8_t cls, bool enable, uint8_t action);
int hsl_sdk_ctc_pkt_port_action_set(uint32_t port_index, uint8_t cls,
				    uint8_t action);
/*
 * per-port × reason 动作（-> hsai_pkt_port_reason_set/del）。
 * reason 0..320；action 为枚举 hsl_sdk_pkt_action；FWD 表示清除。
 */
int hsl_sdk_ctc_pkt_port_reason_set(uint32_t port_index, uint16_t reason,
				    uint8_t action);
int hsl_sdk_ctc_pkt_port_reason_del(uint32_t port_index, uint16_t reason);

/* Host-reference test injection.  No-op on a real board build. */
void hsl_sdk_ctc_pkt_sim_rx(uint32_t port_index, uint16_t vlan,
			    const uint8_t *data, size_t len);

/* HSL -> CTC wrappers.  The real ctc_* calls live in hsl_sdk_ctc.c. */
int hsl_sdk_ctc_init(void);
int hsl_sdk_ctc_acl_init(void);

/* Interface / SVI SDK boundary. */
int hsl_sdk_ctc_if_init(void);
/*
 * 端口属性（管理态 / MTU）。
 * 走 HSAI 接口模块 -> vpp_sdk_port_*；
 * 返回 HSL_OK / HSL_ERR_NOTSUP（后端不可用）/ HSL_ERR_INVAL / HSL_ERR_SDK。
 */
int hsl_sdk_ctc_port_set_admin(uint32_t ifindex, bool up);
int hsl_sdk_ctc_port_set_mtu(uint32_t ifindex, uint32_t mtu);

int hsl_sdk_ctc_if_svi_create(uint16_t vlan, uint32_t ifindex,
			      const char *ifname, uint32_t *gport,
			      uint16_t *l3if_id);
int hsl_sdk_ctc_if_svi_delete(uint16_t vlan);
/* 查询 SVI 信息（含 BVI MAC）：hsai_if_svi_get -> struct hsai_if_svi_info（hsai_if.h）。 */
struct hsai_if_svi_info;
int hsl_sdk_ctc_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info);

/*
 * 接口 IP 地址增删（物理口 / SVI 通用）。
 *
 * @param ifname   接口名（物理口如 to-h1，SVI 如 vlan10）；
 * @param ifindex  Linux ifindex（物理口有效；伪接口可能为 0）；
 * @param addr     CIDR 文本，如 "10.0.0.1/24"；
 * @param is_add   true=添加，false=删除；
 * @param del_all  true=删除该接口全部地址。
 *
 * 实现：HSL 先用接口名查 hsl_if 映射拿到 gport（比 ifindex 可靠：
 *       NB APPLY 阶段伪接口的 ifindex 可能是 0），失败再用 ifindex 兜底；
 * 再调用 hsai_if_addr_add_del()（VPP 后端直通 sw_if_index）。
 *
 * 返回 HSL_OK / HSL_ERR_NOTSUP（端口未映射或后端不可用）/
 *      HSL_ERR_INVAL / HSL_ERR_SDK。
 */
int hsl_sdk_ctc_if_addr_add_del(const char *ifname, uint32_t ifindex,
				const char *addr, bool is_add,
				bool del_all);

/*
 * VLAN / switchport SDK boundary.
 *
 * 这是 HSL 与 HSAI/VPP 后端之间的边界：
 *   - VPP 构建：hsl_sdk_ctc_vlan_* -> hsai_vpp_vlan_* -> vpp_sdk_*；
 *   - CTC 构建：hsl_sdk_ctc_vlan_* -> hsai_vlan_* / hsai_if_*；
 *   - host 模拟：返回 HSL_ERR_NOTSUP，让 zebra hal 回退 Linux bridge。
 */
int hsl_sdk_ctc_vlan_create(uint16_t vlan);
int hsl_sdk_ctc_vlan_delete(uint16_t vlan);
/*
 * 按 gport 下发 switchport（LAG 等无 Linux ifindex 的接口）。
 * HSL 在 hsl_vlan_port_apply 里把 PoN 的 ifindex 解析成聚合组 gport
 * （VPP = bond sw_if_index）后调用。
 */
int hsl_sdk_ctc_vlan_port_apply_gport(uint32_t gport, bool enabled,
				      bool trunk, uint16_t access_vlan,
				      uint16_t native_vlan,
				      const uint8_t *allow_map);

int hsl_sdk_ctc_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
				uint16_t access_vlan, uint16_t native_vlan,
				const uint8_t *allow_map);
/*
 * 查询 VLAN 归属（NB validate 阶段使用）。
 * 返回 HSL_OK/HSL_ERR_NOTSUP/HSL_ERR_SDK。
 */
int hsl_sdk_ctc_vlan_probe(uint16_t vlan, bool *exists, bool *owned);

/* Host (ARP) / route (FIB) SDK boundary. */
int hsl_sdk_ctc_host_add(uint16_t vrf_id, uint32_t ip, const uint8_t *mac,
			 uint16_t vlan, uint32_t gport, uint8_t subif,
			 uint32_t *arp_id, uint32_t *nexthop_id);
int hsl_sdk_ctc_host_update(uint16_t vrf_id, uint32_t ip,
			    const uint8_t *mac, uint16_t vlan, uint32_t gport);
/*
 * 删除邻居。
 *
 * 为什么需要 gport：VPP 的邻居键是 (sw_if_index, af, ip)，
 * 删除时必须带同一接口；HSL 在 host_resolve_gport() 里已解析出 gport。
 */
int hsl_sdk_ctc_host_del(uint16_t vrf_id, uint32_t ip, uint32_t gport);
int hsl_sdk_ctc_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			  uint32_t nh_ip, uint32_t flags);
int hsl_sdk_ctc_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			     uint32_t nh_ip, uint32_t flags);
/*
 * 带下一跳出接口（gport）的路由下发/更新。
 * HSL 在下一跳 host READY 后把 host->gport 传入，VPP 才能把 path 关联
 * 到该接口的邻居 adjacency（否则 path sw_if_index=0 → local0/dpo-drop）。
 */
int hsl_sdk_ctc_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
				uint32_t nh_ip, uint32_t flags, uint32_t gport);
int hsl_sdk_ctc_route_update_gport(uint16_t vrf_id, uint32_t prefix,
				   uint8_t len, uint32_t nh_ip,
				   uint32_t flags, uint32_t gport);
int hsl_sdk_ctc_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len);

int hsl_sdk_ctc_acl_create_group(const struct hsl_ctc_acl_group *g);
int hsl_sdk_ctc_acl_install_group(const struct hsl_ctc_acl_group *g);
int hsl_sdk_ctc_acl_add_entry(const struct hsl_ctc_acl_entry *e);
int hsl_sdk_ctc_acl_add_key_field(uint32_t entry_id,
				  const struct hsl_ctc_field_key *k);
int hsl_sdk_ctc_acl_add_action_field(uint32_t entry_id,
				     const struct hsl_ctc_acl_action_field *a);
int hsl_sdk_ctc_acl_set_entry_priority(uint32_t entry_id, uint32_t priority);
int hsl_sdk_ctc_acl_install_entry(uint32_t entry_id);
int hsl_sdk_ctc_acl_uninstall_entry(uint32_t entry_id);
int hsl_sdk_ctc_acl_remove_entry(uint32_t entry_id);
int hsl_sdk_ctc_acl_uninstall_group(uint32_t group_id);
int hsl_sdk_ctc_acl_remove_all_entry(uint32_t group_id);
int hsl_sdk_ctc_acl_destroy_group(uint32_t group_id);
int hsl_sdk_ctc_acl_get_group_info(uint32_t group_id);
int hsl_sdk_ctc_acl_get_multi_entry(uint32_t group_id);

int hsl_sdk_ctc_port_set_acl_property(const struct hsl_ctc_acl_property *p);

int hsl_sdk_ctc_qos_init(void);
int hsl_sdk_ctc_qos_set_global_config(uint32_t cfg_type, uint32_t value);
int hsl_sdk_ctc_qos_set_policer(const struct hsl_ctc_qos_policer *p);
int hsl_sdk_ctc_qos_set_shape(const struct hsl_ctc_qos_shape *s);
int hsl_sdk_ctc_qos_set_domain_map(const struct hsl_ctc_qos_domain_map *m);
int hsl_sdk_ctc_qos_set_queue_map(const struct hsl_ctc_qos_queue_map *q);
int hsl_sdk_ctc_qos_set_sched(const struct hsl_ctc_qos_sched *s);
int hsl_sdk_ctc_qos_set_drop(const struct hsl_ctc_qos_drop *d);
int hsl_sdk_ctc_qos_create_sched_group(uint32_t gport);
int hsl_sdk_ctc_qos_destroy_sched_group(uint32_t gport);
int hsl_sdk_ctc_port_set_property(uint32_t gport, uint16_t prop, uint32_t value);
int hsl_sdk_ctc_port_set_direction_property(uint32_t gport, uint16_t prop,
					    uint8_t direction, uint32_t value);
int hsl_sdk_ctc_qos_query_queue_stats(uint32_t gport, uint16_t queue_id,
				      struct hsl_ctc_qos_stats *st);
int hsl_sdk_ctc_qos_query_policer_stats(uint32_t policer_id,
					struct hsl_ctc_qos_stats *st);
int hsl_sdk_ctc_qos_get_policer(uint32_t policer_id);
int hsl_sdk_ctc_qos_get_shape(uint8_t type, uint32_t gport, uint16_t queue_id);
int hsl_sdk_ctc_qos_get_queue_map(uint32_t gport);
int hsl_sdk_ctc_qos_get_sched(uint32_t gport, uint16_t queue_id);
int hsl_sdk_ctc_qos_get_drop(uint32_t gport, uint16_t queue_id);
int hsl_sdk_ctc_qos_get_domain_map(uint8_t domain_id);

/* -------------------------------------------------------------------------
 * HSAI extension APIs
 *
 * HSAI 2.0.21 covers the mainstream ACL/QoS feature set, but the HSL model
 * still needs a few operations that HSAI does not expose today.  They are
 * declared here as explicit HSAI extensions instead of silently falling
 * back to raw ctc_* calls inside HSL.  The intended implementation lives in
 * the HSAI library (hsai_ext.c); the comments in hsl_sdk_ctc.c document the
 * corresponding ctc_* reference implementation for the HSAI maintainers.
 *
 * ACL extensions:
 *   hsl_hsai_ext_acl_entry_add_fields()
 *       Add an ACL entry for fields that the native hsai_acl_entry_t cannot
 *       express: pure MAC ACL, VLAN ID, EtherType, CVLAN/STAG priority.
 *       Native HSAI covers IPv4/IPv6 + MAC-in-IP-key only.
 *   hsl_hsai_ext_acl_entry_redirect_nh()
 *       Redirect to a next-hop ID.  Native HSAI non-PBR redirect is port
 *       based (hsai_acl_action_t.fwdGport).
 *   hsl_hsai_ext_acl_entry_stats_add/del()
 *       Attach/detach the CTC ACL statistics action (native HSAI has no
 *       STATS action flag).
 *
 * QoS extensions:
 *   hsl_hsai_ext_qos_port_policer_set()
 *       Port-level policer.  Native HSAI only has flow policers
 *       (hsai_qos_flow_policer_add).
 *   hsl_hsai_ext_qos_port_trust_set()
 *       Trust setting without a domain.  Native HSAI folds trust into
 *       hsai_qos_port_queuen_map_add().
 *   hsl_hsai_ext_qos_port_default_cos_set()
 *       Default PCP / set-cos.  Native HSAI has no DEFAULT_PCP API.
 *   hsl_hsai_ext_qos_queue_shape_set()
 *       Queue shape-only update.  Native HSAI queue shape is part of
 *       hsai_qos_queue_info_t and is applied with the whole queue profile.
 *   hsl_hsai_ext_qos_queue_stats_get()
 *       Per-queue statistics.  Native HSAI stats module is port-level only.
 *   hsl_hsai_ext_qos_policer_stats_get()
 *       Policer statistics.
 *   hsl_hsai_ext_qos_global_config_set()
 *       Global QoS enable switches (policer/shape/sched/stats).
 *   hsl_hsai_ext_qos_get_*()
 *       Read-back helpers used by HSL dump/reconcile.  Native HSAI exposes
 *       search functions for some objects but not all.
 * ------------------------------------------------------------------------- */

#define HSL_HSAI_MAX_ACL_ENTRIES 4096
#define HSL_HSAI_MAX_ACL_FIELDS 16
#define HSL_HSAI_MAX_ACL_ACTIONS 8
#define HSL_HSAI_MAX_QOS_PORTS 64
#define HSL_HSAI_QUEUES 8
#define HSL_HSAI_PROFILE_NAME_LEN 32
#define HSL_HSAI_MAX_WRED_PROFILES 32

/* Per-entry assembly state.  HSL adds an ACL entry in several steps
 * (entry -> key fields -> action fields -> priority -> install).  HSAI wants
 * one hsai_acl_entry_t at once, so the boundary buffers the steps and emits
 * hsai_acl_entry_add() on install.  This is the incremental path: only the
 * changed ACE is emitted.
 */
struct hsl_hsai_acl_entry_state {
	bool used;
	uint32_t entry_id;
	uint32_t group_id;
	uint8_t key_type;
	uint32_t priority;
	uint32_t field_count;
	struct hsl_ctc_field_key fields[HSL_HSAI_MAX_ACL_FIELDS];
	uint32_t action_count;
	struct hsl_ctc_acl_action_field actions[HSL_HSAI_MAX_ACL_ACTIONS];
	bool installed;
};

/* Per-queue desired state.  HSAI programs port QoS through an 8-queue
 * profile; HSL setters update one queue at a time and the boundary emits an
 * incremental hsai_qos_queue_profile_set() for that queue.
 */
struct hsl_hsai_qos_queue_state {
	uint8_t pri;
	uint8_t weight;
	bool shape_enable;
	uint32_t cir;
	uint32_t cbs;
	uint32_t pir;
	uint32_t pbs;
	char wred_profile[HSL_HSAI_PROFILE_NAME_LEN];
};

struct hsl_hsai_qos_port_state {
	bool used;
	uint32_t port_index;
	uint32_t gport;
	uint8_t trust;
	uint8_t domain;
	bool domain_valid;
	bool replace_stag_cos;
	bool replace_ctag_cos;
	uint8_t default_cos;
	uint32_t policer_in;
	uint32_t policer_out;
	bool profile_created;
	bool profile_applied;
	char profile_name[HSL_HSAI_PROFILE_NAME_LEN];
	struct hsl_hsai_qos_queue_state queue[HSL_HSAI_QUEUES];
};

int hsl_hsai_ext_pkt_l2pdu_set(uint8_t cls, bool enable, uint8_t action);
int hsl_hsai_ext_pkt_l2pdu_port_set(uint32_t port_index, uint8_t cls,
				    uint8_t action);

int hsl_hsai_ext_acl_entry_add_fields(uint32_t group_id, uint32_t entry_id,
				      uint32_t priority,
				      const struct hsl_ctc_field_key *fields,
				      uint32_t field_count,
				      const struct hsl_ctc_acl_action_field *actions,
				      uint32_t action_count);
int hsl_hsai_ext_acl_entry_redirect_nh(uint32_t entry_id, uint32_t nh_id);
int hsl_hsai_ext_acl_entry_stats_add(uint32_t entry_id, uint32_t stats_id);
int hsl_hsai_ext_acl_entry_stats_del(uint32_t entry_id);

int hsl_hsai_ext_qos_port_policer_set(uint32_t gport, uint8_t direction,
				      uint8_t enable, uint8_t mode,
				      uint32_t cir, uint32_t cbs,
				      uint32_t pir, uint32_t pbs);
int hsl_hsai_ext_qos_port_trust_set(uint32_t gport, uint8_t trust);
int hsl_hsai_ext_qos_port_default_cos_set(uint32_t gport, uint8_t cos);
int hsl_hsai_ext_qos_queue_shape_set(uint32_t gport, uint8_t queue,
				     uint32_t pir, uint32_t pbs);
int hsl_hsai_ext_qos_queue_stats_get(uint32_t gport, uint8_t queue,
				     struct hsl_ctc_qos_stats *st);
int hsl_hsai_ext_qos_policer_stats_get(uint16_t policer_id,
				       struct hsl_ctc_qos_stats *st);
int hsl_hsai_ext_qos_global_config_set(uint32_t cfg_type, uint32_t value);
int hsl_hsai_ext_qos_get_policer(uint16_t policer_id);
int hsl_hsai_ext_qos_get_shape(uint8_t type, uint32_t gport, uint8_t queue);
int hsl_hsai_ext_qos_get_queue_map(uint32_t gport);
int hsl_hsai_ext_qos_get_sched(uint32_t gport, uint8_t queue);
int hsl_hsai_ext_qos_get_drop(uint32_t gport, uint8_t queue);
int hsl_hsai_ext_qos_get_domain_map(uint8_t domain);

/* -------------------------------------------------------------------------
 * Linkagg / LAG SDK boundary
 *
 * The HSL creates a LAG through the HSAI xnt_tl_linkagg_* API.  HSAI then
 * calls CTC SDK ctc_linkagg_* internally.  The direct CTC calls are kept as
 * commented reference code in hsl_sdk_ctc.c.
 * ------------------------------------------------------------------------- */

enum hsl_ctc_lag_mode {
	HSL_CTC_LAG_MODE_STATIC = 0,
	HSL_CTC_LAG_MODE_STATIC_FAILOVER,
	HSL_CTC_LAG_MODE_RR,
	HSL_CTC_LAG_MODE_DLB,
	HSL_CTC_LAG_MODE_RESILIENT,
};

/* Mirror of HSAI_TRANS_TID_TO_AGGPORT(tid): LAG group gport (logic_port). */
#define HSL_CTC_LAG_TID_TO_GPORT(tid) \
	((uint32_t)(0x1f00u | ((uint32_t)(tid) & 0xffu)))

/* Mirror of xnt_tl_agg_load_balance_t. */
enum hsl_ctc_lag_hash {
	HSL_CTC_LAG_HASH_DST_MAC = 0,
	HSL_CTC_LAG_HASH_SRC_MAC,
	HSL_CTC_LAG_HASH_SRC_DST_MAC,
	HSL_CTC_LAG_HASH_SRC_IP,
	HSL_CTC_LAG_HASH_DST_IP,
	HSL_CTC_LAG_HASH_SRC_DST_IP,
	HSL_CTC_LAG_HASH_IPV6_FLOW_LABEL,
	HSL_CTC_LAG_HASH_L3_PROTOCOL,
	HSL_CTC_LAG_HASH_L4_SRC_PORT,
	HSL_CTC_LAG_HASH_L4_DST_PORT,
};

struct hsl_ctc_lag_group {
	uint8_t tid;       /* HSAI/SDK LAG group id, 1..64 */
	uint8_t mode;      /* hsl_ctc_lag_mode（板卡/CTC 语义） */
	uint16_t member_num;
	uint16_t flag;
	uint32_t flow_num;
	uint8_t port_index; /* HSAI synthetic LAG port index */
	/*
	 * VPP 后端专用字段（板卡后端忽略）：
	 *   hsl_mode: HSL 聚合模式（0=STATIC, 1=LACP，enum hsl_lag_mode）；
	 *   hash    : HSL 负载均衡算法（enum hsl_lag_hash），VPP 在创建时
	 *             收缩成 3 档 bond lb（L2/L34/L23）。
	 * 为什么单独加字段：HSL 的 STATIC/LACP 与 CTC 的 hsl_ctc_lag_mode
	 * 数值冲突（CTC 1=STATIC_FAILOVER），不能复用 mode。
	 */
	uint8_t hsl_mode;
	uint8_t hash;
};

struct hsl_ctc_lag_member {
	uint8_t port_index;
	uint32_t gport;
	bool selected;
};

int hsl_sdk_ctc_lag_init(void);
int hsl_sdk_ctc_lag_group_create(const struct hsl_ctc_lag_group *g,
				 uint8_t *port_index, uint32_t *gport);
int hsl_sdk_ctc_lag_group_destroy(uint8_t tid);
int hsl_sdk_ctc_lag_group_set_admin(uint8_t tid, bool up);
int hsl_sdk_ctc_lag_group_get(uint8_t tid, struct hsl_ctc_lag_group *g);
int hsl_sdk_ctc_lag_add_port(uint8_t tid, uint8_t port_index);
int hsl_sdk_ctc_lag_remove_port(uint8_t tid, uint8_t port_index);
/*
 * AGG 成员添加/删除（gport 维度，VPP 后端 gport = 成员 sw_if_index）。
 *
 * 与 add_port/remove_port（uint8_t port_index，板卡合成索引）对应：
 *   VPP 的成员 sw_if_index 可能 > 255，不能经 uint8_t 截断，用 gport 直传；
 *   链路：hsai_agg_group_member_port_add/_del(tid, gport)
 *         -> vpp_sdk_bond_member_add / vpp_sdk_bond_member_remove(bond, gport)。
 * 成员不在组内按幂等成功；tid 不存在返回 HSL_ERR_NOENT。
 */
int hsl_sdk_ctc_lag_member_add(uint8_t tid, uint32_t gport);
int hsl_sdk_ctc_lag_member_del(uint8_t tid, uint32_t gport);
int hsl_sdk_ctc_lag_replace_ports(uint8_t tid, const uint8_t *ports,
				  uint16_t count);
int hsl_sdk_ctc_lag_get_ports(uint8_t tid, uint8_t *ports, uint16_t *count);
int hsl_sdk_ctc_lag_set_mtu(uint8_t tid, uint32_t mtu);
int hsl_sdk_ctc_lag_set_global_hash(uint8_t hash);
int hsl_sdk_ctc_lag_set_group_hash(uint8_t tid, uint8_t hash);
int hsl_sdk_ctc_lag_set_mac(uint8_t tid, const uint8_t mac[6]);
int hsl_sdk_ctc_lag_get_max_members(uint16_t *max_members);

/* -------------------------------------------------------------------------
 * Mirror / SPAN SDK boundary
 *
 * The HSL mirror object calls these functions.  On a board they invoke the
 * HSAI xnt_tl_mirror_* API; the direct CTC ctc_mirror_* calls are kept as
 * commented reference code in hsl_sdk_ctc.c.
 * ------------------------------------------------------------------------- */

#define HSL_SDK_MIRROR_MAX_SESSIONS 4
#define HSL_SDK_MIRROR_MAX_PORTS 256

/* Keep in sync with XNT_TL_MIRROR_DIR_* and CTC directions. */
enum hsl_ctc_mirror_dir {
	HSL_CTC_MIRROR_DIR_INGRESS = 0,
	HSL_CTC_MIRROR_DIR_EGRESS,
	HSL_CTC_MIRROR_DIR_BOTH,
};

struct hsl_ctc_mirror_session {
	uint8_t session_id;       /* HSAI session id, 0..3 */
	uint32_t dest_port_index; /* HSAI port_index, not Linux ifindex */
	uint8_t type;             /* L2SPAN; reserved */
};

int hsl_sdk_ctc_mirror_init(void);
int hsl_sdk_ctc_mirror_max_sessions(void);
int hsl_sdk_ctc_mirror_session_add(const struct hsl_ctc_mirror_session *s);
int hsl_sdk_ctc_mirror_session_del(uint8_t session_id,
				   uint32_t dest_port_index);
int hsl_sdk_ctc_mirror_source_add(uint8_t session_id, uint32_t port_index,
				  uint8_t dir);
int hsl_sdk_ctc_mirror_source_del(uint8_t session_id, uint32_t port_index,
				  uint8_t dir);
int hsl_sdk_ctc_mirror_info_getall(uint8_t lchip);

/*
 * Readback helpers.  HSAI has no structured get, so a board build returns
 * HSL_ERR_NOTSUP.  The simulated path implements them for unit tests.
 */
int hsl_sdk_ctc_mirror_session_get(uint8_t session_id,
				   uint32_t *dest_port_index,
				   uint16_t *source_count);
int hsl_sdk_ctc_mirror_source_get(uint8_t session_id, uint32_t port_index,
				  uint8_t *dir, bool *present);

/* ---------------- laguard：HSL -> HSAI 边界 ---------------- */

/* 初始化（注册告警回调 + 插件能力检查）；插件缺失返回 HSL_ERR_NOTSUP。 */
int hsl_sdk_ctc_laguard_init(void);
/* 单条规则下发：ifindex -> HSAI port_index 后调用 hsai_laguard_rule_set。 */
int hsl_sdk_ctc_laguard_rule_set(const char *ifname, uint8_t attack,
				 uint8_t enabled, uint16_t actions);
/* 周期轮询 SDK 告警（由 HSL 定时器或 zebra 主循环调用）。 */
void hsl_sdk_ctc_laguard_alert_poll(void);

/*
 * 拉取全部检测点的命中计数，写入 HSL 的按攻击统计。
 *
 * 参数：
 *   out : 输出数组，长度 >= HSL_LAGUARD_ATTACK_MAX，按 attack 下标存放。
 *
 * 返回：HSL_OK；插件/SDK 不可用时 HSL_ERR_NOTSUP（out 全 0）。
 */
int hsl_sdk_ctc_laguard_attack_stats(uint64_t *out);

/* Failure injection used by the unit test. */
void hsl_sdk_ctc_fail_clear(void);
int hsl_sdk_ctc_fail_set(const char *api, int err);
int hsl_sdk_ctc_fail_hit(const char *api);

#endif /* HSL_SDK_CTC_H */
