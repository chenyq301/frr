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

/* HSL -> CTC wrappers.  The real ctc_* calls live in hsl_sdk_ctc.c. */
int hsl_sdk_ctc_init(void);
int hsl_sdk_ctc_acl_init(void);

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
	uint8_t mode;      /* hsl_ctc_lag_mode */
	uint16_t member_num;
	uint16_t flag;
	uint32_t flow_num;
	uint8_t port_index; /* HSAI synthetic LAG port index */
};

struct hsl_ctc_lag_member {
	uint8_t port_index;
	uint32_t gport;
	bool selected;
};

int hsl_sdk_ctc_lag_init(void);
int hsl_sdk_ctc_lag_group_create(const struct hsl_ctc_lag_group *g,
				 uint8_t *port_index);
int hsl_sdk_ctc_lag_group_destroy(uint8_t tid);
int hsl_sdk_ctc_lag_group_get(uint8_t tid, struct hsl_ctc_lag_group *g);
int hsl_sdk_ctc_lag_add_port(uint8_t tid, uint8_t port_index);
int hsl_sdk_ctc_lag_remove_port(uint8_t tid, uint8_t port_index);
int hsl_sdk_ctc_lag_replace_ports(uint8_t tid, const uint8_t *ports,
				  uint16_t count);
int hsl_sdk_ctc_lag_get_ports(uint8_t tid, uint8_t *ports, uint16_t *count);
int hsl_sdk_ctc_lag_set_mtu(uint8_t tid, uint32_t mtu);
int hsl_sdk_ctc_lag_set_global_hash(uint8_t hash);
int hsl_sdk_ctc_lag_set_group_hash(uint8_t tid, uint8_t hash);
int hsl_sdk_ctc_lag_set_mac(uint8_t tid, const uint8_t mac[6]);
int hsl_sdk_ctc_lag_get_max_members(uint16_t *max_members);

/* Failure injection used by the unit test. */
void hsl_sdk_ctc_fail_clear(void);
int hsl_sdk_ctc_fail_set(const char *api, int err);
int hsl_sdk_ctc_fail_hit(const char *api);

#endif /* HSL_SDK_CTC_H */
