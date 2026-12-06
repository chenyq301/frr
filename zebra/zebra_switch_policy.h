// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane ACL / QoS (Centec-style subset).
 */

#ifndef _ZEBRA_SWITCH_POLICY_H
#define _ZEBRA_SWITCH_POLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_POLICY_MAX_ACL 32
#define ZEBRA_POLICY_MAX_ACE 256
#define ZEBRA_POLICY_MAX_CLASS 32
#define ZEBRA_POLICY_MAX_PMAP 32
#define ZEBRA_POLICY_MAX_PROFILE 32
#define ZEBRA_POLICY_MAX_IF 64
#define ZEBRA_POLICY_MAX_GROUP 32
#define ZEBRA_POLICY_MAX_BINDING 64
#define ZEBRA_POLICY_ACL_PREF_BASE 4000
#define ZEBRA_POLICY_ACL_PREF_MAX 4999
#define ZEBRA_POLICY_ACL_DEFAULT_PREF 4999
#define ZEBRA_POLICY_ACL_GROUP_ID_BASE 125
#define ZEBRA_POLICY_ACL_GROUP_ID_MAX 255
#define ZEBRA_POLICY_ACL_PORT_CLASS_BASE 1000
#define ZEBRA_POLICY_ACL_PORT_CLASS_MAX 1999
#define ZEBRA_POLICY_ACL_ENTRY_SHIFT 22
#define ZEBRA_POLICY_QOS_POLICER_PREF 5000
#define ZEBRA_POLICY_QOS_TRUST_PREF 5100
#define ZEBRA_POLICY_MAX_DOMAIN 7
#define ZEBRA_POLICY_MAX_QUEUE 8

enum zebra_policy_acl_type {
	ZEBRA_POLICY_ACL_IP = 0,
	ZEBRA_POLICY_ACL_MAC,
};

enum zebra_policy_action {
	ZEBRA_POLICY_ACTION_PERMIT = 0,
	ZEBRA_POLICY_ACTION_DENY,
};

struct zebra_policy_ace {
	bool used;
	uint16_t seq;
	enum zebra_policy_action action;
	char src[64];   /* IPv4 prefix / MAC / empty */
	char dst[64];
	char protocol[16]; /* tcp/udp/icmp/number/empty */
	uint16_t src_port;
	uint16_t dst_port;
	char src_mac[20];
	char dst_mac[20];
	uint16_t vlan;
	uint16_t ether_type;
};

struct zebra_policy_acl {
	bool used;
	char name[33];
	enum zebra_policy_acl_type type;
	struct zebra_policy_ace ace[ZEBRA_POLICY_MAX_ACE];
};

struct zebra_policy_class {
	bool used;
	char name[33];
	char access_list[33];
};

struct zebra_policy_map {
	bool used;
	char name[33];
	char class_map[33];
	char policer[33];
	char redirect[IFNAMSIZ];
};

struct zebra_policy_domain {
	bool used;
	uint8_t id;
	uint8_t cos_tc[8];
	uint8_t cos_color[8]; /* 0 green, 1 yellow, 2 red */
};

struct zebra_policy_scheduler {
	bool used;
	char name[33];
	uint8_t mode; /* 0 sp, 1 dwrr */
	uint32_t weight;
	uint32_t pir;
};

struct zebra_policy_drop {
	bool used;
	char name[33];
	uint32_t green_max, green_prob;
	uint32_t yellow_max, yellow_prob;
	uint32_t red_max, red_prob;
};

struct zebra_policy_policer {
	bool used;
	char name[33];
	uint32_t cir;
	uint32_t cbs;
	uint32_t eir;
	uint32_t ebs;
};

struct zebra_policy_shape {
	bool used;
	char name[33];
	uint32_t pir;
};

struct zebra_policy_if {
	bool used;
	char ifname[IFNAMSIZ];
	char policy_in[33];
	char policy_out[33];
	char trust[8];
	uint8_t set_cos;
	char shape[33];
	char policer_in[33];
	char policer_out[33];
	uint8_t domain;
	char queue_sched[ZEBRA_POLICY_MAX_QUEUE][33];
	char queue_drop[ZEBRA_POLICY_MAX_QUEUE][33];
	bool queue_red[ZEBRA_POLICY_MAX_QUEUE];
	bool acl_in_dirty;
	bool acl_out_dirty;
	bool qos_dirty;
};

/* -------------------------------------------------------------------------
 * Compiled dataplane ACL model (SDK-aligned: group / entry / binding)
 * ------------------------------------------------------------------------- */

enum zebra_acl_direction {
	ZEBRA_ACL_DIR_INGRESS = 0,
	ZEBRA_ACL_DIR_EGRESS = 1,
};

enum zebra_acl_group_state {
	ZEBRA_ACL_GROUP_CREATED = 0,
	ZEBRA_ACL_GROUP_INSTALLED,
	ZEBRA_ACL_GROUP_ERROR,
};

enum zebra_acl_entry_state {
	ZEBRA_ACL_ENTRY_ADDED = 0,
	ZEBRA_ACL_ENTRY_INSTALLED,
	ZEBRA_ACL_ENTRY_ERROR,
};

enum zebra_acl_binding_state {
	ZEBRA_ACL_BINDING_UNBOUND = 0,
	ZEBRA_ACL_BINDING_BOUND,
	ZEBRA_ACL_BINDING_ERROR,
};

enum zebra_acl_key_type {
	ZEBRA_ACL_KEY_MAC = 0,
	ZEBRA_ACL_KEY_IPV4,
	ZEBRA_ACL_KEY_MAC_IPV4,
	ZEBRA_ACL_KEY_IPV6,
	ZEBRA_ACL_KEY_MAC_IPV6,
};

enum zebra_acl_group_type {
	ZEBRA_ACL_GROUP_PORT_CLASS = 0,
	ZEBRA_ACL_GROUP_L3IF_CLASS,
	ZEBRA_ACL_GROUP_VLAN_CLASS,
};

enum zebra_acl_tcam_type {
	ZEBRA_ACL_TCAM_L2 = 0,
	ZEBRA_ACL_TCAM_L3,
	ZEBRA_ACL_TCAM_L2_L3,
	ZEBRA_ACL_TCAM_L3_EXT,
	ZEBRA_ACL_TCAM_L2_L3_EXT,
};

struct zebra_acl_dp_entry {
	bool used;
	bool seen;
	uint32_t entry_id;          /* global unique hardware id */
	uint16_t seq;               /* user sequence */
	uint32_t hw_priority;       /* derived from seq */
	enum zebra_policy_action action;
	struct zebra_policy_ace ace;
	char match[512];            /* tc backend hint */
	char action_str[128];       /* tc backend hint */
	char protocol_buf[16];      /* tc backend hint */
	const char *protocol;       /* tc backend hint: "ip"/"all"/"802.1Q" */
	uint16_t pref;              /* tc backend hint */
	enum zebra_acl_entry_state state;
	int last_error;
};

struct zebra_acl_group_dp {
	bool used;
	uint32_t group_id;
	uint32_t port_class_id;
	uint8_t direction;
	uint8_t priority;
	uint8_t group_type;
	uint8_t key_type;
	uint16_t tcam_lkup_type;
	uint32_t refcnt;
	enum zebra_acl_group_state state;
	char policy_name[33];
	char acl_name[33];
	bool dirty;
	uint16_t entry_count;
	struct zebra_acl_dp_entry entries[ZEBRA_POLICY_MAX_ACE];
};

struct zebra_acl_binding_dp {
	bool used;
	char ifname[IFNAMSIZ];
	uint8_t direction;
	uint32_t group_id;
	uint32_t port_class_id;
	uint8_t priority;
	uint16_t tcam_lkup_type;
	bool qos_next;
	bool seen;
	enum zebra_acl_binding_state state;
	int last_error;
};

struct interface;
struct json_object;
struct lyd_node;
struct vty;
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_modify_args;
struct nb_cb_apply_finish_args;

extern struct zebra_policy_acl zebra_policy_acls[ZEBRA_POLICY_MAX_ACL];
extern struct zebra_policy_class zebra_policy_classes[ZEBRA_POLICY_MAX_CLASS];
extern struct zebra_policy_map zebra_policy_maps[ZEBRA_POLICY_MAX_PMAP];
extern struct zebra_acl_group_dp zebra_acl_groups[ZEBRA_POLICY_MAX_GROUP];
extern struct zebra_acl_binding_dp zebra_acl_bindings[ZEBRA_POLICY_MAX_BINDING];
extern struct zebra_policy_policer
	zebra_policy_policers[ZEBRA_POLICY_MAX_PROFILE];
extern struct zebra_policy_shape
	zebra_policy_shapes[ZEBRA_POLICY_MAX_PROFILE];
extern bool zebra_policy_qos_enabled;
extern struct zebra_policy_if zebra_policy_ifs[ZEBRA_POLICY_MAX_IF];
extern struct zebra_policy_domain zebra_policy_domains[ZEBRA_POLICY_MAX_DOMAIN];
extern struct zebra_policy_scheduler
	zebra_policy_schedulers[ZEBRA_POLICY_MAX_PROFILE];
extern struct zebra_policy_drop zebra_policy_drops[ZEBRA_POLICY_MAX_PROFILE];

void zebra_policy_init(void);
void zebra_policy_fini(void);
void zebra_policy_sync_all(void);
void zebra_policy_cli_init(void);
void zebra_policy_show_init(void);

struct zebra_policy_if *zebra_policy_if_get(const char *ifname, bool create);
struct zebra_policy_acl *zebra_policy_acl_lookup(const char *name);
struct zebra_policy_class *zebra_policy_class_lookup(const char *name);
struct zebra_policy_map *zebra_policy_map_lookup(const char *name);
struct zebra_policy_policer *zebra_policy_policer_lookup(const char *name);
struct zebra_policy_shape *zebra_policy_shape_lookup(const char *name);
struct zebra_policy_domain *zebra_policy_domain_lookup(uint8_t id);
struct zebra_policy_scheduler *zebra_policy_scheduler_lookup(const char *name);
struct zebra_policy_drop *zebra_policy_drop_lookup(const char *name);

/* compiled ACL dataplane objects */
void zebra_policy_reconcile(void);
void zebra_policy_apply_dirty(void);
struct zebra_acl_group_dp *zebra_acl_group_lookup(uint32_t group_id);
struct zebra_acl_group_dp *zebra_acl_group_find(const char *policy_name,
						uint8_t direction);
struct zebra_acl_binding_dp *zebra_acl_binding_lookup(const char *ifname,
						      uint8_t direction);
const char *zebra_acl_dir_str(uint8_t direction);
const char *zebra_acl_group_state_str(enum zebra_acl_group_state state);
const char *zebra_acl_binding_state_str(enum zebra_acl_binding_state state);
const char *zebra_acl_key_type_str(uint8_t key_type);
const char *zebra_acl_tcam_type_str(uint16_t tcam_type);

/* config write */
void zebra_policy_cli_show_acl_ip(struct vty *vty, const struct lyd_node *dnode,
				  bool show_defaults);
void zebra_policy_cli_show_acl_mac(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults);
void zebra_policy_cli_show_class_map(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults);
void zebra_policy_cli_show_policy_map(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults);
void zebra_policy_cli_show_service_input(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_service_output(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_trust(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_set_cos(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_shape(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_policer_in(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_policer_out(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_service_policy(struct vty *vty,
					  const struct lyd_node *dnode,
					  bool show_defaults);
void zebra_policy_cli_show_policer(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_domain(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_scheduler(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_drop(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_domain(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_queue(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_if_domain(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_if_queue_drop(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_if_queue_sched(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_if_queue_red(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_shape(struct vty *vty, const struct lyd_node *dnode, bool show_defaults);
void zebra_policy_cli_show_qos_global(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults);
void zebra_policy_cli_show_qos_if(struct vty *vty,
				  const struct lyd_node *dnode,
				  bool show_defaults);

/* northbound callbacks */
int zebra_policy_acl_ip_create(struct nb_cb_create_args *args);
int zebra_policy_acl_ip_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_ip_entry_create(struct nb_cb_create_args *args);
int zebra_policy_acl_ip_entry_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_mac_create(struct nb_cb_create_args *args);
int zebra_policy_acl_mac_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_mac_entry_create(struct nb_cb_create_args *args);
int zebra_policy_acl_mac_entry_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_class_map_create(struct nb_cb_create_args *args);
int zebra_policy_class_map_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_policy_map_create(struct nb_cb_create_args *args);
int zebra_policy_policy_map_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_service_input_modify(struct nb_cb_modify_args *args);
int zebra_policy_service_input_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_service_output_modify(struct nb_cb_modify_args *args);
int zebra_policy_service_output_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_qos_enabled_modify(struct nb_cb_modify_args *args);
int zebra_policy_policer_create(struct nb_cb_create_args *args);
int zebra_policy_policer_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_shape_create(struct nb_cb_create_args *args);
int zebra_policy_shape_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_trust_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_trust_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_set_cos_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_set_cos_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_shape_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_shape_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_policer_in_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_policer_in_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_policer_out_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_policer_out_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_ip_entry_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_acl_mac_entry_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_class_map_access_list_modify(struct nb_cb_modify_args *args);
int zebra_policy_policy_map_class_modify(struct nb_cb_modify_args *args);
int zebra_policy_policer_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_shape_pir_modify(struct nb_cb_modify_args *args);
int zebra_policy_qos_enabled_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_ip_entry_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_acl_mac_entry_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_class_map_access_list_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_policy_map_class_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_policer_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_shape_pir_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_domain_create(struct nb_cb_create_args *args);
int zebra_policy_domain_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_domain_cos_create(struct nb_cb_create_args *args);
int zebra_policy_domain_cos_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_scheduler_create(struct nb_cb_create_args *args);
int zebra_policy_scheduler_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_scheduler_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_drop_create(struct nb_cb_create_args *args);
int zebra_policy_drop_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_drop_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_domain_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_domain_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_queue_create(struct nb_cb_create_args *args);
int zebra_policy_if_queue_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_if_queue_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_if_queue_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_policy_map_policer_modify(struct nb_cb_modify_args *args);
int zebra_policy_policy_map_policer_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_policy_map_redirect_modify(struct nb_cb_modify_args *args);
int zebra_policy_policy_map_redirect_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_domain_cos_field_modify(struct nb_cb_modify_args *args);
int zebra_policy_domain_cos_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_scheduler_field_destroy(struct nb_cb_destroy_args *args);
int zebra_policy_drop_field_destroy(struct nb_cb_destroy_args *args);
void zebra_policy_apply_finish(struct nb_cb_apply_finish_args *args);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_POLICY_H */
