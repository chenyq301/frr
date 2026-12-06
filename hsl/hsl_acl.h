// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL ACL reference module.
 *
 * Mirrors the zebra ACL compiler output (Group / Entry / Binding) and maps it
 * to the CTC SDK boundary in hsl_sdk_ctc.c.
 */

#ifndef HSL_ACL_H
#define HSL_ACL_H

#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_ACL_MAX_TABLES 16
#define HSL_ACL_MAX_RULES 256
#define HSL_ACL_MAX_BINDINGS 32
#define HSL_ACL_MAX_FIELDS 16

enum hsl_acl_direction {
	HSL_ACL_DIR_INGRESS = 0,
	HSL_ACL_DIR_EGRESS = 1,
};

enum hsl_acl_key_type {
	HSL_ACL_KEY_MAC = 0,
	HSL_ACL_KEY_IPV4,
	HSL_ACL_KEY_MAC_IPV4,
	HSL_ACL_KEY_IPV6,
	HSL_ACL_KEY_MAC_IPV6,
};

enum hsl_acl_group_state {
	HSL_ACL_GROUP_CREATED = 0,
	HSL_ACL_GROUP_INSTALLED,
	HSL_ACL_GROUP_ERROR,
};

struct hsl_acl_match {
	bool has_src_ip;
	bool has_dst_ip;
	bool has_protocol;
	bool has_src_port;
	bool has_dst_port;
	bool has_src_mac;
	bool has_dst_mac;
	bool has_vlan;
	bool has_ether_type;
	uint32_t src_ip;
	uint32_t dst_ip;
	uint8_t src_ip_len;
	uint8_t dst_ip_len;
	uint8_t protocol;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
	uint16_t vlan;
	uint16_t ether_type;
};

struct hsl_acl_action {
	bool discard;
	bool stats;
	uint32_t stats_id;
	bool policer;
	uint16_t policer_id;
	bool redirect;
	uint32_t redirect_nh_id;
	uint32_t redirect_ifindex;
};

struct hsl_acl_rule {
	bool used;
	uint32_t entry_id;
	uint16_t seq;
	uint32_t hw_priority;
	struct hsl_acl_match match;
	struct hsl_acl_action action;
	bool installed;
};

struct hsl_acl_table {
	bool used;
	char name[HSL_ACL_QOS_NAME_LEN];
	uint32_t table_id;
	uint32_t group_id;
	uint16_t class_id; /* HSL-side; SDK adapter maps to hw 0..255 */
	uint8_t direction;
	uint8_t priority;
	uint8_t group_type; /* hsl_ctc_acl_group_type */
	uint8_t key_type;   /* hsl_acl_key_type */
	uint8_t tcam_type;  /* hsl_ctc_acl_tcam_type */
	uint32_t refcnt;
	enum hsl_acl_group_state state;
	struct hsl_acl_rule rules[HSL_ACL_MAX_RULES];
	uint16_t rule_count;
};

struct hsl_acl_binding {
	bool used;
	char ifname[HSL_IFNAME_LEN];
	uint32_t gport;
	uint8_t direction;
	uint32_t table_id;
	uint16_t class_id;
	uint8_t priority;
	uint8_t tcam_type;
	bool bound;
};

void hsl_acl_init(void);
void hsl_acl_fini(void);

int hsl_acl_table_create(const char *name, uint8_t key_type, uint8_t direction,
			 uint8_t priority, uint16_t class_id,
			 uint32_t *table_id);
int hsl_acl_table_create_ex(const char *name, uint32_t table_id,
			    uint32_t group_id, uint16_t class_id,
			    uint8_t key_type, uint8_t direction,
			    uint8_t priority);
int hsl_acl_table_install(uint32_t table_id);
int hsl_acl_table_destroy(uint32_t table_id);

int hsl_acl_rule_add(uint32_t table_id, uint16_t seq,
		     const struct hsl_acl_match *match,
		     const struct hsl_acl_action *action,
		     uint32_t *entry_id);
int hsl_acl_rule_sync(uint32_t table_id, const struct hsl_acl_rule *rules,
		      uint16_t count);
int hsl_acl_rule_del(uint32_t table_id, uint32_t entry_id);

int hsl_acl_bind(const char *ifname, uint32_t gport, uint8_t direction,
		 uint32_t table_id);
int hsl_acl_unbind(const char *ifname, uint8_t direction);

struct hsl_acl_table *hsl_acl_table_lookup(uint32_t table_id);
struct hsl_acl_table *hsl_acl_table_lookup_group(uint32_t group_id);
struct hsl_acl_table *hsl_acl_table_find(const char *name);
struct hsl_acl_binding *hsl_acl_binding_lookup(const char *ifname,
						uint8_t direction);
const char *hsl_acl_key_type_str(uint8_t key_type);
const char *hsl_acl_tcam_type_str(uint8_t tcam_type);
void hsl_acl_dump(void);

#endif /* HSL_ACL_H */
