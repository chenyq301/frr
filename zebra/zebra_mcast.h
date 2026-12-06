// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Layer 2 IGMP snooping support.
 *
 * The Linux bridge is the dynamic data plane.  This module keeps the
 * Centec-style configuration, applies static entries through iproute2, and
 * provides show/clear helpers for the kernel MDB.
 */

#ifndef _ZEBRA_MCAST_H
#define _ZEBRA_MCAST_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>
#include <netinet/in.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

struct vty;
struct json_object;
struct interface;
struct zebra_switchport;

#define ZEBRA_MCAST_VLAN_MIN 1
#define ZEBRA_MCAST_VLAN_MAX 4094
#define ZEBRA_MCAST_VERSION_DEFAULT 2
#define ZEBRA_MCAST_MAX_MEMBER_DEFAULT 2048
#define ZEBRA_MCAST_QUERY_INTERVAL_DEFAULT 125
#define ZEBRA_MCAST_MDB_MAX 4096

struct zebra_mcast_join {
	struct zebra_mcast_join *next;
	struct in_addr group;
	char svi[IFNAMSIZ];
	struct in_addr source;
	uint8_t version;
	int fd;
	bool joined;
	bool pending;
	uint64_t join_ops;
	uint64_t leave_ops;
	time_t joined_at;
	char last_error[128];
};

struct zebra_mcast_mrouter {
	struct zebra_mcast_mrouter *next;
	char ifname[IFNAMSIZ];
	bool installed;
};

struct zebra_mcast_static {
	struct zebra_mcast_static *next;
	uint16_t vid;
	struct in_addr group;
	bool has_source;
	struct in_addr source;
	char ifname[IFNAMSIZ];
	bool installed;
	int last_error;
};

struct zebra_mcast_vlan {
	struct zebra_mcast_vlan *next;
	uint16_t vid;
	bool enabled;
	uint8_t version; /* 0 = inherit global */
	bool querier;
	bool has_querier_addr;
	struct in_addr querier_addr;
	struct zebra_mcast_mrouter *mrouter;
	struct zebra_mcast_join *joins;
	struct zebra_mcast_static *statics;
};

struct zebra_mcast_mdb_entry {
	uint16_t vid;
	char group[INET_ADDRSTRLEN];
	char source[INET_ADDRSTRLEN];
	char port[IFNAMSIZ];
	bool permanent;
	char proto[16];
};

/* Lifecycle. */
void zebra_mcast_init(void);
void zebra_mcast_fini(void);
void zebra_mcast_apply_all(void);
void zebra_mcast_apply_vlan(uint16_t vid);
void zebra_mcast_apply_vlans(const uint8_t *changed);

/* Global configuration. */
bool zebra_mcast_global_enabled(void);
void zebra_mcast_set_global_enabled(bool enable);
bool zebra_mcast_host_join_enabled(void);
void zebra_mcast_set_host_join(bool enable);
uint8_t zebra_mcast_global_version(void);
void zebra_mcast_set_global_version(uint8_t version);
uint16_t zebra_mcast_max_member(void);
void zebra_mcast_set_max_member(uint16_t max_member);
uint32_t zebra_mcast_query_interval(void);
void zebra_mcast_set_query_interval(uint32_t interval);

/* VLAN configuration. */
struct zebra_mcast_vlan *zebra_mcast_vlan_lookup(uint16_t vid);
struct zebra_mcast_vlan *zebra_mcast_vlan_get(uint16_t vid);
void zebra_mcast_vlan_set_enabled(uint16_t vid, bool enable);
void zebra_mcast_vlan_set_version(uint16_t vid, uint8_t version);
void zebra_mcast_vlan_set_querier(uint16_t vid, bool enable);
int zebra_mcast_vlan_set_querier_addr(uint16_t vid, struct in_addr *addr);
void zebra_mcast_vlan_clear_querier_addr(uint16_t vid);
uint8_t zebra_mcast_vlan_effective_version(const struct zebra_mcast_vlan *vlan);
bool zebra_mcast_svi_ready(uint16_t vid);
bool zebra_mcast_svi_has_addr(uint16_t vid, struct in_addr addr);

/* Static mrouter / group / host join. */
int zebra_mcast_mrouter_add(uint16_t vid, const char *ifname);
int zebra_mcast_mrouter_del(uint16_t vid, const char *ifname);
int zebra_mcast_static_add(uint16_t vid, struct in_addr group,
			   struct in_addr *source, const char *ifname);
int zebra_mcast_static_del(uint16_t vid, struct in_addr group,
			   struct in_addr *source, const char *ifname);
int zebra_mcast_join_add(uint16_t vid, struct in_addr group);
int zebra_mcast_join_del(uint16_t vid, struct in_addr group);

/* CLI/show helpers. */
void zebra_mcast_cli_init(void);
void zebra_mcast_show_global(struct vty *vty, bool json);
void zebra_mcast_show_vlans(struct vty *vty, int vid, bool json);
void zebra_mcast_show_groups(struct vty *vty, int vid, const char *group,
			     bool detail, bool json);
void zebra_mcast_show_join_groups(struct vty *vty, int vid, bool detail,
				  bool json);
void zebra_mcast_show_mrouter(struct vty *vty, int vid, bool json);
void zebra_mcast_show_querier(struct vty *vty, int vid, bool json);
int zebra_mcast_clear_dynamic(struct vty *vty, int vid, const char *group,
			      const char *ifname);

/* Validation helpers shared with CLI. */
bool zebra_mcast_group_valid(struct in_addr group);
bool zebra_mcast_source_valid(struct in_addr source);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_MCAST_H */
