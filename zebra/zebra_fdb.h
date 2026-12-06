// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra L2 forwarding database (MAC address table) support.
 */

#ifndef _ZEBRA_FDB_H
#define _ZEBRA_FDB_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>
#include <time.h>

#include "if.h"
#include "ns.h"
#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct json_object;
struct lyd_node;
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_modify_args;
struct vty;
struct zebra_dplane_ctx;

#define ZEBRA_FDB_MAC_STRLEN 18
#define ZEBRA_FDB_AGING_TIME_DEFAULT 300
#define ZEBRA_FDB_AGING_TIME_MAX 1000000

enum zebra_fdb_type {
	ZEBRA_FDB_DYNAMIC = 0,
	ZEBRA_FDB_STATIC,
	ZEBRA_FDB_STICKY,
	ZEBRA_FDB_SYSTEM,
};

struct zebra_fdb_key {
	uint16_t vid;
	struct ethaddr mac;
};

struct zebra_fdb_entry {
	struct zebra_fdb_key key;
	ifindex_t ifindex;
	ifindex_t br_ifindex;
	ns_id_t nsid;
	enum zebra_fdb_type type;
	uint8_t ndm_flags;
	uint16_t ndm_state;
	uint8_t protocol;
	bool configured;
	bool installed;
	bool active;
	uint32_t move_count;
	uint32_t generation;
	time_t last_seen;
	char ifname[IFNAMSIZ];
};

struct zebra_fdb_stats {
	uint64_t adds;
	uint64_t dels;
	uint64_t moves;
	uint64_t flushes;
	uint64_t static_install_ok;
	uint64_t static_install_err;
};

/* Lifecycle. */
void zebra_fdb_init(void);
void zebra_fdb_fini(void);

/* Bridge / dataplane integration. */
void zebra_fdb_bridge_ready(void);
void zebra_fdb_kernel_update(struct zebra_dplane_ctx *ctx);
void zebra_fdb_read_done(struct zebra_dplane_ctx *ctx);
void zebra_fdb_dplane_result(struct zebra_dplane_ctx *ctx);

/* Switchport / VLAN / STP integration. */
void zebra_fdb_flush_port_vlan(ifindex_t ifindex, uint16_t vlan);
void zebra_fdb_flush_port(ifindex_t ifindex);
void zebra_fdb_flush_vlan(uint16_t vlan);
void zebra_fdb_flush_all_dynamic(void);
int zebra_fdb_clear_dynamic_mac(const struct ethaddr *mac, ifindex_t ifindex,
				uint16_t vlan);
void zebra_fdb_reconcile_all(void);
void zebra_fdb_reconcile_if(struct interface *ifp);
bool zebra_fdb_vlan_in_use(uint16_t vlan);

/* Configuration state. */
uint32_t zebra_fdb_get_aging_time(void);
void zebra_fdb_set_aging_time(uint32_t seconds);
const struct zebra_fdb_stats *zebra_fdb_get_stats(void);

/* Iteration / display helpers. */
void zebra_fdb_walk(int (*cb)(struct zebra_fdb_entry *entry, void *arg),
		    void *arg);
const char *zebra_fdb_type_str(enum zebra_fdb_type type);
void zebra_fdb_mac_cisco(const struct ethaddr *mac, char *buf, size_t len);
int zebra_fdb_mac_parse(const char *str, struct ethaddr *mac);

/* Northbound callbacks. */
int zebra_fdb_nb_aging_time_modify(struct nb_cb_modify_args *args);
int zebra_fdb_nb_aging_time_destroy(struct nb_cb_destroy_args *args);
int zebra_fdb_nb_static_create(struct nb_cb_create_args *args);
int zebra_fdb_nb_static_modify(struct nb_cb_modify_args *args);
int zebra_fdb_nb_static_destroy(struct nb_cb_destroy_args *args);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_FDB_H */
