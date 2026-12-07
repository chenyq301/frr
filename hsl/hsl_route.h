// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL host / route object layer.
 *
 * This module contains the HOST (ARP/ND) table, the route/FIB table and the
 * FDB observation table used to validate FDB <-> HOST <-> ROUTE linkage.
 *
 * It is independent of zebra: zebra_hal_route.c is the adapter between FRR
 * RIB/neighbor events and this object layer.  The SDK boundary is
 * hsl_sdk_ctc.c (simulated HSAI on the host, real HSAI on a board).
 */

#ifndef HSL_ROUTE_H
#define HSL_ROUTE_H

#include "hsl_types.h"

#define HSL_ROUTE_MAX_HOSTS 4096
#define HSL_ROUTE_MAX_ROUTES 32768
#define HSL_ROUTE_MAX_FDB 8192

#define HSL_ROUTE_MIN_VLAN 1
#define HSL_ROUTE_MAX_VLAN 4094

enum hsl_host_state {
	HSL_HOST_ABSENT = 0,
	HSL_HOST_WAIT_SVI,
	HSL_HOST_PROGRAMMING,
	HSL_HOST_READY,
	HSL_HOST_STALE,
	HSL_HOST_ERROR,
};

enum hsl_host_source {
	HSL_HOST_SRC_ARPD = 0,
	HSL_HOST_SRC_KERNEL,
	HSL_HOST_SRC_STATIC,
};

enum hsl_host_flag {
	HSL_HOST_F_STATIC = (1u << 0),
	HSL_HOST_F_HOST_ROUTE = (1u << 1),
	HSL_HOST_F_PIN_FDB = (1u << 2),
};

enum hsl_route_state {
	HSL_ROUTE_ABSENT = 0,
	HSL_ROUTE_WAIT_HOST,
	HSL_ROUTE_PROGRAMMING,
	HSL_ROUTE_READY,
	HSL_ROUTE_PARTIAL,
	HSL_ROUTE_STALE,
	HSL_ROUTE_ERROR,
};

enum hsl_route_type {
	HSL_ROUTE_CONNECTED = 0,
	HSL_ROUTE_LOCAL,
	HSL_ROUTE_STATIC,
	HSL_ROUTE_DYNAMIC,
	HSL_ROUTE_BLACKHOLE,
	HSL_ROUTE_HOST,
};

enum hsl_route_flag {
	HSL_ROUTE_F_HOST_ROUTE = (1u << 0),
	HSL_ROUTE_F_BLACKHOLE = (1u << 1),
	HSL_ROUTE_F_CONNECTED = (1u << 2),
	HSL_ROUTE_F_LOCAL = (1u << 3),
};

struct hsl_host_key {
	uint16_t vrf_id;
	uint16_t vlan;      /* SVI VLAN; 0 for physical L3 */
	uint32_t ifindex;
	uint32_t ip;        /* network byte order */
};

struct hsl_host_entry {
	bool used;
	struct hsl_host_key key;
	uint8_t mac[6];

	uint32_t gport;      /* SVI gport or physical gport */
	uint16_t l3if_id;
	uint32_t arp_id;
	uint32_t nexthop_id;

	uint8_t state;
	uint8_t source;
	uint8_t flags;
	bool installed;

	uint32_t refcnt;      /* routes/ECMP members referencing this host */
	bool fdb_seen;
	uint32_t fdb_gport;
	uint64_t last_update_ns;
	uint64_t last_fdb_update_ns;
	uint64_t last_error_ns;
	int last_error;
};

struct hsl_route_entry {
	bool used;
	uint16_t vrf_id;
	uint32_t prefix;     /* network byte order */
	uint8_t prefix_len;
	uint8_t type;
	uint8_t state;
	uint8_t flags;

	uint32_t nh_ip;      /* network byte order; gateway */
	uint32_t nexthop_id;
	struct hsl_host_entry *host;

	bool installed;
	uint32_t refcnt;
	uint64_t last_update_ns;
	uint64_t updates;
	uint64_t last_error_ns;
	int last_error;
};

struct hsl_fdb_entry {
	bool used;
	uint16_t vlan;
	uint8_t mac[6];
	uint32_t gport;
	uint32_t updates;
	uint64_t last_update_ns;
};

struct hsl_route_stats {
	uint32_t hosts;
	uint32_t host_routes;
	uint32_t routes;
	uint32_t fdb_entries;
	uint64_t host_adds;
	uint64_t host_updates;
	uint64_t host_dels;
	uint64_t route_adds;
	uint64_t route_updates;
	uint64_t route_dels;
	uint64_t host_route_adds;
	uint64_t host_route_updates;
	uint64_t fdb_updates;
	uint64_t errors;
};

/* Lifecycle. */
void hsl_route_init(void);
void hsl_route_fini(void);
int hsl_route_clear(void);

/* HOST. */
int hsl_host_add(const struct hsl_host_key *key, const uint8_t *mac,
		 uint8_t source, uint8_t flags);
int hsl_host_update(const struct hsl_host_key *key, const uint8_t *mac,
		    uint8_t flags);
int hsl_host_del(const struct hsl_host_key *key);
int hsl_host_flush_ifp(uint16_t vrf_id, uint16_t vlan, uint32_t ifindex);
struct hsl_host_entry *hsl_host_find(uint16_t vrf_id, uint32_t ip);
void hsl_host_walk(void (*cb)(const struct hsl_host_entry *e, void *arg),
		   void *arg);

/* SVI lifecycle. */
int hsl_route_svi_ready(uint16_t vlan, uint32_t gport, uint16_t l3if);
int hsl_route_svi_down(uint16_t vlan);

/* ROUTE. */
int hsl_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		  uint32_t nh_ip, uint8_t type, uint8_t flags);
int hsl_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		     uint32_t nh_ip, uint8_t type, uint8_t flags);
int hsl_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len);
struct hsl_route_entry *hsl_route_find(uint16_t vrf_id, uint32_t prefix,
				       uint8_t len);
void hsl_route_walk(void (*cb)(const struct hsl_route_entry *e, void *arg),
		    void *arg);

/* Host route sync (called by HOST add/update/del). */
int hsl_route_host_sync(struct hsl_host_entry *host);
int hsl_route_host_remove(struct hsl_host_entry *host);
void hsl_route_host_ready(struct hsl_host_entry *host);
void hsl_route_host_update(struct hsl_host_entry *host);
void hsl_route_host_down(struct hsl_host_entry *host);

/* Bulk helpers for CLI/scale tests. */
int hsl_route_bulk_add(uint16_t vrf_id, uint32_t base_prefix, uint8_t len,
		       uint32_t count, uint32_t nh_ip);
int hsl_route_bulk_update(uint16_t vrf_id, uint32_t nh_ip);

/* FDB observation. */
int hsl_fdb_update(uint16_t vlan, const uint8_t *mac, uint32_t gport,
		   bool refresh_hosts);
int hsl_fdb_del(uint16_t vlan, const uint8_t *mac);
struct hsl_fdb_entry *hsl_fdb_find(uint16_t vlan, const uint8_t *mac);
void hsl_fdb_walk(void (*cb)(const struct hsl_fdb_entry *e, void *arg),
		  void *arg);

/* Stats / display helpers. */
const struct hsl_route_stats *hsl_route_get_stats(void);
const char *hsl_host_state_str(uint8_t state);
const char *hsl_route_state_str(uint8_t state);
const char *hsl_route_type_str(uint8_t type);
void hsl_ipv4_str(uint32_t ip, char *buf, size_t len);
void hsl_mac_str(const uint8_t *mac, char *buf, size_t len);

#endif /* HSL_ROUTE_H */
