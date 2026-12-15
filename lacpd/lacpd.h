// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * lacpd - IEEE 802.1AX Link Aggregation Control Protocol daemon.
 */

#ifndef _FRR_LACPD_H
#define _FRR_LACPD_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#include "lacp_proto.h"

#ifdef __cplusplus
extern "C" {
#endif

struct event_loop;
struct zclient;
struct interface;
struct vty;
struct json_object;
struct zserv;
struct zmsghdr;
struct zebra_vrf;
struct stream;

enum lacpd_lag_mode {
	LACPD_LAG_STATIC = 0,
	LACPD_LAG_ACTIVE,
	LACPD_LAG_PASSIVE,
};

struct lacpd_global {
	uint16_t system_priority;
	bool system_id_set;
	uint8_t system_id[6];
};

struct lacpd_port {
	struct lacpd_port *next;
	char name[IFNAMSIZ];
	char aggregator[IFNAMSIZ];
	uint16_t group_id;
	enum lacpd_lag_mode mode;

	bool active;
	bool fast;
	bool protocol_lacp;
	bool rejected;
	char reject_reason[128];
	uint16_t port_priority;
	uint16_t port_id;
	uint16_t key;

	uint32_t ifindex;
	uint8_t hw_addr[6];
	bool carrier_up;

	/* LACP 协议报文经 HSL 直连通道（lacpd <-> HSL Unix socket）收发，
	 * 成员口不再保留 per-port AF_PACKET socket。 */
	struct lacp_group *group;
};

extern struct event_loop *master;
extern struct zclient *lacpd_zclient;
extern struct lacpd_global lacpd_global;
extern bool lacpd_debug;
extern struct lacp_group *lacpd_groups;

/* Port database. */
struct lacpd_port *lacpd_port_find(const char *name);
struct lacpd_port *lacpd_port_get(const char *name);
void lacpd_port_delete(struct lacpd_port *port);
void lacpd_port_apply(struct lacpd_port *port);
bool lacpd_port_join(struct lacpd_port *port, uint16_t group_id,
		     enum lacpd_lag_mode mode);
void lacpd_port_leave(struct lacpd_port *port);
void lacpd_port_reject(struct lacpd_port *port, const char *reason);
void lacpd_port_show_config(struct vty *vty, const struct lacpd_port *port);
void lacpd_port_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len);

/* Group database. */
struct lacp_group *lacpd_group_find(const char *name);
struct lacp_group *lacpd_group_get(const char *name,
				   enum lacpd_lag_mode mode);
void lacpd_group_put(struct lacp_group *group);
void lacpd_update_system(void);

/* Privilege helpers for dataplane commands. */
void lacpd_caps_raise(void);
void lacpd_caps_lower(void);

/* Linux bonding dataplane (static mode). */
int lacpd_bond_create(const char *name);
int lacpd_bond_destroy(const char *name);
int lacpd_bond_enslave(const char *name, const char *member);
int lacpd_bond_release(const char *member);
int lacpd_bond_member_up(const char *member);
int lacpd_bond_set_up(const char *name, bool up);

/* Zebra sync. */
void lacpd_zebra_init(void);
void lacpd_zebra_stop(void);
void lacpd_sync_group(struct lacp_group *group);
void lacpd_sync_all(void);
void lacpd_zebra_connected(struct zclient *zc);

/* Show helpers. */
const char *lacpd_state_str(uint8_t state);
void lacpd_show_group(struct vty *vty, struct lacp_group *group, bool stats,
		      struct json_object *json);

/* CLI. */
void lacpd_vty_init(void);
int lacpd_config_write(struct vty *vty);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_LACPD_H */
