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

struct lacpd_global {
	uint16_t system_priority;
	bool system_id_set;
	uint8_t system_id[6];
};

struct lacpd_port {
	struct lacpd_port *next;
	char name[IFNAMSIZ];
	char aggregator[IFNAMSIZ];

	bool active;
	bool fast;
	uint16_t port_priority;
	uint16_t port_id;
	uint16_t key;

	uint32_t ifindex;
	uint8_t hw_addr[6];
	bool carrier_up;

	int fd;
	struct event *read_event;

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
void lacpd_port_set_aggregator(struct lacpd_port *port, const char *aggregator);
void lacpd_port_set_mode(struct lacpd_port *port, bool active, bool fast);
void lacpd_port_show_config(struct vty *vty, const struct lacpd_port *port);

/* Group database. */
struct lacp_group *lacpd_group_find(const char *name);
struct lacp_group *lacpd_group_get(const char *name);
void lacpd_group_put(struct lacp_group *group);
void lacpd_update_system(void);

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
