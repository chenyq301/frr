// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR mstpd integration.
 *
 * The IEEE 802.1D/Q state machine is ported from the mstpd project
 * (GPL-2.0-or-later).  This header contains only the FRR-facing adapter.
 */

#ifndef _FRR_MSTPD_H
#define _FRR_MSTPD_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#include "mstp.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MSTPD_MAX_VLAN 4094
#define MSTPD_VLAN_BYTES ((MSTPD_MAX_VLAN + 8) / 8)

struct event_loop;
struct zclient;
struct vty;
struct json_object;
struct interface;

struct mstpd_msti {
	bool used;
	uint16_t mstid;
	uint8_t priority; /* 0..15, i.e. 802.1Q priority / 4096 */
	uint8_t vlan_map[MSTPD_VLAN_BYTES];
};

struct mstpd_global {
	bool enabled;
	protocol_version_t mode;
	uint16_t priority; /* 0..61440 */
	uint8_t hello_time;
	uint8_t max_age;
	uint8_t forward_delay;
	uint8_t max_hops;
	uint8_t tx_hold_count;
	char region_name[CONFIGURATION_NAME_LEN + 1];
	uint16_t revision;
	bool region_name_set;
	bool revision_set;
	struct mstpd_msti msti[MAX_STANDARD_MSTIS + 1];
};

struct mstpd_port_cfg {
	struct mstpd_port_cfg *next;
	char name[IFNAMSIZ];
	bool configured;

	bool edge_port;
	bool bpdu_guard;
	bool bpdu_filter;
	bool root_guard;
	bool network_port;
	bool dont_tx;
	admin_p2p_t p2p;
	uint16_t port_priority; /* 0..240 */
	uint32_t path_cost;

	/* runtime */
	uint32_t ifindex;
	uint8_t mac[6];
	bool up;
	int speed;
	int duplex;
	port_t *prt;
	bool last_valid[MAX_STANDARD_MSTIS + 1];
	uint8_t last_state[MAX_STANDARD_MSTIS + 1];
	uint8_t last_role[MAX_STANDARD_MSTIS + 1];
};

extern struct event_loop *master;
extern struct zclient *mstpd_zclient;
extern struct mstpd_global mstpd_global;
extern bridge_t *mstpd_bridge;
extern struct mstpd_port_cfg *mstpd_ports;
extern bool mstpd_debug;
extern int log_level;
extern bool mstpd_force_sync;

/* Port database. */
struct mstpd_port_cfg *mstpd_port_find(const char *name);
struct mstpd_port_cfg *mstpd_port_get(const char *name);
void mstpd_port_delete(struct mstpd_port_cfg *port);

/* Core configuration. */
void mstpd_core_reset(void);
void mstpd_apply_config(void);
void mstpd_apply_bridge_config(void);
void mstpd_port_apply(struct mstpd_port_cfg *port);
void mstpd_port_refresh(struct mstpd_port_cfg *port);
void mstpd_core_start(void);
void mstpd_packet_fini(void);
extern struct zebra_privs_t mstpd_privs;

void mstpd_vlan_map_set(struct mstpd_msti *msti, uint16_t vlan);
void mstpd_vlan_map_clear(struct mstpd_msti *msti, uint16_t vlan);
bool mstpd_vlan_map_test(const struct mstpd_msti *msti, uint16_t vlan);
uint16_t mstpd_vlan_to_mstid(uint16_t vlan);

/* ZAPI. */
void mstpd_zebra_init(void);
void mstpd_zebra_stop(void);
void mstpd_zebra_connected(struct zclient *zclient);
void mstpd_sync_vlan_map(void);
void mstpd_sync_port_state(struct mstpd_port_cfg *port);
void mstpd_send_fdb_flush(struct mstpd_port_cfg *port, uint16_t mstid);

/* BPDU / HAL. */
extern bool mstpd_broker_active;
void mstpd_packet_init(void);
void mstpd_packet_fini(void);
void mstpd_bpdu_rx(uint32_t ifindex, const uint8_t *data, size_t len);

/* CLI. */
void mstpd_vty_init(void);
int mstpd_config_write(struct vty *vty);

/* Show helpers. */
const char *mstpd_state_str(int state);
const char *mstpd_role_str(port_role_t role);
void mstpd_show_port(struct vty *vty, struct mstpd_port_cfg *port,
		     bool detail, struct json_object *json);
void mstpd_show_bridge(struct vty *vty, struct json_object *json);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_MSTPD_H */
