/* -*- mode: c; c-file-style: "openbsd" -*- */
/*
 * FRR LLDP daemon core definitions.
 *
 * Portions derived from lldpd 1.0.13 (ISC):
 *   Copyright (c) 2008 Vincent Bernat <bernat@luffy.cx>
 *
 * New FRR integration code:
 *   SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef _FRR_LLDPD_H
#define _FRR_LLDPD_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/if_ether.h>
#include <net/ethernet.h>

#define ENABLE_DOT1 1
#define ENABLE_DOT3 1

#include "lldp_const.h"
#include "lldp_tlv.h"

#include "memory.h"
#include "log.h"

struct vty;

#ifndef ETHER_ADDR_LEN
#define ETHER_ADDR_LEN 6
#endif
#ifndef ETHERTYPE_LLDP
#define ETHERTYPE_LLDP 0x88cc
#endif
#ifndef ETHERTYPE_VLAN
#define ETHERTYPE_VLAN 0x8100
#endif
#ifndef IFNAMSIZ
#define IFNAMSIZ 16
#endif

#define LLDPD_TX_INTERVAL 30
#define LLDPD_TX_HOLD 4
#define LLDPD_TTL (LLDPD_TX_INTERVAL * LLDPD_TX_HOLD)
#define LLDPD_MAX_NEIGHBORS 64
#define LLDPD_FAST_INIT 4
#define LLDPD_FAST_TX_INTERVAL 1

/* Optional TLV selection bits. */
#define LLDP_TLV_BIT_MGMT_ADDR (1u << 0)
#define LLDP_TLV_BIT_PORT_DESCR (1u << 1)
#define LLDP_TLV_BIT_SYS_CAP (1u << 2)
#define LLDP_TLV_BIT_SYS_DESCR (1u << 3)
#define LLDP_TLV_BIT_SYS_NAME (1u << 4)
#define LLDP_TLV_BIT_DOT1_PVID (1u << 5)
#define LLDP_TLV_BIT_DOT3_MACPHY (1u << 6)
#define LLDP_TLV_BIT_DOT3_MFS (1u << 7)
#define LLDP_TLV_BIT_ALL 0x000000ffu

#ifdef ENABLE_DOT1
struct lldpd_ppvid {
	TAILQ_ENTRY(lldpd_ppvid) p_entries;
	u_int8_t p_cap_status;
	u_int16_t p_ppvid;
};

struct lldpd_vlan {
	TAILQ_ENTRY(lldpd_vlan) v_entries;
	char *v_name;
	u_int16_t v_vid;
};

struct lldpd_pi {
	TAILQ_ENTRY(lldpd_pi) p_entries;
	char *p_pi;
	int p_pi_len;
};
#endif

#ifdef ENABLE_DOT3
struct lldpd_dot3_macphy {
	u_int8_t autoneg_support;
	u_int8_t autoneg_enabled;
	u_int16_t autoneg_advertised;
	u_int16_t mau_type;
};

struct lldpd_dot3_power {
	u_int8_t devicetype;
	u_int8_t supported;
	u_int8_t enabled;
	u_int8_t paircontrol;
	u_int8_t pairs;
	u_int8_t class;
	u_int8_t powertype;
	u_int8_t source;
	u_int8_t priority;
	u_int16_t requested;
	u_int16_t allocated;

	u_int8_t pd_4pid;
	u_int16_t requested_a;
	u_int16_t requested_b;
	u_int16_t allocated_a;
	u_int16_t allocated_b;
	u_int16_t pse_status;
	u_int8_t pd_status;
	u_int8_t pse_pairs_ext;
	u_int8_t class_a;
	u_int8_t class_b;
	u_int8_t class_ext;
	u_int8_t type_ext;
	u_int8_t pd_load;
	u_int16_t pse_max;
};
#endif

enum {
	LLDPD_AF_UNSPEC = 0,
	LLDPD_AF_IPV4,
	LLDPD_AF_IPV6,
	LLDPD_AF_LAST
};

#define LLDPD_MGMT_MAXADDRSIZE 16
union lldpd_address {
	struct in_addr inet;
	struct in6_addr inet6;
	u_int8_t octets[LLDPD_MGMT_MAXADDRSIZE];
};

struct lldpd_mgmt {
	TAILQ_ENTRY(lldpd_mgmt) m_entries;
	int m_family;
	union lldpd_address m_addr;
	size_t m_addrsize;
	u_int32_t m_iface;
};

struct lldpd_chassis {
	TAILQ_ENTRY(lldpd_chassis) c_entries;
	u_int16_t c_refcount;
	u_int16_t c_index;
	u_int8_t c_protocol;
	u_int8_t c_id_subtype;
	char *c_id;
	int c_id_len;
	char *c_name;
	char *c_descr;
	u_int16_t c_cap_available;
	u_int16_t c_cap_enabled;
	u_int16_t c_ttl;
	TAILQ_HEAD(, lldpd_mgmt) c_mgmt;
};

struct lldpd_frame {
	int size;
	unsigned char frame[1];
};

struct lldpd_port {
	TAILQ_ENTRY(lldpd_port) p_entries;
	struct lldpd_chassis *p_chassis;
	time_t p_lastchange;
	time_t p_lastupdate;
	time_t p_lastremove;
	struct lldpd_frame *p_lastframe;
	u_int8_t p_protocol;
	u_int8_t p_hidden_in:1;
	u_int8_t p_hidden_out:1;
	u_int8_t p_disable_rx:1;
	u_int8_t p_disable_tx:1;

	u_int8_t p_id_subtype;
	char *p_id;
	int p_id_len;
	char *p_descr;
	int p_descr_force;
	u_int16_t p_mfs;
	u_int16_t p_ttl;
	int p_vlan_tx_tag;
	int p_vlan_tx_enabled;
	u_int32_t p_tlv_mask;

#ifdef ENABLE_DOT3
	u_int32_t p_aggregid;
	struct lldpd_dot3_macphy p_macphy;
	struct lldpd_dot3_power p_power;
#endif

#ifdef ENABLE_DOT1
	u_int16_t p_pvid;
	TAILQ_HEAD(, lldpd_vlan) p_vlans;
	TAILQ_HEAD(, lldpd_ppvid) p_ppvids;
	TAILQ_HEAD(, lldpd_pi) p_pids;
#endif
};

enum lldpd_tx_state {
	LLDP_TX_DISABLED = 0,
	LLDP_TX_REINIT,
	LLDP_TX_FAST,
	LLDP_TX_ACTIVE,
};

struct lldpd_hardware {
	TAILQ_ENTRY(lldpd_hardware) h_entries;
	struct lldpd *h_cfg;
	void *h_recv;
	int h_sendfd;
	int h_mangle;
	void *h_data;
	void *h_timer;

	int h_mtu;
	int h_flags;
	int h_ifindex;
	char h_ifname[IFNAMSIZ];
	u_int8_t h_lladdr[ETHER_ADDR_LEN];

	u_int64_t h_tx_cnt;
	u_int64_t h_rx_cnt;
	u_int64_t h_rx_discarded_cnt;
	u_int64_t h_rx_unrecognized_cnt;
	u_int64_t h_ageout_cnt;
	u_int64_t h_insert_cnt;
	u_int64_t h_delete_cnt;
	u_int64_t h_drop_cnt;

	void *h_lport_previous;
	ssize_t h_lport_previous_len;
	u_int8_t h_lchassis_previous_id_subtype;
	char *h_lchassis_previous_id;
	int h_lchassis_previous_id_len;
	u_int8_t h_lport_previous_id_subtype;
	char *h_lport_previous_id;
	int h_lport_previous_id_len;

	struct lldpd_port h_lport;
	TAILQ_HEAD(, lldpd_port) h_rports;

	/* FRR runtime state. */
	int fd;
	int rx_event_valid;
	struct event *rx_event;
	struct event *tx_event;
	enum lldpd_tx_state tx_state;
	uint32_t fast_count;
	bool tx_enabled;
	bool rx_enabled;
	bool configured;
	bool up;
	uint32_t tlv_disabled;
	uint32_t speed;
	uint8_t duplex;
	uint8_t autoneg;
};

struct lldpd_config {
	int c_paused;
	int c_tx_interval; /* seconds */
	int c_ttl;
	int c_max_neighbors;
	int c_tx_hold;
	int c_cap_advertise;
	int c_mgmt_advertise;
	int c_receiveonly;
	int c_lldp_agent_type;
	int c_bond_slave_src_mac_type;
	char *c_mgmt_pattern;
	char *c_cid_pattern;
	char *c_cid_string;
	char *c_iface_pattern;
	char *c_perm_ifaces;
	char *c_hostname;
	char *c_platform;
	char *c_description;
};

struct lldpd {
	struct lldpd_config g_config;
	struct lldpd_chassis *g_local;
	TAILQ_HEAD(, lldpd_hardware) g_hardware;
	uint32_t g_lastrid;
};

/* lldp_structs.c */
void lldpd_chassis_mgmt_cleanup(struct lldpd_chassis *);
void lldpd_chassis_cleanup(struct lldpd_chassis *, int);
void lldpd_remote_cleanup(struct lldpd_hardware *,
			  void (*)(struct lldpd_hardware *,
				   struct lldpd_port *),
			  int);
void lldpd_port_cleanup(struct lldpd_port *, int);
#ifdef ENABLE_DOT1
void lldpd_ppvid_cleanup(struct lldpd_port *);
void lldpd_vlan_cleanup(struct lldpd_port *);
void lldpd_pi_cleanup(struct lldpd_port *);
#endif

/* lldp_proto.c */
int lldp_send(struct lldpd *, struct lldpd_hardware *);
int lldp_send_shutdown(struct lldpd *, struct lldpd_hardware *);
int lldp_decode(struct lldpd *, char *, int, struct lldpd_hardware *,
		struct lldpd_chassis **, struct lldpd_port **);

/* lldpd.c */
struct zebra_privs_t;
struct lldpd_hardware *lldpd_hardware_find(const char *ifname);
struct lldpd_hardware *lldpd_hardware_get(const char *ifname, int ifindex);
void lldpd_hardware_delete(struct lldpd_hardware *);
void lldpd_hardware_cleanup(struct lldpd *, struct lldpd_hardware *);
struct lldpd_mgmt *lldpd_alloc_mgmt(int family, void *addr, size_t addrsize,
				    u_int32_t iface);
void lldpd_recv(struct lldpd *, struct lldpd_hardware *, char *, size_t);
void lldpd_start(void);
void lldpd_stop(void);
void lldpd_apply_config(void);
void lldpd_apply_timers(void);
void lldpd_apply_tlv_mask(void);
void lldpd_rebuild_chassis(void);
void lldpd_port_update(struct lldpd_hardware *);
void lldpd_tx_schedule(struct lldpd_hardware *);
void lldpd_tx_cancel(struct lldpd_hardware *);
void lldpd_hardware_start(struct lldpd_hardware *);
void lldpd_hardware_stop(struct lldpd_hardware *);
void lldpd_neighbor_age(void);
void lldpd_neighbor_flush(struct lldpd_hardware *hw);
bool lldpd_if_eligible(const char *ifname);

/* lldpd_netdev.c */
int lldpd_netdev_open(struct lldpd_hardware *);
void lldpd_netdev_close(struct lldpd_hardware *);
int interfaces_send_helper(struct lldpd *, struct lldpd_hardware *, char *,
			   size_t);
void lldpd_netdev_set_macphy(struct lldpd_hardware *);
void lldpd_netdev_update_lladdr(struct lldpd_hardware *);

/* lldpd_zebra.c */
void lldpd_zebra_init(void);
void lldpd_zebra_stop(void);

/* lldpd_chan.c：LLDPDU 的 HSL 直连通道（与 LACP 通道同构，不走 zebra/ZAPI） */
void lldpd_chan_init(void);
void lldpd_chan_fini(void);
void lldpd_chan_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len);
int lldpd_chan_tx(uint32_t ifindex, const void *data, size_t len);
void lldpd_chan_show(struct vty *vty);

/* lldpd_vty.c */
void lldpd_vty_init(void);
int lldpd_config_write(struct vty *vty);

DECLARE_MTYPE(LLDP_CHASSIS);
DECLARE_MTYPE(LLDP_MGMT);
DECLARE_MTYPE(LLDP_HARDWARE);
DECLARE_MTYPE(LLDP_PORT_DATA);
DECLARE_MTYPE(LLDP_CFG_STR);

/* Global runtime, defined in lldpd.c. */
extern struct lldpd *lldpd;
extern bool lldpd_broker_active;
extern struct event_loop *lldpd_master;
extern bool lldpd_debug_packets;
extern bool lldpd_debug_events;
extern bool lldpd_debug_tlv;

/* FRR integration configuration (not in lldpd core). */
struct lldpd_global_cfg {
	bool enabled;
	uint32_t tx_interval;
	uint32_t holdtime;
	uint32_t reinit;
	uint32_t tlv_mask;
	char *system_name;
	char *system_descr;
	char *chassis_mac;
	char *mgmt_ifname;
	bool mgmt_configured;
	char mgmt_addr[16];
	uint8_t mgmt_addr_len;
};

extern struct lldpd_global_cfg lldpd_global_cfg;
extern struct zebra_privs_t lldpd_privs;

/* Logging shims for the lldpd-derived code. */
#define log_debug(cat, fmt, ...) zlog_debug("[%s] " fmt, cat, ##__VA_ARGS__)
#define log_info(cat, fmt, ...) zlog_info("[%s] " fmt, cat, ##__VA_ARGS__)
#define log_warn(cat, fmt, ...) zlog_warn("[%s] " fmt, cat, ##__VA_ARGS__)
#define log_warnx(cat, fmt, ...) zlog_warn("[%s] " fmt, cat, ##__VA_ARGS__)

#endif /* _FRR_LLDPD_H */
