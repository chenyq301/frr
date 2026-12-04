// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IEEE 802.1AX / 802.3ad Link Aggregation Control Protocol.
 *
 * The state machine is a clean-room port of the well known OVS
 * lib/lacp.c implementation.  It deliberately contains no socket or CLI
 * code so that it can be unit tested and reused by the lacpd daemon.
 */

#ifndef _FRR_LACP_PROTO_H
#define _FRR_LACP_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Slow protocol ethertype and LACP subtype. */
#define LACP_ETH_TYPE 0x8809
#define LACP_SUBTYPE 0x01
#define LACP_VERSION 0x01

/* State bits in the actor/partner state field. */
#define LACP_STATE_ACT 0x01  /* Activity */
#define LACP_STATE_TIME 0x02 /* Timeout */
#define LACP_STATE_AGG 0x04  /* Aggregation */
#define LACP_STATE_SYNC 0x08 /* Synchronization */
#define LACP_STATE_COL 0x10  /* Collecting */
#define LACP_STATE_DIST 0x20 /* Distributing */
#define LACP_STATE_DEF 0x40  /* Defaulted */
#define LACP_STATE_EXP 0x80  /* Expired */

#define LACP_FAST_TIME_TX 1000  /* milliseconds */
#define LACP_SLOW_TIME_TX 30000 /* milliseconds */
#define LACP_RX_MULTIPLIER 3

#define LACP_INFO_LEN 15
#define LACP_PDU_LEN 110
#define LACP_ETH_HDR_LEN 14
#define LACP_FRAME_LEN (LACP_ETH_HDR_LEN + LACP_PDU_LEN)

/* The LACP destination MAC address (nearest non-TPMR bridge). */
extern const uint8_t lacp_multicast_addr[6];

struct lacp_info {
	uint16_t sys_priority;
	uint8_t sys_id[6];
	uint16_t key;
	uint16_t port_priority;
	uint16_t port_id;
	uint8_t state;
} __attribute__((packed));

struct lacp_pdu {
	uint8_t subtype;
	uint8_t version;

	uint8_t actor_type;
	uint8_t actor_len;
	struct lacp_info actor;
	uint8_t z1[3];

	uint8_t partner_type;
	uint8_t partner_len;
	struct lacp_info partner;
	uint8_t z2[3];

	uint8_t collector_type;
	uint8_t collector_len;
	uint16_t collector_delay;
	uint8_t z3[64];
} __attribute__((packed));

enum lacp_member_status {
	LACP_MEMBER_CURRENT,   /* Partner information is up to date. */
	LACP_MEMBER_EXPIRED,   /* Partner information is out of date. */
	LACP_MEMBER_DEFAULTED, /* No partner information. */
};

struct lacp_group;
struct lacp_member;

/* Callback used by lacp_group_tick() to transmit a composed PDU. */
typedef void (*lacp_send_cb)(void *member_aux, const void *pdu, size_t len);

struct lacp_member {
	struct lacp_member *next;
	struct lacp_group *group;
	void *aux; /* daemon private pointer (struct lacpd_port) */

	char name[IFNAMSIZ];
	uint16_t port_id;
	uint16_t port_priority;
	uint16_t key;

	enum lacp_member_status status;
	bool attached;
	bool carrier_up;

	struct lacp_info partner;
	struct lacp_info ntt_actor;

	uint64_t tx_deadline; /* monotonic milliseconds, 0 = not scheduled */
	uint64_t rx_deadline;

	/* RFC 4837 / dot3ad counters. */
	uint32_t rx_pdus;
	uint32_t rx_bad_pdus;
	uint32_t tx_pdus;
	uint32_t link_expired;
	uint32_t link_defaulted;
	uint32_t carrier_changed;
};

struct lacp_group {
	struct lacp_group *next;
	char name[IFNAMSIZ];
	uint8_t sys_id[6];
	uint16_t sys_priority;
	bool active;
	bool fast;
	bool static_mode;
	bool negotiated;
	bool up;
	bool dirty;
	bool changed;
	bool zebra_present;
	void *aux; /* daemon private aggregator data */

	struct lacp_member *members;
	struct lacp_member *key_member;
};

/* Group lifecycle. */
struct lacp_group *lacp_group_new(const char *name, const uint8_t sys_id[6],
				  uint16_t sys_priority, bool active, bool fast,
				  bool static_mode);
void lacp_group_free(struct lacp_group *group);
void lacp_group_set_system(struct lacp_group *group,
			   const uint8_t sys_id[6], uint16_t sys_priority);
void lacp_group_set_mode(struct lacp_group *group, bool active, bool fast);

/* Member lifecycle. */
struct lacp_member *lacp_member_add(struct lacp_group *group, void *aux,
				    const char *name, uint16_t port_id,
				    uint16_t port_priority, uint16_t key,
				    bool carrier_up);
void lacp_member_del(struct lacp_group *group, const void *aux);
struct lacp_member *lacp_member_lookup(struct lacp_group *group,
				       const void *aux);
void lacp_member_set_params(struct lacp_member *member, uint16_t port_id,
			    uint16_t port_priority, uint16_t key);
void lacp_member_carrier_changed(struct lacp_member *member, bool carrier_up);

/* Protocol input.  Returns true if the member may now pass traffic. */
bool lacp_member_rx(struct lacp_member *member, const struct lacp_pdu *pdu,
		    uint64_t now_ms);

/* Periodic processing.  Calls send_cb for every PDU that must be sent. */
void lacp_group_tick(struct lacp_group *group, uint64_t now_ms,
		     lacp_send_cb send_cb, void *arg);
/* State queries. */
bool lacp_member_may_enable(const struct lacp_member *member);
bool lacp_member_is_current(const struct lacp_member *member);
const char *lacp_status_str(enum lacp_member_status status);
void lacp_state_str(uint8_t state, char *buf, size_t len);
void lacp_member_get_actor_info(const struct lacp_member *member,
				struct lacp_info *actor);
const char *lacp_may_tx_reason(const struct lacp_member *member);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_LACP_PROTO_H */
