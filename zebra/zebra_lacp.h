// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra LACP aggregation state.
 *
 * lacpd owns the protocol and sends us the negotiated state through ZAPI.
 * Zebra keeps the aggregation/member bookkeeping and programs the forwarding
 * plane through the switch HAL.
 */

#ifndef _ZEBRA_LACP_H
#define _ZEBRA_LACP_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct vty;
struct zserv;
struct zmsghdr;
struct zebra_vrf;

#define ZEBRA_LACP_MAX_MEMBERS 64

struct zebra_lacp_member {
	struct zebra_lacp_member *next;
	char name[IFNAMSIZ];
	uint32_t ifindex;
	bool enabled;
	bool enslaved;
	bool seen;
	uint8_t status;
	uint8_t actor_state;
	uint8_t partner_state;
	uint16_t local_key;
	uint16_t remote_key;
	uint8_t local_sysid[6];
	uint8_t remote_sysid[6];
};

struct zebra_lacp_group {
	struct zebra_lacp_group *next;
	char name[IFNAMSIZ];
	uint8_t mode; /* 0=static, 1=LACP active, 2=LACP passive */
	bool created;
	bool up;
	struct zebra_lacp_member *members;
};

struct zebra_lacp_member_msg {
	char name[IFNAMSIZ];
	uint32_t ifindex;
	bool enabled;
	uint8_t status;
	uint8_t actor_state;
	uint8_t partner_state;
	uint16_t local_key;
	uint16_t remote_key;
	uint8_t local_sysid[6];
	uint8_t remote_sysid[6];
};

struct zebra_lacp_msg {
	char group[IFNAMSIZ];
	uint8_t op;
	uint8_t mode; /* 0=static, 1=LACP active, 2=LACP passive */
	uint16_t member_count;
	struct zebra_lacp_member_msg members[ZEBRA_LACP_MAX_MEMBERS];
};

void zebra_lacp_init(void);
void zebra_lacp_fini(void);
int zebra_lacp_decode(struct stream *s, struct zebra_lacp_msg *msg);
void zebra_lacp_apply(const struct zebra_lacp_msg *msg);
void zread_lacp_update(struct zserv *client, struct zmsghdr *hdr,
		       struct stream *msg, struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_LACP_H */
