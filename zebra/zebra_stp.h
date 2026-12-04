// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra STP/RSTP/MSTP state cache and HAL expansion.
 */

#ifndef _ZEBRA_STP_H
#define _ZEBRA_STP_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct zserv;
struct zmsghdr;
struct zebra_vrf;

#define ZEBRA_STP_MAX_MSTID 64
#define ZEBRA_STP_VLAN_BYTES ((4094 + 8) / 8)

void zebra_stp_init(void);
void zebra_stp_fini(void);
void zread_stp_vlan_map(struct zserv *client, struct zmsghdr *hdr,
			struct stream *msg, struct zebra_vrf *zvrf);
void zread_stp_state(struct zserv *client, struct zmsghdr *hdr,
		     struct stream *msg, struct zebra_vrf *zvrf);
void zread_stp_fdb_flush(struct zserv *client, struct zmsghdr *hdr,
			 struct stream *msg, struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_STP_H */
