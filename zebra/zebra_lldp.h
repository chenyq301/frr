// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra -> lldpd interface/switchport information.
 */

#ifndef _ZEBRA_LLDP_H
#define _ZEBRA_LLDP_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct stream;
struct zserv;
struct zmsghdr;
struct zebra_vrf;

void zebra_lldp_init(void);
void zebra_lldp_fini(void);
void zread_lldp_register(struct zserv *client, struct zmsghdr *hdr,
			 struct stream *msg, struct zebra_vrf *zvrf);
void zebra_lldp_port_update(struct interface *ifp);
void zebra_lldp_port_delete(struct interface *ifp);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_LLDP_H */
