// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP table, proxy ARP, gratuitous ARP and ACD.
 */

#ifndef _ZEBRA_ARP_H
#define _ZEBRA_ARP_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#include "lib/ipaddr.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct vty;
struct json_object;
struct stream;

void zebra_arp_init(void);
void zebra_arp_terminate(void);

/* Called by zebra_neigh.c for kernel neighbor changes. */
void zebra_arp_neigh_add(struct interface *ifp, struct ipaddr *ip,
			 struct ethaddr *mac, uint16_t ndm_state);
void zebra_arp_neigh_del(struct interface *ifp, struct ipaddr *ip);
void zebra_arp_neigh_del_all(struct interface *ifp);
void zebra_arp_rx_frame(struct interface *ifp, const uint8_t *frame,
			size_t len);

/* CLI / dataplane helpers. */
int zebra_arp_static_add(struct interface *ifp, struct in_addr ip,
			 struct ethaddr *mac, bool add);
int zebra_arp_proxy_set(struct interface *ifp, bool enable);
int zebra_arp_send_gratuitous(struct interface *ifp, struct in_addr ip);
int zebra_arp_acd_start(struct interface *ifp, struct in_addr ip);
void zebra_arp_acd_stop(struct interface *ifp);
void zebra_arp_show(struct vty *vty, const char *ifname, bool use_json);
void zebra_arp_show_acd(struct vty *vty, bool use_json);
void zebra_arp_config_write(struct vty *vty);

void zebra_arp_vty_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ARP_H */
