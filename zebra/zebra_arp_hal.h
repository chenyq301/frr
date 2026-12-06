// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP HAL interface.
 *
 * Static neighbor programming intentionally keeps the Linux "ip neigh"
 * system() backend, but the ARP logic calls this HAL instead of invoking
 * system() directly.
 */

#ifndef _ZEBRA_ARP_HAL_H
#define _ZEBRA_ARP_HAL_H

#ifdef __cplusplus
extern "C" {
#endif

int zebra_arp_hal_neigh_add(const char *ifname, const char *ip,
			    const char *mac);
int zebra_arp_hal_neigh_del(const char *ifname, const char *ip);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ARP_HAL_H */
