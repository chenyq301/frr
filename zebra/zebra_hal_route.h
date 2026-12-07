// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra HAL route/host adapter and test CLI.
 *
 * The production path will call these helpers from zebra RIB/neighbor
 * events.  The CLI below is intentionally provided for host-mock and
 * scale testing: it exercises the same hsl_route object layer.
 */

#ifndef _ZEBRA_HAL_ROUTE_H
#define _ZEBRA_HAL_ROUTE_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>

struct route_node;
struct route_entry;
struct interface;
struct ipaddr;
struct ethaddr;

void zebra_hal_route_init(void);
void zebra_hal_route_fini(void);

/* zebra_arp / zebra_neigh -> HSL HOST adapter. */
int zebra_hal_host_add(struct interface *ifp, const struct ipaddr *ip,
		       const struct ethaddr *mac, bool is_static);
int zebra_hal_host_del(struct interface *ifp, const struct ipaddr *ip);
int zebra_hal_host_del_all(struct interface *ifp);

/*
 * RIB hooks (reserved).  They can be called from rib_install_kernel() /
 * rib_uninstall_kernel() once the zebra RIB integration is enabled.
 */
void zebra_hal_route_install(struct route_node *rn, struct route_entry *re,
			     struct route_entry *old);
void zebra_hal_route_uninstall(struct route_node *rn,
			       struct route_entry *re);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_HAL_ROUTE_H */
