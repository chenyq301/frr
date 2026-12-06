// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ACL HAL interface.
 */

#ifndef _ZEBRA_SWITCH_ACL_HAL_H
#define _ZEBRA_SWITCH_ACL_HAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int zebra_acl_hal_clsact(const char *ifname);
int zebra_acl_hal_chain_clear(const char *ifname, bool ingress,
			      uint16_t chain);
int zebra_acl_hal_pref_clear(const char *ifname, bool ingress, uint16_t pref);
int zebra_acl_hal_chain0_jump(const char *ifname, bool ingress, uint16_t chain);
int zebra_acl_hal_filter_add(const char *ifname, bool ingress, uint16_t chain,
			     const char *protocol, uint16_t pref,
			     const char *match, const char *action);
int zebra_acl_hal_default_deny(const char *ifname, bool ingress,
			       uint16_t chain, const char *protocol,
			       uint16_t pref);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_ACL_HAL_H */
