// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra 802.1X state cache and HAL adaptation.
 */

#ifndef _ZEBRA_DOT1X_H
#define _ZEBRA_DOT1X_H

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

void zebra_dot1x_init(void);
void zebra_dot1x_fini(void);

void zread_dot1x_port_state(ZAPI_HANDLER_ARGS);
void zread_dot1x_session(ZAPI_HANDLER_ARGS);
void zread_dot1x_vlan(ZAPI_HANDLER_ARGS);
void zread_dot1x_acl(ZAPI_HANDLER_ARGS);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_DOT1X_H */
