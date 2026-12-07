// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mgmtd port-mapping config rendering.
 *
 * port-mapping.json describes the fixed physical port set.  The ports may
 * have no configuration at all, in which case the generic interface list in
 * the running datastore has no node and "show running-config" would omit
 * them.  This helper renders a minimal interface stanza for every mapped
 * port that currently exists and is not already configured.
 */

#ifndef _MGMT_PORT_MAP_H
#define _MGMT_PORT_MAP_H

#include <stddef.h>

struct vty;

void mgmt_port_map_config_write(struct vty *vty);

#endif /* _MGMT_PORT_MAP_H */
