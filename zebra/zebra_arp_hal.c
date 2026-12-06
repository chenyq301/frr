// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP HAL - static neighbor backend.
 *
 * The existing "ip neigh" system() backend is kept here by design.
 */

#include <zebra.h>

#include <stdio.h>
#include <stdlib.h>

#include "log.h"

#include "zebra/zebra_arp_hal.h"

int zebra_arp_hal_neigh_add(const char *ifname, const char *ip, const char *mac)
{
	char cmd[256];

	snprintf(cmd, sizeof(cmd),
		 "ip neigh replace %s lladdr %s dev %s nud permanent", ip, mac,
		 ifname);
	zlog_info("ARP-HAL: %s", cmd);

	return system(cmd);
}

int zebra_arp_hal_neigh_del(const char *ifname, const char *ip)
{
	char cmd[256];

	snprintf(cmd, sizeof(cmd), "ip neigh del %s dev %s", ip, ifname);
	zlog_info("ARP-HAL: %s", cmd);

	return system(cmd);
}
