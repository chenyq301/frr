// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP HAL - static neighbor backend.
 *
 * 内核 "ip neigh" 静态邻居下发后端。VPP 模式（ZEBRA_ARP_VPP_ONLY，见
 * zebra/zebra_arp.h）下屏蔽（不调用 system("ip neigh ...")），静态 ARP
 * 直接进 zebra 邻居表 / HSL HOST / VPP ip_neighbor。
 */

#include <zebra.h>

#include <stdio.h>
#include <stdlib.h>

#include "log.h"

#include "zebra/zebra_arp.h"
#include "zebra/zebra_arp_hal.h"

#if ZEBRA_ARP_VPP_ONLY

int zebra_arp_hal_neigh_add(const char *ifname, const char *ip, const char *mac)
{
	(void)ifname;
	(void)ip;
	(void)mac;
	return 0;
}

int zebra_arp_hal_neigh_del(const char *ifname, const char *ip)
{
	(void)ifname;
	(void)ip;
	return 0;
}

#else /* !ZEBRA_ARP_VPP_ONLY */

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

#endif /* ZEBRA_ARP_VPP_ONLY */
