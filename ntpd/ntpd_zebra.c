// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ntpd zebra integration: interface/VRF awareness placeholder.
 *
 * NTP packet I/O is handled by NTPsec; this hook is used to keep the FRR
 * view of interfaces current and to provide a place for future source
 * address/VRF binding.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "log.h"
#include "vrf.h"
#include "zclient.h"

#include "ntpd.h"

static struct zclient *ntpd_zclient;

static void ntpd_zebra_connected(struct zclient *zclient)
{
	zlog_info("NTP: connected to zebra");
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
}

static int ntpd_ifp_update(struct interface *ifp)
{
	if (!ifp || !ifp->name)
		return 0;

	if (ntpd->debug_all || ntpd->debug_peer)
		zlog_debug("NTP: interface %s ifindex=%u up=%u",
			   ifp->name, ifp->ifindex, if_is_up(ifp));
	return 0;
}

void ntpd_zebra_init(void)
{
	zlog_debug("NTP: zebra init");

	ntpd_zclient = zclient_new(ntpd_master, &zclient_options_default, NULL,
				   0);
	if (!ntpd_zclient) {
		zlog_err("NTP: failed to create zclient");
		return;
	}

	hook_register_prio(if_real, 0, ntpd_ifp_update);
	hook_register_prio(if_up, 0, ntpd_ifp_update);
	hook_register_prio(if_down, 0, ntpd_ifp_update);

	zclient_init(ntpd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &ntpd_privs);
	ntpd_zclient->zebra_connected = ntpd_zebra_connected;
}

void ntpd_zebra_stop(void)
{
	if (!ntpd_zclient)
		return;

	zclient_stop(ntpd_zclient);
	zclient_free(ntpd_zclient);
	ntpd_zclient = NULL;
}
