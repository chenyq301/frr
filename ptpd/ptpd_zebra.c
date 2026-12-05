// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ptpd zebra integration: track interface up/down state.
 *
 * The actual PTP packet I/O is done by linuxptp on the netdev.  zebra
 * notifications are used to keep the CLI state accurate and to make a
 * future ASIC/HAL binding aware of link changes.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "log.h"
#include "vrf.h"
#include "zclient.h"

#include "ptpd.h"

static struct zclient *ptpd_zclient;

static void ptpd_if_update(struct interface *ifp)
{
	struct ptpd_port *port;

	if (!ifp || !ifp->name)
		return;

	port = ptpd_port_lookup(ifp->name);
	if (!port)
		return;

	port->ifindex = ifp->ifindex;
	port->up = if_is_up(ifp) || ptpd_link_is_up(ifp->name);

	if (ptpd->debug_all || ptpd->debug_communication)
		zlog_debug("PTP: interface %s ifindex=%u up=%u",
			   ifp->name, ifp->ifindex, port->up);
}

static void ptpd_zebra_connected(struct zclient *zclient)
{
	struct interface *ifp;

	zlog_info("PTP: connected to zebra");
	zclient_send_reg_requests(zclient, VRF_DEFAULT);

	FOR_ALL_INTERFACES (vrf_lookup_by_id(VRF_DEFAULT), ifp)
		ptpd_if_update(ifp);
}

static int ptpd_ifp_real(struct interface *ifp)
{
	ptpd_if_update(ifp);
	return 0;
}

static int ptpd_ifp_up(struct interface *ifp)
{
	ptpd_if_update(ifp);
	return 0;
}

static int ptpd_ifp_down(struct interface *ifp)
{
	ptpd_if_update(ifp);
	return 0;
}

static int ptpd_ifp_unreal(struct interface *ifp)
{
	struct ptpd_port *port = ptpd_port_lookup(ifp->name);

	if (port) {
		port->ifindex = 0;
		port->up = false;
	}
	return 0;
}

void ptpd_zebra_init(void)
{
	zlog_debug("PTP: zebra init");

	ptpd_zclient = zclient_new(ptpd_master, &zclient_options_default, NULL,
				   0);
	if (!ptpd_zclient) {
		zlog_err("PTP: failed to create zclient");
		return;
	}

	hook_register_prio(if_real, 0, ptpd_ifp_real);
	hook_register_prio(if_up, 0, ptpd_ifp_up);
	hook_register_prio(if_down, 0, ptpd_ifp_down);
	hook_register_prio(if_unreal, 0, ptpd_ifp_unreal);

	zclient_init(ptpd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &ptpd_privs);
	ptpd_zclient->zebra_connected = ptpd_zebra_connected;
}

void ptpd_zebra_stop(void)
{
	if (!ptpd_zclient)
		return;

	zclient_stop(ptpd_zclient);
	zclient_free(ptpd_zclient);
	ptpd_zclient = NULL;
}
