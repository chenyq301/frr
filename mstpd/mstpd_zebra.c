// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mstpd ZAPI client.
 */

#include <zebra.h>

#include <asm/byteorder.h>

#include "command.h"
#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "log.h"
#include "packet_broker.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "mstpd.h"

static void mstpd_send_state(struct mstpd_port_cfg *port, uint8_t mstid,
			     uint8_t state, uint8_t role, bool edge, bool p2p)
{
	struct stream *s;
	uint16_t name_len;

	if (!mstpd_zclient || mstpd_zclient->sock < 0 || !port)
		return;

	s = mstpd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_STP_STATE, VRF_DEFAULT);
	stream_putc(s, 1);
	name_len = strlen(port->name);
	stream_putw(s, name_len);
	stream_put(s, port->name, name_len);
	stream_putl(s, port->ifindex);
	stream_putc(s, port->up ? 1 : 0);
	stream_putw(s, mstid);
	stream_putc(s, state);
	stream_putc(s, role);
	stream_putc(s, edge ? 1 : 0);
	stream_putc(s, p2p ? 1 : 0);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zclient_send_message(mstpd_zclient);
}

void mstpd_sync_port_state(struct mstpd_port_cfg *port)
{
	per_tree_port_t *ptp;
	CIST_PortStatus cst;
	MSTI_PortStatus mst;

	if (!port || !port->prt || !mstpd_zclient ||
	    mstpd_zclient->sock < 0)
		return;

	list_for_each_entry(ptp, &port->prt->trees, port_list) {
		uint16_t mstid = __be16_to_cpu(ptp->MSTID);

		if (mstid == 0) {
			MSTP_IN_get_cist_port_status(port->prt, &cst);
			if (!mstpd_force_sync && port->last_valid[0] &&
			    port->last_state[0] == cst.state &&
			    port->last_role[0] == cst.role)
				continue;
			port->last_valid[0] = true;
			port->last_state[0] = cst.state;
			port->last_role[0] = cst.role;
			mstpd_send_state(port, 0, cst.state, cst.role,
					 cst.oper_edge_port, cst.oper_p2p);
		} else {
			MSTP_IN_get_msti_port_status(ptp, &mst);
			if (!mstpd_force_sync &&
			    port->last_valid[mstid] &&
			    port->last_state[mstid] == mst.state &&
			    port->last_role[mstid] == mst.role)
				continue;
			port->last_valid[mstid] = true;
			port->last_state[mstid] = mst.state;
			port->last_role[mstid] = mst.role;
			mstpd_send_state(port, mstid, mst.state, mst.role,
					 false, false);
		}
	}
}

void mstpd_send_fdb_flush(struct mstpd_port_cfg *port, uint16_t mstid)
{
	struct stream *s;
	uint16_t name_len;

	if (!mstpd_zclient || mstpd_zclient->sock < 0 || !port)
		return;
	s = mstpd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_STP_FDB_FLUSH, VRF_DEFAULT);
	stream_putc(s, 1);
	name_len = strlen(port->name);
	stream_putw(s, name_len);
	stream_put(s, port->name, name_len);
	stream_putl(s, port->ifindex);
	stream_putw(s, mstid);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zclient_send_message(mstpd_zclient);
}

void mstpd_sync_vlan_map(void)
{
	struct stream *s;
	int i;

	if (!mstpd_zclient || mstpd_zclient->sock < 0)
		return;

	for (i = 0; i <= MAX_STANDARD_MSTIS; i++) {
		const struct mstpd_msti *msti;

		if (i == 0)
			msti = NULL;
		else {
			if (!mstpd_global.msti[i].used)
				continue;
			msti = &mstpd_global.msti[i];
		}

		s = mstpd_zclient->obuf;
		stream_reset(s);
		zclient_create_header(s, ZEBRA_STP_VLAN_MAP, VRF_DEFAULT);
		stream_putc(s, 1);
		stream_putw(s, i == 0 ? 0 : msti->mstid);
		if (i == 0) {
			uint8_t map[MSTPD_VLAN_BYTES];

			memset(map, 0, sizeof(map));
			/* VLAN 1 is always in the CIST.  Other VLANs that
			 * are not explicitly mapped also stay in the CIST. */
			for (uint16_t vid = 1; vid <= MSTPD_MAX_VLAN; vid++)
				if (mstpd_vlan_to_mstid(vid) == 0)
					map[vid / 8] |= (1u << (vid % 8));
			stream_put(s, map, sizeof(map));
		} else {
			stream_put(s, msti->vlan_map, MSTPD_VLAN_BYTES);
		}
		stream_putw_at(s, 0, stream_get_endp(s));
		(void)zclient_send_message(mstpd_zclient);
	}
}

static int mstpd_packet_rx(ZAPI_CALLBACK_ARGS)
{
	uint8_t frame[2048];
	struct zapi_packet_rx rx;

	if (zapi_packet_rx_decode(zclient->ibuf, &rx, frame, sizeof(frame)) <
	    0) {
		zlog_warn("mstpd: malformed packet RX message");
		return -1;
	}
	if (rx.cls != ZAPI_PKT_CLASS_BPDU)
		return 0;

	mstpd_broker_active = true;
	mstpd_bpdu_rx(rx.ifindex, frame, rx.len);
	return 0;
}

static zclient_handler *const mstpd_handlers[] = {
	[ZEBRA_PACKET_RX] = mstpd_packet_rx,
};

void mstpd_zebra_connected(struct zclient *zclient)
{
	struct zapi_packet_sub sub = {
		.version = ZAPI_PACKET_VERSION,
		.cls = ZAPI_PKT_CLASS_BPDU,
	};

	zlog_info("mstpd: connected to zebra");
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	(void)zapi_packet_subscribe_send(zclient, &sub);
	mstpd_sync_vlan_map();
	mstpd_force_sync = true;
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next)
		if (port->configured)
			mstpd_sync_port_state(port);
	mstpd_force_sync = false;
}

static int mstpd_ifp_real(struct interface *ifp)
{
	struct mstpd_port_cfg *port = mstpd_port_find(ifp->name);

	if (port) {
		mstpd_port_apply(port);
		mstpd_sync_port_state(port);
	}
	return 0;
}

static int mstpd_ifp_up(struct interface *ifp)
{
	struct mstpd_port_cfg *port = mstpd_port_find(ifp->name);

	if (port) {
		mstpd_port_refresh(port);
		if (port->prt)
			MSTP_IN_set_port_enable(port->prt, true, port->speed,
						port->duplex);
		else
			mstpd_port_apply(port);
		mstpd_sync_port_state(port);
	}
	return 0;
}

static int mstpd_ifp_down(struct interface *ifp)
{
	struct mstpd_port_cfg *port = mstpd_port_find(ifp->name);

	if (port) {
		port->up = false;
		if (port->prt)
			MSTP_IN_set_port_enable(port->prt, false, port->speed,
						port->duplex);
		mstpd_sync_port_state(port);
	}
	return 0;
}

static int mstpd_ifp_unreal(struct interface *ifp)
{
	struct mstpd_port_cfg *port = mstpd_port_find(ifp->name);

	if (port && port->prt) {
		MSTP_IN_delete_port(port->prt);
		port->prt = NULL;
	}
	return 0;
}

void mstpd_zebra_init(void)
{
	mstpd_zclient = zclient_new(master, &zclient_options_default,
				    mstpd_handlers,
				    array_size(mstpd_handlers));
	if (!mstpd_zclient) {
		zlog_err("mstpd: failed to create zebra client");
		return;
	}

	hook_register_prio(if_real, 0, mstpd_ifp_real);
	hook_register_prio(if_up, 0, mstpd_ifp_up);
	hook_register_prio(if_down, 0, mstpd_ifp_down);
	hook_register_prio(if_unreal, 0, mstpd_ifp_unreal);

	zclient_init(mstpd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &mstpd_privs);
	mstpd_zclient->zebra_connected = mstpd_zebra_connected;
}

void mstpd_zebra_stop(void)
{
	if (!mstpd_zclient)
		return;
	zclient_stop(mstpd_zclient);
	zclient_free(mstpd_zclient);
	mstpd_zclient = NULL;
}
