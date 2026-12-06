// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - ZAPI client.
 */

#include <zebra.h>

#include "command.h"
#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "packet_broker.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "dot1xd.h"

extern struct zebra_privs_t dot1xd_privs;

static struct zclient *dot1xd_zclient;

static int dot1x_zebra_send(struct stream *s)
{
	if (!dot1xd_zclient || dot1xd_zclient->sock < 0)
		return -1;
	stream_putw_at(s, 0, stream_get_endp(s));
	return zclient_send_message(dot1xd_zclient);
}

int dot1xd_zebra_port_state(struct dot1x_port *port, bool authorized,
			    const char *reason)
{
	struct stream *s;
	uint16_t name_len;
	uint8_t reason_len;

	if (!dot1xd_zclient || dot1xd_zclient->sock < 0)
		return -1;
	s = dot1xd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_DOT1X_PORT_STATE, VRF_DEFAULT);
	stream_putc(s, 1);
	name_len = strlen(port->name);
	stream_putw(s, name_len);
	stream_put(s, port->name, name_len);
	stream_putl(s, port->ifindex);
	stream_putc(s, port->mode);
	stream_putc(s, authorized ? 1 : 0);
	stream_putw(s, port->authorized_count);
	reason_len = reason ? strlen(reason) : 0;
	stream_putc(s, reason_len);
	if (reason_len)
		stream_put(s, reason, reason_len);
	return dot1x_zebra_send(s);
}

int dot1xd_zebra_session(struct dot1x_port *port, struct dot1x_session *sess,
			 bool delete)
{
	struct stream *s;
	uint16_t name_len;

	if (!dot1xd_zclient || dot1xd_zclient->sock < 0)
		return -1;
	s = dot1xd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_DOT1X_SESSION, VRF_DEFAULT);
	stream_putc(s, 1);
	name_len = strlen(port->name);
	stream_putw(s, name_len);
	stream_put(s, port->name, name_len);
	stream_putl(s, port->ifindex);
	stream_putc(s, delete ? 1 : 0);
	stream_putc(s, sess->authorized ? 1 : 0);
	stream_putc(s, sess->state);
	stream_put(s, sess->mac.octet, 6);
	stream_putw(s, sess->vlan);
	stream_putl(s, sess->session_id);
	stream_putl(s, sess->session_timeout);
	stream_putc(s, 0); /* ACL length */
	return dot1x_zebra_send(s);
}

int dot1xd_zebra_vlan(struct dot1x_port *port, uint16_t vlan)
{
	struct stream *s;
	uint16_t name_len;

	if (!dot1xd_zclient || dot1xd_zclient->sock < 0)
		return -1;
	s = dot1xd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_DOT1X_VLAN, VRF_DEFAULT);
	stream_putc(s, 1);
	name_len = strlen(port->name);
	stream_putw(s, name_len);
	stream_put(s, port->name, name_len);
	stream_putl(s, port->ifindex);
	stream_putw(s, vlan);
	stream_putc(s, 1); /* pvid */
	return dot1x_zebra_send(s);
}

static void dot1xd_zebra_resync(void)
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next) {
		struct interface *ifp;

		if (!port->configured)
			continue;
		ifp = if_lookup_by_name(port->name, VRF_DEFAULT);
		if (ifp)
			port->ifindex = ifp->ifindex;
		if (!port->ifindex)
			continue;
		dot1xd_zebra_port_state(port, port->authorized_count > 0 ||
						      port->state ==
							      DOT1X_DISABLED,
					"resync");
		for (struct dot1x_session *sess = port->sessions; sess;
		     sess = sess->next)
			dot1xd_zebra_session(port, sess, false);
	}
}

static int dot1xd_packet_rx(ZAPI_CALLBACK_ARGS)
{
	uint8_t frame[2048];
	struct zapi_packet_rx rx;

	if (zapi_packet_rx_decode(zclient->ibuf, &rx, frame, sizeof(frame)) <
	    0) {
		zlog_warn("dot1xd: malformed packet RX message");
		return -1;
	}
	if (rx.cls != ZAPI_PKT_CLASS_EAPOL)
		return 0;

	dot1x_broker_active = true;
	dot1x_eapol_rx_frame(rx.ifindex, frame, rx.len);
	return 0;
}

static zclient_handler *const dot1xd_handlers[] = {
	[ZEBRA_PACKET_RX] = dot1xd_packet_rx,
};

static void dot1xd_zebra_connected(struct zclient *zclient)
{
	struct zapi_packet_sub sub = {
		.version = ZAPI_PACKET_VERSION,
		.cls = ZAPI_PKT_CLASS_EAPOL,
	};

	zlog_info("dot1xd: connected to zebra");
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	(void)zapi_packet_subscribe_send(zclient, &sub);
	dot1xd_zebra_resync();
}

static int dot1xd_if_real(struct interface *ifp)
{
	struct dot1x_port *port = dot1x_port_find(ifp->name);

	if (port) {
		port->ifindex = ifp->ifindex;
		dot1x_pae_link_up(port);
	}
	return 0;
}

static int dot1xd_if_up(struct interface *ifp)
{
	struct dot1x_port *port = dot1x_port_find(ifp->name);

	if (port) {
		port->ifindex = ifp->ifindex;
		dot1x_pae_link_up(port);
	}
	return 0;
}

static int dot1xd_if_down(struct interface *ifp)
{
	struct dot1x_port *port = dot1x_port_find(ifp->name);

	if (port)
		dot1x_pae_link_down(port);
	return 0;
}

static int dot1xd_if_unreal(struct interface *ifp)
{
	struct dot1x_port *port = dot1x_port_find(ifp->name);

	if (port) {
		dot1x_pae_link_down(port);
		port->ifindex = 0;
	}
	return 0;
}

void dot1xd_zebra_init(void)
{
	dot1xd_zclient =
		zclient_new(master, &zclient_options_default, dot1xd_handlers,
			    array_size(dot1xd_handlers));
	if (!dot1xd_zclient) {
		zlog_err("dot1xd: failed to create zebra client");
		return;
	}

	hook_register_prio(if_real, 0, dot1xd_if_real);
	hook_register_prio(if_up, 0, dot1xd_if_up);
	hook_register_prio(if_down, 0, dot1xd_if_down);
	hook_register_prio(if_unreal, 0, dot1xd_if_unreal);

	zclient_init(dot1xd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &dot1xd_privs);
	dot1xd_zclient->zebra_connected = dot1xd_zebra_connected;
}

void dot1xd_zebra_stop(void)
{
	if (!dot1xd_zclient)
		return;
	zclient_stop(dot1xd_zclient);
	zclient_free(dot1xd_zclient);
	dot1xd_zclient = NULL;
}
