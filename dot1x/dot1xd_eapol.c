// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - EAPOL / PAE / EAP relay.
 *
 * Port-based and MAC-based access control are both implemented here.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <sys/socket.h>
#include <unistd.h>

#include "frrevent.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "memory.h"
#include "privs.h"
#include "stream.h"
#include "vrf.h"
#include "vty.h"

#include "dot1xd.h"

extern struct zebra_privs_t dot1xd_privs;

struct dot1x_port *dot1x_ports;

static int dot1x_eapol_rx_fd = -1;
static int dot1x_eapol_tx_fd = -1;
static struct event *dot1x_eapol_event;
bool dot1x_broker_active;

struct dot1x_eapol_hdr {
	uint8_t version;
	uint8_t type;
	uint16_t length;
} __attribute__((packed));

struct dot1x_eap_hdr {
	uint8_t code;
	uint8_t id;
	uint16_t length;
	uint8_t type;
} __attribute__((packed));

#define DOT1X_EAPOL_EAP 0
#define DOT1X_EAPOL_START 1
#define DOT1X_EAPOL_LOGOFF 2

#define DOT1X_EAP_REQUEST 1
#define DOT1X_EAP_RESPONSE 2
#define DOT1X_EAP_SUCCESS 3
#define DOT1X_EAP_FAILURE 4
#define DOT1X_EAP_IDENTITY 1

/* ------------------------------------------------------------------ */
/* Port / session database                                            */
/* ------------------------------------------------------------------ */

static void dot1x_port_defaults(struct dot1x_port *port)
{
	memset(port, 0, sizeof(*port));
	port->control = DOT1X_PORT_FORCE_AUTH;
	port->mode = DOT1X_PORT_BASED;
	port->state = DOT1X_DISABLED;
	port->reauth_period = 3600;
	port->quiet_period = dot1x_global.quiet_period;
	port->tx_period = dot1x_global.tx_period;
	port->supp_timeout = dot1x_global.supp_timeout;
	port->server_timeout = dot1x_global.server_timeout;
	port->held_period = 60;
	port->max_req = dot1x_global.max_req;
	port->protocol_version = 2;
	port->handshake = true;
	port->handshake_period = 15;
	port->max_user = 255;
}

struct dot1x_port *dot1x_port_find(const char *name)
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next)
		if (!strcmp(port->name, name))
			return port;
	return NULL;
}

struct dot1x_port *dot1x_port_get(const char *name)
{
	struct dot1x_port *port = dot1x_port_find(name);

	if (port)
		return port;

	port = XCALLOC(MTYPE_TMP, sizeof(*port));
	dot1x_port_defaults(port);
	snprintf(port->name, sizeof(port->name), "%s", name);
	port->next = dot1x_ports;
	dot1x_ports = port;
	return port;
}

static void dot1x_session_unlink(struct dot1x_session *sess)
{
	struct dot1x_session **prev = &sess->port->sessions;

	while (*prev) {
		if (*prev == sess) {
			*prev = sess->next;
			return;
		}
		prev = &(*prev)->next;
	}
}

struct dot1x_session *dot1x_session_find(struct dot1x_port *port,
					 const struct ethaddr *mac)
{
	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next)
		if (!memcmp(&sess->mac, mac, sizeof(*mac)))
			return sess;
	return NULL;
}

uint16_t dot1x_session_count(struct dot1x_port *port)
{
	uint16_t count = 0;

	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next)
		count++;
	return count;
}

struct dot1x_session *dot1x_session_new(struct dot1x_port *port,
					const struct ethaddr *mac)
{
	struct dot1x_session *sess = XCALLOC(MTYPE_TMP, sizeof(*sess));

	sess->port = port;
	memcpy(&sess->mac, mac, sizeof(*mac));
	sess->state = DOT1X_CONNECTING;
	sess->started = time(NULL);
	sess->last_seen = sess->started;
	sess->next = port->sessions;
	port->sessions = sess;
	return sess;
}

void dot1x_session_free(struct dot1x_session *sess)
{
	if (!sess)
		return;
	dot1x_radius_cancel_session(sess);
	if (sess->timer)
		event_cancel(&sess->timer);
	if (sess->radius_timer)
		event_cancel(&sess->radius_timer);
	dot1x_session_unlink(sess);
	XFREE(MTYPE_TMP, sess->eap_buf);
	XFREE(MTYPE_TMP, sess);
}

void dot1x_port_delete(struct dot1x_port *port)
{
	struct dot1x_session *sess, *next;
	struct dot1x_port **prev = &dot1x_ports;

	if (!port)
		return;

	for (sess = port->sessions; sess; sess = next) {
		next = sess->next;
		dot1x_radius_acct_stop(sess, 6 /* admin reset */);
		dot1x_radius_cancel_session(sess);
		XFREE(MTYPE_TMP, sess->eap_buf);
		XFREE(MTYPE_TMP, sess);
	}
	port->sessions = NULL;
	if (port->reauth_timer)
		event_cancel(&port->reauth_timer);
	if (port->handshake_timer)
		event_cancel(&port->handshake_timer);
	if (port->held_timer)
		event_cancel(&port->held_timer);

	while (*prev) {
		if (*prev == port) {
			*prev = port->next;
			break;
		}
		prev = &(*prev)->next;
	}
	XFREE(MTYPE_TMP, port);
}

void dot1x_port_update_state(struct dot1x_port *port)
{
	if (!dot1x_global.enabled || !port->enabled) {
		port->state = DOT1X_DISABLED;
		return;
	}
	if (port->control == DOT1X_PORT_FORCE_AUTH) {
		port->state = DOT1X_FORCE_AUTH;
		return;
	}
	if (port->control == DOT1X_PORT_FORCE_UNAUTH) {
		port->state = DOT1X_FORCE_UNAUTH;
		return;
	}
	if (port->authorized_count) {
		port->state = DOT1X_AUTHENTICATED;
		return;
	}
	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next) {
		if (sess->state == DOT1X_CONNECTING ||
		    sess->state == DOT1X_AUTHENTICATING) {
			port->state = DOT1X_AUTHENTICATING;
			return;
		}
	}
	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next) {
		if (sess->state == DOT1X_HELD) {
			port->state = DOT1X_HELD;
			return;
		}
	}
	port->state = DOT1X_DISCONNECTED;
}

/* ------------------------------------------------------------------ */
/* EAPOL socket                                                       */
/* ------------------------------------------------------------------ */

static int dot1x_eapol_send_dst(struct dot1x_port *port,
				const struct ethaddr *dst, const void *data,
				size_t len)
{
	struct sockaddr_ll sll;

	if (dot1x_eapol_tx_fd < 0 || !port || !port->ifindex)
		return -1;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(DOT1X_ETH_P_PAE);
	sll.sll_ifindex = port->ifindex;
	sll.sll_halen = ETH_ALEN;
	memcpy(sll.sll_addr, dst->octet, ETH_ALEN);

	port->eapol_tx++;
	if (dot1xd_debug)
		zlog_debug("dot1xd: TX EAPOL %s ifindex=%u len=%zu",
			   port->name, port->ifindex, len);
	return sendto(dot1x_eapol_tx_fd, data, len, 0,
		      (struct sockaddr *)&sll, sizeof(sll));
}

int dot1x_eapol_send(struct dot1x_port *port, const struct ethaddr *dst,
		     const void *data, size_t len)
{
	return dot1x_eapol_send_dst(port, dst, data, len);
}

static void dot1x_eapol_read(struct event *event)
{
	uint8_t buf[2048];
	struct sockaddr_ll sll;
	socklen_t slen = sizeof(sll);

	(void)event;
	while (true) {
		ssize_t n;
		struct dot1x_port *port;
		struct ethaddr src;

		slen = sizeof(sll);
		n = recvfrom(dot1x_eapol_rx_fd, buf, sizeof(buf),
			     MSG_DONTWAIT, (struct sockaddr *)&sll, &slen);
		if (n <= 0) {
			if (errno != EAGAIN && errno != EWOULDBLOCK)
				zlog_info("dot1xd: recvfrom n=%zd errno=%d",
					  n, errno);
			break;
		}
		if (n < 14 + 4)
			continue;
		if (ntohs(*(uint16_t *)(buf + 12)) != DOT1X_ETH_P_PAE)
			continue;
		if (sll.sll_pkttype == PACKET_OUTGOING)
			continue;
		memcpy(src.octet, buf + 6, 6);

		port = NULL;
		for (struct dot1x_port *p = dot1x_ports; p; p = p->next)
			if (p->ifindex == (uint32_t)sll.sll_ifindex) {
				port = p;
				break;
			}
		if (!port) {
			char ifname[IFNAMSIZ] = {0};

			if (if_indextoname(sll.sll_ifindex, ifname)) {
				port = dot1x_port_find(ifname);
				if (port)
					port->ifindex = sll.sll_ifindex;
			}
		}
		if (!port || !port->enabled || !dot1x_global.enabled)
			continue;
		if (dot1x_broker_active)
			continue;
		port->eapol_rx++;
		dot1x_pae_rx(port, &src, buf + 14, (size_t)n - 14);
	}
	event_add_read(master, dot1x_eapol_read, NULL, dot1x_eapol_rx_fd,
		       &dot1x_eapol_event);
}

void dot1x_eapol_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len)
{
	struct dot1x_port *port = NULL;
	struct ethaddr src;

	if (!frame || len < 14 + 4)
		return;
	if (ntohs(*(const uint16_t *)(frame + 12)) != DOT1X_ETH_P_PAE)
		return;

	for (struct dot1x_port *p = dot1x_ports; p; p = p->next)
		if (p->ifindex == ifindex) {
			port = p;
			break;
		}
	if (!port || !port->enabled || !dot1x_global.enabled)
		return;

	memcpy(src.octet, frame + 6, 6);
	if (dot1xd_debug)
		zlog_debug("dot1xd: broker RX EAPOL %s ifindex=%u len=%zu",
			   port->name, ifindex, len);
	port->eapol_rx++;
	dot1x_pae_rx(port, &src, frame + 14, len - 14);
}

int dot1x_eapol_init(struct event_loop *loop)
{
	struct sock_filter filter[] = {
		{0x28, 0, 0, 0x0000000c}, /* ldh [12] */
		{0x15, 1, 0, 0x0000888e}, /* jeq 0x888e -> accept */
		{0x6, 0, 0, 0x00000000},  /* drop */
		{0x6, 0, 0, 0x00040000},  /* accept */
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	frr_with_privs(&dot1xd_privs) {
		dot1x_eapol_tx_fd = socket(
			AF_PACKET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			htons(DOT1X_ETH_P_PAE));
		dot1x_eapol_rx_fd = socket(
			AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
			htons(ETH_P_ALL));
	}
	if (dot1x_eapol_tx_fd < 0 || dot1x_eapol_rx_fd < 0) {
		zlog_warn("dot1xd: cannot open AF_PACKET socket: %s",
			  strerror(errno));
		return -1;
	}
	(void)setsockopt(dot1x_eapol_rx_fd, SOL_SOCKET, SO_ATTACH_FILTER,
			 &prog, sizeof(prog));
	event_add_read(loop, dot1x_eapol_read, NULL, dot1x_eapol_rx_fd,
		       &dot1x_eapol_event);
	zlog_info("dot1xd: EAPOL socket ready");
	return 0;
}

void dot1x_eapol_fini(void)
{
	if (dot1x_eapol_event)
		event_cancel(&dot1x_eapol_event);
	if (dot1x_eapol_rx_fd >= 0)
		close(dot1x_eapol_rx_fd);
	if (dot1x_eapol_tx_fd >= 0)
		close(dot1x_eapol_tx_fd);
	dot1x_eapol_rx_fd = -1;
	dot1x_eapol_tx_fd = -1;
}

/* ------------------------------------------------------------------ */
/* EAP helpers                                                        */
/* ------------------------------------------------------------------ */

static int dot1x_send_eap(struct dot1x_port *port,
			  const struct ethaddr *dst, uint8_t code, uint8_t id,
			  uint8_t type, const uint8_t *data, size_t data_len)
{
	uint8_t buf[1600];
	struct dot1x_eapol_hdr *eapol = (struct dot1x_eapol_hdr *)buf;
	struct dot1x_eap_hdr *eap =
		(struct dot1x_eap_hdr *)(buf + sizeof(*eapol));
	size_t eap_len = 4 + (type ? 1 : 0) + data_len;

	if (eap_len + sizeof(*eapol) > sizeof(buf))
		return -1;

	eapol->version = port->protocol_version ?: 2;
	eapol->type = DOT1X_EAPOL_EAP;
	eapol->length = htons(eap_len);

	eap->code = code;
	eap->id = id;
	eap->length = htons(eap_len);
	if (type)
		eap->type = type;
	if (data_len)
		memcpy(buf + sizeof(*eapol) + 4 + (type ? 1 : 0), data,
		       data_len);

	return dot1x_eapol_send_dst(port, dst, buf,
				    sizeof(*eapol) + eap_len);
}

static void dot1x_send_identity(struct dot1x_port *port,
				struct dot1x_session *sess)
{
	dot1x_send_eap(port, &sess->mac, DOT1X_EAP_REQUEST,
		       ++sess->eap_id, DOT1X_EAP_IDENTITY, NULL, 0);
}

static void dot1x_send_eap_payload(struct dot1x_port *port,
				   const struct ethaddr *dst,
				   const uint8_t *eap, size_t eap_len)
{
	uint8_t buf[1600];
	struct dot1x_eapol_hdr *eapol = (struct dot1x_eapol_hdr *)buf;

	if (eap_len + sizeof(*eapol) > sizeof(buf))
		return;
	eapol->version = port->protocol_version ?: 2;
	eapol->type = DOT1X_EAPOL_EAP;
	eapol->length = htons(eap_len);
	memcpy(buf + sizeof(*eapol), eap, eap_len);
	dot1x_eapol_send_dst(port, dst, buf, sizeof(*eapol) + eap_len);
}

static void dot1x_send_success(struct dot1x_port *port,
			       struct dot1x_session *sess,
			       const uint8_t *eap, size_t eap_len)
{
	if (eap && eap_len)
		dot1x_send_eap_payload(port, &sess->mac, eap, eap_len);
	else
		dot1x_send_eap(port, &sess->mac, DOT1X_EAP_SUCCESS,
			       sess->eap_id, 0, NULL, 0);
}

static void dot1x_send_failure(struct dot1x_port *port,
			       struct dot1x_session *sess)
{
	dot1x_send_eap(port, &sess->mac, DOT1X_EAP_FAILURE, sess->eap_id, 0,
		       NULL, 0);
}

/* ------------------------------------------------------------------ */
/* Timers                                                             */
/* ------------------------------------------------------------------ */

static void dot1x_pae_supp_timeout(struct event *event);
static void dot1x_pae_reauth_timer(struct event *event);
static void dot1x_pae_handshake_timer(struct event *event);

static void dot1x_start_timers(struct dot1x_port *port)
{
	if (port->reauth_timer)
		event_cancel(&port->reauth_timer);
	if (port->handshake_timer)
		event_cancel(&port->handshake_timer);

	if (!port->enabled || port->control != DOT1X_PORT_AUTO)
		return;
	if (port->reauth)
		event_add_timer(master, dot1x_pae_reauth_timer, port,
				port->reauth_period, &port->reauth_timer);
	if (port->handshake)
		event_add_timer(master, dot1x_pae_handshake_timer, port,
				port->handshake_period,
				&port->handshake_timer);
}

static void dot1x_pae_supp_timeout(struct event *event)
{
	struct dot1x_session *sess = EVENT_ARG(event);
	struct dot1x_port *port = sess->port;

	sess->timer = NULL;
	if (sess->state != DOT1X_CONNECTING &&
	    sess->state != DOT1X_AUTHENTICATING)
		return;

	if (sess->retries < port->max_req) {
		sess->retries++;
		dot1x_send_identity(port, sess);
		event_add_timer(master, dot1x_pae_supp_timeout, sess,
				port->supp_timeout, &sess->timer);
		return;
	}

	if (port->mab && !sess->mab) {
		sess->mab = true;
		sess->retries = 0;
		dot1x_radius_send_mab(port, sess);
		return;
	}
	if (port->guest_vlan) {
		port->guest = true;
		port->state = DOT1X_AUTHENTICATED;
		dot1xd_zebra_vlan(port, port->guest_vlan);
		dot1xd_zebra_port_state(port, true, "guest-vlan");
	}
	sess->state = DOT1X_HELD;
	dot1x_port_update_state(port);
}

static void dot1x_pae_reauth_timer(struct event *event)
{
	struct dot1x_port *port = EVENT_ARG(event);

	port->reauth_timer = NULL;
	if (!port->reauth || !port->enabled ||
	    port->control != DOT1X_PORT_AUTO)
		return;

	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next) {
		if (sess->state != DOT1X_AUTHENTICATED)
			continue;
		sess->state = DOT1X_CONNECTING;
		sess->retries = 0;
		dot1x_send_identity(port, sess);
		event_add_timer(master, dot1x_pae_supp_timeout, sess,
				port->supp_timeout, &sess->timer);
	}
	dot1x_port_update_state(port);
	event_add_timer(master, dot1x_pae_reauth_timer, port,
			port->reauth_period, &port->reauth_timer);
}

static void dot1x_pae_handshake_timer(struct event *event)
{
	struct dot1x_port *port = EVENT_ARG(event);

	port->handshake_timer = NULL;
	if (!port->handshake || !port->enabled ||
	    port->control != DOT1X_PORT_AUTO)
		return;

	struct dot1x_session *sess = port->sessions;

	while (sess) {
		struct dot1x_session *next = sess->next;

		if (!sess->authorized) {
			sess = next;
			continue;
		}
		if (sess->handshake_pending) {
			sess->handshake_retries++;
			if (sess->handshake_retries > port->max_req) {
				dot1x_pae_logoff(port, &sess->mac);
				sess = next;
				continue;
			}
		}
		sess->handshake_pending = true;
		if (!sess->handshake_retries)
			sess->handshake_retries = 1;
		dot1x_send_identity(port, sess);
		sess = next;
	}
	event_add_timer(master, dot1x_pae_handshake_timer, port,
			port->handshake_period, &port->handshake_timer);
}

/* ------------------------------------------------------------------ */
/* PAE                                                                */
/* ------------------------------------------------------------------ */

static void dot1x_pae_logoff_all(struct dot1x_port *port)
{
	struct dot1x_session *sess, *next;

	for (sess = port->sessions; sess; sess = next) {
		next = sess->next;
		dot1x_radius_acct_stop(sess, 1 /* user request */);
		dot1xd_zebra_session(port, sess, true);
		if (sess->timer)
			event_cancel(&sess->timer);
		if (sess->radius_timer)
			event_cancel(&sess->radius_timer);
		dot1x_session_unlink(sess);
		XFREE(MTYPE_TMP, sess->eap_buf);
		XFREE(MTYPE_TMP, sess);
	}
	port->sessions = NULL;
	port->authorized_count = 0;
	port->guest = false;
}

void dot1x_pae_logoff(struct dot1x_port *port, const struct ethaddr *mac)
{
	struct dot1x_session *sess = dot1x_session_find(port, mac);

	if (!sess)
		return;
	if (sess->authorized && port->authorized_count)
		port->authorized_count--;
	dot1x_radius_acct_stop(sess, 1 /* user request */);
	dot1xd_zebra_session(port, sess, true);
	if (sess->timer)
		event_cancel(&sess->timer);
	if (sess->radius_timer)
		event_cancel(&sess->radius_timer);
	dot1x_session_unlink(sess);
	XFREE(MTYPE_TMP, sess->eap_buf);
	XFREE(MTYPE_TMP, sess);
	dot1x_port_update_state(port);
	dot1xd_zebra_port_state(port, port->authorized_count > 0,
				"logoff");
}

static void dot1x_pae_start_auth(struct dot1x_port *port,
				 const struct ethaddr *mac)
{
	struct dot1x_session *sess;

	if (!dot1x_global.enabled || !port->enabled ||
	    port->control != DOT1X_PORT_AUTO)
		return;

	sess = dot1x_session_find(port, mac);
	if (sess && sess->state == DOT1X_AUTHENTICATED)
		return;

	if (port->mode == DOT1X_PORT_BASED && port->sessions)
		return;
	if (port->mode != DOT1X_PORT_BASED &&
	    dot1x_session_count(port) >= port->max_user)
		return;

	if (!sess)
		sess = dot1x_session_new(port, mac);

	sess->state = DOT1X_CONNECTING;
	sess->retries = 0;
	sess->mab = false;
	sess->handshake_pending = false;
	sess->handshake_retries = 0;
	dot1x_send_identity(port, sess);
	if (sess->timer)
		event_cancel(&sess->timer);
	event_add_timer(master, dot1x_pae_supp_timeout, sess,
			port->supp_timeout, &sess->timer);
	dot1x_port_update_state(port);
}

static void dot1x_eap_handle(struct dot1x_port *port,
			     const struct ethaddr *mac, const uint8_t *buf,
			     size_t len)
{
	struct dot1x_eap_hdr *eap = (struct dot1x_eap_hdr *)buf;
	struct dot1x_session *sess;
	size_t eap_len;

	if (len < 4)
		return;
	eap_len = ntohs(eap->length);
	if (eap_len < 4 || eap_len > len)
		return;

	sess = dot1x_session_find(port, mac);
	if (!sess)
		return;

	sess->last_seen = time(NULL);
	if (sess->handshake_pending) {
		sess->handshake_pending = false;
		sess->handshake_retries = 0;
		return;
	}

	if (eap->code != DOT1X_EAP_RESPONSE)
		return;

	if (eap_len > 5 && eap->type == DOT1X_EAP_IDENTITY) {
		size_t n = eap_len - 5;

		if (n >= sizeof(sess->identity))
			n = sizeof(sess->identity) - 1;
		memcpy(sess->identity, buf + 5, n);
		sess->identity[n] = '\0';
	}

	if (sess->timer)
		event_cancel(&sess->timer);
	sess->state = DOT1X_AUTHENTICATING;
	XFREE(MTYPE_TMP, sess->eap_buf);
	sess->eap_buf = XCALLOC(MTYPE_TMP, eap_len);
	memcpy(sess->eap_buf, buf, eap_len);
	sess->eap_len = eap_len;
	dot1x_radius_send_auth(port, sess, sess->eap_buf, sess->eap_len);
}

void dot1x_pae_rx(struct dot1x_port *port, const struct ethaddr *src,
		  const uint8_t *pkt, size_t len)
{
	struct dot1x_eapol_hdr *hdr = (struct dot1x_eapol_hdr *)pkt;

	if (len < sizeof(*hdr))
		return;
	if (ntohs(hdr->length) > len - sizeof(*hdr))
		return;

	switch (hdr->type) {
	case DOT1X_EAPOL_START:
		dot1x_pae_start_auth(port, src);
		break;
	case DOT1X_EAPOL_LOGOFF:
		dot1x_pae_logoff(port, src);
		break;
	case DOT1X_EAPOL_EAP:
		dot1x_eap_handle(port, src, pkt + sizeof(*hdr),
				 ntohs(hdr->length));
		break;
	default:
		break;
	}
}

void dot1x_pae_radius_result(struct dot1x_port *port,
			     struct dot1x_session *sess,
			     enum dot1x_radius_result result,
			     const uint8_t *eap, size_t eap_len,
			     uint16_t vlan, uint32_t session_timeout)
{
	bool was_authorized = sess->authorized;

	switch (result) {
	case DOT1X_RADIUS_CHALLENGE:
		sess->state = DOT1X_AUTHENTICATING;
		if (eap && eap_len)
			dot1x_send_eap_payload(port, &sess->mac, eap, eap_len);
		break;
	case DOT1X_RADIUS_ACCEPT:
		sess->authorized = true;
		sess->state = DOT1X_AUTHENTICATED;
		sess->vlan = vlan;
		sess->session_timeout = session_timeout;
		port->guest = false;
		if (!was_authorized)
			port->authorized_count++;
		port->auth_success++;
		dot1x_port_update_state(port);
		dot1xd_zebra_session(port, sess, false);
		if (vlan)
			dot1xd_zebra_vlan(port, vlan);
		dot1xd_zebra_port_state(port, port->authorized_count > 0,
					"auth-ok");
		if (!sess->mab)
			dot1x_send_success(port, sess, eap, eap_len);
		dot1x_radius_acct_start(sess);
		dot1x_start_timers(port);
		break;
	case DOT1X_RADIUS_REJECT:
	case DOT1X_RADIUS_TIMEOUT:
		if (result == DOT1X_RADIUS_TIMEOUT)
			port->radius_timeout++;
		else
			port->auth_fail++;
		if (!sess->mab)
			dot1x_send_failure(port, sess);
		sess->authorized = false;
		sess->state = DOT1X_ABORTING;
		if (was_authorized && port->authorized_count)
			port->authorized_count--;
		if (port->mode == DOT1X_PORT_BASED)
			port->authorized_count = 0;
		dot1x_port_update_state(port);
		dot1xd_zebra_session(port, sess, true);
		dot1xd_zebra_port_state(port, port->authorized_count > 0,
					"auth-fail");
		dot1x_radius_acct_stop(sess, 1);
		dot1x_session_free(sess);
		if (port->guest_vlan && !port->authorized_count) {
			port->guest = true;
			port->state = DOT1X_AUTHENTICATED;
			dot1xd_zebra_vlan(port, port->guest_vlan);
			dot1xd_zebra_port_state(port, true, "guest-vlan");
		}
		break;
	}
}

void dot1x_pae_link_up(struct dot1x_port *port)
{
	struct interface *ifp = if_lookup_by_name(port->name, VRF_DEFAULT);

	if (ifp)
		port->ifindex = ifp->ifindex;
	dot1x_pae_admin_change(port);
}

void dot1x_pae_link_down(struct dot1x_port *port)
{
	dot1x_pae_logoff_all(port);
	if (port->reauth_timer)
		event_cancel(&port->reauth_timer);
	if (port->handshake_timer)
		event_cancel(&port->handshake_timer);
	port->state = DOT1X_DISABLED;
	dot1xd_zebra_port_state(port, true, "link-down");
}

void dot1x_pae_admin_change(struct dot1x_port *port)
{
	if (!dot1x_global.enabled || !port->enabled) {
		dot1x_pae_logoff_all(port);
		port->state = DOT1X_DISABLED;
		dot1xd_zebra_port_state(port, true, "disabled");
		return;
	}

	switch (port->control) {
	case DOT1X_PORT_FORCE_AUTH:
		dot1x_pae_logoff_all(port);
		port->state = DOT1X_FORCE_AUTH;
		dot1xd_zebra_port_state(port, true, "force-auth");
		break;
	case DOT1X_PORT_FORCE_UNAUTH:
		dot1x_pae_logoff_all(port);
		port->state = DOT1X_FORCE_UNAUTH;
		dot1xd_zebra_port_state(port, false, "force-unauth");
		break;
	case DOT1X_PORT_AUTO:
		port->state = DOT1X_DISCONNECTED;
		dot1xd_zebra_port_state(port, false, "auto");
		dot1x_start_timers(port);
		break;
	}
}
