// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - RADIUS client.
 *
 * Minimal RADIUS client for EAP relay and MAB.  It supports
 * Access-Request/Challenge/Accept/Reject, Message-Authenticator,
 * Response Authenticator, accounting Start/Stop and server retry.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>

#include "frrevent.h"
#include "libfrr.h"
#include "log.h"
#include "md5.h"
#include "memory.h"

#include "dot1xd.h"

#define RADIUS_ACCESS_REQUEST 1
#define RADIUS_ACCESS_ACCEPT 2
#define RADIUS_ACCESS_REJECT 3
#define RADIUS_ACCOUNTING_REQUEST 4
#define RADIUS_ACCESS_CHALLENGE 11

#define RADIUS_ATTR_USER_NAME 1
#define RADIUS_ATTR_USER_PASSWORD 2
#define RADIUS_ATTR_NAS_IP_ADDRESS 4
#define RADIUS_ATTR_NAS_PORT 5
#define RADIUS_ATTR_SERVICE_TYPE 6
#define RADIUS_ATTR_FRAMED_PROTOCOL 7
#define RADIUS_ATTR_STATE 24
#define RADIUS_ATTR_SESSION_TIMEOUT 27
#define RADIUS_ATTR_CALLING_STATION_ID 31
#define RADIUS_ATTR_NAS_IDENTIFIER 32
#define RADIUS_ATTR_ACCT_STATUS_TYPE 40
#define RADIUS_ATTR_ACCT_SESSION_ID 44
#define RADIUS_ATTR_ACCT_AUTHENTIC 45
#define RADIUS_ATTR_ACCT_TERMINATE_CAUSE 49
#define RADIUS_ATTR_NAS_PORT_TYPE 61
#define RADIUS_ATTR_TUNNEL_PRIVATE_GROUP_ID 81
#define RADIUS_ATTR_MESSAGE_AUTHENTICATOR 80

static int radius_fd = -1;
static struct event *radius_event;
static uint8_t radius_next_id;

struct radius_pkt {
	uint8_t buf[DOT1X_MAX_RADIUS_LEN];
	size_t len;
	uint8_t id;
};

static void radius_pkt_init(struct radius_pkt *pkt, uint8_t code, uint8_t id)
{
	memset(pkt, 0, sizeof(*pkt));
	pkt->buf[0] = code;
	pkt->buf[1] = id;
	pkt->len = 20;
	if (getrandom(pkt->buf + 4, 16, 0) != 16)
		for (int i = 0; i < 16; i++)
			pkt->buf[4 + i] = (uint8_t)rand();
	pkt->id = id;
}

static bool radius_pkt_add(struct radius_pkt *pkt, uint8_t type,
			   const void *data, size_t len)
{
	if (len > 253 || pkt->len + 2 + len > sizeof(pkt->buf))
		return false;
	pkt->buf[pkt->len++] = type;
	pkt->buf[pkt->len++] = len + 2;
	if (len)
		memcpy(pkt->buf + pkt->len, data, len);
	pkt->len += len;
	return true;
}

static bool radius_pkt_add_string(struct radius_pkt *pkt, uint8_t type,
				  const char *str)
{
	return radius_pkt_add(pkt, type, str, strlen(str));
}

static bool radius_pkt_add_u32(struct radius_pkt *pkt, uint8_t type,
			       uint32_t value)
{
	uint32_t net = htonl(value);

	return radius_pkt_add(pkt, type, &net, sizeof(net));
}

static bool radius_pkt_add_eap(struct radius_pkt *pkt, const uint8_t *eap,
			       size_t eap_len)
{
	while (eap_len) {
		size_t chunk = eap_len > 253 ? 253 : eap_len;

		if (!radius_pkt_add(pkt, 79, eap, chunk))
			return false;
		eap += chunk;
		eap_len -= chunk;
	}
	return true;
}

static bool radius_pkt_add_msg_auth(struct radius_pkt *pkt, const char *key)
{
	size_t off = pkt->len;
	uint8_t zero[16] = {0};
	uint8_t digest[16];

	if (!radius_pkt_add(pkt, RADIUS_ATTR_MESSAGE_AUTHENTICATOR, zero,
			    sizeof(zero)))
		return false;
	/* The RADIUS Length field must be final before HMAC calculation. */
	{
		uint16_t netlen = htons(pkt->len);

		memcpy(pkt->buf + 2, &netlen, sizeof(netlen));
	}
	hmac_md5(pkt->buf, pkt->len, (unsigned char *)key, strlen(key),
		 digest);
	memcpy(pkt->buf + off + 2, digest, sizeof(digest));
	return true;
}

static bool radius_pkt_add_user_password(struct radius_pkt *pkt, const char *pw,
					 const char *key)
{
	uint8_t hidden[128] = {0};
	size_t pw_len = strlen(pw);
	size_t len = ((pw_len + 15) / 16) * 16;
	uint8_t last[16];
	md5_ctxt ctx;

	if (len > sizeof(hidden))
		return false;

	memcpy(hidden, pw, pw_len);
	memcpy(last, pkt->buf + 4, 16);
	for (size_t off = 0; off < len; off += 16) {
		md5_init(&ctx);
		md5_loop(&ctx, key, strlen(key));
		md5_loop(&ctx, last, 16);
		md5_pad(&ctx);
		md5_result(last, &ctx);
		for (int i = 0; i < 16; i++)
			hidden[off + i] ^= last[i];
	}
	return radius_pkt_add(pkt, RADIUS_ATTR_USER_PASSWORD, hidden, len);
}

static void radius_pkt_finalize(struct radius_pkt *pkt)
{
	uint16_t len = htons(pkt->len);

	memcpy(pkt->buf + 2, &len, sizeof(len));
}

static int radius_send_raw(const struct radius_pkt *pkt, uint16_t port)
{
	struct sockaddr_in dst;

	if (radius_fd < 0 || !dot1x_global.radius.configured)
		return -1;
	memset(&dst, 0, sizeof(dst));
	dst.sin_family = AF_INET;
	dst.sin_addr = dot1x_global.radius.addr;
	dst.sin_port = htons(port);
	return sendto(radius_fd, pkt->buf, pkt->len, 0,
		      (struct sockaddr *)&dst, sizeof(dst));
}

static bool radius_verify_msg_auth(const uint8_t *buf, size_t len,
				   const uint8_t *request_auth)
{
	uint8_t copy[DOT1X_MAX_RADIUS_LEN];
	uint8_t digest[16];
	size_t off = 20;

	if (len > sizeof(copy))
		return false;
	memcpy(copy, buf, len);
	/* RFC 3579: for responses, HMAC uses the Request Authenticator. */
	memcpy(copy + 4, request_auth, 16);
	while (off + 2 <= len) {
		uint8_t type = copy[off];
		uint8_t alen = copy[off + 1];

		if (alen < 2 || off + alen > len)
			return false;
		if (type == RADIUS_ATTR_MESSAGE_AUTHENTICATOR && alen == 18) {
			memset(copy + off + 2, 0, 16);
			hmac_md5(copy, len,
				 (unsigned char *)dot1x_global.radius.key,
				 strlen(dot1x_global.radius.key), digest);
			return !memcmp(digest, buf + off + 2, 16);
		}
		off += alen;
	}
	return true; /* lenient if server did not include it */
}

static bool radius_verify_response(const uint8_t *buf, size_t len,
				   const uint8_t *request_auth)
{
	uint8_t digest[16];
	md5_ctxt ctx;

	if (len < 20)
		return false;
	md5_init(&ctx);
	md5_loop(&ctx, buf, 4);
	md5_loop(&ctx, request_auth, 16);
	md5_loop(&ctx, buf + 20, len - 20);
	md5_loop(&ctx, (unsigned char *)dot1x_global.radius.key,
		 strlen(dot1x_global.radius.key));
	md5_pad(&ctx);
	md5_result(digest, &ctx);
	return !memcmp(digest, buf + 4, 16);
}

static struct dot1x_session *radius_find_session(uint8_t id)
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next)
		for (struct dot1x_session *sess = port->sessions; sess;
		     sess = sess->next)
			if (sess->radius_id == id && sess->radius_pkt)
				return sess;
	return NULL;
}

static void radius_timer(struct event *event)
{
	struct dot1x_session *sess = EVENT_ARG(event);
	struct dot1x_port *port = sess->port;

	sess->radius_timer = NULL;
	if (!sess->radius_pkt)
		return;
	if (sess->radius_retries < dot1x_global.radius.retransmit) {
		struct sockaddr_in dst;

		sess->radius_retries++;
		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_addr = dot1x_global.radius.addr;
		dst.sin_port = htons(dot1x_global.radius.auth_port);
		(void)sendto(radius_fd, sess->radius_pkt, sess->radius_pkt_len,
			     0, (struct sockaddr *)&dst, sizeof(dst));
		event_add_timer(master, radius_timer, sess,
				dot1x_global.radius.timeout,
				&sess->radius_timer);
		return;
	}
	XFREE(MTYPE_TMP, sess->radius_pkt);
	sess->radius_pkt = NULL;
	sess->radius_pkt_len = 0;
	dot1x_pae_radius_result(port, sess, DOT1X_RADIUS_TIMEOUT, NULL, 0, 0,
				0);
}

static void radius_store_and_send(struct dot1x_session *sess,
				  struct radius_pkt *pkt, bool accounting)
{
	sess->radius_id = pkt->id;
	memcpy(sess->radius_auth, pkt->buf + 4, 16);
	XFREE(MTYPE_TMP, sess->radius_pkt);
	sess->radius_pkt = XCALLOC(MTYPE_TMP, pkt->len);
	memcpy(sess->radius_pkt, pkt->buf, pkt->len);
	sess->radius_pkt_len = pkt->len;
	sess->radius_retries = 0;
	(void)radius_send_raw(pkt, accounting ? dot1x_global.radius.acct_port
					      : dot1x_global.radius.auth_port);
	if (!accounting) {
		if (sess->radius_timer)
			event_cancel(&sess->radius_timer);
		event_add_timer(master, radius_timer, sess,
				dot1x_global.radius.timeout,
				&sess->radius_timer);
	}
}

int dot1x_radius_send_auth(struct dot1x_port *port,
			   struct dot1x_session *sess, const uint8_t *eap,
			   size_t eap_len)
{
	struct radius_pkt pkt;
	char mac[32];
	uint32_t nas_port_type = 15;
	uint32_t service_type = 2;
	uint32_t framed_protocol = 2;
	uint8_t id = radius_next_id++;

	if (!dot1x_global.radius.configured ||
	    !dot1x_global.radius.key[0]) {
		zlog_warn("dot1xd: RADIUS server/key not configured");
		dot1x_pae_radius_result(port, sess, DOT1X_RADIUS_TIMEOUT, NULL,
					0, 0, 0);
		return -1;
	}

	dot1x_mac_str(&sess->mac, mac, sizeof(mac));
	radius_pkt_init(&pkt, RADIUS_ACCESS_REQUEST, id);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_USER_NAME,
			      sess->identity[0] ? sess->identity : mac);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_IP_ADDRESS, 0);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT, port->ifindex);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT_TYPE, nas_port_type);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_CALLING_STATION_ID, mac);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_NAS_IDENTIFIER,
			      dot1x_global.nas_identifier);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_SERVICE_TYPE, service_type);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_FRAMED_PROTOCOL,
			   framed_protocol);
	if (sess->radius_state_len)
		radius_pkt_add(&pkt, RADIUS_ATTR_STATE, sess->radius_state,
			       sess->radius_state_len);
	if (eap && eap_len)
		radius_pkt_add_eap(&pkt, eap, eap_len);
	radius_pkt_add_msg_auth(&pkt, dot1x_global.radius.key);
	radius_pkt_finalize(&pkt);
	radius_store_and_send(sess, &pkt, false);
	return 0;
}

int dot1x_radius_send_mab(struct dot1x_port *port,
			  struct dot1x_session *sess)
{
	struct radius_pkt pkt;
	char mac[32];
	uint8_t id = radius_next_id++;

	if (!dot1x_global.radius.configured ||
	    !dot1x_global.radius.key[0])
		return -1;

	dot1x_mac_str(&sess->mac, mac, sizeof(mac));
	radius_pkt_init(&pkt, RADIUS_ACCESS_REQUEST, id);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_USER_NAME, mac);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_IP_ADDRESS, 0);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT, port->ifindex);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT_TYPE, 15);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_CALLING_STATION_ID, mac);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_NAS_IDENTIFIER,
			      dot1x_global.nas_identifier);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_SERVICE_TYPE, 2);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_FRAMED_PROTOCOL, 2);
	radius_pkt_add_user_password(&pkt, mac,
				     dot1x_global.radius.key);
	radius_pkt_add_msg_auth(&pkt, dot1x_global.radius.key);
	radius_pkt_finalize(&pkt);
	radius_store_and_send(sess, &pkt, false);
	return 0;
}

static void radius_handle_response(const uint8_t *buf, size_t len)
{
	struct dot1x_session *sess;
	uint8_t code = buf[0];
	uint8_t id = buf[1];
	uint8_t eap[DOT1X_MAX_EAP_LEN];
	size_t eap_len = 0;
	uint8_t state[DOT1X_MAX_STATE_LEN];
	size_t state_len = 0;
	uint16_t vlan = 0;
	uint32_t session_timeout = 0;
	size_t off = 20;

	sess = radius_find_session(id);
	if (!sess)
		return;
	{
		bool ra_ok = radius_verify_response(buf, len, sess->radius_auth);
		bool ma_ok = radius_verify_msg_auth(buf, len, sess->radius_auth);

		if (!ra_ok || !ma_ok) {
			sess->port->radius_invalid++;
			return;
		}
	}

	while (off + 2 <= len) {
		uint8_t type = buf[off];
		uint8_t alen = buf[off + 1];

		if (alen < 2 || off + alen > len)
			break;
		switch (type) {
		case 79: /* EAP-Message */
			if (eap_len + alen - 2 <= sizeof(eap)) {
				memcpy(eap + eap_len, buf + off + 2, alen - 2);
				eap_len += alen - 2;
			}
			break;
		case RADIUS_ATTR_STATE:
			if ((size_t)(alen - 2) <= sizeof(state)) {
				memcpy(state, buf + off + 2, alen - 2);
				state_len = alen - 2;
			}
			break;
		case RADIUS_ATTR_TUNNEL_PRIVATE_GROUP_ID: {
			char tmp[32] = {0};
			size_t n = alen - 2;

			if (n >= sizeof(tmp))
				n = sizeof(tmp) - 1;
			memcpy(tmp, buf + off + 2, n);
			vlan = atoi(tmp);
			break;
		}
		case RADIUS_ATTR_SESSION_TIMEOUT:
			if (alen == 6) {
				uint32_t net;

				memcpy(&net, buf + off + 2, 4);
				session_timeout = ntohl(net);
			}
			break;
		default:
			break;
		}
		off += alen;
	}

	if (sess->radius_timer)
		event_cancel(&sess->radius_timer);
	XFREE(MTYPE_TMP, sess->radius_pkt);
	sess->radius_pkt = NULL;
	sess->radius_pkt_len = 0;
	if (state_len) {
		memcpy(sess->radius_state, state, state_len);
		sess->radius_state_len = state_len;
	}

	switch (code) {
	case RADIUS_ACCESS_CHALLENGE:
		dot1x_pae_radius_result(sess->port, sess,
					DOT1X_RADIUS_CHALLENGE, eap, eap_len,
					0, 0);
		break;
	case RADIUS_ACCESS_ACCEPT:
		dot1x_pae_radius_result(sess->port, sess, DOT1X_RADIUS_ACCEPT,
					eap, eap_len, vlan,
					session_timeout);
		break;
	case RADIUS_ACCESS_REJECT:
		dot1x_pae_radius_result(sess->port, sess, DOT1X_RADIUS_REJECT,
					eap, eap_len, 0, 0);
		break;
	default:
		break;
	}
}

static void radius_read(struct event *event)
{
	uint8_t buf[DOT1X_MAX_RADIUS_LEN];
	struct sockaddr_in src;
	socklen_t slen = sizeof(src);

	(void)event;
	while (true) {
		ssize_t n = recvfrom(radius_fd, buf, sizeof(buf), MSG_DONTWAIT,
				     (struct sockaddr *)&src, &slen);
		uint16_t plen;

		if (n <= 0)
			break;
		if (n < 20 || src.sin_addr.s_addr !=
				      dot1x_global.radius.addr.s_addr)
			continue;
		memcpy(&plen, buf + 2, sizeof(plen));
		if (ntohs(plen) != (size_t)n)
			continue;
		radius_handle_response(buf, (size_t)n);
	}
	event_add_read(master, radius_read, NULL, radius_fd, &radius_event);
}

int dot1x_radius_init(struct event_loop *master_loop)
{
	struct sockaddr_in addr;

	radius_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
			   0);
	if (radius_fd < 0) {
		zlog_warn("dot1xd: cannot open RADIUS socket: %s",
			  strerror(errno));
		return -1;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = 0;
	(void)bind(radius_fd, (struct sockaddr *)&addr, sizeof(addr));
	event_add_read(master_loop, radius_read, NULL, radius_fd,
		       &radius_event);
	return 0;
}

void dot1x_radius_fini(void)
{
	if (radius_event)
		event_cancel(&radius_event);
	if (radius_fd >= 0)
		close(radius_fd);
	radius_fd = -1;
}

void dot1x_radius_cancel_session(struct dot1x_session *sess)
{
	if (!sess)
		return;
	if (sess->radius_timer)
		event_cancel(&sess->radius_timer);
	XFREE(MTYPE_TMP, sess->radius_pkt);
	sess->radius_pkt = NULL;
	sess->radius_pkt_len = 0;
	sess->radius_id = 0;
}

static void radius_acct_send(struct dot1x_session *sess, uint8_t status,
			     uint32_t cause)
{
	struct radius_pkt pkt;
	char mac[32];
	uint8_t id = radius_next_id++;

	if (!dot1x_global.accounting || !dot1x_global.radius.configured)
		return;
	dot1x_mac_str(&sess->mac, mac, sizeof(mac));
	if (!sess->acct_session_id[0])
		snprintf(sess->acct_session_id, sizeof(sess->acct_session_id),
			 "%08x%08x", (unsigned)time(NULL),
			 (unsigned)sess->session_id);
	radius_pkt_init(&pkt, RADIUS_ACCOUNTING_REQUEST, id);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_USER_NAME,
			      sess->identity[0] ? sess->identity : mac);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_IP_ADDRESS, 0);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT, sess->port->ifindex);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_NAS_PORT_TYPE, 15);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_CALLING_STATION_ID, mac);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_NAS_IDENTIFIER,
			      dot1x_global.nas_identifier);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_ACCT_STATUS_TYPE, status);
	radius_pkt_add_string(&pkt, RADIUS_ATTR_ACCT_SESSION_ID,
			      sess->acct_session_id);
	radius_pkt_add_u32(&pkt, RADIUS_ATTR_ACCT_AUTHENTIC, 1);
	if (status == 2)
		radius_pkt_add_u32(&pkt, RADIUS_ATTR_ACCT_TERMINATE_CAUSE,
				   cause);
	radius_pkt_add_msg_auth(&pkt, dot1x_global.radius.key);
	radius_pkt_finalize(&pkt);
	(void)radius_send_raw(&pkt, dot1x_global.radius.acct_port);
}

void dot1x_radius_acct_start(struct dot1x_session *sess)
{
	if (sess->acct_started)
		return;
	radius_acct_send(sess, 1, 0);
	sess->acct_started = true;
}

void dot1x_radius_acct_stop(struct dot1x_session *sess, uint32_t cause)
{
	if (!sess->acct_started)
		return;
	radius_acct_send(sess, 2, cause);
	sess->acct_started = false;
}
