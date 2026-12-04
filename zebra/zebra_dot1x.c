// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra 802.1X state cache and HAL adaptation.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"

#include "zebra/interface.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_dot1x.h"
#include "zebra/zebra_switch.h"
#include "zebra/zserv.h"

struct zebra_dot1x_port {
	struct zebra_dot1x_port *next;
	char port[IFNAMSIZ];
	uint32_t ifindex;
	uint8_t mode;
	bool authorized;
	uint16_t original_vlan;
	uint16_t assigned_vlan;
	struct ethaddr mac;
};

static struct zebra_dot1x_port *zebra_dot1x_ports;

static struct zebra_dot1x_port *zebra_dot1x_find(const char *name)
{
	for (struct zebra_dot1x_port *p = zebra_dot1x_ports; p; p = p->next)
		if (!strcmp(p->port, name))
			return p;
	return NULL;
}

static struct zebra_dot1x_port *zebra_dot1x_get(const char *name)
{
	struct zebra_dot1x_port *p = zebra_dot1x_find(name);

	if (p)
		return p;
	p = XCALLOC(MTYPE_TMP, sizeof(*p));
	snprintf(p->port, sizeof(p->port), "%s", name);
	p->next = zebra_dot1x_ports;
	zebra_dot1x_ports = p;
	return p;
}


void zread_dot1x_port_state(ZAPI_HANDLER_ARGS)
{
	char name[IFNAMSIZ], reason[64];
	uint16_t name_len, session_count;
	uint8_t version, mode, authorized, reason_len;
	uint32_t ifindex;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_dot1x_port *p;
	struct zebra_switch_dot1x_state st = {0};

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != 1)
		goto stream_failure;
	STREAM_GETW(msg, name_len);
	if (name_len == 0 || name_len >= sizeof(name))
		goto stream_failure;
	STREAM_GET(name, msg, name_len);
	name[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETC(msg, mode);
	STREAM_GETC(msg, authorized);
	STREAM_GETW(msg, session_count);
	STREAM_GETC(msg, reason_len);
	if (reason_len >= sizeof(reason))
		goto stream_failure;
	if (reason_len)
		STREAM_GET(reason, msg, reason_len);
	reason[reason_len] = '\0';

	ifp = if_lookup_by_name(name, VRF_DEFAULT);
	if (!ifp || !ifp->info)
		return;
	zif = ifp->info;
	if (!zif->switchport.enabled)
		return;

	p = zebra_dot1x_get(name);
	p->ifindex = ifindex;
	p->mode = mode;
	p->authorized = authorized;

	snprintf(st.port, sizeof(st.port), "%s", name);
	st.ifindex = ifindex;
	st.mode = mode;
	st.authorized = authorized;
	st.session_count = session_count;

	if (!p->original_vlan)
		p->original_vlan = zif->switchport.access_vlan;

	if (authorized) {
		uint16_t vlan = p->assigned_vlan ?
					p->assigned_vlan :
					zif->switchport.access_vlan;
		p->original_vlan = zif->switchport.access_vlan;

		(void)zebra_switch_hal_dot1x_apply(
			ZEBRA_SWITCH_HAL_DOT1X_PORT_AUTH, &st);
		if (vlan) {
			st.vlan = vlan;
			(void)zebra_switch_hal_dot1x_apply(
				ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN, &st);
		}
	} else {
		(void)zebra_switch_hal_dot1x_apply(
			ZEBRA_SWITCH_HAL_DOT1X_PORT_UNAUTH, &st);
		p->assigned_vlan = 0;
	}

	zlog_debug("zebra: DOT1X %s mode=%u auth=%s sessions=%u (%s)", name,
		   mode, authorized ? "yes" : "no", session_count, reason);
	return;

stream_failure:
	zlog_warn("zebra: malformed DOT1X_PORT_STATE");
}

void zread_dot1x_session(ZAPI_HANDLER_ARGS)
{
	char name[IFNAMSIZ], acl[64];
	uint16_t name_len, vlan;
	uint32_t ifindex, session_id, session_timeout;
	uint8_t version, action, authorized, state, acl_len;
	struct ethaddr mac;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_dot1x_port *p;
	struct zebra_switch_dot1x_state st = {0};

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != 1)
		goto stream_failure;
	STREAM_GETW(msg, name_len);
	if (name_len == 0 || name_len >= sizeof(name))
		goto stream_failure;
	STREAM_GET(name, msg, name_len);
	name[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETC(msg, action);
	STREAM_GETC(msg, authorized);
	STREAM_GETC(msg, state);
	STREAM_GET(mac.octet, msg, 6);
	STREAM_GETW(msg, vlan);
	STREAM_GETL(msg, session_id);
	STREAM_GETL(msg, session_timeout);
	STREAM_GETC(msg, acl_len);
	if (acl_len >= sizeof(acl))
		goto stream_failure;
	if (acl_len)
		STREAM_GET(acl, msg, acl_len);
	acl[acl_len] = '\0';

	ifp = if_lookup_by_name(name, VRF_DEFAULT);
	if (!ifp || !ifp->info)
		return;
	zif = ifp->info;
	if (!zif->switchport.enabled)
		return;

	p = zebra_dot1x_get(name);
	snprintf(st.port, sizeof(st.port), "%s", name);
	st.ifindex = ifindex;
	st.mode = p->mode;
	st.authorized = authorized;
	st.vlan = vlan;
	st.mac = mac;

	if (action == 1 || !authorized) {
		(void)zebra_switch_hal_dot1x_apply(
			ZEBRA_SWITCH_HAL_DOT1X_FDB_DEL, &st);
		zlog_debug("zebra: DOT1X session del %s %02x:%02x:%02x:%02x:%02x:%02x",
			   name, mac.octet[0], mac.octet[1], mac.octet[2],
			   mac.octet[3], mac.octet[4], mac.octet[5]);
		return;
	}

	if (!p->original_vlan)
		p->original_vlan = zif->switchport.access_vlan;
	(void)zebra_switch_hal_dot1x_apply(
		ZEBRA_SWITCH_HAL_DOT1X_FDB_ADD, &st);
	if (vlan && vlan != p->assigned_vlan) {
		(void)zebra_switch_hal_dot1x_apply(
			ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN, &st);
		p->assigned_vlan = vlan;
	}
	zlog_debug("zebra: DOT1X session add %s %02x:%02x:%02x:%02x:%02x:%02x vlan=%u",
		   name, mac.octet[0], mac.octet[1], mac.octet[2], mac.octet[3],
		   mac.octet[4], mac.octet[5], vlan);
	return;

stream_failure:
	zlog_warn("zebra: malformed DOT1X_SESSION");
}

void zread_dot1x_vlan(ZAPI_HANDLER_ARGS)
{
	char name[IFNAMSIZ];
	uint16_t name_len, vlan;
	uint32_t ifindex;
	uint8_t version, pvid;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_dot1x_port *p;
	struct zebra_switch_dot1x_state st = {0};

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != 1)
		goto stream_failure;
	STREAM_GETW(msg, name_len);
	if (name_len == 0 || name_len >= sizeof(name))
		goto stream_failure;
	STREAM_GET(name, msg, name_len);
	name[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETW(msg, vlan);
	STREAM_GETC(msg, pvid);

	ifp = if_lookup_by_name(name, VRF_DEFAULT);
	if (!ifp || !ifp->info)
		return;
	zif = ifp->info;
	if (!zif->switchport.enabled)
		return;

	p = zebra_dot1x_get(name);
	if (!p->original_vlan)
		p->original_vlan = zif->switchport.access_vlan;
	snprintf(st.port, sizeof(st.port), "%s", name);
	st.ifindex = ifindex;
	st.vlan = vlan;
	(void)zebra_switch_hal_dot1x_apply(
		ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN, &st);
	p->assigned_vlan = vlan;
	zlog_debug("zebra: DOT1X vlan %s -> %u", name, vlan);
	return;

stream_failure:
	zlog_warn("zebra: malformed DOT1X_VLAN");
}

void zread_dot1x_acl(ZAPI_HANDLER_ARGS)
{
	char name[IFNAMSIZ], acl[64];
	uint16_t name_len;
	uint32_t ifindex;
	uint8_t version, dir, acl_len;
	struct zebra_switch_dot1x_state st = {0};

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != 1)
		goto stream_failure;
	STREAM_GETW(msg, name_len);
	if (name_len == 0 || name_len >= sizeof(name))
		goto stream_failure;
	STREAM_GET(name, msg, name_len);
	name[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETC(msg, dir);
	STREAM_GETC(msg, acl_len);
	if (acl_len >= sizeof(acl))
		goto stream_failure;
	if (acl_len)
		STREAM_GET(acl, msg, acl_len);
	acl[acl_len] = '\0';

	snprintf(st.port, sizeof(st.port), "%s", name);
	st.ifindex = ifindex;
	st.acl_dir = dir;
	snprintf(st.acl, sizeof(st.acl), "%s", acl);
	(void)zebra_switch_hal_dot1x_apply(ZEBRA_SWITCH_HAL_DOT1X_ACL, &st);
	return;

stream_failure:
	zlog_warn("zebra: malformed DOT1X_ACL");
}

void zebra_dot1x_init(void)
{
	zebra_dot1x_ports = NULL;
}

void zebra_dot1x_fini(void)
{
	struct zebra_dot1x_port *p, *n;

	for (p = zebra_dot1x_ports; p; p = n) {
		n = p->next;
		XFREE(MTYPE_TMP, p);
	}
	zebra_dot1x_ports = NULL;
}
