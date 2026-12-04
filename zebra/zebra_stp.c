// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra STP/RSTP/MSTP state cache and HAL expansion.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"

#include "zebra/interface.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_stp.h"
#include "zebra/zebra_switch.h"
#include "zebra/zapi_msg.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_STP_LAST, "zebra STP last state");

struct zebra_stp_last {
	struct zebra_stp_last *next;
	char port[IFNAMSIZ];
	uint16_t mstid;
	uint16_t vlan;
	uint8_t state;
	uint8_t role;
};

static uint8_t zebra_stp_vlan_map[ZEBRA_STP_MAX_MSTID + 1]
				 [ZEBRA_STP_VLAN_BYTES];
static bool zebra_stp_map_valid[ZEBRA_STP_MAX_MSTID + 1];
static struct zebra_stp_last *zebra_stp_last;

static struct zebra_stp_last *zebra_stp_last_find(const char *port,
						  uint16_t mstid,
						  uint16_t vlan)
{
	struct zebra_stp_last *l;

	for (l = zebra_stp_last; l; l = l->next)
		if (!strcmp(l->port, port) && l->mstid == mstid &&
		    l->vlan == vlan)
			return l;
	return NULL;
}

static bool zebra_stp_should_send(const char *port, uint16_t mstid,
				  uint16_t vlan, uint8_t state, uint8_t role)
{
	struct zebra_stp_last *l = zebra_stp_last_find(port, mstid, vlan);

	if (l && l->state == state && l->role == role)
		return false;
	if (!l) {
		l = XCALLOC(MTYPE_ZEBRA_STP_LAST, sizeof(*l));
		snprintf(l->port, sizeof(l->port), "%s", port);
		l->mstid = mstid;
		l->vlan = vlan;
		l->next = zebra_stp_last;
		zebra_stp_last = l;
	}
	l->state = state;
	l->role = role;
	return true;
}

void zebra_stp_init(void)
{
	memset(zebra_stp_map_valid, 0, sizeof(zebra_stp_map_valid));
	zebra_stp_last = NULL;
}

void zebra_stp_fini(void)
{
	struct zebra_stp_last *l, *n;

	for (l = zebra_stp_last; l; l = n) {
		n = l->next;
		XFREE(MTYPE_ZEBRA_STP_LAST, l);
	}
	zebra_stp_last = NULL;
}

void zread_stp_vlan_map(ZAPI_HANDLER_ARGS)
{
	uint8_t version;
	uint16_t mstid;

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	STREAM_GETW(msg, mstid);
	if (version != 1 || mstid > ZEBRA_STP_MAX_MSTID)
		goto stream_failure;

	STREAM_GET(zebra_stp_vlan_map[mstid], msg, ZEBRA_STP_VLAN_BYTES);
	zebra_stp_map_valid[mstid] = true;
	zlog_info("zebra: STP VLAN map received for MST%u", mstid);
	return;

stream_failure:
	zlog_warn("zebra: malformed STP VLAN map");
}

void zread_stp_state(ZAPI_HANDLER_ARGS)
{
	char port[IFNAMSIZ];
	uint16_t name_len, mstid;
	uint32_t ifindex;
	uint8_t version, up, state, role, edge, p2p;
	struct interface *ifp;
	struct zebra_if *zif;
	struct zebra_switch_stp_state st;
	uint16_t vlan;

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	STREAM_GETW(msg, name_len);
	if (version != 1 || name_len == 0 || name_len >= IFNAMSIZ)
		goto stream_failure;
	STREAM_GET(port, msg, name_len);
	port[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETC(msg, up);
	STREAM_GETW(msg, mstid);
	STREAM_GETC(msg, state);
	STREAM_GETC(msg, role);
	STREAM_GETC(msg, edge);
	STREAM_GETC(msg, p2p);

	if (mstid > ZEBRA_STP_MAX_MSTID || !zebra_stp_map_valid[mstid])
		return;

	ifp = if_lookup_by_name(port, VRF_DEFAULT);
	if (!ifp || !ifp->info)
		return;
	zif = ifp->info;
	if (!zif->switchport.enabled)
		return;

	memset(&st, 0, sizeof(st));
	snprintf(st.bridge, sizeof(st.bridge), "br0");
	snprintf(st.port, sizeof(st.port), "%s", port);
	st.ifindex = ifindex;
	st.mstid = mstid;
	st.role = role;
	st.state = state;
	st.edge = edge;
	st.p2p = p2p;

	for (vlan = 1; vlan <= 4094; vlan++) {
		if (!(zebra_stp_vlan_map[mstid][vlan / 8] &
		      (1u << (vlan % 8))))
			continue;
		if (!zebra_switchport_vlan_contains(&zif->switchport, vlan))
			continue;
		if (!zebra_stp_should_send(port, mstid, vlan, state, role))
			continue;
		st.vlan = vlan;
		if (state != 3)
			zebra_fdb_flush_port_vlan(ifindex, vlan);
		(void)zebra_switch_hal_stp_apply(
			ZEBRA_SWITCH_HAL_STP_PORT_VLAN_STATE, &st);
	}

	return;

stream_failure:
	zlog_warn("zebra: malformed STP state update");
}

void zread_stp_fdb_flush(ZAPI_HANDLER_ARGS)
{
	char port[IFNAMSIZ];
	uint16_t name_len, mstid;
	uint32_t ifindex;
	uint8_t version;
	struct zebra_switch_stp_state st;

	(void)client;
	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	STREAM_GETW(msg, name_len);
	if (version != 1 || name_len == 0 || name_len >= IFNAMSIZ)
		goto stream_failure;
	STREAM_GET(port, msg, name_len);
	port[name_len] = '\0';
	STREAM_GETL(msg, ifindex);
	STREAM_GETW(msg, mstid);

	memset(&st, 0, sizeof(st));
	snprintf(st.bridge, sizeof(st.bridge), "br0");
	snprintf(st.port, sizeof(st.port), "%s", port);
	st.ifindex = ifindex;
	st.mstid = mstid;
	if (ifindex)
		zebra_fdb_flush_port(ifindex);
	else
		zebra_fdb_flush_all_dynamic();
	(void)zebra_switch_hal_stp_apply(ZEBRA_SWITCH_HAL_STP_FDB_FLUSH, &st);
	return;

stream_failure:
	zlog_warn("zebra: malformed STP FDB flush");
}
