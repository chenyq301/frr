// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra -> lldpd interface/switchport information.
 */

#include <zebra.h>

#include <netinet/if_ether.h>

#include "if.h"
#include "log.h"
#include "stream.h"
#include "vrf.h"

#include "zebra/interface.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_lldp.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_switch.h"
#include "zebra/zserv.h"

#define ZEBRA_LLDP_F_UP 0x01
#define ZEBRA_LLDP_F_ADMIN_UP 0x02
#define ZEBRA_LLDP_F_SWITCHPORT 0x04
#define ZEBRA_LLDP_F_BRIDGE 0x08
#define ZEBRA_LLDP_F_BOND_MASTER 0x10
#define ZEBRA_LLDP_F_BOND_MEMBER 0x20

static void lldp_trunk_map(const struct zebra_switchport *cfg,
			   uint8_t map[512])
{
	memset(map, 0, 512);
	if (!cfg || !bf_is_inited(cfg->trunk_allow))
		return;
	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++)
		if (bf_test_index(cfg->trunk_allow, vid))
			map[vid / 8] |= (1u << (vid % 8));
}

static void zebra_lldp_send_port(struct zserv *client, struct interface *ifp,
				 uint8_t op)
{
	struct stream *s;
	struct zebra_if *zif = ifp->info;
	const struct zebra_switchport *sp = zif ? &zif->switchport : NULL;
	uint8_t flags = 0, mode = 2, hwaddr_len = 0;
	uint16_t access_vlan = 0, native_vlan = 0, pvid = 0;
	uint8_t trunk_map[512];
	uint16_t name_len, descr_len;
	const char *descr;

	if (!client || !ifp)
		return;

	s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	zclient_create_header(s, ZEBRA_LLDP_PORT, ifp->vrf->vrf_id);

	if (if_is_operative(ifp))
		flags |= ZEBRA_LLDP_F_UP;
	if (if_is_up(ifp))
		flags |= ZEBRA_LLDP_F_ADMIN_UP;

	if (sp && sp->enabled) {
		flags |= ZEBRA_LLDP_F_SWITCHPORT;
		mode = sp->mode == ZEBRA_SWITCHPORT_MODE_TRUNK ? 1 : 0;
		access_vlan = sp->access_vlan;
		native_vlan = sp->native_vlan;
		if (mode == 0)
			pvid = sp->access_vlan;
		else
			pvid = sp->native_vlan ? sp->native_vlan : 1;
	}
	lldp_trunk_map(sp, trunk_map);

	name_len = strlen(ifp->name);
	stream_putc(s, 1); /* version */
	stream_putc(s, op);
	stream_putw(s, name_len);
	stream_put(s, ifp->name, name_len);

	descr = ifp->desc ? ifp->desc : "";
	descr_len = strlen(descr);
	if (descr_len > 255)
		descr_len = 255;
	stream_putw(s, descr_len);
	stream_put(s, descr, descr_len);

	stream_putl(s, ifp->ifindex);
	stream_putc(s, flags);
	hwaddr_len = ifp->hw_addr_len == ETHER_ADDR_LEN ? ETHER_ADDR_LEN : 0;
	stream_putc(s, hwaddr_len);
	if (hwaddr_len)
		stream_put(s, ifp->hw_addr, hwaddr_len);
	stream_putl(s, ifp->mtu);
	stream_putl(s, ifp->speed);
	stream_putc(s, 0); /* duplex unknown */
	stream_putc(s, 0); /* autoneg unknown */
	stream_putw(s, access_vlan);
	stream_putw(s, native_vlan);
	stream_putw(s, pvid);
	stream_putc(s, mode);
	stream_put(s, trunk_map, sizeof(trunk_map));
	stream_putw_at(s, 0, stream_get_endp(s));

	zserv_send_message(client, s);
}

static void zebra_lldp_send_snapshot(struct zserv *client)
{
	struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);
	struct interface *ifp;

	if (!vrf)
		return;
	FOR_ALL_INTERFACES (vrf, ifp)
		zebra_lldp_send_port(client, ifp, 0);
}

void zread_lldp_register(struct zserv *client, struct zmsghdr *hdr,
			 struct stream *msg, struct zebra_vrf *zvrf)
{
	uint8_t version;

	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != 1)
		return;

	client->lldp_registered = true;
	zebra_lldp_send_snapshot(client);
	return;

stream_failure:
	return;
}

void zebra_lldp_port_update(struct interface *ifp)
{
	struct zserv *client;

	if (!ifp || !ifp->info)
		return;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		if (!client->lldp_registered || client->is_closed)
			continue;
		zebra_lldp_send_port(client, ifp, 1);
	}
}

void zebra_lldp_port_delete(struct interface *ifp)
{
	struct zserv *client;

	if (!ifp)
		return;

	frr_each (zserv_client_list, &zrouter.client_list, client) {
		if (!client->lldp_registered || client->is_closed)
			continue;
		zebra_lldp_send_port(client, ifp, 2);
	}
}

void zebra_lldp_init(void)
{
}

void zebra_lldp_fini(void)
{
}
