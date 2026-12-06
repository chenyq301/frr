// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LLDP zebra client: interface / switchport information and reconnect.
 */

#include <zebra.h>

#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "log.h"
#include "packet_broker.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"


#include "lldpd.h"

#define LLDP_PORT_F_UP 0x01
#define LLDP_PORT_F_ADMIN_UP 0x02
#define LLDP_PORT_F_SWITCHPORT 0x04
#define LLDP_PORT_F_BRIDGE 0x08
#define LLDP_PORT_F_BOND_MASTER 0x10
#define LLDP_PORT_F_BOND_MEMBER 0x20

#define LLDP_MODE_ACCESS 0
#define LLDP_MODE_TRUNK 1
#define LLDP_MODE_ROUTED 2

static struct zclient *lldpd_zclient;

static void lldpd_send_register(struct zclient *zclient)
{
	struct stream *s;

	if (!zclient || zclient->sock < 0)
		return;

	s = zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_LLDP_REGISTER, VRF_DEFAULT);
	stream_putc(s, 1);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zclient_send_message(zclient);
}

static void lldpd_zebra_connected(struct zclient *zclient)
{
	struct interface *ifp;
	struct zapi_packet_sub sub = {
		.version = ZAPI_PACKET_VERSION,
		.cls = ZAPI_PKT_CLASS_LLDP,
	};

	zlog_info("LLDP: connected to zebra");
	zclient_send_reg_requests(zclient, VRF_DEFAULT);
	lldpd_send_register(zclient);
	(void)zapi_packet_subscribe_send(zclient, &sub);

	/* Existing interfaces may already be present before we connect. */
	FOR_ALL_INTERFACES (vrf_lookup_by_id(VRF_DEFAULT), ifp) {
		if (!lldpd_if_eligible(ifp->name))
			continue;
		struct lldpd_hardware *hw =
			lldpd_hardware_get(ifp->name, ifp->ifindex);
		lldpd_port_update(hw);
		if (lldpd_global_cfg.enabled && hw->up)
			lldpd_hardware_start(hw);
	}
}

static int lldpd_zebra_port_update(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	char name[IFNAMSIZ] = {};
	char descr[256] = {};
	uint8_t version, op, flags, hwaddr_len, duplex, autoneg, mode;
	uint8_t hwaddr[ETHER_ADDR_LEN] = {};
	uint8_t trunk_map[512] = {};
	uint16_t name_len, descr_len, access_vlan, native_vlan, pvid;
	uint32_t ifindex, mtu, speed;
	struct lldpd_hardware *hw;

	(void)cmd;
	(void)length;
	(void)vrf_id;

	STREAM_GETC(s, version);
	if (version != 1)
		return -1;
	STREAM_GETC(s, op);
	STREAM_GETW(s, name_len);
	if (name_len == 0 || name_len >= IFNAMSIZ)
		return -1;
	STREAM_GET(name, s, name_len);
	name[name_len] = '\0';
	if (!lldpd_if_eligible(name))
		return 0;
	STREAM_GETW(s, descr_len);
	if (descr_len >= sizeof(descr))
		return -1;
	if (descr_len)
		STREAM_GET(descr, s, descr_len);
	descr[descr_len] = '\0';
	STREAM_GETL(s, ifindex);
	STREAM_GETC(s, flags);
	STREAM_GETC(s, hwaddr_len);
	if (hwaddr_len > ETHER_ADDR_LEN)
		return -1;
	if (hwaddr_len)
		STREAM_GET(hwaddr, s, hwaddr_len);
	STREAM_GETL(s, mtu);
	STREAM_GETL(s, speed);
	STREAM_GETC(s, duplex);
	STREAM_GETC(s, autoneg);
	STREAM_GETW(s, access_vlan);
	STREAM_GETW(s, native_vlan);
	STREAM_GETW(s, pvid);
	STREAM_GETC(s, mode);
	STREAM_GET(trunk_map, s, sizeof(trunk_map));

	hw = lldpd_hardware_find(name);
	if (op == 2) { /* DELETE */
		if (hw)
			lldpd_hardware_delete(hw);
		return 0;
	}

	hw = lldpd_hardware_get(name, ifindex);
	if (!hw)
		return -1;

	hw->configured = true;
	hw->h_ifindex = ifindex;
	hw->h_mtu = mtu ? (int)mtu : 1500;
	hw->up = !!(flags & LLDP_PORT_F_UP);
	hw->h_flags = hw->up ? IFF_RUNNING : 0;
	hw->speed = speed;
	hw->duplex = duplex;
	hw->autoneg = autoneg;
	if (hwaddr_len == ETHER_ADDR_LEN)
		memcpy(hw->h_lladdr, hwaddr, ETHER_ADDR_LEN);
	hw->h_lport.p_mfs = hw->h_mtu + 18;

	if (descr_len) {
		XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport.p_descr);
		hw->h_lport.p_descr = XSTRDUP(MTYPE_LLDP_PORT_DATA, descr);
	}

#ifdef ENABLE_DOT1
	if (mode == LLDP_MODE_ACCESS || mode == LLDP_MODE_TRUNK)
		hw->h_lport.p_pvid = pvid;
	else
		hw->h_lport.p_pvid = 0;
#endif
	(void)access_vlan;
	(void)native_vlan;
	(void)trunk_map;

	hw->h_lport.p_tlv_mask = lldpd_global_cfg.tlv_mask &
				 ~hw->tlv_disabled;
	lldpd_netdev_set_macphy(hw);

	if (lldpd_debug_events)
		zlog_debug("LLDP: port %s ifindex=%u up=%u pvid=%u speed=%u mode=%u",
			   hw->h_ifname, hw->h_ifindex, hw->up, pvid, speed,
			   mode);

	lldpd_rebuild_chassis();
	if (lldpd_global_cfg.enabled && hw->up)
		lldpd_hardware_start(hw);
	else
		lldpd_hardware_stop(hw);

	return 0;

stream_failure:
	return -1;
}

static int lldpd_ifp_real(struct interface *ifp)
{
	struct lldpd_hardware *hw;

	if (!lldpd_if_eligible(ifp->name) || ifp->ifindex == IFINDEX_INTERNAL)
		return 0;

	hw = lldpd_hardware_get(ifp->name, ifp->ifindex);
	lldpd_port_update(hw);
	lldpd_rebuild_chassis();
	if (lldpd_global_cfg.enabled && hw->up)
		lldpd_hardware_start(hw);
	return 0;
}

static int lldpd_ifp_up(struct interface *ifp)
{
	struct lldpd_hardware *hw;

	if (!lldpd_if_eligible(ifp->name))
		return 0;

	hw = lldpd_hardware_find(ifp->name);
	if (!hw)
		hw = lldpd_hardware_get(ifp->name, ifp->ifindex);
	lldpd_port_update(hw);
	hw->up = true;
	if (lldpd_global_cfg.enabled)
		lldpd_hardware_start(hw);
	return 0;
}

static int lldpd_ifp_down(struct interface *ifp)
{
	struct lldpd_hardware *hw = lldpd_hardware_find(ifp->name);

	if (!hw)
		return 0;
	hw->up = false;
	lldpd_hardware_stop(hw);
	return 0;
}

static int lldpd_ifp_unreal(struct interface *ifp)
{
	struct lldpd_hardware *hw = lldpd_hardware_find(ifp->name);

	if (hw)
		lldpd_hardware_delete(hw);
	return 0;
}

static int lldpd_packet_rx(ZAPI_CALLBACK_ARGS)
{
	uint8_t frame[2048];
	char ifname[IFNAMSIZ] = {};
	struct zapi_packet_rx rx;
	struct lldpd_hardware *hw;

	if (zapi_packet_rx_decode(zclient->ibuf, &rx, frame, sizeof(frame)) <
	    0) {
		zlog_warn("LLDP: malformed packet RX message");
		return -1;
	}
	if (rx.cls != ZAPI_PKT_CLASS_LLDP)
		return 0;
	if (!if_indextoname(rx.ifindex, ifname))
		return 0;

	hw = lldpd_hardware_find(ifname);
	if (!hw)
		return 0;

	lldpd_broker_active = true;
	if (lldpd_debug_packets)
		zlog_debug("LLDP: broker RX %s size=%u", ifname, rx.len);
	lldpd_recv(lldpd, hw, (char *)frame, rx.len);
	return 0;
}

void lldpd_zebra_init(void)
{
	static zclient_handler *const lldp_handlers[] = {
		[ZEBRA_LLDP_PORT] = lldpd_zebra_port_update,
		[ZEBRA_PACKET_RX] = lldpd_packet_rx,
	};

	zlog_debug("LLDP: zebra init");
	lldpd_zclient = zclient_new(lldpd_master, &zclient_options_default,
				    lldp_handlers,
				    array_size(lldp_handlers));
	if (!lldpd_zclient) {
		zlog_err("LLDP: failed to create zclient");
		return;
	}

	hook_register_prio(if_real, 0, lldpd_ifp_real);
	hook_register_prio(if_up, 0, lldpd_ifp_up);
	hook_register_prio(if_down, 0, lldpd_ifp_down);
	hook_register_prio(if_unreal, 0, lldpd_ifp_unreal);

	zclient_init(lldpd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &lldpd_privs);
	lldpd_zclient->zebra_connected = lldpd_zebra_connected;
	zlog_debug("LLDP: zebra client initialized");
}

void lldpd_zebra_stop(void)
{
	if (!lldpd_zclient)
		return;
	zclient_stop(lldpd_zclient);
	zclient_free(lldpd_zclient);
	lldpd_zclient = NULL;
}
