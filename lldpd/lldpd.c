// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR LLDP daemon core.
 *
 * The LLDPDU codec and chassis/port data model are derived from lldpd
 * 1.0.13 (ISC).  The daemon state machine, FRR integration, ZAPI and CLI
 * are new code.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <netinet/ether.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "command.h"
#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "memory.h"
#include "monotime.h"
#include "prefix.h"
#include "privs.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"
#include "lib/version.h"

#include "lldpd.h"

DEFINE_MGROUP(LLDPD, "lldpd");
DEFINE_MTYPE(LLDPD, LLDP_CHASSIS, "lldpd chassis");
DEFINE_MTYPE(LLDPD, LLDP_MGMT, "lldpd management address");
DEFINE_MTYPE(LLDPD, LLDP_HARDWARE, "lldpd hardware");
DEFINE_MTYPE(LLDPD, LLDP_PORT_DATA, "lldpd port data");
DEFINE_MTYPE(LLDPD, LLDP_CFG_STR, "lldpd config string");

struct lldpd *lldpd;
struct event_loop *lldpd_master;
struct lldpd_global_cfg lldpd_global_cfg = {
	.enabled = false,
	.tx_interval = LLDPD_TX_INTERVAL,
	.holdtime = LLDPD_TX_HOLD,
	.reinit = 2,
	.tlv_mask = LLDP_TLV_BIT_ALL,
};
bool lldpd_debug_packets;
bool lldpd_debug_events;
bool lldpd_debug_tlv;

static struct event *lldpd_tick_ev;

static void lldpd_tx_timer(struct event *event);
static void lldpd_tick(struct event *event);
static void lldpd_neighbor_remove(struct lldpd_hardware *hw,
				  struct lldpd_port *port, bool ageout);
void lldpd_neighbor_flush(struct lldpd_hardware *hw);

static uint32_t lldpd_effective_tlv_mask(const struct lldpd_hardware *hw)
{
	return lldpd_global_cfg.tlv_mask & ~hw->tlv_disabled;
}

struct lldpd_mgmt *lldpd_alloc_mgmt(int family, void *addr, size_t addrsize,
				    u_int32_t iface)
{
	struct lldpd_mgmt *mgmt;

	if (family <= LLDPD_AF_UNSPEC || family >= LLDPD_AF_LAST)
		return NULL;
	if (addrsize > LLDPD_MGMT_MAXADDRSIZE)
		return NULL;

	mgmt = calloc(1, sizeof(*mgmt));
	if (!mgmt)
		return NULL;
	mgmt->m_family = family;
	memcpy(&mgmt->m_addr, addr, addrsize);
	mgmt->m_addrsize = addrsize;
	mgmt->m_iface = iface;
	return mgmt;
}

struct lldpd_hardware *lldpd_hardware_find(const char *ifname)
{
	struct lldpd_hardware *hw;

	if (!lldpd || !ifname)
		return NULL;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries)
		if (!strcmp(hw->h_ifname, ifname))
			return hw;
	return NULL;
}

struct lldpd_hardware *lldpd_hardware_get(const char *ifname, int ifindex)
{
	struct lldpd_hardware *hw;
	struct interface *ifp;

	hw = lldpd_hardware_find(ifname);
	if (hw) {
		if (ifindex)
			hw->h_ifindex = ifindex;
		return hw;
	}

	hw = XCALLOC(MTYPE_LLDP_HARDWARE, sizeof(*hw));
	hw->h_cfg = lldpd;
	hw->h_ifindex = ifindex;
	snprintf(hw->h_ifname, sizeof(hw->h_ifname), "%s", ifname);
	hw->h_mtu = 1500;
	hw->fd = -1;
	hw->tx_enabled = true;
	hw->rx_enabled = true;
	hw->tx_state = LLDP_TX_DISABLED;
	hw->tlv_disabled = 0;
	TAILQ_INIT(&hw->h_rports);

	hw->h_lport.p_chassis = lldpd->g_local;
	hw->h_lport.p_id_subtype = LLDP_PORTID_SUBTYPE_IFNAME;
	hw->h_lport.p_id = XSTRDUP(MTYPE_LLDP_PORT_DATA, ifname);
	hw->h_lport.p_id_len = strlen(ifname);
	hw->h_lport.p_descr = XSTRDUP(MTYPE_LLDP_PORT_DATA, ifname);
	hw->h_lport.p_tlv_mask = lldpd_effective_tlv_mask(hw);
#ifdef ENABLE_DOT1
	TAILQ_INIT(&hw->h_lport.p_vlans);
	TAILQ_INIT(&hw->h_lport.p_ppvids);
	TAILQ_INIT(&hw->h_lport.p_pids);
#endif

	TAILQ_INSERT_TAIL(&lldpd->g_hardware, hw, h_entries);

	ifp = if_lookup_by_name(ifname, VRF_DEFAULT);
	if (ifp)
		lldpd_port_update(hw);

	return hw;
}

static void lldpd_local_port_cleanup(struct lldpd_hardware *hw)
{
	XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport.p_id);
	XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport.p_descr);
	free(hw->h_lport.p_lastframe);
	hw->h_lport.p_id = NULL;
	hw->h_lport.p_descr = NULL;
	hw->h_lport.p_lastframe = NULL;
	hw->h_lport.p_chassis = NULL;
	XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lchassis_previous_id);
	XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport_previous_id);
	hw->h_lchassis_previous_id = NULL;
	hw->h_lport_previous_id = NULL;
}

void lldpd_hardware_cleanup(struct lldpd *cfg, struct lldpd_hardware *hw)
{
	(void)cfg;

	lldpd_tx_cancel(hw);
	lldpd_netdev_close(hw);
	lldpd_neighbor_flush(hw);
	lldpd_local_port_cleanup(hw);
	XFREE(MTYPE_LLDP_HARDWARE, hw);
}

void lldpd_hardware_delete(struct lldpd_hardware *hw)
{
	if (!hw)
		return;
	TAILQ_REMOVE(&lldpd->g_hardware, hw, h_entries);
	lldpd_hardware_cleanup(lldpd, hw);
}

bool lldpd_if_eligible(const char *ifname)
{
	if (!ifname || !*ifname)
		return false;
	if (!strcmp(ifname, "lo"))
		return false;
	if (!strncmp(ifname, "br", 2))
		return false;
	if (!strncmp(ifname, "vlan", 4))
		return false;
	if (!strncmp(ifname, "vrf", 3))
		return false;
	if (!strncmp(ifname, "dummy", 5))
		return false;
	if (!strncmp(ifname, "pkt-", 4))
		return false;
	return true;
}

void lldpd_port_update(struct lldpd_hardware *hw)
{
	struct interface *ifp;
	uint32_t speed = 0;
	uint8_t duplex = 0, autoneg = 0;

	if (!hw || !lldpd)
		return;

	ifp = if_lookup_by_name(hw->h_ifname, VRF_DEFAULT);
	if (!ifp)
		return;

	hw->h_ifindex = ifp->ifindex;
	hw->h_mtu = ifp->mtu ? (int)ifp->mtu : 1500;
	hw->up = !!if_is_operative(ifp);
	hw->h_flags = hw->up ? IFF_RUNNING : 0;
	if (ifp->hw_addr_len == ETHER_ADDR_LEN)
		memcpy(hw->h_lladdr, ifp->hw_addr, ETHER_ADDR_LEN);

	if (hw->h_lport.p_id)
		XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport.p_id);
	hw->h_lport.p_id = XSTRDUP(MTYPE_LLDP_PORT_DATA, ifp->name);
	hw->h_lport.p_id_len = strlen(ifp->name);
	hw->h_lport.p_id_subtype = LLDP_PORTID_SUBTYPE_IFNAME;

	if (hw->h_lport.p_descr)
		XFREE(MTYPE_LLDP_PORT_DATA, hw->h_lport.p_descr);
	if (ifp->desc && *ifp->desc)
		hw->h_lport.p_descr = XSTRDUP(MTYPE_LLDP_PORT_DATA, ifp->desc);
	else
		hw->h_lport.p_descr = XSTRDUP(MTYPE_LLDP_PORT_DATA, ifp->name);

	hw->h_lport.p_mfs = hw->h_mtu + 18;
	hw->h_lport.p_tlv_mask = lldpd_effective_tlv_mask(hw);
	hw->h_lport.p_disable_tx = !hw->tx_enabled;
	hw->h_lport.p_disable_rx = !hw->rx_enabled;

	speed = ifp->speed;
	if (speed) {
		hw->speed = speed;
		duplex = 2; /* assume full duplex for known speeds */
		autoneg = 2;
	}
	hw->duplex = duplex;
	hw->autoneg = autoneg;
	lldpd_netdev_set_macphy(hw);
}

static void lldpd_parse_chassis_mac(uint8_t mac[ETHER_ADDR_LEN])
{
	struct ethaddr ea;
	struct interface *ifp;

	memset(mac, 0, ETHER_ADDR_LEN);
	if (lldpd_global_cfg.chassis_mac &&
	    prefix_str2mac(lldpd_global_cfg.chassis_mac, &ea) != 0) {
		memcpy(mac, ea.octet, ETHER_ADDR_LEN);
		return;
	}

	ifp = if_lookup_by_name("eth0", VRF_DEFAULT);
	if (!ifp || ifp->hw_addr_len != ETHER_ADDR_LEN)
		ifp = NULL;
	if (!ifp) {
		struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);

		if (vrf)
			RB_FOREACH (ifp, if_name_head, &vrf->ifaces_by_name) {
				if (ifp->hw_addr_len == ETHER_ADDR_LEN &&
				    lldpd_if_eligible(ifp->name))
					break;
			}
	}
	if (ifp && ifp->hw_addr_len == ETHER_ADDR_LEN)
		memcpy(mac, ifp->hw_addr, ETHER_ADDR_LEN);
}

static void lldpd_add_mgmt_from_ifp(struct lldpd_chassis *chassis,
				    struct interface *ifp)
{
	struct connected *c;

	if (!ifp)
		return;

	frr_each (if_connected, ifp->connected, c) {
		if (!c->address || c->address->family != AF_INET)
			continue;
		if (IPV4_NET127(c->address->u.prefix4.s_addr))
			continue;
		struct lldpd_mgmt *m = lldpd_alloc_mgmt(
			LLDPD_AF_IPV4, &c->address->u.prefix4, 4,
			ifp->ifindex);
		if (m)
			TAILQ_INSERT_TAIL(&chassis->c_mgmt, m, m_entries);
		return;
	}
}

void lldpd_rebuild_chassis(void)
{
	struct lldpd_chassis *chassis;
	struct lldpd_hardware *hw;
	uint8_t mac[ETHER_ADDR_LEN];
	char hostname[256] = {};
	struct utsname uts = {};

	if (!lldpd)
		return;

	chassis = lldpd->g_local;
	if (!chassis) {
		chassis = XCALLOC(MTYPE_LLDP_CHASSIS, sizeof(*chassis));
		TAILQ_INIT(&chassis->c_mgmt);
		lldpd->g_local = chassis;
	}

	lldpd_chassis_mgmt_cleanup(chassis);

	lldpd_parse_chassis_mac(mac);
	chassis->c_id_subtype = LLDP_CHASSISID_SUBTYPE_LLADDR;
	chassis->c_id_len = ETHER_ADDR_LEN;
	XFREE(MTYPE_LLDP_CHASSIS, chassis->c_id);
	chassis->c_id = XMALLOC(MTYPE_LLDP_CHASSIS, ETHER_ADDR_LEN);
	memcpy(chassis->c_id, mac, ETHER_ADDR_LEN);

	XFREE(MTYPE_LLDP_CHASSIS, chassis->c_name);
	if (lldpd_global_cfg.system_name && *lldpd_global_cfg.system_name)
		chassis->c_name = XSTRDUP(MTYPE_LLDP_CHASSIS,
					  lldpd_global_cfg.system_name);
	else {
		if (gethostname(hostname, sizeof(hostname) - 1) != 0)
			snprintf(hostname, sizeof(hostname), "frr");
		chassis->c_name = XSTRDUP(MTYPE_LLDP_CHASSIS, hostname);
	}

	XFREE(MTYPE_LLDP_CHASSIS, chassis->c_descr);
	if (lldpd_global_cfg.system_descr && *lldpd_global_cfg.system_descr)
		chassis->c_descr = XSTRDUP(MTYPE_LLDP_CHASSIS,
					   lldpd_global_cfg.system_descr);
	else {
		char descr[256];

		if (uname(&uts) == 0)
			snprintf(descr, sizeof(descr),
				 "FRRouting %s on Linux %s", FRR_VERSION,
				 uts.release);
		else
			snprintf(descr, sizeof(descr), "FRRouting %s",
				 FRR_VERSION);
		chassis->c_descr = XSTRDUP(MTYPE_LLDP_CHASSIS, descr);
	}

	chassis->c_cap_available = LLDP_CAP_BRIDGE | LLDP_CAP_ROUTER;
	chassis->c_cap_enabled = LLDP_CAP_BRIDGE;
	chassis->c_ttl = lldpd_global_cfg.tx_interval *
			 lldpd_global_cfg.holdtime;

	if (lldpd_global_cfg.mgmt_configured &&
	    lldpd_global_cfg.mgmt_addr_len == 4) {
		struct lldpd_mgmt *m = lldpd_alloc_mgmt(
			LLDPD_AF_IPV4, lldpd_global_cfg.mgmt_addr, 4,
			if_lookup_by_name("lo", VRF_DEFAULT)
				? if_lookup_by_name("lo", VRF_DEFAULT)->ifindex
				: 0);
		if (m)
			TAILQ_INSERT_TAIL(&chassis->c_mgmt, m, m_entries);
	} else if (lldpd_global_cfg.mgmt_ifname) {
		lldpd_add_mgmt_from_ifp(
			chassis, if_lookup_by_name(lldpd_global_cfg.mgmt_ifname,
						   VRF_DEFAULT));
	} else {
		lldpd_add_mgmt_from_ifp(chassis,
					if_lookup_by_name("lo", VRF_DEFAULT));
		if (TAILQ_EMPTY(&chassis->c_mgmt)) {
			struct vrf *vrf = vrf_lookup_by_id(VRF_DEFAULT);

			if (vrf) {
				struct interface *loop_ifp;

				RB_FOREACH (loop_ifp, if_name_head,
					    &vrf->ifaces_by_name) {
					if (!lldpd_if_eligible(loop_ifp->name))
						continue;
					lldpd_add_mgmt_from_ifp(chassis,
								loop_ifp);
					if (!TAILQ_EMPTY(&chassis->c_mgmt))
						break;
				}
			}
		}
	}

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries)
		hw->h_lport.p_chassis = chassis;
}

void lldpd_tx_cancel(struct lldpd_hardware *hw)
{
	if (!hw)
		return;
	event_cancel(&hw->tx_event);
	hw->tx_state = LLDP_TX_DISABLED;
}

void lldpd_tx_schedule(struct lldpd_hardware *hw)
{
	uint32_t ms;

	if (!hw || !lldpd_global_cfg.enabled || !hw->up || !hw->tx_enabled ||
	    hw->fd < 0) {
		lldpd_tx_cancel(hw);
		return;
	}

	if (hw->tx_state == LLDP_TX_REINIT)
		ms = lldpd_global_cfg.reinit * 1000;
	else if (hw->tx_state == LLDP_TX_FAST)
		ms = LLDPD_FAST_TX_INTERVAL * 1000;
	else
		ms = lldpd_global_cfg.tx_interval * 1000;

	event_cancel(&hw->tx_event);
	event_add_timer_msec(lldpd_master, lldpd_tx_timer, hw, ms,
			     &hw->tx_event);
}

static void lldpd_tx_send(struct lldpd_hardware *hw)
{
	int ret;

	if (!lldpd_global_cfg.enabled || !hw->up || !hw->tx_enabled ||
	    hw->fd < 0)
		return;

	ret = lldp_send(lldpd, hw);
	if (ret) {
		zlog_warn("LLDP: send on %s failed: %s", hw->h_ifname,
			  strerror(ret));
		return;
	}
	if (lldpd_debug_packets) {
		zlog_debug("LLDP: TX %s size=%u ttl=%u", hw->h_ifname,
			   hw->h_lport.p_lastframe
				   ? (unsigned)hw->h_lport.p_lastframe->size
				   : 0,
			   lldpd->g_config.c_ttl);
	}
	hw->h_lport.p_lastchange = time(NULL);
}

static void lldpd_tx_timer(struct event *event)
{
	struct lldpd_hardware *hw = EVENT_ARG(event);

	hw->tx_event = NULL;
	if (hw->tx_state == LLDP_TX_DISABLED ||
	    !lldpd_global_cfg.enabled || !hw->up || !hw->tx_enabled)
		return;

	switch (hw->tx_state) {
	case LLDP_TX_REINIT:
		hw->tx_state = LLDP_TX_FAST;
		hw->fast_count = LLDPD_FAST_INIT;
		lldpd_tx_send(hw);
		if (hw->fast_count)
			hw->fast_count--;
		lldpd_tx_schedule(hw);
		break;
	case LLDP_TX_FAST:
		lldpd_tx_send(hw);
		if (hw->fast_count)
			hw->fast_count--;
		if (!hw->fast_count)
			hw->tx_state = LLDP_TX_ACTIVE;
		lldpd_tx_schedule(hw);
		break;
	case LLDP_TX_ACTIVE:
	case LLDP_TX_DISABLED:
	default:
		hw->tx_state = LLDP_TX_ACTIVE;
		lldpd_tx_send(hw);
		lldpd_tx_schedule(hw);
		break;
	}
}

void lldpd_hardware_start(struct lldpd_hardware *hw)
{
	if (!hw || !lldpd_global_cfg.enabled || !hw->up)
		return;
	if (!hw->tx_enabled && !hw->rx_enabled) {
		lldpd_tx_cancel(hw);
		lldpd_netdev_close(hw);
		return;
	}

	if (hw->fd < 0)
		lldpd_netdev_open(hw);
	if (hw->fd < 0)
		return;

	if (hw->tx_enabled) {
		hw->tx_state = LLDP_TX_REINIT;
		lldpd_tx_schedule(hw);
	} else
		lldpd_tx_cancel(hw);
}

void lldpd_hardware_stop(struct lldpd_hardware *hw)
{
	if (!hw)
		return;

	lldpd_tx_cancel(hw);
	lldpd_netdev_close(hw);
	lldpd_neighbor_flush(hw);
}

static void lldpd_neighbor_remove(struct lldpd_hardware *hw,
				  struct lldpd_port *port, bool ageout)
{
	struct lldpd_chassis *chassis;

	if (!port)
		return;

	TAILQ_REMOVE(&hw->h_rports, port, p_entries);
	chassis = port->p_chassis;
	if (ageout)
		hw->h_ageout_cnt++;
	hw->h_delete_cnt++;
	if (lldpd_debug_events)
		zlog_debug("LLDP: neighbor %s/%s deleted on %s",
			   chassis && chassis->c_name ? chassis->c_name : "?",
			   port->p_id ? port->p_id : "?", hw->h_ifname);
	lldpd_port_cleanup(port, 1);
	free(port);
	if (chassis && chassis->c_refcount == 0)
		lldpd_chassis_cleanup(chassis, 1);
}

void lldpd_neighbor_flush(struct lldpd_hardware *hw)
{
	struct lldpd_port *port, *next;

	if (!hw)
		return;

	for (port = TAILQ_FIRST(&hw->h_rports); port; port = next) {
		next = TAILQ_NEXT(port, p_entries);
		lldpd_neighbor_remove(hw, port, false);
	}
}

void lldpd_neighbor_age(void)
{
	struct lldpd_hardware *hw;
	time_t now = time(NULL);

	if (!lldpd)
		return;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		struct lldpd_port *port, *next;

		for (port = TAILQ_FIRST(&hw->h_rports); port; port = next) {
			next = TAILQ_NEXT(port, p_entries);
			if (port->p_ttl == 0 ||
			    now >= port->p_lastupdate + port->p_ttl)
				lldpd_neighbor_remove(hw, port, true);
		}
	}
}

static void lldpd_tick(struct event *event)
{
	(void)event;
	lldpd_neighbor_age();
	event_add_timer_msec(lldpd_master, lldpd_tick, NULL, 1000,
			     &lldpd_tick_ev);
}

static void lldpd_neighbor_update(struct lldpd_hardware *hw,
				  struct lldpd_chassis *chassis,
				  struct lldpd_port *port,
				  char *frame, size_t len)
{
	struct lldpd_port *old, *next;

	/* Same MSAP already known? */
	for (old = TAILQ_FIRST(&hw->h_rports); old; old = next) {
		next = TAILQ_NEXT(old, p_entries);
		if (old->p_protocol == port->p_protocol &&
		    old->p_id_subtype == port->p_id_subtype &&
		    old->p_id_len == port->p_id_len &&
		    !memcmp(old->p_id, port->p_id, port->p_id_len) &&
		    old->p_chassis->c_id_subtype == chassis->c_id_subtype &&
		    old->p_chassis->c_id_len == chassis->c_id_len &&
		    !memcmp(old->p_chassis->c_id, chassis->c_id,
			    chassis->c_id_len)) {
			if (port->p_ttl == 0) {
				lldpd_neighbor_remove(hw, old, false);
				lldpd_port_cleanup(port, 1);
				free(port);
				lldpd_chassis_cleanup(chassis, 1);
				return;
			}
			lldpd_neighbor_remove(hw, old, false);
			break;
		}
	}

	port->p_lastchange = port->p_lastupdate = time(NULL);
	port->p_lastframe =
		malloc(sizeof(*port->p_lastframe) + len);
	if (port->p_lastframe) {
		port->p_lastframe->size = len;
		memcpy(port->p_lastframe->frame, frame, len);
	}
	port->p_chassis = chassis;
	chassis->c_refcount = 1;
	TAILQ_INSERT_TAIL(&hw->h_rports, port, p_entries);
	hw->h_insert_cnt++;
	if (lldpd_debug_events)
		zlog_debug("LLDP: neighbor %s/%s added on %s ttl=%u",
			   chassis->c_name ? chassis->c_name : "?",
			   port->p_id ? port->p_id : "?", hw->h_ifname,
			   port->p_ttl);
}

void lldpd_recv(struct lldpd *cfg, struct lldpd_hardware *hw, char *frame,
		size_t len)
{
	struct lldpd_chassis *chassis = NULL;
	struct lldpd_port *port = NULL;
	struct lldpd_port *op;
	int ret;

	(void)cfg;

	if (!lldpd_global_cfg.enabled || !hw->rx_enabled)
		return;

	hw->h_rx_cnt++;

	for (op = TAILQ_FIRST(&hw->h_rports); op;
	     op = TAILQ_NEXT(op, p_entries)) {
		if (op->p_lastframe && op->p_lastframe->size == (int)len &&
		    !memcmp(op->p_lastframe->frame, frame, len)) {
			op->p_lastupdate = time(NULL);
			return;
		}
	}

	ret = lldp_decode(lldpd, frame, len, hw, &chassis, &port);
	if (ret != 1) {
		hw->h_rx_discarded_cnt++;
		return;
	}

	chassis->c_protocol = LLDPD_MODE_LLDP;
	port->p_protocol = LLDPD_MODE_LLDP;
	lldpd_neighbor_update(hw, chassis, port, frame, len);
}

static void lldpd_apply_common_config(void)
{
	uint32_t ttl;

	lldpd->g_config.c_tx_interval = lldpd_global_cfg.tx_interval;
	lldpd->g_config.c_tx_hold = lldpd_global_cfg.holdtime;
	lldpd->g_config.c_ttl = lldpd_global_cfg.tx_interval *
				lldpd_global_cfg.holdtime;
	lldpd->g_config.c_max_neighbors = LLDPD_MAX_NEIGHBORS;
	lldpd->g_config.c_cap_advertise = 1;
	lldpd->g_config.c_mgmt_advertise = 1;
	lldpd->g_config.c_lldp_agent_type = LLDP_AGENT_TYPE_NEAREST_BRIDGE;
	lldpd->g_config.c_bond_slave_src_mac_type =
		LLDP_BOND_SLAVE_SRC_MAC_TYPE_UNKNOWN;

	ttl = lldpd->g_config.c_ttl;
	if (ttl > 65535)
		ttl = 65535;
	lldpd->g_local->c_ttl = ttl;
}

void lldpd_apply_timers(void)
{
	struct lldpd_hardware *hw;

	if (!lldpd)
		return;

	zlog_debug("LLDP: apply timers");
	lldpd_apply_common_config();
	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries)
		lldpd_tx_schedule(hw);
}

void lldpd_apply_tlv_mask(void)
{
	struct lldpd_hardware *hw;

	if (!lldpd)
		return;

	zlog_debug("LLDP: apply tlv mask");
	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		hw->h_lport.p_tlv_mask = lldpd_effective_tlv_mask(hw);
		hw->h_lport.p_mfs = hw->h_mtu + 18;
	}
}

void lldpd_apply_config(void)
{
	struct lldpd_hardware *hw;

	if (!lldpd)
		return;

	zlog_debug("LLDP: apply config all ports");
	lldpd_apply_common_config();

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		hw->h_lport.p_tlv_mask = lldpd_effective_tlv_mask(hw);
		hw->h_lport.p_mfs = hw->h_mtu + 18;
		if (!lldpd_global_cfg.enabled) {
			lldpd_hardware_stop(hw);
			continue;
		}
		if (hw->up)
			lldpd_hardware_start(hw);
		else
			lldpd_hardware_stop(hw);
	}
}

void lldpd_start(void)
{
	lldpd = XCALLOC(MTYPE_LLDP_HARDWARE, sizeof(*lldpd));
	TAILQ_INIT(&lldpd->g_hardware);
	lldpd->g_config.c_tx_interval = lldpd_global_cfg.tx_interval;
	lldpd->g_config.c_tx_hold = lldpd_global_cfg.holdtime;
	lldpd->g_config.c_ttl = lldpd_global_cfg.tx_interval *
				lldpd_global_cfg.holdtime;
	lldpd->g_config.c_max_neighbors = LLDPD_MAX_NEIGHBORS;
	lldpd->g_config.c_cap_advertise = 1;
	lldpd->g_config.c_mgmt_advertise = 1;
	lldpd->g_config.c_lldp_agent_type = LLDP_AGENT_TYPE_NEAREST_BRIDGE;
	lldpd_rebuild_chassis();
	event_add_timer_msec(lldpd_master, lldpd_tick, NULL, 1000,
			     &lldpd_tick_ev);
}

void lldpd_stop(void)
{
	struct lldpd_hardware *hw;

	if (!lldpd)
		return;

	event_cancel(&lldpd_tick_ev);
	while ((hw = TAILQ_FIRST(&lldpd->g_hardware)) != NULL)
		lldpd_hardware_delete(hw);
	if (lldpd->g_local)
		lldpd_chassis_cleanup(lldpd->g_local, 1);
	XFREE(MTYPE_LLDP_HARDWARE, lldpd);
	lldpd = NULL;
}
