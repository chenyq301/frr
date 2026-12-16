// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switch HAL adaptation layer.
 *
 * This is currently a debug-only stub.  Real switch SDK / netlink / ASIC
 * programming belongs here so the CLI and logic layers stay platform
 * independent.
 */

#include <zebra.h>

#include <linux/if_bridge.h>
#include <linux/if_link.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "if.h"
#include "log.h"
#include "netlink_parser.h"
#include "privs.h"
#include "vrf.h"

#include "zebra/interface.h"
#include "zebra/debug.h"
#include "zebra/kernel_netlink.h"
#include "hsl/hsl_lag.h"
#include "hsl/hsl_vlan.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_debug.h"

#ifndef BOND_MODE_XOR
#define BOND_MODE_XOR 2
#endif

#ifndef RTM_NEWVLAN
#define RTM_NEWVLAN 112
#endif
#ifndef IFLA_BR_STP_STATE
#define IFLA_BR_STP_STATE 5
#endif
#ifndef IFLA_BR_VLAN_FILTERING
#define IFLA_BR_VLAN_FILTERING 7
#endif
#ifndef IFLA_BR_FDB_FLUSH
#define IFLA_BR_FDB_FLUSH 21
#endif
#ifndef NLM_F_BULK
#define NLM_F_BULK 0x200
#endif
#ifndef NDA_NDM_STATE_MASK
#define NDA_NDM_STATE_MASK 16
#endif
#ifndef NDA_NDM_FLAGS_MASK
#define NDA_NDM_FLAGS_MASK 17
#endif
#define SWITCH_HSL_VLANDB_ENTRY 1
#define SWITCH_HSL_VLANDB_ENTRY_INFO 1
#define SWITCH_HSL_VLANDB_ENTRY_STATE 3
#define SWITCH_HSL_BRIDGE_VLAN_INFO_PVID 2
#define SWITCH_HSL_BRIDGE_VLAN_INFO_UNTAGGED 4

struct switch_hal_br_vlan_msg {
	uint8_t family;
	uint8_t reserved1;
	uint16_t reserved2;
	uint32_t ifindex;
};

static const char *switch_hal_port_op_name(enum zebra_switch_hal_port_op op)
{
	switch (op) {
	case ZEBRA_SWITCH_HAL_PORT_ENABLE:
		return "PORT_ENABLE";
	case ZEBRA_SWITCH_HAL_PORT_DISABLE:
		return "PORT_DISABLE";
	case ZEBRA_SWITCH_HAL_PORT_MODE:
		return "PORT_MODE";
	case ZEBRA_SWITCH_HAL_ACCESS_VLAN:
		return "ACCESS_VLAN";
	case ZEBRA_SWITCH_HAL_TRUNK_ALLOW_ADD:
		return "TRUNK_ALLOW_ADD";
	case ZEBRA_SWITCH_HAL_TRUNK_ALLOW_DEL:
		return "TRUNK_ALLOW_DEL";
	case ZEBRA_SWITCH_HAL_TRUNK_NATIVE_VLAN:
		return "TRUNK_NATIVE_VLAN";
	case ZEBRA_SWITCH_HAL_TRUNK_CLEAR:
		return "TRUNK_CLEAR";
	}

	return "UNKNOWN";
}

static const char *switch_hal_vlan_op_name(enum zebra_switch_hal_vlan_op op)
{
	switch (op) {
	case ZEBRA_SWITCH_HAL_VLAN_CREATE:
		return "VLAN_CREATE";
	case ZEBRA_SWITCH_HAL_VLAN_DELETE:
		return "VLAN_DELETE";
	}

	return "UNKNOWN";
}

static const char *switch_hal_svi_op_name(enum zebra_switch_hal_svi_op op)
{
	switch (op) {
	case ZEBRA_SWITCH_HAL_SVI_CREATE:
		return "SVI_CREATE";
	case ZEBRA_SWITCH_HAL_SVI_DELETE:
		return "SVI_DELETE";
	case ZEBRA_SWITCH_HAL_SVI_MEMBERS_UPDATE:
		return "SVI_MEMBERS_UPDATE";
	}

	return "UNKNOWN";
}

#define SWITCH_HSL_BRIDGE "br0"
#define SWITCH_HSL_VLAN_BYTES ((4094 + 8) / 8)

struct switch_hal_port_vlan {
	struct switch_hal_port_vlan *next;
	char name[IFNAMSIZ];
	bool in_bridge;
	uint16_t pvid;
	uint8_t map[SWITCH_HSL_VLAN_BYTES];
};

static struct switch_hal_port_vlan *switch_hal_ports;

static struct switch_hal_port_vlan *switch_hal_port_get(const char *name)
{
	struct switch_hal_port_vlan *p;

	for (p = switch_hal_ports; p; p = p->next)
		if (!strcmp(p->name, name))
			return p;
	p = XCALLOC(MTYPE_TMP, sizeof(*p));
	snprintf(p->name, sizeof(p->name), "%s", name);
	p->next = switch_hal_ports;
	switch_hal_ports = p;
	return p;
}

static bool switch_hal_map_test(const uint8_t *map, uint16_t vlan)
{
	return !!(map[vlan / 8] & (1u << (vlan % 8)));
}

static void switch_hal_map_set(uint8_t *map, uint16_t vlan)
{
	map[vlan / 8] |= (1u << (vlan % 8));
}

static int switch_hal_nl_talk(struct nlmsghdr *n)
{
	struct zebra_ns *zns = zebra_ns_lookup(NS_DEFAULT);
	int ret;

	if (!zns)
		return -1;
	for (int i = 0; i < 10; i++) {
		ret = netlink_talk(netlink_talk_filter, n, &zns->netlink_cmd,
				   zns, false, NULL, NULL);
		if (ret >= 0 || errno != EAGAIN)
			return ret;
		usleep(10000);
	}
	return ret;
}

static struct rtattr *switch_hal_nest_plain(struct nlmsghdr *n,
					   unsigned int maxlen, int type)
{
	struct rtattr *nest = NLMSG_TAIL(n);

	if (!nl_attr_put(n, maxlen, type, NULL, 0))
		return NULL;

	return nest;
}

static int switch_hal_link_set_state(uint32_t ifindex, bool up)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
	} req;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_NEWLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = ifindex;
	req.ifm.ifi_flags = up ? IFF_UP : 0;
	req.ifm.ifi_change = IFF_UP;
	return switch_hal_nl_talk(&req.n);
}

static int switch_hal_run(const char *fmt, ...)
{
	extern struct zebra_privs_t zserv_privs;
	char cmd[512];
	va_list ap;
	int ret;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);
	if (IS_ZEBRA_DEBUG_SWITCHPORT)
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SWITCH, "fallback '%s'", cmd);
	frr_with_privs(&zserv_privs) {
		ret = system(cmd);
	}
	return ret;
}

static bool switch_hal_bridge_ready(void)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct rtattr *linkinfo, *infodata;
	uint32_t ifindex = if_nametoindex(SWITCH_HSL_BRIDGE);
	uint8_t zero = 0, one = 1;

	if (ifindex) {
		(void)switch_hal_link_set_state(ifindex, true);
		zebra_fdb_bridge_ready();
		zebra_mcast_apply_all();
		return true;
	}

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE |
			    NLM_F_EXCL;
	req.n.nlmsg_type = RTM_NEWLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_change = 0;
	if (!nl_attr_put(&req.n, sizeof(req), IFLA_IFNAME, SWITCH_HSL_BRIDGE,
			 strlen(SWITCH_HSL_BRIDGE) + 1))
		return false;
	linkinfo = nl_attr_nest(&req.n, sizeof(req), IFLA_LINKINFO);
	if (!linkinfo)
		return false;
	if (!nl_attr_put(&req.n, sizeof(req), IFLA_INFO_KIND, "bridge", 7))
		return false;
	infodata = nl_attr_nest(&req.n, sizeof(req), IFLA_INFO_DATA);
	if (!infodata)
		return false;
	(void)nl_attr_put32(&req.n, sizeof(req), IFLA_BR_STP_STATE, zero);
	(void)nl_attr_put8(&req.n, sizeof(req), IFLA_BR_VLAN_FILTERING, one);
	nl_attr_nest_end(&req.n, infodata);
	nl_attr_nest_end(&req.n, linkinfo);
	{
		int ret = switch_hal_nl_talk(&req.n);

		if (ret < 0) {
			/* Some kernels reject the minimal netlink form; the
			 * lab HAL falls back to the standard iproute2 helper. */
			(void)switch_hal_run(
				"ip link add %s type bridge vlan_filtering 1 stp_state 0",
				SWITCH_HSL_BRIDGE);
		}
	}
	ifindex = if_nametoindex(SWITCH_HSL_BRIDGE);
	if (ifindex)
		(void)switch_hal_link_set_state(ifindex, true);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "bridge %s ifindex=%u", SWITCH_HSL_BRIDGE,
		  ifindex);
	if (ifindex) {
		zebra_fdb_bridge_ready();
		zebra_mcast_apply_all();
	}
	return ifindex != 0;
}

static int switch_hal_enslave(uint32_t port_ifindex, bool enslave)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	uint32_t master = enslave ? if_nametoindex(SWITCH_HSL_BRIDGE) : 0;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_SETLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = port_ifindex;
	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_MASTER, master))
		return -1;
	int ret = switch_hal_nl_talk(&req.n);
	if (ret < 0)
		ret = switch_hal_run("ip link set dev %s %s %s",
				     if_indextoname(port_ifindex, (char[IFNAMSIZ]){0}),
				     enslave ? "master" : "nomaster",
				     enslave ? SWITCH_HSL_BRIDGE : "");
	return ret;
}

static int switch_hal_vlan(uint32_t ifindex, uint16_t vid, bool add,
			   bool pvid, bool untagged, bool set_state,
			   uint8_t state)
{
	struct {
		struct nlmsghdr n;
		struct switch_hal_br_vlan_msg bvm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct bridge_vlan_info vinfo = {.vid = vid};
	struct rtattr *entry;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct switch_hal_br_vlan_msg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	if (add)
		req.n.nlmsg_flags |= NLM_F_CREATE;
	req.n.nlmsg_type = add || set_state ? RTM_NEWVLAN : RTM_DELVLAN;
	req.bvm.family = AF_BRIDGE;
	req.bvm.ifindex = ifindex;

	entry = nl_attr_nest(&req.n, sizeof(req), SWITCH_HSL_VLANDB_ENTRY);
	if (!entry)
		return -1;
	if (pvid)
		vinfo.flags |= SWITCH_HSL_BRIDGE_VLAN_INFO_PVID;
	if (untagged)
		vinfo.flags |= SWITCH_HSL_BRIDGE_VLAN_INFO_UNTAGGED;
	if (!nl_attr_put(&req.n, sizeof(req), SWITCH_HSL_VLANDB_ENTRY_INFO,
			 &vinfo, sizeof(vinfo)))
		return -1;
	if (set_state &&
	    !nl_attr_put8(&req.n, sizeof(req), SWITCH_HSL_VLANDB_ENTRY_STATE,
			  state))
		return -1;
	nl_attr_nest_end(&req.n, entry);
	int ret = switch_hal_nl_talk(&req.n);
	if (ret < 0) {
		char name[IFNAMSIZ] = {0};
		if_indextoname(ifindex, name);
		if (set_state)
			ret = switch_hal_run("bridge vlan set vid %u dev %s state %u",
					     vid, name, state);
		else if (add)
			ret = switch_hal_run("bridge vlan add vid %u dev %s%s%s",
					     vid, name, pvid ? " pvid" : "",
					     untagged ? " untagged" : "");
		else
			ret = switch_hal_run("bridge vlan del vid %u dev %s",
					     vid, name);
	}
	return ret;
}

static int switch_hal_fdb_flush(void)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct rtattr *infodata;
	uint32_t ifindex = if_nametoindex(SWITCH_HSL_BRIDGE);
	uint8_t one = 1;

	if (!ifindex)
		return -1;
	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_SETLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = ifindex;
	infodata = nl_attr_nest(&req.n, sizeof(req), IFLA_INFO_DATA);
	if (!infodata)
		return -1;
	(void)nl_attr_put8(&req.n, sizeof(req), IFLA_BR_FDB_FLUSH, one);
	nl_attr_nest_end(&req.n, infodata);
	int ret = switch_hal_nl_talk(&req.n);
	(void)switch_hal_run(
		"for m in $(bridge fdb show br %s | grep -Ev 'permanent|static' | awk '{print $1}'); do bridge fdb del $m dev %s; done",
		SWITCH_HSL_BRIDGE, SWITCH_HSL_BRIDGE);
	return ret;
}

uint32_t zebra_switch_hal_bridge_ifindex(void)
{
	return if_nametoindex(SWITCH_HSL_BRIDGE);
}

int zebra_switch_hal_fdb_ageing_time(uint32_t seconds)
{
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct rtattr *linkinfo, *infodata;
	uint32_t ifindex = zebra_switch_hal_bridge_ifindex();
	uint32_t centiseconds = seconds * 100;
	int ret;

	if (!ifindex)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_NEWLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = ifindex;
	req.ifm.ifi_change = 0;

	linkinfo = switch_hal_nest_plain(&req.n, sizeof(req), IFLA_LINKINFO);
	if (!linkinfo)
		return -1;
	if (!nl_attr_put(&req.n, sizeof(req), IFLA_INFO_KIND, "bridge", 7))
		return -1;
	infodata = switch_hal_nest_plain(&req.n, sizeof(req), IFLA_INFO_DATA);
	if (!infodata)
		return -1;
	if (!nl_attr_put32(&req.n, sizeof(req), IFLA_BR_AGEING_TIME,
			   centiseconds))
		return -1;
	nl_attr_nest_end(&req.n, infodata);
	nl_attr_nest_end(&req.n, linkinfo);

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_FDB, "FDB ageing-time %u seconds (%u cs)",
		   seconds, centiseconds);
	ret = switch_hal_nl_talk(&req.n);
	if (ret < 0)
		ret = switch_hal_run(
			"ip link set dev %s type bridge ageing_time %u",
			SWITCH_HSL_BRIDGE, centiseconds);
	return ret;
}

static int switch_hal_fdb_flush_netlink(uint32_t ifindex, uint16_t vlan,
					bool dynamic_only)
{
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	uint32_t br_ifindex = zebra_switch_hal_bridge_ifindex();
	uint16_t state_mask = NUD_NOARP | NUD_PERMANENT;
	uint8_t flags_mask = NTF_STICKY;

	if (!br_ifindex)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_BULK;
	req.n.nlmsg_type = RTM_DELNEIGH;
	req.ndm.ndm_family = AF_BRIDGE;
	req.ndm.ndm_ifindex = ifindex ? ifindex : br_ifindex;
	req.ndm.ndm_flags = NTF_MASTER;

	if (!nl_attr_put32(&req.n, sizeof(req), NDA_MASTER, br_ifindex))
		return -1;
	if (vlan && !nl_attr_put16(&req.n, sizeof(req), NDA_VLAN, vlan))
		return -1;

	if (dynamic_only) {
		req.ndm.ndm_state = 0;
		if (!nl_attr_put16(&req.n, sizeof(req), NDA_NDM_STATE_MASK,
				   state_mask))
			return -1;
		if (!nl_attr_put8(&req.n, sizeof(req), NDA_NDM_FLAGS_MASK,
				  flags_mask))
			return -1;
	}

	return switch_hal_nl_talk(&req.n);
}

int zebra_switch_hal_fdb_flush(uint32_t ifindex, uint16_t vlan,
			       bool dynamic_only)
{
	struct switch_hal_port_vlan *p;
	char portname[IFNAMSIZ] = {0};
	int ret;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_FDB, "FDB flush ifindex=%u vlan=%u dynamic=%s",
		   ifindex, vlan, dynamic_only ? "yes" : "no");

	ret = switch_hal_fdb_flush_netlink(ifindex, vlan, dynamic_only);
	if (ret >= 0)
		return ret;

	/* Fall back to iproute2 for kernels without bulk delete support. */
	if (ifindex) {
		if (!if_indextoname(ifindex, portname))
			return -1;
		if (vlan)
			return switch_hal_run(
				"bridge fdb flush dev %s vlan %u%s",
				portname, vlan,
				dynamic_only ? " dynamic" : "");
		return switch_hal_run("bridge fdb flush dev %s%s", portname,
				      dynamic_only ? " dynamic" : "");
	}

	if (!vlan && dynamic_only)
		return switch_hal_fdb_flush();

	for (p = switch_hal_ports; p; p = p->next) {
		if (vlan && !switch_hal_map_test(p->map, vlan))
			continue;
		if (vlan)
			(void)switch_hal_run(
				"bridge fdb flush dev %s vlan %u%s", p->name,
				vlan, dynamic_only ? " dynamic" : "");
		else
			(void)switch_hal_run("bridge fdb flush dev %s%s",
					     p->name,
					     dynamic_only ? " dynamic" : "");
	}

	return 0;
}

int zebra_switch_hal_fdb_delete(uint32_t ifindex, uint16_t vlan,
				const struct ethaddr *mac)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_FDB,
		      "FDB delete ifindex=%u vlan=%u", ifindex, vlan);
	struct {
		struct nlmsghdr n;
		struct ndmsg ndm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	uint32_t br_ifindex = zebra_switch_hal_bridge_ifindex();
	char portname[IFNAMSIZ] = {0};
	char macbuf[ZEBRA_FDB_MAC_STRLEN];
	int ret;

	if (!br_ifindex || !mac)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_DELNEIGH;
	req.ndm.ndm_family = AF_BRIDGE;
	req.ndm.ndm_ifindex = ifindex;
	req.ndm.ndm_flags = NTF_MASTER;

	if (!nl_attr_put32(&req.n, sizeof(req), NDA_MASTER, br_ifindex))
		return -1;
	if (vlan && !nl_attr_put16(&req.n, sizeof(req), NDA_VLAN, vlan))
		return -1;
	if (!nl_attr_put(&req.n, sizeof(req), NDA_LLADDR, mac, ETH_ALEN))
		return -1;

	ret = switch_hal_nl_talk(&req.n);
	if (ret >= 0)
		return ret;

	if (!ifindex || !if_indextoname(ifindex, portname))
		return -1;

	zebra_fdb_mac_cisco(mac, macbuf, sizeof(macbuf));
	if (vlan)
		return switch_hal_run("bridge fdb del %s dev %s vlan %u master",
				      macbuf, portname, vlan);
	return switch_hal_run("bridge fdb del %s dev %s master", macbuf,
			      portname);
}

static void switch_hal_port_desired_vlans(const struct zebra_switchport *cfg,
					  uint8_t *map, uint16_t *pvid)
{
	memset(map, 0, SWITCH_HSL_VLAN_BYTES);
	*pvid = 0;

	if (!cfg || !cfg->enabled)
		return;

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		switch_hal_map_set(map, cfg->access_vlan);
		*pvid = cfg->access_vlan;
		return;
	}

	if (bf_is_inited(cfg->trunk_allow)) {
		for (uint16_t vlan = ZEBRA_SWITCH_VLAN_MIN;
		     vlan <= ZEBRA_SWITCH_VLAN_MAX; vlan++)
			if (bf_test_index(cfg->trunk_allow, vlan))
				switch_hal_map_set(map, vlan);
	}
	if (cfg->native_vlan) {
		switch_hal_map_set(map, cfg->native_vlan);
		*pvid = cfg->native_vlan;
	}
}

static void switch_hal_port_sync_vlans(struct switch_hal_port_vlan *p,
				       const struct zebra_switchport *cfg)
{
	uint8_t desired[SWITCH_HSL_VLAN_BYTES];
	uint16_t pvid;
	uint16_t vlan;

	switch_hal_port_desired_vlans(cfg, desired, &pvid);

	if (cfg && cfg->enabled && !p->in_bridge) {
		if (switch_hal_bridge_ready() &&
		    switch_hal_enslave(if_nametoindex(p->name), true) == 0)
			p->in_bridge = true;
	}
	if (cfg && !cfg->enabled && p->in_bridge) {
		(void)switch_hal_enslave(if_nametoindex(p->name), false);
		p->in_bridge = false;
	}

	for (vlan = ZEBRA_SWITCH_VLAN_MIN; vlan <= ZEBRA_SWITCH_VLAN_MAX;
	     vlan++) {
		bool old = switch_hal_map_test(p->map, vlan);
		bool new = switch_hal_map_test(desired, vlan);

		if (old == new)
			continue;
		if (new)
			(void)switch_hal_vlan(if_nametoindex(p->name), vlan,
					      true, vlan == pvid,
					      vlan == pvid, false, 0);
		else
			(void)switch_hal_vlan(if_nametoindex(p->name), vlan,
					      false, false, false, false, 0);
	}

	/* A PVID change for a VLAN that already existed requires an explicit
	 * update of the pvid/untagged flags. */
	if (pvid && switch_hal_map_test(desired, pvid) &&
	    p->pvid != pvid)
		(void)switch_hal_vlan(if_nametoindex(p->name), pvid, true,
				      true, true, false, 0);
	if (pvid)
		(void)switch_hal_run(
			"bridge vlan add vid %u dev %s pvid untagged", pvid,
			p->name);
	memcpy(p->map, desired, sizeof(p->map));
	p->pvid = pvid;
}

/*
 * 把 HSL 状态码映射为 errno，供 NB/CLI 返回错误给 vtysh。
 *
 * 说明：
 *   - HSL_ERR_NOTSUP 表示没有后端，由调用方决定是否回退 Linux bridge；
 *   - HSL_ERR_INVAL 是参数错误；
 *   - 其它（HSL_ERR_SDK）统一映射为 -EIO。
 */
static int zebra_switch_hal_errno(int rv)
{
	switch (rv) {
	case HSL_ERR_INVAL:
		return -EINVAL;
	case HSL_ERR_NOTSUP:
		return -EOPNOTSUPP;
	case HSL_ERR_SDK:
	default:
		return -EIO;
	}
}

int zebra_switch_hal_port_apply(const struct interface *ifp,
				const struct zebra_switchport *cfg,
				enum zebra_switch_hal_port_op op,
				uint16_t vlan_id)
{
	char vlans[512];
	struct switch_hal_port_vlan *p;
	uint8_t allow[HSL_VLAN_ALLOW_BYTES] = {0};
	bool trunk;
	int rv;

	if (!ifp || !cfg)
		return -1;

	/*
	 * 架构约束：zebra hal 只能调用 HSL，不允许直接调用 HSAI/VPP SDK。
	 * HSL VLAN 层再调用 HSAI 边界，由 HSAI 后端选择 VPP/CTC。
	 */
	trunk = cfg->mode == ZEBRA_SWITCHPORT_MODE_TRUNK;
	if (cfg->enabled && trunk && bf_is_inited(cfg->trunk_allow)) {
		for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
		     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++)
			if (bf_test_index(cfg->trunk_allow, vid))
				allow[vid / 8] |= 1u << (vid % 8);
	}

	rv = hsl_vlan_port_apply(ifp->ifindex, cfg->enabled, trunk,
				 cfg->access_vlan, cfg->native_vlan, allow);
	if (rv == HSL_OK)
		return 0;
	if (rv != HSL_ERR_NOTSUP) {
		zlog_warn("hsl_vlan_port_apply(%s) failed: %d", ifp->name, rv);
		/* P1-1：不能把 SDK 失败吞成成功，必须让 NB/CLI 报错。 */
		return zebra_switch_hal_errno(rv);
	}

	/* HSL 没有可用后端（host 模拟/VPP 未就绪）：回退 Linux bridge。 */
	zebra_switchport_vlans_string(cfg, vlans, sizeof(vlans));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_PORT, "op=%s if=%s ifindex=%u vrf=%s vlan=%u enabled=%s mode=%s access-vlan=%u native-vlan=%u allow=%s",
		   switch_hal_port_op_name(op), ifp->name, ifp->ifindex,
		   ifp->vrf ? ifp->vrf->name : "unknown", vlan_id,
		   cfg->enabled ? "yes" : "no",
		   zebra_switchport_mode_str(cfg->mode), cfg->access_vlan,
		   cfg->native_vlan, vlans);

	p = switch_hal_port_get(ifp->name);
	switch_hal_port_sync_vlans(p, cfg);
	if (cfg->enabled && cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS)
		(void)switch_hal_run(
			"bridge vlan add vid %u dev %s pvid untagged",
			cfg->access_vlan, ifp->name);
	return 0;
}

int zebra_switch_hal_vlan_apply(enum zebra_switch_hal_vlan_op op,
				uint16_t vlan_id)
{
	int rv;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_VLAN, "op=%s vlan=%u", switch_hal_vlan_op_name(op),
		   vlan_id);

	/*
	 * 是否允许回退到 Linux bridge：
	 *   - VPP 版型下 kernel 侧通常没有 br0，回退分支只会静默失败；
	 *   - 默认关闭，避免“VLAN 是否真的建出来”难以判断；
	 *   - 设 ZEBRA_SWITCH_LINUX_BRIDGE=1 可显式开启（原行为）。
	 */
	bool allow_kernel_fallback = false;
	{
		const char *fb = getenv("ZEBRA_SWITCH_LINUX_BRIDGE");

		if (fb && fb[0] && fb[0] != '0')
			allow_kernel_fallback = true;
	}

	/*
	 * 架构约束：只调用 HSL VLAN API。HSL 再调用 HSAI 边界，
	 * HSAI 后端（VPP/CTC）负责真正的 SDK 操作。
	 */
	rv = (op == ZEBRA_SWITCH_HAL_VLAN_CREATE) ? hsl_vlan_create(vlan_id)
						  : hsl_vlan_delete(vlan_id);
	if (rv == HSL_OK)
		return 0;
	if (rv != HSL_ERR_NOTSUP) {
		zlog_warn("hsl_vlan_%s(%u) failed: %d",
			  op == ZEBRA_SWITCH_HAL_VLAN_CREATE ? "create" :
							       "delete",
			  vlan_id, rv);
		/* P1-1：把失败返回给调用方，避免 VLAN 状态“假成功”。 */
		return zebra_switch_hal_errno(rv);
	}

	/* HSL 没有可用后端：按配置决定是否回退 Linux bridge。 */
	if (!allow_kernel_fallback)
		return 0;
	if (!switch_hal_bridge_ready())
		return 0;

	if (op == ZEBRA_SWITCH_HAL_VLAN_CREATE)
		(void)switch_hal_vlan(if_nametoindex(SWITCH_HSL_BRIDGE),
				      vlan_id, true, false, false, false, 0);
	else {
		(void)switch_hal_vlan(if_nametoindex(SWITCH_HSL_BRIDGE),
				      vlan_id, false, false, false, false, 0);
		for (struct switch_hal_port_vlan *p = switch_hal_ports; p;
		     p = p->next) {
			if (!switch_hal_map_test(p->map, vlan_id))
				continue;
			(void)switch_hal_vlan(if_nametoindex(p->name), vlan_id,
					      false, false, false, false, 0);
			p->map[vlan_id / 8] &= ~(1u << (vlan_id % 8));
		}
	}
	return 0;
}

void zebra_switch_hal_svi_apply(enum zebra_switch_hal_svi_op op,
				const struct interface *ifp, uint16_t vlan_id,
				const char *members)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "op=%s vlan=%u if=%s members=%s",
		   switch_hal_svi_op_name(op), vlan_id,
		   ifp ? ifp->name : "-",
		   members && members[0] ? members : "-");
}

/* -------------------------------------------------------------------------
 * IGMP snooping dataplane
 * ------------------------------------------------------------------------- */

#ifndef IFLA_BRPORT_MCAST_ROUTER
#define IFLA_BRPORT_MCAST_ROUTER 25
#endif

int zebra_switch_hal_mcast_set_global(bool enabled, bool querier,
				      uint8_t igmp_version,
				      uint16_t max_member)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MCAST,
		      "mcast global enabled=%s querier=%s igmp=%u max=%u",
		      enabled ? "yes" : "no", querier ? "yes" : "no",
		      igmp_version, max_member);
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct rtattr *linkinfo, *infodata;
	uint32_t ifindex = zebra_switch_hal_bridge_ifindex();
	uint8_t one = 1, zero = 0;

	if (!ifindex)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_NEWLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = ifindex;
	req.ifm.ifi_change = 0;

	linkinfo = switch_hal_nest_plain(&req.n, sizeof(req), IFLA_LINKINFO);
	if (!linkinfo)
		return -1;
	if (!nl_attr_put(&req.n, sizeof(req), IFLA_INFO_KIND, "bridge", 7))
		return -1;
	infodata = switch_hal_nest_plain(&req.n, sizeof(req), IFLA_INFO_DATA);
	if (!infodata)
		return -1;
	(void)nl_attr_put8(&req.n, sizeof(req), IFLA_BR_MCAST_SNOOPING,
			   enabled ? one : zero);
	(void)nl_attr_put8(&req.n, sizeof(req), IFLA_BR_MCAST_QUERIER,
			   querier ? one : zero);
	if (igmp_version >= 2 && igmp_version <= 3)
		(void)nl_attr_put8(&req.n, sizeof(req),
				   IFLA_BR_MCAST_IGMP_VERSION, igmp_version);
	if (max_member)
		(void)nl_attr_put32(&req.n, sizeof(req),
				    IFLA_BR_MCAST_HASH_MAX, max_member);
	if (querier)
		(void)nl_attr_put8(&req.n, sizeof(req),
				   IFLA_BR_MCAST_QUERY_USE_IFADDR, one);
	nl_attr_nest_end(&req.n, infodata);
	nl_attr_nest_end(&req.n, linkinfo);

	{
		int ret = switch_hal_nl_talk(&req.n);

		if (ret >= 0)
			return ret;
	}
	switch_hal_run("ip link set dev br0 type bridge mcast_snooping %d",
		       enabled ? 1 : 0);
	switch_hal_run("ip link set dev br0 type bridge mcast_querier %d",
		       querier ? 1 : 0);
	if (igmp_version >= 2 && igmp_version <= 3)
		switch_hal_run("ip link set dev br0 type bridge mcast_igmp_version %u",
			       igmp_version);
	if (max_member)
		switch_hal_run("ip link set dev br0 type bridge mcast_hash_max %u",
			       max_member);
	if (querier)
		switch_hal_run("ip link set dev br0 type bridge mcast_query_use_ifaddr 1");
	return 0;
}

int zebra_switch_hal_mcast_set_mrouter(uint32_t port_ifindex, bool enable)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MCAST,
		      "mcast mrouter ifindex=%u enable=%s", port_ifindex,
		      enable ? "yes" : "no");
	struct {
		struct nlmsghdr n;
		struct ifinfomsg ifm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct rtattr *linkinfo, *slavedata;
	uint32_t value = enable ? 2 : 1;

	if (!port_ifindex)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifinfomsg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	req.n.nlmsg_type = RTM_NEWLINK;
	req.ifm.ifi_family = AF_UNSPEC;
	req.ifm.ifi_index = port_ifindex;
	req.ifm.ifi_change = 0;

	linkinfo = switch_hal_nest_plain(&req.n, sizeof(req), IFLA_LINKINFO);
	if (!linkinfo)
		return -1;
	if (!nl_attr_put(&req.n, sizeof(req), IFLA_INFO_KIND, "bridge_slave",
			 strlen("bridge_slave") + 1))
		return -1;
	slavedata = switch_hal_nest_plain(&req.n, sizeof(req),
					  IFLA_INFO_SLAVE_DATA);
	if (!slavedata)
		return -1;
	(void)nl_attr_put32(&req.n, sizeof(req), IFLA_BRPORT_MCAST_ROUTER,
			    value);
	nl_attr_nest_end(&req.n, slavedata);
	nl_attr_nest_end(&req.n, linkinfo);

	{
		int ret = switch_hal_nl_talk(&req.n);
		char name[IFNAMSIZ] = {0};

		if (ret >= 0)
			return ret;
		if (if_indextoname(port_ifindex, name))
			return switch_hal_run(
				"ip link set dev %s type bridge_slave mcast_router %u",
				name, value);
		return ret;
	}
}

static int mcast_mdb_update(uint16_t nl_type, uint32_t br_ifindex,
			    uint32_t port_ifindex, uint16_t vid,
			    struct in_addr group,
			    const struct in_addr *source, bool permanent)
{
	struct {
		struct nlmsghdr n;
		struct br_port_msg bpm;
		char buf[NL_PKT_BUF_SIZE];
	} req;
	struct br_mdb_entry entry;
	struct rtattr *attrs;

	if (!br_ifindex || !port_ifindex)
		return -1;

	memset(&req, 0, sizeof(req));
	req.n.nlmsg_len = NLMSG_LENGTH(sizeof(struct br_port_msg));
	req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
	if (nl_type == RTM_NEWMDB)
		req.n.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL;
	req.n.nlmsg_type = nl_type;
	req.bpm.family = AF_BRIDGE;
	req.bpm.ifindex = br_ifindex;

	memset(&entry, 0, sizeof(entry));
	entry.ifindex = port_ifindex;
	entry.state = permanent ? MDB_PERMANENT : MDB_TEMPORARY;
	entry.vid = vid;
	entry.addr.proto = htons(ETH_P_IP);
	entry.addr.u.ip4 = group.s_addr;

	if (!nl_attr_put(&req.n, sizeof(req), MDBA_SET_ENTRY, &entry,
			 sizeof(entry)))
		return -1;

	if (source) {
		attrs = switch_hal_nest_plain(&req.n, sizeof(req),
					      MDBA_SET_ENTRY_ATTRS);
		if (!attrs)
			return -1;
		(void)nl_attr_put(&req.n, sizeof(req), MDBE_ATTR_SOURCE,
				  source, sizeof(*source));
		nl_attr_nest_end(&req.n, attrs);
	}

	return switch_hal_nl_talk(&req.n);
}

static int mcast_mdb_fallback(bool add, uint32_t port_ifindex, uint16_t vid,
			      struct in_addr group,
			      const struct in_addr *source)
{
	char port[IFNAMSIZ] = {0};
	char grp[INET_ADDRSTRLEN];
	char src[INET_ADDRSTRLEN];

	if (!if_indextoname(port_ifindex, port))
		return -1;
	inet_ntop(AF_INET, &group, grp, sizeof(grp));
	if (source) {
		inet_ntop(AF_INET, source, src, sizeof(src));
		if (add)
			return switch_hal_run(
				"/sbin/bridge mdb add dev br0 port %s grp %s src %s permanent vid %u",
				port, grp, src, vid);
		return switch_hal_run(
			"/sbin/bridge mdb del dev br0 port %s grp %s src %s vid %u",
			port, grp, src, vid);
	}
	if (add)
		return switch_hal_run(
			"/sbin/bridge mdb add dev br0 port %s grp %s permanent vid %u",
			port, grp, vid);
	return switch_hal_run(
		"/sbin/bridge mdb del dev br0 port %s grp %s vid %u", port,
		grp, vid);
}

int zebra_switch_hal_mcast_mdb_add(uint32_t br_ifindex, uint32_t port_ifindex,
				   uint16_t vid, struct in_addr group,
				   const struct in_addr *source, bool permanent)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MCAST,
		      "mdb add br=%u port=%u vid=%u group=%pI4 permanent=%s",
		      br_ifindex, port_ifindex, vid, &group,
		      permanent ? "yes" : "no");
	int ret = mcast_mdb_update(RTM_NEWMDB, br_ifindex, port_ifindex, vid,
				   group, source, permanent);

	if (ret >= 0)
		return ret;
	return mcast_mdb_fallback(true, port_ifindex, vid, group, source);
}

int zebra_switch_hal_mcast_mdb_del(uint32_t br_ifindex, uint32_t port_ifindex,
				   uint16_t vid, struct in_addr group,
				   const struct in_addr *source)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MCAST,
		      "mdb del br=%u port=%u vid=%u group=%pI4", br_ifindex,
		      port_ifindex, vid, &group);
	int ret = mcast_mdb_update(RTM_DELMDB, br_ifindex, port_ifindex, vid,
				   group, source, false);

	if (ret >= 0)
		return ret;
	return mcast_mdb_fallback(false, port_ifindex, vid, group, source);
}

/* -------------------------------------------------------------------------
 * LACP dataplane
 * ------------------------------------------------------------------------- */

static const char *switch_hal_lacp_op_name(enum zebra_switch_hal_lacp_op op)
{
	switch (op) {
	case ZEBRA_SWITCH_HAL_LACP_GROUP_CREATE:
		return "LACP_GROUP_CREATE";
	case ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE:
		return "LACP_GROUP_DELETE";
	case ZEBRA_SWITCH_HAL_LACP_GROUP_UP:
		return "LACP_GROUP_UP";
	case ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN:
		return "LACP_GROUP_DOWN";
	case ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD:
		return "LACP_MEMBER_ADD";
	case ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL:
		return "LACP_MEMBER_DEL";
	case ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE:
		return "LACP_MEMBER_UPDATE";
	}
	return "LACP_UNKNOWN";
}

static void switch_hal_mac_str(const uint8_t mac[6], char *buf, size_t len)
{
	if (!mac || !buf || !len) {
		if (buf && len)
			buf[0] = '\0';
		return;
	}
	snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
		 mac[2], mac[3], mac[4], mac[5]);
}

int zebra_switch_hal_lag_apply(enum zebra_switch_hal_lacp_op op,
			      uint8_t mode, const char *group,
			      const char *member, uint32_t ifindex,
			      bool enabled, uint8_t actor_state,
			      uint8_t partner_state,
			      const uint8_t local_sysid[6],
			      const uint8_t remote_sysid[6])
{
	struct hsl_lag_group *lag;
	uint32_t lag_id = 0;
	uint8_t hal_mode = mode == 0 ? HSL_LAG_MODE_STATIC : HSL_LAG_MODE_LACP;
	char local[18], remote[18];

	switch_hal_mac_str(local_sysid, local, sizeof(local));
	switch_hal_mac_str(remote_sysid, remote, sizeof(remote));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAG, "LAG op=%s group=%s member=%s ifindex=%u enabled=%s mode=%u actor=0x%02x partner=0x%02x local=%s remote=%s",
		   switch_hal_lacp_op_name(op), group ? group : "-",
		   member ? member : "-", ifindex, enabled ? "yes" : "no", mode,
		   actor_state, partner_state, local[0] ? local : "-",
		   remote[0] ? remote : "-");

	if (!group)
		return HSL_ERR_INVAL;

	hsl_lag_init();

	switch (op) {
	case ZEBRA_SWITCH_HAL_LACP_GROUP_CREATE:
		if (hsl_lag_group_find(group))
			return HSL_OK;
		/* 直接 GROUP_CREATE 路径默认 L3 聚合口（属性继承走
		 * zebra_switch_hal_lag_group_create）。 */
		if (hsl_lag_group_create(group, hal_mode,
					 HSL_LAG_HASH_SRC_DST_IP, 0,
					 &lag_id) != HSL_OK)
			return HSL_ERR_SDK;
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAG, "LAG %s created lag_id=%u mode=%s",
			  group, lag_id, mode == 0 ? "static" : "lacp");
		return HSL_OK;

	case ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE:
		lag = hsl_lag_group_find(group);
		if (!lag)
			return HSL_OK;
		if (hsl_lag_group_delete(lag->lag_id) != HSL_OK)
			return HSL_ERR_SDK;
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAG, "LAG %s deleted", group);
		return HSL_OK;

	case ZEBRA_SWITCH_HAL_LACP_GROUP_UP:
		lag = hsl_lag_group_find(group);
		if (!lag)
			return HSL_ERR_NOENT;
		return hsl_lag_group_up(lag->lag_id) == HSL_OK ? HSL_OK
							      : HSL_ERR_SDK;

	case ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN:
		lag = hsl_lag_group_find(group);
		if (!lag)
			return HSL_ERR_NOENT;
		return hsl_lag_group_down(lag->lag_id) == HSL_OK ? HSL_OK
								: HSL_ERR_SDK;

	case ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD:
		lag = hsl_lag_group_find(group);
		if (!lag || !member)
			return HSL_ERR_NOENT;
		return hsl_lag_member_add(lag->lag_id, member, ifindex, enabled) ==
				       HSL_OK
			       ? HSL_OK
			       : HSL_ERR_SDK;

	case ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL:
		lag = hsl_lag_group_find(group);
		if (!lag || !member)
			return HSL_ERR_NOENT;
		return hsl_lag_member_del(lag->lag_id, member) == HSL_OK
			       ? HSL_OK
			       : HSL_ERR_SDK;

	case ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE:
		lag = hsl_lag_group_find(group);
		if (!lag || !member)
			return HSL_ERR_NOENT;
		/* enabled == false is a real state change for LACP: remove the
		 * member from the hardware selected set.  Do not skip it. */
		return hsl_lag_member_set_selected(lag->lag_id, member,
						   enabled) == HSL_OK
			       ? HSL_OK
			       : HSL_ERR_SDK;
	}

	return HSL_ERR_INVAL;
}

/*
 * 带 AGG 初始 switchport 属性创建聚合组（zebra_lacp.c 建组/补建路径调用）。
 *
 * 功能：
 *   - 按首个成员口继承的 L2/L3 属性（switchport_vlan）创建 HSL LAG 组；
 *   - 组已存在时幂等返回 HSL_OK（不覆盖已有组的属性）。
 * 参数：
 *   mode            : 0=STATIC，其余=LACP；
 *   group           : agg<N> 名；
 *   switchport_vlan : 0=L3；1..4094=L2（access VLAN）。
 * 注意：
 *   - HSL 仅保存该属性用于聚合口注册 hsl_if/packet 端口时直接设置
 *     L2/L3 角色，VLAN 成员关系仍由后续 switchport 数据面配置（AGG 上
 *     的 VLAN 配置或首个成员继承）下发；
 *   - 该函数不操作 zebra 接口对象，调用方负责 HSL 组创建后登记 ifindex。
 */
int zebra_switch_hal_lag_group_create(uint8_t mode, const char *group,
				      uint16_t switchport_vlan)
{
	struct hsl_lag_group *lag;
	uint32_t lag_id = 0;
	uint8_t hal_mode = mode == 0 ? HSL_LAG_MODE_STATIC : HSL_LAG_MODE_LACP;

	if (!group)
		return HSL_ERR_INVAL;
	if (switchport_vlan > ZEBRA_SWITCH_VLAN_MAX)
		return HSL_ERR_INVAL;

	hsl_lag_init();
	lag = hsl_lag_group_find(group);
	if (lag)
		return HSL_OK;
	if (hsl_lag_group_create_attr(group, hal_mode,
				      HSL_LAG_HASH_SRC_DST_IP, 0, &lag_id,
				      switchport_vlan) != HSL_OK)
		return HSL_ERR_SDK;
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAG,
		      "LAG %s created lag_id=%u mode=%s switchport=%u",
		      group, lag_id, mode == 0 ? "static" : "lacp",
		      switchport_vlan);
	return HSL_OK;
}

int zebra_switch_hal_lacp_apply(enum zebra_switch_hal_lacp_op op,
				const char *group, const char *member,
				uint32_t ifindex, bool enabled,
				uint8_t actor_state, uint8_t partner_state,
				const uint8_t local_sysid[6],
				const uint8_t remote_sysid[6])
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LACP,
		      "LACP op=%u group=%s member=%s ifindex=%u enabled=%s",
		      (unsigned int)op, group ? group : "-",
		      member ? member : "-", ifindex,
		      enabled ? "yes" : "no");
	return zebra_switch_hal_lag_apply(op, 0, group, member, ifindex,
					  enabled, actor_state, partner_state,
					  local_sysid, remote_sysid);
}

/* -------------------------------------------------------------------------
 * STP/RSTP/MSTP dataplane
 * ------------------------------------------------------------------------- */

static const char *switch_hal_stp_state_name(uint8_t state)
{
	switch (state) {
	case 0:
		return "DISABLED";
	case 1:
		return "LISTENING";
	case 2:
		return "LEARNING";
	case 3:
		return "FORWARDING";
	case 4:
		return "BLOCKING";
	}
	return "UNKNOWN";
}

int zebra_switch_hal_stp_apply(enum zebra_switch_hal_stp_op op,
			       const struct zebra_switch_stp_state *st)
{
	const char *opname;

	switch (op) {
	case ZEBRA_SWITCH_HAL_STP_PORT_VLAN_STATE:
		opname = "PORT_VLAN_STATE";
		break;
	case ZEBRA_SWITCH_HAL_STP_FDB_FLUSH:
		opname = "FDB_FLUSH";
		break;
	case ZEBRA_SWITCH_HAL_STP_AGEING_TIME:
		opname = "AGEING_TIME";
		break;
	case ZEBRA_SWITCH_HAL_STP_BRIDGE_STATE:
		opname = "BRIDGE_STATE";
		break;
	default:
		opname = "UNKNOWN";
		break;
	}

	if (!st) {
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_STP, "STP op=%s state=NULL", opname);
		return 0;
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_STP, "STP op=%s bridge=%s port=%s ifindex=%u vlan=%u mstid=%u role=%u state=%s edge=%s p2p=%s tc=%s",
		   opname, st->bridge, st->port, st->ifindex, st->vlan,
		   st->mstid, st->role, switch_hal_stp_state_name(st->state),
		   st->edge ? "yes" : "no", st->p2p ? "yes" : "no",
		   st->topology_change ? "yes" : "no");

	if (op == ZEBRA_SWITCH_HAL_STP_PORT_VLAN_STATE) {
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_STP, "STP %s vlan %u -> mst%u %s",
			  st->port, st->vlan, st->mstid,
			  switch_hal_stp_state_name(st->state));
		if (switch_hal_bridge_ready() && if_nametoindex(st->port)) {
			struct switch_hal_port_vlan *p =
				switch_hal_port_get(st->port);
			bool pvid = p && p->pvid == st->vlan;

			(void)switch_hal_vlan(if_nametoindex(st->port),
					      st->vlan, false, pvid, pvid,
					      true, st->state);
		}
	} else if (op == ZEBRA_SWITCH_HAL_STP_FDB_FLUSH) {
		/* The FDB mirror and selective flush are handled by
		 * zebra_fdb_flush_*() before this HAL call. */
	}

	return 0;
}


#define SWITCH_HSL_DOT1X_BLOCKED_VLAN 4094

static int switch_hal_dot1x_lock(const char *port, bool lock)
{
	uint32_t ifindex = if_nametoindex(port);
	int ret;

	if (!ifindex)
		return -1;
	if (lock) {
		ret = switch_hal_run(
			"bridge link set dev %s learning off locked on 2>/dev/null",
			port);
		if (ret == 0)
			return 0;
		/*
		 * iproute2 < 6.x has no 'locked' keyword.  Fall back to a
		 * dedicated blocked VLAN: unauthorised traffic is isolated
		 * while EAPOL still reaches the local stack.
		 */
		return switch_hal_vlan(ifindex,
				       SWITCH_HSL_DOT1X_BLOCKED_VLAN, true, true,
				       true, false, 0);
	}
	(void)switch_hal_run(
		"bridge link set dev %s learning on locked off 2>/dev/null",
		port);
	return 0;
}

int zebra_switch_hal_dot1x_apply(enum zebra_switch_hal_dot1x_op op,
			       const struct zebra_switch_dot1x_state *st)
{
	const char *opname;

	if (!st)
		return -1;

	switch (op) {
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_UNAUTH:
		opname = "PORT_UNAUTH";
		break;
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_AUTH:
		opname = "PORT_AUTH";
		break;
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN:
		opname = "PORT_VLAN";
		break;
	case ZEBRA_SWITCH_HAL_DOT1X_FDB_ADD:
		opname = "FDB_ADD";
		break;
	case ZEBRA_SWITCH_HAL_DOT1X_FDB_DEL:
		opname = "FDB_DEL";
		break;
	case ZEBRA_SWITCH_HAL_DOT1X_ACL:
		opname = "ACL";
		break;
	default:
		opname = "UNKNOWN";
		break;
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_DOT1X, "DOT1X op=%s port=%s ifindex=%u mode=%u auth=%s vlan=%u mac=%02x:%02x:%02x:%02x:%02x:%02x",
		   opname, st->port, st->ifindex, st->mode,
		   st->authorized ? "yes" : "no", st->vlan,
		   st->mac.octet[0], st->mac.octet[1], st->mac.octet[2],
		   st->mac.octet[3], st->mac.octet[4], st->mac.octet[5]);

	switch (op) {
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_UNAUTH:
		return switch_hal_dot1x_lock(st->port, true);
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_AUTH:
		return switch_hal_dot1x_lock(st->port, st->mode != 0);
	case ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN:
		return switch_hal_vlan(if_nametoindex(st->port), st->vlan, true,
				       true, true, false, 0);
	case ZEBRA_SWITCH_HAL_DOT1X_FDB_ADD:
		return switch_hal_run(
			"bridge fdb replace %02x:%02x:%02x:%02x:%02x:%02x dev %s master static",
			st->mac.octet[0], st->mac.octet[1], st->mac.octet[2],
			st->mac.octet[3], st->mac.octet[4], st->mac.octet[5],
			st->port);
	case ZEBRA_SWITCH_HAL_DOT1X_FDB_DEL:
		return switch_hal_run(
			"bridge fdb del %02x:%02x:%02x:%02x:%02x:%02x dev %s master",
			st->mac.octet[0], st->mac.octet[1], st->mac.octet[2],
			st->mac.octet[3], st->mac.octet[4], st->mac.octet[5],
			st->port);
	case ZEBRA_SWITCH_HAL_DOT1X_ACL:
		/* v1: ACL programming is a no-op. */
		return 0;
	}
	return -1;
}
