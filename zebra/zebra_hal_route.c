// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra HAL route/host adapter and host-mock test CLI.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "prefix.h"
#include "vty.h"

#include "hsl/hsl_route.h"
#include "lib/nexthop.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_hal_route.h"
#include "zebra/zebra_nhg.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_debug.h"

#ifndef RT_TABLE_MAIN
#define RT_TABLE_MAIN 254
#endif

static bool hal_route_inited;

static int parse_ipv4(const char *str, uint32_t *ip)
{
	struct in_addr a;

	if (!str || inet_pton(AF_INET, str, &a) != 1)
		return -1;
	*ip = a.s_addr;
	return 0;
}

static int parse_mac(const char *str, uint8_t mac[6])
{
	unsigned int b[6];
	char tail;

	if (!str)
		return -1;
	if (sscanf(str, "%x:%x:%x:%x:%x:%x%c", &b[0], &b[1], &b[2], &b[3],
		   &b[4], &b[5], &tail) != 6)
		return -1;
	for (int i = 0; i < 6; i++) {
		if (b[i] > 0xff)
			return -1;
		mac[i] = (uint8_t)b[i];
	}
	return 0;
}

static int parse_prefix4(const char *str, uint32_t *prefix, uint8_t *len)
{
	char buf[64];
	char *slash;
	struct in_addr a;
	unsigned long l;

	if (!str)
		return -1;
	snprintf(buf, sizeof(buf), "%s", str);
	slash = strchr(buf, '/');
	if (!slash)
		return -1;
	*slash = '\0';
	if (inet_pton(AF_INET, buf, &a) != 1)
		return -1;
	l = strtoul(slash + 1, NULL, 10);
	if (l > 32)
		return -1;
	*prefix = a.s_addr;
	*len = (uint8_t)l;
	if (*len < 32)
		*prefix &= htonl(0xffffffffu << (32 - *len));
	return 0;
}

static int parse_u32(const char *str, uint32_t *value)
{
	char *end = NULL;
	unsigned long v;

	if (!str)
		return -1;
	v = strtoul(str, &end, 0);
	if (!end || *end)
		return -1;
	*value = (uint32_t)v;
	return 0;
}

static void show_host_cb(const struct hsl_host_entry *h, void *arg)
{
	struct vty *vty = arg;
	char ip[INET_ADDRSTRLEN];
	char mac[32];
	char fdb[32];

	hsl_ipv4_str(h->key.ip, ip, sizeof(ip));
	hsl_mac_str(h->mac, mac, sizeof(mac));
	if (h->fdb_seen)
		snprintf(fdb, sizeof(fdb), "%u", h->fdb_gport);
	else
		snprintf(fdb, sizeof(fdb), "-");

	{
		const char *src = "arpd";

		if (h->source == HSL_HOST_SRC_STATIC)
			src = "static";
		else if (h->source == HSL_HOST_SRC_KERNEL)
			src = "dynamic";
		vty_out(vty,
			"%-3u %-15s %-17s %-5u %-8u %-10s %-7s %-5u %s\n",
			h->key.vrf_id, ip, mac, h->key.vlan, h->gport,
			hsl_host_state_str(h->state), src, h->refcnt, fdb);
	}
}

static void show_route_cb(const struct hsl_route_entry *r, void *arg)
{
	struct vty *vty = arg;
	char pfx[INET_ADDRSTRLEN];
	char nh[INET_ADDRSTRLEN];

	hsl_ipv4_str(r->prefix, pfx, sizeof(pfx));
	hsl_ipv4_str(r->nh_ip, nh, sizeof(nh));

	vty_out(vty, "%-3u %-15s/%-2u %-10s %-10s %-15s %-8llu\n",
		r->vrf_id, pfx, r->prefix_len, hsl_route_type_str(r->type),
		hsl_route_state_str(r->state), nh,
		(unsigned long long)r->updates);
}

static void show_fdb_cb(const struct hsl_fdb_entry *f, void *arg)
{
	struct vty *vty = arg;
	char mac[32];

	hsl_mac_str(f->mac, mac, sizeof(mac));
	vty_out(vty, "%-5u %-17s %-10u %llu\n", f->vlan, mac, f->gport,
		(unsigned long long)f->updates);
}

static void show_route_summary(struct vty *vty)
{
	const struct hsl_route_stats *s = hsl_route_get_stats();

	vty_out(vty, "HAL-ROUTE summary\n");
	vty_out(vty, "  hosts: %u\n", s->hosts);
	vty_out(vty, "  host_routes: %u\n", s->host_routes);
	vty_out(vty, "  routes: %u\n", s->routes);
	vty_out(vty, "  fdb_entries: %u\n", s->fdb_entries);
	vty_out(vty, "  host_adds: %llu\n",
		(unsigned long long)s->host_adds);
	vty_out(vty, "  host_updates: %llu\n",
		(unsigned long long)s->host_updates);
	vty_out(vty, "  host_dels: %llu\n",
		(unsigned long long)s->host_dels);
	vty_out(vty, "  route_adds: %llu\n",
		(unsigned long long)s->route_adds);
	vty_out(vty, "  route_updates: %llu\n",
		(unsigned long long)s->route_updates);
	vty_out(vty, "  route_dels: %llu\n",
		(unsigned long long)s->route_dels);
	vty_out(vty, "  host_route_adds: %llu\n",
		(unsigned long long)s->host_route_adds);
	vty_out(vty, "  host_route_updates: %llu\n",
		(unsigned long long)s->host_route_updates);
	vty_out(vty, "  fdb_updates: %llu\n",
		(unsigned long long)s->fdb_updates);
	vty_out(vty, "  errors: %llu\n", (unsigned long long)s->errors);
}

/* -------------------------------------------------------------------------
 * show commands
 * ------------------------------------------------------------------------- */

DEFUN(show_hal_route, show_hal_route_cmd, "show hal route [summary]",
      SHOW_STR
      "HAL\n"
      "Route/FIB objects\n"
      "Summary only\n")
{
	if (argc > 3 && !strcmp(argv[3]->arg, "summary")) {
		show_route_summary(vty);
		return CMD_SUCCESS;
	}

	vty_out(vty, "%-3s %-16s %-10s %-10s %-15s %s\n", "VRF", "Prefix",
		"Type", "State", "NextHop", "Updates");
	hsl_route_walk(show_route_cb, vty);
	return CMD_SUCCESS;
}

DEFUN(show_hal_host, show_hal_host_cmd, "show hal host",
      SHOW_STR
      "HAL\n"
      "Host/ARP objects\n")
{
	vty_out(vty, "%-3s %-15s %-17s %-5s %-8s %-10s %-7s %-5s %s\n",
		"VRF", "IP", "MAC", "VLAN", "gport", "State", "Source",
		"Ref", "FDB");
	hsl_host_walk(show_host_cb, vty);
	return CMD_SUCCESS;
}

DEFUN(show_hal_fdb, show_hal_fdb_cmd, "show hal fdb",
      SHOW_STR
      "HAL\n"
      "FDB observation table\n")
{
	vty_out(vty, "%-5s %-17s %-10s %s\n", "VLAN", "MAC", "gport",
		"Updates");
	hsl_fdb_walk(show_fdb_cb, vty);
	return CMD_SUCCESS;
}

/* -------------------------------------------------------------------------
 * test/injection commands
 * ------------------------------------------------------------------------- */

DEFUN(hal_host_add, hal_host_add_cmd,
      "hal host add A.B.C.D WORD [vlan (1-4094)|ifname IFNAME]",
      "HAL test commands\n"
      "Host/ARP object\n"
      "Add host\n"
      "Host IP address\n"
      "MAC address\n"
      "SVI VLAN\n"
      "VLAN id\n"
      "Physical L3 interface\n"
      "Interface name\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_HOST, "hal host add");
	struct hsl_host_key key = {};
	struct interface *ifp;
	uint8_t mac[6];
	uint32_t ip;

	if (parse_ipv4(argv[3]->arg, &ip) || parse_mac(argv[4]->arg, mac)) {
		vty_out(vty, "%% invalid host IP or MAC\n");
		return CMD_WARNING;
	}
	key.vrf_id = 0;
	key.vlan = 10;
	key.ip = ip;

	/*
	 * 两种出接口写法：
	 *   vlan N      —— SVI，gport 走 hsl_if_svi_lookup
	 *   ifname NAME —— 物理三层口，gport 走 hsl_if_lookup_ifindex
	 *
	 * 注意：物理口形式要求该接口已在 VPP 中映射（port-mapping.json），
	 * 并且 Linux ifindex 一致，否则 hsl_host_add 会停在 WAIT_SVI。
	 */
	if (argc > 6 && strcmp(argv[5]->arg, "ifname") == 0) {
		ifp = if_lookup_by_name(argv[6]->arg, VRF_DEFAULT);
		if (!ifp) {
			vty_out(vty, "%% interface %s not found\n",
				argv[6]->arg);
			return CMD_WARNING;
		}
		key.vlan = 0;
		key.ifindex = ifp->ifindex;
	} else if (argc > 6) {
		key.vlan = (uint16_t)strtoul(argv[6]->arg, NULL, 10);
	}

	if (hsl_host_add(&key, mac, HSL_HOST_SRC_STATIC,
			 HSL_HOST_F_STATIC | HSL_HOST_F_HOST_ROUTE) !=
	    HSL_OK) {
		vty_out(vty, "%% host add failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "host add ok (vlan=%u ifindex=%u)\n", key.vlan,
		key.ifindex);
	return CMD_SUCCESS;
}

DEFUN(hal_host_update, hal_host_update_cmd,
      "hal host update A.B.C.D WORD",
      "HAL test commands\n"
      "Host/ARP object\n"
      "Update host\n"
      "Host IP address\n"
      "MAC address\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_HOST, "hal host update");
	struct hsl_host_key key = {};
	struct hsl_host_entry *host;
	uint8_t mac[6];
	uint32_t ip;

	if (parse_ipv4(argv[3]->arg, &ip) || parse_mac(argv[4]->arg, mac)) {
		vty_out(vty, "%% invalid host IP or MAC\n");
		return CMD_WARNING;
	}
	host = hsl_host_find(0, ip);
	if (host)
		key = host->key;
	else {
		key.vrf_id = 0;
		key.vlan = 10;
		key.ip = ip;
	}
	if (hsl_host_update(&key, mac, HSL_HOST_F_STATIC |
					    HSL_HOST_F_HOST_ROUTE) != HSL_OK) {
		vty_out(vty, "%% host update failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "host update ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_host_del, hal_host_del_cmd, "hal host del A.B.C.D",
      "HAL test commands\n"
      "Host/ARP object\n"
      "Delete host\n"
      "Host IP address\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_HOST, "hal host del");
	struct hsl_host_key key = {};
	uint32_t ip;

	if (parse_ipv4(argv[3]->arg, &ip)) {
		vty_out(vty, "%% invalid host IP\n");
		return CMD_WARNING;
	}
	key.vrf_id = 0;
	key.ip = ip;
	if (hsl_host_del(&key) != HSL_OK) {
		vty_out(vty, "%% host delete failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "host del ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_fdb_update, hal_fdb_update_cmd,
      "hal fdb update (1-4094) WORD WORD",
      "HAL test commands\n"
      "FDB observation\n"
      "Update FDB entry and refresh matching hosts\n"
      "VLAN id\n"
      "MAC address\n"
      "Physical gport\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_FDB, "hal fdb update");
	uint8_t mac[6];
	uint32_t gport;
	uint16_t vlan = (uint16_t)strtoul(argv[3]->arg, NULL, 10);

	if (parse_mac(argv[4]->arg, mac) || parse_u32(argv[5]->arg, &gport)) {
		vty_out(vty, "%% invalid MAC or gport\n");
		return CMD_WARNING;
	}
	if (hsl_fdb_update(vlan, mac, gport, true) != HSL_OK) {
		vty_out(vty, "%% fdb update failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "fdb update ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_fdb_del, hal_fdb_del_cmd, "hal fdb del (1-4094) WORD",
      "HAL test commands\n"
      "FDB observation\n"
      "Delete FDB entry\n"
      "VLAN id\n"
      "MAC address\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_FDB, "hal fdb del");
	uint8_t mac[6];
	uint16_t vlan = (uint16_t)strtoul(argv[3]->arg, NULL, 10);

	if (parse_mac(argv[4]->arg, mac)) {
		vty_out(vty, "%% invalid MAC\n");
		return CMD_WARNING;
	}
	if (hsl_fdb_del(vlan, mac) != HSL_OK) {
		vty_out(vty, "%% fdb delete failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "fdb del ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_route_add, hal_route_add_cmd,
      "hal route add A.B.C.D/M via A.B.C.D",
      "HAL test commands\n"
      "Route/FIB object\n"
      "Add route\n"
      "Destination prefix\n"
      "Next-hop\n"
      "Next-hop IP\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "hal route add");
	uint32_t prefix, nh;
	uint8_t len;

	if (parse_prefix4(argv[3]->arg, &prefix, &len) ||
	    parse_ipv4(argv[5]->arg, &nh)) {
		vty_out(vty, "%% invalid prefix or next-hop\n");
		return CMD_WARNING;
	}
	if (hsl_route_add(0, prefix, len, nh, HSL_ROUTE_STATIC, 0) !=
	    HSL_OK) {
		vty_out(vty, "%% route add failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "route add ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_route_del, hal_route_del_cmd, "hal route del A.B.C.D/M",
      "HAL test commands\n"
      "Route/FIB object\n"
      "Delete route\n"
      "Destination prefix\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "hal route del");
	uint32_t prefix;
	uint8_t len;

	if (parse_prefix4(argv[3]->arg, &prefix, &len)) {
		vty_out(vty, "%% invalid prefix\n");
		return CMD_WARNING;
	}
	if (hsl_route_del(0, prefix, len) != HSL_OK) {
		vty_out(vty, "%% route delete failed\n");
		return CMD_WARNING;
	}
	vty_out(vty, "route del ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_route_bulk_add, hal_route_bulk_add_cmd,
      "hal route bulk add (1-10000) A.B.C.D/M via A.B.C.D",
      "HAL test commands\n"
      "Route/FIB object\n"
      "Bulk operation\n"
      "Add routes\n"
      "Number of routes\n"
      "Base prefix\n"
      "Next-hop\n"
      "Next-hop IP\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "hal route bulk add");
	uint32_t count, prefix, nh;
	uint8_t len;
	int ret;

	count = (uint32_t)strtoul(argv[4]->arg, NULL, 10);
	if (parse_prefix4(argv[5]->arg, &prefix, &len) ||
	    parse_ipv4(argv[7]->arg, &nh)) {
		vty_out(vty, "%% invalid prefix or next-hop\n");
		return CMD_WARNING;
	}
	ret = hsl_route_bulk_add(0, prefix, len, count, nh);
	if (ret != HSL_OK) {
		vty_out(vty, "%% bulk add stopped: %s\n",
			hsl_status_str(ret));
		return CMD_WARNING;
	}
	vty_out(vty, "route bulk add ok count=%u\n", count);
	return CMD_SUCCESS;
}

DEFUN(hal_route_bulk_update, hal_route_bulk_update_cmd,
      "hal route bulk update via A.B.C.D",
      "HAL test commands\n"
      "Route/FIB object\n"
      "Bulk operation\n"
      "Update routes\n"
      "Next-hop\n"
      "Next-hop IP\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "hal route bulk update");
	uint32_t nh;

	if (parse_ipv4(argv[5]->arg, &nh)) {
		vty_out(vty, "%% invalid next-hop\n");
		return CMD_WARNING;
	}
	(void)hsl_route_bulk_update(0, nh);
	vty_out(vty, "route bulk update ok\n");
	return CMD_SUCCESS;
}

DEFUN(hal_route_clear, hal_route_clear_cmd, "hal route clear",
      "HAL test commands\n"
      "Route/FIB object\n"
      "Clear all host/route/fdb objects\n")
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "hal route clear");
	hsl_route_clear();
	vty_out(vty, "route clear ok\n");
	return CMD_SUCCESS;
}

/* -------------------------------------------------------------------------
 * zebra_arp / zebra_neigh -> HSL HOST
 * ------------------------------------------------------------------------- */

static int zebra_hal_host_key_from_ifp(struct interface *ifp,
				       struct hsl_host_key *key)
{
	uint16_t vlan;

	if (!ifp || !key)
		return -1;

	memset(key, 0, sizeof(*key));
	key->vrf_id = ifp->vrf ? ifp->vrf->vrf_id : VRF_DEFAULT;

	if (zebra_switch_svi_parse(ifp->name, &vlan)) {
		key->vlan = vlan;
		key->ifindex = 0;
		return 0;
	}

	if (IS_ZEBRA_IF_BRIDGE(ifp) || IS_ZEBRA_IF_BRIDGE_SLAVE(ifp))
		return -1;

	if (ifp->ifindex == IFINDEX_INTERNAL)
		return -1;

	key->vlan = 0;
	key->ifindex = ifp->ifindex;
	return 0;
}

int zebra_hal_host_add(struct interface *ifp, const struct ipaddr *ip,
		       const struct ethaddr *mac, bool is_static)
{
	struct hsl_host_key key;
	uint8_t macbuf[6];
	int ret;

	if (!ifp || !ip || !mac)
		return -1;
	if (ip->ipa_type != IPADDR_V4)
		return 0;
	if (zebra_hal_host_key_from_ifp(ifp, &key) != 0)
		return 0;

	if (!hal_route_inited)
		zebra_hal_route_init();

	key.ip = ip->ipaddr_v4.s_addr;
	memcpy(macbuf, mac->octet, sizeof(macbuf));
	ret = hsl_host_add(&key, macbuf,
			   is_static ? HSL_HOST_SRC_STATIC
				     : HSL_HOST_SRC_KERNEL,
			   HSL_HOST_F_HOST_ROUTE |
				   (is_static ? HSL_HOST_F_STATIC : 0));
	if (ret != HSL_OK) {
		zlog_warn("HAL-ROUTE: host add %pIA on %s failed: %s",
			  ip, ifp->name, hsl_status_str(ret));
		return -1;
	}
	return 0;
}

int zebra_hal_host_del(struct interface *ifp, const struct ipaddr *ip)
{
	struct hsl_host_key key;
	int ret;

	if (!ifp || !ip)
		return -1;
	if (ip->ipa_type != IPADDR_V4)
		return 0;
	if (zebra_hal_host_key_from_ifp(ifp, &key) != 0)
		return 0;
	if (!hal_route_inited)
		return 0;

	key.ip = ip->ipaddr_v4.s_addr;
	ret = hsl_host_del(&key);
	return (ret == HSL_OK || ret == HSL_ERR_NOENT) ? 0 : -1;
}

int zebra_hal_host_del_all(struct interface *ifp)
{
	struct hsl_host_key key;

	if (!ifp)
		return -1;
	if (zebra_hal_host_key_from_ifp(ifp, &key) != 0)
		return 0;
	if (!hal_route_inited)
		return 0;

	return hsl_host_flush_ifp(key.vrf_id, key.vlan, key.ifindex) == HSL_OK
		       ? 0
		       : -1;
}

/* -------------------------------------------------------------------------
 * zebra RIB -> HSL ROUTE
 * ------------------------------------------------------------------------- */

static bool zebra_hal_route_supported(const struct route_entry *re)
{
	if (!re)
		return false;

	switch (re->type) {
	case ZEBRA_ROUTE_KERNEL:
	case ZEBRA_ROUTE_CONNECT:
	case ZEBRA_ROUTE_LOCAL:
	case ZEBRA_ROUTE_STATIC:
	case ZEBRA_ROUTE_RIP:
	case ZEBRA_ROUTE_RIPNG:
	case ZEBRA_ROUTE_OSPF:
	case ZEBRA_ROUTE_OSPF6:
	case ZEBRA_ROUTE_ISIS:
	case ZEBRA_ROUTE_BGP:
	case ZEBRA_ROUTE_EIGRP:
	case ZEBRA_ROUTE_NHRP:
	case ZEBRA_ROUTE_BGP_DIRECT:
	case ZEBRA_ROUTE_BGP_DIRECT_EXT:
	case ZEBRA_ROUTE_BABEL:
	case ZEBRA_ROUTE_SHARP:
	case ZEBRA_ROUTE_PBR:
	case ZEBRA_ROUTE_OPENFABRIC:
	case ZEBRA_ROUTE_VRRP:
		return true;
	default:
		return false;
	}
}

static uint8_t zebra_hal_route_type(const struct route_entry *re)
{
	switch (re->type) {
	case ZEBRA_ROUTE_CONNECT:
		return HSL_ROUTE_CONNECTED;
	case ZEBRA_ROUTE_LOCAL:
		return HSL_ROUTE_LOCAL;
	case ZEBRA_ROUTE_STATIC:
	case ZEBRA_ROUTE_KERNEL:
		return HSL_ROUTE_STATIC;
	default:
		return HSL_ROUTE_DYNAMIC;
	}
}

/* -------------------------------------------------------------------------
 * Init / RIB hooks
 * ------------------------------------------------------------------------- */

void zebra_hal_route_init(void)
{
	if (hal_route_inited)
		return;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "HAL route init");
	hsl_route_init();
	hal_route_inited = true;

	install_element(VIEW_NODE, &show_hal_route_cmd);
	install_element(VIEW_NODE, &show_hal_host_cmd);
	install_element(VIEW_NODE, &show_hal_fdb_cmd);

	install_element(ENABLE_NODE, &hal_host_add_cmd);
	install_element(ENABLE_NODE, &hal_host_update_cmd);
	install_element(ENABLE_NODE, &hal_host_del_cmd);
	install_element(ENABLE_NODE, &hal_fdb_update_cmd);
	install_element(ENABLE_NODE, &hal_fdb_del_cmd);
	install_element(ENABLE_NODE, &hal_route_add_cmd);
	install_element(ENABLE_NODE, &hal_route_del_cmd);
	install_element(ENABLE_NODE, &hal_route_bulk_add_cmd);
	install_element(ENABLE_NODE, &hal_route_bulk_update_cmd);
	install_element(ENABLE_NODE, &hal_route_clear_cmd);

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "HAL route initialized");
}

void zebra_hal_route_fini(void)
{
	if (!hal_route_inited)
		return;
	hsl_route_fini();
	hal_route_inited = false;
}

void zebra_hal_route_install(struct route_node *rn, struct route_entry *re,
			     struct route_entry *old)
{
	struct prefix *p;
	struct nexthop *nh;
	struct hsl_host_entry *host;
	uint32_t prefix, nh_ip = 0;
	uint8_t type, flags = 0;
	bool have_nh = false;
	bool is_ifindex = false;
	bool is_blackhole = false;
	unsigned int active = 0;

	if (!rn || !re)
		return;

	p = &rn->p;
	if (p->family != AF_INET)
		return;
	if (re->table != RT_TABLE_MAIN)
		return;

	if (!zebra_hal_route_supported(re)) {
		if (old && zebra_hal_route_supported(old))
			zebra_hal_route_uninstall(rn, old);
		return;
	}

	if (!hal_route_inited)
		zebra_hal_route_init();

	prefix = p->u.prefix4.s_addr;
	type = zebra_hal_route_type(re);

	if (re->type == ZEBRA_ROUTE_CONNECT) {
		flags |= HSL_ROUTE_F_CONNECTED;
		have_nh = true;
	} else if (re->type == ZEBRA_ROUTE_LOCAL) {
		flags |= HSL_ROUTE_F_LOCAL;
		have_nh = true;
	}

	for (nh = re->nhe ? re->nhe->nhg.nexthop : NULL; nh; nh = nh->next) {
		if (!CHECK_FLAG(nh->flags, NEXTHOP_FLAG_ACTIVE))
			continue;
		active++;

		if (nh->type == NEXTHOP_TYPE_BLACKHOLE) {
			is_blackhole = true;
			have_nh = true;
			break;
		}
		if (nh->type == NEXTHOP_TYPE_IPV4 ||
		    nh->type == NEXTHOP_TYPE_IPV4_IFINDEX) {
			nh_ip = nh->gate.ipv4.s_addr;
			have_nh = true;
			break;
		}
		if (nh->type == NEXTHOP_TYPE_IFINDEX) {
			is_ifindex = true;
			have_nh = true;
			break;
		}
		/* IPv6 nexthops are ignored in this phase. */
	}

	if (active > 1)
		zlog_warn("HAL-ROUTE: %pFX has %u active nexthops; ECMP uses first",
			  p, active);

	if (!have_nh)
		return;

	if (is_blackhole) {
		type = HSL_ROUTE_BLACKHOLE;
		flags |= HSL_ROUTE_F_BLACKHOLE;
		nh_ip = 0;
	} else if (is_ifindex) {
		if (p->prefixlen == 32) {
			/* ARP /32 host route: point at the HOST. */
			nh_ip = prefix;
		} else if (re->type == ZEBRA_ROUTE_CONNECT) {
			/*
			 * 真正的 connected 路由（接口地址的网段）：
			 * VPP 会根据接口地址自动生成，这里只做标记。
			 */
			type = HSL_ROUTE_CONNECTED;
			flags |= HSL_ROUTE_F_CONNECTED;
			nh_ip = 0;
		}
		/*
		 * 其他"指向出接口"的路由（static 等）不是 connected：
		 * 保持为默认类型、无下一跳，由 HSAI 按"仅指定出接口"
		 * 处理。这里不设 CONNECTED 标志，避免被后端跳过。
		 */
	}

	if (p->prefixlen == 32 && is_ifindex && !is_blackhole &&
	    re->type != ZEBRA_ROUTE_LOCAL &&
	    re->type != ZEBRA_ROUTE_CONNECT) {
		host = hsl_host_find(re->vrf_id, prefix);
		if (host && host->state == HSL_HOST_READY) {
			(void)hsl_route_add(re->vrf_id, prefix, 32, prefix,
					    HSL_ROUTE_HOST,
					    HSL_ROUTE_F_HOST_ROUTE);
			return;
		}
	}

	(void)hsl_route_add(re->vrf_id, prefix, p->prefixlen, nh_ip, type,
			    flags);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE,
		      "route install %pFX type=%u nh=0x%08x",
		      p, type, nh_ip);
}

void zebra_hal_route_uninstall(struct route_node *rn,
			       struct route_entry *re)
{
	struct prefix *p;
	struct hsl_route_entry *route;

	if (!rn || !re)
		return;

	p = &rn->p;
	if (p->family != AF_INET)
		return;
	if (re->table != RT_TABLE_MAIN)
		return;
	if (!zebra_hal_route_supported(re))
		return;
	if (!hal_route_inited)
		return;

	route = hsl_route_find(re->vrf_id, p->u.prefix4.s_addr,
			       p->prefixlen);
	if (route && route->type == HSL_ROUTE_HOST)
		return; /* the HOST owns its /32 route */

	(void)hsl_route_del(re->vrf_id, p->u.prefix4.s_addr,
			    p->prefixlen);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ROUTE, "route uninstall %pFX", p);
}
