// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Layer 2 IGMP snooping (Linux bridge MVP).
 *
 * The Linux bridge owns dynamic IGMP snooping.  zebra owns configuration,
 * static groups, static mrouter ports, host join sockets, and show/clear.
 * iproute2 is used as the dataplane backend so this module can be tested on
 * the same kernels as the existing switch HAL.
 */

#include <zebra.h>

#include <errno.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "command.h"
#include "connected.h"
#include "if.h"
#include "json.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "prefix.h"
#include "privs.h"
#include "vrf.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_switch.h"

DEFINE_MTYPE_STATIC(ZEBRA, MCAST_VLAN, "Zebra mcast VLAN");
DEFINE_MTYPE_STATIC(ZEBRA, MCAST_JOIN, "Zebra mcast host join");
DEFINE_MTYPE_STATIC(ZEBRA, MCAST_MROUTER, "Zebra mcast mrouter");
DEFINE_MTYPE_STATIC(ZEBRA, MCAST_STATIC, "Zebra mcast static group");
DEFINE_MTYPE_STATIC(ZEBRA, MCAST_MDB, "Zebra mcast MDB dump");

extern struct zebra_privs_t zserv_privs;

static bool mcast_inited;
static bool mcast_global_enabled = true;
static bool mcast_host_join = true;
static uint8_t mcast_version = ZEBRA_MCAST_VERSION_DEFAULT;
static uint16_t mcast_max_member = ZEBRA_MCAST_MAX_MEMBER_DEFAULT;
static uint32_t mcast_query_interval = ZEBRA_MCAST_QUERY_INTERVAL_DEFAULT;
static struct zebra_mcast_vlan *mcast_vlans;

static int mcast_run(const char *fmt, ...)
{
	va_list ap;
	char cmd[512];
	int ret;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	frr_with_privs(&zserv_privs) {
		ret = system(cmd);
	}

	return ret;
}

static bool mcast_bridge_exists(void)
{
	return zebra_switch_hal_bridge_ifindex() != 0;
}

static bool mcast_group_valid(struct in_addr group)
{
	uint32_t host = ntohl(group.s_addr);

	/* 224.0.0.0/4, excluding link-local 224.0.0.0/24. */
	if ((host & 0xf0000000U) != 0xe0000000U)
		return false;
	if ((host & 0xffffff00U) == 0xe0000000U)
		return false;
	return true;
}

static bool mcast_source_valid(struct in_addr source)
{
	uint32_t host = ntohl(source.s_addr);

	if (source.s_addr == INADDR_ANY)
		return false;
	if ((host & 0xf0000000U) == 0xe0000000U)
		return false;
	return true;
}

bool zebra_mcast_group_valid(struct in_addr group)
{
	return mcast_group_valid(group);
}

bool zebra_mcast_source_valid(struct in_addr source)
{
	return mcast_source_valid(source);
}

static struct zebra_mcast_vlan *mcast_vlan_lookup(uint16_t vid)
{
	struct zebra_mcast_vlan *vlan;

	for (vlan = mcast_vlans; vlan; vlan = vlan->next)
		if (vlan->vid == vid)
			return vlan;
	return NULL;
}

struct zebra_mcast_vlan *zebra_mcast_vlan_lookup(uint16_t vid)
{
	return mcast_vlan_lookup(vid);
}

static struct zebra_mcast_vlan *mcast_vlan_new(uint16_t vid)
{
	struct zebra_mcast_vlan *vlan;

	vlan = XCALLOC(MTYPE_MCAST_VLAN, sizeof(*vlan));
	vlan->vid = vid;
	vlan->enabled = true;
	vlan->version = 0;
	vlan->next = mcast_vlans;
	mcast_vlans = vlan;
	return vlan;
}

struct zebra_mcast_vlan *zebra_mcast_vlan_get(uint16_t vid)
{
	struct zebra_mcast_vlan *vlan = mcast_vlan_lookup(vid);

	return vlan ? vlan : mcast_vlan_new(vid);
}

static struct zebra_mcast_mrouter *
mcast_mrouter_lookup(struct zebra_mcast_vlan *vlan, const char *ifname)
{
	struct zebra_mcast_mrouter *m;

	for (m = vlan->mrouter; m; m = m->next)
		if (!strcmp(m->ifname, ifname))
			return m;
	return NULL;
}

static struct zebra_mcast_static *
mcast_static_lookup(struct zebra_mcast_vlan *vlan, struct in_addr group,
		    struct in_addr *source, const char *ifname)
{
	struct zebra_mcast_static *s;

	for (s = vlan->statics; s; s = s->next) {
		if (s->group.s_addr != group.s_addr || strcmp(s->ifname, ifname))
			continue;
		if (!!source != s->has_source)
			continue;
		if (source && s->source.s_addr != source->s_addr)
			continue;
		return s;
	}
	return NULL;
}

static struct zebra_mcast_join *
mcast_join_lookup(struct zebra_mcast_vlan *vlan, struct in_addr group)
{
	struct zebra_mcast_join *j;

	for (j = vlan->joins; j; j = j->next)
		if (j->group.s_addr == group.s_addr)
			return j;
	return NULL;
}

/* -------------------------------------------------------------------------
 * Dataplane helpers
 * ------------------------------------------------------------------------- */

static void mcast_apply_global(void)
{
	bool querier = false;
	struct zebra_mcast_vlan *vlan;

	if (!mcast_bridge_exists())
		return;

	for (vlan = mcast_vlans; vlan; vlan = vlan->next)
		if (vlan->querier || vlan->has_querier_addr)
			querier = true;

	(void)zebra_switch_hal_mcast_set_global(mcast_global_enabled,
						querier, mcast_version,
						mcast_max_member);
}

static int mcast_apply_static(struct zebra_mcast_static *st)
{
	int ret;

	if (!mcast_bridge_exists()) {
		st->installed = false;
		st->last_error = -ENODEV;
		return -1;
	}

	ret = zebra_switch_hal_mcast_mdb_add(
		zebra_switch_hal_bridge_ifindex(), if_nametoindex(st->ifname),
		st->vid, st->group, st->has_source ? &st->source : NULL, true);

	st->installed = (ret == 0);
	st->last_error = ret == 0 ? 0 : -EIO;
	return ret;
}

static void mcast_remove_static(struct zebra_mcast_static *st)
{
	if (!st->installed || !mcast_bridge_exists())
		return;

	(void)zebra_switch_hal_mcast_mdb_del(
		zebra_switch_hal_bridge_ifindex(), if_nametoindex(st->ifname),
		st->vid, st->group, st->has_source ? &st->source : NULL);
	st->installed = false;
}

static int mcast_apply_mrouter(struct zebra_mcast_mrouter *m)
{
	int ret;

	if (!mcast_bridge_exists()) {
		m->installed = false;
		return -1;
	}

	ret = zebra_switch_hal_mcast_set_mrouter(if_nametoindex(m->ifname), true);
	m->installed = (ret == 0);
	return ret;
}

static bool mcast_find_svi(uint16_t vid, char *ifname, size_t len,
			   struct in_addr *addr)
{
	struct interface *ifp;
	struct connected *ifc;

	snprintf(ifname, len, "vlan%u", vid);
	ifp = if_lookup_by_name(ifname, VRF_DEFAULT);
	if (!ifp)
		return false;

	for (ifc = if_connected_first(ifp->connected); ifc;
	     ifc = if_connected_next(ifp->connected, ifc)) {
		if (ifc->address && ifc->address->family == AF_INET) {
			*addr = ifc->address->u.prefix4;
			return true;
		}
	}
	return false;
}

bool zebra_mcast_svi_ready(uint16_t vid)
{
	char svi[IFNAMSIZ];
	struct in_addr addr;

	return mcast_find_svi(vid, svi, sizeof(svi), &addr);
}

bool zebra_mcast_svi_has_addr(uint16_t vid, struct in_addr addr)
{
	char svi[IFNAMSIZ];
	struct in_addr svi_addr;

	if (!mcast_find_svi(vid, svi, sizeof(svi), &svi_addr))
		return false;
	return svi_addr.s_addr == addr.s_addr;
}

static int mcast_join_drop(struct zebra_mcast_join *j)
{
	struct ip_mreq mreq;

	if (!j->joined || j->fd < 0)
		return 0;

	memset(&mreq, 0, sizeof(mreq));
	mreq.imr_multiaddr = j->group;
	mreq.imr_interface = j->source;
	(void)setsockopt(j->fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mreq,
			 sizeof(mreq));
	close(j->fd);
	j->fd = -1;
	j->joined = false;
	j->leave_ops++;
	return 0;
}

static int mcast_join_apply(struct zebra_mcast_vlan *vlan,
			    struct zebra_mcast_join *j)
{
	char svi[IFNAMSIZ] = {0};
	struct in_addr source;
	struct ip_mreq mreq;
	uint8_t version;
	int fd;

	if (!mcast_host_join) {
		mcast_join_drop(j);
		j->pending = true;
		snprintf(j->last_error, sizeof(j->last_error),
			 "host-join disabled");
		return -1;
	}

	if (!mcast_find_svi(vlan->vid, svi, sizeof(svi), &source)) {
		mcast_join_drop(j);
		j->pending = true;
		snprintf(j->last_error, sizeof(j->last_error),
			 "SVI vlan%u has no IPv4 address", vlan->vid);
		return -1;
	}

	version = zebra_mcast_vlan_effective_version(vlan);
	if (version < 1 || version > 3)
		version = 2;

	/* Already joined with the same source and version. */
	if (j->joined && j->version == version &&
	    j->source.s_addr == source.s_addr)
		return 0;

	mcast_join_drop(j);
	snprintf(j->svi, sizeof(j->svi), "%s", svi);
	j->source = source;
	j->version = version;
	j->last_error[0] = '\0';

	if (mcast_run("echo %u > /proc/sys/net/ipv4/conf/%s/force_igmp_version",
		      version, svi) != 0)
		snprintf(j->last_error, sizeof(j->last_error),
			 "force_igmp_version write failed (kernel default used)");

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) {
		j->pending = true;
		snprintf(j->last_error, sizeof(j->last_error),
			 "socket: %s", strerror(errno));
		return -1;
	}

	memset(&mreq, 0, sizeof(mreq));
	mreq.imr_multiaddr = j->group;
	mreq.imr_interface = source;
	if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq,
		       sizeof(mreq)) < 0) {
		j->pending = true;
		snprintf(j->last_error, sizeof(j->last_error),
			 "IP_ADD_MEMBERSHIP: %s", strerror(errno));
		close(fd);
		return -1;
	}

	j->fd = fd;
	j->joined = true;
	j->pending = false;
	j->join_ops++;
	j->joined_at = time(NULL);
	return 0;
}

static void mcast_apply_all_vlans(void)
{
	struct zebra_mcast_vlan *vlan;
	struct zebra_mcast_mrouter *m;
	struct zebra_mcast_static *st;
	struct zebra_mcast_join *j;

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		for (m = vlan->mrouter; m; m = m->next)
			(void)mcast_apply_mrouter(m);
		for (st = vlan->statics; st; st = st->next)
			if (!st->installed)
				(void)mcast_apply_static(st);
		for (j = vlan->joins; j; j = j->next)
			(void)mcast_join_apply(vlan, j);
	}
}

void zebra_mcast_apply_vlan(uint16_t vid)
{
	struct zebra_mcast_vlan *vlan;
	struct zebra_mcast_mrouter *m;
	struct zebra_mcast_static *st;
	struct zebra_mcast_join *j;

	if (!mcast_inited)
		return;

	vlan = zebra_mcast_vlan_lookup(vid);
	if (!vlan)
		return;

	zlog_debug("MCAST: apply vlan %u", vid);
	for (m = vlan->mrouter; m; m = m->next)
		(void)mcast_apply_mrouter(m);
	for (st = vlan->statics; st; st = st->next)
		if (!st->installed)
			(void)mcast_apply_static(st);
	for (j = vlan->joins; j; j = j->next)
		(void)mcast_join_apply(vlan, j);
}

void zebra_mcast_apply_vlans(const uint8_t *changed)
{
	if (!changed)
		return;

	for (size_t i = 0; i < ZEBRA_SWITCH_VLAN_MAP_BYTES; i++) {
		uint8_t bits = changed[i];

		while (bits) {
			uint8_t bit = __builtin_ctz(bits);
			uint16_t vid = (uint16_t)(i * 8 + bit);

			if (vid >= ZEBRA_MCAST_VLAN_MIN &&
			    vid <= ZEBRA_MCAST_VLAN_MAX)
				zebra_mcast_apply_vlan(vid);
			bits &= (uint8_t)(bits - 1);
		}
	}
}

void zebra_mcast_apply_all(void)
{
	if (!mcast_inited)
		return;

	mcast_apply_global();
	mcast_apply_all_vlans();
}

/* -------------------------------------------------------------------------
 * Configuration API
 * ------------------------------------------------------------------------- */

bool zebra_mcast_global_enabled(void)
{
	return mcast_global_enabled;
}

void zebra_mcast_set_global_enabled(bool enable)
{
	mcast_global_enabled = enable;
	mcast_apply_global();
	zebra_mcast_apply_all();
}

bool zebra_mcast_host_join_enabled(void)
{
	return mcast_host_join;
}

void zebra_mcast_set_host_join(bool enable)
{
	mcast_host_join = enable;
	zebra_mcast_apply_all();
}

uint8_t zebra_mcast_global_version(void)
{
	return mcast_version;
}

void zebra_mcast_set_global_version(uint8_t version)
{
	if (version < 1 || version > 3)
		return;
	mcast_version = version;
	zebra_mcast_apply_all();
}

uint16_t zebra_mcast_max_member(void)
{
	return mcast_max_member;
}

void zebra_mcast_set_max_member(uint16_t max_member)
{
	if (!max_member)
		return;
	mcast_max_member = max_member;
	mcast_apply_global();
}

uint32_t zebra_mcast_query_interval(void)
{
	return mcast_query_interval;
}

void zebra_mcast_set_query_interval(uint32_t interval)
{
	if (interval)
		mcast_query_interval = interval;
}

uint8_t zebra_mcast_vlan_effective_version(const struct zebra_mcast_vlan *vlan)
{
	if (vlan && vlan->version)
		return vlan->version;
	return mcast_version;
}

void zebra_mcast_vlan_set_enabled(uint16_t vid, bool enable)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);

	vlan->enabled = enable;
	mcast_apply_global();

	/*
	 * The MVP bridge backend is global.  For a single configured VLAN we
	 * can still make enable/no enable observable by toggling global
	 * snooping.  Multiple VLANs keep per-VLAN state for show and are
	 * documented as a backend limitation.
	 */
	{
		struct zebra_mcast_vlan *v;
		int count = 0;
		bool any_disabled = false;

		for (v = mcast_vlans; v; v = v->next) {
			count++;
			if (!v->enabled)
				any_disabled = true;
		}
		if (count == 1 && (any_disabled || !mcast_global_enabled))
			(void)zebra_switch_hal_mcast_set_global(
				false, false, mcast_version, mcast_max_member);
		else
			mcast_apply_global();
	}
}

void zebra_mcast_vlan_set_version(uint16_t vid, uint8_t version)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);

	if (version > 3)
		return;
	vlan->version = version;
	zebra_mcast_apply_vlan(vid);
}

void zebra_mcast_vlan_set_querier(uint16_t vid, bool enable)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);

	vlan->querier = enable;
	mcast_apply_global();
}

int zebra_mcast_vlan_set_querier_addr(uint16_t vid, struct in_addr *addr)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);

	if (!addr)
		return -EINVAL;
	vlan->querier_addr = *addr;
	vlan->has_querier_addr = true;
	vlan->querier = true;
	mcast_apply_global();
	return 0;
}

void zebra_mcast_vlan_clear_querier_addr(uint16_t vid)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);

	memset(&vlan->querier_addr, 0, sizeof(vlan->querier_addr));
	vlan->has_querier_addr = false;
	mcast_apply_global();
}

int zebra_mcast_mrouter_add(uint16_t vid, const char *ifname)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);
	struct zebra_mcast_mrouter *m;

	if (!ifname || !ifname[0])
		return -EINVAL;

	m = mcast_mrouter_lookup(vlan, ifname);
	if (!m) {
		m = XCALLOC(MTYPE_MCAST_MROUTER, sizeof(*m));
		snprintf(m->ifname, sizeof(m->ifname), "%s", ifname);
		m->next = vlan->mrouter;
		vlan->mrouter = m;
	}
	return mcast_apply_mrouter(m);
}

int zebra_mcast_mrouter_del(uint16_t vid, const char *ifname)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_lookup(vid);
	struct zebra_mcast_mrouter **pp, *m;

	if (!vlan)
		return 0;

	for (pp = &vlan->mrouter; (m = *pp); pp = &m->next) {
		if (strcmp(m->ifname, ifname))
			continue;
		*pp = m->next;
		if (mcast_bridge_exists())
			(void)zebra_switch_hal_mcast_set_mrouter(
				if_nametoindex(m->ifname), false);
		XFREE(MTYPE_MCAST_MROUTER, m);
		return 0;
	}
	return 0;
}

int zebra_mcast_static_add(uint16_t vid, struct in_addr group,
			   struct in_addr *source, const char *ifname)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);
	struct zebra_mcast_static *st;

	if (!mcast_group_valid(group) || !ifname || !ifname[0])
		return -EINVAL;
	if (source && !mcast_source_valid(*source))
		return -EINVAL;

	st = mcast_static_lookup(vlan, group, source, ifname);
	if (!st) {
		st = XCALLOC(MTYPE_MCAST_STATIC, sizeof(*st));
		st->vid = vid;
		st->group = group;
		if (source) {
			st->has_source = true;
			st->source = *source;
		}
		snprintf(st->ifname, sizeof(st->ifname), "%s", ifname);
		st->next = vlan->statics;
		vlan->statics = st;
	}
	return mcast_apply_static(st);
}

int zebra_mcast_static_del(uint16_t vid, struct in_addr group,
			   struct in_addr *source, const char *ifname)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_lookup(vid);
	struct zebra_mcast_static **pp, *st;

	if (!vlan)
		return 0;

	for (pp = &vlan->statics; (st = *pp); pp = &st->next) {
		if (st->group.s_addr != group.s_addr ||
		    strcmp(st->ifname, ifname))
			continue;
		if (!!source != st->has_source)
			continue;
		if (source && st->source.s_addr != source->s_addr)
			continue;
		*pp = st->next;
		mcast_remove_static(st);
		XFREE(MTYPE_MCAST_STATIC, st);
		return 0;
	}
	return 0;
}

int zebra_mcast_join_add(uint16_t vid, struct in_addr group)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_get(vid);
	struct zebra_mcast_join *j;

	if (!mcast_group_valid(group))
		return -EINVAL;

	j = mcast_join_lookup(vlan, group);
	if (!j) {
		j = XCALLOC(MTYPE_MCAST_JOIN, sizeof(*j));
		j->group = group;
		j->fd = -1;
		j->next = vlan->joins;
		vlan->joins = j;
	}
	return mcast_join_apply(vlan, j);
}

int zebra_mcast_join_del(uint16_t vid, struct in_addr group)
{
	struct zebra_mcast_vlan *vlan = zebra_mcast_vlan_lookup(vid);
	struct zebra_mcast_join **pp, *j;

	if (!vlan)
		return 0;

	for (pp = &vlan->joins; (j = *pp); pp = &j->next) {
		if (j->group.s_addr != group.s_addr)
			continue;
		*pp = j->next;
		mcast_join_drop(j);
		XFREE(MTYPE_MCAST_JOIN, j);
		return 0;
	}
	return 0;
}

/* -------------------------------------------------------------------------
 * MDB dump / clear / show
 * ------------------------------------------------------------------------- */

static int mcast_dump_mdb(struct zebra_mcast_mdb_entry *entries, int max)
{
	FILE *fp;
	char line[512];
	int count = 0;

	if (!mcast_bridge_exists())
		return 0;

	fp = popen("/sbin/bridge -d mdb show dev br0 2>/dev/null", "r");
	if (!fp)
		return 0;

	while (fgets(line, sizeof(line), fp) && count < max) {
		char *tok, *save = NULL;
		char *port = NULL, *group = NULL, *source = NULL;
		char *proto = NULL;
		bool permanent = false;
		int vid = 1;

		for (tok = strtok_r(line, " \t\r\n", &save); tok;
		     tok = strtok_r(NULL, " \t\r\n", &save)) {
			if (!strcmp(tok, "port"))
				port = strtok_r(NULL, " \t\r\n", &save);
			else if (!strcmp(tok, "grp"))
				group = strtok_r(NULL, " \t\r\n", &save);
			else if (!strcmp(tok, "src"))
				source = strtok_r(NULL, " \t\r\n", &save);
			else if (!strcmp(tok, "vid"))
				vid = atoi(strtok_r(NULL, " \t\r\n", &save));
			else if (!strcmp(tok, "permanent"))
				permanent = true;
			else if (!strcmp(tok, "proto"))
				proto = strtok_r(NULL, " \t\r\n", &save);
		}

		if (!port || !group || strchr(group, ':'))
			continue;
		/* Host join entries are shown by join-groups, not groups. */
		if (!strcmp(port, "br0"))
			continue;

		memset(&entries[count], 0, sizeof(entries[count]));
		entries[count].vid = vid;
		snprintf(entries[count].group, sizeof(entries[count].group),
			 "%s", group);
		snprintf(entries[count].source, sizeof(entries[count].source),
			 "%s", source ? source : "*");
		snprintf(entries[count].port, sizeof(entries[count].port),
			 "%s", port);
		snprintf(entries[count].proto, sizeof(entries[count].proto),
			 "%s", proto ? proto : "-");
		entries[count].permanent = permanent;
		count++;
	}

	pclose(fp);
	return count;
}

static void mcast_show_group_entry(struct vty *vty,
				   const struct zebra_mcast_mdb_entry *e,
				   bool detail)
{
	vty_out(vty, "%-6u%-16s%-16s%-9s%-8s%s\n", e->vid, e->group,
		e->source, e->permanent ? "static" : "igmp",
		e->permanent ? "-" : "v2/v3", e->port);
	if (detail)
		vty_out(vty, "  port %s proto %s type %s vid %u\n", e->port,
			e->proto, e->permanent ? "permanent" : "temporary",
			e->vid);
}

static void mcast_show_group_json(struct json_object *array,
				  const struct zebra_mcast_mdb_entry *e)
{
	json_object *obj = json_object_new_object();

	json_object_int_add(obj, "vlan", e->vid);
	json_object_string_add(obj, "group", e->group);
	json_object_string_add(obj, "source", e->source);
	json_object_string_add(obj, "port", e->port);
	json_object_string_add(obj, "type",
			       e->permanent ? "static" : "dynamic");
	json_object_string_add(obj, "protocol", e->proto);
	json_object_array_add(array, obj);
}

void zebra_mcast_show_groups(struct vty *vty, int vid, const char *group,
			     bool detail, bool json)
{
	struct zebra_mcast_mdb_entry *entries;
	json_object *root = NULL, *array = NULL;
	int count, i, shown = 0;
	struct in_addr filter;

	if (group && inet_pton(AF_INET, group, &filter) != 1) {
		vty_out(vty, "%% Invalid group address: %s\n", group);
		return;
	}

	entries = XCALLOC(MTYPE_MCAST_MDB,
			  sizeof(*entries) * ZEBRA_MCAST_MDB_MAX);
	count = mcast_dump_mdb(entries, ZEBRA_MCAST_MDB_MAX);

	if (json) {
		root = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(root, "groups", array);
	} else {
		vty_out(vty, "%-6s%-16s%-16s%-9s%-8s%s\n", "Vlan", "Group",
			"Source", "Type", "Version", "Ports");
		vty_out(vty, "%-6s%-16s%-16s%-9s%-8s%s\n", "----",
			"---------------", "---------------", "--------",
			"-------", "-----");
	}

	for (i = 0; i < count; i++) {
		if (vid > 0 && entries[i].vid != (uint16_t)vid)
			continue;
		if (group && strcmp(entries[i].group, group))
			continue;
		shown++;
		if (json)
			mcast_show_group_json(array, &entries[i]);
		else
			mcast_show_group_entry(vty, &entries[i], detail);
	}

	if (json) {
		json_object_int_add(root, "total", shown);
		vty_json(vty, root);
	} else {
		vty_out(vty, "\nTotal groups: %d\n", shown);
	}

	XFREE(MTYPE_MCAST_MDB, entries);
}

void zebra_mcast_show_join_groups(struct vty *vty, int vid, bool detail,
				  bool json)
{
	struct zebra_mcast_vlan *vlan;
	struct zebra_mcast_join *j;
	json_object *root = NULL, *array = NULL;
	int total = 0;

	if (json) {
		root = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(root, "joinGroups", array);
	} else {
		vty_out(vty, "%-8s%s\n", "VLAN", "Host Join Group");
		vty_out(vty, "%-8s%s\n", "--------", "--------------------");
	}

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		if (vid > 0 && vlan->vid != (uint16_t)vid)
			continue;
		for (j = vlan->joins; j; j = j->next) {
			char group[INET_ADDRSTRLEN];
			char source[INET_ADDRSTRLEN];

			inet_ntop(AF_INET, &j->group, group, sizeof(group));
			inet_ntop(AF_INET, &j->source, source, sizeof(source));
			total++;
			if (json) {
				json_object *obj = json_object_new_object();

				json_object_int_add(obj, "vlan", vlan->vid);
				json_object_string_add(obj, "group", group);
				json_object_string_add(obj, "interface", j->svi);
				json_object_string_add(obj, "source", source);
				json_object_int_add(obj, "version",
						    j->version);
				json_object_string_add(
					obj, "state",
					j->joined ? "Active"
						  : (j->pending ? "Pending"
								: "Down"));
				json_object_array_add(array, obj);
				continue;
			}
			vty_out(vty, "%-8u%s\n", vlan->vid, group);
			if (detail) {
				vty_out(vty, "  Interface       : %s\n",
					j->svi[0] ? j->svi : "-");
				vty_out(vty, "  Source Address  : %s\n",
					source[0] ? source : "-");
				vty_out(vty, "  Version         : %u\n",
					j->version);
				vty_out(vty, "  State           : %s\n",
					j->joined ? "Active"
						  : (j->pending ? "Pending"
								: "Down"));
				vty_out(vty, "  Joined          : %ld ago\n",
					j->joined_at ? (long)(time(NULL) - j->joined_at)
						     : 0L);
				vty_out(vty, "  Last Error      : %s\n",
					j->last_error[0] ? j->last_error : "-");
				vty_out(vty, "  Join Operations : %" PRIu64
					     "\n", j->join_ops);
				vty_out(vty, "  Leave Operations: %" PRIu64
					     "\n", j->leave_ops);
			}
		}
	}

	if (json) {
		json_object_int_add(root, "total", total);
		vty_json(vty, root);
	} else {
		vty_out(vty, "\nTotal host joins: %d\n", total);
	}
}

void zebra_mcast_show_mrouter(struct vty *vty, int vid, bool json)
{
	struct zebra_mcast_vlan *vlan;
	struct zebra_mcast_mrouter *m;
	json_object *root = NULL, *array = NULL;
	int total = 0;

	if (json) {
		root = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(root, "mrouter", array);
	} else {
		vty_out(vty, "%-8s%-18s%-9s%-16s%s\n", "VLAN", "Interface",
			"Mode", "Uptime", "Expires-time");
		vty_out(vty, "%-8s%-18s%-9s%-16s%s\n", "--------",
			"-----------------", "--------", "---------------",
			"---------------");
	}

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		if (vid > 0 && vlan->vid != (uint16_t)vid)
			continue;
		for (m = vlan->mrouter; m; m = m->next) {
			total++;
			if (json) {
				json_object *obj = json_object_new_object();

				json_object_int_add(obj, "vlan", vlan->vid);
				json_object_string_add(obj, "interface",
						       m->ifname);
				json_object_string_add(obj, "mode", "static");
				json_object_array_add(array, obj);
			} else {
				vty_out(vty, "%-8u%-18s%-9s%-16s%s\n",
					vlan->vid, m->ifname, "static", "-",
					"-");
			}
		}
	}

	if (json) {
		json_object_int_add(root, "total", total);
		vty_json(vty, root);
	} else {
		vty_out(vty, "\nTotal mrouter ports: %d\n", total);
	}
}

void zebra_mcast_show_querier(struct vty *vty, int vid, bool json)
{
	struct zebra_mcast_vlan *vlan;
	json_object *root = NULL, *array = NULL;
	int total = 0;

	if (json) {
		root = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(root, "querier", array);
	} else {
		vty_out(vty, "Global Igmp Snooping Querier Configuration:\n");
		vty_out(vty, "------------------------------------+-----------\n");
		vty_out(vty, "Version                             : %u\n",
			mcast_version);
		vty_out(vty, "Query Interval (sec)                : %u\n",
			mcast_query_interval);
		vty_out(vty, "Max Member Number                   : %u\n",
			mcast_max_member);
	}

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		char addr[INET_ADDRSTRLEN] = "-";

		if (vid > 0 && vlan->vid != (uint16_t)vid)
			continue;
		if (vlan->has_querier_addr)
			inet_ntop(AF_INET, &vlan->querier_addr, addr,
				  sizeof(addr));
		total++;
		if (json) {
			json_object *obj = json_object_new_object();

			json_object_int_add(obj, "vlan", vlan->vid);
			json_object_boolean_add(obj, "querier", vlan->querier);
			json_object_string_add(obj, "address", addr);
			json_object_int_add(obj, "version",
					    zebra_mcast_vlan_effective_version(
						    vlan));
			json_object_array_add(array, obj);
		} else {
			vty_out(vty, "\nVLAN %u:\n", vlan->vid);
			vty_out(vty,
				"------------------------------------+-----------\n");
			vty_out(vty, "Admin State                         : %s\n",
				vlan->querier ? "Enabled" : "Disabled");
			vty_out(vty, "Admin Version                       : %u\n",
				zebra_mcast_vlan_effective_version(vlan));
			vty_out(vty,
				"Operational State                   : %s\n",
				vlan->querier ? "Querier" : "Non-Querier");
			vty_out(vty,
				"Querier Configure Address           : %s\n",
				addr);
			vty_out(vty,
				"Querier Operational Address         : %s\n",
				addr);
			vty_out(vty, "Query Interval (sec)                : %u\n",
				mcast_query_interval);
		}
	}

	if (json) {
		json_object_int_add(root, "total", total);
		vty_json(vty, root);
	}
}

void zebra_mcast_show_global(struct vty *vty, bool json)
{
	struct zebra_mcast_vlan *vlan;
	json_object *root;
	int vlan_count = 0, mrouter_count = 0, join_count = 0;

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		struct zebra_mcast_mrouter *m;
		struct zebra_mcast_join *j;

		vlan_count++;
		for (m = vlan->mrouter; m; m = m->next)
			mrouter_count++;
		for (j = vlan->joins; j; j = j->next)
			join_count++;
	}

	if (json) {
		root = json_object_new_object();
		json_object_boolean_add(root, "snooping", mcast_global_enabled);
		json_object_boolean_add(root, "hostJoin", mcast_host_join);
		json_object_int_add(root, "version", mcast_version);
		json_object_int_add(root, "maxMember", mcast_max_member);
		json_object_int_add(root, "queryInterval",
				    mcast_query_interval);
		json_object_int_add(root, "vlans", vlan_count);
		json_object_int_add(root, "mrouterPorts", mrouter_count);
		json_object_int_add(root, "hostJoins", join_count);
		vty_json(vty, root);
		return;
	}

	vty_out(vty, "Global IGMP Snooping configuration:\n");
	vty_out(vty, "------------------------------------+-----------\n");
	vty_out(vty, "Igmp Snooping                       : %s\n",
		mcast_global_enabled ? "Enabled" : "Disabled");
	vty_out(vty, "Fast-Leave                          : Disabled\n");
	vty_out(vty, "Report-Suppression                  : Enabled (kernel)\n");
	vty_out(vty, "Version                             : %u\n", mcast_version);
	vty_out(vty, "Robustness Variable                 : 2\n");
	vty_out(vty, "Max Member Number                   : %u\n",
		mcast_max_member);
	vty_out(vty, "Unknown Multicast Behavior          : Flood (kernel)\n");
	vty_out(vty, "Host Join                           : %s\n",
		mcast_host_join ? "Enabled" : "Disabled");
	vty_out(vty, "Per-VLAN Snooping                   : Limited (bridge backend)\n");
	vty_out(vty, "Kernel MDB                          : %s\n",
		mcast_bridge_exists() ? "br0 present" : "br0 absent");
}

void zebra_mcast_show_vlans(struct vty *vty, int vid, bool json)
{
	struct zebra_mcast_vlan *vlan;
	json_object *root = NULL, *array = NULL;
	int total = 0;

	if (json) {
		root = json_object_new_object();
		array = json_object_new_array();
		json_object_object_add(root, "vlans", array);
	} else {
		vty_out(vty, "%-8s%-10s%-9s%-9s%-18s%-8s%s\n", "VLAN",
			"Snooping", "Version", "Querier", "Querier Address",
			"Groups", "Mrouter Ports");
		vty_out(vty, "%-8s%-10s%-9s%-9s%-18s%-8s%s\n", "--------",
			"--------", "-------", "-------", "---------------",
			"------", "------------");
	}

	for (vlan = mcast_vlans; vlan; vlan = vlan->next) {
		char addr[INET_ADDRSTRLEN] = "-";
		char ports[256] = "-";
		struct zebra_mcast_mrouter *m;
		struct zebra_mcast_static *st;
		size_t used = 0;
		int groups = 0;

		if (vid > 0 && vlan->vid != (uint16_t)vid)
			continue;
		if (vlan->has_querier_addr)
			inet_ntop(AF_INET, &vlan->querier_addr, addr,
				  sizeof(addr));
		for (m = vlan->mrouter; m; m = m->next) {
			int n = snprintf(ports + used, sizeof(ports) - used,
					 "%s%s(static)", used ? "," : "",
					 m->ifname);

			if (n > 0)
				used += MIN((size_t)n, sizeof(ports) - used);
		}
		for (st = vlan->statics; st; st = st->next)
			groups++;
		total++;
		if (json) {
			json_object *obj = json_object_new_object();

			json_object_int_add(obj, "vlan", vlan->vid);
			json_object_boolean_add(obj, "snooping",
						vlan->enabled);
			json_object_int_add(obj, "version",
					    zebra_mcast_vlan_effective_version(
						    vlan));
			json_object_boolean_add(obj, "querier",
						vlan->querier);
			json_object_string_add(obj, "querierAddress", addr);
			json_object_int_add(obj, "staticGroups", groups);
			json_object_string_add(obj, "mrouterPorts", ports);
			json_object_array_add(array, obj);
		} else {
			vty_out(vty, "%-8u%-10s%-9u%-9s%-18s%-8d%s\n",
				vlan->vid,
				vlan->enabled ? "Enabled" : "Disabled",
				zebra_mcast_vlan_effective_version(vlan),
				vlan->querier ? "Enabled" : "Disabled", addr,
				groups, ports);
		}
	}

	if (json) {
		json_object_int_add(root, "total", total);
		vty_json(vty, root);
	}
}

int zebra_mcast_clear_dynamic(struct vty *vty, int vid, const char *group,
			      const char *ifname)
{
	struct zebra_mcast_mdb_entry *entries;
	struct in_addr filter;
	int count, i, cleared = 0;

	if (group && inet_pton(AF_INET, group, &filter) != 1) {
		vty_out(vty, "%% Invalid group address: %s\n", group);
		return -1;
	}

	entries = XCALLOC(MTYPE_MCAST_MDB,
			  sizeof(*entries) * ZEBRA_MCAST_MDB_MAX);
	count = mcast_dump_mdb(entries, ZEBRA_MCAST_MDB_MAX);

	for (i = 0; i < count; i++) {
		int ret;

		if (entries[i].permanent)
			continue;
		if (!strcmp(entries[i].port, "br0"))
			continue;
		if (vid > 0 && entries[i].vid != (uint16_t)vid)
			continue;
		if (group && strcmp(entries[i].group, group))
			continue;
		if (ifname && ifname[0] && strcmp(entries[i].port, ifname))
			continue;

		{
			struct in_addr g, src;
			struct in_addr *srcp = NULL;

			if (inet_pton(AF_INET, entries[i].group, &g) != 1)
				continue;
			if (strcmp(entries[i].source, "*")) {
				if (inet_pton(AF_INET, entries[i].source,
					      &src) != 1)
					continue;
				srcp = &src;
			}
			ret = zebra_switch_hal_mcast_mdb_del(
				zebra_switch_hal_bridge_ifindex(),
				if_nametoindex(entries[i].port),
				entries[i].vid, g, srcp);
		}
		if (ret == 0)
			cleared++;
	}

	XFREE(MTYPE_MCAST_MDB, entries);
	vty_out(vty, "Cleared %d dynamic multicast group entr%s\n", cleared,
		cleared == 1 ? "y" : "ies");
	return cleared;
}

/* -------------------------------------------------------------------------
 * Lifecycle
 * ------------------------------------------------------------------------- */

void zebra_mcast_init(void)
{
	if (mcast_inited)
		return;

	mcast_inited = true;
	mcast_global_enabled = true;
	mcast_host_join = true;
	mcast_version = ZEBRA_MCAST_VERSION_DEFAULT;
	mcast_max_member = ZEBRA_MCAST_MAX_MEMBER_DEFAULT;
	mcast_query_interval = ZEBRA_MCAST_QUERY_INTERVAL_DEFAULT;
	mcast_vlans = NULL;
}

void zebra_mcast_fini(void)
{
	struct zebra_mcast_vlan *vlan, *vn;

	if (!mcast_inited)
		return;

	for (vlan = mcast_vlans; vlan; vlan = vn) {
		struct zebra_mcast_join *j, *jn;
		struct zebra_mcast_mrouter *m, *mn;
		struct zebra_mcast_static *st, *stn;

		vn = vlan->next;
		for (j = vlan->joins; j; j = jn) {
			jn = j->next;
			mcast_join_drop(j);
			XFREE(MTYPE_MCAST_JOIN, j);
		}
		for (m = vlan->mrouter; m; m = mn) {
			mn = m->next;
			XFREE(MTYPE_MCAST_MROUTER, m);
		}
		for (st = vlan->statics; st; st = stn) {
			stn = st->next;
			XFREE(MTYPE_MCAST_STATIC, st);
		}
		XFREE(MTYPE_MCAST_VLAN, vlan);
	}
	mcast_vlans = NULL;
	mcast_inited = false;
}
