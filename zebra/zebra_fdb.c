// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra L2 forwarding database (MAC address table).
 *
 * The Linux bridge is the source of truth for dynamic/local entries.  This
 * module keeps a software mirror for show/clear and keeps the configured
 * static entries in sync with the kernel dataplane.
 */

#include <zebra.h>

#include <linux/neighbour.h>

#include "hash.h"
#include "if.h"
#include "jhash.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "prefix.h"
#include "vrf.h"
#include "yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_router.h"
#include "zebra/zebra_switch.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_FDB_ENTRY, "Zebra FDB entry");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_FDB_STATIC, "Zebra FDB static config");

struct zebra_fdb_static {
	struct zebra_fdb_key key;
	char ifname[IFNAMSIZ];
	ifindex_t ifindex;
	bool installed;
	bool active;
	int last_error;
	time_t last_retry;
};

static struct hash *fdb_table;
static struct hash *fdb_static_table;
static struct zebra_fdb_stats fdb_stats;
static uint32_t fdb_aging_time = ZEBRA_FDB_AGING_TIME_DEFAULT;
static ifindex_t fdb_bridge_ifindex;
static uint32_t fdb_generation;
static bool fdb_dump_pending;
static bool fdb_inited;

static unsigned int fdb_hash_key(const void *data)
{
	const struct zebra_fdb_key *key = data;
	uint32_t h = key->vid;

	return jhash(&key->mac, sizeof(key->mac), h);
}

static bool fdb_hash_cmp(const void *a, const void *b)
{
	const struct zebra_fdb_key *ka = a;
	const struct zebra_fdb_key *kb = b;

	return ka->vid == kb->vid &&
	       memcmp(&ka->mac, &kb->mac, sizeof(ka->mac)) == 0;
}

static void *fdb_entry_alloc(void *p)
{
	const struct zebra_fdb_entry *tmp = p;
	struct zebra_fdb_entry *entry;

	entry = XCALLOC(MTYPE_ZEBRA_FDB_ENTRY, sizeof(*entry));
	*entry = *tmp;

	return entry;
}

static void *fdb_static_alloc(void *p)
{
	const struct zebra_fdb_static *tmp = p;
	struct zebra_fdb_static *entry;

	entry = XCALLOC(MTYPE_ZEBRA_FDB_STATIC, sizeof(*entry));
	*entry = *tmp;

	return entry;
}

static struct zebra_fdb_entry *fdb_entry_lookup(const struct zebra_fdb_key *key)
{
	struct zebra_fdb_entry tmp = {.key = *key};

	return hash_lookup(fdb_table, &tmp);
}

static struct zebra_fdb_static *
fdb_static_lookup(const struct zebra_fdb_key *key)
{
	struct zebra_fdb_static tmp = {.key = *key};

	return hash_lookup(fdb_static_table, &tmp);
}

static struct zebra_fdb_entry *
fdb_entry_get_or_create(const struct zebra_fdb_key *key)
{
	struct zebra_fdb_entry tmp = {.key = *key};

	return hash_get(fdb_table, &tmp, fdb_entry_alloc);
}

static void fdb_entry_remove(const struct zebra_fdb_key *key)
{
	struct zebra_fdb_entry *entry = fdb_entry_lookup(key);

	if (!entry)
		return;

	hash_release(fdb_table, entry);
	XFREE(MTYPE_ZEBRA_FDB_ENTRY, entry);
}

static const char *fdb_ifname(const struct zebra_fdb_entry *entry, char *buf,
			      size_t len)
{
	struct interface *ifp;

	if (entry->type == ZEBRA_FDB_SYSTEM) {
		snprintf(buf, len, "CPU");
		return buf;
	}

	if (entry->ifname[0]) {
		snprintf(buf, len, "%s", entry->ifname);
		return buf;
	}

	if (entry->ifindex) {
		ifp = if_lookup_by_index_per_ns(
			zebra_ns_lookup(entry->nsid), entry->ifindex);
		if (ifp) {
			snprintf(buf, len, "%s", ifp->name);
			return buf;
		}
	}

	snprintf(buf, len, "-");
	return buf;
}

static bool fdb_is_unicast_mac(const struct ethaddr *mac)
{
	if (is_zero_mac(mac) || is_mcast_mac(mac))
		return false;

	return true;
}

const char *zebra_fdb_type_str(enum zebra_fdb_type type)
{
	switch (type) {
	case ZEBRA_FDB_DYNAMIC:
		return "DYNAMIC";
	case ZEBRA_FDB_STATIC:
		return "STATIC";
	case ZEBRA_FDB_STICKY:
		return "STICKY";
	case ZEBRA_FDB_SYSTEM:
		return "SYSTEM";
	}

	return "UNKNOWN";
}

void zebra_fdb_mac_cisco(const struct ethaddr *mac, char *buf, size_t len)
{
	if (!buf || !len)
		return;

	if (!mac) {
		buf[0] = '\0';
		return;
	}

	snprintf(buf, len, "%02x%02x.%02x%02x.%02x%02x", mac->octet[0],
		 mac->octet[1], mac->octet[2], mac->octet[3], mac->octet[4],
		 mac->octet[5]);
}

int zebra_fdb_mac_parse(const char *str, struct ethaddr *mac)
{
	unsigned int a[6];
	unsigned int b[3];
	int i;

	if (!str || !mac)
		return -1;

	/* Cisco dotted format: xxxx.xxxx.xxxx */
	if (sscanf(str, "%4x.%4x.%4x", &b[0], &b[1], &b[2]) == 3) {
		a[0] = (b[0] >> 8) & 0xff;
		a[1] = b[0] & 0xff;
		a[2] = (b[1] >> 8) & 0xff;
		a[3] = b[1] & 0xff;
		a[4] = (b[2] >> 8) & 0xff;
		a[5] = b[2] & 0xff;
		goto validate;
	}

	/* Linux / FRR format: xx:xx:xx:xx:xx:xx, also accept '-'. */
	if (sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x", &a[0], &a[1], &a[2],
		   &a[3], &a[4], &a[5]) != 6 &&
	    sscanf(str, "%2x-%2x-%2x-%2x-%2x-%2x", &a[0], &a[1], &a[2],
		   &a[3], &a[4], &a[5]) != 6)
		return -1;

validate:
	for (i = 0; i < 6; i++)
		mac->octet[i] = a[i] & 0xff;

	if (!fdb_is_unicast_mac(mac))
		return -1;

	return 0;
}

uint32_t zebra_fdb_get_aging_time(void)
{
	return fdb_aging_time;
}

const struct zebra_fdb_stats *zebra_fdb_get_stats(void)
{
	return &fdb_stats;
}

static bool fdb_mac_is_local(const struct interface *ifp,
			     const struct ethaddr *mac)
{
	if (!ifp || ifp->hw_addr_len != ETH_ALEN)
		return false;

	return memcmp(ifp->hw_addr, mac->octet, ETH_ALEN) == 0;
}

static enum zebra_fdb_type fdb_classify(const struct interface *ifp,
					const struct ethaddr *mac,
					uint16_t ndm_state,
					uint8_t ndm_flags)
{
	/* NTF_SELF and the port/bridge own MAC are "system" entries. */
	if ((ndm_flags & NTF_SELF) || fdb_mac_is_local(ifp, mac))
		return ZEBRA_FDB_SYSTEM;
	if (ndm_flags & NTF_STICKY)
		return ZEBRA_FDB_STICKY;
	if (ndm_state & (NUD_NOARP | NUD_PERMANENT))
		return ZEBRA_FDB_STATIC;

	return ZEBRA_FDB_DYNAMIC;
}

void zebra_fdb_kernel_update(struct zebra_dplane_ctx *ctx)
{
	struct zebra_fdb_key key;
	struct zebra_fdb_entry *entry;
	struct zebra_fdb_static *st;
	struct interface *ifp;
	struct zebra_if *zif;
	struct ethaddr mac;
	enum dplane_op_e op;
	enum zebra_fdb_type type;
	ifindex_t ifindex, br_ifindex = 0;
	ns_id_t nsid;
	uint16_t vid;
	uint16_t ndm_state;
	uint8_t ndm_flags;
	vni_t vni;
	int dst_present;

	if (!fdb_inited || !ctx)
		return;

	op = dplane_ctx_get_op(ctx);
	if (op != DPLANE_OP_NEIGH_INSTALL && op != DPLANE_OP_NEIGH_DELETE)
		return;

	/* EVPN entries are handled by the existing EVPN code path. */
	vni = dplane_ctx_mac_get_vni(ctx);
	dst_present = dplane_ctx_mac_get_dst_present(ctx);
	if (vni || dst_present)
		return;

	nsid = dplane_ctx_get_ns_id(ctx);
	ifindex = dplane_ctx_get_ifindex(ctx);
	ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(nsid), ifindex);
	if (!ifp || !ifp->info)
		return;

	zif = ifp->info;
	vid = dplane_ctx_mac_get_vlan(ctx);
	mac = *dplane_ctx_mac_get_addr(ctx);
	ndm_state = dplane_ctx_mac_get_ndm_state(ctx);
	ndm_flags = dplane_ctx_mac_get_ndm_flags(ctx);

	br_ifindex = dplane_ctx_mac_get_br_ifindex(ctx);

	if (IS_ZEBRA_IF_BRIDGE_SLAVE(ifp)) {
		if (!zif->switchport.enabled)
			return;

		if (!br_ifindex && zif->brslave_info.br_if)
			br_ifindex = zif->brslave_info.br_if->ifindex;
		if (!br_ifindex)
			return;
		if (fdb_bridge_ifindex && br_ifindex != fdb_bridge_ifindex)
			return;
	} else if (IS_ZEBRA_IF_BRIDGE(ifp)) {
		/* Only local/self entries are meaningful on the bridge. */
		if (!(ndm_flags & NTF_SELF))
			return;
		br_ifindex = ifp->ifindex;
		if (fdb_bridge_ifindex && br_ifindex != fdb_bridge_ifindex)
			return;
	} else {
		return;
	}

	if (vid > ZEBRA_SWITCH_VLAN_MAX)
		return;

	memset(&key, 0, sizeof(key));
	key.vid = vid;
	key.mac = mac;

	st = fdb_static_lookup(&key);
	entry = fdb_entry_lookup(&key);
	type = st ? ZEBRA_FDB_STATIC
		  : fdb_classify(ifp, &mac, ndm_state, ndm_flags);

	if (op == DPLANE_OP_NEIGH_DELETE) {
		if (!entry)
			return;

		if (entry->configured || st) {
			entry->installed = false;
			return;
		}

		fdb_stats.dels++;
		if (IS_ZEBRA_DEBUG_FDB) {
			char macbuf[ZEBRA_FDB_MAC_STRLEN];
			char ifbuf[IFNAMSIZ];

			prefix_mac2str(&mac, macbuf, sizeof(macbuf));
			zlog_debug("FDB: del vlan %u mac %s port %s(%u)",
				   vid, macbuf,
				   fdb_ifname(entry, ifbuf, sizeof(ifbuf)),
				   ifindex);
		}
		fdb_entry_remove(&key);
		return;
	}

	if (!entry) {
		entry = fdb_entry_get_or_create(&key);
		if (!entry)
			return;
		entry->type = type;
		fdb_stats.adds++;
		if (IS_ZEBRA_DEBUG_FDB) {
			char macbuf[ZEBRA_FDB_MAC_STRLEN];

			prefix_mac2str(&mac, macbuf, sizeof(macbuf));
			zlog_debug("FDB: add vlan %u mac %s port %s(%u) type %s",
				   vid, macbuf, ifp->name, ifindex,
				   zebra_fdb_type_str(type));
		}
	} else if (entry->ifindex && ifindex &&
		   entry->ifindex != ifindex &&
		   entry->type != ZEBRA_FDB_SYSTEM) {
		char oldif[IFNAMSIZ], newif[IFNAMSIZ];

		fdb_ifname(entry, oldif, sizeof(oldif));
		snprintf(newif, sizeof(newif), "%s", ifp->name);
		entry->move_count++;
		fdb_stats.moves++;
		if (IS_ZEBRA_DEBUG_FDB)
			zlog_debug("FDB: move vlan %u mac %pEA port %s(%u) -> %s(%u) count %u",
				   vid, &mac, oldif, entry->ifindex, newif,
				   ifindex, entry->move_count);
	}

	entry->ifindex = ifindex;
	entry->br_ifindex = br_ifindex;
	entry->nsid = nsid;
	entry->type = st ? ZEBRA_FDB_STATIC : type;
	entry->ndm_flags = ndm_flags;
	entry->ndm_state = ndm_state;
	entry->protocol = dplane_ctx_mac_get_protocol(ctx);
	entry->configured = !!st;
	entry->installed = true;
	entry->active = if_is_up(ifp);
	entry->generation = fdb_generation;
	entry->last_seen = time(NULL);
	snprintf(entry->ifname, sizeof(entry->ifname), "%s", ifp->name);

	if (st) {
		st->ifindex = ifindex;
		st->installed = true;
		st->active = entry->active;
		st->last_error = 0;
	}
}

static int fdb_collect_stale_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_entry *entry = bucket->data;
	struct list *stale = arg;

	if (entry->type != ZEBRA_FDB_DYNAMIC)
		return HASHWALK_CONTINUE;
	if (entry->generation == fdb_generation)
		return HASHWALK_CONTINUE;

	listnode_add(stale, entry);
	return HASHWALK_CONTINUE;
}

void zebra_fdb_read_done(struct zebra_dplane_ctx *ctx)
{
	struct list *stale;

	if (!fdb_inited || !fdb_dump_pending)
		return;

	fdb_dump_pending = false;

	if (dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_SUCCESS &&
	    dplane_ctx_get_status(ctx) != ZEBRA_DPLANE_REQUEST_QUEUED)
		return;

	stale = list_new();
	hash_walk(fdb_table, fdb_collect_stale_cb, stale);

	while (listcount(stale)) {
		struct listnode *node;
		struct zebra_fdb_entry *victim;

		node = listhead(stale);
		victim = listgetdata(node);
		list_delete_node(stale, node);
		fdb_entry_remove(&victim->key);
	}

	list_delete(&stale);
}

static void fdb_dplane_install_result(struct zebra_dplane_ctx *ctx,
				      const struct zebra_fdb_key *key,
				      bool success)
{
	struct zebra_fdb_entry *entry;
	struct zebra_fdb_static *st;

	entry = fdb_entry_lookup(key);
	if (entry) {
		entry->installed = success;
		entry->active = success && entry->active;
	}

	st = fdb_static_lookup(key);
	if (st) {
		st->installed = success;
		st->active = success && st->active;
		st->last_error = success ? 0 : dplane_ctx_get_errno(ctx);
	}

	if (success) {
		fdb_stats.static_install_ok++;
		if (IS_ZEBRA_DEBUG_FDB)
			zlog_debug("FDB: static install vlan %u mac %pEA result ok",
				   key->vid, &key->mac);
	} else {
		fdb_stats.static_install_err++;
		zlog_warn("FDB: static install vlan %u mac %pEA failed: %s",
			  key->vid, &key->mac,
			  strerror(-dplane_ctx_get_errno(ctx)));
	}
}

void zebra_fdb_dplane_result(struct zebra_dplane_ctx *ctx)
{
	struct zebra_fdb_key key;
	bool success;

	if (!fdb_inited || !ctx)
		return;

	if (!(dplane_ctx_mac_get_update_flags(ctx) & DPLANE_MAC_FDB_STATIC))
		return;

	memset(&key, 0, sizeof(key));
	key.vid = dplane_ctx_mac_get_vlan(ctx);
	key.mac = *dplane_ctx_mac_get_addr(ctx);
	success = dplane_ctx_get_status(ctx) == ZEBRA_DPLANE_REQUEST_SUCCESS;

	fdb_dplane_install_result(ctx, &key, success);
}

static bool fdb_static_can_install(const struct zebra_fdb_static *st,
				   struct interface **ifp_out,
				   struct interface **br_ifp_out)
{
	struct interface *ifp;
	struct interface *br_ifp;
	struct zebra_if *zif;

	ifp = if_lookup_by_name(st->ifname, VRF_DEFAULT);
	if (!ifp && st->ifindex) {
		struct zebra_ns *zns = zebra_ns_lookup(NS_DEFAULT);

		if (zns)
			ifp = if_lookup_by_index_per_ns(zns, st->ifindex);
	}

	if (!ifp || !ifp->info)
		return false;

	zif = ifp->info;
	if (!zif->switchport.enabled)
		return false;
	if (!if_is_up(ifp))
		return false;
	if (!zebra_switchport_vlan_contains(&zif->switchport, st->key.vid))
		return false;

	br_ifp = zif->brslave_info.br_if;
	if (!br_ifp)
		return false;
	if (fdb_bridge_ifindex && br_ifp->ifindex != fdb_bridge_ifindex)
		return false;

	*ifp_out = ifp;
	*br_ifp_out = br_ifp;
	return true;
}

static void fdb_static_reconcile(struct zebra_fdb_static *st)
{
	struct interface *ifp = NULL;
	struct interface *br_ifp = NULL;
	struct zebra_fdb_entry *entry;

	if (!st)
		return;

	if (!fdb_static_can_install(st, &ifp, &br_ifp)) {
		entry = fdb_entry_lookup(&st->key);
		if (entry && entry->configured) {
			entry->installed = false;
			entry->active = false;
		}
		st->installed = false;
		st->active = false;
		if (IS_ZEBRA_DEBUG_FDB)
			zlog_debug("FDB: static pending vlan %u mac %pEA if %s",
				   st->key.vid, &st->key.mac, st->ifname);
		return;
	}

	if (st->ifindex == ifp->ifindex && st->installed) {
		entry = fdb_entry_lookup(&st->key);
		if (entry && entry->installed)
			return;
	}

	st->ifindex = ifp->ifindex;
	st->last_retry = time(NULL);

	entry = fdb_entry_get_or_create(&st->key);
	if (entry) {
		entry->type = ZEBRA_FDB_STATIC;
		entry->configured = true;
		entry->ifindex = ifp->ifindex;
		entry->br_ifindex = br_ifp->ifindex;
		entry->nsid = NS_DEFAULT;
		entry->installed = false;
		snprintf(entry->ifname, sizeof(entry->ifname), "%s", ifp->name);
	}

	if (dplane_fdb_static_add(ifp, br_ifp, st->key.vid, &st->key.mac) ==
	    ZEBRA_DPLANE_REQUEST_QUEUED)
		st->last_error = 0;
	else
		st->last_error = -EIO;
}

static int fdb_reconcile_walk_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_static *st = bucket->data;

	(void)arg;
	fdb_static_reconcile(st);
	return HASHWALK_CONTINUE;
}

struct fdb_reconcile_if_ctx {
	struct interface *ifp;
};

static int fdb_reconcile_if_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_static *st = bucket->data;
	struct fdb_reconcile_if_ctx *ctx = arg;

	if (st->ifindex && st->ifindex != ctx->ifp->ifindex &&
	    strcmp(st->ifname, ctx->ifp->name))
		return HASHWALK_CONTINUE;
	if (!st->ifindex && strcmp(st->ifname, ctx->ifp->name))
		return HASHWALK_CONTINUE;

	fdb_static_reconcile(st);
	return HASHWALK_CONTINUE;
}

void zebra_fdb_reconcile_if(struct interface *ifp)
{
	struct fdb_reconcile_if_ctx ctx = {.ifp = ifp};

	if (!fdb_inited || !ifp)
		return;

	hash_walk(fdb_static_table, fdb_reconcile_if_cb, &ctx);
}

struct fdb_active_ctx {
	ifindex_t ifindex;
	const char *ifname;
	bool active;
};

static int fdb_static_active_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_static *st = bucket->data;
	struct fdb_active_ctx *ctx = arg;

	if (st->ifindex && st->ifindex != ctx->ifindex &&
	    strcmp(st->ifname, ctx->ifname))
		return HASHWALK_CONTINUE;
	if (!st->ifindex && strcmp(st->ifname, ctx->ifname))
		return HASHWALK_CONTINUE;

	st->active = ctx->active;
	return HASHWALK_CONTINUE;
}

static int fdb_entry_active_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_entry *entry = bucket->data;
	struct fdb_active_ctx *ctx = arg;

	if (entry->ifindex == ctx->ifindex)
		entry->active = ctx->active;
	return HASHWALK_CONTINUE;
}

static void zebra_fdb_mark_if_active(struct interface *ifp, bool active)
{
	struct fdb_active_ctx ctx = {
		.ifindex = ifp ? ifp->ifindex : 0,
		.ifname = ifp ? ifp->name : "",
		.active = active,
	};

	if (!fdb_inited || !ifp)
		return;

	zlog_info("FDB: interface %s active=%s", ifp->name,
		  active ? "yes" : "no");
	hash_walk(fdb_static_table, fdb_static_active_cb, &ctx);
	hash_walk(fdb_table, fdb_entry_active_cb, &ctx);
}

void zebra_fdb_reconcile_all(void)
{
	if (!fdb_inited)
		return;

	hash_walk(fdb_static_table, fdb_reconcile_walk_cb, NULL);
}

struct fdb_vlan_in_use_ctx {
	uint16_t vlan;
	bool found;
};

static int fdb_vlan_in_use_cb(struct hash_bucket *bucket, void *arg)
{
	struct zebra_fdb_static *st = bucket->data;
	struct fdb_vlan_in_use_ctx *ctx = arg;

	if (st->key.vid != ctx->vlan)
		return HASHWALK_CONTINUE;

	ctx->found = true;
	return HASHWALK_ABORT;
}

bool zebra_fdb_vlan_in_use(uint16_t vlan)
{
	struct fdb_vlan_in_use_ctx ctx = {.vlan = vlan, .found = false};

	if (!fdb_inited || !fdb_static_table)
		return false;

	hash_walk(fdb_static_table, fdb_vlan_in_use_cb, &ctx);
	return ctx.found;
}

void zebra_fdb_flush_port_vlan(ifindex_t ifindex, uint16_t vlan)
{
	if (!fdb_inited || !ifindex)
		return;

	(void)zebra_fdb_clear_dynamic_mac(NULL, ifindex, vlan);
	fdb_stats.flushes++;
}

void zebra_fdb_flush_port(ifindex_t ifindex)
{
	if (!fdb_inited || !ifindex)
		return;

	(void)zebra_fdb_clear_dynamic_mac(NULL, ifindex, 0);
	fdb_stats.flushes++;
}

void zebra_fdb_flush_vlan(uint16_t vlan)
{
	if (!fdb_inited || !vlan)
		return;

	(void)zebra_fdb_clear_dynamic_mac(NULL, 0, vlan);
	fdb_stats.flushes++;
}

void zebra_fdb_flush_all_dynamic(void)
{
	if (!fdb_inited)
		return;

	(void)zebra_fdb_clear_dynamic_mac(NULL, 0, 0);
	fdb_stats.flushes++;
}

struct fdb_clear_mac_ctx {
	const struct ethaddr *mac;
	ifindex_t ifindex;
	uint16_t vlan;
	struct list *victims;
};

static bool fdb_match_clear_mac(const void *data, void *arg)
{
	const struct zebra_fdb_entry *entry = data;
	const struct fdb_clear_mac_ctx *ctx = arg;

	if (entry->type != ZEBRA_FDB_DYNAMIC)
		return false;
	if (ctx->mac && memcmp(&entry->key.mac, ctx->mac,
			       sizeof(*ctx->mac)) != 0)
		return false;
	if (ctx->ifindex && entry->ifindex != ctx->ifindex)
		return false;
	if (ctx->vlan && entry->key.vid != ctx->vlan)
		return false;

	return true;
}

struct fdb_clear_collect_ctx {
	bool (*match)(const void *, void *);
	void *arg;
	struct list *victims;
};

static int fdb_clear_collect_cb(struct hash_bucket *bucket, void *arg)
{
	struct fdb_clear_collect_ctx *ctx = arg;

	if (ctx->match(bucket->data, ctx->arg))
		listnode_add(ctx->victims, bucket->data);
	return HASHWALK_CONTINUE;
}

int zebra_fdb_clear_dynamic_mac(const struct ethaddr *mac, ifindex_t ifindex,
				uint16_t vlan)
{
	struct fdb_clear_mac_ctx m = {
		.mac = mac,
		.ifindex = ifindex,
		.vlan = vlan,
	};
	struct fdb_clear_collect_ctx c = {
		.match = fdb_match_clear_mac,
		.arg = &m,
		.victims = list_new(),
	};
	int cleared = 0;

	if (!fdb_inited)
		return 0;

	hash_walk(fdb_table, fdb_clear_collect_cb, &c);

	while (listcount(c.victims)) {
		struct listnode *node = listhead(c.victims);
		struct zebra_fdb_entry *entry = listgetdata(node);

		list_delete_node(c.victims, node);
		if (!entry->ifindex)
			continue;
		(void)zebra_switch_hal_fdb_delete(entry->ifindex,
						  entry->key.vid,
						  &entry->key.mac);
		fdb_entry_remove(&entry->key);
		cleared++;
	}

	list_delete(&c.victims);
	return cleared;
}

static void fdb_static_remove(struct zebra_fdb_key *key)
{
	struct zebra_fdb_static *st = fdb_static_lookup(key);
	struct zebra_fdb_entry *entry;
	struct interface *ifp;
	struct interface *br_ifp;

	if (!st)
		return;

	ifp = if_lookup_by_name(st->ifname, VRF_DEFAULT);
	if (!ifp && st->ifindex) {
		struct zebra_ns *zns = zebra_ns_lookup(NS_DEFAULT);

		if (zns)
			ifp = if_lookup_by_index_per_ns(zns, st->ifindex);
	}
	br_ifp = NULL;
	if (ifp && ifp->info)
		br_ifp = ((struct zebra_if *)ifp->info)->brslave_info.br_if;

	if (ifp && br_ifp && st->installed)
		(void)dplane_fdb_static_del(ifp, br_ifp, st->key.vid,
					    &st->key.mac);

	entry = fdb_entry_lookup(key);
	if (entry && entry->configured) {
		entry->configured = false;
		fdb_entry_remove(key);
	}

	hash_release(fdb_static_table, st);
	XFREE(MTYPE_ZEBRA_FDB_STATIC, st);
}

void zebra_fdb_set_aging_time(uint32_t seconds)
{
	if (seconds > ZEBRA_FDB_AGING_TIME_MAX)
		seconds = ZEBRA_FDB_AGING_TIME_MAX;

	fdb_aging_time = seconds;

	if (zebra_switch_hal_bridge_ifindex())
		(void)zebra_switch_hal_fdb_ageing_time(seconds);
}

static int fdb_if_up_hook(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!fdb_inited || !ifp || !ifp->info)
		return 0;

	zif = ifp->info;
	if (!zif->switchport.enabled)
		return 0;

	zebra_fdb_mark_if_active(ifp, true);
	/* Restore only static entries belonging to this interface.  The
	 * dataplane is not touched on link down; this is the recovery path for
	 * entries the kernel may have removed while the port was down. */
	zebra_fdb_reconcile_if(ifp);
	return 0;
}

static int fdb_if_down_hook(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!fdb_inited || !ifp || !ifp->info)
		return 0;

	zif = ifp->info;
	if (!zif->switchport.enabled)
		return 0;

	/* Keep the static FDB/configuration and the dataplane entries intact.
	 * Only the software state becomes inactive for ARP/route consumers. */
	zebra_fdb_mark_if_active(ifp, false);
	return 0;
}

void zebra_fdb_bridge_ready(void)
{
	struct zebra_ns *zns;
	ifindex_t ifindex;

	if (!fdb_inited)
		return;

	ifindex = zebra_switch_hal_bridge_ifindex();
	if (!ifindex)
		return;

	if (fdb_bridge_ifindex != ifindex) {
		fdb_bridge_ifindex = ifindex;
		fdb_generation++;
		fdb_dump_pending = true;
		(void)zebra_switch_hal_fdb_ageing_time(fdb_aging_time);
		zns = zebra_ns_lookup(NS_DEFAULT);
		if (zns)
			(void)dplane_fdb_read(zns);
	}

	zebra_fdb_reconcile_all();
}

struct fdb_walk_ctx {
	int (*cb)(struct zebra_fdb_entry *entry, void *arg);
	void *arg;
};

static int fdb_walk_cb(struct hash_bucket *bucket, void *arg)
{
	struct fdb_walk_ctx *ctx = arg;

	return ctx->cb(bucket->data, ctx->arg);
}

void zebra_fdb_walk(int (*cb)(struct zebra_fdb_entry *entry, void *arg),
		    void *arg)
{
	struct fdb_walk_ctx ctx = {.cb = cb, .arg = arg};

	if (!fdb_inited || !cb)
		return;

	hash_walk(fdb_table, fdb_walk_cb, &ctx);
}

void zebra_fdb_init(void)
{
	if (fdb_inited)
		return;

	fdb_table = hash_create_size(256, fdb_hash_key, fdb_hash_cmp,
				     "Zebra FDB table");
	fdb_static_table = hash_create_size(32, fdb_hash_key, fdb_hash_cmp,
					    "Zebra FDB static table");
	memset(&fdb_stats, 0, sizeof(fdb_stats));
	fdb_aging_time = ZEBRA_FDB_AGING_TIME_DEFAULT;
	fdb_bridge_ifindex = 0;
	fdb_generation = 1;
	fdb_dump_pending = false;
	fdb_inited = true;

	hook_register(if_up, fdb_if_up_hook);
	hook_register(if_down, fdb_if_down_hook);
}

void zebra_fdb_fini(void)
{
	if (!fdb_inited)
		return;

	hook_unregister(if_up, fdb_if_up_hook);
	hook_unregister(if_down, fdb_if_down_hook);
	hash_clean_and_free(&fdb_table, NULL);
	hash_clean_and_free(&fdb_static_table, NULL);
	fdb_inited = false;
}

/* -------------------------------------------------------------------------
 * Northbound callbacks
 * ------------------------------------------------------------------------- */

static int fdb_nb_error(char *errmsg, size_t errmsg_len, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, errmsg_len, fmt, ap);
	va_end(ap);

	return NB_ERR_VALIDATION;
}

int zebra_fdb_nb_aging_time_modify(struct nb_cb_modify_args *args)
{
	uint32_t seconds;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	seconds = yang_dnode_get_uint32(args->dnode, NULL);
	zebra_fdb_set_aging_time(seconds);

	return NB_OK;
}

int zebra_fdb_nb_aging_time_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	zebra_fdb_set_aging_time(ZEBRA_FDB_AGING_TIME_DEFAULT);

	return NB_OK;
}

int zebra_fdb_nb_static_create(struct nb_cb_create_args *args)
{
	struct zebra_fdb_key key;
	struct zebra_fdb_static *st;
	struct ethaddr mac;
	const char *ifname;
	uint16_t vlan;

	memset(&key, 0, sizeof(key));

	yang_dnode_get_mac(&mac, args->dnode, "mac");
	vlan = yang_dnode_get_uint16(args->dnode, "vlan");
	ifname = yang_dnode_get_string(args->dnode, "interface");

	if (!fdb_is_unicast_mac(&mac))
		return fdb_nb_error(args->errmsg, args->errmsg_len,
				    "MAC address must be unicast");

	if (vlan < ZEBRA_SWITCH_VLAN_MIN || vlan > ZEBRA_SWITCH_VLAN_MAX)
		return fdb_nb_error(args->errmsg, args->errmsg_len,
				    "VLAN must be in range 1..4094");

	if (!ifname || !ifname[0] || strlen(ifname) >= IFNAMSIZ)
		return fdb_nb_error(args->errmsg, args->errmsg_len,
				    "Invalid interface name");

	key.vid = vlan;
	key.mac = mac;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (fdb_static_lookup(&key))
		return NB_ERR_EXISTS;

	st = XCALLOC(MTYPE_ZEBRA_FDB_STATIC, sizeof(*st));
	st->key = key;
	snprintf(st->ifname, sizeof(st->ifname), "%s", ifname);

	hash_get(fdb_static_table, st, fdb_static_alloc);
	XFREE(MTYPE_ZEBRA_FDB_STATIC, st);

	fdb_static_reconcile(fdb_static_lookup(&key));

	return NB_OK;
}

int zebra_fdb_nb_static_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *sdn;
	struct zebra_fdb_key key;
	struct zebra_fdb_static *st;
	struct ethaddr mac;
	const char *ifname;
	uint16_t vlan;

	memset(&key, 0, sizeof(key));
	sdn = yang_dnode_get_parent(args->dnode, "static");
	if (!sdn)
		return NB_ERR_INCONSISTENCY;
	yang_dnode_get_mac(&mac, sdn, "mac");
	vlan = yang_dnode_get_uint16(sdn, "vlan");
	ifname = yang_dnode_get_string(args->dnode, NULL);

	if (!fdb_is_unicast_mac(&mac) || !ifname || !ifname[0] ||
	    strlen(ifname) >= IFNAMSIZ)
		return fdb_nb_error(args->errmsg, args->errmsg_len,
				    "Invalid static MAC entry");

	key.vid = vlan;
	key.mac = mac;
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	st = fdb_static_lookup(&key);
	if (!st) {
		struct zebra_fdb_static tmp = {.key = key};

		snprintf(tmp.ifname, sizeof(tmp.ifname), "%s", ifname);
		(void)hash_get(fdb_static_table, &tmp, fdb_static_alloc);
		st = fdb_static_lookup(&key);
	}
	if (!st)
		return NB_ERR_RESOURCE;

	snprintf(st->ifname, sizeof(st->ifname), "%s", ifname);
	fdb_static_reconcile(st);
	return NB_OK;
}

int zebra_fdb_nb_static_destroy(struct nb_cb_destroy_args *args)
{
	struct zebra_fdb_key key;
	struct ethaddr mac;
	uint16_t vlan;

	memset(&key, 0, sizeof(key));

	yang_dnode_get_mac(&mac, args->dnode, "mac");
	vlan = yang_dnode_get_uint16(args->dnode, "vlan");

	key.vid = vlan;
	key.mac = mac;

	if (args->event == NB_EV_VALIDATE)
		return NB_OK;

	if (args->event == NB_EV_APPLY)
		fdb_static_remove(&key);

	return NB_OK;
}
