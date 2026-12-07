// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane ACL / QoS (Centec-style subset).
 *
 * This first implementation focuses on the Linux tc backend:
 *  - IPv4/MAC ACL permit/deny through clsact + flower;
 *  - class-map/policy-map/service-policy binding;
 *  - ingress/egress port policer and egress port shaper;
 *  - port trust / set-cos priority.
 *
 * It intentionally does not yet implement the full Centec profile/queue model;
 * the runtime structures and YANG are kept compatible for later expansion.
 */

#include <zebra.h>

#include <ctype.h>

#include "hook.h"
#include "if.h"
#include "log.h"
#include "zebra/zebra_switch_debug.h"
#include "northbound.h"
#include "vrf.h"
#include "yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_acl_hal.h"
#include "zebra/zebra_switch_policy.h"
#include "zebra/zebra_switch_qos_hal.h"
#include "zebra/zebra_hal_lib.h"

struct zebra_policy_acl zebra_policy_acls[ZEBRA_POLICY_MAX_ACL];
struct zebra_policy_class zebra_policy_classes[ZEBRA_POLICY_MAX_CLASS];
struct zebra_policy_map zebra_policy_maps[ZEBRA_POLICY_MAX_PMAP];
struct zebra_policy_policer zebra_policy_policers[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_policy_shape zebra_policy_shapes[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_policy_if zebra_policy_ifs[ZEBRA_POLICY_MAX_IF];
struct zebra_policy_domain zebra_policy_domains[ZEBRA_POLICY_MAX_DOMAIN];
struct zebra_policy_scheduler zebra_policy_schedulers[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_policy_drop zebra_policy_drops[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_acl_group_dp zebra_acl_groups[ZEBRA_POLICY_MAX_GROUP];
struct zebra_acl_binding_dp zebra_acl_bindings[ZEBRA_POLICY_MAX_BINDING];
bool zebra_policy_qos_enabled = true;

const char *zebra_acl_dir_str(uint8_t direction)
{
	return direction == ZEBRA_ACL_DIR_INGRESS ? "ingress" : "egress";
}

const char *zebra_acl_group_state_str(enum zebra_acl_group_state state)
{
	switch (state) {
	case ZEBRA_ACL_GROUP_CREATED:
		return "created";
	case ZEBRA_ACL_GROUP_INSTALLED:
		return "installed";
	case ZEBRA_ACL_GROUP_ERROR:
		return "error";
	}
	return "unknown";
}

const char *zebra_acl_binding_state_str(enum zebra_acl_binding_state state)
{
	switch (state) {
	case ZEBRA_ACL_BINDING_UNBOUND:
		return "unbound";
	case ZEBRA_ACL_BINDING_BOUND:
		return "bound";
	case ZEBRA_ACL_BINDING_ERROR:
		return "error";
	}
	return "unknown";
}

const char *zebra_acl_key_type_str(uint8_t key_type)
{
	switch (key_type) {
	case ZEBRA_ACL_KEY_MAC:
		return "MAC";
	case ZEBRA_ACL_KEY_IPV4:
		return "IPV4";
	case ZEBRA_ACL_KEY_MAC_IPV4:
		return "MAC_IPV4";
	case ZEBRA_ACL_KEY_IPV6:
		return "IPV6";
	case ZEBRA_ACL_KEY_MAC_IPV6:
		return "MAC_IPV6";
	}
	return "UNKNOWN";
}

const char *zebra_acl_tcam_type_str(uint16_t tcam_type)
{
	switch (tcam_type) {
	case ZEBRA_ACL_TCAM_L2:
		return "L2";
	case ZEBRA_ACL_TCAM_L3:
		return "L3";
	case ZEBRA_ACL_TCAM_L2_L3:
		return "L2_L3";
	case ZEBRA_ACL_TCAM_L3_EXT:
		return "L3_EXT";
	case ZEBRA_ACL_TCAM_L2_L3_EXT:
		return "L2_L3_EXT";
	}
	return "UNKNOWN";
}

static bool policy_ifname_ok(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return false;
	len = strlen(name);
	if (len >= IFNAMSIZ)
		return false;
	for (size_t i = 0; i < len; i++)
		if (!(isalnum((unsigned char)name[i]) || name[i] == '_' ||
		      name[i] == '-' || name[i] == '.'))
			return false;
	return true;
}

struct zebra_policy_if *zebra_policy_if_get(const char *ifname, bool create)
{
	struct zebra_policy_if *free_slot = NULL;

	if (!ifname || !ifname[0])
		return NULL;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *p = &zebra_policy_ifs[i];

		if (p->used && !strcmp(p->ifname, ifname))
			return p;
		if (!p->used && !free_slot)
			free_slot = p;
	}

	if (!create || !free_slot)
		return NULL;

	free_slot->used = true;
	snprintf(free_slot->ifname, sizeof(free_slot->ifname), "%s", ifname);
	return free_slot;
}

struct zebra_policy_acl *zebra_policy_acl_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++)
		if (zebra_policy_acls[i].used &&
		    !strcmp(zebra_policy_acls[i].name, name))
			return &zebra_policy_acls[i];
	return NULL;
}

static struct zebra_policy_acl *policy_acl_get(const char *name,
					       enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = zebra_policy_acl_lookup(name);

	if (acl)
		return acl;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++) {
		acl = &zebra_policy_acls[i];
		if (acl->used)
			continue;
		acl->used = true;
		acl->type = type;
		snprintf(acl->name, sizeof(acl->name), "%s", name);
		return acl;
	}
	return NULL;
}

struct zebra_policy_class *zebra_policy_class_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_CLASS; i++)
		if (zebra_policy_classes[i].used &&
		    !strcmp(zebra_policy_classes[i].name, name))
			return &zebra_policy_classes[i];
	return NULL;
}

struct zebra_policy_map *zebra_policy_map_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (zebra_policy_maps[i].used &&
		    !strcmp(zebra_policy_maps[i].name, name))
			return &zebra_policy_maps[i];
	return NULL;
}

struct zebra_policy_policer *zebra_policy_policer_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_policers[i].used &&
		    !strcmp(zebra_policy_policers[i].name, name))
			return &zebra_policy_policers[i];
	return NULL;
}

struct zebra_policy_shape *zebra_policy_shape_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_shapes[i].used &&
		    !strcmp(zebra_policy_shapes[i].name, name))
			return &zebra_policy_shapes[i];
	return NULL;
}
struct zebra_policy_domain *zebra_policy_domain_lookup(uint8_t id)
{
	if (id >= ZEBRA_POLICY_MAX_DOMAIN)
		return NULL;
	return zebra_policy_domains[id].used ? &zebra_policy_domains[id]
					     : NULL;
}

struct zebra_policy_scheduler *zebra_policy_scheduler_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_schedulers[i].used &&
		    !strcmp(zebra_policy_schedulers[i].name, name))
			return &zebra_policy_schedulers[i];
	return NULL;
}

struct zebra_policy_drop *zebra_policy_drop_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_drops[i].used &&
		    !strcmp(zebra_policy_drops[i].name, name))
			return &zebra_policy_drops[i];
	return NULL;
}

/* -------------------------------------------------------------------------
 * Compiled ACL objects: group / entry / binding
 * ------------------------------------------------------------------------- */

struct zebra_acl_group_dp *zebra_acl_group_lookup(uint32_t group_id)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++)
		if (zebra_acl_groups[i].used &&
		    zebra_acl_groups[i].group_id == group_id)
			return &zebra_acl_groups[i];
	return NULL;
}

struct zebra_acl_group_dp *zebra_acl_group_find(const char *policy_name,
						uint8_t direction)
{
	if (!policy_name)
		return NULL;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++) {
		struct zebra_acl_group_dp *g = &zebra_acl_groups[i];

		if (g->used && g->direction == direction &&
		    !strcmp(g->policy_name, policy_name))
			return g;
	}
	return NULL;
}

struct zebra_acl_binding_dp *zebra_acl_binding_lookup(const char *ifname,
						      uint8_t direction)
{
	if (!ifname)
		return NULL;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_BINDING; i++) {
		struct zebra_acl_binding_dp *b = &zebra_acl_bindings[i];

		if (b->used && b->direction == direction &&
		    !strcmp(b->ifname, ifname))
			return b;
	}
	return NULL;
}

static bool acl_group_id_used(uint32_t group_id)
{
	return zebra_acl_group_lookup(group_id) != NULL;
}

static uint32_t acl_group_id_alloc(void)
{
	for (uint32_t id = ZEBRA_POLICY_ACL_GROUP_ID_BASE;
	     id <= ZEBRA_POLICY_ACL_GROUP_ID_MAX; id++)
		if (!acl_group_id_used(id))
			return id;
	return 0;
}

static bool acl_port_class_used(uint32_t class_id)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++)
		if (zebra_acl_groups[i].used &&
		    zebra_acl_groups[i].port_class_id == class_id)
			return true;
	return false;
}

static uint32_t acl_port_class_alloc(void)
{
	for (uint32_t id = ZEBRA_POLICY_ACL_PORT_CLASS_BASE;
	     id <= ZEBRA_POLICY_ACL_PORT_CLASS_MAX; id++)
		if (!acl_port_class_used(id))
			return id;
	return 0;
}

static struct zebra_acl_group_dp *acl_group_get(const char *policy_name,
						uint8_t direction)
{
	struct zebra_acl_group_dp *g;

	g = zebra_acl_group_find(policy_name, direction);
	if (g)
		return g;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++) {
		if (zebra_acl_groups[i].used)
			continue;
		g = &zebra_acl_groups[i];
		memset(g, 0, sizeof(*g));
		g->used = true;
		g->direction = direction;
		g->priority = 0;
		g->group_type = ZEBRA_ACL_GROUP_PORT_CLASS;
		g->state = ZEBRA_ACL_GROUP_CREATED;
		snprintf(g->policy_name, sizeof(g->policy_name), "%s",
			 policy_name ? policy_name : "-");
		return g;
	}
	return NULL;
}

static struct zebra_acl_binding_dp *acl_binding_get(const char *ifname,
						    uint8_t direction)
{
	struct zebra_acl_binding_dp *b;

	b = zebra_acl_binding_lookup(ifname, direction);
	if (b)
		return b;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_BINDING; i++) {
		if (zebra_acl_bindings[i].used)
			continue;
		b = &zebra_acl_bindings[i];
		memset(b, 0, sizeof(*b));
		b->used = true;
		b->direction = direction;
		b->state = ZEBRA_ACL_BINDING_UNBOUND;
		snprintf(b->ifname, sizeof(b->ifname), "%s", ifname);
		return b;
	}
	return NULL;
}

static struct zebra_policy_ace *policy_ace_lookup(struct zebra_policy_acl *acl,
						  uint16_t seq)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
		if (acl->ace[i].used && acl->ace[i].seq == seq)
			return &acl->ace[i];
	return NULL;
}

static int policy_ace_cmp(const void *a, const void *b)
{
	const struct zebra_policy_ace *aa = a;
	const struct zebra_policy_ace *bb = b;

	return (int)aa->seq - (int)bb->seq;
}

static void policy_acl_sort(struct zebra_policy_acl *acl)
{
	qsort(acl->ace, ZEBRA_POLICY_MAX_ACE, sizeof(acl->ace[0]),
	      policy_ace_cmp);
}

/* -------------------------------------------------------------------------
 * tc backend
 * ------------------------------------------------------------------------- */

static void policy_acl_build_flower(const struct zebra_policy_ace *ace,
				    enum zebra_policy_acl_type type, char *buf,
				    size_t len)
{
	size_t used = 0;

	if (type == ZEBRA_POLICY_ACL_IP) {
		if (ace->src[0] && strcmp(ace->src, "any"))
			used += snprintf(buf + used, len - used, " src_ip %s",
					 ace->src);
		if (ace->dst[0] && strcmp(ace->dst, "any"))
			used += snprintf(buf + used, len - used, " dst_ip %s",
					 ace->dst);
		if (ace->protocol[0] && strcmp(ace->protocol, "ip")) {
			used += snprintf(buf + used, len - used, " ip_proto %s",
					 ace->protocol);
			if (!strcmp(ace->protocol, "tcp") ||
			    !strcmp(ace->protocol, "udp")) {
				if (ace->src_port)
					used += snprintf(buf + used, len - used,
							 " src_port %u",
							 ace->src_port);
				if (ace->dst_port)
					used += snprintf(buf + used, len - used,
							 " dst_port %u",
							 ace->dst_port);
			}
		}
	} else {
		if (ace->src_mac[0])
			used += snprintf(buf + used, len - used, " src_mac %s",
					 ace->src_mac);
		if (ace->dst_mac[0])
			used += snprintf(buf + used, len - used, " dst_mac %s",
					 ace->dst_mac);
		if (ace->vlan) {
			used += snprintf(buf + used, len - used, " vlan_id %u",
					 ace->vlan);
			if (ace->ether_type)
				used += snprintf(buf + used, len - used,
						 " vlan_ethtype 0x%04x",
						 ace->ether_type);
		}
	}
}

static bool policy_qos_ingress_present(const struct zebra_policy_if *cfg)
{
	if (!cfg || !zebra_policy_qos_enabled)
		return false;
	if (cfg->policer_in[0] || cfg->set_cos)
		return true;
	if (cfg->trust[0] && (!strcmp(cfg->trust, "port") ||
			      !strcmp(cfg->trust, "cos")))
		return true;
	for (uint8_t i = 0; i < ZEBRA_POLICY_MAX_QUEUE; i++)
		if (cfg->queue_sched[i][0] || cfg->queue_drop[i][0] ||
		    cfg->queue_red[i])
			return true;
	return false;
}

static void policy_acl_build_action(const struct zebra_policy_map *pm,
				    const struct zebra_policy_ace *ace,
				    char *buf, size_t len)
{
	struct zebra_policy_policer *pol = NULL;

	if (ace->action == ZEBRA_POLICY_ACTION_DENY) {
		snprintf(buf, len, "drop");
		return;
	}

	if (pm->redirect[0]) {
		snprintf(buf, len, "mirred egress redirect dev %s",
			 pm->redirect);
		zlog_info("POLICY-HAL: ASIC policy redirect interface=%s",
			  pm->redirect);
		return;
	}

	if (pm->policer[0] &&
	    (pol = zebra_policy_policer_lookup(pm->policer)) && pol->cir) {
		snprintf(buf, len, "police rate %ukbit burst %u drop", pol->cir,
			 pol->cbs ? pol->cbs : 32000);
		zlog_info("POLICY-HAL: ASIC policy policer profile=%s cir=%u cbs=%u",
			  pm->policer, pol->cir, pol->cbs ? pol->cbs : 32000);
		return;
	}

	snprintf(buf, len, "ok");
}

static uint32_t policy_acl_entry_id(uint32_t group_id, uint16_t seq)
{
	return (group_id << ZEBRA_POLICY_ACL_ENTRY_SHIFT) |
	       (seq & ((1U << ZEBRA_POLICY_ACL_ENTRY_SHIFT) - 1));
}

static void policy_acl_hal_group_from_dp(const struct zebra_acl_group_dp *g,
					 struct zebra_acl_hal_group *hg)
{
	memset(hg, 0, sizeof(*hg));
	hg->group_id = g->group_id;
	hg->port_class_id = g->port_class_id;
	hg->direction = g->direction;
	hg->priority = g->priority;
	hg->group_type = g->group_type;
	hg->key_type = g->key_type;
	hg->tcam_lkup_type = g->tcam_lkup_type;
	hg->entry_count = g->entry_count;
	hg->entries = g->entries;
	hg->policy_name = g->policy_name;
	hg->acl_name = g->acl_name;
}

static void policy_acl_compact_entries(struct zebra_acl_group_dp *g)
{
	uint16_t n = 0;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		if (!g->entries[i].used)
			continue;
		if (n != i)
			g->entries[n] = g->entries[i];
		n++;
	}
	for (size_t i = n; i < ZEBRA_POLICY_MAX_ACE; i++)
		memset(&g->entries[i], 0, sizeof(g->entries[i]));
	g->entry_count = n;
}

static struct zebra_acl_dp_entry *
policy_acl_entry_find(struct zebra_acl_group_dp *g, uint32_t entry_id)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
		if (g->entries[i].used &&
		    g->entries[i].entry_id == entry_id)
			return &g->entries[i];
	return NULL;
}

static struct zebra_acl_dp_entry *
policy_acl_entry_alloc(struct zebra_acl_group_dp *g)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
		if (!g->entries[i].used) {
			memset(&g->entries[i], 0, sizeof(g->entries[i]));
			g->entries[i].used = true;
			return &g->entries[i];
		}
	return NULL;
}

static int policy_acl_sync_group_entries(struct zebra_acl_group_dp *g,
					 struct zebra_policy_acl *acl,
					 const struct zebra_policy_map *pm)
{
	uint16_t pref = ZEBRA_POLICY_ACL_PREF_BASE;
	bool changed = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
		g->entries[i].seen = false;

	policy_acl_sort(acl);
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		const struct zebra_policy_ace *ace = &acl->ace[i];
		struct zebra_acl_dp_entry *entry;
		char match[512] = "";
		char action[128] = "drop";
		uint32_t entry_id;
		bool is_new = false;
		bool changed_entry = false;

		if (!ace->used)
			continue;

		entry_id = policy_acl_entry_id(g->group_id, ace->seq);
		entry = policy_acl_entry_find(g, entry_id);
		if (!entry) {
			entry = policy_acl_entry_alloc(g);
			if (!entry) {
				zlog_warn("POLICY-HAL: ENTRY table full group=%u",
					  g->group_id);
				g->state = ZEBRA_ACL_GROUP_ERROR;
				return -ENOSPC;
			}
			is_new = true;
			changed = true;
		} else if (entry->seen) {
			zlog_warn("POLICY-HAL: duplicate ENTRY seq=%u group=%u",
				  ace->seq, g->group_id);
			continue;
		}

		policy_acl_build_flower(ace, acl->type, match, sizeof(match));
		policy_acl_build_action(pm, ace, action, sizeof(action));

		if (!is_new &&
		    (strcmp(entry->match, match) ||
		     strcmp(entry->action_str, action) ||
		     entry->hw_priority != 0x7fffffffU - ace->seq))
			changed_entry = true;

		entry->used = true;
		entry->seen = true;
		entry->entry_id = entry_id;
		entry->seq = ace->seq;
		entry->hw_priority = 0x7fffffffU - ace->seq;
		entry->action = ace->action;
		entry->ace = *ace;
		snprintf(entry->match, sizeof(entry->match), "%s", match);
		snprintf(entry->action_str, sizeof(entry->action_str), "%s",
			 action);
		if (acl->type == ZEBRA_POLICY_ACL_IP) {
			entry->protocol = "ip";
		} else if (ace->vlan) {
			entry->protocol = "802.1Q";
		} else if (ace->ether_type) {
			snprintf(entry->protocol_buf, sizeof(entry->protocol_buf),
				 "0x%04x", ace->ether_type);
			entry->protocol = entry->protocol_buf;
		} else {
			entry->protocol = "all";
		}
		entry->pref = pref++;
		entry->state = ZEBRA_ACL_ENTRY_INSTALLED;
		entry->last_error = 0;

		if (is_new || changed_entry) {
			if (changed_entry)
				zlog_info("POLICY-HAL: ENTRY update id=0x%08x group=%u seq=%u",
					  entry->entry_id, g->group_id,
					  entry->seq);
			(void)zebra_acl_hal_entry_add(entry);
			g->dirty = true;
		}
	}

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		struct zebra_acl_dp_entry *entry = &g->entries[i];

		if (!entry->used || entry->seen)
			continue;
		(void)zebra_acl_hal_entry_del(entry->entry_id);
		memset(entry, 0, sizeof(*entry));
		changed = true;
	}

	policy_acl_compact_entries(g);
	if (changed)
		g->dirty = true;
	zebra_hal_acl_entry_sync(g, acl, pm);
	return 0;
}

static void policy_acl_group_destroy(struct zebra_acl_group_dp *g)
{
	if (!g || !g->used)
		return;
	(void)zebra_acl_hal_group_uninstall(g->group_id);
	(void)zebra_acl_hal_group_destroy(g->group_id);
	zebra_hal_acl_group_destroy(g->group_id);
	memset(g, 0, sizeof(*g));
}

static void policy_acl_binding_remove(const char *ifname, uint8_t direction)
{
	struct zebra_acl_binding_dp *b;
	struct zebra_acl_group_dp *g;
	uint32_t refcnt = 0;

	b = zebra_acl_binding_lookup(ifname, direction);
	if (!b)
		return;

	g = zebra_acl_group_lookup(b->group_id);
	if (g && g->refcnt)
		g->refcnt--;
	refcnt = g ? g->refcnt : 0;
	(void)zebra_acl_hal_unbind(ifname, direction, b->group_id, refcnt);
	zebra_hal_acl_unbind(ifname, direction, b->group_id);
	memset(b, 0, sizeof(*b));
	if (g && refcnt == 0)
		policy_acl_group_destroy(g);
}

static int policy_acl_binding_apply(const char *ifname,
				    struct zebra_acl_group_dp *g,
				    uint8_t direction, bool qos_next)
{
	struct zebra_acl_binding_dp *b;
	struct zebra_acl_hal_group hg;
	bool rebind = false;

	b = acl_binding_get(ifname, direction);
	if (!b)
		return -ENOSPC;

	if (b->group_id && b->group_id != g->group_id)
		policy_acl_binding_remove(ifname, direction),
			b = acl_binding_get(ifname, direction);

	if (!b)
		return -ENOSPC;

	if (b->group_id != g->group_id) {
		b->group_id = g->group_id;
		b->port_class_id = g->port_class_id;
		b->priority = g->priority;
		b->tcam_lkup_type = g->tcam_lkup_type;
		b->qos_next = qos_next;
		b->state = ZEBRA_ACL_BINDING_BOUND;
		g->refcnt++;
		rebind = true;
	} else if (b->qos_next != qos_next || g->dirty) {
		b->qos_next = qos_next;
		rebind = true;
	}

	b->seen = true;
	if (!rebind)
		return 0;

	policy_acl_hal_group_from_dp(g, &hg);
	if (zebra_acl_hal_bind(ifname, direction, &hg, qos_next,
			       g->refcnt) != 0) {
		b->state = ZEBRA_ACL_BINDING_ERROR;
		return -EIO;
	}
	zebra_hal_acl_bind(ifname, direction, &hg);
	return 0;
}

static int policy_acl_reconcile_if(struct interface *ifp,
				   struct zebra_policy_if *cfg, bool ingress)
{
	const char *policy_name = ingress ? cfg->policy_in : cfg->policy_out;
	uint8_t direction = ingress ? ZEBRA_ACL_DIR_INGRESS
				      : ZEBRA_ACL_DIR_EGRESS;
	struct zebra_policy_map *pm;
	struct zebra_policy_class *cm;
	struct zebra_policy_acl *acl;
	struct zebra_acl_group_dp *g;
	struct zebra_acl_hal_group hg;

	if (!ifp || !policy_ifname_ok(ifp->name))
		return -EINVAL;

	if (!policy_name[0]) {
		policy_acl_binding_remove(ifp->name, direction);
		return 0;
	}

	pm = zebra_policy_map_lookup(policy_name);
	if (!pm) {
		policy_acl_binding_remove(ifp->name, direction);
		return -ENOENT;
	}
	cm = zebra_policy_class_lookup(pm->class_map);
	if (!cm) {
		policy_acl_binding_remove(ifp->name, direction);
		return -ENOENT;
	}
	acl = zebra_policy_acl_lookup(cm->access_list);
	if (!acl) {
		policy_acl_binding_remove(ifp->name, direction);
		return -ENOENT;
	}

	g = acl_group_get(policy_name, direction);
	if (!g)
		return -ENOSPC;

	snprintf(g->acl_name, sizeof(g->acl_name), "%s", acl->name);
	g->key_type = acl->type == ZEBRA_POLICY_ACL_IP ? ZEBRA_ACL_KEY_IPV4
						       : ZEBRA_ACL_KEY_MAC;
	g->tcam_lkup_type = acl->type == ZEBRA_POLICY_ACL_IP ? ZEBRA_ACL_TCAM_L3
							    : ZEBRA_ACL_TCAM_L2;

	if (!g->group_id) {
		g->group_id = acl_group_id_alloc();
		g->port_class_id = acl_port_class_alloc();
		if (!g->group_id || !g->port_class_id) {
			zlog_warn("POLICY-HAL: GROUP resource exhausted");
			memset(g, 0, sizeof(*g));
			return -ENOSPC;
		}
		policy_acl_hal_group_from_dp(g, &hg);
		(void)zebra_acl_hal_group_create(&hg);
		zebra_hal_acl_group_create(&hg);
	}

	if (policy_acl_sync_group_entries(g, acl, pm) != 0)
		return -ENOSPC;

	if (g->state == ZEBRA_ACL_GROUP_CREATED ||
	    g->state == ZEBRA_ACL_GROUP_ERROR) {
		policy_acl_hal_group_from_dp(g, &hg);
		if (zebra_acl_hal_group_install(&hg) == 0) {
			g->state = ZEBRA_ACL_GROUP_INSTALLED;
			zebra_hal_acl_group_install(g->group_id);
		} else
			g->state = ZEBRA_ACL_GROUP_ERROR;
	}

	return policy_acl_binding_apply(ifp->name, g, direction,
					ingress &&
					policy_qos_ingress_present(cfg));
}

static bool policy_qos_has_queues(const struct zebra_policy_if *cfg)
{
	for (uint8_t i = 0; i < ZEBRA_POLICY_MAX_QUEUE; i++)
		if (cfg->queue_sched[i][0] || cfg->queue_drop[i][0] ||
		    cfg->queue_red[i])
			return true;
	return false;
}

static uint32_t policy_qos_port_pir(const struct zebra_policy_if *cfg)
{
	struct zebra_policy_shape *shape;

	if (cfg->shape[0] && (shape = zebra_policy_shape_lookup(cfg->shape)) &&
	    shape->pir)
		return shape->pir;
	return 100000000;
}

static void policy_qos_queue_qdisc(const char *ifname, uint8_t q,
				   const struct zebra_policy_if *cfg)
{
	struct zebra_policy_drop *drop;
	uint32_t max = 3000, p = 10;
	uint32_t min;

	drop = cfg->queue_drop[q][0] ? zebra_policy_drop_lookup(cfg->queue_drop[q])
				     : NULL;
	if (drop && (drop->green_max || drop->green_prob)) {
		max = drop->green_max ? drop->green_max : 3000;
		p = drop->green_prob;
	}
	max *= 288; /* Centec cell = 288 bytes */
	if (max < 12000)
		max = 12000;
	if (max > 30000)
		max = 30000;
	min = (max / 8 > 9000) ? max / 8 : 9000;
	if (drop || cfg->queue_red[q])
		(void)zebra_qos_hal_queue_red(ifname, q, max * 4, min, max, p);
	else
		(void)zebra_qos_hal_queue_pfifo(ifname, q);
}

static void policy_qos_build_queues(const struct zebra_policy_if *cfg)
{
	struct zebra_policy_domain *dom;
	struct zebra_policy_scheduler *sched;
	struct zebra_policy_drop *drop;
	uint32_t pir = policy_qos_port_pir(cfg);

	dom = zebra_policy_domain_lookup(cfg->domain);
	if (!dom)
		dom = zebra_policy_domain_lookup(0);

	(void)zebra_qos_hal_root_htb_qdisc(cfg->ifname);
	(void)zebra_qos_hal_root_htb_class(cfg->ifname, pir);

	for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++) {
		uint32_t rate = pir / 8 ? pir / 8 : 1000;
		uint32_t ceil = pir;
		uint32_t quantum = 1500;
		uint8_t prio = q;

		sched = cfg->queue_sched[q][0]
				? zebra_policy_scheduler_lookup(cfg->queue_sched[q])
				: NULL;
		if (sched) {
			if (sched->weight)
				quantum = sched->weight * 1500;
			if (sched->pir)
				ceil = sched->pir;
			if (sched->mode == 0) /* SP: lower prio = higher */
				prio = q;
			else
				prio = 0;
		}
		(void)zebra_qos_hal_queue_class(cfg->ifname, q, rate, ceil,
						prio, quantum);
		drop = cfg->queue_drop[q][0]
			       ? zebra_policy_drop_lookup(cfg->queue_drop[q])
			       : NULL;
		if (drop)
			zebra_qos_hal_log_drop(
				drop->name, drop->green_max, drop->green_prob,
				drop->yellow_max, drop->yellow_prob,
				drop->red_max, drop->red_prob);
		policy_qos_queue_qdisc(cfg->ifname, q, cfg);
	}

	/* fw classifier: skb mark = TC + 1 */
	for (uint8_t tc = 0; tc < 8; tc++)
		(void)zebra_qos_hal_fw_classifier(cfg->ifname, tc);

	/* trust mapping: CoS -> TC/color -> skb mark */
	if (cfg->trust[0] && !strcmp(cfg->trust, "cos")) {
		for (uint8_t cos = 0; cos < 8; cos++) {
			uint8_t map_tc = dom ? dom->cos_tc[cos] : cos;
			uint8_t color = dom ? dom->cos_color[cos] : 0;

			(void)zebra_qos_hal_trust_cos(cfg->ifname, cos,
						      map_tc, 4000 + cos);
			zebra_qos_hal_log_domain(cfg->domain, cos, map_tc,
						 color);
		}
	} else if (cfg->set_cos) {
		(void)zebra_qos_hal_set_cos(cfg->ifname, cfg->set_cos, 4000);
	}

	for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++) {
		sched = cfg->queue_sched[q][0]
				? zebra_policy_scheduler_lookup(cfg->queue_sched[q])
				: NULL;
		zebra_qos_hal_log_queue(
			q, cfg->queue_sched[q][0] ? cfg->queue_sched[q] : "-",
			sched ? sched->mode : 0, sched ? sched->weight : 0,
			sched ? sched->pir : 0,
			cfg->queue_drop[q][0] ? cfg->queue_drop[q] : "-",
			cfg->queue_red[q]);
	}
}

static int policy_qos_apply_if(struct interface *ifp,
			       struct zebra_policy_if *cfg)
{
	struct zebra_policy_shape *shape;
	struct zebra_policy_policer *pol;
	char actions[512] = "";
	size_t used = 0;

	if (!ifp || !policy_ifname_ok(ifp->name))
		return -EINVAL;

	(void)zebra_qos_hal_filter_del_pref(
		ifp->name, true, ZEBRA_POLICY_QOS_POLICER_PREF);
	(void)zebra_qos_hal_filter_del_pref(
		ifp->name, false, ZEBRA_POLICY_QOS_POLICER_PREF);
	(void)zebra_qos_hal_filter_del_pref(
		ifp->name, true, ZEBRA_POLICY_QOS_TRUST_PREF);
	(void)zebra_qos_hal_filter_del_chain(ifp->name, true, 30);

	if (!zebra_policy_qos_enabled)
		return 0;

	if (policy_qos_has_queues(cfg)) {
		policy_qos_build_queues(cfg);
	} else if (cfg->shape[0]) {
		shape = zebra_policy_shape_lookup(cfg->shape);
		if (shape && shape->pir)
			(void)zebra_qos_hal_root_tbf(ifp->name, shape->pir);
	}

	if (cfg->policer_in[0]) {
		pol = zebra_policy_policer_lookup(cfg->policer_in);
		if (pol && pol->cir) {
			used += snprintf(actions + used,
					 sizeof(actions) - used,
					 " action police rate %ukbit burst %u drop",
					 pol->cir, pol->cbs ? pol->cbs : 32000);
			zebra_qos_hal_log_port_policer(
				"input", cfg->policer_in, pol->cir,
				pol->cbs ? pol->cbs : 32000);
		}
	}

	if ((cfg->trust[0] && !strcmp(cfg->trust, "port")) ||
	    cfg->set_cos)
		used += snprintf(actions + used, sizeof(actions) - used,
				 " action skbedit priority %u", cfg->set_cos);

	if (cfg->policer_out[0]) {
		pol = zebra_policy_policer_lookup(cfg->policer_out);
		if (pol && pol->cir) {
			(void)zebra_qos_hal_clsact(ifp->name);
			(void)zebra_qos_hal_port_policer(
				ifp->name, false, pol->cir,
				pol->cbs ? pol->cbs : 32000,
				ZEBRA_POLICY_QOS_POLICER_PREF);
			zebra_qos_hal_log_port_policer(
				"output", cfg->policer_out, pol->cir,
				pol->cbs ? pol->cbs : 32000);
		}
	}

	if (used || policy_qos_ingress_present(cfg)) {
		(void)zebra_qos_hal_clsact(ifp->name);
		if (used)
			snprintf(actions + used, sizeof(actions) - used,
				 " action ok");
		else
			snprintf(actions, sizeof(actions), "action ok");
		if (!cfg->policy_in[0])
			(void)zebra_qos_hal_chain0_jump(ifp->name, 30);
		(void)zebra_qos_hal_ingress_actions(
			ifp->name, ZEBRA_POLICY_QOS_POLICER_PREF, actions);
	}

	return 0;
}

static void policy_if_apply(struct interface *ifp,
			   struct zebra_policy_if *cfg)
{
	if (!ifp || !cfg)
		return;

	(void)policy_acl_reconcile_if(ifp, cfg, true);
	(void)policy_acl_reconcile_if(ifp, cfg, false);
	(void)policy_qos_apply_if(ifp, cfg);
}

static void policy_mark_if_dirty(struct zebra_policy_if *cfg, bool acl_in,
				bool acl_out, bool qos)
{
	if (!cfg)
		return;
	cfg->acl_in_dirty |= acl_in;
	cfg->acl_out_dirty |= acl_out;
	cfg->qos_dirty |= qos;
}

static void policy_mark_ifname_dirty(const char *ifname, bool acl_in,
				     bool acl_out, bool qos)
{
	struct zebra_policy_if *cfg;

	cfg = zebra_policy_if_get(ifname, false);
	if (cfg)
		policy_mark_if_dirty(cfg, acl_in, acl_out, qos);
}

static void policy_mark_group_bindings(struct zebra_acl_group_dp *g)
{
	bool ingress;

	if (!g || !g->used)
		return;

	ingress = g->direction == ZEBRA_ACL_DIR_INGRESS;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_BINDING; i++) {
		struct zebra_acl_binding_dp *b = &zebra_acl_bindings[i];

		if (!b->used || b->group_id != g->group_id)
			continue;
		policy_mark_ifname_dirty(b->ifname, ingress, !ingress, false);
	}
}

static void policy_mark_acl_dirty(const char *acl_name)
{
	if (!acl_name || !acl_name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++)
		if (zebra_acl_groups[i].used &&
		    !strcmp(zebra_acl_groups[i].acl_name, acl_name))
			policy_mark_group_bindings(&zebra_acl_groups[i]);
}

static void policy_mark_policy_dirty(const char *policy_name)
{
	if (!policy_name || !policy_name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++)
		if (zebra_acl_groups[i].used &&
		    !strcmp(zebra_acl_groups[i].policy_name, policy_name))
			policy_mark_group_bindings(&zebra_acl_groups[i]);
}

static void policy_mark_class_dirty(const char *class_name)
{
	if (!class_name || !class_name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (zebra_policy_maps[i].used &&
		    !strcmp(zebra_policy_maps[i].class_map, class_name))
			policy_mark_policy_dirty(zebra_policy_maps[i].name);
}

static void policy_mark_policer_dirty(const char *name)
{
	if (!name || !name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (zebra_policy_maps[i].used &&
		    !strcmp(zebra_policy_maps[i].policer, name))
			policy_mark_policy_dirty(zebra_policy_maps[i].name);

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];

		if (cfg->used && (!strcmp(cfg->policer_in, name) ||
				  !strcmp(cfg->policer_out, name)))
			policy_mark_if_dirty(cfg, false, false, true);
	}
}

static void policy_mark_shape_dirty(const char *name)
{
	if (!name || !name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++)
		if (zebra_policy_ifs[i].used &&
		    !strcmp(zebra_policy_ifs[i].shape, name))
			policy_mark_if_dirty(&zebra_policy_ifs[i], false, false,
					     true);
}

static void policy_mark_domain_dirty(uint8_t id)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++)
		if (zebra_policy_ifs[i].used && zebra_policy_ifs[i].domain == id)
			policy_mark_if_dirty(&zebra_policy_ifs[i], false, false,
					     true);
}

static void policy_mark_scheduler_dirty(const char *name)
{
	if (!name || !name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];

		if (!cfg->used)
			continue;
		for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++)
			if (!strcmp(cfg->queue_sched[q], name)) {
				policy_mark_if_dirty(cfg, false, false, true);
				break;
			}
	}
}

static void policy_mark_drop_dirty(const char *name)
{
	if (!name || !name[0])
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];

		if (!cfg->used)
			continue;
		for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++)
			if (!strcmp(cfg->queue_drop[q], name)) {
				policy_mark_if_dirty(cfg, false, false, true);
				break;
			}
	}
}

static void policy_mark_all_qos_dirty(void)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++)
		if (zebra_policy_ifs[i].used)
			policy_mark_if_dirty(&zebra_policy_ifs[i], false,
					     false, true);
}

void zebra_policy_apply_dirty(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_POLICY, "policy apply dirty");
	bool any = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];
		struct interface *ifp;

		if (!cfg->used || !cfg->ifname[0])
			continue;
		if (!cfg->acl_in_dirty && !cfg->acl_out_dirty &&
		    !cfg->qos_dirty)
			continue;

		ifp = zebra_switch_interface_lookup(cfg->ifname);
		if (!ifp) {
			cfg->acl_in_dirty = false;
			cfg->acl_out_dirty = false;
			cfg->qos_dirty = false;
			continue;
		}

		if (cfg->acl_in_dirty)
			(void)policy_acl_reconcile_if(ifp, cfg, true);
		if (cfg->acl_out_dirty)
			(void)policy_acl_reconcile_if(ifp, cfg, false);
		if (cfg->qos_dirty)
			(void)policy_qos_apply_if(ifp, cfg);

		cfg->acl_in_dirty = false;
		cfg->acl_out_dirty = false;
		cfg->qos_dirty = false;
		any = true;
	}

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++) {
		struct zebra_acl_group_dp *g = &zebra_acl_groups[i];

		if (!g->used)
			continue;
		if (g->refcnt == 0)
			policy_acl_group_destroy(g);
		else if (g->dirty)
			g->dirty = false;
	}

	if (any)
		(void)any;
	zebra_hal_lib_sync();
}

void zebra_policy_reconcile(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_POLICY, "policy reconcile");
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_BINDING; i++)
		if (zebra_acl_bindings[i].used)
			zebra_acl_bindings[i].seen = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];
		struct interface *ifp;

		if (!cfg->used || !cfg->ifname[0])
			continue;

		ifp = zebra_switch_interface_lookup(cfg->ifname);
		if (!ifp)
			continue;

		policy_if_apply(ifp, cfg);
	}

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_BINDING; i++) {
		struct zebra_acl_binding_dp *b = &zebra_acl_bindings[i];

		if (b->used && !b->seen)
			policy_acl_binding_remove(b->ifname, b->direction);
	}

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++) {
		struct zebra_acl_group_dp *g = &zebra_acl_groups[i];

		if (g->used && g->refcnt == 0)
			policy_acl_group_destroy(g);
		else if (g->used)
			g->dirty = false;
	}
	zebra_hal_lib_sync();
}

void zebra_policy_sync_all(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_POLICY, "policy sync all");
	zebra_policy_reconcile();
}

/* -------------------------------------------------------------------------
 * Interface hooks
 * ------------------------------------------------------------------------- */

static int policy_if_add_hook(struct interface *ifp)
{
	struct zebra_policy_if *cfg;

	if (!ifp)
		return 0;

	cfg = zebra_policy_if_get(ifp->name, false);
	if (cfg)
		policy_if_apply(ifp, cfg);

	return 0;
}

void zebra_policy_init(void)
{
	memset(zebra_policy_acls, 0, sizeof(zebra_policy_acls));
	memset(zebra_policy_classes, 0, sizeof(zebra_policy_classes));
	memset(zebra_policy_maps, 0, sizeof(zebra_policy_maps));
	memset(zebra_policy_policers, 0, sizeof(zebra_policy_policers));
	memset(zebra_policy_shapes, 0, sizeof(zebra_policy_shapes));
	memset(zebra_policy_ifs, 0, sizeof(zebra_policy_ifs));
	memset(zebra_policy_domains, 0, sizeof(zebra_policy_domains));
	memset(zebra_policy_schedulers, 0, sizeof(zebra_policy_schedulers));
	memset(zebra_policy_drops, 0, sizeof(zebra_policy_drops));
	memset(zebra_acl_groups, 0, sizeof(zebra_acl_groups));
	memset(zebra_acl_bindings, 0, sizeof(zebra_acl_bindings));
	for (uint8_t i = 0; i < 8; i++)
		zebra_policy_domains[0].cos_tc[i] = i;
	zebra_policy_domains[0].used = true;
	zebra_policy_qos_enabled = true;
	zebra_hal_lib_init();

	/* ACL/QoS are configured on the interface and persist across link
	 * state changes.  Only a newly added interface needs its existing
	 * policy applied; if_up/if_down must not reprogram the dataplane. */
	hook_register_prio(if_add, 20, policy_if_add_hook);
}

void zebra_policy_fini(void)
{
	zebra_hal_lib_fini();
	/* Configuration is replayed on restart; kernel state is removed with
	 * the netdev/container.  Best effort cleanup is intentionally omitted. */
}

/* -------------------------------------------------------------------------
 * Northbound helpers
 * ------------------------------------------------------------------------- */

static const char *policy_parent_name(const struct lyd_node *dnode,
				      const char *parent)
{
	const struct lyd_node *p = yang_dnode_get_parent(dnode, parent);

	return p ? yang_dnode_get_string(p, "name") : NULL;
}

static const char *policy_ifname_from_dnode(const struct lyd_node *dnode)
{
	const struct lyd_node *p = yang_dnode_get_parent(dnode, "interface");

	return p ? yang_dnode_get_string(p, "name") : NULL;
}

static int policy_nb_err(char *errmsg, size_t len, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, len, fmt, ap);
	va_end(ap);
	return NB_ERR_VALIDATION;
}

static bool policy_acl_referenced(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_CLASS; i++)
		if (zebra_policy_classes[i].used &&
		    !strcmp(zebra_policy_classes[i].access_list, name))
			return true;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_GROUP; i++)
		if (zebra_acl_groups[i].used &&
		    !strcmp(zebra_acl_groups[i].acl_name, name))
			return true;
	return false;
}

static bool policy_class_referenced(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (zebra_policy_maps[i].used &&
		    !strcmp(zebra_policy_maps[i].class_map, name))
			return true;
	return false;
}

static bool policy_map_referenced(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++)
		if (zebra_policy_ifs[i].used &&
		    (!strcmp(zebra_policy_ifs[i].policy_in, name) ||
		     !strcmp(zebra_policy_ifs[i].policy_out, name)))
			return true;
	return false;
}

int zebra_policy_acl_ip_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (!name || !name[0] || strlen(name) >= sizeof(acl->name))
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid ACL name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = policy_acl_get(name, ZEBRA_POLICY_ACL_IP);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	return NB_OK;
}

int zebra_policy_acl_ip_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (args->event == NB_EV_VALIDATE) {
		if (policy_acl_referenced(name))
			return policy_nb_err(args->errmsg, args->errmsg_len,
					     "ACL %s is referenced by class-map or ACL group",
					     name);
		return NB_OK;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(name);
	if (!acl)
		return NB_OK;
	if (acl->type != ZEBRA_POLICY_ACL_IP)
		return NB_OK;
	memset(acl, 0, sizeof(*acl));
	policy_mark_acl_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

static int policy_acl_entry_create(struct nb_cb_create_args *args,
				   enum zebra_policy_acl_type type)
{
	const char *acl_name;
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;
	uint16_t seq;
	uint8_t action;

	acl_name = policy_parent_name(args->dnode,
				      type == ZEBRA_POLICY_ACL_IP ? "ip" : "mac");
	if (!acl_name)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL parent missing");
	seq = yang_dnode_get_uint16(args->dnode, "seq");
	action = yang_dnode_exists(args->dnode, "action")
			 ? yang_dnode_get_enum(args->dnode, "action")
			 : ZEBRA_POLICY_ACTION_DENY;
	if (seq == 0 || action > ZEBRA_POLICY_ACTION_DENY)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid ACL entry");

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	acl = policy_acl_get(acl_name, type);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	ace = policy_ace_lookup(acl, seq);
	if (!ace) {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
			if (!acl->ace[i].used) {
				ace = &acl->ace[i];
				break;
			}
	}
	if (!ace)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL entry table full");

	memset(ace, 0, sizeof(*ace));
	ace->used = true;
	ace->seq = seq;
	ace->action = action;

	if (type == ZEBRA_POLICY_ACL_IP) {
		const char *v;

		if (yang_dnode_exists(args->dnode, "src-ip")) {
			v = yang_dnode_get_string(args->dnode, "src-ip");
			snprintf(ace->src, sizeof(ace->src), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "dst-ip")) {
			v = yang_dnode_get_string(args->dnode, "dst-ip");
			snprintf(ace->dst, sizeof(ace->dst), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "protocol")) {
			v = yang_dnode_get_string(args->dnode, "protocol");
			snprintf(ace->protocol, sizeof(ace->protocol), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "src-port"))
			ace->src_port = yang_dnode_get_uint16(args->dnode,
							     "src-port");
		if (yang_dnode_exists(args->dnode, "dst-port"))
			ace->dst_port = yang_dnode_get_uint16(args->dnode,
							     "dst-port");
	} else {
		const char *v;

		if (yang_dnode_exists(args->dnode, "src-mac")) {
			v = yang_dnode_get_string(args->dnode, "src-mac");
			snprintf(ace->src_mac, sizeof(ace->src_mac), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "dst-mac")) {
			v = yang_dnode_get_string(args->dnode, "dst-mac");
			snprintf(ace->dst_mac, sizeof(ace->dst_mac), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "vlan"))
			ace->vlan = yang_dnode_get_uint16(args->dnode, "vlan");
		if (yang_dnode_exists(args->dnode, "ether-type"))
			ace->ether_type = yang_dnode_get_uint16(args->dnode,
							       "ether-type");
	}

	policy_mark_acl_dirty(acl_name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_acl_ip_entry_create(struct nb_cb_create_args *args)
{
	return policy_acl_entry_create(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_ip_entry_destroy(struct nb_cb_destroy_args *args)
{
	const char *acl_name = policy_parent_name(args->dnode, "ip");
	uint16_t seq = yang_dnode_get_uint16(args->dnode, "seq");
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(acl_name);
	if (acl && (ace = policy_ace_lookup(acl, seq)))
		memset(ace, 0, sizeof(*ace));
	policy_mark_acl_dirty(acl_name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_acl_mac_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (!name || !name[0] || strlen(name) >= sizeof(acl->name))
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid MAC ACL name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = policy_acl_get(name, ZEBRA_POLICY_ACL_MAC);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	return NB_OK;
}

int zebra_policy_acl_mac_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (args->event == NB_EV_VALIDATE) {
		if (policy_acl_referenced(name))
			return policy_nb_err(args->errmsg, args->errmsg_len,
					     "MAC ACL %s is referenced by class-map or ACL group",
					     name);
		return NB_OK;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(name);
	if (!acl)
		return NB_OK;
	if (acl->type != ZEBRA_POLICY_ACL_MAC)
		return NB_OK;
	memset(acl, 0, sizeof(*acl));
	policy_mark_acl_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_acl_mac_entry_create(struct nb_cb_create_args *args)
{
	return policy_acl_entry_create(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_acl_mac_entry_destroy(struct nb_cb_destroy_args *args)
{
	const char *acl_name = policy_parent_name(args->dnode, "mac");
	uint16_t seq = yang_dnode_get_uint16(args->dnode, "seq");
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(acl_name);
	if (acl && (ace = policy_ace_lookup(acl, seq)))
		memset(ace, 0, sizeof(*ace));
	policy_mark_acl_dirty(acl_name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_class_map_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_class *cm = NULL;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid class-map name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_CLASS; i++)
		if (!zebra_policy_classes[i].used ||
		    !strcmp(zebra_policy_classes[i].name, name)) {
			cm = &zebra_policy_classes[i];
			break;
		}
	if (!cm)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "class-map table full");
	cm->used = true;
	snprintf(cm->name, sizeof(cm->name), "%s", name);
	return NB_OK;
}

int zebra_policy_class_map_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_class *cm;

	if (args->event == NB_EV_VALIDATE) {
		if (policy_class_referenced(name))
			return policy_nb_err(args->errmsg, args->errmsg_len,
					     "class-map %s is referenced by policy-map",
					     name);
		return NB_OK;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cm = zebra_policy_class_lookup(name);
	if (cm)
		memset(cm, 0, sizeof(*cm));
	policy_mark_class_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_policy_map_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_map *pm = NULL;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid policy-map name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (!zebra_policy_maps[i].used ||
		    !strcmp(zebra_policy_maps[i].name, name)) {
			pm = &zebra_policy_maps[i];
			break;
		}
	if (!pm)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "policy-map table full");
	pm->used = true;
	snprintf(pm->name, sizeof(pm->name), "%s", name);
	return NB_OK;
}

int zebra_policy_policy_map_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_map *pm;

	if (args->event == NB_EV_VALIDATE) {
		if (policy_map_referenced(name))
			return policy_nb_err(args->errmsg, args->errmsg_len,
					     "policy-map %s is referenced by an interface",
					     name);
		return NB_OK;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	pm = zebra_policy_map_lookup(name);
	if (pm)
		memset(pm, 0, sizeof(*pm));
	policy_mark_policy_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

static int policy_service_set(struct nb_cb_modify_args *args, bool ingress)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	const char *pm = yang_dnode_get_string(args->dnode, NULL);
	struct zebra_policy_if *cfg;

	if (!ifname)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface missing");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (!cfg)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface table full");
	snprintf(ingress ? cfg->policy_in : cfg->policy_out,
		 ingress ? sizeof(cfg->policy_in) : sizeof(cfg->policy_out),
		 "%s", pm ? pm : "");
	policy_mark_if_dirty(cfg, ingress, !ingress, false);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_service_input_modify(struct nb_cb_modify_args *args)
{
	return policy_service_set(args, true);
}

int zebra_policy_service_output_modify(struct nb_cb_modify_args *args)
{
	return policy_service_set(args, false);
}

static int policy_service_destroy(struct nb_cb_destroy_args *args, bool ingress)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, false);
	if (cfg) {
		(ingress ? cfg->policy_in : cfg->policy_out)[0] = '\0';
		policy_mark_if_dirty(cfg, ingress, !ingress, false);
	}
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_service_input_destroy(struct nb_cb_destroy_args *args)
{
	return policy_service_destroy(args, true);
}

int zebra_policy_service_output_destroy(struct nb_cb_destroy_args *args)
{
	return policy_service_destroy(args, false);
}

int zebra_policy_qos_enabled_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_APPLY) {
		zebra_policy_qos_enabled =
			yang_dnode_get_bool(args->dnode, NULL);
		policy_mark_all_qos_dirty();
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

static int policy_profile_create(struct nb_cb_create_args *args, bool shape)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_policer *pol;
	struct zebra_policy_shape *sh;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid profile name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (shape) {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
			sh = &zebra_policy_shapes[i];
			if (!sh->used || !strcmp(sh->name, name)) {
				sh->used = true;
				snprintf(sh->name, sizeof(sh->name), "%s", name);
				if (yang_dnode_exists(args->dnode, "pir"))
					sh->pir = yang_dnode_get_uint32(
						args->dnode, "pir");
				return NB_OK;
			}
		}
	} else {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
			pol = &zebra_policy_policers[i];
			if (!pol->used || !strcmp(pol->name, name)) {
				pol->used = true;
				snprintf(pol->name, sizeof(pol->name), "%s",
					 name);
				if (yang_dnode_exists(args->dnode, "cir"))
					pol->cir = yang_dnode_get_uint32(
						args->dnode, "cir");
				if (yang_dnode_exists(args->dnode, "cbs"))
					pol->cbs = yang_dnode_get_uint32(
						args->dnode, "cbs");
				if (yang_dnode_exists(args->dnode, "eir"))
					pol->eir = yang_dnode_get_uint32(
						args->dnode, "eir");
				if (yang_dnode_exists(args->dnode, "ebs"))
					pol->ebs = yang_dnode_get_uint32(
						args->dnode, "ebs");
				return NB_OK;
			}
		}
	}
	return policy_nb_err(args->errmsg, args->errmsg_len,
			     "profile table full");
}

int zebra_policy_policer_create(struct nb_cb_create_args *args)
{
	return policy_profile_create(args, false);
}

int zebra_policy_shape_create(struct nb_cb_create_args *args)
{
	return policy_profile_create(args, true);
}

int zebra_policy_policer_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_policer *p = zebra_policy_policer_lookup(name);

	if (args->event == NB_EV_APPLY && p) {
		policy_mark_policer_dirty(name);
		memset(p, 0, sizeof(*p));
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_shape_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_shape *s = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && s) {
		policy_mark_shape_dirty(name);
		memset(s, 0, sizeof(*s));
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

static int policy_if_leaf_modify(struct nb_cb_modify_args *args,
				 const char *leaf)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (!ifname)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface missing");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (!cfg)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface table full");
	if (!strcmp(leaf, "trust"))
		snprintf(cfg->trust, sizeof(cfg->trust), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "set-cos"))
		cfg->set_cos = yang_dnode_get_uint8(args->dnode, NULL);
	else if (!strcmp(leaf, "port-shape-profile"))
		snprintf(cfg->shape, sizeof(cfg->shape), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "port-policer-input"))
		snprintf(cfg->policer_in, sizeof(cfg->policer_in), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "port-policer-output"))
		snprintf(cfg->policer_out, sizeof(cfg->policer_out), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	policy_mark_if_dirty(cfg, false, false, true);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_if_trust_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "trust");
}

int zebra_policy_if_set_cos_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "set-cos");
}

int zebra_policy_if_shape_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-shape-profile");
}

int zebra_policy_if_policer_in_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-policer-input");
}

int zebra_policy_if_policer_out_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-policer-output");
}

static int policy_if_leaf_destroy(struct nb_cb_destroy_args *args,
				  const char *leaf)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, false);
	if (!cfg)
		return NB_OK;
	if (!strcmp(leaf, "trust"))
		cfg->trust[0] = '\0';
	else if (!strcmp(leaf, "set-cos"))
		cfg->set_cos = 0;
	else if (!strcmp(leaf, "port-shape-profile"))
		cfg->shape[0] = '\0';
	else if (!strcmp(leaf, "port-policer-input"))
		cfg->policer_in[0] = '\0';
	else if (!strcmp(leaf, "port-policer-output"))
		cfg->policer_out[0] = '\0';
	policy_mark_if_dirty(cfg, false, false, true);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_if_trust_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "trust");
}

int zebra_policy_if_set_cos_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "set-cos");
}

int zebra_policy_if_shape_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-shape-profile");
}

int zebra_policy_if_policer_in_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-policer-input");
}

int zebra_policy_if_policer_out_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-policer-output");
}

static struct zebra_policy_ace *
policy_ace_from_leaf(const struct lyd_node *dnode,
		     struct zebra_policy_acl **acl_out)
{
	const struct lyd_node *entry, *acl_node;
	const char *acl_name;
	uint16_t seq;
	struct zebra_policy_acl *acl;

	entry = yang_dnode_get_parent(dnode, "entry");
	if (!entry)
		return NULL;
	acl_node = yang_dnode_get_parent(entry, "ip");
	if (!acl_node)
		acl_node = yang_dnode_get_parent(entry, "mac");
	if (!acl_node)
		return NULL;
	acl_name = yang_dnode_get_string(acl_node, "name");
	seq = yang_dnode_get_uint16(entry, "seq");
	acl = zebra_policy_acl_lookup(acl_name);
	if (!acl)
		return NULL;
	if (acl_out)
		*acl_out = acl;
	return policy_ace_lookup(acl, seq);
}

static int policy_acl_field_modify(struct nb_cb_modify_args *args,
				   enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = NULL;
	struct zebra_policy_ace *ace;
	const char *leaf;
	const char *value;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ace = policy_ace_from_leaf(args->dnode, &acl);
	if (!ace || acl->type != type)
		return NB_OK;
	leaf = args->dnode->schema->name;
	value = yang_dnode_get_string(args->dnode, NULL);

	if (type == ZEBRA_POLICY_ACL_IP) {
		if (!strcmp(leaf, "src-ip"))
			snprintf(ace->src, sizeof(ace->src), "%s", value);
		else if (!strcmp(leaf, "dst-ip"))
			snprintf(ace->dst, sizeof(ace->dst), "%s", value);
		else if (!strcmp(leaf, "protocol"))
			snprintf(ace->protocol, sizeof(ace->protocol), "%s",
				 value);
		else if (!strcmp(leaf, "src-port"))
			ace->src_port = yang_dnode_get_uint16(args->dnode,
							     NULL);
		else if (!strcmp(leaf, "dst-port"))
			ace->dst_port = yang_dnode_get_uint16(args->dnode,
							     NULL);
		else if (!strcmp(leaf, "action"))
			ace->action = yang_dnode_get_enum(args->dnode, NULL);
	} else {
		if (!strcmp(leaf, "src-mac"))
			snprintf(ace->src_mac, sizeof(ace->src_mac), "%s",
				 value);
		else if (!strcmp(leaf, "dst-mac"))
			snprintf(ace->dst_mac, sizeof(ace->dst_mac), "%s",
				 value);
		else if (!strcmp(leaf, "vlan"))
			ace->vlan = yang_dnode_get_uint16(args->dnode, NULL);
		else if (!strcmp(leaf, "ether-type"))
			ace->ether_type = yang_dnode_get_uint16(args->dnode,
							       NULL);
		else if (!strcmp(leaf, "action"))
			ace->action = yang_dnode_get_enum(args->dnode, NULL);
	}
	policy_mark_acl_dirty(acl->name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_acl_ip_entry_field_modify(struct nb_cb_modify_args *args)
{
	return policy_acl_field_modify(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_mac_entry_field_modify(struct nb_cb_modify_args *args)
{
	return policy_acl_field_modify(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_class_map_access_list_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "class-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_class *cm = zebra_policy_class_lookup(name);

	if (args->event == NB_EV_APPLY && cm) {
		snprintf(cm->access_list, sizeof(cm->access_list), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		policy_mark_class_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_class_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		snprintf(pm->class_map, sizeof(pm->class_map), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policer_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policer-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_policer *pol = zebra_policy_policer_lookup(name);
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || !pol)
		return NB_OK;
	if (!strcmp(leaf, "cir"))
		pol->cir = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "cbs"))
		pol->cbs = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "eir"))
		pol->eir = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "ebs"))
		pol->ebs = yang_dnode_get_uint32(args->dnode, NULL);
	policy_mark_policer_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_shape_pir_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(
		args->dnode, "port-shape-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_shape *sh = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && sh) {
		sh->pir = yang_dnode_get_uint32(args->dnode, NULL);
		policy_mark_shape_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_qos_enabled_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event == NB_EV_APPLY) {
		zebra_policy_qos_enabled = true;
		policy_mark_all_qos_dirty();
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

static int policy_acl_field_destroy(struct nb_cb_destroy_args *args,
				    enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = NULL;
	struct zebra_policy_ace *ace;
	const char *leaf;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ace = policy_ace_from_leaf(args->dnode, &acl);
	if (!ace || acl->type != type)
		return NB_OK;
	leaf = args->dnode->schema->name;
	if (!strcmp(leaf, "action"))
		ace->action = ZEBRA_POLICY_ACTION_DENY;
	else if (type == ZEBRA_POLICY_ACL_IP) {
		if (!strcmp(leaf, "src-ip"))
			ace->src[0] = '\0';
		else if (!strcmp(leaf, "dst-ip"))
			ace->dst[0] = '\0';
		else if (!strcmp(leaf, "protocol"))
			ace->protocol[0] = '\0';
		else if (!strcmp(leaf, "src-port"))
			ace->src_port = 0;
		else if (!strcmp(leaf, "dst-port"))
			ace->dst_port = 0;
	} else {
		if (!strcmp(leaf, "src-mac"))
			ace->src_mac[0] = '\0';
		else if (!strcmp(leaf, "dst-mac"))
			ace->dst_mac[0] = '\0';
		else if (!strcmp(leaf, "vlan"))
			ace->vlan = 0;
		else if (!strcmp(leaf, "ether-type"))
			ace->ether_type = 0;
	}
	policy_mark_acl_dirty(acl->name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_acl_ip_entry_field_destroy(struct nb_cb_destroy_args *args)
{
	return policy_acl_field_destroy(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_mac_entry_field_destroy(struct nb_cb_destroy_args *args)
{
	return policy_acl_field_destroy(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_class_map_access_list_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "class-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_class *cm = zebra_policy_class_lookup(name);

	if (args->event == NB_EV_APPLY && cm) {
		cm->access_list[0] = '\0';
		policy_mark_class_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_class_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		pm->class_map[0] = '\0';
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policer_field_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policer-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_policer *pol = zebra_policy_policer_lookup(name);
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || !pol)
		return NB_OK;
	if (!strcmp(leaf, "cir"))
		pol->cir = 0;
	else if (!strcmp(leaf, "cbs"))
		pol->cbs = 0;
	else if (!strcmp(leaf, "eir"))
		pol->eir = 0;
	else if (!strcmp(leaf, "ebs"))
		pol->ebs = 0;
	policy_mark_policer_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_shape_pir_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(
		args->dnode, "port-shape-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_shape *sh = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && sh) {
		sh->pir = 0;
		policy_mark_shape_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_domain_create(struct nb_cb_create_args *args)
{
	uint8_t id = yang_dnode_get_uint8(args->dnode, "id");

	if (id >= ZEBRA_POLICY_MAX_DOMAIN)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid QoS domain");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	if (!zebra_policy_domains[id].used) {
		zebra_policy_domains[id].used = true;
		zebra_policy_domains[id].id = id;
		for (uint8_t i = 0; i < 8; i++)
			zebra_policy_domains[id].cos_tc[i] = i;
	}
	policy_mark_domain_dirty(id);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_domain_destroy(struct nb_cb_destroy_args *args)
{
	uint8_t id = yang_dnode_get_uint8(args->dnode, "id");

	if (args->event == NB_EV_APPLY && id < ZEBRA_POLICY_MAX_DOMAIN) {
		memset(&zebra_policy_domains[id], 0,
		       sizeof(zebra_policy_domains[id]));
		policy_mark_domain_dirty(id);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_domain_cos_create(struct nb_cb_create_args *args)
{
	const struct lyd_node *dom = yang_dnode_get_parent(args->dnode,
							   "domain");
	uint8_t id = dom ? yang_dnode_get_uint8(dom, "id") : 0;
	uint8_t cos = yang_dnode_get_uint8(args->dnode, "cos");

	if (id >= ZEBRA_POLICY_MAX_DOMAIN || cos > 7)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid CoS mapping");
	if (args->event == NB_EV_APPLY) {
		zebra_policy_domains[id].used = true;
		zebra_policy_domains[id].id = id;
		zebra_policy_domains[id].cos_tc[cos] = cos;
		zebra_policy_domains[id].cos_color[cos] = 0;
		policy_mark_domain_dirty(id);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_domain_cos_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *dom = yang_dnode_get_parent(args->dnode,
							   "domain");
	uint8_t id = dom ? yang_dnode_get_uint8(dom, "id") : 0;
	uint8_t cos = yang_dnode_get_uint8(args->dnode, "cos");

	if (args->event == NB_EV_APPLY && id < ZEBRA_POLICY_MAX_DOMAIN &&
	    cos < 8) {
		zebra_policy_domains[id].cos_tc[cos] = cos;
		zebra_policy_domains[id].cos_color[cos] = 0;
		policy_mark_domain_dirty(id);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_domain_cos_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *dom = yang_dnode_get_parent(args->dnode,
							   "domain");
	const struct lyd_node *cmap = yang_dnode_get_parent(args->dnode,
							    "cos-map");
	uint8_t id = dom ? yang_dnode_get_uint8(dom, "id") : 0;
	uint8_t cos = cmap ? yang_dnode_get_uint8(cmap, "cos") : 0;
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || id >= ZEBRA_POLICY_MAX_DOMAIN ||
	    cos > 7)
		return NB_OK;
	if (!strcmp(leaf, "tc"))
		zebra_policy_domains[id].cos_tc[cos] =
			yang_dnode_get_uint8(args->dnode, NULL);
	else if (!strcmp(leaf, "color"))
		zebra_policy_domains[id].cos_color[cos] =
			yang_dnode_get_enum(args->dnode, NULL);
	policy_mark_domain_dirty(id);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_domain_cos_field_destroy(struct nb_cb_destroy_args *args)
{
	return zebra_policy_domain_cos_destroy(args);
}

int zebra_policy_scheduler_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid scheduler profile");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_scheduler *p = &zebra_policy_schedulers[i];

		if (!p->used || !strcmp(p->name, name)) {
			p->used = true;
			snprintf(p->name, sizeof(p->name), "%s", name);
			if (!p->mode)
				p->mode = 0;
			if (!p->weight)
				p->weight = 1;
			return NB_OK;
		}
	}
	return policy_nb_err(args->errmsg, args->errmsg_len,
			     "scheduler table full");
}

int zebra_policy_scheduler_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_scheduler *p = zebra_policy_scheduler_lookup(name);

	if (args->event == NB_EV_APPLY && p) {
		policy_mark_scheduler_dirty(name);
		memset(p, 0, sizeof(*p));
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_scheduler_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *parent =
		yang_dnode_get_parent(args->dnode, "scheduler-profile");
	const char *name = parent ? yang_dnode_get_string(parent, "name") : NULL;
	struct zebra_policy_scheduler *p = zebra_policy_scheduler_lookup(name);
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || !p)
		return NB_OK;
	if (!strcmp(leaf, "mode"))
		p->mode = yang_dnode_get_enum(args->dnode, NULL);
	else if (!strcmp(leaf, "weight"))
		p->weight = yang_dnode_get_uint8(args->dnode, NULL);
	else if (!strcmp(leaf, "pir"))
		p->pir = yang_dnode_get_uint32(args->dnode, NULL);
	policy_mark_scheduler_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_scheduler_field_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *parent =
		yang_dnode_get_parent(args->dnode, "scheduler-profile");
	const char *name = parent ? yang_dnode_get_string(parent, "name") : NULL;

	if (args->event == NB_EV_APPLY && name) {
		policy_mark_scheduler_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_drop_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid drop profile");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_drop *p = &zebra_policy_drops[i];

		if (!p->used || !strcmp(p->name, name)) {
			p->used = true;
			snprintf(p->name, sizeof(p->name), "%s", name);
			return NB_OK;
		}
	}
	return policy_nb_err(args->errmsg, args->errmsg_len,
			     "drop table full");
}

int zebra_policy_drop_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_drop *p = zebra_policy_drop_lookup(name);

	if (args->event == NB_EV_APPLY && p) {
		policy_mark_drop_dirty(name);
		memset(p, 0, sizeof(*p));
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_drop_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *parent = yang_dnode_get_parent(
		args->dnode, "drop-profile");
	const struct lyd_node *color = yang_dnode_get_parent(args->dnode,
							     "green");
	const char *name = parent ? yang_dnode_get_string(parent, "name") : NULL;
	struct zebra_policy_drop *p = zebra_policy_drop_lookup(name);
	const char *leaf = args->dnode->schema->name;
	uint32_t value;

	if (args->event != NB_EV_APPLY || !p)
		return NB_OK;
	if (!color)
		color = yang_dnode_get_parent(args->dnode, "yellow");
	if (!color)
		color = yang_dnode_get_parent(args->dnode, "red");
	if (!strcmp(leaf, "probability"))
		value = yang_dnode_get_uint8(args->dnode, NULL);
	else
		value = yang_dnode_get_uint16(args->dnode, NULL);
	if (!strcmp(leaf, "maximum")) {
		if (color && !strcmp(color->schema->name, "green"))
			p->green_max = value;
		else if (color && !strcmp(color->schema->name, "yellow"))
			p->yellow_max = value;
		else
			p->red_max = value;
	} else if (!strcmp(leaf, "probability")) {
		if (color && !strcmp(color->schema->name, "green"))
			p->green_prob = value;
		else if (color && !strcmp(color->schema->name, "yellow"))
			p->yellow_prob = value;
		else
			p->red_prob = value;
	}
	policy_mark_drop_dirty(name);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_drop_field_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *parent = yang_dnode_get_parent(
		args->dnode, "drop-profile");
	const char *name = parent ? yang_dnode_get_string(parent, "name") : NULL;

	if (args->event == NB_EV_APPLY && name) {
		policy_mark_drop_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_if_domain_modify(struct nb_cb_modify_args *args)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (cfg) {
		cfg->domain = yang_dnode_get_uint8(args->dnode, NULL);
		policy_mark_if_dirty(cfg, false, false, true);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_if_domain_destroy(struct nb_cb_destroy_args *args)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg = zebra_policy_if_get(ifname, false);

	if (args->event == NB_EV_APPLY && cfg) {
		cfg->domain = 0;
		policy_mark_if_dirty(cfg, false, false, true);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_if_queue_create(struct nb_cb_create_args *args)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	uint8_t q = yang_dnode_get_uint8(args->dnode, "queue-id");
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (cfg && q < ZEBRA_POLICY_MAX_QUEUE) {
		cfg->queue_sched[q][0] = ' ';
		cfg->queue_drop[q][0] = ' ';
		cfg->queue_red[q] = false;
	}
	policy_mark_if_dirty(cfg, false, false, true);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_if_queue_destroy(struct nb_cb_destroy_args *args)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	uint8_t q = yang_dnode_get_uint8(args->dnode, "queue-id");
	struct zebra_policy_if *cfg;

	if (args->event == NB_EV_APPLY) {
		cfg = zebra_policy_if_get(ifname, false);
		if (cfg && q < ZEBRA_POLICY_MAX_QUEUE) {
			cfg->queue_sched[q][0] = ' ';
			cfg->queue_drop[q][0] = ' ';
			cfg->queue_red[q] = false;
		}
		if (cfg)
			policy_mark_if_dirty(cfg, false, false, true);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_if_queue_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *queue = yang_dnode_get_parent(args->dnode,
							     "queue");
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	uint8_t q = queue ? yang_dnode_get_uint8(queue, "queue-id") : 0;
	struct zebra_policy_if *cfg;
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (!cfg || q >= ZEBRA_POLICY_MAX_QUEUE)
		return NB_OK;
	if (!strcmp(leaf, "drop-profile"))
		snprintf(cfg->queue_drop[q], sizeof(cfg->queue_drop[q]), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "scheduler-profile"))
		snprintf(cfg->queue_sched[q], sizeof(cfg->queue_sched[q]),
			 "%s", yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "random-detect"))
		cfg->queue_red[q] = yang_dnode_get_bool(args->dnode, NULL);
	policy_mark_if_dirty(cfg, false, false, true);
	zebra_policy_apply_dirty();
	return NB_OK;
}

int zebra_policy_if_queue_field_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *queue = yang_dnode_get_parent(args->dnode,
							     "queue");
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	uint8_t q = queue ? yang_dnode_get_uint8(queue, "queue-id") : 0;
	struct zebra_policy_if *cfg = zebra_policy_if_get(ifname, false);
	const char *leaf = args->dnode->schema->name;

	if (args->event == NB_EV_APPLY && cfg &&
	    q < ZEBRA_POLICY_MAX_QUEUE) {
		if (!strcmp(leaf, "drop-profile"))
			cfg->queue_drop[q][0] = ' ';
		else if (!strcmp(leaf, "scheduler-profile"))
			cfg->queue_sched[q][0] = ' ';
		else if (!strcmp(leaf, "random-detect"))
			cfg->queue_red[q] = false;
		policy_mark_if_dirty(cfg, false, false, true);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_policer_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		snprintf(pm->policer, sizeof(pm->policer), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_policer_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		pm->policer[0] = ' ';
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_redirect_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		snprintf(pm->redirect, sizeof(pm->redirect), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

int zebra_policy_policy_map_redirect_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		pm->redirect[0] = ' ';
		policy_mark_policy_dirty(name);
		zebra_policy_apply_dirty();
	}
	return NB_OK;
}

void zebra_policy_apply_finish(struct nb_cb_apply_finish_args *args)
{
	(void)args;
	zebra_policy_apply_dirty();
}
