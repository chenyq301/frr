// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ACL HAL - Linux tc software backend.
 *
 * The policy layer speaks in group / entry / binding terms.  This file is the
 * tc backend: a group is expanded into per-interface chains, an entry becomes
 * a flower filter, and a binding enables clsact + the chain jump.
 *
 * The log lines starting with "POLICY-HAL:" are the HAL debug contract used by
 * the ACL regression suite.  They also stand in for the ASIC programming trace
 * until a vendor SDK backend is added.
 */

#include <zebra.h>

#include <stdarg.h>
#include <stdio.h>

#include "log.h"

#include "zebra/debug.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_acl_hal.h"
#include "zebra/zebra_switch_policy.h"
#include "zebra/zebra_switch_hal_util.h"

static int acl_hal_run(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "ACL %s", cmd);

	return zebra_switch_hal_exec(cmd);
}

static int acl_hal_clsact(const char *ifname)
{
	return acl_hal_run("tc qdisc add dev %s clsact", ifname);
}

static int acl_hal_chain_clear(const char *ifname, bool ingress,
			       uint16_t chain)
{
	return acl_hal_run("tc filter del dev %s %s chain %u", ifname,
			   ingress ? "ingress" : "egress", chain);
}

static int acl_hal_pref_clear(const char *ifname, bool ingress, uint16_t pref)
{
	return acl_hal_run("tc filter del dev %s %s pref %u", ifname,
			   ingress ? "ingress" : "egress", pref);
}

static int acl_hal_chain0_jump(const char *ifname, bool ingress,
			       uint16_t chain)
{
	return acl_hal_run(
		"tc filter add dev %s %s chain 0 protocol all pref 1 matchall action goto chain %u",
		ifname, ingress ? "ingress" : "egress", chain);
}

static int acl_hal_filter_add(const char *ifname, bool ingress,
			      uint16_t chain, const char *protocol,
			      uint16_t pref, const char *match,
			      const char *action)
{
	if (match && match[0])
		return acl_hal_run(
			"tc filter add dev %s %s chain %u protocol %s pref %u flower%s action %s",
			ifname, ingress ? "ingress" : "egress", chain,
			protocol, pref, match, action);

	return acl_hal_run(
		"tc filter add dev %s %s chain %u protocol all pref %u matchall action %s",
		ifname, ingress ? "ingress" : "egress", chain, pref, action);
}

static int acl_hal_default_deny(const char *ifname, bool ingress,
				uint16_t chain, const char *protocol,
				uint16_t pref)
{
	return acl_hal_run(
		"tc filter add dev %s %s chain %u protocol %s pref %u matchall action drop",
		ifname, ingress ? "ingress" : "egress", chain, protocol, pref);
}

static const char *acl_hal_group_type_str(uint8_t type)
{
	switch (type) {
	case ZEBRA_ACL_GROUP_PORT_CLASS:
		return "PORT_CLASS";
	case ZEBRA_ACL_GROUP_L3IF_CLASS:
		return "L3IF_CLASS";
	case ZEBRA_ACL_GROUP_VLAN_CLASS:
		return "VLAN_CLASS";
	default:
		return "UNKNOWN";
	}
}

static const char *acl_hal_action_str(const struct zebra_acl_dp_entry *entry,
				      bool qos_next)
{
	if (entry->action == ZEBRA_POLICY_ACTION_DENY)
		return "drop";

	if (entry->action_str[0] && strcmp(entry->action_str, "ok"))
		return entry->action_str;

	return qos_next ? "goto chain 30" : "ok";
}

int zebra_acl_hal_group_create(const struct zebra_acl_hal_group *group)
{
	if (!group)
		return -EINVAL;

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "GROUP create id=%u class=%u dir=%s prio=%u type=%s key=%s tcam=%s policy=%s acl=%s",
		  group->group_id, group->port_class_id,
		  zebra_acl_dir_str(group->direction), group->priority,
		  acl_hal_group_type_str(group->group_type),
		  zebra_acl_key_type_str(group->key_type),
		  zebra_acl_tcam_type_str(group->tcam_lkup_type),
		  group->policy_name ? group->policy_name : "-",
		  group->acl_name ? group->acl_name : "-");

	return 0;
}

int zebra_acl_hal_group_install(const struct zebra_acl_hal_group *group)
{
	if (!group)
		return -EINVAL;

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "GROUP install id=%u entries=%u",
		  group->group_id, group->entry_count);
	return 0;
}

int zebra_acl_hal_group_uninstall(uint32_t group_id)
{
	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "GROUP uninstall id=%u", group_id);
	return 0;
}

int zebra_acl_hal_group_destroy(uint32_t group_id)
{
	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "GROUP destroy id=%u", group_id);
	return 0;
}

int zebra_acl_hal_entry_add(const struct zebra_acl_dp_entry *entry)
{
	if (!entry)
		return -EINVAL;

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "ENTRY add id=0x%08x group=%u seq=%u hw_prio=0x%08x action=%s",
		  entry->entry_id, entry->entry_id >> ZEBRA_POLICY_ACL_ENTRY_SHIFT,
		  entry->seq, entry->hw_priority,
		  entry->action == ZEBRA_POLICY_ACTION_PERMIT ? "permit"
							      : "deny");
	return 0;
}

int zebra_acl_hal_entry_del(uint32_t entry_id)
{
	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "ENTRY del id=0x%08x group=%u", entry_id,
		  entry_id >> ZEBRA_POLICY_ACL_ENTRY_SHIFT);
	return 0;
}

int zebra_acl_hal_bind(const char *ifname, uint8_t direction,
		       const struct zebra_acl_hal_group *group, bool qos_next,
		       uint32_t refcnt)
{
	bool ingress = direction == ZEBRA_ACL_DIR_INGRESS;
	const char *protocol;

	if (!ifname)
		return -EINVAL;
	if (!group)
		return zebra_acl_hal_unbind(ifname, direction, 0, 0);

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "BIND if=%s dir=%s group=%u class=%u prio=%u tcam=%s refcnt=%u",
		  ifname, zebra_acl_dir_str(direction), group->group_id,
		  group->port_class_id, group->priority,
		  zebra_acl_tcam_type_str(group->tcam_lkup_type), refcnt);

	(void)acl_hal_clsact(ifname);
	(void)acl_hal_chain_clear(ifname, ingress, 20);
	(void)acl_hal_pref_clear(ifname, ingress, 1);
	(void)acl_hal_chain0_jump(ifname, ingress, 20);

	for (uint16_t i = 0; i < group->entry_count; i++) {
		const struct zebra_acl_dp_entry *entry = &group->entries[i];
		const char *action;

		if (!entry->used)
			continue;
		action = acl_hal_action_str(entry, qos_next);
		protocol = entry->protocol ? entry->protocol : "all";
		(void)acl_hal_filter_add(ifname, ingress, 20, protocol,
					 entry->pref, entry->match, action);
	}

	protocol = group->key_type == ZEBRA_ACL_KEY_IPV4 ? "ip" : "all";
	(void)acl_hal_default_deny(ifname, ingress, 20, protocol,
				   ZEBRA_POLICY_ACL_DEFAULT_PREF);
	return 0;
}

int zebra_acl_hal_unbind(const char *ifname, uint8_t direction,
			 uint32_t group_id, uint32_t refcnt)
{
	bool ingress = direction == ZEBRA_ACL_DIR_INGRESS;

	if (!ifname)
		return -EINVAL;

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_ACL, "UNBIND if=%s dir=%s group=%u refcnt=%u", ifname,
		  zebra_acl_dir_str(direction), group_id, refcnt);

	(void)acl_hal_chain_clear(ifname, ingress, 20);
	(void)acl_hal_pref_clear(ifname, ingress, 1);
	return 0;
}
