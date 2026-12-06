// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ACL HAL - Linux tc software backend.
 *
 * ACL policy logic calls these semantic helpers; no system(3) is used.
 */

#include <zebra.h>

#include <stdarg.h>
#include <stdio.h>

#include "log.h"

#include "zebra/debug.h"
#include "zebra/zebra_switch_acl_hal.h"
#include "zebra/zebra_switch_hal_util.h"

static int acl_hal_run(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	zlog_info("POLICY-HAL: ACL %s", cmd);
	if (IS_ZEBRA_DEBUG_SWITCHPORT)
		zlog_debug("POLICY-HAL: ACL exec: %s", cmd);

	return zebra_switch_hal_exec(cmd);
}

int zebra_acl_hal_clsact(const char *ifname)
{
	return acl_hal_run("tc qdisc add dev %s clsact", ifname);
}

int zebra_acl_hal_chain_clear(const char *ifname, bool ingress, uint16_t chain)
{
	return acl_hal_run("tc filter del dev %s %s chain %u", ifname,
			   ingress ? "ingress" : "egress", chain);
}

int zebra_acl_hal_pref_clear(const char *ifname, bool ingress, uint16_t pref)
{
	return acl_hal_run("tc filter del dev %s %s pref %u", ifname,
			   ingress ? "ingress" : "egress", pref);
}

int zebra_acl_hal_chain0_jump(const char *ifname, bool ingress, uint16_t chain)
{
	return acl_hal_run(
		"tc filter add dev %s %s chain 0 protocol all pref 1 matchall action goto chain %u",
		ifname, ingress ? "ingress" : "egress", chain);
}

int zebra_acl_hal_filter_add(const char *ifname, bool ingress, uint16_t chain,
			     const char *protocol, uint16_t pref,
			     const char *match, const char *action)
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

int zebra_acl_hal_default_deny(const char *ifname, bool ingress, uint16_t chain,
			       const char *protocol, uint16_t pref)
{
	return acl_hal_run(
		"tc filter add dev %s %s chain %u protocol %s pref %u matchall action drop",
		ifname, ingress ? "ingress" : "egress", chain, protocol, pref);
}
