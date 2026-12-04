// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra Layer 2 IGMP snooping Centec-style CLI.
 *
 * This MVP uses flat configuration commands (one VLAN per command) so the
 * commands work through vtysh without a private CLI node.  The command
 * keywords and show output follow the Centec baseline in
 * L2-MULTICAST-CENTEC-DESIGN.md.
 */

#include <zebra.h>

#include <stdint.h>

#include "command.h"
#include "if.h"
#include "prefix.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_mcast_cli_clippy.c"

static bool mcast_cli_require_switchport(struct vty *vty, const char *ifname)
{
	struct interface *ifp = zebra_switch_interface_lookup(ifname);
	struct zebra_if *zif;

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return false;
	}
	zif = ifp->info;
	if (!zif || !zif->switchport.enabled) {
		vty_out(vty, "%% Interface %s is not a switchport\n", ifname);
		return false;
	}
	return true;
}

DEFPY(mcast_global_enable, mcast_global_enable_cmd,
      "ip igmp snooping",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n")
{
	zebra_mcast_set_global_enabled(true);
	return CMD_SUCCESS;
}

DEFPY(no_mcast_global_enable, no_mcast_global_enable_cmd,
      "no ip igmp snooping",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n")
{
	zebra_mcast_set_global_enabled(false);
	return CMD_SUCCESS;
}

DEFPY(mcast_host_join, mcast_host_join_cmd,
      "ip igmp snooping host-join",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Host join\n")
{
	zebra_mcast_set_host_join(true);
	return CMD_SUCCESS;
}

DEFPY(no_mcast_host_join, no_mcast_host_join_cmd,
      "no ip igmp snooping host-join",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Host join\n")
{
	zebra_mcast_set_host_join(false);
	return CMD_SUCCESS;
}

DEFPY(mcast_version, mcast_version_cmd,
      "ip igmp snooping version (1-3)$version",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "IGMP version\n"
      "IGMP version 1, 2 or 3\n")
{
	zebra_mcast_set_global_version((uint8_t)version);
	return CMD_SUCCESS;
}

DEFPY(mcast_max_member, mcast_max_member_cmd,
      "ip igmp snooping max-member (1-65535)$max_member",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Maximum member number\n"
      "Maximum member number\n")
{
	zebra_mcast_set_max_member((uint16_t)max_member);
	return CMD_SUCCESS;
}

DEFPY(mcast_query_interval, mcast_query_interval_cmd,
      "ip igmp snooping query-interval (1-31744)$interval",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Query interval\n"
      "Query interval in seconds\n")
{
	zebra_mcast_set_query_interval((uint32_t)interval);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_enable, mcast_vlan_enable_cmd,
      "ip igmp snooping vlan (1-4094)$vlan enable",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Enable IGMP snooping on this VLAN\n")
{
	if (!zebra_switch_vlan_exists((uint16_t)vlan)) {
		vty_out(vty, "%% VLAN %u does not exist\n", (unsigned)vlan);
		return CMD_WARNING;
	}
	zebra_mcast_vlan_set_enabled((uint16_t)vlan, true);
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_enable, no_mcast_vlan_enable_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan enable",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Disable IGMP snooping on this VLAN\n")
{
	zebra_mcast_vlan_set_enabled((uint16_t)vlan, false);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_version, mcast_vlan_version_cmd,
      "ip igmp snooping vlan (1-4094)$vlan version (1-3)$version",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "IGMP version\n"
      "IGMP version 1, 2 or 3\n")
{
	struct zebra_mcast_vlan *v;

	if (!zebra_switch_vlan_exists((uint16_t)vlan)) {
		vty_out(vty, "%% VLAN %u does not exist\n", (unsigned)vlan);
		return CMD_WARNING;
	}
	v = zebra_mcast_vlan_get((uint16_t)vlan);
	if (version == 1 && v->querier) {
		vty_out(vty,
			"%% IGMPv1 querier is not supported; disable querier first\n");
		return CMD_WARNING;
	}
	zebra_mcast_vlan_set_version((uint16_t)vlan, (uint8_t)version);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_querier, mcast_vlan_querier_cmd,
      "ip igmp snooping vlan (1-4094)$vlan querier",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Enable IGMP snooping querier\n")
{
	struct zebra_mcast_vlan *v = zebra_mcast_vlan_get((uint16_t)vlan);

	if (zebra_mcast_vlan_effective_version(v) == 1) {
		vty_out(vty,
			"%% IGMPv1 querier is not supported by Linux bridge\n");
		return CMD_WARNING;
	}
	zebra_mcast_vlan_set_querier((uint16_t)vlan, true);
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_querier, no_mcast_vlan_querier_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan querier",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Disable IGMP snooping querier\n")
{
	zebra_mcast_vlan_set_querier((uint16_t)vlan, false);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_querier_addr, mcast_vlan_querier_addr_cmd,
      "ip igmp snooping vlan (1-4094)$vlan querier address A.B.C.D$addr",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "IGMP snooping querier\n"
      "Querier source address\n"
      "IPv4 address\n")
{
	struct zebra_mcast_vlan *v = zebra_mcast_vlan_get((uint16_t)vlan);

	if (zebra_mcast_vlan_effective_version(v) == 1) {
		vty_out(vty,
			"%% IGMPv1 querier is not supported by Linux bridge\n");
		return CMD_WARNING;
	}
	if (!zebra_mcast_svi_has_addr((uint16_t)vlan, addr)) {
		vty_out(vty,
			"%% Address %s is not configured on interface vlan%u\n",
			inet_ntoa(addr), (unsigned)vlan);
		return CMD_WARNING;
	}
	zebra_mcast_vlan_set_querier_addr((uint16_t)vlan, &addr);
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_querier_addr, no_mcast_vlan_querier_addr_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan querier address",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "IGMP snooping querier\n"
      "Querier source address\n")
{
	zebra_mcast_vlan_clear_querier_addr((uint16_t)vlan);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_mrouter, mcast_vlan_mrouter_cmd,
      "ip igmp snooping vlan (1-4094)$vlan mrouter interface IFNAME$ifname",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Multicast router\n"
      "Interface\n"
      "Interface name\n")
{
	if (!mcast_cli_require_switchport(vty, ifname))
		return CMD_WARNING;
	if (zebra_mcast_mrouter_add((uint16_t)vlan, ifname) < 0) {
		vty_out(vty, "%% Failed to configure mrouter on %s\n", ifname);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_mrouter, no_mcast_vlan_mrouter_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan mrouter interface IFNAME$ifname",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Multicast router\n"
      "Interface\n"
      "Interface name\n")
{
	zebra_mcast_mrouter_del((uint16_t)vlan, ifname);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_join, mcast_vlan_join_cmd,
      "ip igmp snooping vlan (1-4094)$vlan join-group A.B.C.D$group",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Join a multicast group as a host\n"
      "IPv4 multicast group address\n")
{
	if (!zebra_mcast_group_valid(group)) {
		vty_out(vty, "%% Invalid multicast group: %s\n",
			inet_ntoa(group));
		return CMD_WARNING;
	}
	if (!zebra_mcast_svi_ready((uint16_t)vlan)) {
		vty_out(vty,
			"%% join-group requires an IPv4 address on interface vlan%u\n",
			(unsigned)vlan);
		return CMD_WARNING;
	}
	if (zebra_mcast_join_add((uint16_t)vlan, group) < 0) {
		vty_out(vty, "%% Failed to join group %s\n",
			inet_ntoa(group));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_join, no_mcast_vlan_join_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan join-group A.B.C.D$group",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Join a multicast group as a host\n"
      "IPv4 multicast group address\n")
{
	zebra_mcast_join_del((uint16_t)vlan, group);
	return CMD_SUCCESS;
}

DEFPY(mcast_vlan_static, mcast_vlan_static_cmd,
      "ip igmp snooping vlan (1-4094)$vlan static-group A.B.C.D$group [source A.B.C.D$source] interface IFNAME$ifname",
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Static multicast group\n"
      "IPv4 multicast group address\n"
      "Source address\n"
      "IPv4 source address\n"
      "Interface\n"
      "Interface name\n")
{
	struct in_addr *src = source.s_addr ? &source : NULL;

	if (!zebra_mcast_group_valid(group)) {
		vty_out(vty, "%% Invalid multicast group: %s\n",
			inet_ntoa(group));
		return CMD_WARNING;
	}
	if (!mcast_cli_require_switchport(vty, ifname))
		return CMD_WARNING;
	if (zebra_mcast_static_add((uint16_t)vlan, group, src, ifname) < 0) {
		vty_out(vty, "%% Failed to install static group on %s\n",
			ifname);
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(no_mcast_vlan_static, no_mcast_vlan_static_cmd,
      "no ip igmp snooping vlan (1-4094)$vlan static-group A.B.C.D$group [source A.B.C.D$source] interface IFNAME$ifname",
      NO_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Static multicast group\n"
      "IPv4 multicast group address\n"
      "Source address\n"
      "IPv4 source address\n"
      "Interface\n"
      "Interface name\n")
{
	struct in_addr *src = source.s_addr ? &source : NULL;

	zebra_mcast_static_del((uint16_t)vlan, group, src, ifname);
	return CMD_SUCCESS;
}

void zebra_mcast_cli_init(void)
{
	install_element(CONFIG_NODE, &mcast_global_enable_cmd);
	install_element(CONFIG_NODE, &no_mcast_global_enable_cmd);
	install_element(CONFIG_NODE, &mcast_host_join_cmd);
	install_element(CONFIG_NODE, &no_mcast_host_join_cmd);
	install_element(CONFIG_NODE, &mcast_version_cmd);
	install_element(CONFIG_NODE, &mcast_max_member_cmd);
	install_element(CONFIG_NODE, &mcast_query_interval_cmd);

	install_element(CONFIG_NODE, &mcast_vlan_enable_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_enable_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_version_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_querier_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_querier_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_querier_addr_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_querier_addr_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_mrouter_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_mrouter_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_join_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_join_cmd);
	install_element(CONFIG_NODE, &mcast_vlan_static_cmd);
	install_element(CONFIG_NODE, &no_mcast_vlan_static_cmd);
}
