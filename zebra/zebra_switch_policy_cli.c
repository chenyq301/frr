// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane ACL / QoS CLI (Centec-style subset).
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_cli.h"
#include "zebra/zebra_switch_policy.h"
#include "zebra/zebra_switch_policy_cli_clippy.c"

static bool policy_cfg_exists(struct vty *vty, const char *xpath)
{
	if (vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;
	return running_config &&
	       yang_dnode_exists(running_config->dnode, xpath);
}

static void policy_cfg_leaf(struct vty *vty, const char *xpath,
			    const char *value)
{
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, value);
}

DEFPY_YANG(ip_access_list, ip_access_list_cmd,
	   "ip access-list WORD$name seq (1-65535)$seq <permit|deny>$action [src-ip <A.B.C.D/M$src|any$src_any>] [dst-ip <A.B.C.D/M$dst|any$dst_any>] [protocol WORD$proto] [src-port (0-65535)$sport] [dst-port (0-65535)$dport]",
	   "IP configuration\n"
	   "IP access list\n"
	   "ACL name\n"
	   "Sequence number\n"
	   "Sequence number\n"
	   "Permit matching packets\n"
	   "Deny matching packets\n"
	   "Action\n"
	   "Source IPv4 prefix\n"
	   "Source prefix\n"
	   "Any source address\n"
	   "Destination IPv4 prefix\n"
	   "Destination prefix\n"
	   "Any destination address\n"
	   "IP protocol (tcp/udp/icmp/number)\n"
	   "Protocol\n"
	   "Source L4 port\n"
	   "Source port\n"
	   "Destination L4 port\n"
	   "Destination port\n")
{
	char acl[XPATH_MAXLEN];
	char entry[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char value_sport[16];
	char value_dport[16];

	snprintf(acl, sizeof(acl),
		 "/frr-zebra:zebra/switch/acl/ip[name='%s']", name);
	if (!policy_cfg_exists(vty, acl))
		nb_cli_enqueue_change(vty, acl, NB_OP_CREATE, NULL);

	snprintf(entry, sizeof(entry), "%s/entry[seq='%u']", acl, seq);
	nb_cli_enqueue_change(vty, entry, NB_OP_CREATE, NULL);

	snprintf(leaf, sizeof(leaf), "%s/action", entry);
	policy_cfg_leaf(vty, leaf, action);

	if (src_str || src_any) {
		snprintf(leaf, sizeof(leaf), "%s/src-ip", entry);
		policy_cfg_leaf(vty, leaf, src_any ? "any" : src_str);
	}
	if (dst_str || dst_any) {
		snprintf(leaf, sizeof(leaf), "%s/dst-ip", entry);
		policy_cfg_leaf(vty, leaf, dst_any ? "any" : dst_str);
	}
	if (proto) {
		snprintf(leaf, sizeof(leaf), "%s/protocol", entry);
		policy_cfg_leaf(vty, leaf, proto);
	}
	if (sport) {
		snprintf(value_sport, sizeof(value_sport), "%u",
			 (unsigned)sport);
		snprintf(leaf, sizeof(leaf), "%s/src-port", entry);
		policy_cfg_leaf(vty, leaf, value_sport);
	}
	if (dport) {
		snprintf(value_dport, sizeof(value_dport), "%u",
			 (unsigned)dport);
		snprintf(leaf, sizeof(leaf), "%s/dst-port", entry);
		policy_cfg_leaf(vty, leaf, value_dport);
	}

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_ip_access_list, no_ip_access_list_cmd,
	   "no ip access-list WORD$name",
	   NO_STR
	   "IP configuration\n"
	   "IP access list\n"
	   "ACL name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/ip[name='%s']", name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_ip_access_list_seq, no_ip_access_list_seq_cmd,
	   "no ip access-list WORD$name seq (1-65535)$seq",
	   NO_STR
	   "IP configuration\n"
	   "IP access list\n"
	   "ACL name\n"
	   "Sequence number\n"
	   "Sequence number\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/ip[name='%s']/entry[seq='%u']",
		 name, seq);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switch_mac_acl, switch_mac_acl_cmd,
	   "switch mac access-list WORD$name seq (1-65535)$seq <permit|deny>$action [src-mac X:X:X:X:X:X$smac] [dst-mac X:X:X:X:X:X$dmac] [vlan (1-4094)$vlan] [ether-type (1536-65535)$etype]",
	   "Switch configuration\n"
	   "MAC access list\n"
	   "ACL name\n"
	   "Sequence number\n"
	   "Sequence number\n"
	   "Permit matching packets\n"
	   "Deny matching packets\n"
	   "Action\n"
	   "Source MAC address\n"
	   "Source MAC\n"
	   "Destination MAC address\n"
	   "Destination MAC\n"
	   "VLAN ID\n"
	   "VLAN ID\n"
	   "EtherType\n"
	   "EtherType\n")
{
	char acl[XPATH_MAXLEN];
	char entry[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char value_vlan[16];
	char value_etype[16];

	snprintf(acl, sizeof(acl),
		 "/frr-zebra:zebra/switch/acl/mac[name='%s']", name);
	if (!policy_cfg_exists(vty, acl))
		nb_cli_enqueue_change(vty, acl, NB_OP_CREATE, NULL);

	snprintf(entry, sizeof(entry), "%s/entry[seq='%u']", acl, seq);
	nb_cli_enqueue_change(vty, entry, NB_OP_CREATE, NULL);

	snprintf(leaf, sizeof(leaf), "%s/action", entry);
	policy_cfg_leaf(vty, leaf, action);
	if (smac_str) {
		snprintf(leaf, sizeof(leaf), "%s/src-mac", entry);
		policy_cfg_leaf(vty, leaf, smac_str);
	}
	if (dmac_str) {
		snprintf(leaf, sizeof(leaf), "%s/dst-mac", entry);
		policy_cfg_leaf(vty, leaf, dmac_str);
	}
	if (vlan) {
		snprintf(value_vlan, sizeof(value_vlan), "%u",
			 (unsigned)vlan);
		snprintf(leaf, sizeof(leaf), "%s/vlan", entry);
		policy_cfg_leaf(vty, leaf, value_vlan);
	}
	if (etype) {
		snprintf(value_etype, sizeof(value_etype), "%u",
			 (unsigned)etype);
		snprintf(leaf, sizeof(leaf), "%s/ether-type", entry);
		policy_cfg_leaf(vty, leaf, value_etype);
	}
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switch_mac_acl, no_switch_mac_acl_cmd,
	   "no switch mac access-list WORD$name",
	   NO_STR
	   "Switch configuration\n"
	   "MAC access list\n"
	   "ACL name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/mac[name='%s']", name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switch_mac_acl_seq, no_switch_mac_acl_seq_cmd,
	   "no switch mac access-list WORD$name seq (1-65535)$seq",
	   NO_STR
	   "Switch configuration\n"
	   "MAC access list\n"
	   "ACL name\n"
	   "Sequence number\n"
	   "Sequence number\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/mac[name='%s']/entry[seq='%u']",
		 name, seq);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(class_map, class_map_cmd,
	   "class-map WORD$name access-list WORD$acl",
	   "Class map\n"
	   "Class map name\n"
	   "Match access list\n"
	   "ACL name\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/class-map[name='%s']", name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/access-list", xpath);
	policy_cfg_leaf(vty, leaf, acl);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_class_map, no_class_map_cmd,
	   "no class-map WORD$name",
	   NO_STR
	   "Class map\n"
	   "Class map name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/class-map[name='%s']", name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(policy_map, policy_map_cmd,
	   "policy-map WORD$name class WORD$cmap",
	   "Policy map\n"
	   "Policy map name\n"
	   "Class map\n"
	   "Class map name\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/policy-map[name='%s']", name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/class-map", xpath);
	policy_cfg_leaf(vty, leaf, cmap);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_policy_map, no_policy_map_cmd,
	   "no policy-map WORD$name",
	   NO_STR
	   "Policy map\n"
	   "Policy map name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/policy-map[name='%s']", name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

/* interface service-policy */
DEFPY_YANG(service_policy_input, service_policy_input_cmd,
	   "service-policy input WORD$pmap",
	   "Service policy\n"
	   "Ingress direction\n"
	   "Policy map name\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/service-policy/input",
			      NB_OP_MODIFY, pmap);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_service_policy_input, no_service_policy_input_cmd,
	   "no service-policy input",
	   NO_STR
	   "Service policy\n"
	   "Ingress direction\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/service-policy/input",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(service_policy_output, service_policy_output_cmd,
	   "service-policy output WORD$pmap",
	   "Service policy\n"
	   "Egress direction\n"
	   "Policy map name\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/service-policy/output",
			      NB_OP_MODIFY, pmap);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_service_policy_output, no_service_policy_output_cmd,
	   "no service-policy output",
	   NO_STR
	   "Service policy\n"
	   "Egress direction\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/service-policy/output",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

/* QoS */
DEFPY_YANG(qos_enable, qos_enable_cmd,
	   "[no] qos enable",
	   NO_STR
	   "QoS configuration\n"
	   "Enable QoS\n")
{
	nb_cli_enqueue_change(vty, "/frr-zebra:zebra/switch/qos/enabled",
			      NB_OP_MODIFY, no ? "false" : "true");
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(qos_policer_profile, qos_policer_profile_cmd,
	   "qos policer-profile WORD$name cir (0-100000000)$cir cbs (126-128000)$cbs [eir (0-100000000)$eir] [ebs (126-128000)$ebs]",
	   "QoS configuration\n"
	   "Policer profile\n"
	   "Profile name\n"
	   "Committed information rate (kbps)\n"
	   "CIR\n"
	   "Committed burst size (bytes)\n"
	   "CBS\n"
	   "Excess information rate (kbps)\n"
	   "EIR\n"
	   "Excess burst size (bytes)\n"
	   "EBS\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char v_cir[16], v_cbs[16], v_eir[16], v_ebs[16];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/policer-profile[name='%s']",
		 name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/cir", xpath);
	snprintf(v_cir, sizeof(v_cir), "%u", (unsigned)cir);
	policy_cfg_leaf(vty, leaf, v_cir);
	snprintf(leaf, sizeof(leaf), "%s/cbs", xpath);
	snprintf(v_cbs, sizeof(v_cbs), "%u", (unsigned)cbs);
	policy_cfg_leaf(vty, leaf, v_cbs);
	if (eir) {
		snprintf(leaf, sizeof(leaf), "%s/eir", xpath);
		snprintf(v_eir, sizeof(v_eir), "%u", (unsigned)eir);
		policy_cfg_leaf(vty, leaf, v_eir);
	}
	if (ebs) {
		snprintf(leaf, sizeof(leaf), "%s/ebs", xpath);
		snprintf(v_ebs, sizeof(v_ebs), "%u", (unsigned)ebs);
		policy_cfg_leaf(vty, leaf, v_ebs);
	}
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_qos_policer_profile, no_qos_policer_profile_cmd,
	   "no qos policer-profile WORD$name",
	   NO_STR
	   "QoS configuration\n"
	   "Policer profile\n"
	   "Profile name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/policer-profile[name='%s']",
		 name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(qos_shape_profile, qos_shape_profile_cmd,
	   "qos port-shape-profile WORD$name pir (0-100000000)$pir",
	   "QoS configuration\n"
	   "Port shape profile\n"
	   "Profile name\n"
	   "Peak information rate (kbps)\n"
	   "PIR\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char v[16];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/port-shape-profile[name='%s']",
		 name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/pir", xpath);
	snprintf(v, sizeof(v), "%u", (unsigned)pir);
	policy_cfg_leaf(vty, leaf, v);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_qos_shape_profile, no_qos_shape_profile_cmd,
	   "no qos port-shape-profile WORD$name",
	   NO_STR
	   "QoS configuration\n"
	   "Port shape profile\n"
	   "Profile name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/port-shape-profile[name='%s']",
		 name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

/* interface QoS */
DEFPY_YANG(if_qos_trust, if_qos_trust_cmd,
	   "qos trust <port|cos|dscp>$trust",
	   "QoS configuration\n"
	   "Trust mode\n"
	   "Trust port priority\n"
	   "Trust CoS\n"
	   "Trust DSCP\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/qos/trust");
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, trust);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_trust, no_if_qos_trust_cmd,
	   "no qos trust",
	   NO_STR
	   "QoS configuration\n"
	   "Trust mode\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/qos/trust",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_set_cos, if_qos_set_cos_cmd,
	   "qos set-cos (0-7)$cos",
	   "QoS configuration\n"
	   "Set port default CoS\n"
	   "CoS value\n")
{
	char v[8];

	snprintf(v, sizeof(v), "%u", (unsigned)cos);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/qos/set-cos",
			      NB_OP_MODIFY, v);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_set_cos, no_if_qos_set_cos_cmd,
	   "no qos set-cos",
	   NO_STR
	   "QoS configuration\n"
	   "Set port default CoS\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/qos/set-cos",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_shape, if_qos_shape_cmd,
	   "qos port-shape-profile WORD$name",
	   "QoS configuration\n"
	   "Port shape profile\n"
	   "Profile name\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/qos/port-shape-profile",
			      NB_OP_MODIFY, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_shape, no_if_qos_shape_cmd,
	   "no qos port-shape-profile",
	   NO_STR
	   "QoS configuration\n"
	   "Port shape profile\n")
{
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/qos/port-shape-profile",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_policer, if_qos_policer_cmd,
	   "qos port-policer <input|output>$dir WORD$name",
	   "QoS configuration\n"
	   "Port policer\n"
	   "Ingress direction\n"
	   "Egress direction\n"
	   "Policer profile name\n")
{
	const char *leaf = !strcmp(dir, "input") ? "./frr-zebra:zebra/qos/port-policer-input"
						 : "./frr-zebra:zebra/qos/port-policer-output";

	nb_cli_enqueue_change(vty, leaf, NB_OP_MODIFY, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_policer, no_if_qos_policer_cmd,
	   "no qos port-policer <input|output>$dir",
	   NO_STR
	   "QoS configuration\n"
	   "Port policer\n"
	   "Ingress direction\n"
	   "Egress direction\n")
{
	const char *leaf = !strcmp(dir, "input") ? "./frr-zebra:zebra/qos/port-policer-input"
						 : "./frr-zebra:zebra/qos/port-policer-output";

	nb_cli_enqueue_change(vty, leaf, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}


DEFPY_YANG(qos_domain_cos, qos_domain_cos_cmd,
	   "qos domain (0-6)$id cos (0-7)$cos tc (0-7)$tc color <green|yellow|red>$color",
	   "QoS configuration\n"
	   "QoS domain\n"
	   "Domain ID\n"
	   "CoS value\n"
	   "CoS\n"
	   "Traffic class\n"
	   "TC value\n"
	   "Color\n"
	   "Green\n"
	   "Yellow\n"
	   "Red\n")
{
	char domain[XPATH_MAXLEN];
	char cmap[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char v[8];

	snprintf(domain, sizeof(domain),
		 "/frr-zebra:zebra/switch/qos/domains/domain[id='%u']", id);
	if (!policy_cfg_exists(vty, domain))
		nb_cli_enqueue_change(vty, domain, NB_OP_CREATE, NULL);
	snprintf(cmap, sizeof(cmap), "%s/cos-map[cos='%u']", domain, cos);
	if (!policy_cfg_exists(vty, cmap))
		nb_cli_enqueue_change(vty, cmap, NB_OP_CREATE, NULL);
	snprintf(v, sizeof(v), "%u", (unsigned)tc);
	snprintf(leaf, sizeof(leaf), "%s/tc", cmap);
	policy_cfg_leaf(vty, leaf, v);
	snprintf(leaf, sizeof(leaf), "%s/color", cmap);
	policy_cfg_leaf(vty, leaf, color);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_qos_domain_cos, no_qos_domain_cos_cmd,
	   "no qos domain (0-6)$id cos (0-7)$cos",
	   NO_STR
	   "QoS configuration\n"
	   "QoS domain\n"
	   "Domain ID\n"
	   "CoS value\n"
	   "CoS\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/domains/domain[id='%u']/cos-map[cos='%u']",
		 id, cos);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}


DEFPY_YANG(no_qos_domain, no_qos_domain_cmd,
	   "no qos domain (0-6)$id",
	   NO_STR
	   "QoS configuration\n"
	   "QoS domain\n"
	   "Domain ID\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/domains/domain[id='%u']", id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(qos_scheduler_profile, qos_scheduler_profile_cmd,
	   "qos scheduler-profile WORD$name mode <sp|dwrr>$mode [weight (1-100)$weight] [pir (0-100000000)$pir]",
	   "QoS configuration\n"
	   "Scheduler profile\n"
	   "Profile name\n"
	   "Scheduling mode\n"
	   "Strict priority\n"
	   "Deficit weighted round robin\n"
	   "Mode\n"
	   "DWRR weight\n"
	   "Weight\n"
	   "Peak information rate\n"
	   "PIR (kbps)\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char v_weight[16], v_pir[16];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/scheduler-profile[name='%s']",
		 name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/mode", xpath);
	policy_cfg_leaf(vty, leaf, mode);
	if (weight) {
		snprintf(leaf, sizeof(leaf), "%s/weight", xpath);
		snprintf(v_weight, sizeof(v_weight), "%u",
			 (unsigned)weight);
		policy_cfg_leaf(vty, leaf, v_weight);
	}
	if (pir) {
		snprintf(leaf, sizeof(leaf), "%s/pir", xpath);
		snprintf(v_pir, sizeof(v_pir), "%u", (unsigned)pir);
		policy_cfg_leaf(vty, leaf, v_pir);
	}
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_qos_scheduler_profile, no_qos_scheduler_profile_cmd,
	   "no qos scheduler-profile WORD$name",
	   NO_STR
	   "QoS configuration\n"
	   "Scheduler profile\n"
	   "Profile name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/scheduler-profile[name='%s']",
		 name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(qos_drop_profile, qos_drop_profile_cmd,
	   "qos drop-profile WORD$name <green|yellow|red>$color maximum (12-30000)$max probability (0-100)$prob",
	   "QoS configuration\n"
	   "Drop profile\n"
	   "Profile name\n"
	   "Green threshold\n"
	   "Yellow threshold\n"
	   "Red threshold\n"
	   "Color\n"
	   "Maximum threshold\n"
	   "Threshold\n"
	   "Drop probability\n"
	   "Probability\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];
	char v_max[16], v_prob[16];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/drop-profile[name='%s']", name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/%s/maximum", xpath, color);
	snprintf(v_max, sizeof(v_max), "%u", (unsigned)max);
	policy_cfg_leaf(vty, leaf, v_max);
	snprintf(leaf, sizeof(leaf), "%s/%s/probability", xpath, color);
	snprintf(v_prob, sizeof(v_prob), "%u", (unsigned)prob);
	policy_cfg_leaf(vty, leaf, v_prob);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_qos_drop_profile, no_qos_drop_profile_cmd,
	   "no qos drop-profile WORD$name",
	   NO_STR
	   "QoS configuration\n"
	   "Drop profile\n"
	   "Profile name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/qos/drop-profile[name='%s']", name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_domain, if_qos_domain_cmd,
	   "qos domain (0-6)$id",
	   "QoS configuration\n"
	   "QoS domain\n"
	   "Domain ID\n")
{
	char v[8];

	snprintf(v, sizeof(v), "%u", (unsigned)id);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/qos/domain",
			      NB_OP_MODIFY, v);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_domain, no_if_qos_domain_cmd,
	   "no qos domain",
	   NO_STR
	   "QoS configuration\n"
	   "QoS domain\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/qos/domain",
			      NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_queue_drop, if_qos_queue_drop_cmd,
	   "qos queue (0-7)$q drop-profile WORD$name",
	   "QoS configuration\n"
	   "Queue configuration\n"
	   "Queue ID\n"
	   "Drop profile\n"
	   "Profile name\n")
{
	char queue[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(queue, sizeof(queue),
		 "./frr-zebra:zebra/qos/queue[queue-id='%u']", q);
	if (!policy_cfg_exists(vty, queue))
		nb_cli_enqueue_change(vty, queue, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/drop-profile", queue);
	policy_cfg_leaf(vty, leaf, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_queue_sched, if_qos_queue_sched_cmd,
	   "qos queue (0-7)$q scheduler-profile WORD$name",
	   "QoS configuration\n"
	   "Queue configuration\n"
	   "Queue ID\n"
	   "Scheduler profile\n"
	   "Profile name\n")
{
	char queue[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(queue, sizeof(queue),
		 "./frr-zebra:zebra/qos/queue[queue-id='%u']", q);
	if (!policy_cfg_exists(vty, queue))
		nb_cli_enqueue_change(vty, queue, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/scheduler-profile", queue);
	policy_cfg_leaf(vty, leaf, name);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(if_qos_queue_red, if_qos_queue_red_cmd,
	   "qos queue (0-7)$q random-detect enable",
	   "QoS configuration\n"
	   "Queue configuration\n"
	   "Queue ID\n"
	   "Random detect\n"
	   "Enable\n")
{
	char queue[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(queue, sizeof(queue),
		 "./frr-zebra:zebra/qos/queue[queue-id='%u']", q);
	if (!policy_cfg_exists(vty, queue))
		nb_cli_enqueue_change(vty, queue, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/random-detect", queue);
	policy_cfg_leaf(vty, leaf, "true");
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_if_qos_queue, no_if_qos_queue_cmd,
	   "no qos queue (0-7)$q",
	   NO_STR
	   "QoS configuration\n"
	   "Queue configuration\n"
	   "Queue ID\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/qos/queue[queue-id='%u']", q);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(policy_map_policer, policy_map_policer_cmd,
	   "policy-map WORD$name class WORD$cmap policer WORD$policer",
	   "Policy map\n"
	   "Policy map name\n"
	   "Class map\n"
	   "Class map name\n"
	   "Policer profile\n"
	   "Policer name\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/policy-map[name='%s']", name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/class-map", xpath);
	policy_cfg_leaf(vty, leaf, cmap);
	snprintf(leaf, sizeof(leaf), "%s/policer", xpath);
	policy_cfg_leaf(vty, leaf, policer);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(policy_map_redirect, policy_map_redirect_cmd,
	   "policy-map WORD$name class WORD$cmap redirect IFNAME$redirect",
	   "Policy map\n"
	   "Policy map name\n"
	   "Class map\n"
	   "Class map name\n"
	   "Redirect action\n"
	   "Redirect interface\n")
{
	char xpath[XPATH_MAXLEN];
	char leaf[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/policy-map[name='%s']", name);
	if (!policy_cfg_exists(vty, xpath))
		nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	snprintf(leaf, sizeof(leaf), "%s/class-map", xpath);
	policy_cfg_leaf(vty, leaf, cmap);
	snprintf(leaf, sizeof(leaf), "%s/redirect", xpath);
	policy_cfg_leaf(vty, leaf, redirect);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_policy_map_action, no_policy_map_action_cmd,
	   "no policy-map WORD$name <policer|redirect>$action",
	   NO_STR
	   "Policy map\n"
	   "Policy map name\n"
	   "Action\n"
	   "Policer action\n"
	   "Redirect action\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/acl/policy-map[name='%s']/%s", name,
		 action);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

/* -------------------------------------------------------------------------
 * Configuration write
 * ------------------------------------------------------------------------- */

struct policy_show_ctx {
	struct vty *vty;
	enum zebra_policy_acl_type type;
	const char *name;
};

static int policy_show_ace(const struct lyd_node *dnode, void *arg)
{
	struct policy_show_ctx *ctx = arg;
	const char *action = yang_dnode_get_enum(dnode, "action") ==
					     ZEBRA_POLICY_ACTION_PERMIT
				     ? "permit"
				     : "deny";
	uint16_t seq = yang_dnode_get_uint16(dnode, "seq");

	if (ctx->type == ZEBRA_POLICY_ACL_IP) {
		vty_out(ctx->vty, "ip access-list %s seq %u %s", ctx->name,
			seq, action);
		if (yang_dnode_exists(dnode, "src-ip"))
			vty_out(ctx->vty, " src-ip %s",
				yang_dnode_get_string(dnode, "src-ip"));
		if (yang_dnode_exists(dnode, "dst-ip"))
			vty_out(ctx->vty, " dst-ip %s",
				yang_dnode_get_string(dnode, "dst-ip"));
		if (yang_dnode_exists(dnode, "protocol"))
			vty_out(ctx->vty, " protocol %s",
				yang_dnode_get_string(dnode, "protocol"));
		if (yang_dnode_exists(dnode, "src-port"))
			vty_out(ctx->vty, " src-port %u",
				yang_dnode_get_uint16(dnode, "src-port"));
		if (yang_dnode_exists(dnode, "dst-port"))
			vty_out(ctx->vty, " dst-port %u",
				yang_dnode_get_uint16(dnode, "dst-port"));
		vty_out(ctx->vty, "\n");
	} else {
		vty_out(ctx->vty, "switch mac access-list %s seq %u %s",
			ctx->name, seq, action);
		if (yang_dnode_exists(dnode, "src-mac"))
			vty_out(ctx->vty, " src-mac %s",
				yang_dnode_get_string(dnode, "src-mac"));
		if (yang_dnode_exists(dnode, "dst-mac"))
			vty_out(ctx->vty, " dst-mac %s",
				yang_dnode_get_string(dnode, "dst-mac"));
		if (yang_dnode_exists(dnode, "vlan"))
			vty_out(ctx->vty, " vlan %u",
				yang_dnode_get_uint16(dnode, "vlan"));
		if (yang_dnode_exists(dnode, "ether-type"))
			vty_out(ctx->vty, " ether-type %u",
				yang_dnode_get_uint16(dnode, "ether-type"));
		vty_out(ctx->vty, "\n");
	}
	return YANG_ITER_CONTINUE;
}

void zebra_policy_cli_show_acl_ip(struct vty *vty,
				  const struct lyd_node *dnode,
				  bool show_defaults)
{
	struct policy_show_ctx ctx = {
		.vty = vty,
		.type = ZEBRA_POLICY_ACL_IP,
		.name = yang_dnode_get_string(dnode, "name"),
	};
	(void)show_defaults;
	yang_dnode_iterate(policy_show_ace, &ctx, dnode, "entry");
}

void zebra_policy_cli_show_acl_mac(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults)
{
	struct policy_show_ctx ctx = {
		.vty = vty,
		.type = ZEBRA_POLICY_ACL_MAC,
		.name = yang_dnode_get_string(dnode, "name"),
	};
	(void)show_defaults;
	yang_dnode_iterate(policy_show_ace, &ctx, dnode, "entry");
}

void zebra_policy_cli_show_class_map(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, "class-map %s access-list %s\n",
		yang_dnode_get_string(dnode, "name"),
		yang_dnode_get_string(dnode, "access-list"));
}

void zebra_policy_cli_show_policy_map(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, "policy-map %s class %s",
		yang_dnode_get_string(dnode, "name"),
		yang_dnode_get_string(dnode, "class-map"));
	if (yang_dnode_exists(dnode, "policer"))
		vty_out(vty, " policer %s",
			yang_dnode_get_string(dnode, "policer"));
	if (yang_dnode_exists(dnode, "redirect"))
		vty_out(vty, " redirect %s",
			yang_dnode_get_string(dnode, "redirect"));
	vty_out(vty, "\n");
}

void zebra_policy_cli_show_policer(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, "qos policer-profile %s cir %u cbs %u",
		yang_dnode_get_string(dnode, "name"),
		yang_dnode_exists(dnode, "cir") ? yang_dnode_get_uint32(dnode, "cir") : 0,
		yang_dnode_exists(dnode, "cbs") ? yang_dnode_get_uint32(dnode, "cbs") : 0);
	if (yang_dnode_exists(dnode, "eir"))
		vty_out(vty, " eir %u", yang_dnode_get_uint32(dnode, "eir"));
	if (yang_dnode_exists(dnode, "ebs"))
		vty_out(vty, " ebs %u", yang_dnode_get_uint32(dnode, "ebs"));
	vty_out(vty, "\n");
}

void zebra_policy_cli_show_shape(struct vty *vty,
				 const struct lyd_node *dnode, bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, "qos port-shape-profile %s pir %u\n",
		yang_dnode_get_string(dnode, "name"),
		yang_dnode_exists(dnode, "pir") ? yang_dnode_get_uint32(dnode, "pir") : 0);
}

void zebra_policy_cli_show_qos_global(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	(void)show_defaults;
	if (yang_dnode_get_bool(dnode, NULL))
		vty_out(vty, "qos enable\n");
	else
		vty_out(vty, "no qos enable\n");
}

void zebra_policy_cli_show_qos_if(struct vty *vty,
				  const struct lyd_node *dnode,
				  bool show_defaults)
{
	(void)show_defaults;
	if (yang_dnode_exists(dnode, "qos/trust"))
		vty_out(vty, " qos trust %s\n",
			yang_dnode_get_string(dnode, "qos/trust"));
	if (yang_dnode_exists(dnode, "qos/set-cos"))
		vty_out(vty, " qos set-cos %u\n",
			yang_dnode_get_uint8(dnode, "qos/set-cos"));
	if (yang_dnode_exists(dnode, "qos/port-shape-profile"))
		vty_out(vty, " qos port-shape-profile %s\n",
			yang_dnode_get_string(dnode,
					      "qos/port-shape-profile"));
	if (yang_dnode_exists(dnode, "qos/port-policer-input"))
		vty_out(vty, " qos port-policer input %s\n",
			yang_dnode_get_string(dnode,
					      "qos/port-policer-input"));
	if (yang_dnode_exists(dnode, "qos/port-policer-output"))
		vty_out(vty, " qos port-policer output %s\n",
			yang_dnode_get_string(dnode,
					      "qos/port-policer-output"));
}

void zebra_policy_cli_show_service_policy(struct vty *vty,
					  const struct lyd_node *dnode,
					  bool show_defaults)
{
	(void)show_defaults;
	if (yang_dnode_exists(dnode, "service-policy/input"))
		vty_out(vty, " service-policy input %s\n",
			yang_dnode_get_string(dnode, "service-policy/input"));
	if (yang_dnode_exists(dnode, "service-policy/output"))
		vty_out(vty, " service-policy output %s\n",
			yang_dnode_get_string(dnode, "service-policy/output"));
}

void zebra_policy_cli_show_service_input(struct vty *vty,
					 const struct lyd_node *dnode,
					 bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " service-policy input %s\n",
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_service_output(struct vty *vty,
					  const struct lyd_node *dnode,
					  bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " service-policy output %s\n",
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_qos_trust(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos trust %s\n", yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_qos_set_cos(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos set-cos %u\n",
		yang_dnode_get_uint8(dnode, NULL));
}

void zebra_policy_cli_show_qos_shape(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos port-shape-profile %s\n",
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_qos_policer_in(struct vty *vty,
					  const struct lyd_node *dnode,
					  bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos port-policer input %s\n",
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_qos_policer_out(struct vty *vty,
					   const struct lyd_node *dnode,
					   bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos port-policer output %s\n",
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_domain(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults)
{
	uint8_t id = yang_dnode_get_uint8(dnode, "id");

	(void)show_defaults;
	struct lyd_node *child;
	LY_LIST_FOR (lyd_child(dnode), child) {
		if (!strcmp(child->schema->name, "cos-map"))
			vty_out(vty, "qos domain %u cos %u tc %u color %s\n",
				id, yang_dnode_get_uint8(child, "cos"),
				yang_dnode_get_uint8(child, "tc"),
				yang_dnode_get_string(child, "color"));
	}
}

void zebra_policy_cli_show_scheduler(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, "qos scheduler-profile %s mode %s",
		yang_dnode_get_string(dnode, "name"),
		yang_dnode_exists(dnode, "mode")
			? (yang_dnode_get_enum(dnode, "mode") ? "dwrr" : "sp")
			: "sp");
	if (yang_dnode_exists(dnode, "weight"))
		vty_out(vty, " weight %u",
			yang_dnode_get_uint8(dnode, "weight"));
	if (yang_dnode_exists(dnode, "pir"))
		vty_out(vty, " pir %u",
			yang_dnode_get_uint32(dnode, "pir"));
	vty_out(vty, "\n");
}

void zebra_policy_cli_show_drop(struct vty *vty, const struct lyd_node *dnode,
				bool show_defaults)
{
	const char *name = yang_dnode_get_string(dnode, "name");
	const char *colors[] = {"green", "yellow", "red"};

	(void)show_defaults;
	for (int i = 0; i < 3; i++) {
		char path[64];
		char prob[64];
		snprintf(path, sizeof(path), "%s/maximum", colors[i]);
		snprintf(prob, sizeof(prob), "%s/probability", colors[i]);
		if (yang_dnode_exists(dnode, path))
			vty_out(vty,
				"qos drop-profile %s %s maximum %u probability %u\n",
				name, colors[i],
				yang_dnode_get_uint16(dnode, path),
				yang_dnode_get_uint8(dnode, prob));
	}
}

void zebra_policy_cli_show_qos_domain(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	(void)dnode;
	(void)vty;
	(void)show_defaults;
}

void zebra_policy_cli_show_qos_queue(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)dnode;
	(void)vty;
	(void)show_defaults;
}

void zebra_policy_cli_show_if_domain(struct vty *vty,
				     const struct lyd_node *dnode,
				     bool show_defaults)
{
	(void)show_defaults;
	vty_out(vty, " qos domain %u\n", yang_dnode_get_uint8(dnode, NULL));
}

void zebra_policy_cli_show_if_queue_drop(struct vty *vty,
					 const struct lyd_node *dnode,
					 bool show_defaults)
{
	const struct lyd_node *queue = yang_dnode_get_parent(dnode, "queue");
	(void)show_defaults;
	vty_out(vty, " qos queue %u drop-profile %s\n",
		queue ? yang_dnode_get_uint8(queue, "queue-id") : 0,
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_if_queue_sched(struct vty *vty,
					  const struct lyd_node *dnode,
					  bool show_defaults)
{
	const struct lyd_node *queue = yang_dnode_get_parent(dnode, "queue");
	(void)show_defaults;
	vty_out(vty, " qos queue %u scheduler-profile %s\n",
		queue ? yang_dnode_get_uint8(queue, "queue-id") : 0,
		yang_dnode_get_string(dnode, NULL));
}

void zebra_policy_cli_show_if_queue_red(struct vty *vty,
					const struct lyd_node *dnode,
					bool show_defaults)
{
	const struct lyd_node *queue = yang_dnode_get_parent(dnode, "queue");
	(void)show_defaults;
	if (yang_dnode_get_bool(dnode, NULL))
		vty_out(vty, " qos queue %u random-detect enable\n",
			queue ? yang_dnode_get_uint8(queue, "queue-id") : 0);
}

void zebra_policy_cli_init(void)
{
	install_element(CONFIG_NODE, &ip_access_list_cmd);
	install_element(CONFIG_NODE, &no_ip_access_list_cmd);
	install_element(CONFIG_NODE, &no_ip_access_list_seq_cmd);
	install_element(CONFIG_NODE, &switch_mac_acl_cmd);
	install_element(CONFIG_NODE, &no_switch_mac_acl_cmd);
	install_element(CONFIG_NODE, &no_switch_mac_acl_seq_cmd);
	install_element(CONFIG_NODE, &class_map_cmd);
	install_element(CONFIG_NODE, &no_class_map_cmd);
	install_element(CONFIG_NODE, &policy_map_cmd);
	install_element(CONFIG_NODE, &no_policy_map_cmd);
	install_element(CONFIG_NODE, &qos_enable_cmd);
	install_element(CONFIG_NODE, &qos_policer_profile_cmd);
	install_element(CONFIG_NODE, &no_qos_policer_profile_cmd);
	install_element(CONFIG_NODE, &qos_shape_profile_cmd);
	install_element(CONFIG_NODE, &qos_domain_cos_cmd);
	install_element(CONFIG_NODE, &no_qos_domain_cmd);
	install_element(CONFIG_NODE, &no_qos_domain_cos_cmd);
	install_element(CONFIG_NODE, &qos_scheduler_profile_cmd);
	install_element(CONFIG_NODE, &no_qos_scheduler_profile_cmd);
	install_element(CONFIG_NODE, &qos_drop_profile_cmd);
	install_element(CONFIG_NODE, &no_qos_drop_profile_cmd);
	install_element(CONFIG_NODE, &policy_map_policer_cmd);
	install_element(CONFIG_NODE, &policy_map_redirect_cmd);
	install_element(CONFIG_NODE, &no_policy_map_action_cmd);
	install_element(CONFIG_NODE, &no_qos_shape_profile_cmd);

	install_element(INTERFACE_NODE, &service_policy_input_cmd);
	install_element(INTERFACE_NODE, &no_service_policy_input_cmd);
	install_element(INTERFACE_NODE, &service_policy_output_cmd);
	install_element(INTERFACE_NODE, &no_service_policy_output_cmd);
	install_element(INTERFACE_NODE, &if_qos_trust_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_trust_cmd);
	install_element(INTERFACE_NODE, &if_qos_set_cos_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_set_cos_cmd);
	install_element(INTERFACE_NODE, &if_qos_shape_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_shape_cmd);
	install_element(INTERFACE_NODE, &if_qos_domain_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_domain_cmd);
	install_element(INTERFACE_NODE, &if_qos_queue_drop_cmd);
	install_element(INTERFACE_NODE, &if_qos_queue_sched_cmd);
	install_element(INTERFACE_NODE, &if_qos_queue_red_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_queue_cmd);
	install_element(INTERFACE_NODE, &if_qos_policer_cmd);
	install_element(INTERFACE_NODE, &no_if_qos_policer_cmd);
}
