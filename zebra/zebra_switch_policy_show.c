// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane ACL / QoS show commands.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "vty.h"

#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_policy.h"
#include "zebra/zebra_switch_policy_show_clippy.c"

static void policy_show_acl_entries(struct vty *vty,
				    struct zebra_policy_acl *acl)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		struct zebra_policy_ace *ace = &acl->ace[i];

		if (!ace->used)
			continue;
		if (acl->type == ZEBRA_POLICY_ACL_IP) {
			vty_out(vty,
				"  seq %-6u %-6s proto %-6s src %-20s dst %-20s",
				ace->seq,
				ace->action == ZEBRA_POLICY_ACTION_PERMIT
					? "permit"
					: "deny",
				ace->protocol[0] ? ace->protocol : "ip",
				ace->src[0] ? ace->src : "any",
				ace->dst[0] ? ace->dst : "any");
			if (ace->src_port)
				vty_out(vty, " sport %u", ace->src_port);
			if (ace->dst_port)
				vty_out(vty, " dport %u", ace->dst_port);
			vty_out(vty, "\n");
		} else {
			vty_out(vty, "  seq %-6u %-6s src-mac %-20s dst-mac %-20s",
				ace->seq,
				ace->action == ZEBRA_POLICY_ACTION_PERMIT
					? "permit"
					: "deny",
				ace->src_mac[0] ? ace->src_mac : "any",
				ace->dst_mac[0] ? ace->dst_mac : "any");
			if (ace->vlan)
				vty_out(vty, " vlan %u", ace->vlan);
			if (ace->ether_type)
				vty_out(vty, " ether-type 0x%04x",
					ace->ether_type);
			vty_out(vty, "\n");
		}
	}
}

DEFPY(show_switch_ip_acl, show_switch_ip_acl_cmd,
      "show switch ip access-list [WORD$name]",
      SHOW_STR
      "Switch configuration\n"
      "IPv4 access list\n"
      "Access list\n"
      "ACL name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++) {
		struct zebra_policy_acl *acl = &zebra_policy_acls[i];

		if (!acl->used || acl->type != ZEBRA_POLICY_ACL_IP)
			continue;
		if (name && strcmp(acl->name, name))
			continue;
		found = true;
		vty_out(vty, "IPv4 ACL %s\n", acl->name);
		policy_show_acl_entries(vty, acl);
	}
	if (!found)
		vty_out(vty, "No IPv4 ACL configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_switch_mac_acl, show_switch_mac_acl_cmd,
      "show switch mac access-list [WORD$name]",
      SHOW_STR
      "Switch configuration\n"
      "MAC access list\n"
      "Access list\n"
      "ACL name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++) {
		struct zebra_policy_acl *acl = &zebra_policy_acls[i];

		if (!acl->used || acl->type != ZEBRA_POLICY_ACL_MAC)
			continue;
		if (name && strcmp(acl->name, name))
			continue;
		found = true;
		vty_out(vty, "MAC ACL %s\n", acl->name);
		policy_show_acl_entries(vty, acl);
	}
	if (!found)
		vty_out(vty, "No MAC ACL configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_switch_policy_map, show_switch_policy_map_cmd,
      "show switch policy-map [WORD$name]",
      SHOW_STR
      "Switch configuration\n"
      "Policy map\n"
      "Policy map name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++) {
		struct zebra_policy_map *pm = &zebra_policy_maps[i];
		struct zebra_policy_class *cm;

		if (!pm->used)
			continue;
		if (name && strcmp(pm->name, name))
			continue;
		found = true;
		cm = zebra_policy_class_lookup(pm->class_map);
		vty_out(vty, "policy-map %s\n  class %s access-list %s\n",
			pm->name, pm->class_map,
			cm ? cm->access_list : "(missing)");
	}
	if (!found)
		vty_out(vty, "No policy-map configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_policer, show_qos_policer_cmd,
      "show qos policer-profile [WORD$name]",
      SHOW_STR
      "QoS information\n"
      "Policer profile\n"
      "Profile name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_policer *p = &zebra_policy_policers[i];

		if (!p->used)
			continue;
		if (name && strcmp(p->name, name))
			continue;
		found = true;
		vty_out(vty, "policer-profile %s cir %u kbps cbs %u bytes\n",
			p->name, p->cir, p->cbs);
	}
	if (!found)
		vty_out(vty, "No policer profile configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_shape, show_qos_shape_cmd,
      "show qos port-shape-profile [WORD$name]",
      SHOW_STR
      "QoS information\n"
      "Port shape profile\n"
      "Profile name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_shape *s = &zebra_policy_shapes[i];

		if (!s->used)
			continue;
		if (name && strcmp(s->name, name))
			continue;
		found = true;
		vty_out(vty, "port-shape-profile %s pir %u kbps\n", s->name,
			s->pir);
	}
	if (!found)
		vty_out(vty, "No port-shape profile configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_interface, show_qos_interface_cmd,
      "show qos interface [IFNAME$ifname]",
      SHOW_STR
      "QoS information\n"
      "Interface QoS\n"
      "Interface name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];

		if (!cfg->used || !cfg->ifname[0])
			continue;
		if (ifname && strcmp(cfg->ifname, ifname))
			continue;
		found = true;
		vty_out(vty, "Interface %s\n", cfg->ifname);
		vty_out(vty, "  service-policy input  : %s\n",
			cfg->policy_in[0] ? cfg->policy_in : "-");
		vty_out(vty, "  service-policy output : %s\n",
			cfg->policy_out[0] ? cfg->policy_out : "-");
		vty_out(vty, "  trust                 : %s\n",
			cfg->trust[0] ? cfg->trust : "cos");
		vty_out(vty, "  set-cos               : %u\n", cfg->set_cos);
		vty_out(vty, "  port-shape-profile    : %s\n",
			cfg->shape[0] ? cfg->shape : "-");
		vty_out(vty, "  port-policer input    : %s\n",
			cfg->policer_in[0] ? cfg->policer_in : "-");
		vty_out(vty, "  port-policer output   : %s\n",
			cfg->policer_out[0] ? cfg->policer_out : "-");
		vty_out(vty, "  qos domain            : %u\n", cfg->domain);
		for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++)
			if (cfg->queue_sched[q][0] || cfg->queue_drop[q][0] ||
			    cfg->queue_red[q])
				vty_out(vty,
					"  queue %u sched %s drop %s red %s\n",
					q,
					cfg->queue_sched[q][0]
						? cfg->queue_sched[q]
						: "-",
					cfg->queue_drop[q][0]
						? cfg->queue_drop[q]
						: "-",
					cfg->queue_red[q] ? "yes" : "no");
	}
	if (!found)
		vty_out(vty, "No interface QoS configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_domain, show_qos_domain_cmd,
      "show qos domain [(0-6)$id]",
      SHOW_STR
      "QoS information\n"
      "QoS domain\n"
      "Domain ID\n")
{
	bool found = false;

	for (uint8_t i = 0; i < ZEBRA_POLICY_MAX_DOMAIN; i++) {
		struct zebra_policy_domain *d = &zebra_policy_domains[i];

		if (!d->used || (id && d->id != id))
			continue;
		found = true;
		vty_out(vty, "qos domain %u\n", d->id);
		for (uint8_t cos = 0; cos < 8; cos++)
			vty_out(vty,
				"  cos %u -> tc %u color %s\n", cos,
				d->cos_tc[cos],
				d->cos_color[cos] == 0
					? "green"
					: (d->cos_color[cos] == 1 ? "yellow"
								  : "red"));
	}
	if (!found)
		vty_out(vty, "No QoS domain configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_scheduler, show_qos_scheduler_cmd,
      "show qos scheduler-profile [WORD$name]",
      SHOW_STR
      "QoS information\n"
      "Scheduler profile\n"
      "Profile name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_scheduler *p = &zebra_policy_schedulers[i];

		if (!p->used || (name && strcmp(p->name, name)))
			continue;
		found = true;
		vty_out(vty,
			"scheduler-profile %s mode %s weight %u pir %u\n",
			p->name, p->mode == 0 ? "sp" : "dwrr", p->weight,
			p->pir);
	}
	if (!found)
		vty_out(vty, "No scheduler profile configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_qos_drop, show_qos_drop_cmd,
      "show qos drop-profile [WORD$name]",
      SHOW_STR
      "QoS information\n"
      "Drop profile\n"
      "Profile name\n")
{
	bool found = false;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_drop *p = &zebra_policy_drops[i];

		if (!p->used || (name && strcmp(p->name, name)))
			continue;
		found = true;
		vty_out(vty,
			"drop-profile %s green %u/%u yellow %u/%u red %u/%u\n",
			p->name, p->green_max, p->green_prob, p->yellow_max,
			p->yellow_prob, p->red_max, p->red_prob);
	}
	if (!found)
		vty_out(vty, "No drop profile configured.\n");
	return CMD_SUCCESS;
}

void zebra_policy_show_init(void)
{
	install_element(VIEW_NODE, &show_switch_ip_acl_cmd);
	install_element(VIEW_NODE, &show_switch_mac_acl_cmd);
	install_element(VIEW_NODE, &show_switch_policy_map_cmd);
	install_element(VIEW_NODE, &show_qos_policer_cmd);
	install_element(VIEW_NODE, &show_qos_shape_cmd);
	install_element(VIEW_NODE, &show_qos_interface_cmd);
	install_element(VIEW_NODE, &show_qos_domain_cmd);
	install_element(VIEW_NODE, &show_qos_scheduler_cmd);
	install_element(VIEW_NODE, &show_qos_drop_cmd);
}
