// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport / VLAN show commands.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "vrf.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_show_clippy.c"

static void switch_show_members_from_allowed(const struct zebra_switchport *cfg,
					     char *buf, size_t len)
{
	zebra_switchport_vlans_string(cfg, buf, len);
}

static void switch_show_port_detail(struct vty *vty, struct interface *ifp,
				    uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	char allowed[512];

	if (!zif) {
		vty_out(vty, "%% Interface %s is not a switchport\n", ifp->name);
		return;
	}

	if (svi_vlan) {
		char members[512];

		zebra_switch_vlan_members_string(svi_vlan, members,
						 sizeof(members));
		vty_out(vty, "Interface %s\n", ifp->name);
		vty_out(vty, "  Type: L3 VLAN interface\n");
		vty_out(vty, "  VLAN: %u\n", svi_vlan);
		vty_out(vty, "  Member ports: %s\n",
			members[0] ? members : "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		vty_out(vty, "%% Interface %s is not a switchport\n", ifp->name);
		return;
	}

	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	vty_out(vty, "Interface %s\n", ifp->name);
	vty_out(vty, "  Switchport: enabled\n");
	vty_out(vty, "  Mode: %s\n", zebra_switchport_mode_str(cfg->mode));
	vty_out(vty, "  Access VLAN: %u\n", cfg->access_vlan);
	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_TRUNK)
		vty_out(vty, "  Native VLAN: %u\n", cfg->native_vlan);
	else
		vty_out(vty, "  Native VLAN: -\n");
	vty_out(vty, "  Trunk allowed VLANs: %s\n",
		allowed[0] ? allowed : "-");
}

static void switch_show_port_table_row(struct vty *vty, const char *vrfname,
				       struct interface *ifp, uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	char allowed[512];

	if (svi_vlan) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "L3", "-", "-", "-", "-");
		return;
	}

	if (!zif) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "disabled", "-", "-", "-", "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "disabled", "-", "-", "-", "-");
		return;
	}

	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));
	vty_out(vty, "%-10s%-16s%-12s%-8s%-13u%-13u%s\n", vrfname, ifp->name,
		"enabled", zebra_switchport_mode_str(cfg->mode),
		cfg->access_vlan, cfg->native_vlan,
		allowed[0] ? allowed : "-");
}

static void switch_show_allowed_json(struct json_object *json_if,
				     const struct zebra_switchport *cfg)
{
	json_object *json_array = json_object_new_array();

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		if (bf_is_inited(cfg->trunk_allow) &&
		    bf_test_index(cfg->trunk_allow, vid))
			json_object_array_add(json_array,
					      json_object_new_int(vid));
	}

	json_object_object_add(json_if, "trunkAllowedVlans", json_array);
}

static void switch_show_port_json(struct json_object *json_parent,
				  struct interface *ifp, uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	json_object *json_if = json_object_new_object();

	json_object_object_add(json_parent, ifp->name, json_if);
	json_object_string_add(json_if, "vrfName",
			       ifp->vrf ? ifp->vrf->name : "default");

	if (svi_vlan) {
		json_object_string_add(json_if, "type", "l3-vlan");
		json_object_int_add(json_if, "sviVlan", svi_vlan);
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	if (!zif) {
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	cfg = &zif->switchport;
	json_object_boolean_add(json_if, "switchport", cfg->enabled);
	json_object_string_add(json_if, "mode",
			       cfg->enabled ? zebra_switchport_mode_str(cfg->mode)
					    : "none");
	json_object_int_add(json_if, "accessVlan",
			    cfg->enabled ? cfg->access_vlan : 0);
	json_object_int_add(json_if, "nativeVlan",
			    cfg->enabled ? cfg->native_vlan : 0);
	switch_show_allowed_json(json_if, cfg);
}

void zebra_switch_if_brief_vty(const struct interface *ifp, char *mode,
			       size_t mode_len, char *detail,
			       size_t detail_len)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;
	char allowed[512];

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		snprintf(mode, mode_len, "L3");
		snprintf(detail, detail_len, "VLAN %u", svi_vlan);
		return;
	}

	if (!zif) {
		snprintf(mode, mode_len, "-");
		snprintf(detail, detail_len, "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		snprintf(mode, mode_len, "-");
		snprintf(detail, detail_len, "-");
		return;
	}

	snprintf(mode, mode_len, "%s", zebra_switchport_mode_str(cfg->mode));
	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		snprintf(detail, detail_len, "VLAN %u", cfg->access_vlan);
	} else if (cfg->native_vlan && allowed[0]) {
		snprintf(detail, detail_len, "native %u, allow %s",
			 cfg->native_vlan, allowed);
	} else if (cfg->native_vlan) {
		snprintf(detail, detail_len, "native %u", cfg->native_vlan);
	} else if (allowed[0]) {
		snprintf(detail, detail_len, "allow %s", allowed);
	} else {
		snprintf(detail, detail_len, "-");
	}
}

void zebra_switch_if_brief_json(struct json_object *json_if,
				const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		json_object_int_add(json_if, "sviVlan", svi_vlan);
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	if (!zif)
		return;

	cfg = &zif->switchport;
	json_object_boolean_add(json_if, "switchport", cfg->enabled);
	if (!cfg->enabled)
		return;

	json_object_string_add(json_if, "switchportMode",
			       zebra_switchport_mode_str(cfg->mode));
	json_object_int_add(json_if, "accessVlan", cfg->access_vlan);
	json_object_int_add(json_if, "trunkNativeVlan", cfg->native_vlan);
	switch_show_allowed_json(json_if, cfg);
}

static int zebra_switch_if_extra_info(struct vty *vty,
				      json_object *json_if,
				      struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;
	char allowed[512];

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		char members[512];

		zebra_switch_vlan_members_string(svi_vlan, members,
						 sizeof(members));
		if (vty) {
			vty_out(vty, "  Type: L3 VLAN interface\n");
			vty_out(vty, "  VLAN: %u\n", svi_vlan);
			vty_out(vty, "  Member ports: %s\n",
				members[0] ? members : "-");
		} else if (json_if) {
			json_object_int_add(json_if, "sviVlan", svi_vlan);
			json_object_string_add(json_if, "sviMembers",
					       members[0] ? members : "");
		}
		return 0;
	}

	if (!zif || !zif->switchport.enabled)
		return 0;

	cfg = &zif->switchport;
	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	if (vty) {
		vty_out(vty, "  Switchport: enabled\n");
		vty_out(vty, "  Switchport mode: %s\n",
			zebra_switchport_mode_str(cfg->mode));
		vty_out(vty, "  Access VLAN: %u\n", cfg->access_vlan);
		vty_out(vty, "  Native VLAN: %u\n", cfg->native_vlan);
		vty_out(vty, "  Trunk allowed VLANs: %s\n",
			allowed[0] ? allowed : "-");
	} else if (json_if) {
		json_object_boolean_add(json_if, "switchport", true);
		json_object_string_add(json_if, "switchportMode",
				       zebra_switchport_mode_str(cfg->mode));
		json_object_int_add(json_if, "accessVlan", cfg->access_vlan);
		json_object_int_add(json_if, "trunkNativeVlan",
				    cfg->native_vlan);
		switch_show_allowed_json(json_if, cfg);
	}

	return 0;
}

DEFPY(show_switchport_interface, show_switchport_interface_cmd,
      "show switchport interface [IFNAME$ifname] [json$uj]",
      SHOW_STR
      "Switchport information\n"
      "Interface information\n"
      "Interface name\n"
      JSON_STR)
{
	struct interface *ifp;
	struct vrf *vrf;
	json_object *json = NULL;
	uint16_t svi_vlan = 0;
	bool found = false;

	if (uj)
		json = json_object_new_object();

	if (ifname) {
		ifp = zebra_switch_interface_lookup(ifname);
		if (!ifp) {
			if (json) {
				vty_json(vty, json);
			} else {
				vty_out(vty, "%% Interface %s not found\n",
					ifname);
			}
			return CMD_WARNING;
		}

		zebra_switch_svi_parse(ifp->name, &svi_vlan);
		if (json)
			switch_show_port_json(json, ifp, svi_vlan);
		else
			switch_show_port_detail(vty, ifp, svi_vlan);

		if (json)
			vty_json(vty, json);
		return CMD_SUCCESS;
	}

	if (!json) {
		vty_out(vty,
			"%-10s%-16s%-12s%-8s%-13s%-13s%s\n",
			"VRF", "Interface", "Switchport", "Mode",
			"Access VLAN", "Native VLAN", "Trunk Allowed VLANs");
		vty_out(vty,
			"%-10s%-16s%-12s%-8s%-13s%-13s%s\n",
			"----------", "----------------", "------------",
			"--------", "-------------", "-------------",
			"-------------------");
	}

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		FOR_ALL_INTERFACES (vrf, ifp) {
			zebra_switch_svi_parse(ifp->name, &svi_vlan);
			found = true;
			if (json)
				switch_show_port_json(json, ifp, svi_vlan);
			else
				switch_show_port_table_row(vty, vrf->name, ifp,
							   svi_vlan);
		}
	}

	if (!found && !json)
		vty_out(vty, "%% No interfaces found\n");

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY(show_switch_vlan, show_switch_vlan_cmd,
      "show switch vlan [(1-4094)$vlan_id] [json$uj]",
      SHOW_STR
      "Switch configuration\n"
      "VLAN information\n"
      "VLAN ID\n"
      JSON_STR)
{
	json_object *json = NULL;
	bool first = true;
	uint16_t wanted_vlan = (uint16_t)vlan_id;

	if (wanted_vlan && !zebra_switch_vlan_exists(wanted_vlan)) {
		if (uj) {
			vty_out(vty, "{}\n");
		} else {
			vty_out(vty, "%% VLAN %u does not exist\n",
				wanted_vlan);
		}
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();
	else
		vty_out(vty, "%-6s%-18s%s\n", "VLAN", "L3 Interface",
			"Member Ports");

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		char ifname[IFNAMSIZ];
		char members[512];
		json_object *json_vlan;
		char key[16];

		if (wanted_vlan && vid != wanted_vlan)
			continue;

		if (!zebra_switch_vlan_exists(vid))
			continue;

		zebra_switch_svi_name(vid, ifname, sizeof(ifname));
		zebra_switch_vlan_members_string(vid, members, sizeof(members));

		if (json) {
			snprintf(key, sizeof(key), "%u", vid);
			json_vlan = json_object_new_object();
			json_object_object_add(json, key, json_vlan);
			json_object_string_add(json_vlan, "l3Interface",
					       zebra_switch_svi_exists(vid)
						       ? ifname
						       : "");
			json_object_string_add(json_vlan, "members", members);
		} else {
			vty_out(vty, "%-6u%-18s%s\n", vid,
				zebra_switch_svi_exists(vid) ? ifname : "-",
				members[0] ? members : "-");
		}
		first = false;
	}

	if (!first && !json)
		vty_out(vty, "\n");

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

void zebra_switch_show_init(void)
{
	install_element(VIEW_NODE, &show_switchport_interface_cmd);
	install_element(VIEW_NODE, &show_switch_vlan_cmd);
	hook_register(zebra_if_extra_info, zebra_switch_if_extra_info);
}
