// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport / VLAN configuration CLI.
 *
 * This file only manipulates the northbound configuration.  The actual
 * switch state lives in zebra and is updated through the NB callbacks.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_cli.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_cli_clippy.c"

static struct interface *switch_cli_if_lookup(const char *ifname)
{
	struct interface *ifp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		ifp = if_lookup_by_name_vrf(ifname, vrf);
		if (ifp)
			return ifp;
	}

	return NULL;
}

static const struct lyd_node *switch_cli_if_dnode(struct vty *vty)
{
	if (!vty || vty->xpath_index == 0 || !vty->candidate_config)
		return NULL;

	return yang_dnode_get(vty->candidate_config->dnode, VTY_CURR_XPATH);
}

static bool switch_cli_switchport_enabled(struct vty *vty)
{
	const struct lyd_node *dnode = switch_cli_if_dnode(vty);

	return dnode &&
	       yang_dnode_exists(dnode, "frr-zebra:zebra/switchport");
}

static bool switch_cli_switchport_trunk(struct vty *vty)
{
	const struct lyd_node *dnode = switch_cli_if_dnode(vty);

	if (!dnode ||
	    !yang_dnode_exists(dnode, "frr-zebra:zebra/switchport/mode"))
		return false;

	return yang_dnode_get_enum(dnode,
				   "frr-zebra:zebra/switchport/mode") ==
	       ZEBRA_SWITCHPORT_MODE_TRUNK;
}

static bool switch_cli_vlan_exists(struct vty *vty, uint16_t vlan_id)
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN)
		return true;

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);

	if (vty && vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;

	if (running_config &&
	    yang_dnode_exists(running_config->dnode, xpath))
		return true;

	return false;
}

static bool switch_cli_svi_exists(struct vty *vty, uint16_t vlan_id)
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='vlan%u']", (unsigned)vlan_id);

	if (vty && vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;

	if (running_config &&
	    yang_dnode_exists(running_config->dnode, xpath))
		return true;

	return false;
}

static bool switch_cli_require_switchport(struct vty *vty)
{
	if (switch_cli_switchport_enabled(vty))
		return true;

	vty_out(vty, "%% Interface is not a switchport, use 'switchport' first\n");
	return false;
}

static bool switch_cli_require_trunk(struct vty *vty)
{
	if (!switch_cli_require_switchport(vty))
		return false;

	if (switch_cli_switchport_trunk(vty))
		return true;

	vty_out(vty, "%% Trunk attributes require 'switchport mode trunk'\n");
	return false;
}

static bool switch_cli_require_vlan(struct vty *vty, uint16_t vlan_id)
{
	if (switch_cli_vlan_exists(vty, (unsigned)vlan_id))
		return true;

	vty_out(vty, "%% VLAN %u does not exist, use 'switch vlan add %u' first\n",
		(unsigned)vlan_id, (unsigned)vlan_id);
	return false;
}

struct switch_vlan_cleanup_ctx {
	struct vty *vty;
	uint16_t vlan_id;
};

static int switch_vlan_cleanup_leaf_cb(const struct lyd_node *dnode, void *arg)
{
	struct switch_vlan_cleanup_ctx *ctx = arg;
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_get_uint16(dnode, NULL) != ctx->vlan_id)
		return YANG_ITER_CONTINUE;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	nb_cli_enqueue_change(ctx->vty, xpath, NB_OP_DESTROY, NULL);

	return YANG_ITER_CONTINUE;
}

static int switch_vlan_cleanup_allow_cb(const struct lyd_node *dnode, void *arg)
{
	struct switch_vlan_cleanup_ctx *ctx = arg;
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_get_uint16(dnode, "vlan-id") != ctx->vlan_id)
		return YANG_ITER_CONTINUE;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	nb_cli_enqueue_change(ctx->vty, xpath, NB_OP_DESTROY, NULL);

	return YANG_ITER_CONTINUE;
}

/*
 * When a VLAN is deleted, actively remove it from all switchport
 * configurations.  Access VLANs fall back to VLAN 1; trunk allow entries and
 * the trunk native VLAN are removed.
 */
static void switch_vlan_cleanup_l2(struct vty *vty, uint16_t vlan_id)
{
	struct switch_vlan_cleanup_ctx ctx = {
		.vty = vty,
		.vlan_id = vlan_id,
	};

	yang_dnode_iterate(
		switch_vlan_cleanup_leaf_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/access-vlan");

	yang_dnode_iterate(
		switch_vlan_cleanup_leaf_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/trunk/native-vlan");

	yang_dnode_iterate(
		switch_vlan_cleanup_allow_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/trunk/allow-vlan");
}

DEFPY_YANG(switch_vlan_add, switch_vlan_add_cmd,
	   "switch vlan add (1-4094)$vlan_id",
	   "Switch configuration\n"
	   "VLAN configuration\n"
	   "Add VLAN\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN) {
		vty_out(vty, "%% VLAN %u already exists (default VLAN)\n",
			(unsigned)vlan_id);
		return CMD_SUCCESS;
	}

	if (switch_cli_vlan_exists(vty, (unsigned)vlan_id)) {
		vty_out(vty, "%% VLAN %u already exists\n", (unsigned)vlan_id);
		return CMD_SUCCESS;
	}

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switch_vlan, no_switch_vlan_cmd,
	   "no switch vlan (1-4094)$vlan_id",
	   NO_STR
	   "Switch configuration\n"
	   "VLAN configuration\n"
	   "Delete VLAN\n")
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN) {
		vty_out(vty, "%% VLAN %u is the default VLAN and cannot be deleted\n",
			(unsigned)vlan_id);
		return CMD_WARNING;
	}

	if (switch_cli_svi_exists(vty, (unsigned)vlan_id)) {
		vty_out(vty,
			"%% VLAN %u is used by interface vlan%u; delete the VLAN interface first\n",
			(unsigned)vlan_id, (unsigned)vlan_id);
		vty_out(vty, "%%   no interface vlan %u\n", (unsigned)vlan_id);
		return CMD_WARNING;
	}

	/* Actively remove the VLAN from all L2 ports first. */
	switch_vlan_cleanup_l2(vty, (unsigned)vlan_id);

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG_NOSH(interface_vlan, interface_vlan_cmd,
	   "interface vlan (1-4094)$vlan_id",
	   "Select an interface to configure\n"
	   "VLAN interface\n"
	   "VLAN ID\n")
{
	char ifname[IFNAMSIZ];
	char xpath[XPATH_MAXLEN];
	struct interface *ifp;
	int ret;

	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;

	snprintf(ifname, sizeof(ifname), "vlan%u", (unsigned)vlan_id);
	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='%s']", ifname);

	nb_cli_enqueue_change(vty, ".", NB_OP_CREATE, NULL);
	ret = nb_cli_apply_changes_clear_pending(vty, "%s", xpath);
	if (ret == CMD_SUCCESS) {
		VTY_PUSH_XPATH(INTERFACE_NODE, xpath);

		ifp = switch_cli_if_lookup(ifname);
		if (ifp)
			VTY_PUSH_CONTEXT(INTERFACE_NODE, ifp);
	}

	return ret;
}

DEFPY_YANG(no_interface_vlan, no_interface_vlan_cmd,
	   "no interface vlan (1-4094)$vlan_id",
	   NO_STR
	   "Delete VLAN interface\n"
	   "VLAN interface\n"
	   "VLAN ID\n")
{
	char ifname[IFNAMSIZ];
	char xpath[XPATH_MAXLEN];

	snprintf(ifname, sizeof(ifname), "vlan%u", (unsigned)vlan_id);
	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='%s']", ifname);

	nb_cli_enqueue_change(vty, ".", NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, "%s", xpath);
}

DEFPY_YANG(switchport, switchport_cmd,
	   "[no] switchport",
	   NO_STR
	   "Configure Layer 2 switchport\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport",
			      no ? NB_OP_DESTROY : NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_mode, switchport_mode_cmd,
	   "switchport mode <access$access|trunk$trunk>",
	   "Configure switchport\n"
	   "Switchport mode\n"
	   "Access mode\n"
	   "Trunk mode\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;

	if (access) {
		/* Leaving trunk mode clears all trunk attributes. */
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/trunk",
				      NB_OP_DESTROY, NULL);
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/mode",
				      NB_OP_MODIFY, "access");
	} else {
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/mode",
				      NB_OP_MODIFY, "trunk");
	}

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_mode, no_switchport_mode_cmd,
	   "no switchport mode",
	   NO_STR
	   "Configure switchport\n"
	   "Reset switchport mode to access\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_DESTROY, NULL);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/mode",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_access_vlan, switchport_access_vlan_cmd,
	   "switchport access vlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Access mode\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char value[8];

	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;

	snprintf(value, sizeof(value), "%u", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/access-vlan",
			      NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_access_vlan, no_switchport_access_vlan_cmd,
	   "no switchport access vlan",
	   NO_STR
	   "Configure switchport\n"
	   "Access mode\n"
	   "Reset access VLAN to VLAN 1\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/access-vlan",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_trunk_allow_vlan, switchport_trunk_allow_vlan_cmd,
	   "switchport trunk allow vlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Allowed VLANs\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (!switch_cli_require_trunk(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_CREATE, NULL);
	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/switchport/trunk/allow-vlan[vlan-id='%u']",
		 (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_trunk_allow_vlan,
	   no_switchport_trunk_allow_vlan_cmd,
	   "no switchport trunk allow vlan (1-4094)$vlan_id",
	   NO_STR
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Allowed VLANs\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;

	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/switchport/trunk/allow-vlan[vlan-id='%u']",
		 (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_trunk_pvlan, switchport_trunk_pvlan_cmd,
	   "switchport trunk pvlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Private VLAN (native VLAN)\n"
	   "VLAN ID\n")
{
	char value[8];

	if (!switch_cli_require_trunk(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;

	snprintf(value, sizeof(value), "%u", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_CREATE, NULL);
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/switchport/trunk/native-vlan",
			      NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_trunk_pvlan, no_switchport_trunk_pvlan_cmd,
	   "no switchport trunk pvlan",
	   NO_STR
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Clear private VLAN (native VLAN)\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;

	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/switchport/trunk/native-vlan",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

/* -------------------------------------------------------------------------
 * Configuration write callbacks
 * ------------------------------------------------------------------------- */

void zebra_switch_cli_show_vlan(struct vty *vty, const struct lyd_node *dnode,
				bool show_defaults)
{
	vty_out(vty, "switch vlan add %u\n",
		yang_dnode_get_uint16(dnode, "vlan-id"));
}

void zebra_switch_cli_show_switchport(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, " switchport\n");
}

void zebra_switch_cli_show_mode(struct vty *vty, const struct lyd_node *dnode,
				bool show_defaults)
{
	int mode = yang_dnode_get_enum(dnode, NULL);

	vty_out(vty, " switchport mode %s\n",
		mode == ZEBRA_SWITCHPORT_MODE_TRUNK ? "trunk" : "access");
}

void zebra_switch_cli_show_access_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults)
{
	vty_out(vty, " switchport access vlan %u\n",
		yang_dnode_get_uint16(dnode, NULL));
}

void zebra_switch_cli_show_native_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults)
{
	vty_out(vty, " switchport trunk pvlan %u\n",
		yang_dnode_get_uint16(dnode, NULL));
}

void zebra_switch_cli_show_allow_vlan(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, " switchport trunk allow vlan %u\n",
		yang_dnode_get_uint16(dnode, "vlan-id"));
}

void zebra_switch_cli_init(void)
{
	install_element(CONFIG_NODE, &switch_vlan_add_cmd);
	install_element(CONFIG_NODE, &no_switch_vlan_cmd);
	install_element(CONFIG_NODE, &interface_vlan_cmd);
	install_element(CONFIG_NODE, &no_interface_vlan_cmd);

	install_element(INTERFACE_NODE, &switchport_cmd);
	install_element(INTERFACE_NODE, &switchport_mode_cmd);
	install_element(INTERFACE_NODE, &no_switchport_mode_cmd);
	install_element(INTERFACE_NODE, &switchport_access_vlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_access_vlan_cmd);
	install_element(INTERFACE_NODE, &switchport_trunk_allow_vlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_trunk_allow_vlan_cmd);
	install_element(INTERFACE_NODE, &switchport_trunk_pvlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_trunk_pvlan_cmd);
}
