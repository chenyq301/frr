// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * lacpd CLI and show commands.
 */

#include <zebra.h>

#include <arpa/inet.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "prefix.h"
#include "vty.h"

#include "lacpd.h"

#include "lacpd/lacpd_vty_clippy.c"

static struct lacpd_port *lacpd_vty_port(struct vty *vty)
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);

	if (!ifp)
		return NULL;

	return lacpd_port_get(ifp->name);
}

static void lacpd_apply_port(struct lacpd_port *port)
{
	if (!port)
		return;

	lacpd_port_apply(port);
	if (port->group)
		port->group->changed = true;
}

DEFPY(lacp_system_priority, lacp_system_priority_cmd,
      "[no$no] lacp system-priority (1-65535)$priority",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "System priority\n"
      "System priority value\n")
{
	if (no) {
		lacpd_global.system_priority = 32768;
	} else {
		lacpd_global.system_priority = priority;
	}

	lacpd_update_system();
	return CMD_SUCCESS;
}

DEFPY(lacp_system_id, lacp_system_id_cmd,
      "[no$no] lacp system-id WORD$sysid",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "System identification\n"
      "MAC address (xx:xx:xx:xx:xx:xx)\n")
{
	struct ethaddr mac;

	if (no) {
		lacpd_global.system_id_set = false;
		memset(lacpd_global.system_id, 0, 6);
		lacpd_update_system();
		return CMD_SUCCESS;
	}

	if (!prefix_str2mac(sysid, &mac)) {
		vty_out(vty, "%% Invalid system-id MAC address: %s\n", sysid);
		return CMD_WARNING;
	}

	memcpy(lacpd_global.system_id, mac.octet, 6);
	lacpd_global.system_id_set = true;
	lacpd_update_system();
	return CMD_SUCCESS;
}

DEFPY(lacp_aggregator, lacp_aggregator_cmd,
      "[no$no] lacp aggregator WORD$aggregator",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "Aggregator name (also the Linux bond interface name)\n"
      "Aggregator name\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	lacpd_port_set_aggregator(port, no ? NULL : aggregator);
	return CMD_SUCCESS;
}

DEFPY(lacp_mode, lacp_mode_cmd,
      "[no$no] lacp mode <active|passive>$mode",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "LACP mode\n"
      "Active mode\n"
      "Passive mode\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	lacpd_port_set_mode(port, no ? true : !strcmp(mode, "active"), port->fast);
	lacpd_apply_port(port);
	return CMD_SUCCESS;
}

DEFPY(lacp_timeout, lacp_timeout_cmd,
      "[no$no] lacp timeout <short|long>$timeout",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "LACPDU timeout\n"
      "Short timeout (1 second)\n"
      "Long timeout (30 seconds)\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	lacpd_port_set_mode(port, port->active,
			    no ? true : !strcmp(timeout, "short"));
	lacpd_apply_port(port);
	return CMD_SUCCESS;
}

DEFPY(lacp_port_priority, lacp_port_priority_cmd,
      "[no$no] lacp port-priority (1-65535)$priority",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "Port priority\n"
      "Port priority value\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	port->port_priority = no ? 32768 : priority;
	lacpd_apply_port(port);
	return CMD_SUCCESS;
}

DEFPY(lacp_key, lacp_key_cmd,
      "[no$no] lacp key (0-65535)$key",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "Aggregation key\n"
      "Aggregation key value (0 = auto)\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	port->key = no ? 0 : key;
	lacpd_apply_port(port);
	return CMD_SUCCESS;
}

DEFPY(lacp_port_id, lacp_port_id_cmd,
      "[no$no] lacp port-id (1-65535)$portid",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "Port identifier\n"
      "Port identifier value\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	port->port_id = no ? 0 : portid;
	lacpd_apply_port(port);
	return CMD_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Show
 * ------------------------------------------------------------------------- */

static void lacpd_json_state(struct json_object *json, uint8_t state)
{
	json_object_boolean_add(json, "activity", !!(state & LACP_STATE_ACT));
	json_object_boolean_add(json, "timeout", !!(state & LACP_STATE_TIME));
	json_object_boolean_add(json, "aggregation",
				!!(state & LACP_STATE_AGG));
	json_object_boolean_add(json, "synchronized",
				!!(state & LACP_STATE_SYNC));
	json_object_boolean_add(json, "collecting",
				!!(state & LACP_STATE_COL));
	json_object_boolean_add(json, "distributing",
				!!(state & LACP_STATE_DIST));
	json_object_boolean_add(json, "defaulted",
				!!(state & LACP_STATE_DEF));
	json_object_boolean_add(json, "expired", !!(state & LACP_STATE_EXP));
}

void lacpd_show_group(struct vty *vty, struct lacp_group *group, bool stats,
		      struct json_object *json)
{
	struct lacp_member *member;
	char sysid[18];
	char partner_sysid[18];
	char state[128];
	char partner_state[128];

	snprintf(sysid, sizeof(sysid), "%02x:%02x:%02x:%02x:%02x:%02x",
		 group->sys_id[0], group->sys_id[1], group->sys_id[2],
		 group->sys_id[3], group->sys_id[4], group->sys_id[5]);

	if (json) {
		struct json_object *jgroup = json_object_new_object();
		struct json_object *jmembers = json_object_new_array();

		json_object_object_add(json, group->name, jgroup);
		json_object_string_add(jgroup, "systemId", sysid);
		json_object_int_add(jgroup, "systemPriority",
				    group->sys_priority);
		json_object_string_add(jgroup, "mode",
				       group->active ? "active" : "passive");
		json_object_string_add(jgroup, "timeout",
				       group->fast ? "short" : "long");
		json_object_boolean_add(jgroup, "negotiated",
					group->negotiated);
		json_object_object_add(jgroup, "members", jmembers);

		for (member = group->members; member; member = member->next) {
			struct json_object *jm = json_object_new_object();

			json_object_array_add(jmembers, jm);
			json_object_string_add(jm, "name", member->name);
			json_object_string_add(jm, "status",
					       lacp_status_str(member->status));
			json_object_boolean_add(jm, "attached",
						member->attached);
			json_object_boolean_add(jm, "mayEnable",
						lacp_member_may_enable(member));
			json_object_boolean_add(jm, "carrier",
						member->carrier_up);
			json_object_int_add(jm, "portId", member->port_id);
			json_object_int_add(jm, "portPriority",
					    member->port_priority);
			json_object_int_add(jm, "key", member->key);
			lacpd_json_state(jm, member->partner.state);
			if (stats) {
				json_object_int_add(jm, "rxPdus",
						    member->rx_pdus);
				json_object_int_add(jm, "txPdus",
						    member->tx_pdus);
				json_object_int_add(jm, "rxBadPdus",
						    member->rx_bad_pdus);
				json_object_int_add(jm, "linkExpired",
						    member->link_expired);
				json_object_int_add(jm, "linkDefaulted",
						    member->link_defaulted);
			}
		}
		return;
	}

	vty_out(vty, "Aggregator: %s\n", group->name);
	vty_out(vty, "  System ID: %s  priority: %u\n", sysid,
		group->sys_priority);
	vty_out(vty, "  Mode: %s  timeout: %s  negotiated: %s\n",
		group->active ? "active" : "passive",
		group->fast ? "short" : "long",
		group->negotiated ? "yes" : "no");

	if (stats) {
		vty_out(vty,
			"  %-10s %-10s %-8s %-8s %-8s %-8s %s\n",
			"Member", "Status", "Attached", "MayEnable", "RX", "TX",
			"Partner");
	} else {
		vty_out(vty,
			"  %-10s %-10s %-8s %-8s %-8s %s\n",
			"Member", "Status", "Attached", "MayEnable", "Carrier",
			"Partner state");
	}

	for (member = group->members; member; member = member->next) {
		snprintf(partner_sysid, sizeof(partner_sysid),
			 "%02x:%02x:%02x:%02x:%02x:%02x",
			 member->partner.sys_id[0], member->partner.sys_id[1],
			 member->partner.sys_id[2], member->partner.sys_id[3],
			 member->partner.sys_id[4], member->partner.sys_id[5]);
		lacp_state_str(member->partner.state, partner_state,
			       sizeof(partner_state));
		lacp_state_str(member->partner.state, state, sizeof(state));

		if (stats) {
			vty_out(vty, "  %-10s %-10s %-8s %-8s %-8u %-8u %s/%u\n",
				member->name,
				lacp_status_str(member->status),
				member->attached ? "yes" : "no",
				lacp_member_may_enable(member) ? "yes" : "no",
				member->rx_pdus, member->tx_pdus,
				partner_sysid,
				ntohs(member->partner.key));
		} else {
			vty_out(vty, "  %-10s %-10s %-8s %-8s %-8s %s\n",
				member->name,
				lacp_status_str(member->status),
				member->attached ? "yes" : "no",
				lacp_member_may_enable(member) ? "yes" : "no",
				member->carrier_up ? "up" : "down",
				partner_state[0] ? partner_state : "-");
		}
	}
	vty_out(vty, "\n");
}

static struct lacp_group *lacpd_show_group_lookup(const char *name)
{
	struct lacp_group *group;

	if (!name)
		return NULL;

	for (group = lacpd_groups; group; group = group->next)
		if (!strcmp(group->name, name))
			return group;

	return NULL;
}

static int lacpd_show(struct vty *vty, const char *name, bool stats, bool want_json)
{
	struct lacp_group *group;
	json_object *json = NULL;
	bool found = false;

	if (want_json)
		json = json_object_new_object();

	if (name) {
		group = lacpd_show_group_lookup(name);
		if (!group) {
			if (json) {
				vty_json(vty, json);
			} else {
				vty_out(vty, "%% Aggregator %s not found\n",
					name);
			}
			return CMD_WARNING;
		}
		lacpd_show_group(vty, group, stats, json);
		found = true;
	} else {
		for (group = lacpd_groups; group; group = group->next) {
			lacpd_show_group(vty, group, stats, json);
			found = true;
		}
	}

	if (!found && !json)
		vty_out(vty, "%% No LACP aggregators configured\n");

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY(show_lacp, show_lacp_cmd,
      "show lacp [WORD$name] [json$json]",
      SHOW_STR
      "Link Aggregation Control Protocol\n"
      "Aggregator name\n"
      JSON_STR)
{
	return lacpd_show(vty, name, false, !!json);
}

DEFPY(show_lacp_statistics, show_lacp_statistics_cmd,
      "show lacp statistics [WORD$name] [json$json]",
      SHOW_STR
      "Link Aggregation Control Protocol\n"
      "LACP statistics\n"
      "Aggregator name\n"
      JSON_STR)
{
	return lacpd_show(vty, name, true, !!json);
}

DEFPY(debug_lacp, debug_lacp_cmd,
      "[no$no] debug lacp",
      NO_STR
      "Debugging functions\n"
      "LACP packet debugging\n")
{
	lacpd_debug = !no;
	vty_out(vty, "LACP debugging is %s\n", lacpd_debug ? "on" : "off");
	return CMD_SUCCESS;
}

void lacpd_vty_init(void)
{
	install_element(CONFIG_NODE, &lacp_system_priority_cmd);
	install_element(CONFIG_NODE, &lacp_system_id_cmd);

	install_element(INTERFACE_NODE, &lacp_aggregator_cmd);
	install_element(INTERFACE_NODE, &lacp_mode_cmd);
	install_element(INTERFACE_NODE, &lacp_timeout_cmd);
	install_element(INTERFACE_NODE, &lacp_port_priority_cmd);
	install_element(INTERFACE_NODE, &lacp_key_cmd);
	install_element(INTERFACE_NODE, &lacp_port_id_cmd);

	install_element(VIEW_NODE, &show_lacp_cmd);
	install_element(VIEW_NODE, &show_lacp_statistics_cmd);
	install_element(ENABLE_NODE, &debug_lacp_cmd);
	install_element(CONFIG_NODE, &debug_lacp_cmd);
}
