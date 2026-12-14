// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * lacpd CLI and show commands.
 *
 * The user-visible CLI follows Cisco EtherChannel:
 *   channel-group N mode on|active|passive
 *   channel-protocol lacp
 *   lacp port-priority N
 *   lacp rate fast|normal
 *   show etherchannel ...
 *
 * Static and LACP groups share the same command set; only the channel-group
 * mode differs.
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

static const char *lacpd_group_mode_str(const struct lacp_group *group)
{
	if (!group)
		return "?";
	if (group->static_mode)
		return "on";
	return group->active ? "active" : "passive";
}

static const char *lacpd_group_protocol_str(const struct lacp_group *group)
{
	if (!group)
		return "?";
	return group->static_mode ? "-" : "LACP";
}

static char lacpd_member_flag(const struct lacp_member *member)
{
	if (!member)
		return '?';
	if (!member->carrier_up)
		return 'D';
	if (member->group && member->group->static_mode)
		return 'P';
	return lacp_member_may_enable(member) ? 'P' : 's';
}

static void lacpd_show_etherchannel_summary(struct vty *vty, bool want_json)
{
	struct lacp_group *group;
	json_object *json = NULL;
	bool found = false;

	if (want_json)
		json = json_object_new_object();
	else
		vty_out(vty, "%-6s %-13s %-9s %s\n", "Group",
			"Port-channel", "Protocol", "Ports");

	for (group = lacpd_groups; group; group = group->next) {
		struct lacp_member *member;
		char ports[512] = "";
		size_t used = 0;
		json_object *jgroup = NULL;

		found = true;
		if (json) {
			jgroup = json_object_new_object();
			json_object_object_add(json, group->name, jgroup);
			json_object_string_add(jgroup, "mode",
					       lacpd_group_mode_str(group));
			json_object_string_add(
				jgroup, "protocol",
				lacpd_group_protocol_str(group));
			json_object_boolean_add(jgroup, "up", group->up);
		}

		for (member = group->members; member; member = member->next) {
			char flag = lacpd_member_flag(member);
			int n;

			n = snprintf(ports + used, sizeof(ports) - used,
				     "%s%s(%c)", used ? " " : "", member->name,
				     flag);
			if (n > 0)
				used += MIN((size_t)n, sizeof(ports) - used);

		}

		if (!json) {
			vty_out(vty,
				"%-6u %-13s %-9s %s\n", group->name[2] ?
				(unsigned)atoi(group->name + 2) : 0,
				group->name,
				lacpd_group_protocol_str(group), ports);
		}
	}

	if (json)
		vty_json(vty, json);
	else if (!found)
		vty_out(vty, "%% No EtherChannel groups configured\n");
}

static void lacpd_show_etherchannel_detail(struct vty *vty,
					   struct lacp_group *group)
{
	struct lacp_member *member;

	vty_out(vty, "Group: %s\n", group->name);
	vty_out(vty, "  Port-channel: %s\n", group->name);
	vty_out(vty, "  Mode: %s\n", lacpd_group_mode_str(group));
	vty_out(vty, "  Protocol: %s\n",
		lacpd_group_protocol_str(group));
	vty_out(vty, "  Status: %s\n", group->up ? "up" : "down");
	vty_out(vty, "  Members:\n");
	for (member = group->members; member; member = member->next)
		vty_out(vty,
			"    %-10s %c  carrier=%s  selected=%s\n",
			member->name, lacpd_member_flag(member),
			member->carrier_up ? "up" : "down",
			lacp_member_may_enable(member) ? "yes" : "no");
}

static struct lacp_group *lacpd_group_lookup_id(unsigned int id)
{
	char name[IFNAMSIZ];

	snprintf(name, sizeof(name), "agg%u", id);
	return lacpd_group_find(name);
}

/* -------------------------------------------------------------------------
 * Configuration
 * ------------------------------------------------------------------------- */

DEFPY(lacp_system_priority, lacp_system_priority_cmd,
      "[no$no] lacp system-priority (1-65535)$priority",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "System priority\n"
      "System priority value\n")
{
	if (no)
		lacpd_global.system_priority = 32768;
	else
		lacpd_global.system_priority = priority;

	lacpd_update_system();
	return CMD_SUCCESS;
}

DEFPY(channel_group, channel_group_cmd,
      "channel-group (1-4096)$id mode <on|active|passive|auto|desirable>$mode",
      "EtherChannel channel group\n"
      "Channel group number\n"
      "EtherChannel mode\n"
      "Static (no negotiation)\n"
      "LACP active\n"
      "LACP passive\n"
      "PAgP auto (unsupported)\n"
      "PAgP desirable (unsupported)\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);
	enum lacpd_lag_mode lm;

	if (!port)
		return CMD_WARNING;

	if (!strcmp(mode, "auto") || !strcmp(mode, "desirable")) {
		vty_out(vty, "%% PAgP is not supported; use mode on|active|passive\n");
		return CMD_WARNING;
	}

	if (!strcmp(mode, "on"))
		lm = LACPD_LAG_STATIC;
	else if (!strcmp(mode, "active"))
		lm = LACPD_LAG_ACTIVE;
	else
		lm = LACPD_LAG_PASSIVE;

	if (!lacpd_port_join(port, id, lm)) {
		vty_out(vty, "%% Cannot add %s to agg%u: %s\n", port->name, (unsigned)id,
			port->reject_reason[0] ? port->reject_reason :
						 "mode mismatch");
		return CMD_WARNING;
	}

	port->group->changed = true;
	return CMD_SUCCESS;
}

DEFPY(no_channel_group, no_channel_group_cmd,
      "no channel-group (1-4096)$id",
      NO_STR
      "EtherChannel channel group\n"
      "Channel group number\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	if (port->group_id == id)
		lacpd_port_leave(port);

	return CMD_SUCCESS;
}

DEFPY(channel_protocol, channel_protocol_cmd,
      "[no$no] channel-protocol <lacp|pagp>$proto",
      NO_STR
      "EtherChannel protocol\n"
      "LACP\n"
      "PAgP (unsupported)\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	if (no) {
		port->protocol_lacp = false;
		return CMD_SUCCESS;
	}

	if (!strcmp(proto, "pagp")) {
		vty_out(vty, "%% PAgP is not supported\n");
		return CMD_WARNING;
	}

	port->protocol_lacp = true;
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
	lacpd_port_apply(port);
	if (port->group)
		port->group->changed = true;
	return CMD_SUCCESS;
}

DEFPY(lacp_rate, lacp_rate_cmd,
      "[no$no] lacp rate <fast|normal>$rate",
      NO_STR
      "Link Aggregation Control Protocol\n"
      "LACPDU rate\n"
      "Fast (1 second)\n"
      "Normal (30 seconds)\n")
{
	struct lacpd_port *port = lacpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;

	port->fast = no ? false : !strcmp(rate, "fast");
	if (port->group)
		lacp_group_set_mode(port->group, port->active, port->fast);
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
	json_object_boolean_add(json, "defaulted", !!(state & LACP_STATE_DEF));
	json_object_boolean_add(json, "expired", !!(state & LACP_STATE_EXP));
}

void lacpd_show_group(struct vty *vty, struct lacp_group *group, bool stats,
		      struct json_object *json)
{
	struct lacp_member *member;
	char sysid[18];
	char partner_sysid[18];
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
				       lacpd_group_mode_str(group));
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
		lacpd_group_mode_str(group),
		group->fast ? "short" : "long",
		group->negotiated ? "yes" : "no");

	if (stats) {
		vty_out(vty, "  %-10s %-10s %-8s %-8s %-8s %-8s %s\n",
			"Member", "Status", "Attached", "MayEnable", "RX",
			"TX", "Partner");
	} else {
		vty_out(vty, "  %-10s %-10s %-8s %-8s %-8s %s\n",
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

static int lacpd_show(struct vty *vty, const char *name, bool stats,
		      bool want_json)
{
	struct lacp_group *group;
	json_object *json = NULL;
	bool found = false;

	if (want_json)
		json = json_object_new_object();

	if (name) {
		group = lacpd_show_group_lookup(name);
		if (!group || group->static_mode) {
			if (json)
				vty_json(vty, json);
			else
				vty_out(vty, "%% LACP aggregator %s not found\n",
					name);
			return CMD_WARNING;
		}
		lacpd_show_group(vty, group, stats, json);
		found = true;
	} else {
		for (group = lacpd_groups; group; group = group->next) {
			if (group->static_mode)
				continue;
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

DEFPY(show_etherchannel_summary, show_etherchannel_summary_cmd,
      "show etherchannel summary [json$json]",
      SHOW_STR
      "EtherChannel information\n"
      "One-line summary per channel group\n"
      JSON_STR)
{
	lacpd_show_etherchannel_summary(vty, !!json);
	return CMD_SUCCESS;
}

DEFPY(show_etherchannel_group, show_etherchannel_group_cmd,
      "show etherchannel (1-4096)$id <port-channel|detail>$kind [json$json]",
      SHOW_STR
      "EtherChannel information\n"
      "Channel group number\n"
      "Port-channel information\n"
      "Detailed information\n"
      JSON_STR)
{
	struct lacp_group *group = lacpd_group_lookup_id(id);

	if (!group) {
		vty_out(vty, "%% EtherChannel group %u not found\n", (unsigned)id);
		return CMD_WARNING;
	}

	if (json) {
		json_object *j = json_object_new_object();
		lacpd_show_group(vty, group, false, j);
		vty_json(vty, j);
	} else {
		lacpd_show_etherchannel_detail(vty, group);
	}
	return CMD_SUCCESS;
}

DEFPY(show_etherchannel_load_balance, show_etherchannel_load_balance_cmd,
      "show etherchannel load-balance",
      SHOW_STR
      "EtherChannel information\n"
      "Load-balancing configuration\n")
{
	vty_out(vty, "EtherChannel Load-Balancing Configuration:\n");
	vty_out(vty, "  src-dst-ip\n");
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

DEFPY(debug_etherchannel, debug_etherchannel_cmd,
      "[no$no] debug etherchannel",
      NO_STR
      "Debugging functions\n"
      "EtherChannel events\n")
{
	lacpd_debug = !no;
	vty_out(vty, "EtherChannel debugging is %s\n",
		lacpd_debug ? "on" : "off");
	return CMD_SUCCESS;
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

	/*
	 * channel-group 配置已移交 zebra（zebra 拥有 channel-group 配置与
	 * agg 端口，经 ZEBRA_LACP_CFG 通知 lacpd 维护 LACP 协议状态）；
	 * lacpd 不再安装同名 CLI，避免与 zebra 冲突。命令定义保留不删，
	 * 仅取消安装（开源代码最小改动）。
	 */
	/* install_element(INTERFACE_NODE, &channel_group_cmd); */
	/* install_element(INTERFACE_NODE, &no_channel_group_cmd); */
	install_element(INTERFACE_NODE, &channel_protocol_cmd);
	install_element(INTERFACE_NODE, &lacp_port_priority_cmd);
	install_element(INTERFACE_NODE, &lacp_rate_cmd);

	install_element(VIEW_NODE, &show_etherchannel_summary_cmd);
	install_element(VIEW_NODE, &show_etherchannel_group_cmd);
	install_element(VIEW_NODE, &show_etherchannel_load_balance_cmd);
	install_element(VIEW_NODE, &show_lacp_cmd);
	install_element(VIEW_NODE, &show_lacp_statistics_cmd);
	install_element(ENABLE_NODE, &debug_etherchannel_cmd);
	install_element(CONFIG_NODE, &debug_etherchannel_cmd);
	install_element(ENABLE_NODE, &debug_lacp_cmd);
	install_element(CONFIG_NODE, &debug_lacp_cmd);
}
