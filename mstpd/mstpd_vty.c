// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * mstpd CLI and show commands.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <asm/byteorder.h>
#include <linux/if_bridge.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "vty.h"

#include "mstpd.h"

#include "mstpd/mstpd_vty_clippy.c"

static void mstpd_apply(void)
{
	mstpd_apply_config();
}

static void mstpd_apply_bridge(void)
{
	mstpd_apply_bridge_config();
}

static struct mstpd_port_cfg *mstpd_vty_port(struct vty *vty)
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);

	if (!ifp)
		return NULL;
	return mstpd_port_get(ifp->name);
}

static int mstpd_parse_vlan_list(const char *list, uint8_t *map)
{
	char *copy, *tok, *saveptr;
	int i;

	memset(map, 0, MSTPD_VLAN_BYTES);
	copy = XSTRDUP(MTYPE_TMP, list);
	tok = strtok_r(copy, ", ", &saveptr);
	while (tok) {
		char *dash = strchr(tok, '-');
		long a, b, v;

		if (dash) {
			*dash = '\0';
			a = strtol(tok, NULL, 10);
			b = strtol(dash + 1, NULL, 10);
		} else {
			a = b = strtol(tok, NULL, 10);
		}
		if (a < 1 || b > MSTPD_MAX_VLAN || a > b) {
			XFREE(MTYPE_TMP, copy);
			return -1;
		}
		for (v = a; v <= b; v++)
			map[v / 8] |= (1u << (v % 8));
		tok = strtok_r(NULL, ", ", &saveptr);
	}
	XFREE(MTYPE_TMP, copy);
	(void)i;
	return 0;
}

DEFPY(mstp_enable, mstp_enable_cmd,
      "[no$no] spanning-tree",
      NO_STR
      "Spanning Tree Protocol\n")
{
	mstpd_global.enabled = !no;
	mstpd_apply();
	return CMD_SUCCESS;
}

DEFPY(mstp_mode, mstp_mode_cmd,
      "[no$no] spanning-tree mode <stp|rstp|mstp>$mode",
      NO_STR
      "Spanning Tree Protocol\n"
      "Protocol mode\n"
      "802.1D STP\n"
      "802.1w RSTP\n"
      "802.1Q MSTP\n")
{
	if (no)
		mstpd_global.mode = protoMSTP;
	else if (!strcmp(mode, "stp"))
		mstpd_global.mode = protoSTP;
	else if (!strcmp(mode, "rstp"))
		mstpd_global.mode = protoRSTP;
	else
		mstpd_global.mode = protoMSTP;
	mstpd_apply();
	return CMD_SUCCESS;
}

DEFPY(mstp_priority, mstp_priority_cmd,
      "[no$no] spanning-tree priority (0-61440)$priority",
      NO_STR
      "Spanning Tree Protocol\n"
      "Bridge priority\n"
      "Bridge priority value\n")
{
	if (!no && priority % 4096) {
		vty_out(vty, "%% Bridge priority must be a multiple of 4096\n");
		return CMD_WARNING;
	}
	mstpd_global.priority = no ? 32768 : priority;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_hello, mstp_hello_cmd,
      "[no$no] spanning-tree hello-time (1-10)$value",
      NO_STR
      "Spanning Tree Protocol\n"
      "Hello time\n"
      "Hello time in seconds\n")
{
	mstpd_global.hello_time = no ? 2 : value;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_max_age, mstp_max_age_cmd,
      "[no$no] spanning-tree max-age (6-40)$value",
      NO_STR
      "Spanning Tree Protocol\n"
      "Maximum age\n"
      "Maximum age in seconds\n")
{
	mstpd_global.max_age = no ? 20 : value;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_forward_time, mstp_forward_time_cmd,
      "[no$no] spanning-tree forward-time (4-30)$value",
      NO_STR
      "Spanning Tree Protocol\n"
      "Forward delay\n"
      "Forward delay in seconds\n")
{
	mstpd_global.forward_delay = no ? 15 : value;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_max_hops, mstp_max_hops_cmd,
      "[no$no] spanning-tree max-hops (1-40)$value",
      NO_STR
      "Spanning Tree Protocol\n"
      "Maximum hops\n"
      "Maximum hops value\n")
{
	mstpd_global.max_hops = no ? 20 : value;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_tx_hold, mstp_tx_hold_cmd,
      "[no$no] spanning-tree transmit-hold-count (1-10)$value",
      NO_STR
      "Spanning Tree Protocol\n"
      "Transmit hold count\n"
      "Transmit hold count value\n")
{
	mstpd_global.tx_hold_count = no ? 6 : value;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_region_name, mstp_region_name_cmd,
      "[no$no] spanning-tree region name WORD$name",
      NO_STR
      "Spanning Tree Protocol\n"
      "MST region\n"
      "Region name\n"
      "Region name string\n")
{
	if (no) {
		mstpd_global.region_name[0] = '\0';
		mstpd_global.region_name_set = false;
	} else {
		snprintf(mstpd_global.region_name,
			 sizeof(mstpd_global.region_name), "%s", name);
		mstpd_global.region_name_set = true;
	}
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_region_revision, mstp_region_revision_cmd,
      "[no$no] spanning-tree region revision (0-65535)$revision",
      NO_STR
      "Spanning Tree Protocol\n"
      "MST region\n"
      "Revision level\n"
      "Revision value\n")
{
	mstpd_global.revision = no ? 0 : revision;
	mstpd_global.revision_set = !no;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_mst_vlan, mstp_mst_vlan_cmd,
      "spanning-tree mst (1-64)$mstid vlan WORD$vlanlist",
      "Spanning Tree Protocol\n"
      "Multiple Spanning Tree instance\n"
      "MST instance id\n"
      "VLAN mapping\n"
      "VLAN list (e.g. 10,20-30)\n")
{
	struct mstpd_msti *msti = &mstpd_global.msti[mstid];
	uint8_t map[MSTPD_VLAN_BYTES];

	if (mstpd_parse_vlan_list(vlanlist, map) < 0) {
		vty_out(vty, "%% Invalid VLAN list: %s\n", vlanlist);
		return CMD_WARNING;
	}
	msti->used = true;
	msti->mstid = mstid;
	memcpy(msti->vlan_map, map, sizeof(map));
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(no_mstp_mst_vlan, no_mstp_mst_vlan_cmd,
      "no spanning-tree mst (1-64)$mstid vlan WORD$vlanlist",
      NO_STR
      "Spanning Tree Protocol\n"
      "Multiple Spanning Tree instance\n"
      "MST instance id\n"
      "VLAN mapping\n"
      "VLAN list\n")
{
	struct mstpd_msti *msti = &mstpd_global.msti[mstid];
	uint8_t map[MSTPD_VLAN_BYTES];
	unsigned int i;

	if (mstpd_parse_vlan_list(vlanlist, map) < 0) {
		vty_out(vty, "%% Invalid VLAN list: %s\n", vlanlist);
		return CMD_WARNING;
	}
	for (i = 0; i < sizeof(map); i++)
		msti->vlan_map[i] &= ~map[i];
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

DEFPY(mstp_mst_priority, mstp_mst_priority_cmd,
      "[no$no] spanning-tree mst (1-64)$mstid priority (0-61440)$priority",
      NO_STR
      "Spanning Tree Protocol\n"
      "Multiple Spanning Tree instance\n"
      "MST instance id\n"
      "Bridge priority\n"
      "Bridge priority value\n")
{
	if (!no && priority % 4096) {
		vty_out(vty, "%% Bridge priority must be a multiple of 4096\n");
		return CMD_WARNING;
	}
	mstpd_global.msti[mstid].used = !no;
	mstpd_global.msti[mstid].mstid = mstid;
	mstpd_global.msti[mstid].priority = no ? 8 : priority / 4096;
	mstpd_apply_bridge();
	return CMD_SUCCESS;
}

/* Interface commands */

DEFPY(mstp_if_enable, mstp_if_enable_cmd,
      "[no$no] spanning-tree",
      NO_STR
      "Spanning Tree Protocol\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	if (no) {
		mstpd_port_delete(port);
	} else {
		port->configured = true;
		mstpd_port_apply(port);
	}
	return CMD_SUCCESS;
}

DEFPY(mstp_port_priority, mstp_port_priority_cmd,
      "[no$no] spanning-tree port-priority (0-240)$priority",
      NO_STR
      "Spanning Tree Protocol\n"
      "Port priority\n"
      "Port priority value\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->port_priority = no ? 128 : priority;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_path_cost, mstp_path_cost_cmd,
      "[no$no] spanning-tree path-cost (0-200000000)$cost",
      NO_STR
      "Spanning Tree Protocol\n"
      "Path cost\n"
      "Path cost value (0 = auto)\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->path_cost = no ? 0 : cost;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_edge, mstp_edge_cmd,
      "[no$no] spanning-tree edge-port",
      NO_STR
      "Spanning Tree Protocol\n"
      "Configure as edge port\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->edge_port = !no;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_link_type, mstp_link_type_cmd,
      "[no$no] spanning-tree link-type <point-to-point|shared|auto>$type",
      NO_STR
      "Spanning Tree Protocol\n"
      "Link type\n"
      "Point-to-point link\n"
      "Shared link\n"
      "Auto detect\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	if (no)
		port->p2p = p2pAuto;
	else if (!strcmp(type, "point-to-point"))
		port->p2p = p2pForceTrue;
	else if (!strcmp(type, "shared"))
		port->p2p = p2pForceFalse;
	else
		port->p2p = p2pAuto;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_bpdu_guard, mstp_bpdu_guard_cmd,
      "[no$no] spanning-tree bpdu-guard",
      NO_STR
      "Spanning Tree Protocol\n"
      "BPDU guard\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->bpdu_guard = !no;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_bpdu_filter, mstp_bpdu_filter_cmd,
      "[no$no] spanning-tree bpdu-filter",
      NO_STR
      "Spanning Tree Protocol\n"
      "BPDU filter\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->bpdu_filter = !no;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_root_guard, mstp_root_guard_cmd,
      "[no$no] spanning-tree guard root",
      NO_STR
      "Spanning Tree Protocol\n"
      "Guard\n"
      "Root guard\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->root_guard = !no;
	mstpd_port_apply(port);
	return CMD_SUCCESS;
}

DEFPY(mstp_mcheck, mstp_mcheck_cmd,
      "spanning-tree mcheck",
      "Spanning Tree Protocol\n"
      "Force protocol migration check\n")
{
	struct mstpd_port_cfg *port = mstpd_vty_port(vty);

	if (!port || !port->prt)
		return CMD_WARNING;
	(void)MSTP_IN_port_mcheck(port->prt);
	mstpd_sync_port_state(port);
	return CMD_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Show
 * ------------------------------------------------------------------------- */

const char *mstpd_state_str(int state)
{
	switch (state) {
	case BR_STATE_DISABLED:
		return "disabled";
	case BR_STATE_LISTENING:
		return "listening";
	case BR_STATE_LEARNING:
		return "learning";
	case BR_STATE_FORWARDING:
		return "forwarding";
	case BR_STATE_BLOCKING:
		return "blocking";
	}
	return "unknown";
}

const char *mstpd_role_str(port_role_t role)
{
	switch (role) {
	case roleDisabled:
		return "disabled";
	case roleRoot:
		return "root";
	case roleDesignated:
		return "designated";
	case roleAlternate:
		return "alternate";
	case roleBackup:
		return "backup";
	case roleMaster:
		return "master";
	}
	return "unknown";
}

static void mstpd_show_bridge_text(struct vty *vty)
{
	CIST_BridgeStatus st;
	tree_t *tree;

	if (!mstpd_bridge || !mstpd_global.enabled) {
		vty_out(vty, "Spanning tree is disabled\n");
		return;
	}

	MSTP_IN_get_cist_bridge_status(mstpd_bridge, &st);
	vty_out(vty, "Bridge: mstpd  Protocol: %s  Enabled: %s\n",
		st.protocol_version == protoMSTP
			? "mstp"
			: (st.protocol_version == protoRSTP ? "rstp" : "stp"),
		st.enabled ? "yes" : "no");
	vty_out(vty, "Bridge ID: %04x.%02x%02x%02x%02x%02x%02x  Root ID: %04x.%02x%02x%02x%02x%02x%02x\n",
		ntohs(st.bridge_id.s.priority) >> 4,
		st.bridge_id.s.mac_address[0], st.bridge_id.s.mac_address[1],
		st.bridge_id.s.mac_address[2], st.bridge_id.s.mac_address[3],
		st.bridge_id.s.mac_address[4], st.bridge_id.s.mac_address[5],
		ntohs(st.designated_root.s.priority) >> 4,
		st.designated_root.s.mac_address[0],
		st.designated_root.s.mac_address[1],
		st.designated_root.s.mac_address[2],
		st.designated_root.s.mac_address[3],
		st.designated_root.s.mac_address[4],
		st.designated_root.s.mac_address[5]);
	vty_out(vty, "Root path cost: %u  Topology changes: %u\n",
		st.root_path_cost, st.topology_change_count);
	vty_out(vty, "Hello: %u  Max Age: %u  Forward Delay: %u  Max Hops: %u\n",
		st.bridge_hello_time, st.bridge_max_age,
		st.bridge_forward_delay, st.max_hops);
	vty_out(vty, "\n%-10s %-12s %-12s %-8s %-10s\n", "Port", "Role",
		"State", "P2P", "Edge");
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		CIST_PortStatus ps;
		if (!port->prt)
			continue;
		MSTP_IN_get_cist_port_status(port->prt, &ps);
		vty_out(vty, "%-10s %-12s %-12s %-8s %-10s\n",
			port->name, mstpd_role_str(ps.role),
			mstpd_state_str(ps.state), ps.oper_p2p ? "yes" : "no",
			ps.oper_edge_port ? "yes" : "no");
	}
	vty_out(vty, "\nMST instances:\n");
	list_for_each_entry(tree, &mstpd_bridge->trees, bridge_list) {
		MSTI_BridgeStatus mst;
		if (__be16_to_cpu(tree->MSTID) == 0)
			continue;
		MSTP_IN_get_msti_bridge_status(tree, &mst);
		vty_out(vty, "  MST%u  Root: %02x%02x%02x%02x%02x%02x\n",
			__be16_to_cpu(tree->MSTID),
			mst.regional_root.s.mac_address[0],
			mst.regional_root.s.mac_address[1],
			mst.regional_root.s.mac_address[2],
			mst.regional_root.s.mac_address[3],
			mst.regional_root.s.mac_address[4],
			mst.regional_root.s.mac_address[5]);
	}
}

DEFPY(show_mstp, show_mstp_cmd,
      "show spanning-tree [json$json]",
      SHOW_STR
      "Spanning Tree Protocol\n"
      JSON_STR)
{
	json_object *j = NULL;

	if (json)
		j = json_object_new_object();
	if (j) {
		json_object_boolean_add(j, "enabled", mstpd_global.enabled);
		json_object_string_add(j, "mode",
				       mstpd_global.mode == protoMSTP
					       ? "mstp"
					       : (mstpd_global.mode == protoRSTP
							  ? "rstp"
							  : "stp"));
		vty_json(vty, j);
		return CMD_SUCCESS;
	}
	mstpd_show_bridge_text(vty);
	return CMD_SUCCESS;
}

DEFPY(show_mstp_interface, show_mstp_interface_cmd,
      "show spanning-tree interface IFNAME$ifname [json$json]",
      SHOW_STR
      "Spanning Tree Protocol\n"
      "Interface information\n"
      "Interface name\n"
      JSON_STR)
{
	struct mstpd_port_cfg *port = mstpd_port_find(ifname);
	CIST_PortStatus ps;

	if (!port || !port->prt) {
		vty_out(vty, "%% Interface %s is not running spanning-tree\n",
			ifname);
		return CMD_WARNING;
	}
	MSTP_IN_get_cist_port_status(port->prt, &ps);
	if (json) {
		json_object *j = json_object_new_object();
		json_object_string_add(j, "interface", port->name);
		json_object_string_add(j, "role", mstpd_role_str(ps.role));
		json_object_string_add(j, "state", mstpd_state_str(ps.state));
		json_object_int_add(j, "portId", ntohs(ps.port_id));
		json_object_int_add(j, "pathCost",
				    ps.external_port_path_cost);
		json_object_boolean_add(j, "edge", ps.oper_edge_port);
		json_object_boolean_add(j, "p2p", ps.oper_p2p);
		json_object_int_add(j, "rxBpdu", ps.num_rx_bpdu);
		json_object_int_add(j, "txBpdu", ps.num_tx_bpdu);
		vty_json(vty, j);
	} else {
		vty_out(vty, "Interface %s\n", port->name);
		vty_out(vty, "  Role: %s  State: %s\n",
			mstpd_role_str(ps.role), mstpd_state_str(ps.state));
		vty_out(vty, "  Port ID: %u  Path cost: %u\n",
			ntohs(ps.port_id), ps.external_port_path_cost);
		vty_out(vty, "  Edge: %s  P2P: %s  RX BPDU: %u  TX BPDU: %u\n",
			ps.oper_edge_port ? "yes" : "no",
			ps.oper_p2p ? "yes" : "no", ps.num_rx_bpdu,
			ps.num_tx_bpdu);
	}
	return CMD_SUCCESS;
}

DEFPY(show_mstp_mst, show_mstp_mst_cmd,
      "show spanning-tree mst (0-64)$mstid [json$json]",
      SHOW_STR
      "Spanning Tree Protocol\n"
      "MST instance\n"
      "MST instance id (0 = CIST)\n"
      JSON_STR)
{
	tree_t *tree = NULL;
	MSTI_BridgeStatus ms;
	json_object *j = NULL;

	if (mstid == 0) {
		if (!mstpd_bridge)
			return CMD_WARNING;
		if (json) {
			j = json_object_new_object();
			json_object_int_add(j, "mstid", 0);
			vty_json(vty, j);
		} else
			mstpd_show_bridge_text(vty);
		return CMD_SUCCESS;
	} else {
		__be16 want = __cpu_to_be16(mstid);

		list_for_each_entry(tree, &mstpd_bridge->trees, bridge_list)
			if (tree->MSTID == want)
				break;
		if (!tree || tree->MSTID != want) {
			vty_out(vty, "%% MST%u does not exist\n", mstid);
			return CMD_WARNING;
		}
		MSTP_IN_get_msti_bridge_status(tree, &ms);
	}

	if (json) {
		j = json_object_new_object();
		json_object_int_add(j, "mstid", mstid);
		json_object_string_add(j, "root",
				       "see show spanning-tree");
		vty_json(vty, j);
		return CMD_SUCCESS;
	}

	vty_out(vty, "MST%u  Bridge: %02x%02x%02x%02x%02x%02x  root port %u\n",
		mstid, ms.bridge_id.s.mac_address[0],
		ms.bridge_id.s.mac_address[1], ms.bridge_id.s.mac_address[2],
		ms.bridge_id.s.mac_address[3], ms.bridge_id.s.mac_address[4],
		ms.bridge_id.s.mac_address[5], ntohs(ms.root_port_id));
	vty_out(vty, "  Root: %02x%02x%02x%02x%02x%02x  internal cost %u\n",
		ms.regional_root.s.mac_address[0],
		ms.regional_root.s.mac_address[1],
		ms.regional_root.s.mac_address[2],
		ms.regional_root.s.mac_address[3],
		ms.regional_root.s.mac_address[4],
		ms.regional_root.s.mac_address[5], ms.internal_path_cost);
	vty_out(vty, "  %-10s %-12s %-12s\n", "Port", "Role", "State");
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		per_tree_port_t *ptp;
		MSTI_PortStatus ps;
		if (!port->prt)
			continue;
		list_for_each_entry(ptp, &port->prt->trees, port_list)
			if (ptp->tree == tree)
				break;
		if (!ptp || ptp->tree != tree)
			continue;
		MSTP_IN_get_msti_port_status(ptp, &ps);
		vty_out(vty, "  %-10s %-12s %-12s\n", port->name,
			mstpd_role_str(ps.role), mstpd_state_str(ps.state));
	}
	return CMD_SUCCESS;
}

DEFPY(clear_mstp_counters, clear_mstp_counters_cmd,
      "clear spanning-tree counters [interface IFNAME$ifname]",
      CLEAR_STR
      "Spanning Tree Protocol\n"
      "Counters\n"
      "Interface information\n"
      "Interface name\n")
{
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		if (!port->prt || (ifname && strcmp(ifname, port->name)))
			continue;
		port->prt->num_rx_bpdu = 0;
		port->prt->num_tx_bpdu = 0;
		port->prt->num_rx_tcn = 0;
		port->prt->num_tx_tcn = 0;
	}
	return CMD_SUCCESS;
}

DEFPY(show_mstp_stats, show_mstp_stats_cmd,
      "show spanning-tree statistics [interface IFNAME$ifname] [json$json]",
      SHOW_STR
      "Spanning Tree Protocol\n"
      "Statistics\n"
      "Interface information\n"
      "Interface name\n"
      JSON_STR)
{
	json_object *j = NULL;

	if (json)
		j = json_object_new_object();
	if (!json)
		vty_out(vty, "%-10s %-8s %-8s %-8s %-8s\n", "Port", "RX", "TX",
			"RXN", "TXN");
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		CIST_PortStatus ps;
		if (!port->prt || (ifname && strcmp(ifname, port->name)))
			continue;
		MSTP_IN_get_cist_port_status(port->prt, &ps);
		if (j) {
			json_object *pj = json_object_new_object();
			json_object_object_add(j, port->name, pj);
			json_object_int_add(pj, "rxBpdu", ps.num_rx_bpdu);
			json_object_int_add(pj, "txBpdu", ps.num_tx_bpdu);
			json_object_int_add(pj, "rxTcn", ps.num_rx_tcn);
			json_object_int_add(pj, "txTcn", ps.num_tx_tcn);
		} else
			vty_out(vty, "%-10s %-8u %-8u %-8u %-8u\n",
				port->name, ps.num_rx_bpdu, ps.num_tx_bpdu,
				ps.num_rx_tcn, ps.num_tx_tcn);
	}
	if (j)
		vty_json(vty, j);
	return CMD_SUCCESS;
}

DEFPY(mstp_debug, mstp_debug_cmd,
      "[no$no] debug spanning-tree",
      NO_STR
      "Debugging functions\n"
      "Spanning Tree debugging\n")
{
	mstpd_debug = !no;
	log_level = mstpd_debug ? 3 : 2;
	vty_out(vty, "Spanning-tree debugging is %s\n",
		mstpd_debug ? "on" : "off");
	return CMD_SUCCESS;
}

/* -------------------------------------------------------------------------
 * Configuration output
 * ------------------------------------------------------------------------- */

static void mstpd_vlan_map_string(const struct mstpd_msti *msti, char *buf,
				 size_t len)
{
	size_t used = 0;
	int start = 0, prev = 0;

	buf[0] = '\0';
	for (int v = 1; v <= MSTPD_MAX_VLAN; v++) {
		if (!mstpd_vlan_map_test(msti, v)) {
			if (start) {
				int n;
				if (start == prev)
					n = snprintf(buf + used, len - used,
						     "%s%d", used ? "," : "",
						     start);
				else
					n = snprintf(buf + used, len - used,
						     "%s%d-%d", used ? "," : "",
						     start, prev);
				if (n > 0)
					used += MIN((size_t)n, len - used - 1);
				start = 0;
			}
			continue;
		}
		if (!start)
			start = prev = v;
		else if (v == prev + 1)
			prev = v;
		else {
			int n;
			if (start == prev)
				n = snprintf(buf + used, len - used, "%s%d",
					     used ? "," : "", start);
			else
				n = snprintf(buf + used, len - used, "%s%d-%d",
					     used ? "," : "", start, prev);
			if (n > 0)
				used += MIN((size_t)n, len - used - 1);
			start = prev = v;
		}
	}
	if (start) {
		int n;
		if (start == prev)
			n = snprintf(buf + used, len - used, "%s%d",
				     used ? "," : "", start);
		else
			n = snprintf(buf + used, len - used, "%s%d-%d",
				     used ? "," : "", start, prev);
		(void)n;
	}
}

int mstpd_config_write(struct vty *vty)
{
	int lines = 0;

	if (mstpd_global.enabled) {
		vty_out(vty, "spanning-tree\n");
		lines++;
	}
	if (mstpd_global.mode != protoMSTP) {
		vty_out(vty, "spanning-tree mode %s\n",
			mstpd_global.mode == protoSTP ? "stp" : "rstp");
		lines++;
	}
	if (mstpd_global.priority != 32768) {
		vty_out(vty, "spanning-tree priority %u\n",
			mstpd_global.priority);
		lines++;
	}
	if (mstpd_global.hello_time != 2) {
		vty_out(vty, "spanning-tree hello-time %u\n",
			mstpd_global.hello_time);
		lines++;
	}
	if (mstpd_global.max_age != 20) {
		vty_out(vty, "spanning-tree max-age %u\n",
			mstpd_global.max_age);
		lines++;
	}
	if (mstpd_global.forward_delay != 15) {
		vty_out(vty, "spanning-tree forward-time %u\n",
			mstpd_global.forward_delay);
		lines++;
	}
	if (mstpd_global.max_hops != 20) {
		vty_out(vty, "spanning-tree max-hops %u\n",
			mstpd_global.max_hops);
		lines++;
	}
	if (mstpd_global.region_name_set) {
		vty_out(vty, "spanning-tree region name %s\n",
			mstpd_global.region_name);
		lines++;
	}
	if (mstpd_global.revision_set) {
		vty_out(vty, "spanning-tree region revision %u\n",
			mstpd_global.revision);
		lines++;
	}
	for (int i = 1; i <= MAX_STANDARD_MSTIS; i++) {
		struct mstpd_msti *msti = &mstpd_global.msti[i];
		char vlist[1024];

		if (!msti->used)
			continue;
		vty_out(vty, "spanning-tree mst %u priority %u\n", msti->mstid,
			msti->priority * 4096);
		mstpd_vlan_map_string(msti, vlist, sizeof(vlist));
		if (vlist[0])
			vty_out(vty, "spanning-tree mst %u vlan %s\n",
				msti->mstid, vlist);
		lines += 2;
	}

	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		if (!port->configured || !port->name[0])
			continue;
		vty_frame(vty, "!\n");
		vty_frame(vty, "interface %s\n", port->name);
		vty_out(vty, " spanning-tree\n");
		if (port->port_priority != 128) {
			vty_out(vty, " spanning-tree port-priority %u\n",
				port->port_priority);
			lines++;
		}
		if (port->path_cost) {
			vty_out(vty, " spanning-tree path-cost %u\n",
				port->path_cost);
			lines++;
		}
		if (port->edge_port) {
			vty_out(vty, " spanning-tree edge-port\n");
			lines++;
		}
		if (port->p2p != p2pAuto) {
			vty_out(vty, " spanning-tree link-type %s\n",
				port->p2p == p2pForceTrue ? "point-to-point"
							 : "shared");
			lines++;
		}
		if (port->bpdu_guard) {
			vty_out(vty, " spanning-tree bpdu-guard\n");
			lines++;
		}
		if (port->bpdu_filter) {
			vty_out(vty, " spanning-tree bpdu-filter\n");
			lines++;
		}
		if (port->root_guard) {
			vty_out(vty, " spanning-tree guard root\n");
			lines++;
		}
		vty_endframe(vty, "exit\n!\n");
	}

	return lines;
}

void mstpd_vty_init(void)
{
	install_element(CONFIG_NODE, &mstp_enable_cmd);
	install_element(CONFIG_NODE, &mstp_mode_cmd);
	install_element(CONFIG_NODE, &mstp_priority_cmd);
	install_element(CONFIG_NODE, &mstp_hello_cmd);
	install_element(CONFIG_NODE, &mstp_max_age_cmd);
	install_element(CONFIG_NODE, &mstp_forward_time_cmd);
	install_element(CONFIG_NODE, &mstp_max_hops_cmd);
	install_element(CONFIG_NODE, &mstp_tx_hold_cmd);
	install_element(CONFIG_NODE, &mstp_region_name_cmd);
	install_element(CONFIG_NODE, &mstp_region_revision_cmd);
	install_element(CONFIG_NODE, &mstp_mst_vlan_cmd);
	install_element(CONFIG_NODE, &no_mstp_mst_vlan_cmd);
	install_element(CONFIG_NODE, &mstp_mst_priority_cmd);

	install_element(INTERFACE_NODE, &mstp_if_enable_cmd);
	install_element(INTERFACE_NODE, &mstp_port_priority_cmd);
	install_element(INTERFACE_NODE, &mstp_path_cost_cmd);
	install_element(INTERFACE_NODE, &mstp_edge_cmd);
	install_element(INTERFACE_NODE, &mstp_link_type_cmd);
	install_element(INTERFACE_NODE, &mstp_bpdu_guard_cmd);
	install_element(INTERFACE_NODE, &mstp_bpdu_filter_cmd);
	install_element(INTERFACE_NODE, &mstp_root_guard_cmd);
	install_element(INTERFACE_NODE, &mstp_mcheck_cmd);

	install_element(VIEW_NODE, &show_mstp_cmd);
	install_element(VIEW_NODE, &show_mstp_interface_cmd);
	install_element(VIEW_NODE, &show_mstp_mst_cmd);
	install_element(VIEW_NODE, &show_mstp_stats_cmd);
	install_element(ENABLE_NODE, &clear_mstp_counters_cmd);
	install_element(ENABLE_NODE, &mstp_debug_cmd);
	install_element(CONFIG_NODE, &mstp_debug_cmd);
}
