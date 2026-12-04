// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LLDP CLI and show commands (Cisco-style).
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <time.h>
#include <inttypes.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "vty.h"

#include "lldpd.h"

#include "lldpd/lldpd_vty_clippy.c"

static uint32_t lldp_tlv_bit(const char *name)
{
	if (!strcmp(name, "management-address"))
		return LLDP_TLV_BIT_MGMT_ADDR;
	if (!strcmp(name, "port-description"))
		return LLDP_TLV_BIT_PORT_DESCR;
	if (!strcmp(name, "system-capabilities"))
		return LLDP_TLV_BIT_SYS_CAP;
	if (!strcmp(name, "system-description"))
		return LLDP_TLV_BIT_SYS_DESCR;
	if (!strcmp(name, "system-name"))
		return LLDP_TLV_BIT_SYS_NAME;
	return 0;
}

static const char *lldp_tlv_name(uint32_t bit)
{
	switch (bit) {
	case LLDP_TLV_BIT_MGMT_ADDR:
		return "management-address";
	case LLDP_TLV_BIT_PORT_DESCR:
		return "port-description";
	case LLDP_TLV_BIT_SYS_CAP:
		return "system-capabilities";
	case LLDP_TLV_BIT_SYS_DESCR:
		return "system-description";
	case LLDP_TLV_BIT_SYS_NAME:
		return "system-name";
	default:
		return "unknown";
	}
}

static const char *lldpd_tx_state_str(enum lldpd_tx_state state)
{
	switch (state) {
	case LLDP_TX_REINIT:
		return "REINIT";
	case LLDP_TX_FAST:
		return "FAST_START";
	case LLDP_TX_ACTIVE:
		return "ACTIVE";
	case LLDP_TX_DISABLED:
	default:
		return "DISABLED";
	}
}

static const char *lldpd_cap_str(uint16_t caps, char *buf, size_t len)
{
	size_t pos = 0;
	struct {
		uint16_t bit;
		char c;
	} map[] = {
		{LLDP_CAP_ROUTER, 'R'}, {LLDP_CAP_BRIDGE, 'B'},
		{LLDP_CAP_TELEPHONE, 'T'}, {LLDP_CAP_DOCSIS, 'C'},
		{LLDP_CAP_WLAN, 'W'}, {LLDP_CAP_REPEATER, 'P'},
		{LLDP_CAP_STATION, 'S'}, {LLDP_CAP_OTHER, 'O'},
	};

	buf[0] = '\0';
	for (size_t i = 0; i < array_size(map); i++) {
		if (!(caps & map[i].bit))
			continue;
		if (pos + 1 < len) {
			if (pos)
				buf[pos++] = ',';
			buf[pos++] = map[i].c;
			buf[pos] = '\0';
		}
	}
	if (!pos)
		snprintf(buf, len, "O");
	return buf;
}

static const char *lldpd_id_str(uint8_t subtype, const char *id, int id_len,
				char *buf, size_t len)
{
	if (!id || id_len <= 0) {
		snprintf(buf, len, "unknown");
		return buf;
	}

	if (subtype == LLDP_CHASSISID_SUBTYPE_LLADDR ||
	    subtype == LLDP_PORTID_SUBTYPE_LLADDR || id_len == 6) {
		snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
			 (uint8_t)id[0], (uint8_t)id[1], (uint8_t)id[2],
			 (uint8_t)id[3], (uint8_t)id[4], (uint8_t)id[5]);
		return buf;
	}

	snprintf(buf, len, "%.*s", id_len, id);
	return buf;
}

static void lldpd_show_neighbor(struct vty *vty, struct lldpd_hardware *hw,
				struct lldpd_port *port, bool detail)
{
	struct lldpd_chassis *chassis = port->p_chassis;
	char cid[128], pid[128], cap[32];
	time_t now = time(NULL);
	long remaining = (long)port->p_ttl - (long)(now - port->p_lastupdate);
	struct lldpd_mgmt *mgmt;
	bool first;

	if (remaining < 0)
		remaining = 0;

	lldpd_id_str(chassis->c_id_subtype, chassis->c_id, chassis->c_id_len,
		     cid, sizeof(cid));
	lldpd_id_str(port->p_id_subtype, port->p_id, port->p_id_len, pid,
		     sizeof(pid));

	if (!detail) {
		vty_out(vty, "%-20s %-15s %-10ld %-15s %s\n",
			chassis->c_name && *chassis->c_name ? chassis->c_name
							   : cid,
			hw->h_ifname, remaining,
			lldpd_cap_str(chassis->c_cap_enabled, cap, sizeof(cap)),
			pid);
		return;
	}

	vty_out(vty, "Local Intf: %s\n", hw->h_ifname);
	vty_out(vty, "Chassis id: %s\n", cid);
	vty_out(vty, "Port id: %s\n", pid);
	if (port->p_descr && *port->p_descr)
		vty_out(vty, "Port Description: %s\n", port->p_descr);
	if (chassis->c_name && *chassis->c_name)
		vty_out(vty, "System Name: %s\n", chassis->c_name);
	if (chassis->c_descr && *chassis->c_descr)
		vty_out(vty, "System Description:\n    %s\n",
			chassis->c_descr);
	vty_out(vty, "Time remaining: %ld seconds\n", remaining);
	vty_out(vty, "System Capabilities: %s\n",
		lldpd_cap_str(chassis->c_cap_available, cap, sizeof(cap)));
	vty_out(vty, "Enabled Capabilities: %s\n",
		lldpd_cap_str(chassis->c_cap_enabled, cap, sizeof(cap)));

	first = true;
	TAILQ_FOREACH (mgmt, &chassis->c_mgmt, m_entries) {
		char abuf[INET6_ADDRSTRLEN] = {};

		if (first) {
			vty_out(vty, "Management Addresses:\n");
			first = false;
		}
		if (mgmt->m_family == LLDPD_AF_IPV4)
			inet_ntop(AF_INET, &mgmt->m_addr.inet, abuf,
				  sizeof(abuf));
		else if (mgmt->m_family == LLDPD_AF_IPV6)
			inet_ntop(AF_INET6, &mgmt->m_addr.inet6, abuf,
				  sizeof(abuf));
		vty_out(vty, "    IP: %s\n", abuf);
	}
	if (first)
		vty_out(vty, "Management Addresses: none\n");

#ifdef ENABLE_DOT3
	vty_out(vty, "Auto Negotiation - %s, %s\n",
		port->p_macphy.autoneg_support ? "supported" : "not supported",
		port->p_macphy.autoneg_enabled ? "enabled" : "disabled");
	vty_out(vty, "Media Attachment Unit type: %u\n",
		port->p_macphy.mau_type);
#endif
#ifdef ENABLE_DOT1
	vty_out(vty, "Vlan ID: %u\n", port->p_pvid);
#endif
	vty_out(vty, "Maximum Frame Size: %u\n", port->p_mfs);
}

static void lldpd_show_neighbors(struct vty *vty, const char *ifname, bool detail)
{
	struct lldpd_hardware *hw;
	unsigned int count = 0;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		struct lldpd_port *port;

		if (ifname && strcmp(ifname, hw->h_ifname))
			continue;
		TAILQ_FOREACH (port, &hw->h_rports, p_entries) {
			lldpd_show_neighbor(vty, hw, port, detail);
			if (detail)
				vty_out(vty, "\n");
			count++;
		}
	}

	if (!detail) {
		vty_out(vty, "\nTotal entries displayed: %u\n", count);
	}
}

static void lldpd_show_interface(struct vty *vty, struct lldpd_hardware *hw)
{
	unsigned int count = 0;
	struct lldpd_port *port;

	TAILQ_FOREACH (port, &hw->h_rports, p_entries)
		count++;

	vty_out(vty, "%s:\n", hw->h_ifname);
	vty_out(vty, "    Tx: %s\n", hw->tx_enabled ? "enabled" : "disabled");
	vty_out(vty, "    Rx: %s\n", hw->rx_enabled ? "enabled" : "disabled");
	vty_out(vty, "    Tx state: %s\n",
		lldpd_tx_state_str(hw->tx_state));
	vty_out(vty, "    Neighbors: %u\n", count);
}

static void lldpd_show_traffic(struct vty *vty, const char *ifname)
{
	struct lldpd_hardware *hw;
	uint64_t tx = 0, rx = 0, rxerr = 0, rxdisc = 0, rxunk = 0;
	uint64_t age = 0, add = 0, del = 0;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		if (ifname && strcmp(ifname, hw->h_ifname))
			continue;
		tx += hw->h_tx_cnt;
		rx += hw->h_rx_cnt;
		rxerr += hw->h_rx_discarded_cnt;
		rxdisc += hw->h_rx_discarded_cnt;
		rxunk += hw->h_rx_unrecognized_cnt;
		age += hw->h_ageout_cnt;
		add += hw->h_insert_cnt;
		del += hw->h_delete_cnt;
	}

	vty_out(vty, "LLDP traffic statistics:\n");
	vty_out(vty, "    Total frames out: %" PRIu64 "\n", tx);
	vty_out(vty, "    Total frames in: %" PRIu64 "\n", rx);
	vty_out(vty, "    Total frames received in error: %" PRIu64 "\n",
		rxerr);
	vty_out(vty, "    Total frames discarded: %" PRIu64 "\n", rxdisc);
	vty_out(vty, "    Total TLVs discarded: 0\n");
	vty_out(vty, "    Total TLVs unrecognized: %" PRIu64 "\n", rxunk);
	vty_out(vty, "    Total ageouts: %" PRIu64 "\n", age);
	vty_out(vty, "    Total neighbor advertisements: %" PRIu64 "\n", add);
	vty_out(vty, "    Total neighbor deletions: %" PRIu64 "\n", del);
}

static void lldpd_clear_counters(const char *ifname)
{
	struct lldpd_hardware *hw;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		if (ifname && strcmp(ifname, hw->h_ifname))
			continue;
		hw->h_tx_cnt = 0;
		hw->h_rx_cnt = 0;
		hw->h_rx_discarded_cnt = 0;
		hw->h_rx_unrecognized_cnt = 0;
		hw->h_ageout_cnt = 0;
		hw->h_insert_cnt = 0;
		hw->h_delete_cnt = 0;
		hw->h_drop_cnt = 0;
	}
}

DEFPY(lldp_run, lldp_run_cmd,
      "[no$no] lldp run",
      NO_STR
      "LLDP\n"
      "Enable LLDP\n")
{
	lldpd_global_cfg.enabled = !no;
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_timer, lldp_timer_cmd,
      "[no$no] lldp timer [(5-254)$value]",
      NO_STR
      "LLDP\n"
      "Transmit interval\n"
      "Seconds\n")
{
	if (!no && !value)
		return CMD_WARNING;
	lldpd_global_cfg.tx_interval = no ? LLDPD_TX_INTERVAL : value;
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_holdtime, lldp_holdtime_cmd,
      "[no$no] lldp holdtime [(2-10)$value]",
      NO_STR
      "LLDP\n"
      "Hold time multiplier\n"
      "Multiplier\n")
{
	if (!no && !value)
		return CMD_WARNING;
	lldpd_global_cfg.holdtime = no ? LLDPD_TX_HOLD : value;
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_reinit, lldp_reinit_cmd,
      "[no$no] lldp reinit [(2-5)$value]",
      NO_STR
      "LLDP\n"
      "Reinitialization delay\n"
      "Seconds\n")
{
	if (!no && !value)
		return CMD_WARNING;
	lldpd_global_cfg.reinit = no ? 2 : value;
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_tlv_select, lldp_tlv_select_cmd,
      "[no$no] lldp tlv-select "
      "<management-address|port-description|system-capabilities|system-description|system-name>$tlv",
      NO_STR
      "LLDP\n"
      "Enable optional TLV\n"
      "Management address TLV\n"
      "Port description TLV\n"
      "System capabilities TLV\n"
      "System description TLV\n"
      "System name TLV\n")
{
	uint32_t bit = lldp_tlv_bit(tlv);

	if (!bit)
		return CMD_WARNING;
	if (no)
		lldpd_global_cfg.tlv_mask &= ~bit;
	else
		lldpd_global_cfg.tlv_mask |= bit;
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_if_transmit, lldp_if_transmit_cmd,
      "[no$no] lldp transmit",
      NO_STR
      "LLDP\n"
      "Enable transmit\n")
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);
	struct lldpd_hardware *hw;

	if (!ifp)
		return CMD_WARNING;
	hw = lldpd_hardware_find(ifp->name);
	if (!hw)
		hw = lldpd_hardware_get(ifp->name, ifp->ifindex);
	hw->tx_enabled = !no;
	hw->h_lport.p_disable_tx = !!no;
	lldpd_port_update(hw);
	if (lldpd_global_cfg.enabled && hw->up)
		lldpd_hardware_start(hw);
	else
		lldpd_tx_cancel(hw);
	return CMD_SUCCESS;
}

DEFPY(lldp_if_receive, lldp_if_receive_cmd,
      "[no$no] lldp receive",
      NO_STR
      "LLDP\n"
      "Enable receive\n")
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);
	struct lldpd_hardware *hw;

	if (!ifp)
		return CMD_WARNING;
	hw = lldpd_hardware_find(ifp->name);
	if (!hw)
		hw = lldpd_hardware_get(ifp->name, ifp->ifindex);
	hw->rx_enabled = !no;
	hw->h_lport.p_disable_rx = !!no;
	lldpd_port_update(hw);
	if (lldpd_global_cfg.enabled && hw->up)
		lldpd_hardware_start(hw);
	else
		lldpd_netdev_close(hw);
	return CMD_SUCCESS;
}

DEFPY(lldp_if_tlv_select, lldp_if_tlv_select_cmd,
      "[no$no] lldp tlv-select "
      "<management-address|port-description|system-capabilities|system-description|system-name>$tlv",
      NO_STR
      "LLDP\n"
      "Enable optional TLV\n"
      "Management address TLV\n"
      "Port description TLV\n"
      "System capabilities TLV\n"
      "System description TLV\n"
      "System name TLV\n")
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);
	struct lldpd_hardware *hw;
	uint32_t bit = lldp_tlv_bit(tlv);

	if (!ifp || !bit)
		return CMD_WARNING;
	hw = lldpd_hardware_find(ifp->name);
	if (!hw)
		hw = lldpd_hardware_get(ifp->name, ifp->ifindex);
	if (no)
		hw->tlv_disabled |= bit;
	else
		hw->tlv_disabled &= ~bit;
	lldpd_port_update(hw);
	return CMD_SUCCESS;
}

DEFPY(lldp_system_name, lldp_system_name_cmd,
      "[no$no] lldp system-name [WORD$name]",
      NO_STR
      "LLDP\n"
      "System name\n"
      "System name string\n")
{
	if (no)
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.system_name);
	else if (name) {
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.system_name);
		lldpd_global_cfg.system_name =
			XSTRDUP(MTYPE_LLDP_CFG_STR, name);
	}
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFUN(lldp_system_descr, lldp_system_descr_cmd,
      "lldp system-description LINE...",
      "LLDP\n"
      "System description\n"
      "Description text\n")
{
	char *text = argv_concat(argv, argc, 2);

	XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.system_descr);
	lldpd_global_cfg.system_descr =
		text ? XSTRDUP(MTYPE_LLDP_CFG_STR, text) : NULL;
	XFREE(MTYPE_TMP, text);
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFUN(no_lldp_system_descr, no_lldp_system_descr_cmd,
      "no lldp system-description",
      NO_STR
      "LLDP\n"
      "System description\n")
{
	XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.system_descr);
	lldpd_global_cfg.system_descr = NULL;
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_chassis_id, lldp_chassis_id_cmd,
      "[no$no] lldp chassis-id mac [WORD$mac]",
      NO_STR
      "LLDP\n"
      "Chassis ID\n"
      "Use MAC address\n"
      "MAC address\n")
{
	if (no)
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.chassis_mac);
	else if (mac) {
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.chassis_mac);
		lldpd_global_cfg.chassis_mac =
			XSTRDUP(MTYPE_LLDP_CFG_STR, mac);
	}
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_mgmt_addr, lldp_mgmt_addr_cmd,
      "[no$no] lldp management-address [WORD$addr]",
      NO_STR
      "LLDP\n"
      "Management address\n"
      "IPv4 address\n")
{
	struct in_addr ia;

	if (no) {
		lldpd_global_cfg.mgmt_configured = false;
		lldpd_global_cfg.mgmt_addr_len = 0;
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.mgmt_ifname);
		lldpd_global_cfg.mgmt_ifname = NULL;
	} else if (addr) {
		if (inet_pton(AF_INET, addr, &ia) != 1)
			return CMD_WARNING;
		memcpy(lldpd_global_cfg.mgmt_addr, &ia, 4);
		lldpd_global_cfg.mgmt_addr_len = 4;
		lldpd_global_cfg.mgmt_configured = true;
		XFREE(MTYPE_LLDP_CFG_STR,
		      lldpd_global_cfg.mgmt_ifname);
		lldpd_global_cfg.mgmt_ifname = NULL;
	}
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(lldp_mgmt_if, lldp_mgmt_if_cmd,
      "[no$no] lldp management-address interface [IFNAME$ifname]",
      NO_STR
      "LLDP\n"
      "Management address\n"
      "Use interface address\n"
      "Interface name\n")
{
	if (no)
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.mgmt_ifname);
	else if (ifname) {
		XFREE(MTYPE_LLDP_CFG_STR, lldpd_global_cfg.mgmt_ifname);
		lldpd_global_cfg.mgmt_ifname =
			XSTRDUP(MTYPE_LLDP_CFG_STR, ifname);
	}
	lldpd_global_cfg.mgmt_configured = false;
	lldpd_global_cfg.mgmt_addr_len = 0;
	lldpd_rebuild_chassis();
	lldpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(show_lldp, show_lldp_cmd,
      "show lldp",
      SHOW_STR
      "LLDP\n")
{
	uint32_t disabled = LLDP_TLV_BIT_ALL & ~lldpd_global_cfg.tlv_mask;
	bool first = true;

	vty_out(vty, "Global LLDP Information:\n");
	vty_out(vty, "    Status: %s\n",
		lldpd_global_cfg.enabled ? "ACTIVE" : "DISABLED");
	vty_out(vty, "    LLDP advertisements are sent every %u seconds\n",
		lldpd_global_cfg.tx_interval);
	vty_out(vty, "    LLDP hold time multiplier: %u\n",
		lldpd_global_cfg.holdtime);
	vty_out(vty, "    LLDP reinitialization delay: %u seconds\n",
		lldpd_global_cfg.reinit);
	vty_out(vty, "    LLDP TLVs disabled: ");
	for (uint32_t i = 0; i < 32; i++) {
		uint32_t bit = 1u << i;

		if (!(disabled & bit) || !lldp_tlv_name(bit)[0] ||
		    !strcmp(lldp_tlv_name(bit), "unknown"))
			continue;
		vty_out(vty, "%s%s", first ? "" : ", ",
			lldp_tlv_name(bit));
		first = false;
	}
	vty_out(vty, "%s\n", first ? "none" : "");
	return CMD_SUCCESS;
}

DEFPY(show_lldp_interface, show_lldp_interface_cmd,
      "show lldp interface [IFNAME]$ifname",
      SHOW_STR
      "LLDP\n"
      "Interface status\n"
      "Interface name\n")
{
	struct lldpd_hardware *hw;
	bool found = false;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		if (ifname && strcmp(ifname, hw->h_ifname))
			continue;
		lldpd_show_interface(vty, hw);
		found = true;
	}
	if (!found && ifname)
		vty_out(vty, "%% Interface %s not found\n", ifname);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_neighbors, show_lldp_neighbors_cmd,
      "show lldp neighbors",
      SHOW_STR
      "LLDP\n"
      "Neighbor table\n")
{
	vty_out(vty, "Capability codes:\n");
	vty_out(vty, "    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n");
	vty_out(vty, "    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n\n");
	vty_out(vty, "%-20s %-15s %-10s %-15s %s\n", "Device ID",
		"Local Intf", "Hold-time", "Capability", "Port ID");
	lldpd_show_neighbors(vty, NULL, false);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_neighbors_if, show_lldp_neighbors_if_cmd,
      "show lldp neighbors IFNAME$ifname",
      SHOW_STR
      "LLDP\n"
      "Neighbor table\n"
      "Interface name\n")
{
	vty_out(vty, "Capability codes:\n");
	vty_out(vty, "    (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device\n");
	vty_out(vty, "    (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other\n\n");
	vty_out(vty, "%-20s %-15s %-10s %-15s %s\n", "Device ID",
		"Local Intf", "Hold-time", "Capability", "Port ID");
	lldpd_show_neighbors(vty, ifname, false);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_neighbors_detail, show_lldp_neighbors_detail_cmd,
      "show lldp neighbors detail",
      SHOW_STR
      "LLDP\n"
      "Neighbor table\n"
      "Detailed output\n")
{
	lldpd_show_neighbors(vty, NULL, true);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_neighbors_if_detail, show_lldp_neighbors_if_detail_cmd,
      "show lldp neighbors IFNAME$ifname detail",
      SHOW_STR
      "LLDP\n"
      "Neighbor table\n"
      "Interface name\n"
      "Detailed output\n")
{
	lldpd_show_neighbors(vty, ifname, true);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_entry, show_lldp_entry_cmd,
      "show lldp entry *",
      SHOW_STR
      "LLDP\n"
      "Detailed neighbor entry\n"
      "All neighbors\n")
{
	lldpd_show_neighbors(vty, NULL, true);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_traffic, show_lldp_traffic_cmd,
      "show lldp traffic",
      SHOW_STR
      "LLDP\n"
      "Traffic statistics\n")
{
	lldpd_show_traffic(vty, NULL);
	return CMD_SUCCESS;
}

DEFPY(show_lldp_traffic_if, show_lldp_traffic_if_cmd,
      "show lldp traffic interface IFNAME$ifname",
      SHOW_STR
      "LLDP\n"
      "Traffic statistics\n"
      "Interface\n"
      "Interface name\n")
{
	lldpd_show_traffic(vty, ifname);
	return CMD_SUCCESS;
}

DEFPY(clear_lldp_counters, clear_lldp_counters_cmd,
      "clear lldp counters",
      CLEAR_STR
      "LLDP\n"
      "Clear counters\n")
{
	lldpd_clear_counters(NULL);
	return CMD_SUCCESS;
}

DEFPY(clear_lldp_table, clear_lldp_table_cmd,
      "clear lldp table",
      CLEAR_STR
      "LLDP\n"
      "Clear neighbor table\n")
{
	struct lldpd_hardware *hw;

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries)
		lldpd_neighbor_flush(hw);
	return CMD_SUCCESS;
}

DEFPY(debug_lldp, debug_lldp_cmd,
      "[no$no] debug lldp <packets|events|tlv|all>$what",
      NO_STR
      DEBUG_STR
      "LLDP\n"
      "Packet trace\n"
      "State changes\n"
      "TLV detail\n"
      "All LLDP debug\n")
{
	bool on = !no;

	if (!strcmp(what, "packets") || !strcmp(what, "all"))
		lldpd_debug_packets = on;
	if (!strcmp(what, "events") || !strcmp(what, "all"))
		lldpd_debug_events = on;
	if (!strcmp(what, "tlv") || !strcmp(what, "all"))
		lldpd_debug_tlv = on;
	return CMD_SUCCESS;
}

int lldpd_config_write(struct vty *vty)
{
	struct lldpd_hardware *hw;
	uint32_t disabled = LLDP_TLV_BIT_ALL & ~lldpd_global_cfg.tlv_mask;
	int lines = 0;

	if (lldpd_global_cfg.enabled) {
		vty_out(vty, "lldp run\n");
		lines++;
	}
	if (lldpd_global_cfg.tx_interval != LLDPD_TX_INTERVAL) {
		vty_out(vty, "lldp timer %u\n",
			lldpd_global_cfg.tx_interval);
		lines++;
	}
	if (lldpd_global_cfg.holdtime != LLDPD_TX_HOLD) {
		vty_out(vty, "lldp holdtime %u\n",
			lldpd_global_cfg.holdtime);
		lines++;
	}
	if (lldpd_global_cfg.reinit != 2) {
		vty_out(vty, "lldp reinit %u\n", lldpd_global_cfg.reinit);
		lines++;
	}
	for (uint32_t i = 0; i < 32; i++) {
		uint32_t bit = 1u << i;
		if (!(disabled & bit))
			continue;
		if (strcmp(lldp_tlv_name(bit), "unknown")) {
			vty_out(vty, "no lldp tlv-select %s\n",
				lldp_tlv_name(bit));
			lines++;
		}
	}
	if (lldpd_global_cfg.system_name) {
		vty_out(vty, "lldp system-name %s\n",
			lldpd_global_cfg.system_name);
		lines++;
	}
	if (lldpd_global_cfg.system_descr) {
		vty_out(vty, "lldp system-description %s\n",
			lldpd_global_cfg.system_descr);
		lines++;
	}
	if (lldpd_global_cfg.chassis_mac) {
		vty_out(vty, "lldp chassis-id mac %s\n",
			lldpd_global_cfg.chassis_mac);
		lines++;
	}
	if (lldpd_global_cfg.mgmt_configured) {
		char abuf[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, lldpd_global_cfg.mgmt_addr, abuf,
			  sizeof(abuf));
		vty_out(vty, "lldp management-address %s\n", abuf);
		lines++;
	} else if (lldpd_global_cfg.mgmt_ifname) {
		vty_out(vty, "lldp management-address interface %s\n",
			lldpd_global_cfg.mgmt_ifname);
		lines++;
	}

	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries) {
		if (!hw->configured)
			continue;
		vty_out(vty, "interface %s\n", hw->h_ifname);
		if (!hw->tx_enabled) {
			vty_out(vty, " no lldp transmit\n");
			lines++;
		}
		if (!hw->rx_enabled) {
			vty_out(vty, " no lldp receive\n");
			lines++;
		}
		for (uint32_t i = 0; i < 32; i++) {
			uint32_t bit = 1u << i;

			if (!(hw->tlv_disabled & bit))
				continue;
			if (strcmp(lldp_tlv_name(bit), "unknown")) {
				vty_out(vty, " no lldp tlv-select %s\n",
					lldp_tlv_name(bit));
				lines++;
			}
		}
		vty_out(vty, "exit\n");
	}
	return lines;
}

void lldpd_vty_init(void)
{
	install_element(CONFIG_NODE, &lldp_run_cmd);
	install_element(CONFIG_NODE, &lldp_timer_cmd);
	install_element(CONFIG_NODE, &lldp_holdtime_cmd);
	install_element(CONFIG_NODE, &lldp_reinit_cmd);
	install_element(CONFIG_NODE, &lldp_tlv_select_cmd);
	install_element(CONFIG_NODE, &lldp_system_name_cmd);
	install_element(CONFIG_NODE, &lldp_system_descr_cmd);
	install_element(CONFIG_NODE, &no_lldp_system_descr_cmd);
	install_element(CONFIG_NODE, &lldp_chassis_id_cmd);
	install_element(CONFIG_NODE, &lldp_mgmt_addr_cmd);
	install_element(CONFIG_NODE, &lldp_mgmt_if_cmd);

	install_element(INTERFACE_NODE, &lldp_if_transmit_cmd);
	install_element(INTERFACE_NODE, &lldp_if_receive_cmd);
	install_element(INTERFACE_NODE, &lldp_if_tlv_select_cmd);

	install_element(VIEW_NODE, &show_lldp_cmd);
	install_element(VIEW_NODE, &show_lldp_interface_cmd);
	install_element(VIEW_NODE, &show_lldp_neighbors_cmd);
	install_element(VIEW_NODE, &show_lldp_neighbors_if_cmd);
	install_element(VIEW_NODE, &show_lldp_neighbors_detail_cmd);
	install_element(VIEW_NODE, &show_lldp_neighbors_if_detail_cmd);
	install_element(VIEW_NODE, &show_lldp_entry_cmd);
	install_element(VIEW_NODE, &show_lldp_traffic_cmd);
	install_element(VIEW_NODE, &show_lldp_traffic_if_cmd);

	install_element(ENABLE_NODE, &clear_lldp_counters_cmd);
	install_element(ENABLE_NODE, &clear_lldp_table_cmd);
	install_element(ENABLE_NODE, &debug_lldp_cmd);
	install_element(CONFIG_NODE, &debug_lldp_cmd);
}
