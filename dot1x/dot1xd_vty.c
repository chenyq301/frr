// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - CLI/show/config.
 */

#include <zebra.h>

#include <arpa/inet.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "vty.h"

#include "dot1xd.h"

#include "dot1x/dot1xd_vty_clippy.c"

struct dot1x_global dot1x_global = {
	.enabled = false,
	.nas_identifier = "dot1xd",
	.accounting = false,
	.quiet_period = 60,
	.tx_period = 30,
	.supp_timeout = 30,
	.server_timeout = 30,
	.max_req = 2,
	.reauth_keep_online = true,
	.radius = {
		.auth_port = 1812,
		.acct_port = 1813,
		.timeout = 5,
		.retransmit = 3,
		.deadtime = 300,
	},
};

bool dot1xd_debug;

const char *dot1x_state_str(enum dot1x_port_state state)
{
	switch (state) {
	case DOT1X_DISABLED:
		return "disabled";
	case DOT1X_INITIALIZE:
		return "initialize";
	case DOT1X_DISCONNECTED:
		return "disconnected";
	case DOT1X_CONNECTING:
		return "connecting";
	case DOT1X_AUTHENTICATING:
		return "authenticating";
	case DOT1X_AUTHENTICATED:
		return "authenticated";
	case DOT1X_ABORTING:
		return "aborting";
	case DOT1X_HELD:
		return "held";
	case DOT1X_FORCE_AUTH:
		return "force-authorized";
	case DOT1X_FORCE_UNAUTH:
		return "force-unauthorized";
	}
	return "unknown";
}

const char *dot1x_mode_str(enum dot1x_port_mode mode)
{
	switch (mode) {
	case DOT1X_PORT_BASED:
		return "port-based";
	case DOT1X_MAC_BASED:
		return "mac-based";
	case DOT1X_SINGLE_HOST:
		return "single-host";
	}
	return "unknown";
}

const char *dot1x_control_str(enum dot1x_port_control control)
{
	switch (control) {
	case DOT1X_PORT_AUTO:
		return "auto";
	case DOT1X_PORT_FORCE_AUTH:
		return "force-authorized";
	case DOT1X_PORT_FORCE_UNAUTH:
		return "force-unauthorized";
	}
	return "unknown";
}

void dot1x_mac_str(const struct ethaddr *mac, char *buf, size_t len)
{
	snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac->octet[0], mac->octet[1], mac->octet[2], mac->octet[3],
		 mac->octet[4], mac->octet[5]);
}

static void dot1x_apply_all(void)
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next)
		dot1x_pae_admin_change(port);
}

static void dot1x_set_global(bool enabled)
{
	dot1x_global.enabled = enabled;
	dot1x_apply_all();
}

/* ------------------------------------------------------------------ */
/* Global                                                             */
/* ------------------------------------------------------------------ */

DEFPY(dot1x_system_auth, dot1x_system_auth_cmd,
      "[no$no] dot1x system-auth-control",
      NO_STR
      "802.1X\n"
      "Enable 802.1X globally\n")
{
	dot1x_set_global(!no);
	return CMD_SUCCESS;
}

DEFPY(dot1x_system_auth_ctrl, dot1x_system_auth_ctrl_cmd,
      "[no$no] dot1x system-auth-ctrl",
      NO_STR
      "802.1X\n"
      "Enable 802.1X globally (Centec alias)\n")
{
	dot1x_set_global(!no);
	return CMD_SUCCESS;
}

DEFPY(dot1x_nas_id, dot1x_nas_id_cmd,
      "dot1x nas-identifier WORD$id",
      "802.1X\n"
      "NAS identifier\n"
      "Identifier string\n")
{
	snprintf(dot1x_global.nas_identifier,
		 sizeof(dot1x_global.nas_identifier), "%s", id);
	return CMD_SUCCESS;
}

DEFPY(radius_host, radius_host_cmd,
      "radius-server host A.B.C.D$addr",
      "RADIUS server\n"
      "Server host\n"
      "IPv4 address\n")
{
	dot1x_global.radius.addr = addr;
	dot1x_global.radius.configured = true;
	return CMD_SUCCESS;
}

DEFPY(radius_key, radius_key_cmd,
      "radius-server key WORD$key",
      "RADIUS server\n"
      "Shared secret\n"
      "Secret string\n")
{
	snprintf(dot1x_global.radius.key, sizeof(dot1x_global.radius.key),
		 "%s", key);
	return CMD_SUCCESS;
}

DEFPY(radius_timeout, radius_timeout_cmd,
      "radius-server timeout (1-60)$value",
      "RADIUS server\n"
      "Timeout\n"
      "Seconds\n")
{
	dot1x_global.radius.timeout = value;
	return CMD_SUCCESS;
}

DEFPY(radius_retransmit, radius_retransmit_cmd,
      "radius-server retransmit (1-10)$value",
      "RADIUS server\n"
      "Retransmit count\n"
      "Count\n")
{
	dot1x_global.radius.retransmit = value;
	return CMD_SUCCESS;
}

DEFPY(radius_deadtime, radius_deadtime_cmd,
      "radius-server deadtime (1-3600)$value",
      "RADIUS server\n"
      "Dead time\n"
      "Seconds\n")
{
	dot1x_global.radius.deadtime = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_accounting, dot1x_accounting_cmd,
      "[no$no] dot1x accounting",
      NO_STR
      "802.1X\n"
      "RADIUS accounting\n")
{
	dot1x_global.accounting = !no;
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Interface                                                          */
/* ------------------------------------------------------------------ */

static struct dot1x_port *dot1x_vty_port(struct vty *vty)
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);

	if (!ifp)
		return NULL;
	return dot1x_port_get(ifp->name);
}

DEFPY(dot1x_if_enable, dot1x_if_enable_cmd,
      "[no$no] dot1x",
      NO_STR
      "802.1X\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->configured = true;
	port->enabled = !no;
	dot1x_pae_admin_change(port);
	return CMD_SUCCESS;
}

DEFPY(dot1x_port_control, dot1x_port_control_cmd,
      "dot1x port-control <auto|force-authorized|force-unauthorized>$control",
      "802.1X\n"
      "Port control\n"
      "Auto\n"
      "Force authorized\n"
      "Force unauthorized\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	if (!strcmp(control, "auto"))
		port->control = DOT1X_PORT_AUTO;
	else if (!strcmp(control, "force-authorized"))
		port->control = DOT1X_PORT_FORCE_AUTH;
	else
		port->control = DOT1X_PORT_FORCE_UNAUTH;
	dot1x_pae_admin_change(port);
	return CMD_SUCCESS;
}

DEFPY(dot1x_port_mode, dot1x_port_mode_cmd,
      "dot1x port-mode <port-based|mac-based|single-host>$mode",
      "802.1X\n"
      "Port mode\n"
      "Port based\n"
      "MAC based\n"
      "Single host\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	if (!strcmp(mode, "port-based"))
		port->mode = DOT1X_PORT_BASED;
	else if (!strcmp(mode, "mac-based"))
		port->mode = DOT1X_MAC_BASED;
	else
		port->mode = DOT1X_SINGLE_HOST;
	dot1x_pae_admin_change(port);
	return CMD_SUCCESS;
}

DEFPY(dot1x_max_user, dot1x_max_user_cmd,
      "dot1x max-user (1-255)$value",
      "802.1X\n"
      "Maximum users\n"
      "Number\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->max_user = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_max_req, dot1x_max_req_cmd,
      "dot1x max-req (1-10)$value",
      "802.1X\n"
      "Maximum requests\n"
      "Count\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->max_req = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_protocol_version, dot1x_protocol_version_cmd,
      "dot1x protocol-version (1-2)$value",
      "802.1X\n"
      "EAPOL protocol version\n"
      "Version\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->protocol_version = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_quiet_period, dot1x_quiet_period_cmd,
      "dot1x quiet-period (1-3600)$value",
      "802.1X\n"
      "Quiet period\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->quiet_period = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_reauth, dot1x_reauth_cmd,
      "[no$no] dot1x reauthentication",
      NO_STR
      "802.1X\n"
      "Periodic reauthentication\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->reauth = !no;
	return CMD_SUCCESS;
}

DEFPY(dot1x_reauth_period, dot1x_reauth_period_cmd,
      "dot1x reauth-period (1-86400)$value",
      "802.1X\n"
      "Reauthentication period\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->reauth_period = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_tx_period, dot1x_tx_period_cmd,
      "dot1x timeout tx-period (1-3600)$value",
      "802.1X\n"
      "Timeout\n"
      "TX period\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->tx_period = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_supp_timeout, dot1x_supp_timeout_cmd,
      "dot1x timeout supp-timeout (1-3600)$value",
      "802.1X\n"
      "Timeout\n"
      "Supplicant timeout\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->supp_timeout = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_server_timeout, dot1x_server_timeout_cmd,
      "dot1x timeout server-timeout (1-3600)$value",
      "802.1X\n"
      "Timeout\n"
      "Server timeout\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->server_timeout = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_handshake, dot1x_handshake_cmd,
      "[no$no] dot1x handshake",
      NO_STR
      "802.1X\n"
      "Online handshake\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->handshake = !no;
	return CMD_SUCCESS;
}

DEFPY(dot1x_handshake_period, dot1x_handshake_period_cmd,
      "dot1x handshake-period (1-3600)$value",
      "802.1X\n"
      "Handshake period\n"
      "Seconds\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->handshake_period = value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_guest_vlan, dot1x_guest_vlan_cmd,
      "[no$no] dot1x guest-vlan (1-4094)$value",
      NO_STR
      "802.1X\n"
      "Guest VLAN\n"
      "VLAN ID\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->guest_vlan = no ? 0 : value;
	return CMD_SUCCESS;
}

DEFPY(dot1x_mab, dot1x_mab_cmd,
      "[no$no] dot1x mac-auth-bypass",
      NO_STR
      "802.1X\n"
      "MAC authentication bypass\n")
{
	struct dot1x_port *port = dot1x_vty_port(vty);

	if (!port)
		return CMD_WARNING;
	port->mab = !no;
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Show                                                               */
/* ------------------------------------------------------------------ */

static void dot1x_show_port_json(json_object *j, struct dot1x_port *port)
{
	json_object_string_add(j, "interface", port->name);
	json_object_string_add(j, "state", dot1x_state_str(port->state));
	json_object_string_add(j, "mode", dot1x_mode_str(port->mode));
	json_object_string_add(j, "control", dot1x_control_str(port->control));
	json_object_boolean_add(j, "enabled", port->enabled);
	json_object_int_add(j, "authorizedSessions", port->authorized_count);
	json_object_int_add(j, "maxUser", port->max_user);
	json_object_int_add(j, "guestVlan", port->guest_vlan);
}

static void dot1x_show_port_text(struct vty *vty, struct dot1x_port *port)
{
	vty_out(vty,
		"%-10s %-18s %-12s %-16s %-8s %u/%u\n",
		port->name, dot1x_state_str(port->state),
		dot1x_mode_str(port->mode), dot1x_control_str(port->control),
		port->enabled ? "yes" : "no", port->authorized_count,
		port->max_user ? port->max_user : 1);
}

DEFPY(show_dot1x, show_dot1x_cmd,
      "show dot1x [json$json]",
      SHOW_STR
      "802.1X\n"
      JSON_STR)
{
	json_object *j = NULL;

	if (json)
		j = json_object_new_object();

	if (j) {
		json_object *ports = json_object_new_array();

		json_object_boolean_add(j, "enabled", dot1x_global.enabled);
		for (struct dot1x_port *port = dot1x_ports; port;
		     port = port->next) {
			json_object *pj = json_object_new_object();

			dot1x_show_port_json(pj, port);
			json_object_array_add(ports, pj);
		}
		json_object_object_add(j, "ports", ports);
		vty_json(vty, j);
		return CMD_SUCCESS;
	}

	vty_out(vty, "802.1X: %s\n",
		dot1x_global.enabled ? "enabled" : "disabled");
	vty_out(vty, "RADIUS: %s:%u\n",
		inet_ntoa(dot1x_global.radius.addr),
		dot1x_global.radius.auth_port);
	vty_out(vty, "%-10s %-18s %-12s %-16s %-8s %s\n", "Interface",
		"State", "Mode", "Control", "Enabled", "Sessions");
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next)
		dot1x_show_port_text(vty, port);
	return CMD_SUCCESS;
}

DEFPY(show_dot1x_interface, show_dot1x_interface_cmd,
      "show dot1x interface IFNAME$ifname [json$json]",
      SHOW_STR
      "802.1X\n"
      "Interface\n"
      "Interface name\n"
      JSON_STR)
{
	struct dot1x_port *port = dot1x_port_find(ifname);
	json_object *j = NULL;

	if (!port) {
		vty_out(vty, "%% Interface %s is not configured for 802.1X\n",
			ifname);
		return CMD_WARNING;
	}

	if (json) {
		j = json_object_new_object();
		dot1x_show_port_json(j, port);
		vty_json(vty, j);
		return CMD_SUCCESS;
	}

	vty_out(vty, "Interface %s\n", port->name);
	vty_out(vty, "  State: %s  Mode: %s  Control: %s\n",
		dot1x_state_str(port->state), dot1x_mode_str(port->mode),
		dot1x_control_str(port->control));
	vty_out(vty, "  Enabled: %s  Sessions: %u/%u\n",
		port->enabled ? "yes" : "no", port->authorized_count,
		port->max_user ? port->max_user : 1);
	vty_out(vty, "  Guest VLAN: %u  MAB: %s\n", port->guest_vlan,
		port->mab ? "yes" : "no");
	for (struct dot1x_session *sess = port->sessions; sess;
	     sess = sess->next) {
		char mac[32];

		dot1x_mac_str(&sess->mac, mac, sizeof(mac));
		vty_out(vty, "  Session %s  state=%s authorized=%s vlan=%u\n",
			mac, dot1x_state_str(sess->state),
			sess->authorized ? "yes" : "no", sess->vlan);
	}
	return CMD_SUCCESS;
}

DEFPY(show_dot1x_connection, show_dot1x_connection_cmd,
      "show dot1x connection [json$json]",
      SHOW_STR
      "802.1X\n"
      "Online sessions\n"
      JSON_STR)
{
	json_object *j = NULL;

	if (json)
		j = json_object_new_object();

	if (j) {
		json_object *arr = json_object_new_array();

		for (struct dot1x_port *port = dot1x_ports; port;
		     port = port->next) {
			for (struct dot1x_session *sess = port->sessions; sess;
			     sess = sess->next) {
				json_object *sj = json_object_new_object();
				char mac[32];

				dot1x_mac_str(&sess->mac, mac, sizeof(mac));
				json_object_string_add(sj, "interface",
						       port->name);
				json_object_string_add(sj, "mac", mac);
				json_object_string_add(
					sj, "state",
					dot1x_state_str(sess->state));
				json_object_boolean_add(
					sj, "authorized", sess->authorized);
				json_object_int_add(sj, "vlan", sess->vlan);
				json_object_array_add(arr, sj);
			}
		}
		json_object_object_add(j, "sessions", arr);
		vty_json(vty, j);
		return CMD_SUCCESS;
	}

	vty_out(vty, "%-10s %-18s %-18s %-6s %s\n", "Interface", "MAC",
		"State", "Auth", "VLAN");
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next) {
		for (struct dot1x_session *sess = port->sessions; sess;
		     sess = sess->next) {
			char mac[32];

			dot1x_mac_str(&sess->mac, mac, sizeof(mac));
			vty_out(vty, "%-10s %-18s %-18s %-6s %u\n",
				port->name, mac,
				dot1x_state_str(sess->state),
				sess->authorized ? "yes" : "no", sess->vlan);
		}
	}
	return CMD_SUCCESS;
}

DEFPY(show_dot1x_statistics, show_dot1x_statistics_cmd,
      "show dot1x statistics [interface IFNAME$ifname]",
      SHOW_STR
      "802.1X\n"
      "Statistics\n"
      "Interface\n"
      "Interface name\n")
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next) {
		if (ifname && strcmp(ifname, port->name))
			continue;
		vty_out(vty,
			"%s: EAPOL rx=%llu tx=%llu auth_ok=%llu auth_fail=%llu radius_timeout=%llu invalid=%llu\n",
			port->name, (unsigned long long)port->eapol_rx,
			(unsigned long long)port->eapol_tx,
			(unsigned long long)port->auth_success,
			(unsigned long long)port->auth_fail,
			(unsigned long long)port->radius_timeout,
			(unsigned long long)port->radius_invalid);
	}
	return CMD_SUCCESS;
}

DEFPY(clear_dot1x_statistics, clear_dot1x_statistics_cmd,
      "clear dot1x statistics [interface IFNAME$ifname]",
      CLEAR_STR
      "802.1X\n"
      "Statistics\n"
      "Interface\n"
      "Interface name\n")
{
	for (struct dot1x_port *port = dot1x_ports; port; port = port->next) {
		if (ifname && strcmp(ifname, port->name))
			continue;
		port->eapol_rx = 0;
		port->eapol_tx = 0;
		port->auth_success = 0;
		port->auth_fail = 0;
		port->radius_timeout = 0;
		port->radius_invalid = 0;
	}
	return CMD_SUCCESS;
}

DEFPY(clear_dot1x_session, clear_dot1x_session_cmd,
      "clear dot1x session interface IFNAME$ifname",
      CLEAR_STR
      "802.1X\n"
      "Session\n"
      "Interface\n"
      "Interface name\n")
{
	struct dot1x_port *port = dot1x_port_find(ifname);

	if (!port) {
		vty_out(vty, "%% Interface %s is not configured for 802.1X\n",
			ifname);
		return CMD_WARNING;
	}
	for (struct dot1x_session *sess = port->sessions; sess;) {
		struct dot1x_session *next = sess->next;
		struct ethaddr mac = sess->mac;

		dot1x_pae_logoff(port, &mac);
		sess = next;
	}
	return CMD_SUCCESS;
}

DEFPY(debug_dot1x, debug_dot1x_cmd,
      "[no$no] debug dot1x",
      NO_STR
      "Debugging\n"
      "802.1X\n")
{
	dot1xd_debug = !no;
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Config write                                                       */
/* ------------------------------------------------------------------ */

int dot1xd_config_write(struct vty *vty)
{
	int lines = 0;

	if (dot1x_global.enabled) {
		vty_out(vty, "dot1x system-auth-control\n");
		lines++;
	}
	if (strcmp(dot1x_global.nas_identifier, "dot1xd")) {
		vty_out(vty, "dot1x nas-identifier %s\n",
			dot1x_global.nas_identifier);
		lines++;
	}
	if (dot1x_global.radius.configured) {
		char buf[INET_ADDRSTRLEN];

		inet_ntop(AF_INET, &dot1x_global.radius.addr, buf,
			  sizeof(buf));
		vty_out(vty, "radius-server host %s\n", buf);
		lines++;
	}
	if (dot1x_global.radius.key[0]) {
		vty_out(vty, "radius-server key %s\n",
			dot1x_global.radius.key);
		lines++;
	}
	if (dot1x_global.radius.timeout != 5) {
		vty_out(vty, "radius-server timeout %u\n",
			dot1x_global.radius.timeout);
		lines++;
	}
	if (dot1x_global.radius.retransmit != 3) {
		vty_out(vty, "radius-server retransmit %u\n",
			dot1x_global.radius.retransmit);
		lines++;
	}
	if (dot1x_global.radius.deadtime != 300) {
		vty_out(vty, "radius-server deadtime %u\n",
			dot1x_global.radius.deadtime);
		lines++;
	}
	if (dot1x_global.accounting) {
		vty_out(vty, "dot1x accounting\n");
		lines++;
	}

	for (struct dot1x_port *port = dot1x_ports; port; port = port->next) {
		if (!port->configured)
			continue;
		vty_frame(vty, "!\n");
		vty_frame(vty, "interface %s\n", port->name);
		if (port->enabled) {
			vty_out(vty, " dot1x\n");
			lines++;
		}
		vty_out(vty, " dot1x port-control %s\n",
			dot1x_control_str(port->control));
		lines++;
		vty_out(vty, " dot1x port-mode %s\n",
			dot1x_mode_str(port->mode));
		lines++;
		if (port->max_user != 255) {
			vty_out(vty, " dot1x max-user %u\n", port->max_user);
			lines++;
		}
		if (port->max_req != 2) {
			vty_out(vty, " dot1x max-req %u\n", port->max_req);
			lines++;
		}
		if (port->protocol_version != 2) {
			vty_out(vty, " dot1x protocol-version %u\n",
				port->protocol_version);
			lines++;
		}
		if (port->reauth) {
			vty_out(vty, " dot1x reauthentication\n");
			lines++;
			vty_out(vty, " dot1x reauth-period %u\n",
				port->reauth_period);
			lines++;
		}
		if (port->handshake) {
			vty_out(vty, " dot1x handshake\n");
			lines++;
			vty_out(vty, " dot1x handshake-period %u\n",
				port->handshake_period);
			lines++;
		}
		if (port->guest_vlan) {
			vty_out(vty, " dot1x guest-vlan %u\n",
				port->guest_vlan);
			lines++;
		}
		if (port->mab) {
			vty_out(vty, " dot1x mac-auth-bypass\n");
			lines++;
		}
		vty_endframe(vty, "!\n");
	}

	return lines;
}

void dot1xd_vty_init(void)
{
	install_element(CONFIG_NODE, &dot1x_system_auth_cmd);
	install_element(CONFIG_NODE, &dot1x_system_auth_ctrl_cmd);
	install_element(CONFIG_NODE, &dot1x_nas_id_cmd);
	install_element(CONFIG_NODE, &radius_host_cmd);
	install_element(CONFIG_NODE, &radius_key_cmd);
	install_element(CONFIG_NODE, &radius_timeout_cmd);
	install_element(CONFIG_NODE, &radius_retransmit_cmd);
	install_element(CONFIG_NODE, &radius_deadtime_cmd);
	install_element(CONFIG_NODE, &dot1x_accounting_cmd);

	install_element(INTERFACE_NODE, &dot1x_if_enable_cmd);
	install_element(INTERFACE_NODE, &dot1x_port_control_cmd);
	install_element(INTERFACE_NODE, &dot1x_port_mode_cmd);
	install_element(INTERFACE_NODE, &dot1x_max_user_cmd);
	install_element(INTERFACE_NODE, &dot1x_max_req_cmd);
	install_element(INTERFACE_NODE, &dot1x_protocol_version_cmd);
	install_element(INTERFACE_NODE, &dot1x_quiet_period_cmd);
	install_element(INTERFACE_NODE, &dot1x_reauth_cmd);
	install_element(INTERFACE_NODE, &dot1x_reauth_period_cmd);
	install_element(INTERFACE_NODE, &dot1x_tx_period_cmd);
	install_element(INTERFACE_NODE, &dot1x_supp_timeout_cmd);
	install_element(INTERFACE_NODE, &dot1x_server_timeout_cmd);
	install_element(INTERFACE_NODE, &dot1x_handshake_cmd);
	install_element(INTERFACE_NODE, &dot1x_handshake_period_cmd);
	install_element(INTERFACE_NODE, &dot1x_guest_vlan_cmd);
	install_element(INTERFACE_NODE, &dot1x_mab_cmd);

	install_element(VIEW_NODE, &show_dot1x_cmd);
	install_element(VIEW_NODE, &show_dot1x_interface_cmd);
	install_element(VIEW_NODE, &show_dot1x_connection_cmd);
	install_element(VIEW_NODE, &show_dot1x_statistics_cmd);
	install_element(ENABLE_NODE, &clear_dot1x_statistics_cmd);
	install_element(ENABLE_NODE, &clear_dot1x_session_cmd);
	install_element(ENABLE_NODE, &debug_dot1x_cmd);
	install_element(CONFIG_NODE, &debug_dot1x_cmd);
}
