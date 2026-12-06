// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ntpd CLI: configuration, show and debug commands.
 */

#include <zebra.h>

#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>

#include "command.h"
#include "if.h"
#include "linklist.h"
#include "memory.h"
#include "vty.h"

#include "ntpd.h"

#include "ntpd/ntpd_vty_clippy.c"

static enum ntp_key_algo ntp_key_algo_from_str(const char *s)
{
	return !strcmp(s, "hmac-sha256") ? NTP_KEY_HMAC_SHA256
					 : NTP_KEY_MD5;
}

static const char *ntp_key_algo_str(enum ntp_key_algo algo)
{
	return algo == NTP_KEY_HMAC_SHA256 ? "hmac-sha256" : "md5";
}

static int ntpd_enabled_sources(void)
{
	return ntpd->cfg.servers ? listcount(ntpd->cfg.servers) : 0;
}

/* ------------------------------------------------------------------ */
/* Global configuration                                               */
/* ------------------------------------------------------------------ */

DEFPY(ntp_enable, ntp_enable_cmd,
      "[no$no] ntp enable",
      NO_STR
      "Network Time Protocol\n"
      "Enable NTP\n")
{
	ntpd->cfg.enabled = !no;
	ntpd->restart_count = 0;

	if (!no && !ntpd_enabled_sources()) {
		ntpd_schedule_apply();
		return CMD_SUCCESS;
	}

	event_cancel(&ntpd->apply_ev);
	ntpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(ntp_serve, ntp_serve_cmd,
      "[no$no] ntp serve",
      NO_STR
      "Network Time Protocol\n"
      "Enable NTP server mode\n")
{
	ntpd->cfg.serve = !no;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_clock_owner, ntp_clock_owner_cmd,
      "ntp clock-owner <ptp|ntp>$owner",
      "Network Time Protocol\n"
      "Clock ownership\n"
      "PTP owns CLOCK_REALTIME\n"
      "NTP owns CLOCK_REALTIME\n")
{
	ntpd->cfg.clock_owner = !strcmp(owner, "ptp") ? NTP_OWNER_PTP
						      : NTP_OWNER_NTP;

	/* During startup the server lines may come after this command. */
	if (!ntpd_enabled_sources()) {
		ntpd_schedule_apply();
		return CMD_SUCCESS;
	}

	event_cancel(&ntpd->apply_ev);
	ntpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(ntp_authentication, ntp_authentication_cmd,
      "ntp authentication <enable|disable>$action",
      "Network Time Protocol\n"
      "Authentication\n"
      "Enable authentication\n"
      "Disable authentication\n")
{
	ntpd->cfg.auth_enabled = !strcmp(action, "enable");
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_key, ntp_key_cmd,
      "ntp key (1-65535)$id <md5|hmac-sha256>$algo WORD$secret",
      "Network Time Protocol\n"
      "Authentication key\n"
      "Key ID\n"
      "MD5 (legacy)\n"
      "HMAC-SHA256\n"
      "Key secret\n")
{
	struct ntp_key *key = ntp_key_get(id, true);

	if (!key)
		return CMD_WARNING;
	XFREE(MTYPE_NTP_STR, key->secret);
	key->secret = XSTRDUP(MTYPE_NTP_STR, secret);
	key->algo = ntp_key_algo_from_str(algo);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_key, no_ntp_key_cmd,
      "no ntp key (1-65535)$id",
      NO_STR
      "Network Time Protocol\n"
      "Authentication key\n"
      "Key ID\n")
{
	ntp_key_delete(id);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_trustedkey, ntp_trustedkey_cmd,
      "ntp trustedkey (1-65535)$id",
      "Network Time Protocol\n"
      "Trusted key\n"
      "Key ID\n")
{
	struct ntp_key *key = ntp_key_get(id, true);

	if (!key)
		return CMD_WARNING;
	key->trusted = true;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_trustedkey, no_ntp_trustedkey_cmd,
      "no ntp trustedkey (1-65535)$id",
      NO_STR
      "Network Time Protocol\n"
      "Trusted key\n"
      "Key ID\n")
{
	struct ntp_key *key = ntp_key_find(id);

	if (key)
		key->trusted = false;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_server, ntp_server_cmd,
      "ntp server WORD$host [mgmt-if$mgmt] [key (1-65535)$key_id] [version (3-4)$version] [minpoll (4-17)$minpoll] [maxpoll (4-17)$maxpoll] [prefer$prefer]",
      "Network Time Protocol\n"
      "NTP server\n"
      "Server address or hostname\n"
      "Use management interface\n"
      "Authentication key\n"
      "Key ID\n"
      "NTP version\n"
      "Version 3 or 4\n"
      "Minimum poll interval\n"
      "Log2 seconds\n"
      "Maximum poll interval\n"
      "Log2 seconds\n"
      "Prefer this server\n")
{
	struct ntp_server *server = ntp_server_get(host, true);

	if (!server)
		return CMD_WARNING;
	server->pool = false;
	server->mgmt_if = mgmt != NULL;
	server->prefer = prefer != NULL;
	server->has_key = key_id != 0;
	server->key_id = key_id;
	server->version = version ? version : 4;
	server->minpoll = minpoll;
	server->maxpoll = maxpoll;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_server, no_ntp_server_cmd,
      "no ntp server WORD$host",
      NO_STR
      "Network Time Protocol\n"
      "NTP server\n"
      "Server address or hostname\n")
{
	ntp_server_delete(host);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_pool, ntp_pool_cmd,
      "ntp pool WORD$host [version (3-4)$version] [prefer$prefer]",
      "Network Time Protocol\n"
      "NTP pool\n"
      "Pool hostname\n"
      "NTP version\n"
      "Version 3 or 4\n"
      "Prefer this pool\n")
{
	struct ntp_server *server = ntp_server_get(host, true);

	if (!server)
		return CMD_WARNING;
	server->pool = true;
	server->mgmt_if = false;
	server->prefer = prefer != NULL;
	server->has_key = false;
	server->key_id = 0;
	server->version = version ? version : 4;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_pool, no_ntp_pool_cmd,
      "no ntp pool WORD$host",
      NO_STR
      "Network Time Protocol\n"
      "NTP pool\n"
      "Pool hostname\n")
{
	ntp_server_delete(host);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_min_distance, ntp_min_distance_cmd,
      "ntp minimum-distance (1-1000)$value",
      "Network Time Protocol\n"
      "Minimum distance\n"
      "Milliseconds\n")
{
	ntpd->cfg.minimum_distance = value;
	ntpd->cfg.minimum_distance_set = true;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_min_distance, no_ntp_min_distance_cmd,
      "no ntp minimum-distance",
      NO_STR
      "Network Time Protocol\n"
      "Minimum distance\n")
{
	ntpd->cfg.minimum_distance_set = false;
	ntpd->cfg.minimum_distance = 0;
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ntp_restrict, ntp_restrict_cmd,
      "ntp restrict WORD$prefix [WORD$flag]",
      "Network Time Protocol\n"
      "Access restriction\n"
      "Address or prefix\n"
      "Restriction flag (repeat the command to add more)\n")
{
	struct ntp_restrict *restr = ntp_restrict_get(prefix, true);

	if (!restr)
		return CMD_WARNING;

	if (flag && *flag) {
		if (!strstr(restr->flags, flag)) {
			size_t used = strlen(restr->flags);

			if (used && used + 1 < sizeof(restr->flags))
				restr->flags[used++] = ' ';
			snprintf(restr->flags + used,
				 sizeof(restr->flags) - used, "%s", flag);
		}
	}
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(no_ntp_restrict, no_ntp_restrict_cmd,
      "no ntp restrict WORD$prefix",
      NO_STR
      "Network Time Protocol\n"
      "Access restriction\n"
      "Address or prefix\n")
{
	ntp_restrict_delete(prefix);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Interface configuration                                            */
/* ------------------------------------------------------------------ */

DEFPY(ntp_if_disable, ntp_if_disable_cmd,
      "[no$no] ntp disable",
      NO_STR
      "Network Time Protocol\n"
      "Disable NTP on this interface\n")
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);

	if (!ifp)
		return CMD_WARNING;

	ntp_interface_set_disabled(ifp->name, !no);
	ntpd_schedule_apply();
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Debug                                                              */
/* ------------------------------------------------------------------ */

DEFPY(debug_ntp, debug_ntp_cmd,
      "[no$no] debug ntp <all|packet|peer|clock|auth>$what",
      NO_STR
      "Debugging functions\n"
      "Network Time Protocol\n"
      "All NTP debug\n"
      "Packet debug\n"
      "Peer debug\n"
      "Clock debug\n"
      "Authentication debug\n")
{
	bool on = !no;

	if (!strcmp(what, "all")) {
		ntpd->debug_all = on;
		ntpd->debug_packet = on;
		ntpd->debug_peer = on;
		ntpd->debug_clock = on;
		ntpd->debug_auth = on;
	} else if (!strcmp(what, "packet")) {
		ntpd->debug_packet = on;
	} else if (!strcmp(what, "peer")) {
		ntpd->debug_peer = on;
	} else if (!strcmp(what, "clock")) {
		ntpd->debug_clock = on;
	} else if (!strcmp(what, "auth")) {
		ntpd->debug_auth = on;
	}
	return CMD_SUCCESS;
}

DEFPY(show_debugging_ntp, show_debugging_ntp_cmd,
      "show debugging ntp",
      SHOW_STR
      "Debugging functions\n"
      "Network Time Protocol\n")
{
	vty_out(vty, "NTP debugging status:\n");
	vty_out(vty, "  all    : %s\n", ntpd->debug_all ? "on" : "off");
	vty_out(vty, "  packet : %s\n", ntpd->debug_packet ? "on" : "off");
	vty_out(vty, "  peer   : %s\n", ntpd->debug_peer ? "on" : "off");
	vty_out(vty, "  clock  : %s\n", ntpd->debug_clock ? "on" : "off");
	vty_out(vty, "  auth   : %s\n", ntpd->debug_auth ? "on" : "off");
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Show                                                               */
/* ------------------------------------------------------------------ */

static void ntpd_show_field(struct vty *vty, const char *buf, const char *key)
{
	char value[256];

	if (ntpd_ntpq_field(buf, key, value, sizeof(value)) == 0)
		vty_out(vty, "  %-20s: %s\n", key, value);
}

DEFPY(show_ntp, show_ntp_cmd,
      "show ntp",
      SHOW_STR
      "Network Time Protocol\n")
{
	struct listnode *node;
	struct ntp_server *server;
	char buf[8192];

	vty_out(vty, "NTP                 : %s\n",
		ntpd->cfg.enabled ? "enabled" : "disabled");
	vty_out(vty, "NTP server          : %s\n",
		ntpd->cfg.serve ? "enabled" : "disabled");
	vty_out(vty, "Authentication      : %s\n",
		ntpd->cfg.auth_enabled ? "enabled" : "disabled");
	vty_out(vty, "Clock owner         : %s\n",
		ntpd_owner_str(ntpd->cfg.clock_owner));
	vty_out(vty, "Engine state        : %s\n",
		ntpd_state_str(ntpd->state));
	vty_out(vty, "Engine pid          : %d\n", (int)ntpd->engine_pid);
	if (ntpd->last_error[0])
		vty_out(vty, "Last error          : %s\n",
			ntpd->last_error);

	vty_out(vty, "\nServers:\n");
	if (ntpd->cfg.servers) {
		for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.servers, node, server))
			vty_out(vty, "  %s%s%s%s%s\n", server->host,
				server->pool ? " (pool)" : "",
				server->prefer ? " prefer" : "",
				server->has_key ? " key" : "",
				server->mgmt_if ? " mgmt-if" : "");
	}

	if (ntpd_engine_running() &&
	    ntpd_ntpq_run("c", "rv", buf, sizeof(buf)) == 0) {
		vty_out(vty, "\nNTP status:\n");
		ntpd_show_field(vty, buf, "stratum");
		ntpd_show_field(vty, buf, "leap");
		ntpd_show_field(vty, buf, "refid");
		ntpd_show_field(vty, buf, "offset");
		ntpd_show_field(vty, buf, "frequency");
		ntpd_show_field(vty, buf, "sys_jitter");
	} else if (ntpd_engine_running()) {
		vty_out(vty, "\nntpq status unavailable\n");
	}
	return CMD_SUCCESS;
}

DEFPY(show_ntp_status, show_ntp_status_cmd,
      "show ntp status",
      SHOW_STR
      "Network Time Protocol\n"
      "NTP status\n")
{
	char buf[8192];

	if (!ntpd_engine_running()) {
		vty_out(vty, "NTP engine is not running (owner=%s, state=%s)\n",
			ntpd_owner_str(ntpd->cfg.clock_owner),
			ntpd_state_str(ntpd->state));
		return CMD_SUCCESS;
	}

	if (ntpd_ntpq_run("c", "rv", buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% ntpq unavailable\n");
		return CMD_WARNING;
	}

	vty_out(vty, "NTP status:\n");
	ntpd_show_field(vty, buf, "stratum");
	ntpd_show_field(vty, buf, "leap");
	ntpd_show_field(vty, buf, "precision");
	ntpd_show_field(vty, buf, "rootdelay");
	ntpd_show_field(vty, buf, "rootdisp");
	ntpd_show_field(vty, buf, "refid");
	ntpd_show_field(vty, buf, "reftime");
	ntpd_show_field(vty, buf, "offset");
	ntpd_show_field(vty, buf, "frequency");
	ntpd_show_field(vty, buf, "sys_jitter");
	ntpd_show_field(vty, buf, "clk_jitter");
	ntpd_show_field(vty, buf, "clk_wander");
	return CMD_SUCCESS;
}

DEFPY(show_ntp_associations, show_ntp_associations_cmd,
      "show ntp associations",
      SHOW_STR
      "Network Time Protocol\n"
      "NTP associations\n")
{
	char buf[8192];

	if (!ntpd_engine_running()) {
		vty_out(vty, "NTP engine is not running\n");
		return CMD_SUCCESS;
	}
	if (ntpd_ntpq_run("p", NULL, buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% ntpq unavailable\n");
		return CMD_WARNING;
	}
	vty_out(vty, "NTP associations:\n%s", buf);
	return CMD_SUCCESS;
}

DEFPY(show_ntp_statistics, show_ntp_statistics_cmd,
      "show ntp statistics",
      SHOW_STR
      "Network Time Protocol\n"
      "NTP statistics\n")
{
	char buf[8192];

	if (!ntpd_engine_running()) {
		vty_out(vty, "NTP engine is not running\n");
		return CMD_SUCCESS;
	}
	if (ntpd_ntpq_run("c", "sysstats", buf, sizeof(buf)) == 0)
		vty_out(vty, "NTP system statistics:\n%s", buf);
	if (ntpd_ntpq_run("c", "iostats", buf, sizeof(buf)) == 0)
		vty_out(vty, "NTP I/O statistics:\n%s", buf);
	return CMD_SUCCESS;
}

DEFPY(show_ntp_key, show_ntp_key_cmd,
      "show ntp key",
      SHOW_STR
      "Network Time Protocol\n"
      "Authentication keys\n")
{
	struct listnode *node;
	struct ntp_key *key;

	vty_out(vty, "NTP keys:\n");
	if (!ntpd->cfg.keys)
		return CMD_SUCCESS;
	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.keys, node, key))
		vty_out(vty, "  %-6u %-12s %-8s %s\n", key->id,
			ntp_key_algo_str(key->algo),
			key->trusted ? "trusted" : "-",
			key->secret ? "****" : "unset");
	return CMD_SUCCESS;
}

DEFPY(show_ntp_config, show_ntp_config_cmd,
      "show ntp config",
      SHOW_STR
      "Network Time Protocol\n"
      "Running configuration\n")
{
	ntpd_config_write(vty);
	return CMD_SUCCESS;
}

DEFPY(show_ntp_clock_owner, show_ntp_clock_owner_cmd,
      "show ntp clock-owner",
      SHOW_STR
      "Network Time Protocol\n"
      "Clock ownership\n")
{
	vty_out(vty, "Clock owner : %s\n",
		ntpd_owner_str(ntpd->cfg.clock_owner));
	vty_out(vty, "Engine      : %s (pid %d)\n",
		ntpd_state_str(ntpd->state), (int)ntpd->engine_pid);
	if (ntpd->last_error[0])
		vty_out(vty, "Last error  : %s\n", ntpd->last_error);
	return CMD_SUCCESS;
}

DEFPY(clear_ntp_statistics, clear_ntp_statistics_cmd,
      "clear ntp statistics",
      CLEAR_STR
      "Network Time Protocol\n"
      "Statistics\n")
{
	if (!ntpd_engine_running()) {
		vty_out(vty, "NTP engine is not running\n");
		return CMD_SUCCESS;
	}
	ntpd_apply_config();
	vty_out(vty, "NTP statistics cleared by restarting ntpd\n");
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Config write                                                       */
/* ------------------------------------------------------------------ */

int ntpd_config_write(struct vty *vty)
{
	struct listnode *node;
	struct ntp_server *server;
	struct ntp_key *key;
	struct ntp_restrict *restr;
	char *ifname;
	int lines = 0;

	if (!ntpd)
		return 0;
	if (!ntpd->cfg.enabled && !ntpd->cfg.serve &&
	    !ntpd_enabled_sources() && !listcount(ntpd->cfg.keys))
		return 0;

	if (ntpd->cfg.enabled) {
		vty_out(vty, "ntp enable\n");
		lines++;
	}
	if (ntpd->cfg.serve) {
		vty_out(vty, "ntp serve\n");
		lines++;
	}
	vty_out(vty, "ntp clock-owner %s\n",
		ntpd_owner_str(ntpd->cfg.clock_owner));
	vty_out(vty, "ntp authentication %s\n",
		ntpd->cfg.auth_enabled ? "enable" : "disable");

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.keys, node, key)) {
		vty_out(vty, "ntp key %u %s %s\n", key->id,
			ntp_key_algo_str(key->algo),
			key->secret ? key->secret : "");
		if (key->trusted)
			vty_out(vty, "ntp trustedkey %u\n", key->id);
		lines += 2;
	}

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.servers, node, server)) {
		vty_out(vty, "ntp %s %s", server->pool ? "pool" : "server",
			server->host);
		if (server->mgmt_if)
			vty_out(vty, " mgmt-if");
		if (server->has_key)
			vty_out(vty, " key %u", server->key_id);
		if (server->version)
			vty_out(vty, " version %u", server->version);
		if (server->minpoll)
			vty_out(vty, " minpoll %u", server->minpoll);
		if (server->maxpoll)
			vty_out(vty, " maxpoll %u", server->maxpoll);
		if (server->prefer)
			vty_out(vty, " prefer");
		vty_out(vty, "\n");
		lines++;
	}

	if (ntpd->cfg.minimum_distance_set) {
		vty_out(vty, "ntp minimum-distance %u\n",
			ntpd->cfg.minimum_distance);
		lines++;
	}

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.restricts, node, restr)) {
		char flags_copy[sizeof(restr->flags)];
		char *flag;
		char *saveptr = NULL;
		bool wrote = false;

		snprintf(flags_copy, sizeof(flags_copy), "%s", restr->flags);
		for (flag = strtok_r(flags_copy, " ", &saveptr); flag;
		     flag = strtok_r(NULL, " ", &saveptr)) {
			vty_out(vty, "ntp restrict %s %s\n", restr->prefix,
				flag);
			lines++;
			wrote = true;
		}
		if (!wrote) {
			vty_out(vty, "ntp restrict %s\n", restr->prefix);
			lines++;
		}
	}

	if (ntpd->cfg.disabled_ifs) {
		for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.disabled_ifs, node,
					  ifname)) {
			vty_out(vty, "interface %s\n ntp disable\n exit\n",
				ifname);
			lines += 3;
		}
	}

	return lines;
}

/* ------------------------------------------------------------------ */
/* Init                                                               */
/* ------------------------------------------------------------------ */

void ntpd_vty_init(void)
{
	install_element(CONFIG_NODE, &ntp_enable_cmd);
	install_element(CONFIG_NODE, &ntp_serve_cmd);
	install_element(CONFIG_NODE, &ntp_clock_owner_cmd);
	install_element(CONFIG_NODE, &ntp_authentication_cmd);
	install_element(CONFIG_NODE, &ntp_key_cmd);
	install_element(CONFIG_NODE, &no_ntp_key_cmd);
	install_element(CONFIG_NODE, &ntp_trustedkey_cmd);
	install_element(CONFIG_NODE, &no_ntp_trustedkey_cmd);
	install_element(CONFIG_NODE, &ntp_server_cmd);
	install_element(CONFIG_NODE, &no_ntp_server_cmd);
	install_element(CONFIG_NODE, &ntp_pool_cmd);
	install_element(CONFIG_NODE, &no_ntp_pool_cmd);
	install_element(CONFIG_NODE, &ntp_min_distance_cmd);
	install_element(CONFIG_NODE, &no_ntp_min_distance_cmd);
	install_element(CONFIG_NODE, &ntp_restrict_cmd);
	install_element(CONFIG_NODE, &no_ntp_restrict_cmd);
	install_element(CONFIG_NODE, &debug_ntp_cmd);
	install_element(ENABLE_NODE, &debug_ntp_cmd);

	install_element(INTERFACE_NODE, &ntp_if_disable_cmd);

	install_element(VIEW_NODE, &show_ntp_cmd);
	install_element(VIEW_NODE, &show_ntp_status_cmd);
	install_element(VIEW_NODE, &show_ntp_associations_cmd);
	install_element(VIEW_NODE, &show_ntp_statistics_cmd);
	install_element(VIEW_NODE, &show_ntp_key_cmd);
	install_element(VIEW_NODE, &show_ntp_config_cmd);
	install_element(VIEW_NODE, &show_ntp_clock_owner_cmd);
	install_element(VIEW_NODE, &show_debugging_ntp_cmd);
	install_element(ENABLE_NODE, &clear_ntp_statistics_cmd);
}
