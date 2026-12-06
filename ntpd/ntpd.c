// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR NTP daemon core: configuration, state and engine orchestration.
 */

#include <zebra.h>

#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "libfrr.h"
#include "linklist.h"
#include "log.h"
#include "memory.h"
#include "vrf.h"

#include "ntpd.h"

DEFINE_MGROUP(NTPD, "ntpd");
DEFINE_MTYPE(NTPD, NTP_SERVER, "NTP server");
DEFINE_MTYPE(NTPD, NTP_KEY, "NTP key");
DEFINE_MTYPE(NTPD, NTP_RESTRICT, "NTP restrict");
DEFINE_MTYPE(NTPD, NTP_STR, "NTP string");

struct ntpd *ntpd;
static struct ntpd ntpd_state;

static void ntpd_monitor_timer(struct event *event);

static const char *ntpd_env(const char *name, const char *fallback)
{
	const char *value = getenv(name);

	return (value && *value) ? value : fallback;
}

static void ntpd_defaults(struct ntp_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->enabled = false;
	cfg->serve = false;
	cfg->auth_enabled = false;
	cfg->clock_owner = NTP_OWNER_NTP;
	cfg->minimum_distance = 0;
	cfg->minimum_distance_set = false;
}

void ntpd_init(void)
{
	memset(&ntpd_state, 0, sizeof(ntpd_state));
	ntpd = &ntpd_state;
	ntpd_defaults(&ntpd->cfg);
	ntpd->cfg.servers = list_new();
	ntpd->cfg.keys = list_new();
	ntpd->cfg.restricts = list_new();
	ntpd->cfg.disabled_ifs = list_new();
	ntpd->state = NTP_ENGINE_STOPPED;

	snprintf(ntpd->run_dir, sizeof(ntpd->run_dir), "%s",
		 ntpd_env("NTPD_RUN_DIR", NTPD_DEFAULT_RUN_DIR));
	snprintf(ntpd->conf_path, sizeof(ntpd->conf_path), "%s/ntp.conf",
		 ntpd->run_dir);
	snprintf(ntpd->keys_path, sizeof(ntpd->keys_path), "%s/ntp.keys",
		 ntpd->run_dir);
	snprintf(ntpd->drift_path, sizeof(ntpd->drift_path), "%s/ntp.drift",
		 ntpd->run_dir);
	snprintf(ntpd->log_path, sizeof(ntpd->log_path), "%s/ntp.log",
		 ntpd->run_dir);
	snprintf(ntpd->pid_path, sizeof(ntpd->pid_path), "%s/ntpsec.pid",
		 ntpd->run_dir);
	snprintf(ntpd->ntpd_path, sizeof(ntpd->ntpd_path), "%s",
		 ntpd_env("NTPD_NTPD", NTPD_DEFAULT_NTPD));
	snprintf(ntpd->ntpq_path, sizeof(ntpd->ntpq_path), "%s",
		 ntpd_env("NTPD_NTPQ", NTPD_DEFAULT_NTPQ));

	if (mkdir(ntpd->run_dir, 0755) && errno != EEXIST)
		zlog_err("NTP: cannot create run directory %s: %s",
			 ntpd->run_dir, safe_strerror(errno));

	zlog_info("NTP: initialized (run_dir=%s, ntpd=%s)",
		  ntpd->run_dir, ntpd->ntpd_path);

	if (ntpd_master)
		event_add_timer_msec(ntpd_master, ntpd_monitor_timer, NULL, 1000,
				     &ntpd->monitor_ev);
}

void ntpd_start(void)
{
	zlog_info("NTP: control plane starting");
}

void ntpd_stop(void)
{
	event_cancel(&ntpd->apply_ev);
	event_cancel(&ntpd->monitor_ev);
	event_cancel(&ntpd->restart_ev);
	ntpd_engine_stop();

	if (ntpd->cfg.servers)
		list_delete(&ntpd->cfg.servers);
	if (ntpd->cfg.keys)
		list_delete(&ntpd->cfg.keys);
	if (ntpd->cfg.restricts)
		list_delete(&ntpd->cfg.restricts);
	if (ntpd->cfg.disabled_ifs) {
		struct listnode *node;
		char *ifname;

		for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.disabled_ifs, node, ifname))
			XFREE(MTYPE_NTP_STR, ifname);
		list_delete(&ntpd->cfg.disabled_ifs);
	}
	ntpd->cfg.servers = NULL;
	ntpd->cfg.keys = NULL;
	ntpd->cfg.restricts = NULL;
	ntpd->cfg.disabled_ifs = NULL;
}

struct ntp_server *ntp_server_find(const char *host)
{
	struct listnode *node;
	struct ntp_server *server;

	if (!ntpd || !ntpd->cfg.servers || !host)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.servers, node, server))
		if (!strcmp(server->host, host))
			return server;

	return NULL;
}

struct ntp_server *ntp_server_get(const char *host, bool create)
{
	struct ntp_server *server;

	if (!host || !*host)
		return NULL;

	server = ntp_server_find(host);
	if (server || !create)
		return server;

	server = XCALLOC(MTYPE_NTP_SERVER, sizeof(*server));
	snprintf(server->host, sizeof(server->host), "%s", host);
	server->version = 4;
	listnode_add(ntpd->cfg.servers, server);
	return server;
}

void ntp_server_delete(const char *host)
{
	struct ntp_server *server = ntp_server_find(host);

	if (!server)
		return;
	listnode_delete(ntpd->cfg.servers, server);
	XFREE(MTYPE_NTP_SERVER, server);
}

struct ntp_key *ntp_key_find(uint32_t id)
{
	struct listnode *node;
	struct ntp_key *key;

	if (!ntpd || !ntpd->cfg.keys)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.keys, node, key))
		if (key->id == id)
			return key;

	return NULL;
}

struct ntp_key *ntp_key_get(uint32_t id, bool create)
{
	struct ntp_key *key;

	key = ntp_key_find(id);
	if (key || !create)
		return key;

	key = XCALLOC(MTYPE_NTP_KEY, sizeof(*key));
	key->id = id;
	key->algo = NTP_KEY_MD5;
	listnode_add(ntpd->cfg.keys, key);
	return key;
}

void ntp_key_delete(uint32_t id)
{
	struct ntp_key *key = ntp_key_find(id);

	if (!key)
		return;
	XFREE(MTYPE_NTP_STR, key->secret);
	listnode_delete(ntpd->cfg.keys, key);
	XFREE(MTYPE_NTP_KEY, key);
}

struct ntp_restrict *ntp_restrict_find(const char *prefix)
{
	struct listnode *node;
	struct ntp_restrict *restr;

	if (!ntpd || !ntpd->cfg.restricts)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.restricts, node, restr))
		if (!strcmp(restr->prefix, prefix))
			return restr;

	return NULL;
}

struct ntp_restrict *ntp_restrict_get(const char *prefix, bool create)
{
	struct ntp_restrict *restr;

	if (!prefix || !*prefix)
		return NULL;

	restr = ntp_restrict_find(prefix);
	if (restr || !create)
		return restr;

	restr = XCALLOC(MTYPE_NTP_RESTRICT, sizeof(*restr));
	snprintf(restr->prefix, sizeof(restr->prefix), "%s", prefix);
	listnode_add(ntpd->cfg.restricts, restr);
	return restr;
}

void ntp_restrict_delete(const char *prefix)
{
	struct ntp_restrict *restr = ntp_restrict_find(prefix);

	if (!restr)
		return;
	listnode_delete(ntpd->cfg.restricts, restr);
	XFREE(MTYPE_NTP_RESTRICT, restr);
}

bool ntp_interface_disabled(const char *ifname)
{
	struct listnode *node;
	char *name;

	if (!ntpd || !ntpd->cfg.disabled_ifs || !ifname)
		return false;

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.disabled_ifs, node, name))
		if (!strcmp(name, ifname))
			return true;

	return false;
}

void ntp_interface_set_disabled(const char *ifname, bool disable)
{
	struct listnode *node;
	char *name;

	if (!ntpd || !ifname)
		return;

	for (ALL_LIST_ELEMENTS_RO(ntpd->cfg.disabled_ifs, node, name)) {
		if (strcmp(name, ifname))
			continue;
		if (!disable) {
			listnode_delete(ntpd->cfg.disabled_ifs, name);
			XFREE(MTYPE_NTP_STR, name);
		}
		return;
	}

	if (disable)
		listnode_add(ntpd->cfg.disabled_ifs,
			     XSTRDUP(MTYPE_NTP_STR, ifname));
}

const char *ntpd_owner_str(enum ntp_clock_owner owner)
{
	return owner == NTP_OWNER_PTP ? "ptp" : "ntp";
}

const char *ntpd_state_str(enum ntp_engine_state state)
{
	switch (state) {
	case NTP_ENGINE_STOPPED:
		return "STOPPED";
	case NTP_ENGINE_STARTING:
		return "STARTING";
	case NTP_ENGINE_RUNNING:
		return "RUNNING";
	case NTP_ENGINE_ERROR:
		return "ERROR";
	}
	return "UNKNOWN";
}

static void ntpd_apply_timer(struct event *event)
{
	ntpd->apply_ev = NULL;
	ntpd_apply_config();
}

void ntpd_schedule_apply(void)
{
	if (!ntpd_master)
		return;

	ntpd->restart_count = 0;
	event_cancel(&ntpd->apply_ev);
	event_add_timer_msec(ntpd_master, ntpd_apply_timer, NULL,
			     NTPD_APPLY_DELAY_MS, &ntpd->apply_ev);
}

void ntpd_apply_config(void)
{
	char err[256] = {};

	if (!ntpd->cfg.enabled) {
		ntpd_engine_stop();
		ntpd->state = NTP_ENGINE_STOPPED;
		zlog_info("NTP: disabled, engine stopped");
		return;
	}

	if (ntpd->cfg.clock_owner == NTP_OWNER_PTP) {
		ntpd_engine_stop();
		ntpd->state = NTP_ENGINE_STOPPED;
		snprintf(ntpd->last_error, sizeof(ntpd->last_error),
			 "clock owner is PTP; NTP engine stopped");
		zlog_info("NTP: clock owner is PTP, engine stopped");
		return;
	}

	if (ntpd_config_validate(err, sizeof(err)) < 0) {
		snprintf(ntpd->last_error, sizeof(ntpd->last_error), "%s", err);
		ntpd->state = NTP_ENGINE_ERROR;
		zlog_err("NTP: configuration invalid: %s", err);
		return;
	}

	if (ntpd_render_config() < 0) {
		snprintf(ntpd->last_error, sizeof(ntpd->last_error),
			 "cannot render ntp.conf");
		ntpd->state = NTP_ENGINE_ERROR;
		zlog_err("NTP: cannot render %s", ntpd->conf_path);
		return;
	}

	ntpd_engine_stop();
	ntpd->state = NTP_ENGINE_STARTING;
	if (ntpd_engine_start() < 0) {
		ntpd->state = NTP_ENGINE_ERROR;
		zlog_err("NTP: engine start failed: %s", ntpd->last_error);
		return;
	}

	ntpd->state = NTP_ENGINE_RUNNING;
	ntpd->started_at = time(NULL);
	zlog_info("NTP: engine started (pid=%d)", (int)ntpd->engine_pid);
}

static void ntpd_monitor_timer(struct event *event)
{
	ntpd->monitor_ev = NULL;
	ntpd_engine_check();
	event_add_timer_msec(ntpd_master, ntpd_monitor_timer, NULL, 1000,
			     &ntpd->monitor_ev);
}

static void ntpd_restart_timer(struct event *event)
{
	ntpd->restart_ev = NULL;
	ntpd_apply_config();
}

void ntpd_engine_check(void)
{
	int status;
	pid_t pid;

	if (!ntpd || ntpd->engine_pid <= 0)
		return;

	if (ntpd->state == NTP_ENGINE_RUNNING && ntpd->started_at &&
	    time(NULL) - ntpd->started_at > 10)
		ntpd->restart_count = 0;

	pid = waitpid(ntpd->engine_pid, &status, WNOHANG);
	if (pid != ntpd->engine_pid)
		return;

	ntpd->engine_pid = -1;
	ntpd->state = NTP_ENGINE_ERROR;
	snprintf(ntpd->last_error, sizeof(ntpd->last_error),
		 "ntpd exited (status=0x%x)", status);
	zlog_err("NTP: ntpd exited (status=0x%x)", status);

	if (ntpd->cfg.enabled && ntpd->cfg.clock_owner == NTP_OWNER_NTP &&
	    ntpd->restart_count < NTPD_MAX_RESTARTS) {
		ntpd->restart_count++;
		zlog_warn("NTP: restarting in %d ms (%d/%d)",
			 NTPD_RESTART_DELAY_MS, ntpd->restart_count,
			 NTPD_MAX_RESTARTS);
		event_cancel(&ntpd->restart_ev);
		event_add_timer_msec(ntpd_master, ntpd_restart_timer, NULL,
				     NTPD_RESTART_DELAY_MS,
				     &ntpd->restart_ev);
	} else if (ntpd->cfg.enabled) {
		zlog_err("NTP: giving up after %d restarts",
			 NTPD_MAX_RESTARTS);
	}
}
