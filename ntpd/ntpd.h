// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR NTP control plane daemon.
 *
 * The protocol engine is NTPsec ntpd, managed as a child process.  This
 * daemon owns the FRR/vtysh configuration and exposes status through ntpq.
 */

#ifndef _FRR_NTPD_H
#define _FRR_NTPD_H

#include <zebra.h>

#include <limits.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "frrevent.h"
#include "if.h"
#include "linklist.h"
#include "privs.h"
#include "vty.h"
#include "zclient.h"

DECLARE_MTYPE(NTP_STR);

#define NTPD_DEFAULT_NTPD "/usr/sbin/ntpd"
#define NTPD_DEFAULT_NTPQ "/usr/bin/ntpq"
#define NTPD_DEFAULT_RUN_DIR "/run/frr"
#define NTPD_MAX_RESTARTS 5
#define NTPD_RESTART_DELAY_MS 5000
#define NTPD_APPLY_DELAY_MS 200

enum ntp_clock_owner {
	NTP_OWNER_PTP,
	NTP_OWNER_NTP,
};

enum ntp_key_algo {
	NTP_KEY_MD5,
	NTP_KEY_HMAC_SHA256,
};

enum ntp_engine_state {
	NTP_ENGINE_STOPPED,
	NTP_ENGINE_STARTING,
	NTP_ENGINE_RUNNING,
	NTP_ENGINE_ERROR,
};

struct ntp_server {
	char host[256];
	bool pool;
	bool mgmt_if;
	bool prefer;
	uint8_t version; /* 3 or 4 */
	uint8_t minpoll;
	uint8_t maxpoll;
	bool has_key;
	uint32_t key_id;
};

struct ntp_key {
	uint32_t id;
	enum ntp_key_algo algo;
	char *secret;
	bool trusted;
};

struct ntp_restrict {
	char prefix[INET6_ADDRSTRLEN + 8];
	char flags[128];
};

struct ntp_config {
	bool enabled;
	bool serve;
	bool auth_enabled;
	enum ntp_clock_owner clock_owner;
	uint32_t minimum_distance;
	bool minimum_distance_set;
	struct list *servers;
	struct list *keys;
	struct list *restricts;
	struct list *disabled_ifs;
};

struct ntpd {
	struct ntp_config cfg;

	enum ntp_engine_state state;
	pid_t engine_pid;
	time_t started_at;
	int restart_count;
	char last_error[256];

	char run_dir[PATH_MAX];
	char conf_path[PATH_MAX];
	char keys_path[PATH_MAX];
	char drift_path[PATH_MAX];
	char log_path[PATH_MAX];
	char pid_path[PATH_MAX];
	char ntpd_path[PATH_MAX];
	char ntpq_path[PATH_MAX];

	bool debug_all;
	bool debug_packet;
	bool debug_peer;
	bool debug_clock;
	bool debug_auth;

	struct event *apply_ev;
	struct event *monitor_ev;
	struct event *restart_ev;
};

extern struct ntpd *ntpd;
extern struct event_loop *ntpd_master;
extern struct zebra_privs_t ntpd_privs;

/* ntpd.c */
void ntpd_init(void);
void ntpd_start(void);
void ntpd_stop(void);
void ntpd_apply_config(void);
void ntpd_schedule_apply(void);
struct ntp_server *ntp_server_find(const char *host);
struct ntp_server *ntp_server_get(const char *host, bool create);
void ntp_server_delete(const char *host);
struct ntp_key *ntp_key_find(uint32_t id);
struct ntp_key *ntp_key_get(uint32_t id, bool create);
void ntp_key_delete(uint32_t id);
struct ntp_restrict *ntp_restrict_find(const char *prefix);
struct ntp_restrict *ntp_restrict_get(const char *prefix, bool create);
void ntp_restrict_delete(const char *prefix);
bool ntp_interface_disabled(const char *ifname);
void ntp_interface_set_disabled(const char *ifname, bool disable);
const char *ntpd_owner_str(enum ntp_clock_owner owner);
const char *ntpd_state_str(enum ntp_engine_state state);

/* ntpd_config.c */
int ntpd_config_validate(char *err, size_t errlen);
int ntpd_render_config(void);

/* ntpd_engine.c */
int ntpd_engine_start(void);
void ntpd_engine_stop(void);
void ntpd_engine_check(void);
bool ntpd_engine_running(void);

/* ntpd_ntpq.c */
int ntpd_ntpq_run(const char *mode, const char *command, char *out,
		  size_t outlen);
int ntpd_ntpq_field(const char *buf, const char *key, char *out, size_t outlen);

/* ntpd_vty.c */
void ntpd_vty_init(void);
int ntpd_config_write(struct vty *vty);

/* ntpd_zebra.c */
void ntpd_zebra_init(void);
void ntpd_zebra_stop(void);

#endif /* _FRR_NTPD_H */
