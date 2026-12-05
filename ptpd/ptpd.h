// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR PTP (IEEE 1588) control plane daemon.
 *
 * ptpd owns the configuration, CLI and lifecycle of the external
 * linuxptp processes (ptp4l, phc2sys).  The protocol engine is
 * linuxptp; this file only describes the FRR integration state.
 */

#ifndef _FRR_PTPD_H
#define _FRR_PTPD_H

#include <zebra.h>

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#include "frrevent.h"
#include "if.h"
#include "linklist.h"
#include "privs.h"
#include "vty.h"
#include "zclient.h"

#define PTPD_DEFAULT_PTP4L "/usr/sbin/ptp4l"
#define PTPD_DEFAULT_PHC2SYS "/usr/sbin/phc2sys"
#define PTPD_DEFAULT_PMC "/usr/sbin/pmc"
#define PTPD_DEFAULT_RUN_DIR "/run/frr"

#define PTPD_MAX_PORTS 128
#define PTPD_MAX_RESTARTS 5
#define PTPD_RESTART_DELAY_MS 5000
#define PTPD_APPLY_DELAY_MS 200

enum ptpd_mode {
	PTPD_MODE_OC,
	PTPD_MODE_BC,
	PTPD_MODE_TC_E2E,
	PTPD_MODE_TC_P2P,
};

enum ptpd_profile {
	PTPD_PROFILE_DEFAULT,
	PTPD_PROFILE_G8275_1,
	PTPD_PROFILE_G8275_2,
};

enum ptpd_transport {
	PTPD_TRANSPORT_L2,
	PTPD_TRANSPORT_UDP4,
	PTPD_TRANSPORT_UDP6,
};

enum ptpd_delay {
	PTPD_DELAY_E2E,
	PTPD_DELAY_P2P,
};

enum ptpd_timestamp {
	PTPD_TIMESTAMP_HARDWARE,
	PTPD_TIMESTAMP_SOFTWARE,
};

enum ptpd_servo {
	PTPD_SERVO_PI,
	PTPD_SERVO_LINREG,
	PTPD_SERVO_NULLF,
};

enum ptpd_engine_state {
	PTPD_ENGINE_STOPPED,
	PTPD_ENGINE_STARTING,
	PTPD_ENGINE_RUNNING,
	PTPD_ENGINE_ERROR,
};

struct ptpd_port {
	char ifname[IFNAMSIZ];
	ifindex_t ifindex;
	bool enabled;
	bool up;
	uint8_t local_priority;
	int8_t log_announce;
	int8_t log_sync;
	int8_t log_delay;
	enum ptpd_delay delay;
	bool announce_set;
	bool sync_set;
	bool delay_set;
	bool local_priority_set;
	bool asymmetry_set;
	int32_t asymmetry_ns;
	uint32_t ingress_latency_ns;
	uint32_t egress_latency_ns;
	bool one_step;
};

struct ptpd_config {
	bool enabled;
	enum ptpd_mode mode;
	enum ptpd_profile profile;
	enum ptpd_transport transport;
	enum ptpd_delay delay;
	enum ptpd_timestamp timestamp;
	enum ptpd_servo servo;
	uint8_t domain;
	uint8_t priority1;
	uint8_t priority2;
	uint8_t clock_class;
	uint8_t clock_accuracy;
	uint16_t variance;
	uint8_t minor_version;
	bool slave_only;
	bool two_step;
	bool unicast;
	bool sync_system_clock;
	int8_t log_sync;
	int8_t log_announce;
	int8_t log_delay;
	uint8_t announce_timeout;
	uint16_t max_steps_removed;
	uint8_t local_priority;
	uint32_t ingress_latency_ns;
	uint32_t egress_latency_ns;
	int32_t asymmetry_ns;
	uint64_t step_threshold_ns;
	uint64_t first_step_threshold_ns;
	int phc_index;
	struct list *ports;
};

struct ptpd {
	struct ptpd_config cfg;

	enum ptpd_engine_state state;
	pid_t ptp4l_pid;
	pid_t phc2sys_pid;
	time_t started_at;
	int restart_count;
	char last_error[256];

	char run_dir[PATH_MAX];
	char conf_path[PATH_MAX];
	char uds_path[PATH_MAX];
	char log_path[PATH_MAX];
	char phc2sys_log_path[PATH_MAX];
	char ptp4l_path[PATH_MAX];
	char phc2sys_path[PATH_MAX];
	char pmc_path[PATH_MAX];

	bool debug_all;
	bool debug_bmc;
	bool debug_communication;
	bool debug_synchronization;
	bool debug_timer;
	bool debug_packet;

	struct event *apply_ev;
	struct event *monitor_ev;
	struct event *restart_ev;
};

extern struct ptpd *ptpd;
extern struct event_loop *ptpd_master;
extern struct zebra_privs_t ptpd_privs;

/* ptpd.c */
void ptpd_init(void);
void ptpd_start(void);
void ptpd_stop(void);
void ptpd_apply_config(void);
void ptpd_schedule_apply(void);
struct ptpd_port *ptpd_port_get(const char *ifname, bool create);
void ptpd_port_delete(const char *ifname);
struct ptpd_port *ptpd_port_lookup(const char *ifname);
bool ptpd_link_is_up(const char *ifname);
const char *ptpd_mode_str(enum ptpd_mode mode);
const char *ptpd_profile_str(enum ptpd_profile profile);
const char *ptpd_transport_str(enum ptpd_transport transport);
const char *ptpd_delay_str(enum ptpd_delay delay);
const char *ptpd_timestamp_str(enum ptpd_timestamp timestamp);
const char *ptpd_engine_state_str(enum ptpd_engine_state state);

/* ptpd_config.c */
int ptpd_config_validate(char *err, size_t errlen);
int ptpd_render_config(void);

/* ptpd_engine.c */
int ptpd_engine_start(void);
void ptpd_engine_stop(void);
void ptpd_engine_check(void);
bool ptpd_engine_running(void);

/* ptpd_pmc.c */
int ptpd_pmc_query(const char *id, char *out, size_t outlen);
int ptpd_pmc_field(const char *buf, const char *key, char *out, size_t outlen);

/* ptpd_vty.c */
void ptpd_vty_init(void);
int ptpd_config_write(struct vty *vty);

/* ptpd_zebra.c */
void ptpd_zebra_init(void);
void ptpd_zebra_stop(void);

#endif /* _FRR_PTPD_H */
