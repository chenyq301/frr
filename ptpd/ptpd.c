// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR PTP daemon core: configuration, state and engine orchestration.
 */

#include <zebra.h>

#include <errno.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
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

#include "ptpd.h"

DEFINE_MGROUP(PTPD, "ptpd");
DEFINE_MTYPE(PTPD, PTP_PORT, "PTP port");
DEFINE_MTYPE(PTPD, PTP_STR, "PTP string");

struct ptpd *ptpd;
static struct ptpd ptpd_state;

static void ptpd_monitor_timer(struct event *event);

static const char *ptpd_env(const char *name, const char *fallback)
{
	const char *value = getenv(name);

	return (value && *value) ? value : fallback;
}

static void ptpd_defaults(struct ptpd_config *cfg)
{
	memset(cfg, 0, sizeof(*cfg));

	cfg->enabled = false;
	cfg->mode = PTPD_MODE_BC;
	cfg->profile = PTPD_PROFILE_DEFAULT;
	cfg->transport = PTPD_TRANSPORT_L2;
	cfg->delay = PTPD_DELAY_E2E;
	cfg->timestamp = PTPD_TIMESTAMP_HARDWARE;
	cfg->servo = PTPD_SERVO_PI;

	cfg->domain = 0;
	cfg->priority1 = 128;
	cfg->priority2 = 128;
	cfg->clock_class = 248;
	cfg->clock_accuracy = 0xFE;
	cfg->variance = 0xFFFF;
	cfg->minor_version = 0; /* IEEE 1588-2008 default; 1 = 1588-2019 */
	cfg->slave_only = false;
	cfg->two_step = true;
	cfg->unicast = false;
	cfg->sync_system_clock = false;

	cfg->log_sync = 0;
	cfg->log_announce = 1;
	cfg->log_delay = 0;
	cfg->announce_timeout = 3;
	cfg->max_steps_removed = 255;
	cfg->local_priority = 128;

	cfg->ingress_latency_ns = 0;
	cfg->egress_latency_ns = 0;
	cfg->asymmetry_ns = 0;
	cfg->step_threshold_ns = 0;
	cfg->first_step_threshold_ns = 20000;
	cfg->phc_index = -1;
}

void ptpd_init(void)
{
	memset(&ptpd_state, 0, sizeof(ptpd_state));
	ptpd = &ptpd_state;
	ptpd_defaults(&ptpd->cfg);
	ptpd->cfg.ports = list_new();
	ptpd->state = PTPD_ENGINE_STOPPED;

	snprintf(ptpd->run_dir, sizeof(ptpd->run_dir), "%s",
		 ptpd_env("PTPD_RUN_DIR", PTPD_DEFAULT_RUN_DIR));
	snprintf(ptpd->conf_path, sizeof(ptpd->conf_path), "%s/ptp4l.conf",
		 ptpd->run_dir);
	snprintf(ptpd->uds_path, sizeof(ptpd->uds_path), "%s/ptp4l.uds",
		 ptpd->run_dir);
	snprintf(ptpd->log_path, sizeof(ptpd->log_path), "%s/ptp4l.log",
		 ptpd->run_dir);
	snprintf(ptpd->phc2sys_log_path, sizeof(ptpd->phc2sys_log_path),
		 "%s/phc2sys.log", ptpd->run_dir);

	snprintf(ptpd->ptp4l_path, sizeof(ptpd->ptp4l_path), "%s",
		 ptpd_env("PTPD_PTP4L", PTPD_DEFAULT_PTP4L));
	snprintf(ptpd->phc2sys_path, sizeof(ptpd->phc2sys_path), "%s",
		 ptpd_env("PTPD_PHC2SYS", PTPD_DEFAULT_PHC2SYS));
	snprintf(ptpd->pmc_path, sizeof(ptpd->pmc_path), "%s",
		 ptpd_env("PTPD_PMC", PTPD_DEFAULT_PMC));

	if (mkdir(ptpd->run_dir, 0755) && errno != EEXIST)
		zlog_err("PTP: cannot create run directory %s: %s",
			 ptpd->run_dir, safe_strerror(errno));

	zlog_info("PTP: initialized (run_dir=%s, ptp4l=%s)",
		  ptpd->run_dir, ptpd->ptp4l_path);

	if (ptpd_master)
		event_add_timer_msec(ptpd_master, ptpd_monitor_timer, NULL,
				     1000, &ptpd->monitor_ev);
}

void ptpd_start(void)
{
	zlog_info("PTP: control plane starting");
}

void ptpd_stop(void)
{
	event_cancel(&ptpd->apply_ev);
	event_cancel(&ptpd->monitor_ev);
	event_cancel(&ptpd->restart_ev);
	ptpd_engine_stop();

	if (ptpd->cfg.ports) {
		list_delete(&ptpd->cfg.ports);
		ptpd->cfg.ports = NULL;
	}
}

struct ptpd_port *ptpd_port_lookup(const char *ifname)
{
	struct listnode *node;
	struct ptpd_port *port;

	if (!ptpd || !ptpd->cfg.ports || !ifname)
		return NULL;

	for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port))
		if (!strcmp(port->ifname, ifname))
			return port;

	return NULL;
}

bool ptpd_link_is_up(const char *ifname)
{
	struct ifreq ifr;
	int fd;

	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		return false;

	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
		close(fd);
		return false;
	}
	close(fd);

	return !!(ifr.ifr_flags & IFF_UP);
}

struct ptpd_port *ptpd_port_get(const char *ifname, bool create)
{
	struct ptpd_port *port;
	struct interface *ifp;

	if (!ifname || !*ifname)
		return NULL;

	port = ptpd_port_lookup(ifname);
	if (port || !create)
		return port;

	port = XCALLOC(MTYPE_PTP_PORT, sizeof(*port));
	snprintf(port->ifname, sizeof(port->ifname), "%s", ifname);
	port->enabled = false;
	port->local_priority = ptpd->cfg.local_priority;
	port->log_announce = ptpd->cfg.log_announce;
	port->log_sync = ptpd->cfg.log_sync;
	port->log_delay = ptpd->cfg.log_delay;
	port->delay = ptpd->cfg.delay;
	port->asymmetry_ns = ptpd->cfg.asymmetry_ns;
	port->ingress_latency_ns = ptpd->cfg.ingress_latency_ns;
	port->egress_latency_ns = ptpd->cfg.egress_latency_ns;
	port->one_step = !ptpd->cfg.two_step;

	ifp = if_lookup_by_name(ifname, VRF_DEFAULT);
	if (ifp) {
		port->ifindex = ifp->ifindex;
		port->up = if_is_up(ifp);
	}
	if (!port->up)
		port->up = ptpd_link_is_up(ifname);

	listnode_add(ptpd->cfg.ports, port);
	return port;
}

void ptpd_port_delete(const char *ifname)
{
	struct ptpd_port *port = ptpd_port_lookup(ifname);

	if (!port)
		return;

	listnode_delete(ptpd->cfg.ports, port);
	XFREE(MTYPE_PTP_PORT, port);
}

static void ptpd_apply_timer(struct event *event)
{
	ptpd->apply_ev = NULL;
	ptpd_apply_config();
}

void ptpd_schedule_apply(void)
{
	if (!ptpd_master)
		return;

	ptpd->restart_count = 0;
	event_cancel(&ptpd->apply_ev);
	event_add_timer_msec(ptpd_master, ptpd_apply_timer, NULL,
			     PTPD_APPLY_DELAY_MS, &ptpd->apply_ev);
}

void ptpd_apply_config(void)
{
	char err[256] = {};

	if (!ptpd->cfg.enabled) {
		ptpd_engine_stop();
		ptpd->state = PTPD_ENGINE_STOPPED;
		zlog_info("PTP: disabled, engine stopped");
		return;
	}

	if (ptpd_config_validate(err, sizeof(err)) < 0) {
		snprintf(ptpd->last_error, sizeof(ptpd->last_error), "%s", err);
		ptpd->state = PTPD_ENGINE_ERROR;
		zlog_err("PTP: configuration invalid: %s", err);
		return;
	}

	if (ptpd_render_config() < 0) {
		snprintf(ptpd->last_error, sizeof(ptpd->last_error),
			 "cannot render ptp4l.conf");
		ptpd->state = PTPD_ENGINE_ERROR;
		zlog_err("PTP: cannot render %s", ptpd->conf_path);
		return;
	}

	ptpd_engine_stop();
	ptpd->state = PTPD_ENGINE_STARTING;
	if (ptpd_engine_start() < 0) {
		ptpd->state = PTPD_ENGINE_ERROR;
		zlog_err("PTP: engine start failed: %s", ptpd->last_error);
		return;
	}

	ptpd->state = PTPD_ENGINE_RUNNING;
	ptpd->started_at = time(NULL);
	zlog_info("PTP: engine started (ptp4l pid=%d, phc2sys pid=%d)",
		  (int)ptpd->ptp4l_pid, (int)ptpd->phc2sys_pid);
}

static void ptpd_monitor_timer(struct event *event)
{
	ptpd->monitor_ev = NULL;
	ptpd_engine_check();
	event_add_timer_msec(ptpd_master, ptpd_monitor_timer, NULL, 1000,
			     &ptpd->monitor_ev);
}

static void ptpd_restart_timer(struct event *event)
{
	ptpd->restart_ev = NULL;
	ptpd_apply_config();
}

void ptpd_engine_check(void)
{
	int status;
	pid_t pid;

	if (!ptpd)
		return;

	if (ptpd->ptp4l_pid > 0) {
		pid = waitpid(ptpd->ptp4l_pid, &status, WNOHANG);
		if (pid == ptpd->ptp4l_pid) {
			ptpd->ptp4l_pid = -1;
			ptpd->state = PTPD_ENGINE_ERROR;
			snprintf(ptpd->last_error, sizeof(ptpd->last_error),
				 "ptp4l exited (status=0x%x)", status);
			zlog_err("PTP: ptp4l exited (status=0x%x)", status);

			if (ptpd->cfg.enabled &&
			    ptpd->restart_count < PTPD_MAX_RESTARTS) {
				ptpd->restart_count++;
				zlog_warn("PTP: restarting ptp4l in %d ms (%d/%d)",
					 PTPD_RESTART_DELAY_MS,
					 ptpd->restart_count,
					 PTPD_MAX_RESTARTS);
				event_cancel(&ptpd->restart_ev);
				event_add_timer_msec(ptpd_master,
						     ptpd_restart_timer, NULL,
						     PTPD_RESTART_DELAY_MS,
						     &ptpd->restart_ev);
			} else if (ptpd->cfg.enabled) {
				zlog_err("PTP: giving up after %d restarts",
					 PTPD_MAX_RESTARTS);
			}
		}
	}

	if (ptpd->phc2sys_pid > 0) {
		pid = waitpid(ptpd->phc2sys_pid, &status, WNOHANG);
		if (pid == ptpd->phc2sys_pid) {
			ptpd->phc2sys_pid = -1;
			zlog_err("PTP: phc2sys exited (status=0x%x)", status);
		}
	}

	if (ptpd->state == PTPD_ENGINE_RUNNING && ptpd->ptp4l_pid > 0 &&
	    ptpd->started_at && time(NULL) - ptpd->started_at > 10)
		ptpd->restart_count = 0;
}

const char *ptpd_mode_str(enum ptpd_mode mode)
{
	switch (mode) {
	case PTPD_MODE_OC:
		return "ordinary";
	case PTPD_MODE_BC:
		return "boundary";
	case PTPD_MODE_TC_E2E:
		return "transparent-e2e";
	case PTPD_MODE_TC_P2P:
		return "transparent-p2p";
	}
	return "unknown";
}

const char *ptpd_profile_str(enum ptpd_profile profile)
{
	switch (profile) {
	case PTPD_PROFILE_DEFAULT:
		return "default";
	case PTPD_PROFILE_G8275_1:
		return "g8275-1";
	case PTPD_PROFILE_G8275_2:
		return "g8275-2";
	}
	return "unknown";
}

const char *ptpd_transport_str(enum ptpd_transport transport)
{
	switch (transport) {
	case PTPD_TRANSPORT_L2:
		return "l2";
	case PTPD_TRANSPORT_UDP4:
		return "udp4";
	case PTPD_TRANSPORT_UDP6:
		return "udp6";
	}
	return "unknown";
}

const char *ptpd_delay_str(enum ptpd_delay delay)
{
	return delay == PTPD_DELAY_P2P ? "p2p" : "e2e";
}

const char *ptpd_timestamp_str(enum ptpd_timestamp timestamp)
{
	return timestamp == PTPD_TIMESTAMP_SOFTWARE ? "software" : "hardware";
}

const char *ptpd_engine_state_str(enum ptpd_engine_state state)
{
	switch (state) {
	case PTPD_ENGINE_STOPPED:
		return "STOPPED";
	case PTPD_ENGINE_STARTING:
		return "STARTING";
	case PTPD_ENGINE_RUNNING:
		return "RUNNING";
	case PTPD_ENGINE_ERROR:
		return "ERROR";
	}
	return "UNKNOWN";
}
