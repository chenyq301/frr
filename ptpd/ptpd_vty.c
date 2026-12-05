// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ptpd CLI: configuration, show and debug commands.
 */

#include <zebra.h>

#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>

#include "command.h"
#include "if.h"
#include "linklist.h"
#include "vty.h"

#include "ptpd.h"

#include "ptpd/ptpd_vty_clippy.c"

static enum ptpd_mode ptpd_mode_from_str(const char *s)
{
	if (!strcmp(s, "ordinary"))
		return PTPD_MODE_OC;
	if (!strcmp(s, "transparent-e2e"))
		return PTPD_MODE_TC_E2E;
	if (!strcmp(s, "transparent-p2p"))
		return PTPD_MODE_TC_P2P;
	return PTPD_MODE_BC;
}

static enum ptpd_profile ptpd_profile_from_str(const char *s)
{
	if (!strcmp(s, "g8275-1") || !strcmp(s, "g8275.1"))
		return PTPD_PROFILE_G8275_1;
	if (!strcmp(s, "g8275-2") || !strcmp(s, "g8275.2"))
		return PTPD_PROFILE_G8275_2;
	return PTPD_PROFILE_DEFAULT;
}

static enum ptpd_transport ptpd_transport_from_str(const char *s)
{
	if (!strcmp(s, "udp4"))
		return PTPD_TRANSPORT_UDP4;
	if (!strcmp(s, "udp6"))
		return PTPD_TRANSPORT_UDP6;
	return PTPD_TRANSPORT_L2;
}

static enum ptpd_delay ptpd_delay_from_str(const char *s)
{
	return !strcmp(s, "p2p") ? PTPD_DELAY_P2P : PTPD_DELAY_E2E;
}

static enum ptpd_timestamp ptpd_timestamp_from_str(const char *s)
{
	return !strcmp(s, "software") ? PTPD_TIMESTAMP_SOFTWARE
				      : PTPD_TIMESTAMP_HARDWARE;
}

static enum ptpd_servo ptpd_servo_from_str(const char *s)
{
	if (!strcmp(s, "linreg"))
		return PTPD_SERVO_LINREG;
	if (!strcmp(s, "nullf"))
		return PTPD_SERVO_NULLF;
	return PTPD_SERVO_PI;
}

static int8_t ptpd_eff_announce(const struct ptpd_port *port)
{
	if (port->announce_set)
		return port->log_announce;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_1)
		return -3;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_2)
		return 0;
	return ptpd->cfg.log_announce;
}

static int8_t ptpd_eff_sync(const struct ptpd_port *port)
{
	if (port->sync_set)
		return port->log_sync;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_1)
		return -4;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_2)
		return 0;
	return ptpd->cfg.log_sync;
}

static int8_t ptpd_eff_delay(const struct ptpd_port *port)
{
	if (port->delay_set)
		return port->log_delay;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_1)
		return -4;
	if (ptpd->cfg.profile == PTPD_PROFILE_G8275_2)
		return 0;
	return ptpd->cfg.log_delay;
}

static enum ptpd_delay ptpd_eff_mech(const struct ptpd_port *port)
{
	return port->delay_set ? port->delay : ptpd->cfg.delay;
}

static uint8_t ptpd_eff_local_priority(const struct ptpd_port *port)
{
	return port->local_priority_set ? port->local_priority
					: ptpd->cfg.local_priority;
}

static void ptpd_profile_defaults(enum ptpd_profile profile)
{
	switch (profile) {
	case PTPD_PROFILE_G8275_1:
		ptpd->cfg.domain = 24;
		ptpd->cfg.transport = PTPD_TRANSPORT_L2;
		ptpd->cfg.delay = PTPD_DELAY_E2E;
		ptpd->cfg.log_announce = -3;
		ptpd->cfg.log_sync = -4;
		ptpd->cfg.log_delay = -4;
		ptpd->cfg.max_steps_removed = 255;
		ptpd->cfg.local_priority = 128;
		break;
	case PTPD_PROFILE_G8275_2:
		ptpd->cfg.domain = 44;
		ptpd->cfg.transport = PTPD_TRANSPORT_UDP4;
		ptpd->cfg.delay = PTPD_DELAY_E2E;
		ptpd->cfg.log_announce = 0;
		ptpd->cfg.log_sync = 0;
		ptpd->cfg.log_delay = 0;
		ptpd->cfg.unicast = true;
		break;
	case PTPD_PROFILE_DEFAULT:
	default:
		ptpd->cfg.domain = 0;
		ptpd->cfg.transport = PTPD_TRANSPORT_L2;
		ptpd->cfg.delay = PTPD_DELAY_E2E;
		ptpd->cfg.log_announce = 1;
		ptpd->cfg.log_sync = 0;
		ptpd->cfg.log_delay = 0;
		ptpd->cfg.unicast = false;
		break;
	}
}

/* ------------------------------------------------------------------ */
/* Global configuration                                               */
/* ------------------------------------------------------------------ */

static int ptpd_enabled_port_count(void)
{
	struct listnode *node;
	struct ptpd_port *port;
	int count = 0;

	if (!ptpd->cfg.ports)
		return 0;

	for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port))
		if (port->enabled)
			count++;
	return count;
}

DEFPY(ptp_enable, ptp_enable_cmd,
      "[no$no] ptp enable",
      NO_STR
      "Precision Time Protocol\n"
      "Enable PTP\n")
{
	ptpd->cfg.enabled = !no;
	ptpd->restart_count = 0;

	/*
	 * During startup the config file may contain "ptp enable" before the
	 * interface sections.  Do not fail immediately in that case; let the
	 * debounce timer run after the whole config has been parsed.
	 */
	if (!no && ptpd_enabled_port_count() == 0) {
		ptpd_schedule_apply();
		return CMD_SUCCESS;
	}

	event_cancel(&ptpd->apply_ev);
	ptpd_apply_config();
	return CMD_SUCCESS;
}

DEFPY(ptp_mode, ptp_mode_cmd,
      "ptp mode <ordinary|boundary|transparent-e2e|transparent-p2p>$mode",
      "Precision Time Protocol\n"
      "Clock mode\n"
      "Ordinary clock\n"
      "Boundary clock\n"
      "End-to-end transparent clock\n"
      "Peer-to-peer transparent clock\n")
{
	ptpd->cfg.mode = ptpd_mode_from_str(mode);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_profile, ptp_profile_cmd,
      "ptp profile <default|g8275-1|g8275-2>$profile",
      "Precision Time Protocol\n"
      "PTP profile\n"
      "IEEE 1588 default profile\n"
      "ITU-T G.8275.1\n"
      "ITU-T G.8275.2\n")
{
	ptpd->cfg.profile = ptpd_profile_from_str(profile);
	ptpd_profile_defaults(ptpd->cfg.profile);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_domain, ptp_domain_cmd,
      "ptp domain (0-127)$domain",
      "Precision Time Protocol\n"
      "PTP domain\n"
      "Domain number\n")
{
	ptpd->cfg.domain = domain;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_transport, ptp_transport_cmd,
      "ptp transport <l2|udp4|udp6>$transport",
      "Precision Time Protocol\n"
      "Transport\n"
      "IEEE 802.3 / Layer 2\n"
      "UDP over IPv4\n"
      "UDP over IPv6\n")
{
	ptpd->cfg.transport = ptpd_transport_from_str(transport);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_delay, ptp_delay_cmd,
      "ptp delay-mechanism <e2e|p2p>$delay",
      "Precision Time Protocol\n"
      "Delay mechanism\n"
      "End-to-end delay\n"
      "Peer-to-peer delay\n")
{
	ptpd->cfg.delay = ptpd_delay_from_str(delay);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_two_step, ptp_two_step_cmd,
      "[no$no] ptp two-step",
      NO_STR
      "Precision Time Protocol\n"
      "Use two-step mode\n")
{
	ptpd->cfg.two_step = !no;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_slave_only, ptp_slave_only_cmd,
      "[no$no] ptp slave-only",
      NO_STR
      "Precision Time Protocol\n"
      "Only act as a slave/client\n")
{
	ptpd->cfg.slave_only = !no;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_priority1, ptp_priority1_cmd,
      "ptp priority1 (0-255)$value",
      "Precision Time Protocol\n"
      "Priority 1\n"
      "Priority value\n")
{
	ptpd->cfg.priority1 = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_priority2, ptp_priority2_cmd,
      "ptp priority2 (0-255)$value",
      "Precision Time Protocol\n"
      "Priority 2\n"
      "Priority value\n")
{
	ptpd->cfg.priority2 = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_clock_class, ptp_clock_class_cmd,
      "ptp clock-class (0-255)$value",
      "Precision Time Protocol\n"
      "Clock class\n"
      "Clock class value\n")
{
	ptpd->cfg.clock_class = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_clock_accuracy, ptp_clock_accuracy_cmd,
      "ptp clock-accuracy (0-255)$value",
      "Precision Time Protocol\n"
      "Clock accuracy\n"
      "Accuracy value (IEEE 1588 enumeration)\n")
{
	ptpd->cfg.clock_accuracy = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_variance, ptp_variance_cmd,
      "ptp variance (0-65535)$value",
      "Precision Time Protocol\n"
      "Offset scaled log variance\n"
      "Variance value\n")
{
	ptpd->cfg.variance = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_minor_version, ptp_minor_version_cmd,
      "ptp minor-version (0-1)$value",
      "Precision Time Protocol\n"
      "PTP minor version\n"
      "0 = IEEE 1588-2008, 1 = IEEE 1588-2019\n")
{
	ptpd->cfg.minor_version = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_sync_interval, ptp_sync_interval_cmd,
      "ptp sync-interval (-7-7)$value",
      "Precision Time Protocol\n"
      "Sync interval\n"
      "Log2 interval\n")
{
	ptpd->cfg.log_sync = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_announce_interval, ptp_announce_interval_cmd,
      "ptp announce-interval (-3-4)$value",
      "Precision Time Protocol\n"
      "Announce interval\n"
      "Log2 interval\n")
{
	ptpd->cfg.log_announce = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_delay_interval, ptp_delay_interval_cmd,
      "ptp delay-req-interval (-7-7)$value",
      "Precision Time Protocol\n"
      "Delay request interval\n"
      "Log2 interval\n")
{
	ptpd->cfg.log_delay = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_announce_timeout, ptpd_announce_timeout_cmd,
      "ptp announce-timeout (2-10)$value",
      "Precision Time Protocol\n"
      "Announce receipt timeout\n"
      "Number of announce intervals\n")
{
	ptpd->cfg.announce_timeout = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_max_steps, ptp_max_steps_cmd,
      "ptp max-steps-removed (0-255)$value",
      "Precision Time Protocol\n"
      "Maximum steps removed\n"
      "Maximum steps\n")
{
	ptpd->cfg.max_steps_removed = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_local_priority, ptp_local_priority_cmd,
      "ptp local-priority (0-255)$value",
      "Precision Time Protocol\n"
      "G.8275 local priority\n"
      "Priority value\n")
{
	ptpd->cfg.local_priority = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_unicast, ptp_unicast_cmd,
      "[no$no] ptp unicast",
      NO_STR
      "Precision Time Protocol\n"
      "Enable unicast operation\n")
{
	ptpd->cfg.unicast = !no;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_sync_system_clock, ptp_sync_system_clock_cmd,
      "[no$no] ptp sync-system-clock",
      NO_STR
      "Precision Time Protocol\n"
      "Synchronize CLOCK_REALTIME with phc2sys\n")
{
	ptpd->cfg.sync_system_clock = !no;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_timestamp, ptp_timestamp_cmd,
      "ptp timestamp <hardware|software>$what",
      "Precision Time Protocol\n"
      "Timestamp mode\n"
      "Hardware timestamping\n"
      "Software timestamping (debug only)\n")
{
	ptpd->cfg.timestamp = ptpd_timestamp_from_str(what);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_phc_index, ptp_phc_index_cmd,
      "ptp phc-index (0-255)$value",
      "Precision Time Protocol\n"
      "PHC index\n"
      "PHC device index\n")
{
	ptpd->cfg.phc_index = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_ingress_latency, ptp_ingress_latency_cmd,
      "ptp ingress-latency (0-1000000)$value",
      "Precision Time Protocol\n"
      "Ingress latency\n"
      "Nanoseconds\n")
{
	ptpd->cfg.ingress_latency_ns = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_egress_latency, ptp_egress_latency_cmd,
      "ptp egress-latency (0-1000000)$value",
      "Precision Time Protocol\n"
      "Egress latency\n"
      "Nanoseconds\n")
{
	ptpd->cfg.egress_latency_ns = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_asymmetry, ptp_asymmetry_cmd,
      "[no$no] ptp asymmetry [WORD$value]",
      NO_STR
      "Precision Time Protocol\n"
      "Delay asymmetry\n"
      "Nanoseconds (may be negative)\n")
{
	long v;

	if (no || !value) {
		ptpd->cfg.asymmetry_ns = 0;
	} else {
		v = strtol(value, NULL, 10);
		if (v < -1000000 || v > 1000000) {
			vty_out(vty, "%% asymmetry must be -1000000..1000000 ns\n");
			return CMD_WARNING;
		}
		ptpd->cfg.asymmetry_ns = (int32_t)v;
	}
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_servo, ptp_servo_cmd,
      "ptp servo <pi|linreg|nullf>$servo",
      "Precision Time Protocol\n"
      "Clock servo\n"
      "PI controller\n"
      "Linear regression\n"
      "Null frequency servo\n")
{
	ptpd->cfg.servo = ptpd_servo_from_str(servo);
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_step_threshold, ptp_step_threshold_cmd,
      "ptp step-threshold (0-1000000000)$value",
      "Precision Time Protocol\n"
      "Step threshold\n"
      "Nanoseconds\n")
{
	ptpd->cfg.step_threshold_ns = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_first_step_threshold, ptp_first_step_threshold_cmd,
      "ptp first-step-threshold (0-1000000000)$value",
      "Precision Time Protocol\n"
      "First step threshold\n"
      "Nanoseconds\n")
{
	ptpd->cfg.first_step_threshold_ns = value;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Interface configuration                                            */
/* ------------------------------------------------------------------ */

static struct ptpd_port *ptpd_port_from_vty(struct vty *vty)
{
	struct interface *ifp = VTY_GET_CONTEXT(interface);
	struct ptpd_port *port;

	if (!ifp)
		return NULL;

	port = ptpd_port_get(ifp->name, true);
	if (port) {
		port->ifindex = ifp->ifindex;
		port->up = if_is_up(ifp);
	}
	return port;
}

DEFPY(ptp_if_enable, ptp_if_enable_cmd,
      "[no$no] ptp enable",
      NO_STR
      "Precision Time Protocol\n"
      "Enable PTP on this interface\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;

	port->enabled = !no;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_announce_interval, ptp_if_announce_interval_cmd,
      "ptp announce-interval (-3-4)$value",
      "Precision Time Protocol\n"
      "Announce interval\n"
      "Log2 interval\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;
	port->log_announce = value;
	port->announce_set = true;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_sync_interval, ptp_if_sync_interval_cmd,
      "ptp sync-interval (-7-7)$value",
      "Precision Time Protocol\n"
      "Sync interval\n"
      "Log2 interval\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;
	port->log_sync = value;
	port->sync_set = true;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_delay_interval, ptp_if_delay_interval_cmd,
      "ptp delay-req-interval (-7-7)$value",
      "Precision Time Protocol\n"
      "Delay request interval\n"
      "Log2 interval\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;
	port->log_delay = value;
	port->delay_set = true;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_delay, ptp_if_delay_cmd,
      "ptp delay-mechanism <e2e|p2p>$delay",
      "Precision Time Protocol\n"
      "Delay mechanism\n"
      "End-to-end delay\n"
      "Peer-to-peer delay\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;
	port->delay = ptpd_delay_from_str(delay);
	port->delay_set = true;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_local_priority, ptp_if_local_priority_cmd,
      "ptp local-priority (0-255)$value",
      "Precision Time Protocol\n"
      "G.8275 local priority\n"
      "Priority value\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);

	if (!port)
		return CMD_WARNING;
	port->local_priority = value;
	port->local_priority_set = true;
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

DEFPY(ptp_if_asymmetry, ptp_if_asymmetry_cmd,
      "[no$no] ptp asymmetry [WORD$value]",
      NO_STR
      "Precision Time Protocol\n"
      "Delay asymmetry\n"
      "Nanoseconds (may be negative)\n")
{
	struct ptpd_port *port = ptpd_port_from_vty(vty);
	long v;

	if (!port)
		return CMD_WARNING;

	if (no || !value) {
		port->asymmetry_ns = 0;
		port->asymmetry_set = false;
	} else {
		v = strtol(value, NULL, 10);
		if (v < -1000000 || v > 1000000) {
			vty_out(vty, "%% asymmetry must be -1000000..1000000 ns\n");
			return CMD_WARNING;
		}
		port->asymmetry_ns = (int32_t)v;
		port->asymmetry_set = true;
	}
	ptpd_schedule_apply();
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Debug                                                              */
/* ------------------------------------------------------------------ */

DEFPY(debug_ptp, debug_ptp_cmd,
      "[no$no] debug ptp <all|bmc|communication|synchronization|timer|packet>$what",
      NO_STR
      "Debugging functions\n"
      "Precision Time Protocol\n"
      "All PTP debug\n"
      "BMCA debug\n"
      "Communication debug\n"
      "Synchronization debug\n"
      "Timer debug\n"
      "Packet debug\n")
{
	bool on = !no;

	if (!strcmp(what, "all")) {
		ptpd->debug_all = on;
		ptpd->debug_bmc = on;
		ptpd->debug_communication = on;
		ptpd->debug_synchronization = on;
		ptpd->debug_timer = on;
		ptpd->debug_packet = on;
	} else if (!strcmp(what, "bmc")) {
		ptpd->debug_bmc = on;
	} else if (!strcmp(what, "communication")) {
		ptpd->debug_communication = on;
	} else if (!strcmp(what, "synchronization")) {
		ptpd->debug_synchronization = on;
	} else if (!strcmp(what, "timer")) {
		ptpd->debug_timer = on;
	} else if (!strcmp(what, "packet")) {
		ptpd->debug_packet = on;
	}
	return CMD_SUCCESS;
}

DEFPY(show_debugging_ptp, show_debugging_ptp_cmd,
      "show debugging ptp",
      SHOW_STR
      "Debugging functions\n"
      "Precision Time Protocol\n")
{
	vty_out(vty, "PTP debugging status:\n");
	vty_out(vty, "  all             : %s\n", ptpd->debug_all ? "on" : "off");
	vty_out(vty, "  bmc             : %s\n", ptpd->debug_bmc ? "on" : "off");
	vty_out(vty, "  communication   : %s\n",
		ptpd->debug_communication ? "on" : "off");
	vty_out(vty, "  synchronization : %s\n",
		ptpd->debug_synchronization ? "on" : "off");
	vty_out(vty, "  timer           : %s\n", ptpd->debug_timer ? "on" : "off");
	vty_out(vty, "  packet          : %s\n",
		ptpd->debug_packet ? "on" : "off");
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Show                                                               */
/* ------------------------------------------------------------------ */

static void ptpd_show_pmc_field(struct vty *vty, const char *buf,
				const char *key)
{
	char value[256];

	if (ptpd_pmc_field(buf, key, value, sizeof(value)) == 0)
		vty_out(vty, "  %-22s: %s\n", key, value);
}

DEFPY(show_ptp, show_ptp_cmd,
      "show ptp",
      SHOW_STR
      "Precision Time Protocol\n")
{
	char buf[8192];
	struct listnode *node;
	struct ptpd_port *port;

	vty_out(vty, "PTP                 : %s\n",
		ptpd->cfg.enabled ? "enabled" : "disabled");
	vty_out(vty, "Mode                : %s\n",
		ptpd_mode_str(ptpd->cfg.mode));
	vty_out(vty, "Profile             : %s\n",
		ptpd_profile_str(ptpd->cfg.profile));
	vty_out(vty, "Domain              : %u\n", ptpd->cfg.domain);
	vty_out(vty, "Transport           : %s\n",
		ptpd_transport_str(ptpd->cfg.transport));
	vty_out(vty, "Delay mechanism     : %s\n",
		ptpd_delay_str(ptpd->cfg.delay));
	vty_out(vty, "Timestamp mode      : %s\n",
		ptpd_timestamp_str(ptpd->cfg.timestamp));
	vty_out(vty, "Clock identity      : configured by ptp4l\n");
	vty_out(vty, "Priority1 / 2       : %u / %u\n", ptpd->cfg.priority1,
		ptpd->cfg.priority2);
	vty_out(vty, "Clock class         : %u\n", ptpd->cfg.clock_class);
	vty_out(vty, "Slave only          : %s\n",
		ptpd->cfg.slave_only ? "yes" : "no");
	vty_out(vty, "Engine state        : %s\n",
		ptpd_engine_state_str(ptpd->state));
	if (ptpd->last_error[0])
		vty_out(vty, "Last error          : %s\n", ptpd->last_error);
	vty_out(vty, "ptp4l pid           : %d\n", (int)ptpd->ptp4l_pid);
	vty_out(vty, "phc2sys pid         : %d\n", (int)ptpd->phc2sys_pid);

	if (ptpd_pmc_query("CURRENT_DATA_SET", buf, sizeof(buf)) == 0) {
		vty_out(vty, "\nPTP current data set:\n");
		ptpd_show_pmc_field(vty, buf, "stepsRemoved");
		ptpd_show_pmc_field(vty, buf, "offsetFromMaster");
		ptpd_show_pmc_field(vty, buf, "meanPathDelay");
	} else if (ptpd->cfg.enabled) {
		vty_out(vty, "\npmc status unavailable (ptp4l not ready)\n");
	}

	vty_out(vty, "\nPorts:\n");
	vty_out(vty, "  %-16s %-8s %-8s %s\n", "Interface", "Enabled", "Link",
		"Delay");
	if (ptpd->cfg.ports) {
		for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port))
			vty_out(vty, "  %-16s %-8s %-8s %s\n", port->ifname,
				port->enabled ? "yes" : "no",
				(port->up || ptpd_link_is_up(port->ifname))
					? "up"
					: "down",
				ptpd_delay_str(ptpd_eff_mech(port)));
	}
	return CMD_SUCCESS;
}

DEFPY(show_ptp_clock, show_ptp_clock_cmd,
      "show ptp clock",
      SHOW_STR
      "Precision Time Protocol\n"
      "Clock data set\n")
{
	char buf[8192];

	if (ptpd_pmc_query("DEFAULT_DATA_SET", buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% pmc unavailable\n");
		return CMD_WARNING;
	}

	vty_out(vty, "PTP default data set:\n");
	ptpd_show_pmc_field(vty, buf, "clockIdentity");
	ptpd_show_pmc_field(vty, buf, "clockClass");
	ptpd_show_pmc_field(vty, buf, "clockAccuracy");
	ptpd_show_pmc_field(vty, buf, "offsetScaledLogVariance");
	ptpd_show_pmc_field(vty, buf, "priority1");
	ptpd_show_pmc_field(vty, buf, "priority2");
	ptpd_show_pmc_field(vty, buf, "domainNumber");
	ptpd_show_pmc_field(vty, buf, "slaveOnly");
	ptpd_show_pmc_field(vty, buf, "numberPorts");
	return CMD_SUCCESS;
}

DEFPY(show_ptp_parent, show_ptp_parent_cmd,
      "show ptp parent",
      SHOW_STR
      "Precision Time Protocol\n"
      "Parent data set\n")
{
	char buf[8192];

	if (ptpd_pmc_query("PARENT_DATA_SET", buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% pmc unavailable\n");
		return CMD_WARNING;
	}

	vty_out(vty, "PTP parent data set:\n");
	ptpd_show_pmc_field(vty, buf, "parentPortIdentity");
	ptpd_show_pmc_field(vty, buf, "parentStats");
	ptpd_show_pmc_field(vty, buf, "observedParentOffsetScaledLogVariance");
	ptpd_show_pmc_field(vty, buf, "observedParentClockPhaseChangeRate");
	ptpd_show_pmc_field(vty, buf, "grandmasterIdentity");
	ptpd_show_pmc_field(vty, buf, "gm.ClockClass");
	ptpd_show_pmc_field(vty, buf, "gm.ClockAccuracy");
	ptpd_show_pmc_field(vty, buf, "gm.OffsetScaledLogVariance");
	ptpd_show_pmc_field(vty, buf, "grandmasterPriority1");
	ptpd_show_pmc_field(vty, buf, "grandmasterPriority2");
	return CMD_SUCCESS;
}

DEFPY(show_ptp_time_properties, show_ptp_time_properties_cmd,
      "show ptp time-properties",
      SHOW_STR
      "Precision Time Protocol\n"
      "Time properties data set\n")
{
	char buf[8192];

	if (ptpd_pmc_query("TIME_PROPERTIES_DATA_SET", buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% pmc unavailable\n");
		return CMD_WARNING;
	}

	vty_out(vty, "PTP time properties:\n");
	ptpd_show_pmc_field(vty, buf, "currentUtcOffset");
	ptpd_show_pmc_field(vty, buf, "leap59");
	ptpd_show_pmc_field(vty, buf, "leap61");
	ptpd_show_pmc_field(vty, buf, "ptpTimescale");
	ptpd_show_pmc_field(vty, buf, "timeTraceable");
	ptpd_show_pmc_field(vty, buf, "frequencyTraceable");
	return CMD_SUCCESS;
}

DEFPY(show_ptp_port, show_ptp_port_cmd,
      "show ptp port [IFNAME$ifname]",
      SHOW_STR
      "Precision Time Protocol\n"
      "Port data set\n"
      "Interface name\n")
{
	char buf[8192];
	struct listnode *node;
	struct ptpd_port *port;

	if (ifname) {
		port = ptpd_port_lookup(ifname);
		if (!port) {
			vty_out(vty, "%% PTP port %s not configured\n", ifname);
			return CMD_WARNING;
		}
		vty_out(vty, "Port %s:\n", port->ifname);
		vty_out(vty, "  Enabled       : %s\n",
			port->enabled ? "yes" : "no");
		vty_out(vty, "  Link          : %s\n",
			(port->up || ptpd_link_is_up(port->ifname)) ? "up"
								   : "down");
		vty_out(vty, "  Delay         : %s\n",
			ptpd_delay_str(ptpd_eff_mech(port)));
		vty_out(vty, "  Announce log2 : %d\n",
			ptpd_eff_announce(port));
		vty_out(vty, "  Sync log2     : %d\n", ptpd_eff_sync(port));
		vty_out(vty, "  Delay log2    : %d\n", ptpd_eff_delay(port));
		vty_out(vty, "  Asymmetry     : %d ns\n",
			port->asymmetry_ns);
		vty_out(vty, "  Local priority: %u\n",
			ptpd_eff_local_priority(port));
		vty_out(vty, "  Ingress/egress: %u / %u ns\n",
			port->ingress_latency_ns, port->egress_latency_ns);
	}

	if (ptpd_pmc_query("PORT_DATA_SET", buf, sizeof(buf)) == 0) {
		vty_out(vty, "\nPTP port data set (pmc):\n%s", buf);
	} else if (!ifname) {
		vty_out(vty, "%% pmc unavailable\n");
	}
	return CMD_SUCCESS;
}

DEFPY(show_ptp_servo, show_ptp_servo_cmd,
      "show ptp servo",
      SHOW_STR
      "Precision Time Protocol\n"
      "Servo state\n")
{
	char buf[8192];
	char cur[8192];

	if (ptpd_pmc_query("CURRENT_DATA_SET", cur, sizeof(cur)) < 0) {
		vty_out(vty, "%% pmc unavailable\n");
		return CMD_WARNING;
	}

	vty_out(vty, "PTP servo:\n");
	ptpd_show_pmc_field(vty, cur, "offsetFromMaster");
	ptpd_show_pmc_field(vty, cur, "meanPathDelay");
	ptpd_show_pmc_field(vty, cur, "stepsRemoved");
	if (ptpd_pmc_query("TIME_STATUS_NP", buf, sizeof(buf)) == 0) {
		ptpd_show_pmc_field(vty, buf, "master_offset");
		ptpd_show_pmc_field(vty, buf, "ingress_time");
		ptpd_show_pmc_field(vty, buf, "cumulativeScaledRateOffset");
		ptpd_show_pmc_field(vty, buf, "gmPresent");
		ptpd_show_pmc_field(vty, buf, "gmIdentity");
	}
	return CMD_SUCCESS;
}

DEFPY(show_ptp_statistics, show_ptp_statistics_cmd,
      "show ptp statistics [IFNAME$ifname]",
      SHOW_STR
      "Precision Time Protocol\n"
      "Statistics\n"
      "Interface name\n")
{
	char buf[8192];

	(void)ifname;
	if (ptpd_pmc_query("PORT_STATS_NP", buf, sizeof(buf)) < 0) {
		vty_out(vty, "%% pmc statistics unavailable\n");
		return CMD_WARNING;
	}
	vty_out(vty, "PTP port statistics:\n%s", buf);
	return CMD_SUCCESS;
}

DEFPY(show_ptp_foreign_masters, show_ptp_foreign_masters_cmd,
      "show ptp foreign-masters [IFNAME$ifname]",
      SHOW_STR
      "Precision Time Protocol\n"
      "Foreign masters\n"
      "Interface name\n")
{
	(void)ifname;
	vty_out(vty,
		"%% foreign master table is not exposed by this linuxptp pmc build\n");
	return CMD_SUCCESS;
}

DEFPY(show_ptp_config, show_ptp_config_cmd,
      "show ptp config",
      SHOW_STR
      "Precision Time Protocol\n"
      "Running configuration\n")
{
	ptpd_config_write(vty);
	return CMD_SUCCESS;
}

DEFPY(show_ptp_capabilities, show_ptp_capabilities_cmd,
      "show ptp capabilities",
      SHOW_STR
      "Precision Time Protocol\n"
      "Timestamp and engine capabilities\n")
{
	vty_out(vty, "PTP capabilities (control plane view):\n");
	vty_out(vty, "  Timestamp mode : %s\n",
		ptpd_timestamp_str(ptpd->cfg.timestamp));
	vty_out(vty, "  PHC index      : %d\n", ptpd->cfg.phc_index);
	vty_out(vty, "  ptp4l          : %s\n", ptpd->ptp4l_path);
	vty_out(vty, "  phc2sys        : %s\n", ptpd->phc2sys_path);
	vty_out(vty, "  pmc            : %s\n", ptpd->pmc_path);
	vty_out(vty, "  run directory  : %s\n", ptpd->run_dir);
	vty_out(vty, "  engine state   : %s\n",
		ptpd_engine_state_str(ptpd->state));
	vty_out(vty,
		"  ASIC timestamp/TC/BC offload is provided by the HAL/SDK path\n");
	return CMD_SUCCESS;
}

DEFPY(clear_ptp_counters, clear_ptp_counters_cmd,
      "clear ptp counters [IFNAME$ifname]",
      CLEAR_STR
      "Precision Time Protocol\n"
      "Counters\n"
      "Interface name\n")
{
	(void)ifname;
	vty_out(vty,
		"%% counter clear is not supported by this linuxptp pmc build\n");
	return CMD_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* Config write                                                       */
/* ------------------------------------------------------------------ */

int ptpd_config_write(struct vty *vty)
{
	struct listnode *node;
	struct ptpd_port *port;
	int lines = 0;

	if (!ptpd)
		return 0;

	if (!ptpd->cfg.enabled && !ptpd->cfg.ports)
		return 0;

	if (ptpd->cfg.enabled) {
		vty_out(vty, "ptp enable\n");
		lines++;
	}

	vty_out(vty, "ptp mode %s\n", ptpd_mode_str(ptpd->cfg.mode));
	vty_out(vty, "ptp profile %s\n",
		ptpd_profile_str(ptpd->cfg.profile));
	vty_out(vty, "ptp domain %u\n", ptpd->cfg.domain);
	vty_out(vty, "ptp transport %s\n",
		ptpd_transport_str(ptpd->cfg.transport));
	vty_out(vty, "ptp delay-mechanism %s\n",
		ptpd_delay_str(ptpd->cfg.delay));
	vty_out(vty, "%sptp two-step\n",
		ptpd->cfg.two_step ? "" : "no ");
	vty_out(vty, "ptp priority1 %u\n", ptpd->cfg.priority1);
	vty_out(vty, "ptp priority2 %u\n", ptpd->cfg.priority2);
	vty_out(vty, "ptp clock-class %u\n", ptpd->cfg.clock_class);
	vty_out(vty, "ptp clock-accuracy %u\n", ptpd->cfg.clock_accuracy);
	vty_out(vty, "ptp variance %u\n", ptpd->cfg.variance);
	vty_out(vty, "%sptp slave-only\n",
		ptpd->cfg.slave_only ? "" : "no ");
	vty_out(vty, "ptp minor-version %u\n", ptpd->cfg.minor_version);
	vty_out(vty, "ptp sync-interval %d\n", ptpd->cfg.log_sync);
	vty_out(vty, "ptp announce-interval %d\n", ptpd->cfg.log_announce);
	vty_out(vty, "ptp delay-req-interval %d\n", ptpd->cfg.log_delay);
	vty_out(vty, "ptp announce-timeout %u\n", ptpd->cfg.announce_timeout);
	vty_out(vty, "ptp max-steps-removed %u\n",
		ptpd->cfg.max_steps_removed);
	vty_out(vty, "ptp local-priority %u\n", ptpd->cfg.local_priority);
	if (ptpd->cfg.unicast)
		vty_out(vty, "ptp unicast\n");
	if (ptpd->cfg.sync_system_clock)
		vty_out(vty, "ptp sync-system-clock\n");
	vty_out(vty, "ptp timestamp %s\n",
		ptpd_timestamp_str(ptpd->cfg.timestamp));
	if (ptpd->cfg.phc_index >= 0)
		vty_out(vty, "ptp phc-index %d\n", ptpd->cfg.phc_index);
	vty_out(vty, "ptp ingress-latency %u\n",
		ptpd->cfg.ingress_latency_ns);
	vty_out(vty, "ptp egress-latency %u\n",
		ptpd->cfg.egress_latency_ns);
	vty_out(vty, "ptp asymmetry %d\n", ptpd->cfg.asymmetry_ns);
	vty_out(vty, "ptp servo %s\n", ptpd->cfg.servo == PTPD_SERVO_LINREG
					       ? "linreg"
					       : (ptpd->cfg.servo ==
							  PTPD_SERVO_NULLF
							  ? "nullf"
							  : "pi"));
	vty_out(vty, "ptp step-threshold %" PRIu64 "\n",
		ptpd->cfg.step_threshold_ns);
	vty_out(vty, "ptp first-step-threshold %" PRIu64 "\n",
		ptpd->cfg.first_step_threshold_ns);
	lines += 24;

	if (ptpd->cfg.ports) {
		for (ALL_LIST_ELEMENTS_RO(ptpd->cfg.ports, node, port)) {
			if (!port->enabled)
				continue;
			vty_out(vty, "interface %s\n", port->ifname);
			vty_out(vty, " ptp enable\n");
			if (port->announce_set &&
			    port->log_announce != ptpd->cfg.log_announce)
				vty_out(vty, " ptp announce-interval %d\n",
					port->log_announce);
			if (port->sync_set &&
			    port->log_sync != ptpd->cfg.log_sync)
				vty_out(vty, " ptp sync-interval %d\n",
					port->log_sync);
			if (port->delay_set &&
			    port->log_delay != ptpd->cfg.log_delay)
				vty_out(vty, " ptp delay-req-interval %d\n",
					port->log_delay);
			if (port->delay_set &&
			    port->delay != ptpd->cfg.delay)
				vty_out(vty, " ptp delay-mechanism %s\n",
					ptpd_delay_str(port->delay));
			if (port->local_priority_set &&
			    port->local_priority != ptpd->cfg.local_priority)
				vty_out(vty, " ptp local-priority %u\n",
					port->local_priority);
			if (port->asymmetry_set && port->asymmetry_ns)
				vty_out(vty, " ptp asymmetry %d\n",
					port->asymmetry_ns);
			vty_out(vty, " exit\n");
			lines += 3;
		}
	}

	return lines;
}

/* ------------------------------------------------------------------ */
/* Init                                                               */
/* ------------------------------------------------------------------ */

void ptpd_vty_init(void)
{
	install_element(CONFIG_NODE, &ptp_enable_cmd);
	install_element(CONFIG_NODE, &ptp_mode_cmd);
	install_element(CONFIG_NODE, &ptp_profile_cmd);
	install_element(CONFIG_NODE, &ptp_domain_cmd);
	install_element(CONFIG_NODE, &ptp_transport_cmd);
	install_element(CONFIG_NODE, &ptp_delay_cmd);
	install_element(CONFIG_NODE, &ptp_two_step_cmd);
	install_element(CONFIG_NODE, &ptp_slave_only_cmd);
	install_element(CONFIG_NODE, &ptp_priority1_cmd);
	install_element(CONFIG_NODE, &ptp_priority2_cmd);
	install_element(CONFIG_NODE, &ptp_clock_class_cmd);
	install_element(CONFIG_NODE, &ptp_clock_accuracy_cmd);
	install_element(CONFIG_NODE, &ptp_variance_cmd);
	install_element(CONFIG_NODE, &ptp_minor_version_cmd);
	install_element(CONFIG_NODE, &ptp_sync_interval_cmd);
	install_element(CONFIG_NODE, &ptp_announce_interval_cmd);
	install_element(CONFIG_NODE, &ptp_delay_interval_cmd);
	install_element(CONFIG_NODE, &ptpd_announce_timeout_cmd);
	install_element(CONFIG_NODE, &ptp_max_steps_cmd);
	install_element(CONFIG_NODE, &ptp_local_priority_cmd);
	install_element(CONFIG_NODE, &ptp_unicast_cmd);
	install_element(CONFIG_NODE, &ptp_sync_system_clock_cmd);
	install_element(CONFIG_NODE, &ptp_timestamp_cmd);
	install_element(CONFIG_NODE, &ptp_phc_index_cmd);
	install_element(CONFIG_NODE, &ptp_ingress_latency_cmd);
	install_element(CONFIG_NODE, &ptp_egress_latency_cmd);
	install_element(CONFIG_NODE, &ptp_asymmetry_cmd);
	install_element(CONFIG_NODE, &ptp_servo_cmd);
	install_element(CONFIG_NODE, &ptp_step_threshold_cmd);
	install_element(CONFIG_NODE, &ptp_first_step_threshold_cmd);

	install_element(INTERFACE_NODE, &ptp_if_enable_cmd);
	install_element(INTERFACE_NODE, &ptp_if_announce_interval_cmd);
	install_element(INTERFACE_NODE, &ptp_if_sync_interval_cmd);
	install_element(INTERFACE_NODE, &ptp_if_delay_interval_cmd);
	install_element(INTERFACE_NODE, &ptp_if_delay_cmd);
	install_element(INTERFACE_NODE, &ptp_if_local_priority_cmd);
	install_element(INTERFACE_NODE, &ptp_if_asymmetry_cmd);

	install_element(VIEW_NODE, &show_ptp_cmd);
	install_element(VIEW_NODE, &show_ptp_clock_cmd);
	install_element(VIEW_NODE, &show_ptp_parent_cmd);
	install_element(VIEW_NODE, &show_ptp_time_properties_cmd);
	install_element(VIEW_NODE, &show_ptp_port_cmd);
	install_element(VIEW_NODE, &show_ptp_servo_cmd);
	install_element(VIEW_NODE, &show_ptp_statistics_cmd);
	install_element(VIEW_NODE, &show_ptp_foreign_masters_cmd);
	install_element(VIEW_NODE, &show_ptp_config_cmd);
	install_element(VIEW_NODE, &show_ptp_capabilities_cmd);
	install_element(VIEW_NODE, &show_debugging_ptp_cmd);
	install_element(ENABLE_NODE, &clear_ptp_counters_cmd);

	install_element(CONFIG_NODE, &debug_ptp_cmd);
	install_element(ENABLE_NODE, &debug_ptp_cmd);
}
