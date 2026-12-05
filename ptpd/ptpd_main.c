// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR PTP daemon entry point.
 *
 * The protocol engine is linuxptp (ptp4l/phc2sys), managed as child
 * processes.  ptpd provides the FRR/vtysh control plane and the bridge
 * to the switch ASIC through the HAL layer in a later phase.
 */

#include <zebra.h>

#include <signal.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "privs.h"
#include "sigevent.h"
#include "version.h"
#include "vrf.h"

#include "ptpd.h"

struct event_loop *ptpd_master;

zebra_capabilities_t ptpd_caps[] = {ZCAP_NET_ADMIN, ZCAP_NET_RAW};

struct zebra_privs_t ptpd_privs = {
	/*
	 * ptp4l needs CAP_NET_ADMIN for SIOCSHWTSTAMP and CAP_NET_RAW for
	 * its packet sockets.  phc2sys needs CAP_SYS_TIME when system clock
	 * synchronization is enabled; the recommended deployment is to run
	 * the PTP daemons with that capability (or as root on the switch).
	 * We intentionally do not drop to the unprivileged FRR user here.
	 */
	.user = NULL,
	.group = NULL,
	.vty_group = NULL,
	.caps_p = ptpd_caps,
	.cap_num_p = array_size(ptpd_caps),
	.cap_num_i = 0,
};

static void ptpd_sigint(void)
{
	zlog_notice("ptpd terminating");
	ptpd_stop();
	ptpd_zebra_stop();
	frr_fini();
	exit(0);
}

static void ptpd_sighup(void)
{
	zlog_info("ptpd SIGHUP received");
}

static void ptpd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t ptpd_signals[] = {
	{.signal = SIGINT, .handler = ptpd_sigint},
	{.signal = SIGTERM, .handler = ptpd_sigint},
	{.signal = SIGHUP, .handler = ptpd_sighup},
	{.signal = SIGUSR1, .handler = ptpd_sigusr1},
};

static const struct frr_yang_module_info *const ptpd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(ptpd, PTP,
	.vty_port = PTPD_VTY_PORT,
	.proghelp = "FRR PTP (IEEE 1588) control plane.",
	.signals = ptpd_signals,
	.n_signals = array_size(ptpd_signals),
	.privs = &ptpd_privs,
	.yang_modules = ptpd_yang_modules,
	.n_yang_modules = array_size(ptpd_yang_modules),
);

int main(int argc, char **argv)
{
	frr_preinit(&ptpd_di, argc, argv);
	while (frr_getopt(argc, argv, NULL) != -1)
		;

	ptpd_master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	ptpd_init();
	if_cmd_init(ptpd_config_write);
	ptpd_vty_init();
	ptpd_start();

	frr_config_fork();
	ptpd_zebra_init();
	ptpd_apply_config();

	frr_run(ptpd_master);
	return 0;
}
