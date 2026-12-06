// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR NTP daemon entry point.
 *
 * The protocol engine is NTPsec ntpd, managed as a child process.  This
 * daemon provides the FRR/vtysh control plane.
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

#include "ntpd.h"

struct event_loop *ntpd_master;

zebra_capabilities_t ntpd_caps[] = {ZCAP_BIND};

struct zebra_privs_t ntpd_privs = {
	.user = NULL,
	.group = NULL,
	.vty_group = NULL,
	.caps_p = ntpd_caps,
	.cap_num_p = array_size(ntpd_caps),
	.cap_num_i = 0,
};

static void ntpd_sigint(void)
{
	zlog_notice("ntpd terminating");
	ntpd_stop();
	ntpd_zebra_stop();
	frr_fini();
	exit(0);
}

static void ntpd_sighup(void)
{
	zlog_info("ntpd SIGHUP received");
}

static void ntpd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t ntpd_signals[] = {
	{.signal = SIGINT, .handler = ntpd_sigint},
	{.signal = SIGTERM, .handler = ntpd_sigint},
	{.signal = SIGHUP, .handler = ntpd_sighup},
	{.signal = SIGUSR1, .handler = ntpd_sigusr1},
};

static const struct frr_yang_module_info *const ntpd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(ntpd, NTP,
	.vty_port = NTPD_VTY_PORT,
	.proghelp = "FRR NTP (Network Time Protocol) control plane.",
	.signals = ntpd_signals,
	.n_signals = array_size(ntpd_signals),
	.privs = &ntpd_privs,
	.yang_modules = ntpd_yang_modules,
	.n_yang_modules = array_size(ntpd_yang_modules),
);

int main(int argc, char **argv)
{
	frr_preinit(&ntpd_di, argc, argv);
	while (frr_getopt(argc, argv, NULL) != -1)
		;

	ntpd_master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	ntpd_init();
	if_cmd_init(ntpd_config_write);
	ntpd_vty_init();
	ntpd_start();

	frr_config_fork();
	ntpd_zebra_init();
	ntpd_apply_config();

	frr_run(ntpd_master);
	return 0;
}
