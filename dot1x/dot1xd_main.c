// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - daemon entry point.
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
#include "lib/version.h"
#include "vrf.h"
#include "zclient.h"

#include "dot1xd.h"

struct event_loop *master;

zebra_capabilities_t dot1xd_caps[] = {ZCAP_NET_RAW};

struct zebra_privs_t dot1xd_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
	.vty_group = VTY_GROUP,
#endif
	.caps_p = dot1xd_caps,
	.cap_num_p = array_size(dot1xd_caps),
	.cap_num_i = 0,
};

static void dot1xd_sigint(void)
{
	zlog_notice("dot1xd terminating");
	dot1x_eapol_fini();
	dot1x_radius_fini();
	dot1xd_zebra_stop();
	frr_fini();
	exit(0);
}

static void dot1xd_sighup(void)
{
	zlog_info("dot1xd SIGHUP received");
}

static void dot1xd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t dot1xd_signals[] = {
	{.signal = SIGINT, .handler = dot1xd_sigint},
	{.signal = SIGTERM, .handler = dot1xd_sigint},
	{.signal = SIGHUP, .handler = dot1xd_sighup},
	{.signal = SIGUSR1, .handler = dot1xd_sigusr1},
};

static const struct frr_yang_module_info *const dot1xd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(dot1xd, DOT1X,
	.vty_port = DOT1XD_VTY_PORT,
	.proghelp = "Implementation of IEEE 802.1X authenticator.",
	.signals = dot1xd_signals,
	.n_signals = array_size(dot1xd_signals),
	.privs = &dot1xd_privs,
	.yang_modules = dot1xd_yang_modules,
	.n_yang_modules = array_size(dot1xd_yang_modules),
);

int main(int argc, char **argv)
{
	frr_preinit(&dot1xd_di, argc, argv);
	while (frr_getopt(argc, argv, NULL) != -1)
		;

	master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	if_cmd_init(dot1xd_config_write);
	dot1xd_vty_init();
	dot1xd_zebra_init();
	dot1x_eapol_init(master);
	dot1x_radius_init(master);

	frr_config_fork();
	frr_run(master);
	return 0;
}
