// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR mstpd daemon entry point.
 */

#include <zebra.h>

#include <signal.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "version.h"
#include "privs.h"
#include "sigevent.h"
#include "vrf.h"
#include "zclient.h"

#include "mstpd.h"

zebra_capabilities_t mstpd_caps[] = {ZCAP_NET_RAW, ZCAP_NET_ADMIN};

struct zebra_privs_t mstpd_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
	.vty_group = VTY_GROUP,
#endif
	.caps_p = mstpd_caps,
	.cap_num_p = array_size(mstpd_caps),
	.cap_num_i = 0,
};

static void mstpd_sigint(void)
{
	zlog_notice("mstpd terminating");
	mstpd_packet_fini();
	mstpd_zebra_stop();
	frr_fini();
	exit(0);
}

static void mstpd_sighup(void)
{
	zlog_info("mstpd SIGHUP received");
}

static void mstpd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t mstpd_signals[] = {
	{.signal = SIGINT, .handler = mstpd_sigint},
	{.signal = SIGTERM, .handler = mstpd_sigint},
	{.signal = SIGHUP, .handler = mstpd_sighup},
	{.signal = SIGUSR1, .handler = mstpd_sigusr1},
};

static const struct frr_yang_module_info *const mstpd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(mstpd, MSTP,
	.vty_port = MSTPD_VTY_PORT,
	.proghelp = "Implementation of IEEE 802.1D/Q STP/RSTP/MSTP.",
	.signals = mstpd_signals,
	.n_signals = array_size(mstpd_signals),
	.privs = &mstpd_privs,
	.yang_modules = mstpd_yang_modules,
	.n_yang_modules = array_size(mstpd_yang_modules),
);

int main(int argc, char **argv)
{
	frr_preinit(&mstpd_di, argc, argv);
	while (frr_getopt(argc, argv, NULL) != -1)
		;

	master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	if_cmd_init(mstpd_config_write);
	mstpd_vty_init();
	mstpd_zebra_init();
	mstpd_core_start();

	frr_config_fork();
	frr_run(master);
	return 0;
}

