// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR LLDP daemon entry point.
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
#include "zclient.h"

#include "lldpd.h"

zebra_capabilities_t lldpd_caps[] = {ZCAP_NET_RAW};

struct zebra_privs_t lldpd_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
	.vty_group = VTY_GROUP,
#endif
	.caps_p = lldpd_caps,
	.cap_num_p = array_size(lldpd_caps),
	.cap_num_i = 0,
};

static void lldpd_sigint(void)
{
	zlog_notice("lldpd terminating");
	lldpd_chan_fini();
	lldpd_stop();
	lldpd_zebra_stop();
	frr_fini();
	exit(0);
}

static void lldpd_sighup(void)
{
	zlog_info("lldpd SIGHUP received");
}

static void lldpd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t lldpd_signals[] = {
	{.signal = SIGINT, .handler = lldpd_sigint},
	{.signal = SIGTERM, .handler = lldpd_sigint},
	{.signal = SIGHUP, .handler = lldpd_sighup},
	{.signal = SIGUSR1, .handler = lldpd_sigusr1},
};

static const struct frr_yang_module_info *const lldpd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(lldpd, LLDP,
	.vty_port = LLDPD_VTY_PORT,
	.proghelp = "Implementation of IEEE 802.1AB LLDP.",
	.signals = lldpd_signals,
	.n_signals = array_size(lldpd_signals),
	.privs = &lldpd_privs,
	.yang_modules = lldpd_yang_modules,
	.n_yang_modules = array_size(lldpd_yang_modules),
);

int main(int argc, char **argv)
{
	frr_preinit(&lldpd_di, argc, argv);
	while (frr_getopt(argc, argv, NULL) != -1)
		;

	lldpd_master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	if_cmd_init(lldpd_config_write);
	lldpd_vty_init();
	lldpd_start();
	/* LLDPDU 的 HSL 直连通道（lldpd-lldp.sock，收 HSL 送来的帧）。 */
	lldpd_chan_init();

	frr_config_fork();
	lldpd_zebra_init();
	frr_run(lldpd_master);
	return 0;
}
