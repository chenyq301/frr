// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Linux bonding dataplane for static link aggregation.
 *
 * The LACP path keeps using the userspace TAP dataplane because the in-kernel
 * bonding rx_handler consumes LACPDUs before lacpd's AF_PACKET socket sees
 * them.  Static aggregation has no LACPDU, so a normal Linux bond is the
 * simplest and fastest dataplane.
 */

#include <zebra.h>

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

#include "log.h"

#include "lacpd.h"

static bool lag_ifname_ok(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return false;

	len = strlen(name);
	if (len >= IFNAMSIZ)
		return false;

	for (size_t i = 0; i < len; i++) {
		unsigned char c = name[i];

		if (!isalnum(c) && c != '_' && c != '-' && c != '.' &&
		    c != ':')
			return false;
	}

	return true;
}

static int lag_run(const char *fmt, ...)
{
	char cmd[512];
	va_list ap;
	int status;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	zlog_info("lacpd: dataplane: %s", cmd);

	lacpd_caps_raise();
	status = system(cmd);
	lacpd_caps_lower();
	if (status == -1)
		return -1;
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
		return 0;

	return -1;
}

int lacpd_bond_create(const char *name)
{
	if (!lag_ifname_ok(name))
		return -1;

	/* A leftover device from a previous run must not be reused with stale
	 * members/options. */
	(void)lag_run("ip link del %s 2>/dev/null", name);

	return lag_run("ip link add %s type bond mode balance-xor "
		       "miimon 100 xmit_hash_policy layer3+4",
		       name);
}

int lacpd_bond_destroy(const char *name)
{
	if (!lag_ifname_ok(name))
		return -1;

	return lag_run("ip link del %s 2>/dev/null", name);
}

int lacpd_bond_enslave(const char *name, const char *member)
{
	if (!lag_ifname_ok(name) || !lag_ifname_ok(member))
		return -1;

	/* Some bonding versions reject enslaving an administratively up
	 * device.  Bring it down for the enslave, then back up. */
	(void)lag_run("ip link set %s down", member);
	(void)lag_run("ip link set %s master %s 2>/dev/null", member, name);
	return lag_run("ip link set %s up", member);
}

int lacpd_bond_release(const char *member)
{
	if (!lag_ifname_ok(member))
		return -1;

	return lag_run("ip link set %s nomaster 2>/dev/null", member);
}

int lacpd_bond_member_up(const char *member)
{
	if (!lag_ifname_ok(member))
		return -1;

	return lag_run("ip link set %s up", member);
}

int lacpd_bond_set_up(const char *name, bool up)
{
	if (!lag_ifname_ok(name))
		return -1;

	return lag_run("ip link set %s %s", name, up ? "up" : "down");
}
