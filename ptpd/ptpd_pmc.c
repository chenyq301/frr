// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Small pmc(8) client used for show commands.
 *
 * linuxptp does not expose a JSON status API.  For the first integration
 * we run pmc over the ptp4l UNIX socket and parse the key/value output.
 * The function is deliberately bounded by a short timeout so a stuck
 * pmc cannot block the FRR CLI.
 */

#include <zebra.h>

#include "log.h"

#include "ptpd.h"
#include "ptpd_hal.h"

int ptpd_pmc_query(const char *id, char *out, size_t outlen)
{
	return ptpd_hal_pmc_query(id, out, outlen);
}

int ptpd_pmc_field(const char *buf, const char *key, char *out, size_t outlen)
{
	const char *p;
	size_t len = 0;

	if (!buf || !key || !out || outlen == 0)
		return -1;

	out[0] = '\0';
	p = buf;
	while ((p = strstr(p, key)) != NULL) {
		const char *v;

		if (p != buf && p[-1] != '\n' && p[-1] != '\t' &&
		    p[-1] != ' ') {
			p += strlen(key);
			continue;
		}

		v = p + strlen(key);
		while (*v == ' ' || *v == '\t')
			v++;
		while (*v && *v != '\r' && *v != '\n' && len + 1 < outlen)
			out[len++] = *v++;
		out[len] = '\0';
		return len ? 0 : -1;
	}

	return -1;
}
