// SPDX-License-Identifier: GPL-2.0-or-later
#include "hsl_types.h"

#include <ctype.h>
#include <stdarg.h>

unsigned int hsl_debug_mask;
static hsl_log_cb log_cb;

void hsl_log_set_callback(hsl_log_cb cb)
{
	log_cb = cb;
}

void hsl_log(unsigned int flag, const char *fmt, ...)
{
	char buf[1024];
	va_list ap;

	if (!(hsl_debug_mask & flag))
		return;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (log_cb)
		log_cb(buf);
	else
		fprintf(stderr, "HSL-DEBUG: %s\n", buf);
}

const char *hsl_status_str(enum hsl_status st)
{
	switch (st) {
	case HSL_OK:
		return "OK";
	case HSL_ERR_INVAL:
		return "INVAL";
	case HSL_ERR_NOMEM:
		return "NOMEM";
	case HSL_ERR_NOTSUP:
		return "NOTSUP";
	case HSL_ERR_EXIST:
		return "EXIST";
	case HSL_ERR_NOENT:
		return "NOENT";
	case HSL_ERR_BUSY:
		return "BUSY";
	case HSL_ERR_SDK:
		return "SDK";
	case HSL_ERR_PARTIAL:
		return "PARTIAL";
	}
	return "UNKNOWN";
}

void hsl_debug_set(const char *spec)
{
	if (!spec || !spec[0]) {
		hsl_debug_mask = 0;
		return;
	}
	if (!strcmp(spec, "all")) {
		hsl_debug_mask = HSL_DBG_ALL;
		return;
	}

	hsl_debug_mask = 0;
	if (strstr(spec, "api"))
		hsl_debug_mask |= HSL_DBG_API;
	if (strstr(spec, "sdk"))
		hsl_debug_mask |= HSL_DBG_SDK;
	if (strstr(spec, "acl"))
		hsl_debug_mask |= HSL_DBG_ACL;
	if (strstr(spec, "qos"))
		hsl_debug_mask |= HSL_DBG_QOS;
	if (strstr(spec, "state"))
		hsl_debug_mask |= HSL_DBG_STATE;
	if (strstr(spec, "error"))
		hsl_debug_mask |= HSL_DBG_ERROR;
	if (strstr(spec, "trace"))
		hsl_debug_mask |= HSL_DBG_TRACE;
	if (strstr(spec, "lag"))
		hsl_debug_mask |= HSL_DBG_LAG;
	if (strstr(spec, "if"))
		hsl_debug_mask |= HSL_DBG_IF;
	if (strstr(spec, "host"))
		hsl_debug_mask |= HSL_DBG_HOST;
	if (strstr(spec, "route"))
		hsl_debug_mask |= HSL_DBG_ROUTE;
	if (strstr(spec, "fdb"))
		hsl_debug_mask |= HSL_DBG_FDB;
	if (strstr(spec, "mirror") || strstr(spec, "span"))
		hsl_debug_mask |= HSL_DBG_MIRROR;
	if (strstr(spec, "pkt") || strstr(spec, "packet"))
		hsl_debug_mask |= HSL_DBG_PKT;
}
