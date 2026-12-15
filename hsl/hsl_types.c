// SPDX-License-Identifier: GPL-2.0-or-later
#include "hsl_types.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>

unsigned int hsl_debug_mask;
/*
 * Development default: every HSAI boundary call is traced.  This can be
 * narrowed at runtime with "no debug hsai <module>" and restored with
 * "debug hsai all" or "debug hsai default".
 */
unsigned int hsl_hsai_debug_mask = HSL_HSAI_DBG_ALL;

static hsl_log_cb log_cb;

struct hsl_debug_name {
	const char *name;
	unsigned int flag;
};

static const struct hsl_debug_name hsl_debug_names[] = {
	{"acl", HSL_DBG_ACL},
	{"if", HSL_DBG_IF},
	{"svi", HSL_DBG_IF},
	{"lag", HSL_DBG_LAG},
	{"mirror", HSL_DBG_MIRROR},
	{"span", HSL_DBG_MIRROR},
	{"laguard", HSL_DBG_LAGUARD},
	{"sgcore", HSL_DBG_SGCORE},
	{"srcpolicy", HSL_DBG_SGCORE},
	{"src-policy", HSL_DBG_SGCORE},
	{"scanguard", HSL_DBG_SCANGUARD},
	{"sg", HSL_DBG_SCANGUARD},
	{"packet", HSL_DBG_PKT},
	{"pkt", HSL_DBG_PKT},
	{"qos", HSL_DBG_QOS},
	{"route", HSL_DBG_ROUTE},
	{"host", HSL_DBG_HOST},
	{"fdb", HSL_DBG_FDB},
	{"sdk", HSL_DBG_SDK},
	{"api", HSL_DBG_API},
	{"state", HSL_DBG_STATE},
	{"error", HSL_DBG_ERROR},
	{"trace", HSL_DBG_TRACE},
	{"all", HSL_DBG_ALL},
	{NULL, 0},
};

static const struct hsl_debug_name hsl_hsai_debug_names[] = {
	{"acl", HSL_HSAI_DBG_ACL},
	{"if", HSL_HSAI_DBG_IF},
	{"svi", HSL_HSAI_DBG_IF},
	{"lag", HSL_HSAI_DBG_LAG},
	{"mirror", HSL_HSAI_DBG_MIRROR},
	{"span", HSL_HSAI_DBG_MIRROR},
	{"packet", HSL_HSAI_DBG_PKT},
	{"pkt", HSL_HSAI_DBG_PKT},
	{"qos", HSL_HSAI_DBG_QOS},
	{"route", HSL_HSAI_DBG_ROUTE},
	{"host", HSL_HSAI_DBG_HOST},
	{"fdb", HSL_HSAI_DBG_FDB},
	{"laguard", HSL_HSAI_DBG_LAGUARD},
	{"sgcore", HSL_HSAI_DBG_SGCORE},
	{"srcpolicy", HSL_HSAI_DBG_SGCORE},
	{"src-policy", HSL_HSAI_DBG_SGCORE},
	{"scanguard", HSL_HSAI_DBG_SCANGUARD},
	{"sg", HSL_HSAI_DBG_SCANGUARD},
	{"common", HSL_HSAI_DBG_COMMON},
	{"sdk", HSL_HSAI_DBG_COMMON},
	{"init", HSL_HSAI_DBG_COMMON},
	{"all", HSL_HSAI_DBG_ALL},
	{NULL, 0},
};

static const struct hsl_debug_name *find_debug_name(
	const struct hsl_debug_name *table, const char *name)
{
	if (!name || !name[0])
		return NULL;
	for (; table->name; table++) {
		if (!strcmp(table->name, name))
			return table;
	}
	return NULL;
}

static void hsl_emit(const char *msg)
{
	if (log_cb)
		log_cb(msg);
	else
		fprintf(stderr, "HSL-DEBUG: %s\n", msg);
}

void hsl_log_set_callback(hsl_log_cb cb)
{
	log_cb = cb;
}

void hsl_log_raw(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	hsl_emit(buf);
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
	hsl_emit(buf);
}

unsigned int hsl_hsai_flag_from_hsl(unsigned int hsl_flag)
{
	unsigned int mask = 0;

	if (hsl_flag & HSL_DBG_ALL)
		return HSL_HSAI_DBG_ALL;
	if (hsl_flag & HSL_DBG_ACL)
		mask |= HSL_HSAI_DBG_ACL;
	if (hsl_flag & HSL_DBG_IF)
		mask |= HSL_HSAI_DBG_IF;
	if (hsl_flag & HSL_DBG_LAG)
		mask |= HSL_HSAI_DBG_LAG;
	if (hsl_flag & HSL_DBG_MIRROR)
		mask |= HSL_HSAI_DBG_MIRROR;
	if (hsl_flag & HSL_DBG_PKT)
		mask |= HSL_HSAI_DBG_PKT;
	if (hsl_flag & HSL_DBG_QOS)
		mask |= HSL_HSAI_DBG_QOS;
	if (hsl_flag & HSL_DBG_ROUTE)
		mask |= HSL_HSAI_DBG_ROUTE;
	if (hsl_flag & HSL_DBG_HOST)
		mask |= HSL_HSAI_DBG_HOST;
	if (hsl_flag & HSL_DBG_FDB)
		mask |= HSL_HSAI_DBG_FDB;
	if (hsl_flag & HSL_DBG_SGCORE)
		mask |= HSL_HSAI_DBG_SGCORE;
	if (hsl_flag & HSL_DBG_SCANGUARD)
		mask |= HSL_HSAI_DBG_SCANGUARD;
	if (hsl_flag & (HSL_DBG_SDK | HSL_DBG_API))
		mask |= HSL_HSAI_DBG_COMMON;
	/* Errors must be visible whenever any HSAI module is enabled. */
	if (hsl_flag & HSL_DBG_ERROR)
		mask |= HSL_HSAI_DBG_ALL;
	if (!mask)
		mask = HSL_HSAI_DBG_COMMON;
	return mask;
}

void hsl_hsai_log(unsigned int flag, const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	unsigned int mods = hsl_hsai_flag_from_hsl(flag);

	if (!(hsl_hsai_debug_mask & mods))
		return;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	hsl_emit(buf);
}

static void debug_set_from_spec(const char *spec,
				const struct hsl_debug_name *table,
				unsigned int *mask)
{
	char buf[256];
	char *tok;

	*mask = 0;
	if (!spec || !spec[0])
		return;
	snprintf(buf, sizeof(buf), "%s", spec);
	for (tok = strtok(buf, ", \t\r\n"); tok;
	     tok = strtok(NULL, ", \t\r\n")) {
		const struct hsl_debug_name *e = find_debug_name(table, tok);

		if (e)
			*mask |= e->flag;
	}
}

void hsl_debug_set(const char *spec)
{
	debug_set_from_spec(spec, hsl_debug_names, &hsl_debug_mask);
}

bool hsl_debug_enable(const char *name, bool enable)
{
	const struct hsl_debug_name *e = find_debug_name(hsl_debug_names, name);

	if (!e)
		return false;
	if (enable)
		hsl_debug_mask |= e->flag;
	else
		hsl_debug_mask &= ~e->flag;
	return true;
}

unsigned int hsl_debug_get_mask(void)
{
	return hsl_debug_mask;
}

static void debug_mask_str(const struct hsl_debug_name *table,
			   unsigned int mask, char *buf, size_t len)
{
	size_t off = 0;
	unsigned int seen = 0;
	bool first = true;
	bool all = true;

	if (!buf || !len)
		return;
	if (!mask) {
		snprintf(buf, len, "none");
		return;
	}
	for (const struct hsl_debug_name *e = table; e->name; e++) {
		if (e->flag == HSL_DBG_ALL || e->flag == HSL_HSAI_DBG_ALL)
			continue;
		if (!(mask & e->flag))
			all = false;
	}
	if (all) {
		snprintf(buf, len, "all");
		return;
	}
	buf[0] = '\0';
	for (const struct hsl_debug_name *e = table; e->name; e++) {
		if (e->flag == HSL_DBG_ALL || e->flag == HSL_HSAI_DBG_ALL)
			continue;
		if (!(mask & e->flag) || (seen & e->flag))
			continue;
		seen |= e->flag;
		off += snprintf(buf + off, len - off, "%s%s",
				first ? "" : ",", e->name);
		first = false;
		if (off >= len)
			break;
	}
	if (!buf[0])
		snprintf(buf, len, "none");
}

void hsl_debug_mask_str(char *buf, size_t len)
{
	debug_mask_str(hsl_debug_names, hsl_debug_mask, buf, len);
}

void hsl_hsai_debug_set(const char *spec)
{
	debug_set_from_spec(spec, hsl_hsai_debug_names, &hsl_hsai_debug_mask);
}

bool hsl_hsai_debug_enable(const char *name, bool enable)
{
	const struct hsl_debug_name *e =
		find_debug_name(hsl_hsai_debug_names, name);

	if (!e)
		return false;
	if (enable)
		hsl_hsai_debug_mask |= e->flag;
	else
		hsl_hsai_debug_mask &= ~e->flag;
	return true;
}

unsigned int hsl_hsai_debug_get_mask(void)
{
	return hsl_hsai_debug_mask;
}

void hsl_hsai_debug_mask_str(char *buf, size_t len)
{
	debug_mask_str(hsl_hsai_debug_names, hsl_hsai_debug_mask, buf, len);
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
	case HSL_ERR_NOSPC:
		return "NOSPC";
	case HSL_ERR_PERM:
		return "PERM";
	case HSL_ERR_NODEV:
		return "NODEV";
	case HSL_ERR_TIMEDOUT:
		return "TIMEDOUT";
	}
	return "UNKNOWN";
}

/*
 * hsl_status_from_errno - 把 SDK 返回的负 errno 统一映射为 HSL 状态码。
 *
 * 用法：
 *   int rc = hsl_status_from_errno(sdk_rv);
 *   if (rc != HSL_OK) { ... }
 *
 * 注意：
 *   - 成功 0 映射为 HSL_OK；
 *   - 未知负值统一落到 HSL_ERR_SDK，调用方日志里应同时打印原始 rv。
 */
int hsl_status_from_errno(int rv)
{
	if (rv == 0)
		return HSL_OK;
	switch (rv) {
	case -EINVAL:
		return HSL_ERR_INVAL;
	case -ENOMEM:
		return HSL_ERR_NOMEM;
	case -ENOSYS:
		return HSL_ERR_NOTSUP;
	case -EEXIST:
		return HSL_ERR_EXIST;
	case -ENOENT:
		return HSL_ERR_NOENT;
	case -ENOSPC:
		return HSL_ERR_NOSPC;
	case -EPERM:
		return HSL_ERR_PERM;
	case -EBUSY:
		return HSL_ERR_BUSY;
	case -ENODEV:
		return HSL_ERR_NODEV;
	case -ETIMEDOUT:
		return HSL_ERR_TIMEDOUT;
	default:
		return HSL_ERR_SDK;
	}
}
