/* SPDX-License-Identifier: Apache-2.0
 * mock_srcpolicy.c - srcpolicy 后端内存实现（仅测试使用）。
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_srcpolicy.h"
#include "vpp_sdk_srcpolicy_internal.h"
#include "mock_srcpolicy.h"

struct srm_state srm;

static void rec(const char *fmt, ...)
{
	va_list ap;

	if (srm.ncalls >= SRM_MAX_CALLS)
		return;
	va_start(ap, fmt);
	vsnprintf(srm.calls[srm.ncalls], SRM_CALL_LEN, fmt, ap);
	va_end(ap);
	srm.ncalls++;
}

void srm_reset(void)
{
	memset(&srm, 0, sizeof(srm));
}

int srm_find(const char *prefix, int from)
{
	int i;

	for (i = from; i < srm.ncalls; i++)
		if (strncmp(srm.calls[i], prefix, strlen(prefix)) == 0)
			return i;
	return -1;
}

int srm_count(const char *prefix)
{
	int i, n = 0;

	for (i = 0; i < srm.ncalls; i++)
		if (strncmp(srm.calls[i], prefix, strlen(prefix)) == 0)
			n++;
	return n;
}

/* 写调用的统一注入点：返回 0 表示继续执行，否则返回错误码。 */
static int inject(void)
{
	if (srm.next_rv) {
		int rv = srm.next_rv;

		srm.next_rv = 0;
		return rv;
	}
	if (srm.disconnected)
		return -ENODEV;
	return 0;
}

/* 读调用的注入点：断线时返回 -ENODEV。 */
static int read_gate(void)
{
	return srm.disconnected ? -ENODEV : 0;
}

/* ---- SDK 锁与错误记录桩 ---- */
void vpp_sdk_lock(void) { srm.lock_depth++; }
void vpp_sdk_unlock(void) { srm.lock_depth--; }
void vpp_sdk_set_error(const char *fmt, ...)
{
	(void)fmt;
	srm.errors++;
}

static void fmt_addr(char *b, size_t n, const uint8_t a[4], int len)
{
	snprintf(b, n, "%u.%u.%u.%u/%d", a[0], a[1], a[2], a[3], len);
}

/* ---- 能力与状态 ---- */
static int m_caps(struct vpp_sdk_srcpolicy_caps *out)
{
	int rv;

	rec("caps_get");
	rv = read_gate();
	if (rv)
		return rv;
	memset(out, 0, sizeof(*out));
	out->version = srm.caps_version ? srm.caps_version : 1;
	out->workers = 1;
	out->allow_max = 4096;
	out->protect_max = 4096;
	out->block_slots = 16384;
	out->verdict_slots = 131072;
	out->verdict_cap_max = 65536;
	out->sgcore_available = true;
	return 0;
}
static int m_sync(struct vpp_sdk_srcpolicy_sync_status *out)
{
	rec("sync_status_get");
	memset(out, 0, sizeof(*out));
	out->last_tick_age_ms = 5;
	return 0;
}
static int m_stats(struct vpp_sdk_srcpolicy_stats *out)
{
	rec("stats_get");
	memset(out, 0, sizeof(*out));
	out->block_hits = srm.stat_block_hits;
	return 0;
}

/* ---- 全局 ---- */
static int m_am_set(bool on, const char *r)
{
	int rv;

	rec("auto_mitigation_set %d %s", on, r);
	rv = inject();
	if (!rv) {
		srm.am_on = on;
		srm.am_set = true;
	}
	return rv;
}
static int m_am_get(bool *on)
{
	rec("auto_mitigation_get");
	*on = srm.am_on;
	return 0;
}
static int m_bp_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *r)
{
	int rv;

	rec("block_policy_set %d 0x%x %s", p->auto_block, p->gate_mask, r);
	rv = inject();
	if (!rv)
		srm.bp = *p;
	return rv;
}
static int m_bp_get(struct vpp_sdk_srcpolicy_block_policy *o)
{
	rec("block_policy_get");
	*o = srm.bp;
	return 0;
}
static int m_g_set(const struct vpp_sdk_srcpolicy_global *g, const char *r)
{
	int rv;

	rec("global_set %u %u %u %s", g->verdict_drop_cap, g->audit_retain, g->verdict_hyst_pct, r);
	rv = inject();
	if (!rv)
		srm.g = *g;
	return rv;
}
static int m_g_get(struct vpp_sdk_srcpolicy_global *o)
{
	rec("global_get");
	*o = srm.g;
	return 0;
}

/* ---- 前缀表（allow / protect 共用逻辑） ---- */
static int pfx_find(struct vpp_sdk_srcpolicy_pfx_entry *t, int n, const struct vpp_sdk_srcpolicy_prefix *p)
{
	int i;

	for (i = 0; i < n; i++)
		if (t[i].prefix.len == p->len && memcmp(t[i].prefix.addr, p->addr, 4) == 0)
			return i;
	return -1;
}
static int pfx_add(struct vpp_sdk_srcpolicy_pfx_entry *t, int *n, const struct vpp_sdk_srcpolicy_prefix *p,
		   bool perm, uint32_t expire, const char *r)
{
	int i = pfx_find(t, *n, p);

	if (i < 0) {
		if (*n >= SRM_MAX_ROWS)
			return -ENOSPC;
		i = (*n)++;
		memset(&t[i], 0, sizeof(t[i]));
		t[i].prefix = *p;
	}
	t[i].permanent = perm;
	t[i].remaining_s = perm ? 0 : expire * 60;
	strncpy(t[i].reason, r, sizeof(t[i].reason) - 1);
	return 0;
}
static int pfx_del(struct vpp_sdk_srcpolicy_pfx_entry *t, int *n, const struct vpp_sdk_srcpolicy_prefix *p)
{
	int i = pfx_find(t, *n, p);

	if (i < 0)
		return -ENOENT;
	memmove(&t[i], &t[i + 1], (*n - i - 1) * sizeof(*t));
	(*n)--;
	return 0;
}
static int pfx_dump(struct vpp_sdk_srcpolicy_pfx_entry *t, int n, struct vpp_sdk_srcpolicy_pfx_entry *rows,
		    size_t cap, size_t *out_n)
{
	int i;

	if ((size_t)n > cap)
		return -ENOSPC;
	for (i = 0; i < n; i++)
		rows[i] = t[i];
	*out_n = n;
	return 0;
}

static int m_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t e, const char *r)
{
	char a[32];
	int rv;

	fmt_addr(a, sizeof(a), p->addr, p->len);
	rec("allow_add %s %u %s", a, e, r);
	rv = inject();
	if (!rv)
		rv = pfx_add(srm.allow, &srm.n_allow, p, e == 0, e, r);
	return rv;
}
static int m_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *r)
{
	char a[32];
	int rv;

	fmt_addr(a, sizeof(a), p->addr, p->len);
	rec("allow_del %s %s", a, r);
	rv = inject();
	if (!rv)
		rv = pfx_del(srm.allow, &srm.n_allow, p);
	return rv;
}
static int m_allow_clear(const char *r)
{
	int rv;

	rec("allow_clear %s", r);
	rv = inject();
	if (!rv)
		srm.n_allow = 0;
	return rv;
}
static int m_allow_dump(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n)
{
	rec("allow_dump");
	if (read_gate())
		return -ENODEV;
	return pfx_dump(srm.allow, srm.n_allow, rows, cap, n);
}

static int m_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *r)
{
	char a[32];
	int rv;

	fmt_addr(a, sizeof(a), p->addr, p->len);
	rec("protect_add %s %s", a, r);
	rv = inject();
	if (!rv)
		rv = pfx_add(srm.protect, &srm.n_protect, p, true, 0, r);
	return rv;
}
static int m_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *r)
{
	char a[32];
	int rv;

	fmt_addr(a, sizeof(a), p->addr, p->len);
	rec("protect_del %s %s", a, r);
	rv = inject();
	if (!rv)
		rv = pfx_del(srm.protect, &srm.n_protect, p);
	return rv;
}
static int m_protect_clear(const char *r)
{
	int rv;

	rec("protect_clear %s", r);
	rv = inject();
	if (!rv)
		srm.n_protect = 0;
	return rv;
}
static int m_protect_dump(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n)
{
	rec("protect_dump");
	if (read_gate())
		return -ENODEV;
	return pfx_dump(srm.protect, srm.n_protect, rows, cap, n);
}

/* ---- 黑名单 ---- */
static int blk_find(const struct vpp_sdk_srcpolicy_ip4 *a)
{
	int i;

	for (i = 0; i < srm.n_block; i++)
		if (memcmp(srm.block[i].addr.addr, a->addr, 4) == 0)
			return i;
	return -1;
}
static int m_block_add(const struct vpp_sdk_srcpolicy_ip4 *a, uint32_t e, const char *r)
{
	int rv, i;

	rec("block_add %u.%u.%u.%u %u %s", a->addr[0], a->addr[1], a->addr[2], a->addr[3], e, r);
	rv = inject();
	if (rv)
		return rv;
	i = blk_find(a);
	if (i < 0) {
		if (srm.n_block >= SRM_MAX_ROWS)
			return -ENOSPC;
		i = srm.n_block++;
		memset(&srm.block[i], 0, sizeof(srm.block[i]));
		srm.block[i].addr = *a;
		srm.block[i].origin = VPP_SDK_SRCPOLICY_ORIGIN_MANUAL;
		srm.block[i].owner = VPP_SDK_SRCPOLICY_OWNER_MANUAL;
		srm.block[i].attack = -1;
	}
	srm.block[i].permanent = (e == 0);
	srm.block[i].remaining_s = e * 60;
	strncpy(srm.block[i].reason, r, sizeof(srm.block[i].reason) - 1);
	srm.block[i].reason_count++;
	return 0;
}
static int m_block_del(const struct vpp_sdk_srcpolicy_ip4 *a, const char *r)
{
	int rv, i;

	rec("block_del %u.%u.%u.%u %s", a->addr[0], a->addr[1], a->addr[2], a->addr[3], r);
	rv = inject();
	if (rv)
		return rv;
	i = blk_find(a);
	if (i < 0)
		return -ENOENT;
	memmove(&srm.block[i], &srm.block[i + 1], (srm.n_block - i - 1) * sizeof(srm.block[0]));
	srm.n_block--;
	return 0;
}
static int m_block_clear(enum vpp_sdk_srcpolicy_clear_scope s, const char *r)
{
	int rv;

	rec("block_clear %d %s", (int)s, r);
	rv = inject();
	if (rv)
		return rv;
	if (s == VPP_SDK_SRCPOLICY_CLEAR_MANUAL || s == VPP_SDK_SRCPOLICY_CLEAR_ALL)
		srm.n_block = 0;
	return 0;
}
static int m_block_dump(struct vpp_sdk_srcpolicy_entry *rows, size_t cap, size_t *n)
{
	rec("block_dump");
	if (read_gate())
		return -ENODEV;
	if ((size_t)srm.n_block > cap)
		return -ENOSPC;
	memcpy(rows, srm.block, (size_t)srm.n_block * sizeof(*rows));
	*n = srm.n_block;
	return 0;
}

/* ---- 持久裁决 ---- */
static int m_v_dump(struct vpp_sdk_srcpolicy_verdict_entry *rows, size_t cap, size_t *n)
{
	rec("verdict_dump");
	if (read_gate())
		return -ENODEV;
	if ((size_t)srm.n_verdict > cap)
		return -ENOSPC;
	memcpy(rows, srm.verdict, (size_t)srm.n_verdict * sizeof(*rows));
	*n = srm.n_verdict;
	return 0;
}
static int m_v_usage(struct vpp_sdk_srcpolicy_verdict_usage *out)
{
	uint32_t cap = srm.g.verdict_drop_cap ? srm.g.verdict_drop_cap : 16384;

	rec("verdict_usage_get");
	if (read_gate())
		return -ENODEV;
	memset(out, 0, sizeof(*out));
	out->live = srm.n_verdict;
	out->cap = cap;
	out->full = out->live >= cap;
	out->hyst_pct = srm.g.verdict_hyst_pct;
	out->recover_at = cap * (100 - out->hyst_pct) / 100;
	return 0;
}
static bool v_match(const struct vpp_sdk_srcpolicy_verdict_entry *e, const struct vpp_sdk_srcpolicy_verdict_filter *f)
{
	if (f->all)
		return true;
	if (f->sw_if_index != VPP_SDK_SRCPOLICY_IF_ANY && e->sw_if_index != f->sw_if_index)
		return false;
	if (f->attack != -1 && e->attack != f->attack)
		return false;
	if (f->has_src && memcmp(e->src.addr, f->src.addr, 4) != 0)
		return false;
	return true;
}
static int m_v_clear(const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *r)
{
	int i, rv, removed = 0;

	rec("verdict_clear %d %s", (int)f->all, r);
	rv = inject();
	if (rv)
		return rv;
	for (i = 0; i < srm.n_verdict;) {
		if (v_match(&srm.verdict[i], f)) {
			memmove(&srm.verdict[i], &srm.verdict[i + 1], (srm.n_verdict - i - 1) * sizeof(srm.verdict[0]));
			srm.n_verdict--;
			removed++;
			continue;
		}
		i++;
	}
	return removed ? 0 : -ENOENT;
}

const struct vpp_sdk_srcpolicy_ops srm_ops = {
	.caps_get = m_caps,
	.sync_status_get = m_sync,
	.stats_get = m_stats,
	.auto_mitigation_set = m_am_set,
	.auto_mitigation_get = m_am_get,
	.block_policy_set = m_bp_set,
	.block_policy_get = m_bp_get,
	.global_set = m_g_set,
	.global_get = m_g_get,
	.allow_add = m_allow_add,
	.allow_del = m_allow_del,
	.allow_clear = m_allow_clear,
	.allow_dump = m_allow_dump,
	.protect_add = m_protect_add,
	.protect_del = m_protect_del,
	.protect_clear = m_protect_clear,
	.protect_dump = m_protect_dump,
	.block_add = m_block_add,
	.block_del = m_block_del,
	.block_clear = m_block_clear,
	.block_dump = m_block_dump,
	.verdict_dump = m_v_dump,
	.verdict_usage_get = m_v_usage,
	.verdict_clear = m_v_clear,
};
