/* SPDX-License-Identifier: Apache-2.0
 * mock_scanguard.c - scanguard 后端内存实现（仅测试使用，v3.5）。
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_scanguard.h"
#include "vpp_sdk_scanguard_internal.h"
#include "mock_scanguard.h"

struct sgm_state sgm;

static void rec(const char *fmt, ...)
{
	va_list ap;

	if (sgm.ncalls >= SGM_MAX_CALLS)
		return;
	va_start(ap, fmt);
	vsnprintf(sgm.calls[sgm.ncalls], SGM_CALL_LEN, fmt, ap);
	va_end(ap);
	sgm.ncalls++;
}

void sgm_reset(void)
{
	memset(&sgm, 0, sizeof(sgm));
	sgm.attack_mask = 3;
	sgm.workers = 1;
	sgm.sgcore_available = true;
	sgm.alert_rate = 100;
	sgm.block_ok = true;
	sgm.max_ifs = 256;
	sgm.alert_ring = 1024;
	sgm.audit_retain = 1000;
}

void sgm_add_if(const char *name, uint32_t sw)
{
	struct sgm_if *f = &sgm.ifs[sgm.n_ifs++];

	strncpy(f->name, name, VPP_SDK_SG_IFNAME_MAX);
	f->sw = sw;
}

static int row_find(uint32_t sw, int attack)
{
	int i;

	for (i = 0; i < sgm.n_rows; i++)
		if (sgm.rows[i].sw_if_index == sw && sgm.rows[i].attack == attack)
			return i;
	return -1;
}

static int row_add(uint32_t sw, int attack)
{
	int i = row_find(sw, attack);

	if (i >= 0)
		return i;
	if (sgm.n_rows >= SGM_MAX_ROWS)
		return -1;
	i = sgm.n_rows++;
	memset(&sgm.rows[i], 0, sizeof(sgm.rows[i]));
	sgm.rows[i].sw_if_index = sw;
	sgm.rows[i].attack = attack;
	return i;
}

void sgm_put_row(uint32_t sw, int attack, const struct vpp_sdk_scanguard_attack_cfg *cfg)
{
	int i = row_add(sw, attack);

	if (i >= 0)
		sgm.rows[i].cfg = *cfg;
}

void sgm_set_stats(uint32_t sw, int attack, uint64_t triggered)
{
	int i = row_find(sw, attack);

	if (i >= 0)
		sgm.st[i].triggered = triggered;
}

void sgm_emit(const struct vpp_sdk_scanguard_alert *a)
{
	if (sgm.n_ev < SGM_MAX_EV)
		sgm.ev[sgm.n_ev++] = *a;
}

void sgm_emit_audit(const struct vpp_sdk_scanguard_audit *a)
{
	if (sgm.n_aud_ev < SGM_MAX_AUD)
		sgm.aud_ev[sgm.n_aud_ev++] = *a;
}

const char *sgm_ifname_for(uint32_t sw)
{
	int i;

	for (i = 0; i < sgm.n_ifs; i++)
		if (sgm.ifs[i].sw == sw)
			return sgm.ifs[i].name;
	return "";
}

/* 写操作成功后的审计记录（模拟插件的审计环，保留条数上限 audit_retain）。 */
static void aud_add(enum vpp_sdk_scanguard_audit_op op, const char *ifname, int attack, const char *reason)
{
	struct vpp_sdk_scanguard_audit a;

	memset(&a, 0, sizeof(a));
	a.op = op;
	a.ts_ms = 1000 + sgm.ncalls;
	if (ifname)
		snprintf(a.ifname, sizeof(a.ifname), "%s", ifname);
	a.attack = attack;
	snprintf(a.reason, sizeof(a.reason), "%s", reason);
	if (sgm.n_aud >= (int)sgm.audit_retain) {
		memmove(&sgm.aud[0], &sgm.aud[1], (sgm.n_aud - 1) * sizeof(sgm.aud[0]));
		sgm.n_aud--;
	}
	if (sgm.audit_retain)
		sgm.aud[sgm.n_aud++] = a;
	if (sgm.want_alerts)
		sgm_emit_audit(&a);
}

int sgm_find(const char *prefix, int from)
{
	int i;

	for (i = from; i < sgm.ncalls; i++)
		if (strncmp(sgm.calls[i], prefix, strlen(prefix)) == 0)
			return i;
	return -1;
}

int sgm_count(const char *prefix)
{
	int i, n = 0;

	for (i = 0; i < sgm.ncalls; i++)
		if (strncmp(sgm.calls[i], prefix, strlen(prefix)) == 0)
			n++;
	return n;
}

/* 写调用注入点：一次性错误优先，其次断线。 */
static int inject(void)
{
	if (sgm.next_rv) {
		int rv = sgm.next_rv;

		sgm.next_rv = 0;
		return rv;
	}
	return sgm.disconnected ? -ENODEV : 0;
}

static int read_gate(void)
{
	return sgm.disconnected ? -ENODEV : 0;
}

/* ---- SDK 锁桩 ---- */
void vpp_sdk_lock(void) { sgm.lock_depth++; }
void vpp_sdk_unlock(void) { sgm.lock_depth--; }

/* ---- 后端 ---- */
static bool m_connected(void)
{
	return !sgm.disconnected;
}

static int m_resolve_if(const char *name, uint32_t *sw)
{
	int i;

	for (i = 0; i < sgm.n_ifs; i++)
		if (strcmp(sgm.ifs[i].name, name) == 0) {
			*sw = sgm.ifs[i].sw;
			return 0;
		}
	return -ENODEV;
}

static int m_ifname_of(uint32_t sw, char *buf, size_t len)
{
	int i;

	for (i = 0; i < sgm.n_ifs; i++)
		if (sgm.ifs[i].sw == sw) {
			snprintf(buf, len, "%s", sgm.ifs[i].name);
			return 0;
		}
	return -ENODEV;
}

static int m_caps_get(struct vpp_sdk_scanguard_caps *out, uint32_t *feat)
{
	rec("caps_get");
	if (sgm.caps_missing)
		return -ENOTSUP;
	if (read_gate())
		return -ENODEV;
	memset(out, 0, sizeof(*out));
	out->version = sgm.version ? sgm.version : VPP_SDK_SCANGUARD_VERSION_EXPECT;
	out->attack_mask = sgm.attack_mask;
	out->workers = sgm.workers;
	out->sgcore_available = sgm.sgcore_available;
	out->alert_rate_per_s = sgm.alert_rate;
	out->max_ifs = sgm.max_ifs;
	out->alert_ring = sgm.alert_ring;
	out->audit_retain = sgm.audit_retain;
	*feat = sgm.feat;
	return 0;
}

static int m_global_set(uint32_t rate, const char *reason)
{
	int rv;

	rec("global_set %u %s", rate, reason);
	rv = inject();
	if (!rv) {
		sgm.alert_rate = rate;
		aud_add(VPP_SDK_SG_AUDIT_GLOBAL_SET, NULL, -1, reason);
	}
	return rv;
}

static int m_global_get(struct vpp_sdk_scanguard_global *out)
{
	rec("global_get");
	if (read_gate())
		return -ENODEV;
	if (!(sgm.feat & SG_FEAT_GLOBAL_GET))
		return -ENOSYS;
	out->alert_rate_per_s = sgm.alert_rate;
	return 0;
}

static int m_attack_set(uint32_t sw, int attack, const struct vpp_sdk_scanguard_attack_cfg *cfg,
			const char *reason)
{
	int rv, i;

	rec("attack_set %u %d %d 0x%x %s", sw, attack, cfg->enabled, cfg->actions, reason);
	rv = inject();
	if (rv)
		return rv;
	i = row_add(sw, attack);
	if (i < 0)
		return -ENOSPC;
	sgm.rows[i].cfg = *cfg;
	aud_add(VPP_SDK_SG_AUDIT_ATTACK_SET, sgm_ifname_for(sw), attack, reason);
	return 0;
}

static int m_if_clear(uint32_t sw, const char *reason)
{
	int rv, i;

	rec("if_clear %u %s", sw, reason);
	rv = inject();
	if (rv)
		return rv;
	for (i = sgm.n_rows - 1; i >= 0; i--)
		if (sgm.rows[i].sw_if_index == sw) {
			memmove(&sgm.rows[i], &sgm.rows[i + 1], (sgm.n_rows - i - 1) * sizeof(sgm.rows[0]));
			memmove(&sgm.st[i], &sgm.st[i + 1], (sgm.n_rows - i - 1) * sizeof(sgm.st[0]));
			sgm.n_rows--;
		}
	aud_add(VPP_SDK_SG_AUDIT_IF_CLEAR, sgm_ifname_for(sw), -1, reason);
	return 0;
}

/* 插件的分页序号：已配置行按 (接口、类) 的顺序；sw 为 ~0 时包含全部接口。 */
static int m_attack_page(uint32_t sw, uint32_t start, uint32_t max, struct vpp_sdk_scanguard_row *rows, size_t *n)
{
	int i;
	uint32_t idx = 0;
	size_t k = 0;

	rec("attack_page %u %u %u", sw, start, max);
	if (read_gate())
		return -ENODEV;
	for (i = 0; i < sgm.n_rows; i++) {
		if (sw != ~0u && sgm.rows[i].sw_if_index != sw)
			continue;
		if (idx >= start && k < max)
			rows[k++] = sgm.rows[i];
		idx++;
	}
	*n = k;
	return 0;
}

static int m_audit_page(uint32_t start, uint32_t max, struct vpp_sdk_scanguard_audit *rows, size_t *n)
{
	size_t k = 0;
	int i;

	rec("audit_page %u %u", start, max);
	if (read_gate())
		return -ENODEV;
	for (i = (int)start; i < sgm.n_aud && k < max; i++)
		rows[k++] = sgm.aud[i];
	*n = k;
	return 0;
}

static int m_attack_rows(uint32_t sw, struct vpp_sdk_scanguard_row *rows, size_t cap, size_t *n)
{
	return m_attack_page(sw, 0, (uint32_t)cap, rows, n);
}

static int m_stats_get(uint32_t sw, int attack, struct vpp_sdk_scanguard_stats *out)
{
	int i;

	rec("stats_get %u %d", sw, attack);
	if (read_gate())
		return -ENODEV;
	i = row_find(sw, attack);
	if (i < 0)
		return -ENOENT;
	*out = sgm.st[i];
	return 0;
}

static int m_want_alerts(bool enable)
{
	int rv;

	rec("want_alerts %d", enable);
	rv = inject();
	if (!rv)
		sgm.want_alerts = enable;
	return rv;
}

static int m_dispatch(uint32_t timeout_ms)
{
	int i;

	(void)timeout_ms;
	rec("dispatch");
	if (read_gate())
		return -ENODEV;
	for (i = 0; i < sgm.n_ev; i++)
		vpp_sdk_scanguard_alert_ingest(&sgm.ev[i]);
	sgm.n_ev = 0;
	for (i = 0; i < sgm.n_aud_ev; i++)
		vpp_sdk_scanguard_audit_ingest(&sgm.aud_ev[i]);
	sgm.n_aud_ev = 0;
	return 0;
}

static int m_block_allowed(bool *allowed)
{
	rec("block_allowed");
	if (!sgm.block_ok)
		return -ENOSYS;
	*allowed = sgm.block_allowed;
	return 0;
}

const struct vpp_sdk_scanguard_ops sgm_ops = {
	.connected = m_connected,
	.resolve_if = m_resolve_if,
	.ifname_of = m_ifname_of,
	.caps_get = m_caps_get,
	.global_set = m_global_set,
	.global_get = m_global_get,
	.attack_set = m_attack_set,
	.if_clear = m_if_clear,
	.attack_rows = m_attack_rows,
	.attack_page = m_attack_page,
	.audit_page = m_audit_page,
	.stats_get = m_stats_get,
	.want_alerts = m_want_alerts,
	.dispatch = m_dispatch,
	.block_allowed = m_block_allowed,
};
