// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_scanguard.c - scanguard 模块 zebra 数据层实现
 *
 * 职责：
 *   - 把 CLI/候选配置参数转换为 HAL 调用参数并校验范围；
 *   - 把 HSL 结果行转换为 zebra 侧字符串/数值行结构；
 *   - 在 laguard NB 重建后，把候选配置里的 profile/zone/成员/绑定增量同步到
 *     scanguard HSL 的共享 fwzone 对象层（保留已有 profile 的攻击配置）；
 *   - 不保存业务状态（权威期望状态在 HSL）。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SCANGUARD, ...)，由
 *       "debug zebra hal scanguard" 控制。
 */
#include <zebra.h>

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "libfrr.h"
#include "log.h"
#include "yang.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_hal_scanguard.h"
#include "zebra/zebra_switch_scanguard.h"

#define SC_DBG(fmt, ...)                                                      \
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)

#define SC_LAGUARD_CFG_PATH "/frr-zebra:zebra/switch/laguard"

/* ---------------- 基础工具 ---------------- */

static bool sc_attack_ok(int attack)
{
	return attack >= 0 && attack < ZEBRA_SCANGUARD_ATTACK_MAX;
}

static bool sc_ifname_ok(const char *ifname)
{
	size_t len;

	if (!ifname)
		return false;
	len = strlen(ifname);
	return len >= 1 && len <= ZEBRA_SCANGUARD_IFNAME_MAX;
}

const char *zebra_scanguard_attack_name(int attack)
{
	switch (attack) {
	case ZEBRA_SCANGUARD_IP_SWEEP:
		return "ip-sweep";
	case ZEBRA_SCANGUARD_PORT_SCAN:
		return "port-scan";
	default:
		return "unknown";
	}
}

int zebra_scanguard_attack_from_name(const char *name)
{
	if (!name)
		return -1;
	if (strcmp(name, "ip-sweep") == 0)
		return ZEBRA_SCANGUARD_IP_SWEEP;
	if (strcmp(name, "port-scan") == 0)
		return ZEBRA_SCANGUARD_PORT_SCAN;
	return -1;
}

const char *zebra_scanguard_action_name(uint8_t action)
{
	switch (action) {
	case ZEBRA_SCANGUARD_ACT_ALERT:
		return "alert";
	case ZEBRA_SCANGUARD_ACT_DROP:
		return "drop";
	case ZEBRA_SCANGUARD_ACT_BLOCK:
		return "block";
	default:
		return "unknown";
	}
}

void zebra_scanguard_action_mask_str(uint8_t actions, char *buf, size_t len)
{
	size_t used = 0;
	bool first = true;
	const struct {
		uint8_t bit;
		const char *name;
	} acts[] = {
		{ ZEBRA_SCANGUARD_ACT_ALERT, "alert" },
		{ ZEBRA_SCANGUARD_ACT_DROP, "drop" },
		{ ZEBRA_SCANGUARD_ACT_BLOCK, "block" },
	};
	size_t i;

	if (!buf || !len)
		return;
	buf[0] = '\0';
	if (actions == 0) {
		snprintf(buf, len, "none");
		return;
	}
	for (i = 0; i < sizeof(acts) / sizeof(acts[0]); i++) {
		int w;

		if (!(actions & acts[i].bit))
			continue;
		w = snprintf(buf + used, len - used, "%s%s",
			     first ? "" : ", ", acts[i].name);
		if (w < 0 || (size_t)w >= len - used)
			break;
		used += (size_t)w;
		first = false;
	}
	if (!buf[0])
		snprintf(buf, len, "none");
}

const char *zebra_scanguard_suspend_reason_str(int reason)
{
	switch (reason) {
	case HSL_SG_SUSPEND_NONE:
		return "none";
	case HSL_SG_SUSPEND_AUTO_MITIGATION_OFF:
		return "auto-mitigation-off";
	case HSL_SG_SUSPEND_AUTO_BLOCK_OFF:
		return "auto-block-off";
	case HSL_SG_SUSPEND_GATE_DENIED:
		return "gate-denied";
	case HSL_SG_SUSPEND_URPF_DENIED:
		return "urpf-denied";
	case HSL_SG_SUSPEND_POLICY_SKIP:
		return "policy-skip";
	case HSL_SG_SUSPEND_TABLE_FULL:
		return "table-full";
	case HSL_SG_SUSPEND_SGCORE_UNAVAILABLE:
		return "sgcore-unavailable";
	default:
		return "unknown";
	}
}

/* ---------------- 生命周期 ---------------- */

void zebra_scanguard_init(void)
{
	SC_DBG("scanguard zebra init");
	(void)zebra_hal_scanguard_init();
}

void zebra_scanguard_fini(void)
{
	SC_DBG("scanguard zebra fini");
	zebra_hal_scanguard_fini();
}

int zebra_scanguard_reconcile(void)
{
	int rc = zebra_hal_scanguard_reconcile();

	SC_DBG("reconcile rc=%d", rc);
	return rc;
}

bool zebra_scanguard_pending(void)
{
	return zebra_hal_scanguard_pending();
}

/* ---------------- profile 攻击配置 ---------------- */

int zebra_scanguard_attack_enable(const char *profile, int attack, bool enable)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_enable(
		profile, (enum hsl_sg_attack)attack, enable);
	SC_DBG("attack enable profile=%s attack=%s en=%d rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       enable ? 1 : 0, rc);
	return rc;
}

int zebra_scanguard_attack_set_max_rate(const char *profile, int attack,
					uint32_t max_rate)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_set_max_rate(
		profile, (enum hsl_sg_attack)attack, max_rate);
	SC_DBG("attack max-rate profile=%s attack=%s rate=%u rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       max_rate, rc);
	return rc;
}

int zebra_scanguard_attack_set_block_time(const char *profile, int attack,
					  uint32_t block_time_min)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_set_block_time(
		profile, (enum hsl_sg_attack)attack, block_time_min);
	SC_DBG("attack block-time profile=%s attack=%s blk=%u rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       block_time_min, rc);
	return rc;
}

int zebra_scanguard_attack_action_add(const char *profile, int attack,
				      uint8_t action)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_action_add(
		profile, (enum hsl_sg_attack)attack, action);
	SC_DBG("attack action add profile=%s attack=%s action=%s rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       zebra_scanguard_action_name(action), rc);
	return rc;
}

int zebra_scanguard_attack_action_del(const char *profile, int attack,
				      uint8_t action)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_action_del(
		profile, (enum hsl_sg_attack)attack, action);
	SC_DBG("attack action del profile=%s attack=%s action=%s rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       zebra_scanguard_action_name(action), rc);
	return rc;
}

int zebra_scanguard_attack_clear(const char *profile, int attack)
{
	int rc;

	if (!sc_attack_ok(attack))
		return -EINVAL;
	rc = zebra_hal_scanguard_attack_clear(profile,
					      (enum hsl_sg_attack)attack);
	SC_DBG("attack clear profile=%s attack=%s rc=%d",
	       profile ? profile : "(null)", zebra_scanguard_attack_name(attack),
	       rc);
	return rc;
}

int zebra_scanguard_attack_get(const char *profile, int attack,
			       struct zebra_scanguard_attack_cfg *out)
{
	struct hsl_scanguard_attack_cfg h;
	int rc;

	if (!out || !sc_attack_ok(attack))
		return -EINVAL;
	memset(&h, 0, sizeof(h));
	rc = zebra_hal_scanguard_attack_get(profile,
					    (enum hsl_sg_attack)attack, &h);
	if (rc)
		return rc;
	out->enabled = h.enabled;
	out->actions = h.actions;
	out->max_rate = h.max_rate;
	out->block_time_min = h.block_time_min;
	return 0;
}

/* ---------------- zone / 接口状态 ---------------- */

struct sc_zone_get_ctx {
	const char *name;
	struct zebra_scanguard_zone_row *out;
	bool found;
};

static void sc_zone_get_cb(const struct hsl_fwzone_zone_row *r, void *arg)
{
	struct sc_zone_get_ctx *ctx = arg;
	struct zebra_scanguard_zone_row *out = ctx->out;
	int i;

	if (!ctx->name || strcmp(ctx->name, r->name) != 0)
		return;
	memset(out, 0, sizeof(*out));
	snprintf(out->name, sizeof(out->name), "%s", r->name);
	out->priority = r->priority;
	snprintf(out->profile, sizeof(out->profile), "%s", r->profile);
	out->if_count = r->if_count;
	for (i = 0; i < r->if_count && i < 64; i++)
		snprintf(out->interfaces[i], sizeof(out->interfaces[i]), "%s",
			 r->interfaces[i]);
	ctx->found = true;
}

int zebra_scanguard_zone_get(const char *name,
			     struct zebra_scanguard_zone_row *out)
{
	struct sc_zone_get_ctx ctx;
	int rc;

	if (!name || !name[0] || !out)
		return -EINVAL;
	ctx.name = name;
	ctx.out = out;
	ctx.found = false;
	rc = zebra_hal_scanguard_zone_dump(sc_zone_get_cb, &ctx);
	if (rc)
		return rc;
	return ctx.found ? 0 : -ENOENT;
}

int zebra_scanguard_if_state_get(const char *ifname,
				 struct zebra_scanguard_if_state *out)
{
	struct hsl_scanguard_if_state h;
	int rc;

	if (!sc_ifname_ok(ifname) || !out)
		return -EINVAL;
	memset(&h, 0, sizeof(h));
	rc = zebra_hal_scanguard_if_state_get(ifname, &h);
	if (rc)
		return rc;
	memset(out, 0, sizeof(*out));
	snprintf(out->ifname, sizeof(out->ifname), "%s", h.ifname);
	out->configured = h.configured;
	out->realized = h.realized;
	out->realized_ms = h.realized_ms;
	out->pending = h.pending;
	out->last_errno =
		h.last_errno ? zebra_hal_scanguard_errno(h.last_errno) : 0;
	return 0;
}

/* ---------------- BLOCK urpf-strict ---------------- */

int zebra_scanguard_block_urpf_strict_set(bool enable)
{
	int rc = zebra_hal_scanguard_block_urpf_strict_set(enable, NULL);

	SC_DBG("block urpf-strict %s rc=%d", enable ? "enable" : "disable",
	       rc);
	return rc;
}

int zebra_scanguard_block_get(struct zebra_scanguard_block_row *out)
{
	struct hsl_sgcore_block_policy bp;
	bool strict = false;
	int rc;

	if (!out)
		return -EINVAL;
	memset(&bp, 0, sizeof(bp));
	rc = zebra_hal_scanguard_block_get(&bp);
	if (rc)
		return rc;
	memset(out, 0, sizeof(*out));
	out->auto_block = bp.auto_block;
	out->gate_mask = bp.gate_mask;
	if (zebra_hal_scanguard_block_urpf_strict_get(&strict) == 0)
		out->urpf_strict = strict;
	else
		out->urpf_strict = (bp.gate_mask == 0x02u);
	return 0;
}

/* ---------------- show status ---------------- */

struct sc_status_ctx {
	zebra_scanguard_status_cb cb;
	void *arg;
	const char *ifname;
	int attack;
};

static void sc_status_dump_cb(const struct hsl_scanguard_attack_entry *e,
			      void *arg)
{
	struct sc_status_ctx *ctx = arg;
	struct zebra_scanguard_status_row row;

	if (ctx->ifname && strcmp(ctx->ifname, e->ifname) != 0)
		return;
	if (ctx->attack >= 0 && ctx->attack != (int)e->attack)
		return;
	memset(&row, 0, sizeof(row));
	snprintf(row.ifname, sizeof(row.ifname), "%s", e->ifname);
	row.attack = (int)e->attack;
	row.enabled = e->cfg.enabled;
	row.actions = e->cfg.actions;
	row.max_rate = e->cfg.max_rate;
	row.block_time_min = e->cfg.block_time_min;
	row.effective_actions = e->status.effective_actions;
	row.block_suspended = e->status.block_suspended;
	row.suspend_reason = (int)e->status.suspend_reason;
	row.degraded_since_ms = e->status.degraded_since_ms;
	row.last_trigger_ms = e->status.last_trigger_ms;
	ctx->cb(&row, ctx->arg);
}

int zebra_scanguard_status_walk(zebra_scanguard_status_cb cb, void *arg,
				const char *ifname, int attack)
{
	struct sc_status_ctx ctx;
	int rc;

	if (!cb)
		return -EINVAL;
	if (attack >= 0 && !sc_attack_ok(attack))
		return -EINVAL;
	if (ifname && ifname[0] && !sc_ifname_ok(ifname))
		return -EINVAL;
	ctx.cb = cb;
	ctx.arg = arg;
	ctx.ifname = (ifname && ifname[0]) ? ifname : NULL;
	ctx.attack = attack;
	rc = zebra_hal_scanguard_attack_dump(sc_status_dump_cb, &ctx);
	SC_DBG("status walk if=%s attack=%d rc=%d",
	       ctx.ifname ? ctx.ifname : "-", attack, rc);
	return rc;
}

/* ---------------- show statistics ---------------- */

struct sc_stats_ctx {
	zebra_scanguard_stats_cb cb;
	void *arg;
	const char *ifname;
	int attack;
	uint64_t verdict_drop_rejected;
};

static void sc_fill_stats_row(struct zebra_scanguard_stats_row *row,
			      const char *ifname, int attack,
			      const struct hsl_scanguard_stats *s,
			      uint64_t verdict_rejected)
{
	memset(row, 0, sizeof(*row));
	snprintf(row->ifname, sizeof(row->ifname), "%s", ifname);
	row->attack = attack;
	row->triggered = s->triggered;
	row->matched = s->matched;
	row->dropped = s->dropped;
	row->alerted = s->alerted;
	row->alert_dropped = s->alert_dropped;
	row->block_requested = s->block_requested;
	row->block_denied = s->block_denied;
	row->verdict_drop_rejected = verdict_rejected;
	row->table_full = s->table_full;
	row->skipped_allow = s->skipped_allow;
	row->skipped_detected = s->skipped_detected;
}

static void sc_stats_dump_cb(const struct hsl_scanguard_stats_entry *e,
			     void *arg)
{
	struct sc_stats_ctx *ctx = arg;
	struct zebra_scanguard_stats_row row;

	if (ctx->ifname && strcmp(ctx->ifname, e->ifname) != 0)
		return;
	if (ctx->attack >= 0 && ctx->attack != (int)e->attack)
		return;
	sc_fill_stats_row(&row, e->ifname, (int)e->attack, &e->s,
			  ctx->verdict_drop_rejected);
	ctx->cb(&row, ctx->arg);
}

int zebra_scanguard_stats_walk(zebra_scanguard_stats_cb cb, void *arg,
			       const char *ifname, int attack)
{
	struct sc_stats_ctx ctx;
	struct hsl_sgcore_stats sgs;
	int rc;

	if (!cb)
		return -EINVAL;
	if (attack >= 0 && !sc_attack_ok(attack))
		return -EINVAL;
	if (ifname && ifname[0] && !sc_ifname_ok(ifname))
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	ctx.ifname = (ifname && ifname[0]) ? ifname : NULL;
	ctx.attack = attack;
	memset(&sgs, 0, sizeof(sgs));
	if (zebra_hal_scanguard_sgcore_stats_get(&sgs) == 0)
		ctx.verdict_drop_rejected = sgs.verdict_drop_rejected;
	rc = zebra_hal_scanguard_stats_dump(sc_stats_dump_cb, &ctx);
	SC_DBG("stats walk if=%s attack=%d rc=%d",
	       ctx.ifname ? ctx.ifname : "-", attack, rc);
	return rc;
}

int zebra_scanguard_stats_get(const char *ifname, int attack,
			      struct zebra_scanguard_stats_row *out)
{
	struct hsl_scanguard_stats h;
	struct hsl_sgcore_stats sgs;
	uint64_t vrej = 0;
	int rc;

	if (!sc_ifname_ok(ifname) || !out || !sc_attack_ok(attack))
		return -EINVAL;
	memset(&h, 0, sizeof(h));
	rc = zebra_hal_scanguard_stats_get(ifname,
					   (enum hsl_sg_attack)attack, &h);
	if (rc)
		return rc;
	memset(&sgs, 0, sizeof(sgs));
	if (zebra_hal_scanguard_sgcore_stats_get(&sgs) == 0)
		vrej = sgs.verdict_drop_rejected;
	sc_fill_stats_row(out, ifname, attack, &h, vrej);
	return 0;
}

/* ---------------- show verdict ---------------- */

int zebra_scanguard_verdict_usage_get(struct zebra_scanguard_verdict_usage *out)
{
	struct hsl_sgcore_verdict_usage h;
	int rc;

	if (!out)
		return -EINVAL;
	memset(&h, 0, sizeof(h));
	rc = zebra_hal_scanguard_verdict_usage_get(&h);
	if (rc)
		return rc;
	memset(out, 0, sizeof(*out));
	out->live = h.live;
	out->cap = h.cap;
	out->full = h.full;
	out->recover_at = h.recover_at;
	out->hyst_pct = h.hyst_pct;
	out->rejected = h.rejected;
	return 0;
}

struct sc_verdict_ctx {
	zebra_scanguard_verdict_cb cb;
	void *arg;
};

static void sc_verdict_dump_cb(const struct hsl_sgcore_verdict_entry *e,
			       void *arg)
{
	struct sc_verdict_ctx *ctx = arg;
	struct zebra_scanguard_verdict_row row;

	memset(&row, 0, sizeof(row));
	if (!inet_ntop(AF_INET, e->src.addr, row.src, sizeof(row.src)))
		snprintf(row.src, sizeof(row.src), "0.0.0.0");
	if (!inet_ntop(AF_INET, e->dst.addr, row.dst, sizeof(row.dst)))
		snprintf(row.dst, sizeof(row.dst), "0.0.0.0");
	row.attack = e->attack;
	row.sw_if_index = e->sw_if_index;
	row.since_ms = e->since_ms;
	row.hits = e->hits;
	snprintf(row.action, sizeof(row.action), "drop");
	snprintf(row.reason, sizeof(row.reason),
		 e->attack == HSL_SG_PORT_SCAN ? "auto_port-scan"
					       : "auto_ip-sweep");
	ctx->cb(&row, ctx->arg);
}

int zebra_scanguard_verdict_walk(zebra_scanguard_verdict_cb cb, void *arg,
				 const char *addr_filter)
{
	struct hsl_sgcore_verdict_filter f;
	struct sc_verdict_ctx ctx;
	int rc;

	if (!cb)
		return -EINVAL;
	memset(&f, 0, sizeof(f));
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	f.sw_if_index = HSL_SGCORE_IF_ANY;
	f.attack = -1;
	if (addr_filter && addr_filter[0]) {
		struct in_addr a;

		if (inet_pton(AF_INET, addr_filter, &a) != 1)
			return -EINVAL;
		f.all = false;
		f.has_src = true;
		memcpy(f.src.addr, &a.s_addr, 4);
	} else {
		f.all = true;
	}
	rc = zebra_hal_scanguard_verdict_dump(sc_verdict_dump_cb, &ctx, &f);
	SC_DBG("verdict walk addr=%s rc=%d",
	       addr_filter ? addr_filter : "-", rc);
	return rc;
}

/* ---------------- show audit ---------------- */

struct sc_audit_ctx {
	zebra_scanguard_audit_cb cb;
	void *arg;
};

static void sc_audit_dump_cb(const struct hsl_scanguard_audit *a, void *arg)
{
	struct sc_audit_ctx *ctx = arg;
	struct zebra_scanguard_audit_row row;

	memset(&row, 0, sizeof(row));
	row.op = (int)a->op;
	row.ts_ms = a->ts_ms;
	snprintf(row.ifname, sizeof(row.ifname), "%s", a->ifname);
	row.attack = a->attack;
	snprintf(row.reason, sizeof(row.reason), "%s", a->reason);
	ctx->cb(&row, ctx->arg);
}

int zebra_scanguard_audit_walk(zebra_scanguard_audit_cb cb, void *arg)
{
	struct sc_audit_ctx ctx;
	int rc;

	if (!cb)
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	rc = zebra_hal_scanguard_audit_dump(sc_audit_dump_cb, &ctx);
	SC_DBG("audit walk rc=%d", rc);
	return rc;
}

/* ---------------- 隐藏调试：同步状态 ---------------- */

int zebra_scanguard_sync_status_get(struct zebra_scanguard_sync_status *out)
{
	struct hsl_sgcore_sync_status ss;
	struct hsl_sgcore_stats st;
	int rc;

	if (!out)
		return -EINVAL;
	memset(&ss, 0, sizeof(ss));
	rc = zebra_hal_scanguard_sgcore_sync_status_get(&ss);
	if (rc)
		return rc;
	memset(&st, 0, sizeof(st));
	memset(out, 0, sizeof(*out));
	out->proc_stalled = ss.proc_stalled;
	out->last_tick_age_ms = ss.last_tick_age_ms;
	out->urpf_ok_age_ms = ss.urpf_ok_age_ms;
	out->req_dropped = ss.req_dropped;
	out->pending = ss.pending || zebra_scanguard_pending();
	if (zebra_hal_scanguard_sgcore_stats_get(&st) == 0) {
		out->urpf_denied = st.urpf_denied;
		out->gate_denied = st.gate_denied;
		out->policy_skip = st.policy_skip;
		out->table_full = st.table_full;
		out->verdict_drop_rejected = st.verdict_drop_rejected;
		out->block_denied = st.block_denied;
	}
	return 0;
}

/* ---------------- 与 laguard 候选配置同步 ---------------- */

struct sc_sync_profile {
	char name[32];
	char desc[64];
};

struct sc_sync_snapshot {
	struct sc_sync_profile profiles[HSL_FWZONE_MAX_PROFILES];
	size_t n_prof;
	struct zebra_scanguard_zone_row zones[HSL_FWZONE_MAX_ZONES];
	size_t n_zone;
};

static void sc_sync_profile_dump_cb(const struct hsl_fwzone_profile_row *r,
				    void *arg)
{
	struct sc_sync_snapshot *s = arg;
	struct sc_sync_profile *p;

	if (s->n_prof >= HSL_FWZONE_MAX_PROFILES)
		return;
	p = &s->profiles[s->n_prof++];
	memset(p, 0, sizeof(*p));
	snprintf(p->name, sizeof(p->name), "%s", r->name);
	snprintf(p->desc, sizeof(p->desc), "%s", r->desc);
}

static void sc_sync_zone_dump_cb(const struct hsl_fwzone_zone_row *r,
				 void *arg)
{
	struct sc_sync_snapshot *s = arg;
	struct zebra_scanguard_zone_row *z;
	int i;

	if (s->n_zone >= HSL_FWZONE_MAX_ZONES)
		return;
	z = &s->zones[s->n_zone++];
	memset(z, 0, sizeof(*z));
	snprintf(z->name, sizeof(z->name), "%s", r->name);
	z->priority = r->priority;
	snprintf(z->profile, sizeof(z->profile), "%s", r->profile);
	z->if_count = r->if_count;
	for (i = 0; i < r->if_count && i < 64; i++)
		snprintf(z->interfaces[i], sizeof(z->interfaces[i]), "%s",
			 r->interfaces[i]);
}

static int sc_sync_find_prof(const struct sc_sync_profile *arr, size_t n,
			     const char *name)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(arr[i].name, name) == 0)
			return (int)i;
	return -1;
}

static int sc_sync_find_zone(const struct zebra_scanguard_zone_row *arr,
			     size_t n, const char *name)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (strcmp(arr[i].name, name) == 0)
			return (int)i;
	return -1;
}

static bool sc_sync_zone_has_if(const struct zebra_scanguard_zone_row *z,
				const char *ifname)
{
	int i;

	for (i = 0; i < z->if_count && i < 64; i++)
		if (strcmp(z->interfaces[i], ifname) == 0)
			return true;
	return false;
}

/*
 * 把 laguard 候选配置（YANG）中的 profile/zone/成员/绑定增量同步到
 * scanguard 的共享 fwzone 对象层。
 *
 * 增量策略：
 *   - 同名 profile 保留在 fwzone 中（保留其 ip-sweep/port-scan 攻击配置）；
 *   - 先创建/更新候选 profile，删除不再存在的 zone，再移除 zone 中已不在
 *     候选配置的接口（释放被迁移接口的归属），随后创建 zone/设置优先级/
 *     加入缺失接口/绑定或解绑 profile，最后删除不再存在的 profile。
 *   - 单步失败记录日志并返回首个 errno；调用方（laguard NB 重建）不因
 *     scanguard 下发失败而回滚候选配置，pending 由 HSL 保留重试。
 */
int zebra_scanguard_sync_from_laguard(const struct lyd_node *root)
{
	struct sc_sync_snapshot cur;
	struct sc_sync_profile cand_p[HSL_FWZONE_MAX_PROFILES];
	size_t n_cand_p = 0;
	struct zebra_scanguard_zone_row cand_z[HSL_FWZONE_MAX_ZONES];
	size_t n_cand_z = 0;
	const struct lyd_node *lg = NULL;
	const struct lyd_node *node, *sub;
	int first_err = 0;
	size_t i, j;
	int rc;

	if (!root)
		return 0;
	while (lyd_parent(root))
		root = lyd_parent(root);
	lg = yang_dnode_get(root, SC_LAGUARD_CFG_PATH);

	memset(&cur, 0, sizeof(cur));
	memset(cand_p, 0, sizeof(cand_p));
	memset(cand_z, 0, sizeof(cand_z));

	if (lg) {
		LY_LIST_FOR (lyd_child(lg), node) {
			const char *name;

			if (strcmp(node->schema->name, "profile") == 0) {
				if (n_cand_p >= HSL_FWZONE_MAX_PROFILES)
					continue;
				name = yang_dnode_get_string(node, "name");
				if (!name || !name[0])
					continue;
				snprintf(cand_p[n_cand_p].name,
					 sizeof(cand_p[n_cand_p].name), "%s",
					 name);
				if (yang_dnode_existsf(node, "description"))
					snprintf(cand_p[n_cand_p].desc,
						 sizeof(cand_p[n_cand_p].desc),
						 "%s",
						 yang_dnode_get_string(
							 node,
							 "description"));
				n_cand_p++;
			} else if (strcmp(node->schema->name, "zone") == 0) {
				struct zebra_scanguard_zone_row *z;

				if (n_cand_z >= HSL_FWZONE_MAX_ZONES)
					continue;
				name = yang_dnode_get_string(node, "name");
				if (!name || !name[0])
					continue;
				z = &cand_z[n_cand_z];
				memset(z, 0, sizeof(*z));
				snprintf(z->name, sizeof(z->name), "%s", name);
				z->priority = yang_dnode_existsf(
						      node, "priority")
						      ? (uint16_t)yang_dnode_get_uint8(
								node, "priority")
						      : HSL_FWZONE_PRIO_DEFAULT;
				if (yang_dnode_existsf(node, "profile")) {
					const char *pn = yang_dnode_get_string(
						node, "profile");

					if (pn && pn[0])
						snprintf(z->profile,
							 sizeof(z->profile),
							 "%s", pn);
				}
				LY_LIST_FOR (lyd_child(node), sub) {
					const char *ifn;

					if (strcmp(sub->schema->name,
						   "interface") != 0)
						continue;
					if (z->if_count >= 64)
						break;
					ifn = lyd_get_value(sub);
					if (!ifn || !ifn[0])
						continue;
					snprintf(z->interfaces[z->if_count],
						 sizeof(z->interfaces[0]),
						 "%s", ifn);
					z->if_count++;
				}
				n_cand_z++;
			}
		}
	}

	/* 快照当前 scanguard fwzone 对象。 */
	rc = zebra_hal_scanguard_profile_dump(sc_sync_profile_dump_cb, &cur);
	if (rc) {
		SC_DBG("sync: profile dump rc=%d", rc);
		return rc;
	}
	rc = zebra_hal_scanguard_zone_dump(sc_sync_zone_dump_cb, &cur);
	if (rc) {
		SC_DBG("sync: zone dump rc=%d", rc);
		return rc;
	}

	/* 1) 创建/更新候选 profile（保留同名 profile 的攻击期望状态）。 */
	for (i = 0; i < n_cand_p; i++) {
		int cur_idx = sc_sync_find_prof(cur.profiles, cur.n_prof,
						cand_p[i].name);

		if (cur_idx < 0) {
			rc = zebra_hal_scanguard_profile_create(
				cand_p[i].name);
			if (rc) {
				SC_DBG("sync: profile create %s rc=%d",
				       cand_p[i].name, rc);
				if (!first_err)
					first_err = rc;
				continue;
			}
		}
		if (cand_p[i].desc[0] &&
		    (cur_idx < 0 ||
		     strcmp(cur.profiles[cur_idx].desc, cand_p[i].desc) !=
			     0)) {
			rc = zebra_hal_scanguard_profile_set_desc(
				cand_p[i].name, cand_p[i].desc);
			if (rc && !first_err)
				first_err = rc;
		}
	}

	/* 2) 删除不再存在的 zone（释放接口归属与 profile 引用）。 */
	for (i = 0; i < cur.n_zone; i++) {
		if (sc_sync_find_zone(cand_z, n_cand_z, cur.zones[i].name) >=
		    0)
			continue;
		rc = zebra_hal_scanguard_zone_delete(cur.zones[i].name);
		if (rc) {
			SC_DBG("sync: zone delete %s rc=%d",
			       cur.zones[i].name, rc);
			if (!first_err)
				first_err = rc;
		}
	}

	/* 3) 对仍在候选中的已有 zone：移除不再存在的成员接口。 */
	for (i = 0; i < n_cand_z; i++) {
		int cur_idx = sc_sync_find_zone(cur.zones, cur.n_zone,
						cand_z[i].name);
		const struct zebra_scanguard_zone_row *cz;

		if (cur_idx < 0)
			continue;
		cz = &cur.zones[cur_idx];
		for (j = 0; j < cz->if_count && j < 64; j++) {
			if (sc_sync_zone_has_if(&cand_z[i],
						cz->interfaces[j]))
				continue;
			rc = zebra_hal_scanguard_zone_del_if(
				cand_z[i].name, cz->interfaces[j]);
			if (rc) {
				SC_DBG("sync: zone del if %s %s rc=%d",
				       cand_z[i].name, cz->interfaces[j], rc);
				if (!first_err)
					first_err = rc;
			}
		}
	}

	/* 4) 创建缺失 zone、设置优先级、补齐缺失成员接口。 */
	for (i = 0; i < n_cand_z; i++) {
		int cur_idx = sc_sync_find_zone(cur.zones, cur.n_zone,
						cand_z[i].name);
		const struct zebra_scanguard_zone_row *cz =
			cur_idx >= 0 ? &cur.zones[cur_idx] : NULL;

		if (!cz) {
			rc = zebra_hal_scanguard_zone_create(cand_z[i].name);
			if (rc) {
				SC_DBG("sync: zone create %s rc=%d",
				       cand_z[i].name, rc);
				if (!first_err)
					first_err = rc;
				continue;
			}
			rc = zebra_hal_scanguard_zone_set_priority(
				cand_z[i].name, cand_z[i].priority);
			if (rc && !first_err)
				first_err = rc;
		} else if (cz->priority != cand_z[i].priority) {
			rc = zebra_hal_scanguard_zone_set_priority(
				cand_z[i].name, cand_z[i].priority);
			if (rc && !first_err)
				first_err = rc;
		}
		for (j = 0; j < cand_z[i].if_count && j < 64; j++) {
			if (cz && sc_sync_zone_has_if(cz,
						      cand_z[i].interfaces[j]))
				continue;
			rc = zebra_hal_scanguard_zone_add_if(
				cand_z[i].name, cand_z[i].interfaces[j]);
			if (rc) {
				SC_DBG("sync: zone add if %s %s rc=%d",
				       cand_z[i].name, cand_z[i].interfaces[j],
				       rc);
				if (!first_err)
					first_err = rc;
			}
		}
	}

	/* 5) 绑定/解绑 profile（zone 成员全部就位后触发一次应用）。 */
	for (i = 0; i < n_cand_z; i++) {
		int cur_idx = sc_sync_find_zone(cur.zones, cur.n_zone,
						cand_z[i].name);
		const char *cur_prof =
			cur_idx >= 0 ? cur.zones[cur_idx].profile : "";

		if (cur_idx < 0) {
			if (!cand_z[i].profile[0])
				continue;
			rc = zebra_hal_scanguard_zone_bind_profile(
				cand_z[i].name, cand_z[i].profile);
			if (rc && !first_err)
				first_err = rc;
			continue;
		}
		if (strcmp(cur_prof, cand_z[i].profile) == 0)
			continue;
		if (cand_z[i].profile[0]) {
			rc = zebra_hal_scanguard_zone_bind_profile(
				cand_z[i].name, cand_z[i].profile);
		} else {
			rc = zebra_hal_scanguard_zone_unbind_profile(
				cand_z[i].name);
		}
		if (rc) {
			SC_DBG("sync: zone bind %s -> %s rc=%d",
			       cand_z[i].name, cand_z[i].profile, rc);
			if (!first_err)
				first_err = rc;
		}
	}

	/* 6) 删除不再存在的 profile（此时候选 zone 已解除引用）。 */
	for (i = 0; i < cur.n_prof; i++) {
		if (sc_sync_find_prof(cand_p, n_cand_p, cur.profiles[i].name) >=
		    0)
			continue;
		rc = zebra_hal_scanguard_profile_delete(cur.profiles[i].name);
		if (rc) {
			SC_DBG("sync: profile delete %s rc=%d",
			       cur.profiles[i].name, rc);
			if (!first_err)
				first_err = rc;
		}
	}

	SC_DBG("sync done: cand_p=%zu cand_z=%zu rc=%d", n_cand_p,
	       n_cand_z, first_err);
	return first_err;
}
