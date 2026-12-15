// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_scanguard.c - scanguard（扫描探测防护）HSL 适配层实现。
 *
 * 设计依据：
 *   - 08-CLI设计说明.md v3.5（profile/zone/ip-sweep/port-scan/固定参数/动作集合）
 *   - 16-HSAI与HSL模块设计.md v1.1（分层/钩子/差集/pending 语义）
 *   - 09-HSAI与HSL设计说明.md v1.2（按 CLI v3.5 的裁剪修订）
 *
 * 实现要点：
 *   1. HSL 只实现 CLI 业务模型所需操作，不直接调用 vpp_sdk_*（只调用
 *      hsai_scanguard_* 与 hsl_sgcore_block_urpf_strict_set）；
 *   2. profile 期望配置按 fwzone profile 下标保存；首次访问懒初始化为
 *      CLI 默认值（disabled/actions=0/max_rate=4000/block_time=20）；
 *   3. 窗口固定 1 秒、告警限速固定 1/s、无条件下发 auto_block=true；
 *      动作集合仅 alert/drop/block，拒绝 copy-count；
 *   4. 展开采用"期望 vs applied"差集；失败保留期望状态并置 pending；
 *   5. dump 类接口先按页缓冲 SDK 结果，锁释放后再回调外部 cb。
 */
#include "hsl/hsl_scanguard.h"
#include "hsl/hsl_sgcore.h"
#include "hsai/hsai_scanguard.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define SG_LOG(fmt, ...) HSL_LOG(HSL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)
#define SG_ENTER(fmt, ...) HSL_ENTER(HSL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)

/* profile 期望配置（按 fwzone profile 下标存放）。 */
struct sg_prof_cfg {
	bool inited;
	struct hsl_scanguard_attack_cfg attack[HSL_SG_ATTACK_MAX];
};

/* 接口 applied/pending/realized 状态。 */
struct sg_if_rec {
	bool used;
	char ifname[HSL_SG_IFNAME_MAX + 1];
	int zone_idx;
	bool applied[HSL_SG_ATTACK_MAX];
	struct hsl_scanguard_attack_cfg cfg[HSL_SG_ATTACK_MAX];
	bool pending[HSL_SG_ATTACK_MAX];
	int last_err[HSL_SG_ATTACK_MAX];
	int last_errno;
	uint64_t realized_ms;
};

/* apply/revoke 结果汇总。 */
struct sg_apply_res {
	int ok;
	int fail;
	int first_err;
};

struct hsl_scanguard_main {
	bool inited;
	bool pending;		/* 汇总：policy_pending || 接口 pending || SDK pending */
	bool policy_pending;	/* 固定 global_set 未连接/超时留下 */
	int last_errno;
	bool caps_known;
	uint32_t max_ifs;
	struct sg_prof_cfg prof[HSL_FWZONE_MAX_PROFILES];
	struct sg_if_rec ifs[HSL_SG_MAX_IFS];
	uint32_t n_ifs;
	uint64_t apply_ok;
	uint64_t apply_fail;
};

static struct hsl_scanguard_main m;

/* ---------------- 基础工具 ---------------- */

static uint64_t sg_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return 0;
	return (uint64_t)ts.tv_sec * 1000ull +
	       (uint64_t)(ts.tv_nsec / 1000000l);
}

static bool sg_attack_ok(int attack)
{
	return attack >= 0 && attack < HSL_SG_ATTACK_MAX;
}

static bool sg_ifname_ok(const char *ifname)
{
	size_t len;

	if (!ifname)
		return false;
	len = strlen(ifname);
	return len >= 1 && len <= HSL_SG_IFNAME_MAX;
}

static void sg_cfg_default(struct hsl_scanguard_attack_cfg *c)
{
	memset(c, 0, sizeof(*c));
	c->enabled = false;
	c->actions = 0;
	c->max_rate = HSL_SG_MAX_RATE_DEFAULT;
	c->block_time_min = HSL_SG_BLOCK_TIME_MIN_DEFAULT;
}

static bool sg_cfg_eq(const struct hsl_scanguard_attack_cfg *a,
		      const struct hsl_scanguard_attack_cfg *b)
{
	return a->enabled == b->enabled && a->actions == b->actions &&
	       a->max_rate == b->max_rate &&
	       a->block_time_min == b->block_time_min;
}

static struct sg_prof_cfg *sg_prof_touch(int idx)
{
	struct sg_prof_cfg *p = &m.prof[idx];
	int a;

	if (!p->inited) {
		for (a = 0; a < HSL_SG_ATTACK_MAX; a++)
			sg_cfg_default(&p->attack[a]);
		p->inited = true;
	}
	return p;
}

static bool sg_action_single_ok(uint8_t action)
{
	return action == HSL_SG_ACT_ALERT || action == HSL_SG_ACT_DROP ||
	       action == HSL_SG_ACT_BLOCK;
}

static bool sg_actions_valid(uint8_t actions)
{
	if (actions & ~HSL_SG_ACT_ALL)
		return false;
	if ((actions & HSL_SG_ACT_DISPOSITION_MASK) ==
	    HSL_SG_ACT_DISPOSITION_MASK)
		return false;
	return true;
}

/* 查找 profile；找到返回 HSL_OK 并写下标，否则返回错误码。 */
static int sg_profile_lookup(const char *profile, int *idx)
{
	int i;

	if (!profile || !profile[0] || !idx)
		return HSL_ERR_INVAL;
	i = hsl_fwzone_profile_find(profile);
	if (i < 0)
		return HSL_ERR_NOENT;
	*idx = i;
	return HSL_OK;
}

static struct sg_if_rec *sg_if_find(const char *ifname)
{
	uint32_t i;

	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		if (m.ifs[i].used && strcmp(m.ifs[i].ifname, ifname) == 0)
			return &m.ifs[i];
	}
	return NULL;
}

static struct sg_if_rec *sg_if_alloc(const char *ifname)
{
	uint32_t i;

	if (m.max_ifs && m.n_ifs >= m.max_ifs)
		return NULL;
	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		if (!m.ifs[i].used) {
			struct sg_if_rec *r = &m.ifs[i];

			memset(r, 0, sizeof(*r));
			r->used = true;
			snprintf(r->ifname, sizeof(r->ifname), "%s", ifname);
			r->zone_idx = -1;
			m.n_ifs++;
			return r;
		}
	}
	return NULL;
}

static void sg_if_remove(struct sg_if_rec *rec)
{
	if (!rec || !rec->used)
		return;
	memset(rec, 0, sizeof(*rec));
	if (m.n_ifs > 0)
		m.n_ifs--;
}

static bool sg_any_if_pending(void)
{
	uint32_t i;
	int a;

	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		if (!m.ifs[i].used)
			continue;
		for (a = 0; a < HSL_SG_ATTACK_MAX; a++)
			if (m.ifs[i].pending[a])
				return true;
	}
	return false;
}

static void sg_recalc_pending(void)
{
	m.pending = m.policy_pending || sg_any_if_pending() ||
		    hsai_scanguard_pending();
}

/*
 * -ENODEV 连接性判定：调 caps_get 探针。
 * 返回 true 表示已连接/握手成功（此时 -ENODEV 判定为接口未知），
 * false 表示仍未连接（SDK 影子 pending 语义）。
 */
static bool sg_probe_connected(void)
{
	struct vpp_sdk_scanguard_caps caps;
	int rv;

	memset(&caps, 0, sizeof(caps));
	rv = hsai_scanguard_caps_get(&caps);
	return rv == 0;
}

static void sg_res_ok(struct sg_apply_res *res)
{
	res->ok++;
}

static void sg_res_fail(struct sg_apply_res *res, int rc)
{
	if (!res->first_err)
		res->first_err = rc;
	res->fail++;
}

static int sg_res_finish(const struct sg_apply_res *res)
{
	if (!res->fail)
		return HSL_OK;
	if (res->ok > 0)
		return HSL_ERR_PARTIAL;
	return res->first_err;
}

/*
 * 清除一条接口记录（if_clear）。
 * 成功/影子接受/接口不存在时移除记录；其它错误保留记录并置 pending。
 */
static void sg_clear_record(struct sg_if_rec *rec, struct sg_apply_res *res)
{
	int rv, rc;
	char name[HSL_SG_IFNAME_MAX + 1];

	snprintf(name, sizeof(name), "%s", rec->ifname);
	rv = hsai_scanguard_if_clear(name, HSL_SG_REASON_CLEAR);
	if (rv == 0) {
		sg_if_remove(rec);
		sg_res_ok(res);
		return;
	}
	if (rv == -ENODEV) {
		if (sg_probe_connected()) {
			/* 已连接但接口未知：插件中已不存在该接口配置。 */
			sg_if_remove(rec);
			sg_res_ok(res);
			return;
		}
		/* 未连接：SDK 影子已记录清除并 pending。 */
		sg_if_remove(rec);
		m.last_errno = HSL_ERR_NODEV;
		m.policy_pending = true;
		sg_res_fail(res, HSL_ERR_NODEV);
		return;
	}
	if (rv == -ETIMEDOUT) {
		sg_if_remove(rec);
		m.last_errno = HSL_ERR_TIMEDOUT;
		m.policy_pending = true;
		sg_res_fail(res, HSL_ERR_TIMEDOUT);
		return;
	}
	rc = hsl_status_from_errno(rv);
	rec->pending[0] = true;
	rec->pending[1] = true;
	rec->last_err[0] = rc;
	rec->last_err[1] = rc;
	rec->last_errno = rc;
	m.last_errno = rc;
	m.apply_fail++;
	sg_res_fail(res, rc);
}

/* 对单接口单类检测类下发期望配置（差集项）。 */
static void sg_apply_attack(struct sg_if_rec *rec, int attack,
			    const struct hsl_scanguard_attack_cfg *desired,
			    struct sg_apply_res *res)
{
	struct vpp_sdk_scanguard_attack_cfg sdk;
	int rv, rc;

	memset(&sdk, 0, sizeof(sdk));
	sdk.enabled = desired->enabled;
	sdk.actions = desired->actions;
	sdk.max_rate = desired->max_rate;
	/* CLI v3.5：统计窗口固定 1 秒，不提供 window 配置。 */
	sdk.window_ms = HSL_SG_WINDOW_MS_FIXED;
	sdk.block_time_min = desired->block_time_min;

	rv = hsai_scanguard_attack_set(rec->ifname,
				       (enum vpp_sdk_scanguard_attack)attack,
				       &sdk, HSL_SG_REASON_APPLY);
	if (rv == 0) {
		rec->applied[attack] = true;
		rec->cfg[attack] = *desired;
		rec->pending[attack] = false;
		rec->last_err[attack] = 0;
		m.apply_ok++;
		sg_res_ok(res);
		return;
	}
	if (rv == -ENODEV) {
		rc = HSL_ERR_NODEV;
		if (sg_probe_connected()) {
			/* 已连接但接口未知：不置 pending，保留错误供显示。 */
			rec->applied[attack] = false;
			rec->pending[attack] = false;
			rec->last_err[attack] = rc;
			rec->last_errno = rc;
			m.last_errno = rc;
			m.apply_fail++;
			sg_res_fail(res, rc);
			return;
		}
		/* 未连接：SDK 影子已接受期望配置并 pending。 */
		rec->pending[attack] = true;
		rec->last_err[attack] = rc;
		rec->last_errno = rc;
		m.last_errno = rc;
		m.apply_fail++;
		sg_res_fail(res, rc);
		return;
	}
	if (rv == -ETIMEDOUT) {
		rc = HSL_ERR_TIMEDOUT;
		/* SDK 已写影子并标记 unsure：applied 记为期望，置 pending。 */
		rec->applied[attack] = true;
		rec->cfg[attack] = *desired;
		rec->pending[attack] = true;
		rec->last_err[attack] = rc;
		rec->last_errno = rc;
		m.last_errno = rc;
		m.apply_fail++;
		sg_res_fail(res, rc);
		return;
	}
	rc = hsl_status_from_errno(rv);
	rec->pending[attack] = true;
	rec->last_err[attack] = rc;
	rec->last_errno = rc;
	m.last_errno = rc;
	m.apply_fail++;
	sg_res_fail(res, rc);
}

/* ---------------- 展开/撤销钩子实现 ---------------- */

struct sg_if_list {
	char names[HSL_FWZONE_MAX_ZONE_IFS][HSL_FWZONE_IFNAME_LEN];
	int n;
};

static void sg_collect_if(const char *ifname, void *arg)
{
	struct sg_if_list *l = arg;

	if (l->n >= HSL_FWZONE_MAX_ZONE_IFS)
		return;
	snprintf(l->names[l->n], sizeof(l->names[l->n]), "%s", ifname);
	l->n++;
}

static bool sg_iflist_has(const struct sg_if_list *l, const char *ifname)
{
	int i;

	for (i = 0; i < l->n; i++)
		if (strcmp(l->names[i], ifname) == 0)
			return true;
	return false;
}

/* zone_apply：按期望集合对该 zone 成员做差集下发/撤销。 */
static int sg_zone_apply(int zone_idx)
{
	struct sg_if_list expected;
	struct sg_prof_cfg *pc = NULL;
	struct sg_apply_res res = {0};
	uint32_t i;
	int pidx, a;
	int rc;

	SG_ENTER("zone_apply zone_idx=%d", zone_idx);
	memset(&expected, 0, sizeof(expected));
	pidx = hsl_fwzone_zone_profile_idx(zone_idx);
	if (pidx >= 0 && pidx < HSL_FWZONE_MAX_PROFILES) {
		pc = sg_prof_touch(pidx);
		(void)hsl_fwzone_zone_if_foreach(zone_idx, sg_collect_if,
						 &expected);
	}

	/* 1) 清理本 zone 中已不在期望集合的接口记录。 */
	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		struct sg_if_rec *rec = &m.ifs[i];

		if (!rec->used || rec->zone_idx != zone_idx)
			continue;
		if (pc && sg_iflist_has(&expected, rec->ifname))
			continue;
		sg_clear_record(rec, &res);
	}

	/* 2) 对期望接口逐攻击类做差集下发。 */
	if (pc) {
		int k;

		for (k = 0; k < expected.n; k++) {
			struct sg_if_rec *rec =
				sg_if_find(expected.names[k]);

			if (!rec) {
				rec = sg_if_alloc(expected.names[k]);
				if (!rec) {
					rc = HSL_ERR_NOSPC;
					m.last_errno = rc;
					sg_res_fail(&res, rc);
					continue;
				}
				rec->zone_idx = zone_idx;
			} else if (rec->zone_idx != zone_idx) {
				/* 接口改属另一个 zone：强制重新下发两类配置。 */
				rec->zone_idx = zone_idx;
				for (a = 0; a < HSL_SG_ATTACK_MAX; a++) {
					rec->applied[a] = false;
					rec->pending[a] = false;
					rec->last_err[a] = 0;
				}
				rec->last_errno = 0;
				rec->realized_ms = 0;
			}

			for (a = 0; a < HSL_SG_ATTACK_MAX; a++) {
				const struct hsl_scanguard_attack_cfg *want =
					&pc->attack[a];

				if (rec->applied[a] && !rec->pending[a] &&
				    sg_cfg_eq(&rec->cfg[a], want))
					continue;
				sg_apply_attack(rec, a, want, &res);
			}
			if (rec->applied[0] && rec->applied[1] &&
			    !rec->pending[0] && !rec->pending[1]) {
				rec->realized_ms = sg_now_ms();
				rec->last_errno = 0;
				rec->last_err[0] = 0;
				rec->last_err[1] = 0;
			}
		}
	}

	rc = sg_res_finish(&res);
	SG_LOG("zone_apply zone_idx=%d pidx=%d ok=%d fail=%d rc=%d",
	       zone_idx, pidx, res.ok, res.fail, rc);
	sg_recalc_pending();
	return rc;
}

/* zone_revoke：撤销该 zone 所有 applied 记录（删除 zone 后或对账清理）。 */
static int sg_zone_revoke(int zone_idx)
{
	struct sg_apply_res res = {0};
	uint32_t i;
	int rc;

	SG_ENTER("zone_revoke zone_idx=%d", zone_idx);
	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		struct sg_if_rec *rec = &m.ifs[i];

		if (!rec->used || rec->zone_idx != zone_idx)
			continue;
		sg_clear_record(rec, &res);
	}
	rc = sg_res_finish(&res);
	SG_LOG("zone_revoke zone_idx=%d ok=%d fail=%d rc=%d", zone_idx,
	       res.ok, res.fail, rc);
	sg_recalc_pending();
	return rc;
}

/* profile_changed：对绑定该 profile 的所有 zone 重新展开。 */
static int sg_profile_changed(int profile_idx)
{
	int i, ok_zones = 0, fail_zones = 0, first_err = 0, partial = 0;

	SG_ENTER("profile_changed profile_idx=%d", profile_idx);
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++) {
		int rc;

		if (hsl_fwzone_zone_profile_idx(i) != profile_idx)
			continue;
		rc = sg_zone_apply(i);
		if (rc == HSL_OK) {
			ok_zones++;
		} else {
			fail_zones++;
			if (rc == HSL_ERR_PARTIAL)
				partial = 1;
			if (!first_err)
				first_err = rc;
		}
	}
	if (!fail_zones)
		return HSL_OK;
	if (partial || ok_zones > 0)
		return HSL_ERR_PARTIAL;
	return first_err;
}

static void sg_profile_deleted(int profile_idx)
{
	SG_ENTER("profile_deleted profile_idx=%d", profile_idx);
	if (profile_idx >= 0 && profile_idx < HSL_FWZONE_MAX_PROFILES)
		memset(&m.prof[profile_idx], 0, sizeof(m.prof[profile_idx]));
}

static void sg_zone_deleted(int zone_idx)
{
	SG_LOG("zone_deleted zone_idx=%d", zone_idx);
}

static const struct hsl_fwzone_module_ops sg_fwzone_ops = {
	.name = "scanguard",
	.profile_changed = sg_profile_changed,
	.zone_apply = sg_zone_apply,
	.zone_revoke = sg_zone_revoke,
	.profile_deleted = sg_profile_deleted,
	.zone_deleted = sg_zone_deleted,
};

/* ---------------- 生命周期与对账 ---------------- */

void hsl_scanguard_init(void)
{
	int rv;
	struct vpp_sdk_scanguard_caps caps;
	struct vpp_sdk_scanguard_global g;

	SG_ENTER("init");
	memset(&m, 0, sizeof(m));
	m.max_ifs = HSL_SG_MAX_IFS;
	m.inited = true;

	/* 注册共享 fwzone 对象钩子；若 fwzone 尚未初始化则补初始化。 */
	rv = hsl_fwzone_module_register(&sg_fwzone_ops);
	if (rv == HSL_ERR_INVAL) {
		hsl_fwzone_init();
		rv = hsl_fwzone_module_register(&sg_fwzone_ops);
	}
	if (rv)
		SG_LOG("init: module_register rc=%d", rv);

	/* 读取能力（max_ifs）；失败不视为致命，保留默认上限。 */
	memset(&caps, 0, sizeof(caps));
	if (hsai_scanguard_caps_get(&caps) == 0) {
		m.caps_known = true;
		if (caps.max_ifs > 0) {
			m.max_ifs = caps.max_ifs < HSL_SG_MAX_IFS
					    ? caps.max_ifs
					    : HSL_SG_MAX_IFS;
		}
		SG_LOG("init: caps version=%u mask=0x%x max_ifs=%u",
		       caps.version, caps.attack_mask, caps.max_ifs);
	}

	/*
	 * CLI v3.5：告警限速不可配、固定 1 个/秒。
	 * 由 HSL 在初始化时显式下发固定值，不暴露配置 API。
	 */
	memset(&g, 0, sizeof(g));
	g.alert_rate_per_s = HSL_SG_ALERT_RATE_FIXED;
	rv = hsai_scanguard_global_set(&g, HSL_SG_REASON_ALERT_RATE);
	if (rv == -ENODEV || rv == -ETIMEDOUT) {
		m.policy_pending = true;
		m.last_errno = hsl_status_from_errno(rv);
	}
	SG_LOG("init: fixed alert_rate=%u rv=%d",
	       HSL_SG_ALERT_RATE_FIXED, rv);

	/*
	 * CLI v3.5：auto_block 固定开启，默认 firewall block urpf-strict
	 * disable（gate_mask=none）。调用 sgcore 写 BLOCK 策略。
	 */
	rv = hsl_sgcore_block_urpf_strict_set(false, HSL_SG_REASON_APPLY);
	if (rv != HSL_OK)
		SG_LOG("init: block urpf-strict default rc=%d", rv);

	sg_recalc_pending();
}

void hsl_scanguard_fini(void)
{
	SG_ENTER("fini");
	if (m.inited)
		(void)hsl_fwzone_module_unregister("scanguard");
	memset(&m, 0, sizeof(m));
}

static void sg_cleanup_orphans(struct sg_apply_res *res)
{
	uint32_t i;

	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		struct sg_if_rec *rec = &m.ifs[i];

		if (!rec->used)
			continue;
		if (hsl_fwzone_zone_profile_idx(rec->zone_idx) >= 0)
			continue;
		sg_clear_record(rec, res);
	}
}

int hsl_scanguard_reconcile(void)
{
	struct sg_apply_res res = {0};
	uint32_t i;
	int rv, rc, arc;
	int a;

	SG_ENTER("reconcile");
	if (!m.inited)
		return HSL_ERR_INVAL;

	rv = hsai_scanguard_reconcile();
	if (rv != 0) {
		rc = hsl_status_from_errno(rv);
		m.last_errno = rc;
		if (rv == -ENODEV || rv == -ETIMEDOUT)
			m.policy_pending = true;
		sg_recalc_pending();
		SG_LOG("reconcile: sdk rv=%d rc=%d", rv, rc);
		return rc;
	}
	/* SDK shadow 已重放固定 global，此前 policy_pending 可清除。 */
	m.policy_pending = false;

	/* 1) 清理已不在绑定 zone 内的孤儿接口记录。 */
	sg_cleanup_orphans(&res);

	/* 2) 对所有仍属绑定 zone 的记录清 applied/pending 快照，
	 *    随后的 apply_all 会按期望状态全量幂等重写。
	 */
	for (i = 0; i < HSL_SG_MAX_IFS; i++) {
		struct sg_if_rec *rec = &m.ifs[i];

		if (!rec->used)
			continue;
		if (hsl_fwzone_zone_profile_idx(rec->zone_idx) < 0)
			continue;
		for (a = 0; a < HSL_SG_ATTACK_MAX; a++) {
			rec->applied[a] = false;
			rec->pending[a] = false;
			rec->last_err[a] = 0;
		}
		rec->last_errno = 0;
		rec->realized_ms = 0;
	}

	/* 3) 对所有绑定 profile 的 zone 全量差集重写。 */
	arc = hsl_fwzone_apply_all();
	if (res.fail > 0) {
		if (arc == HSL_OK)
			arc = (res.ok > 0) ? HSL_ERR_PARTIAL
					   : res.first_err;
		else
			arc = HSL_ERR_PARTIAL;
	}
	if (arc == HSL_OK)
		m.last_errno = 0;
	else
		m.last_errno = arc;
	sg_recalc_pending();
	SG_LOG("reconcile: rc=%d pending=%d", arc, m.pending ? 1 : 0);
	return arc;
}

bool hsl_scanguard_pending(void)
{
	if (!m.inited)
		return false;
	return m.pending;
}

/* ---------------- profile 攻击配置 ---------------- */

/*
 * 配置已更新后，通知 fwzone 对所有绑定 zone 做差集下发。
 * 配置错误（参数/动作互斥）在调用前已拒绝，不保存。
 */
static int sg_profile_commit(int idx)
{
	int rc = hsl_fwzone_profile_changed(idx);

	if (rc) {
		m.last_errno = rc;
		SG_LOG("profile_commit idx=%d rc=%d", idx, rc);
	}
	sg_recalc_pending();
	return rc;
}

int hsl_scanguard_attack_enable(const char *profile,
				enum hsl_sg_attack attack, bool enable)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	SG_ENTER("attack_enable profile=%s attack=%d en=%d",
		 profile ? profile : "(null)", (int)attack, enable ? 1 : 0);
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	p->attack[attack].enabled = enable;
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_set_max_rate(const char *profile,
				      enum hsl_sg_attack attack,
				      uint32_t max_rate)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	SG_ENTER("attack_set_max_rate profile=%s attack=%d rate=%u",
		 profile ? profile : "(null)", (int)attack, max_rate);
	if (max_rate < HSL_SG_MAX_RATE_MIN ||
	    max_rate > HSL_SG_MAX_RATE_MAX)
		return HSL_ERR_INVAL;
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	p->attack[attack].max_rate = max_rate;
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_set_block_time(const char *profile,
					enum hsl_sg_attack attack,
					uint32_t block_time_min)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	SG_ENTER("attack_set_block_time profile=%s attack=%d blk=%u",
		 profile ? profile : "(null)", (int)attack, block_time_min);
	if (block_time_min < HSL_SG_BLOCK_TIME_MIN_MIN ||
	    block_time_min > HSL_SG_BLOCK_TIME_MIN_MAX)
		return HSL_ERR_INVAL;
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	p->attack[attack].block_time_min = block_time_min;
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_action_add(const char *profile,
				    enum hsl_sg_attack attack,
				    uint8_t action)
{
	int idx, rc;
	struct sg_prof_cfg *p;
	uint8_t next;

	SG_ENTER("attack_action_add profile=%s attack=%d action=0x%x",
		 profile ? profile : "(null)", (int)attack, action);
	if (!sg_action_single_ok(action))
		return HSL_ERR_INVAL;
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	next = (uint8_t)(p->attack[attack].actions | action);
	if (!sg_actions_valid(next))
		return HSL_ERR_INVAL;
	p->attack[attack].actions = next;
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_action_del(const char *profile,
				    enum hsl_sg_attack attack,
				    uint8_t action)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	SG_ENTER("attack_action_del profile=%s attack=%d action=0x%x",
		 profile ? profile : "(null)", (int)attack, action);
	if (!sg_action_single_ok(action))
		return HSL_ERR_INVAL;
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	p->attack[attack].actions =
		(uint8_t)(p->attack[attack].actions & ~action);
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_clear(const char *profile, enum hsl_sg_attack attack)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	SG_ENTER("attack_clear profile=%s attack=%d",
		 profile ? profile : "(null)", (int)attack);
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	sg_cfg_default(&p->attack[attack]);
	return sg_profile_commit(idx);
}

int hsl_scanguard_attack_get(const char *profile,
			     enum hsl_sg_attack attack,
			     struct hsl_scanguard_attack_cfg *out)
{
	int idx, rc;
	struct sg_prof_cfg *p;

	if (!out)
		return HSL_ERR_INVAL;
	rc = sg_profile_lookup(profile, &idx);
	if (rc)
		return rc;
	if (!sg_attack_ok((int)attack))
		return HSL_ERR_INVAL;
	p = sg_prof_touch(idx);
	*out = p->attack[attack];
	return HSL_OK;
}

/* ---------------- 状态、统计、接口状态与审计查询 ---------------- */

static enum hsl_sg_suspend_reason sg_map_suspend(int r)
{
	if (r >= HSL_SG_SUSPEND_NONE &&
	    r <= HSL_SG_SUSPEND_SGCORE_UNAVAILABLE)
		return (enum hsl_sg_suspend_reason)r;
	SG_LOG("unknown suspend reason %d -> none", r);
	return HSL_SG_SUSPEND_NONE;
}

static void sg_fill_status(struct hsl_scanguard_attack_status *out,
			   const struct vpp_sdk_scanguard_attack_status *s)
{
	memset(out, 0, sizeof(*out));
	out->effective_actions = s->effective_actions;
	out->block_suspended = s->block_suspended;
	out->suspend_reason = sg_map_suspend((int)s->suspend_reason);
	out->degraded_since_ms = s->degraded_since_ms;
	out->last_trigger_ms = s->last_trigger_ms;
}

static void sg_fill_stats(struct hsl_scanguard_stats *out,
			  const struct vpp_sdk_scanguard_stats *s)
{
	memset(out, 0, sizeof(*out));
	out->triggered = s->triggered;
	out->matched = s->matched;
	out->dropped = s->dropped;
	out->alerted = s->alerted;
	out->alert_dropped = s->alert_dropped;
	out->block_requested = s->block_requested;
	out->block_denied = s->block_denied;
	out->table_full = s->table_full;
	out->skipped_allow = s->skipped_allow;
	out->skipped_detected = s->skipped_detected;
	/* CLI v3.5 已删除 copy-count 动作，copied 字段不进入 HSL 结构。 */
}

int hsl_scanguard_attack_status_get(const char *ifname,
				    enum hsl_sg_attack attack,
				    struct hsl_scanguard_attack_status *out)
{
	struct vpp_sdk_scanguard_attack_status s;
	int rv;

	SG_ENTER("attack_status_get if=%s attack=%d",
		 ifname ? ifname : "(null)", (int)attack);
	if (!sg_ifname_ok(ifname) || !sg_attack_ok((int)attack) || !out)
		return HSL_ERR_INVAL;
	memset(&s, 0, sizeof(s));
	rv = hsai_scanguard_attack_status_get(
		ifname, (enum vpp_sdk_scanguard_attack)attack, &s);
	if (rv != 0)
		return hsl_status_from_errno(rv);
	sg_fill_status(out, &s);
	return HSL_OK;
}

int hsl_scanguard_stats_get(const char *ifname, enum hsl_sg_attack attack,
			    struct hsl_scanguard_stats *out)
{
	struct vpp_sdk_scanguard_stats s;
	int rv;

	SG_ENTER("stats_get if=%s attack=%d", ifname ? ifname : "(null)",
		 (int)attack);
	if (!sg_ifname_ok(ifname) || !sg_attack_ok((int)attack) || !out)
		return HSL_ERR_INVAL;
	memset(&s, 0, sizeof(s));
	rv = hsai_scanguard_stats_get(
		ifname, (enum vpp_sdk_scanguard_attack)attack, &s);
	if (rv != 0)
		return hsl_status_from_errno(rv);
	sg_fill_stats(out, &s);
	return HSL_OK;
}

/* attack_dump 收集缓冲（HSAI 回调持锁期间只拷内存，不回调外部）。 */
struct sg_attack_collect {
	struct hsl_scanguard_attack_entry *rows;
	size_t cap;
	size_t n;
	bool truncated;
};

static void sg_collect_attack(
	const struct vpp_sdk_scanguard_attack_entry *e, void *arg)
{
	struct sg_attack_collect *ctx = arg;
	struct hsl_scanguard_attack_entry *row;

	if (ctx->n >= ctx->cap) {
		ctx->truncated = true;
		return;
	}
	row = &ctx->rows[ctx->n++];
	memset(row, 0, sizeof(*row));
	snprintf(row->ifname, sizeof(row->ifname), "%s", e->ifname);
	row->attack = (enum hsl_sg_attack)e->attack;
	row->cfg.enabled = e->cfg.enabled;
	row->cfg.actions = e->cfg.actions;
	row->cfg.max_rate = e->cfg.max_rate;
	row->cfg.block_time_min = e->cfg.block_time_min;
	sg_fill_status(&row->status, &e->status);
}

int hsl_scanguard_attack_dump(hsl_scanguard_attack_cb cb, void *arg)
{
	struct sg_attack_collect ctx;
	uint32_t start = 0, next = 0;
	int rv = 0;
	size_t i;

	SG_ENTER("attack_dump");
	if (!cb)
		return HSL_ERR_INVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.rows = calloc(HSL_SG_DUMP_ROWS_MAX, sizeof(*ctx.rows));
	if (!ctx.rows)
		return HSL_ERR_NOMEM;
	ctx.cap = HSL_SG_DUMP_ROWS_MAX;

	do {
		next = 0;
		rv = hsai_scanguard_attack_dump(start,
						HSL_SG_DUMP_PAGE_MAX,
						sg_collect_attack, &ctx,
						&next);
		if (rv != 0)
			break;
		if (next && next <= start)
			break;
		start = next;
	} while (next != 0 && ctx.n < ctx.cap && !ctx.truncated);
	if (rv == 0 && next != 0)
		ctx.truncated = true;
	if (rv != 0) {
		free(ctx.rows);
		return hsl_status_from_errno(rv);
	}
	if (ctx.truncated)
		SG_LOG("attack_dump truncated at %zu rows", ctx.n);
	for (i = 0; i < ctx.n; i++)
		cb(&ctx.rows[i], arg);
	free(ctx.rows);
	return HSL_OK;
}

struct sg_stats_collect {
	struct hsl_scanguard_stats_entry *rows;
	size_t cap;
	size_t n;
	bool truncated;
};

static void sg_collect_stats(const struct vpp_sdk_scanguard_stats_entry *e,
			     void *arg)
{
	struct sg_stats_collect *ctx = arg;
	struct hsl_scanguard_stats_entry *row;

	if (ctx->n >= ctx->cap) {
		ctx->truncated = true;
		return;
	}
	row = &ctx->rows[ctx->n++];
	memset(row, 0, sizeof(*row));
	snprintf(row->ifname, sizeof(row->ifname), "%s", e->ifname);
	row->attack = (enum hsl_sg_attack)e->attack;
	sg_fill_stats(&row->s, &e->s);
}

int hsl_scanguard_stats_dump(hsl_scanguard_stats_cb cb, void *arg)
{
	struct sg_stats_collect ctx;
	uint32_t start = 0, next = 0;
	int rv = 0;
	size_t i;

	SG_ENTER("stats_dump");
	if (!cb)
		return HSL_ERR_INVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.rows = calloc(HSL_SG_DUMP_ROWS_MAX, sizeof(*ctx.rows));
	if (!ctx.rows)
		return HSL_ERR_NOMEM;
	ctx.cap = HSL_SG_DUMP_ROWS_MAX;

	do {
		next = 0;
		rv = hsai_scanguard_stats_dump(start, HSL_SG_DUMP_PAGE_MAX,
					       sg_collect_stats, &ctx,
					       &next);
		if (rv != 0)
			break;
		if (next && next <= start)
			break;
		start = next;
	} while (next != 0 && ctx.n < ctx.cap && !ctx.truncated);
	if (rv == 0 && next != 0)
		ctx.truncated = true;
	if (rv != 0) {
		free(ctx.rows);
		return hsl_status_from_errno(rv);
	}
	if (ctx.truncated)
		SG_LOG("stats_dump truncated at %zu rows", ctx.n);
	for (i = 0; i < ctx.n; i++)
		cb(&ctx.rows[i], arg);
	free(ctx.rows);
	return HSL_OK;
}

struct sg_audit_collect {
	struct hsl_scanguard_audit *rows;
	size_t cap;
	size_t n;
	bool truncated;
};

static void sg_collect_audit(const struct vpp_sdk_scanguard_audit *a,
			     void *arg)
{
	struct sg_audit_collect *ctx = arg;
	struct hsl_scanguard_audit *row;

	if (ctx->n >= ctx->cap) {
		ctx->truncated = true;
		return;
	}
	row = &ctx->rows[ctx->n++];
	memset(row, 0, sizeof(*row));
	if ((int)a->op >= (int)HSL_SG_AUDIT_ATTACK_SET &&
	    (int)a->op <= (int)HSL_SG_AUDIT_GLOBAL_SET)
		row->op = (enum hsl_sg_audit_op)a->op;
	row->ts_ms = a->ts_ms;
	snprintf(row->ifname, sizeof(row->ifname), "%s", a->ifname);
	row->attack = a->attack;
	snprintf(row->reason, sizeof(row->reason), "%s", a->reason);
}

int hsl_scanguard_audit_dump(hsl_scanguard_audit_cb cb, void *arg)
{
	struct sg_audit_collect ctx;
	uint32_t start = 0, next = 0;
	int rv = 0;
	size_t i;

	SG_ENTER("audit_dump");
	if (!cb)
		return HSL_ERR_INVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.rows = calloc(HSL_SG_DUMP_ROWS_MAX, sizeof(*ctx.rows));
	if (!ctx.rows)
		return HSL_ERR_NOMEM;
	ctx.cap = HSL_SG_DUMP_ROWS_MAX;

	do {
		next = 0;
		rv = hsai_scanguard_audit_dump(start, HSL_SG_DUMP_PAGE_MAX,
					       sg_collect_audit, &ctx,
					       &next);
		if (rv != 0)
			break;
		if (next && next <= start)
			break;
		start = next;
	} while (next != 0 && ctx.n < ctx.cap && !ctx.truncated);
	if (rv == 0 && next != 0)
		ctx.truncated = true;
	if (rv != 0) {
		free(ctx.rows);
		return hsl_status_from_errno(rv);
	}
	if (ctx.truncated)
		SG_LOG("audit_dump truncated at %zu rows", ctx.n);
	for (i = 0; i < ctx.n; i++)
		cb(&ctx.rows[i], arg);
	free(ctx.rows);
	return HSL_OK;
}

int hsl_scanguard_if_state_get(const char *ifname,
			       struct hsl_scanguard_if_state *out)
{
	struct sg_if_rec *rec;

	SG_ENTER("if_state_get if=%s", ifname ? ifname : "(null)");
	if (!sg_ifname_ok(ifname) || !out)
		return HSL_ERR_INVAL;
	rec = sg_if_find(ifname);
	if (!rec)
		return HSL_ERR_NOENT;
	memset(out, 0, sizeof(*out));
	snprintf(out->ifname, sizeof(out->ifname), "%s", rec->ifname);
	out->configured = hsl_fwzone_zone_profile_idx(rec->zone_idx) >= 0;
	out->realized = rec->applied[0] && rec->applied[1] &&
			!rec->pending[0] && !rec->pending[1];
	out->realized_ms = rec->realized_ms;
	out->pending = rec->pending[0] || rec->pending[1] || m.pending;
	out->last_errno = rec->last_errno
				  ? rec->last_errno
				  : (out->pending ? m.last_errno : 0);
	return HSL_OK;
}
