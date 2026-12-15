/*
 * vpp_sdk_scanguard.c - scanguard（扫描探测防护）SDK 业务层（v3.5）。
 *
 * 依据：scanguard/02-VPP-SDK接口设计.md（v3.5）。本文件替代 v1 实现。
 *
 * 职责：
 *   - 参数校验 V-1..V-8、G-1..G-2（02 §7）；
 *   - 影子：全局（告警限速）与按（接口、检测类）的攻击配置；
 *     结果未知的攻击配置标记 unsure，reconcile() 幂等重发；
 *   - 导入：影子为空时从插件导入（SDK 重启不清空插件配置）；
 *   - 版本协商、分页 dump、告警队列（poll 中执行回调，不持锁）。
 *
 * 不做：持久 DROP 裁决与 BLOCK 名单（srcpolicy）；插件侧的 effective 计算（插件）。
 * 后端通过 struct vpp_sdk_scanguard_ops 注入（见 vpp_sdk_scanguard_internal.h）。
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_scanguard.h"
#include "vpp_sdk_scanguard_internal.h"

#define SG_RECONCILE_REASON "sdk-reconcile"
#define SG_ROWS_MAX 4096	/* 单次读取的插件行数上限（接口数 × 检测类） */
#define SG_QUEUE_MAX 1024	/* 告警队列深度（满则丢弃新告警并计数） */
#define SG_NATTACK VPP_SDK_SG_ATTACK_MAX

struct sg_if {
	char name[VPP_SDK_SG_IFNAME_MAX + 1];
	bool known[SG_NATTACK];
	bool unsure[SG_NATTACK];
	struct vpp_sdk_scanguard_attack_cfg cfg[SG_NATTACK];
};

static struct {
	const struct vpp_sdk_scanguard_ops *ops;

	bool linked;		/* 最近一次后端调用成功（或连接后握手成功） */
	bool caps_ok;		/* 握手已完成（功能位与上限有效） */
	bool version_bad;	/* 插件版本与 SDK 期望不一致：写操作返回 -ENOSYS */
	bool sgcore_avail;	/* 插件报告的 sgcore 可用性（V-6） */
	uint32_t attack_mask;
	uint32_t feat;		/* SG_FEAT_* */
	uint32_t alert_rate_cached;

	bool global_known;
	struct vpp_sdk_scanguard_global g;

	struct sg_if *ifs;
	size_t n_if;
	size_t cap_if;

	bool pending;
	bool shadow_short;	/* 有写入已生效但未能记入影子（-ENOMEM），sticky */

	vpp_sdk_scanguard_alert_cb alert_cb;
	void *alert_arg;
	vpp_sdk_scanguard_audit_cb audit_cb;
	void *audit_arg;
	bool subscribed;	/* 插件事件订阅（告警与审计共用） */
	uint32_t max_ifs;	/* 插件报告的接口数上限（0 表示未知） */

	struct vpp_sdk_scanguard_alert q[SG_QUEUE_MAX];
	size_t q_head;
	size_t q_n;
	uint64_t dropped;
	struct vpp_sdk_scanguard_audit aq[SG_QUEUE_MAX];
	size_t aq_head;
	size_t aq_n;
} sg;

#ifdef VPP_SDK_SCANGUARD_TEST
static int sg_test_fail_grow;

void vpp_sdk_scanguard_test_fail_grow(int n)
{
	sg_test_fail_grow = n;
}
#endif

/* ---------------- 内部工具 ---------------- */

static const struct vpp_sdk_scanguard_ops *ops(void)
{
	return sg.ops ? sg.ops : &vpp_sdk_scanguard_be_ops;
}

void vpp_sdk_scanguard_set_backend(const struct vpp_sdk_scanguard_ops *o)
{
	sg.ops = o;
}

static int note(int rv)
{
	if (rv == 0)
		sg.linked = true;
	else if (rv == -ENODEV)
		sg.linked = false;
	return rv;
}

static bool connected(void)
{
	return ops()->connected();
}

static int wgate(void)
{
	return sg.version_bad ? -ENOSYS : 0;
}

static bool shadow_ok(int rv)
{
	return rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT;
}

static void mark_pending(int rv)
{
	if (rv == -ENODEV || rv == -ETIMEDOUT)
		sg.pending = true;
}

static int name_ok(const char *n)
{
	size_t len;

	if (!n)
		return -EINVAL;
	len = strlen(n);
	return (len >= 1 && len <= VPP_SDK_SG_IFNAME_MAX) ? 0 : -EINVAL;
}

static int reason_ok(const char *r)
{
	size_t n;
	const char *p;

	if (!r)
		return -EINVAL;
	n = strlen(r);
	if (n < 1 || n > VPP_SDK_SG_REASON_MAX)
		return -EINVAL;
	for (p = r; *p; p++)
		if (!isprint((unsigned char)*p) || *p == ' ')
			return -EINVAL;
	return 0;
}

static int attack_ok(int attack)
{
	return (attack >= 0 && attack < SG_NATTACK) ? 0 : -EINVAL;
}

/* V-2、V-3：动作位图合法、DROP/BLOCK/COPY_COUNT 至多一个。 */
int vpp_sdk_scanguard_action_validate(enum vpp_sdk_scanguard_attack attack, uint8_t actions)
{
	int n;

	if (attack_ok((int)attack))
		return -EINVAL;
	if (actions & ~VPP_SDK_SG_ACTION_ALL)
		return -EINVAL;
	n = !!(actions & VPP_SDK_SG_ACTION_DROP) + !!(actions & VPP_SDK_SG_ACTION_BLOCK) +
	    !!(actions & VPP_SDK_SG_ACTION_COPY_COUNT);
	return n > 1 ? -EINVAL : 0;
}

/* V-4：仅 enabled 时检查范围。 */
static int cfg_ok(enum vpp_sdk_scanguard_attack attack, const struct vpp_sdk_scanguard_attack_cfg *c)
{
	int rv;

	if (!c)
		return -EINVAL;
	rv = vpp_sdk_scanguard_action_validate(attack, c->actions);
	if (rv)
		return rv;
	if (!c->enabled)
		return 0;
	if (c->max_rate < VPP_SDK_SG_MAX_RATE_MIN || c->max_rate > VPP_SDK_SG_MAX_RATE_MAX)
		return -EINVAL;
	if (c->window_ms < VPP_SDK_SG_WINDOW_MS_MIN || c->window_ms > VPP_SDK_SG_WINDOW_MS_MAX)
		return -EINVAL;
	if (c->block_time_min < VPP_SDK_SG_BLOCK_TIME_MIN_MIN || c->block_time_min > VPP_SDK_SG_BLOCK_TIME_MIN_MAX)
		return -EINVAL;
	return 0;
}

static int page_args(uint32_t max, bool have_cb)
{
	if (!have_cb || max == 0 || max > VPP_SDK_SG_DUMP_PAGE_MAX)
		return -EINVAL;
	return 0;
}

static void page_span(size_t n, uint32_t start, uint32_t max, size_t *from, size_t *cnt, uint32_t *next)
{
	*from = start < n ? start : n;
	*cnt = n - *from < max ? n - *from : max;
	if (next)
		*next = (*from + *cnt < n) ? (uint32_t)(*from + *cnt) : 0;
}

static int vec_grow(void **arr, size_t *cap, size_t need, size_t elem)
{
	void *n;
	size_t nc;

	if (need <= *cap)
		return 0;
#ifdef VPP_SDK_SCANGUARD_TEST
	if (sg_test_fail_grow > 0) {
		sg_test_fail_grow--;
		return -ENOMEM;
	}
#endif
	nc = *cap ? *cap * 2 : 8;
	while (nc < need)
		nc *= 2;
	n = realloc(*arr, nc * elem);
	if (!n)
		return -ENOMEM;
	*arr = n;
	*cap = nc;
	return 0;
}

/* ---------------- 影子 ---------------- */

static int if_index(const char *name)
{
	size_t i;

	for (i = 0; i < sg.n_if; i++)
		if (strcmp(sg.ifs[i].name, name) == 0)
			return (int)i;
	return -1;
}

static struct sg_if *if_get(const char *name)
{
	struct sg_if *e;
	int i = if_index(name);

	if (i >= 0)
		return &sg.ifs[i];
	if (vec_grow((void **)&sg.ifs, &sg.cap_if, sg.n_if + 1, sizeof(*sg.ifs)))
		return NULL;
	e = &sg.ifs[sg.n_if++];
	memset(e, 0, sizeof(*e));
	strncpy(e->name, name, VPP_SDK_SG_IFNAME_MAX);
	return e;
}

static void if_remove(size_t i)
{
	memmove(&sg.ifs[i], &sg.ifs[i + 1], (sg.n_if - i - 1) * sizeof(*sg.ifs));
	sg.n_if--;
}

static bool any_unsure(void)
{
	size_t i;
	int a;

	for (i = 0; i < sg.n_if; i++)
		for (a = 0; a < SG_NATTACK; a++)
			if (sg.ifs[i].unsure[a])
				return true;
	return false;
}

static bool has_state_locked(void)
{
	return sg.global_known || sg.n_if > 0;
}

/*
 * 攻击配置写入结果对影子的更新。
 *   成功：记为期望值；未连接（-ENODEV）：记为期望值并 pending；
 *   超时：记为期望值并 unsure 与 pending；其它错误：影子不变。
 * 影子记录失败（-ENOMEM）：插件已生效时返回 -ENOMEM，置 shadow_short（sticky）。
 */
static int settle_cfg(const char *name, enum vpp_sdk_scanguard_attack attack,
		      const struct vpp_sdk_scanguard_attack_cfg *c, int rv)
{
	struct sg_if *e;

	if (!shadow_ok(rv))
		return rv;
	e = if_get(name);
	if (!e) {
		sg.shadow_short = true;
		sg.pending = true;
		return rv == 0 ? -ENOMEM : rv;
	}
	e->known[attack] = true;
	e->cfg[attack] = *c;
	e->unsure[attack] = rv == -ETIMEDOUT;
	mark_pending(rv);
	return rv;
}

/*
 * 接口清除结果对影子的更新。成功：删除该接口。未连接或超时：两类配置记为
 * "禁用"（enabled=false）并 unsure，reconcile() 以禁用态重发（插件侧残留为禁用态）。
 */
static int settle_if_clear(const char *name, int rv)
{
	struct sg_if *e;
	int a;

	if (rv == 0) {
		int i = if_index(name);

		if (i >= 0)
			if_remove((size_t)i);
		return 0;
	}
	if (rv != -ENODEV && rv != -ETIMEDOUT)
		return rv;
	e = if_get(name);
	if (!e) {
		sg.shadow_short = true;
		sg.pending = true;
		return rv;
	}
	for (a = 0; a < SG_NATTACK; a++) {
		memset(&e->cfg[a], 0, sizeof(e->cfg[a]));
		e->known[a] = true;
		e->unsure[a] = rv == -ETIMEDOUT;
	}
	mark_pending(rv);
	return rv;
}

/* ---------------- 插件读取辅助 ---------------- */

static int rows_fetch(uint32_t sw, struct vpp_sdk_scanguard_row **out, size_t *n)
{
	struct vpp_sdk_scanguard_row *r;
	int rv;

	*out = NULL;
	*n = 0;
	r = calloc(SG_ROWS_MAX, sizeof(*r));
	if (!r)
		return -ENOMEM;
	rv = note(ops()->attack_rows(sw, r, SG_ROWS_MAX, n));
	if (rv) {
		free(r);
		return rv;
	}
	*out = r;
	return 0;
}

static void name_of(uint32_t sw, char *buf, size_t len)
{
	if (ops()->ifname_of(sw, buf, len))
		buf[0] = '\0';
}

static void entry_from_row(const struct vpp_sdk_scanguard_row *r, struct vpp_sdk_scanguard_attack_entry *e)
{
	memset(e, 0, sizeof(*e));
	name_of(r->sw_if_index, e->ifname, sizeof(e->ifname));
	e->attack = (enum vpp_sdk_scanguard_attack)r->attack;
	e->cfg = r->cfg;
	e->status = r->status;
}

static int handshake(struct vpp_sdk_scanguard_caps *out);

/* 功能位依赖握手：新进程的第一次读取前先握手（已握手则直接返回）。 */
static int ensure_caps(void)
{
	return sg.caps_ok ? 0 : handshake(NULL);
}

static int handshake(struct vpp_sdk_scanguard_caps *out)
{
	struct vpp_sdk_scanguard_caps tmp;
	struct vpp_sdk_scanguard_caps *c = out ? out : &tmp;
	uint32_t feat = 0;
	int rv;

	rv = note(ops()->caps_get(c, &feat));
	if (rv == -ENOTSUP)
		rv = -ENOSYS;
	if (rv) {
		mark_pending(rv);
		return rv;
	}
	sg.version_bad = c->version != VPP_SDK_SCANGUARD_VERSION_EXPECT;
	sg.attack_mask = c->attack_mask;
	sg.sgcore_avail = c->sgcore_available;
	sg.alert_rate_cached = c->alert_rate_per_s;
	sg.feat = feat;
	sg.max_ifs = c->max_ifs;
	sg.caps_ok = true;
	return 0;
}

/* ---------------- 能力 ---------------- */

bool vpp_sdk_scanguard_available(void)
{
	return sg.linked && !sg.version_bad && sg.attack_mask != 0;
}

bool vpp_sdk_scanguard_attack_supported(enum vpp_sdk_scanguard_attack attack)
{
	return attack_ok((int)attack) == 0 && (sg.attack_mask & (1u << attack));
}

int vpp_sdk_scanguard_caps_get(struct vpp_sdk_scanguard_caps *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = handshake(out);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 全局 ---------------- */

int vpp_sdk_scanguard_global_set(const struct vpp_sdk_scanguard_global *g, const char *reason)
{
	int rv;

	if (!g)
		return -EINVAL;
	if (g->alert_rate_per_s < VPP_SDK_SG_ALERT_RATE_MIN || g->alert_rate_per_s > VPP_SDK_SG_ALERT_RATE_MAX)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = connected() ? note(ops()->global_set(g->alert_rate_per_s, reason)) : -ENODEV;
	if (shadow_ok(rv)) {
		sg.global_known = true;
		sg.g = *g;
	}
	mark_pending(rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_global_get(struct vpp_sdk_scanguard_global *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	if (!connected())
		rv = -ENODEV;
	else if ((rv = ensure_caps()) != 0)
		;
	else if (sg.feat & SG_FEAT_GLOBAL_GET)
		rv = note(ops()->global_get(out));
	else {
		/* 插件无读取接口（P-1）：返回最近一次握手读到的值 */
		out->alert_rate_per_s = sg.alert_rate_cached;
		rv = 0;
	}
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 攻击配置 ---------------- */

int vpp_sdk_scanguard_attack_set(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				 const struct vpp_sdk_scanguard_attack_cfg *cfg, const char *reason)
{
	uint32_t sw = 0;
	int rv;

	rv = name_ok(ifname);
	if (rv)
		return rv;
	rv = attack_ok((int)attack);
	if (rv)
		return rv;
	rv = cfg_ok(attack, cfg);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	/* V-6：含 DROP 或 BLOCK 且 sgcore 不可用（插件报告的状态；未握手时先握手） */
	if ((cfg->actions & (VPP_SDK_SG_ACTION_DROP | VPP_SDK_SG_ACTION_BLOCK)) && connected()) {
		if (ensure_caps() == 0 && !sg.sgcore_avail) {
			vpp_sdk_unlock();
			return -ENOSYS;
		}
	}
	/* V-5：含 BLOCK 且 sgcore 的 auto_block 未许可（影子预检；读取失败时交给插件判定） */
	if (cfg->actions & VPP_SDK_SG_ACTION_BLOCK) {
		bool allowed = false;

		if (ops()->block_allowed(&allowed) == 0 && !allowed) {
			vpp_sdk_unlock();
			return -EPERM;
		}
	}
	if (!connected()) {
		rv = settle_cfg(ifname, attack, cfg, -ENODEV);
		vpp_sdk_unlock();
		return rv;
	}
	/* P-6：接口数上限（影子中新接口超过插件上限时拒绝，不发送） */
	if (sg.max_ifs && if_index(ifname) < 0 && sg.n_if >= sg.max_ifs) {
		vpp_sdk_unlock();
		return -ENOSPC;
	}
	rv = ops()->resolve_if(ifname, &sw);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = note(ops()->attack_set(sw, (int)attack, cfg, reason));
	rv = settle_cfg(ifname, attack, cfg, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_attack_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				 struct vpp_sdk_scanguard_attack_cfg *out)
{
	struct vpp_sdk_scanguard_row *rows = NULL;
	size_t n = 0, i;
	uint32_t sw = 0;
	int rv;

	rv = name_ok(ifname);
	if (rv)
		return rv;
	if (attack_ok((int)attack) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = ops()->resolve_if(ifname, &sw);
	if (!rv)
		rv = rows_fetch(sw, &rows, &n);
	if (!rv) {
		rv = -ENOENT;
		for (i = 0; i < n; i++)
			if (rows[i].attack == (int)attack) {
				*out = rows[i].cfg;
				rv = 0;
				break;
			}
	}
	free(rows);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_attack_status_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
					struct vpp_sdk_scanguard_attack_status *out)
{
	struct vpp_sdk_scanguard_row *rows = NULL;
	size_t n = 0, i;
	uint32_t sw = 0;
	int rv;

	rv = name_ok(ifname);
	if (rv)
		return rv;
	if (attack_ok((int)attack) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = ensure_caps();
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	if (!(sg.feat & SG_FEAT_STATUS_FULL)) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	rv = ops()->resolve_if(ifname, &sw);
	if (!rv)
		rv = rows_fetch(sw, &rows, &n);
	if (!rv) {
		rv = -ENOENT;
		for (i = 0; i < n; i++)
			if (rows[i].attack == (int)attack) {
				*out = rows[i].status;
				rv = 0;
				break;
			}
	}
	free(rows);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_attack_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_attack_cb cb, void *arg,
				  uint32_t *next)
{
	struct vpp_sdk_scanguard_row *rows;
	struct vpp_sdk_scanguard_attack_entry e;
	size_t n = 0, i;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(VPP_SDK_SG_DUMP_PAGE_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		free(rows);
		return -ENODEV;
	}
	rv = note(ops()->attack_page(~0u, start, max, rows, &n));
	if (rv == 0) {
		for (i = 0; i < n; i++) {
			entry_from_row(&rows[i], &e);
			cb(&e, arg);
		}
		/* 本页满则可能还有下一页；不满则结束 */
		if (next)
			*next = n == max ? start + (uint32_t)n : 0;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

int vpp_sdk_scanguard_if_clear(const char *ifname, const char *reason)
{
	uint32_t sw = 0;
	int rv;

	rv = name_ok(ifname);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	if (!connected()) {
		rv = settle_if_clear(ifname, -ENODEV);
		vpp_sdk_unlock();
		return rv;
	}
	rv = ops()->resolve_if(ifname, &sw);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = note(ops()->if_clear(sw, reason));
	rv = settle_if_clear(ifname, rv);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 统计 ---------------- */

int vpp_sdk_scanguard_stats_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				struct vpp_sdk_scanguard_stats *out)
{
	uint32_t sw = 0;
	int rv;

	rv = name_ok(ifname);
	if (rv)
		return rv;
	if (attack_ok((int)attack) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!connected())
		rv = -ENODEV;
	else
		rv = ops()->resolve_if(ifname, &sw);
	if (!rv)
		rv = note(ops()->stats_get(sw, (int)attack, out));
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_stats_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_stats_cb cb, void *arg,
				 uint32_t *next)
{
	struct vpp_sdk_scanguard_row *rows = NULL;
	struct vpp_sdk_scanguard_stats_entry e;
	size_t n = 0, from = 0, cnt = 0, i;
	uint32_t nx = 0;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = rows_fetch(~0u, &rows, &n);
	if (rv == 0) {
		page_span(n, start, max, &from, &cnt, &nx);
		for (i = 0; i < cnt && rv == 0; i++) {
			const struct vpp_sdk_scanguard_row *r = &rows[from + i];

			memset(&e, 0, sizeof(e));
			name_of(r->sw_if_index, e.ifname, sizeof(e.ifname));
			e.attack = (enum vpp_sdk_scanguard_attack)r->attack;
			rv = note(ops()->stats_get(r->sw_if_index, r->attack, &e.s));
			if (rv == 0)
				cb(&e, arg);
		}
		if (rv == 0 && next)
			*next = nx;
	}
	free(rows);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 告警与审计 ---------------- */

/*
 * 插件事件订阅（告警与审计共用）：只要有任一回调注册，就向插件订阅。
 * 未连接时只记录 pending，连接后由 reconcile() 恢复订阅。
 */
static int sync_subscription(void)
{
	bool want = sg.alert_cb || sg.audit_cb;
	int rv = 0;

	if (!connected()) {
		if (want)
			sg.pending = true;
		return 0;
	}
	if (want == sg.subscribed)
		return 0;
	rv = note(ops()->want_alerts(want));
	if (rv == 0)
		sg.subscribed = want;
	else
		mark_pending(rv);
	return rv;
}

int vpp_sdk_scanguard_alert_register(vpp_sdk_scanguard_alert_cb cb, void *arg)
{
	int rv;

	if (!cb)
		return -EINVAL;
	vpp_sdk_lock();
	sg.alert_cb = cb;
	sg.alert_arg = arg;
	rv = sync_subscription();
	if (rv) {
		sg.alert_cb = NULL;
		sg.alert_arg = NULL;
		sync_subscription();
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_alert_unregister(void)
{
	int rv;

	vpp_sdk_lock();
	sg.alert_cb = NULL;
	sg.alert_arg = NULL;
	sg.q_head = 0;
	sg.q_n = 0;
	rv = sync_subscription();
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_audit_register(vpp_sdk_scanguard_audit_cb cb, void *arg)
{
	int rv;

	if (!cb)
		return -EINVAL;
	vpp_sdk_lock();
	sg.audit_cb = cb;
	sg.audit_arg = arg;
	rv = sync_subscription();
	if (rv) {
		sg.audit_cb = NULL;
		sg.audit_arg = NULL;
		sync_subscription();
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_audit_unregister(void)
{
	int rv;

	vpp_sdk_lock();
	sg.audit_cb = NULL;
	sg.audit_arg = NULL;
	sg.aq_head = 0;
	sg.aq_n = 0;
	rv = sync_subscription();
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_poll(uint32_t timeout_ms)
{
	int rv;

	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = note(ops()->dispatch(timeout_ms));
	vpp_sdk_unlock();
	if (rv)
		return rv;

	/* 回调在锁外执行（02 §5.6） */
	for (;;) {
		struct vpp_sdk_scanguard_alert a;
		vpp_sdk_scanguard_alert_cb cb;
		void *arg;

		vpp_sdk_lock();
		if (sg.q_n == 0) {
			vpp_sdk_unlock();
			break;
		}
		a = sg.q[sg.q_head];
		sg.q_head = (sg.q_head + 1) % SG_QUEUE_MAX;
		sg.q_n--;
		cb = sg.alert_cb;
		arg = sg.alert_arg;
		vpp_sdk_unlock();
		if (cb)
			cb(&a, arg);
	}
	for (;;) {
		struct vpp_sdk_scanguard_audit a;
		vpp_sdk_scanguard_audit_cb cb;
		void *arg;

		vpp_sdk_lock();
		if (sg.aq_n == 0) {
			vpp_sdk_unlock();
			break;
		}
		a = sg.aq[sg.aq_head];
		sg.aq_head = (sg.aq_head + 1) % SG_QUEUE_MAX;
		sg.aq_n--;
		cb = sg.audit_cb;
		arg = sg.audit_arg;
		vpp_sdk_unlock();
		if (cb)
			cb(&a, arg);
	}
	return 0;
}

void vpp_sdk_scanguard_alert_ingest(const struct vpp_sdk_scanguard_alert *a)
{
	size_t idx;

	if (!a || !sg.alert_cb)
		return;
	if (sg.q_n == SG_QUEUE_MAX) {
		sg.dropped++;
		return;
	}
	idx = (sg.q_head + sg.q_n) % SG_QUEUE_MAX;
	sg.q[idx] = *a;
	sg.q_n++;
}

void vpp_sdk_scanguard_audit_ingest(const struct vpp_sdk_scanguard_audit *a)
{
	size_t idx;

	if (!a || !sg.audit_cb)
		return;
	if (sg.aq_n == SG_QUEUE_MAX)
		return;
	idx = (sg.aq_head + sg.aq_n) % SG_QUEUE_MAX;
	sg.aq[idx] = *a;
	sg.aq_n++;
}

uint64_t vpp_sdk_scanguard_alert_dropped(void)
{
	uint64_t v;

	vpp_sdk_lock();
	v = sg.dropped;
	vpp_sdk_unlock();
	return v;
}

int vpp_sdk_scanguard_audit_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_audit_cb cb, void *arg,
				 uint32_t *next)
{
	struct vpp_sdk_scanguard_audit *rows;
	size_t n = 0, i;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(VPP_SDK_SG_DUMP_PAGE_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	if (!connected()) {
		vpp_sdk_unlock();
		free(rows);
		return -ENODEV;
	}
	rv = note(ops()->audit_page(start, max, rows, &n));
	if (rv == 0) {
		for (i = 0; i < n; i++)
			cb(&rows[i], arg);
		if (next)
			*next = n == max ? start + (uint32_t)n : 0;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- 导入与对账 ---------------- */

int vpp_sdk_scanguard_import(void)
{
	struct vpp_sdk_scanguard_row *rows = NULL;
	size_t n = 0, i;
	int rv;

	vpp_sdk_lock();
	if (has_state_locked()) {
		vpp_sdk_unlock();
		return -EBUSY;
	}
	if (!connected()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = handshake(NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	if (sg.version_bad) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	rv = rows_fetch(~0u, &rows, &n);
	if (rv == 0) {
		for (i = 0; i < n; i++) {
			char name[VPP_SDK_SG_IFNAME_MAX + 1];
			struct sg_if *e;

			name_of(rows[i].sw_if_index, name, sizeof(name));
			if (name[0] == '\0')
				continue;	/* 无 SDK 端口名的接口不导入 */
			e = if_get(name);
			if (!e) {
				sg.shadow_short = true;
				sg.pending = true;
				break;
			}
			e->known[rows[i].attack] = true;
			e->unsure[rows[i].attack] = false;
			e->cfg[rows[i].attack] = rows[i].cfg;
		}
		if (sg.feat & SG_FEAT_GLOBAL_GET) {
			struct vpp_sdk_scanguard_global g;

			rv = note(ops()->global_get(&g));
			if (rv == 0) {
				sg.global_known = true;
				sg.g = g;
			}
		} else {
			sg.global_known = true;
			sg.g.alert_rate_per_s = sg.alert_rate_cached;
		}
	}
	free(rows);
	vpp_sdk_unlock();
	return rv;
}

static bool any_pending_retry(void)
{
	return any_unsure() || sg.shadow_short;
}

int vpp_sdk_scanguard_reconcile(void)
{
	bool lost = false;
	int first = 0, rv;
	size_t i;
	int a;

	vpp_sdk_lock();
	rv = handshake(NULL);
	if (rv) {
		mark_pending(rv);
		vpp_sdk_unlock();
		return rv;
	}
	if (sg.version_bad) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	if (sg.global_known) {
		rv = note(ops()->global_set(sg.g.alert_rate_per_s, SG_RECONCILE_REASON));
		if (rv) {
			if (!first)
				first = rv;
			if (rv == -ENODEV || rv == -ETIMEDOUT)
				lost = true;
		}
	}
	for (i = 0; i < sg.n_if; i++) {
		struct sg_if *e = &sg.ifs[i];

		for (a = 0; a < SG_NATTACK; a++) {
			uint32_t sw = 0;

			if (!e->known[a])
				continue;
			rv = ops()->resolve_if(e->name, &sw);
			if (rv) {
				/* 接口已不存在：不算连接问题，保留影子项 */
				if (!first)
					first = rv;
				continue;
			}
			rv = note(ops()->attack_set(sw, a, &e->cfg[a], SG_RECONCILE_REASON));
			if (rv == 0) {
				e->unsure[a] = false;
			} else {
				if (!first)
					first = rv;
				if (rv == -ENODEV || rv == -ETIMEDOUT)
					lost = true;
			}
		}
	}
	if (sg.alert_cb || sg.audit_cb) {
		sg.subscribed = false;
		rv = sync_subscription();
		if (rv) {
			if (!first)
				first = rv;
			if (rv == -ENODEV || rv == -ETIMEDOUT)
				lost = true;
		}
	}
	sg.pending = lost || any_pending_retry();
	vpp_sdk_unlock();
	return first;
}

bool vpp_sdk_scanguard_has_state(void)
{
	return has_state_locked();
}

bool vpp_sdk_scanguard_pending(void)
{
	return sg.pending;
}

int vpp_sdk_scanguard_reset_shadow(bool confirm)
{
	if (!confirm)
		return -EINVAL;
	vpp_sdk_lock();
	vpp_sdk_scanguard_fini();
	vpp_sdk_unlock();
	return 0;
}

void vpp_sdk_scanguard_fini(void)
{
	const struct vpp_sdk_scanguard_ops *keep = sg.ops;

	free(sg.ifs);
	memset(&sg, 0, sizeof(sg));
	sg.ops = keep;
}

/* ---------------- 工具 ---------------- */

const char *vpp_sdk_scanguard_attack_name(enum vpp_sdk_scanguard_attack attack)
{
	switch (attack) {
	case VPP_SDK_SG_IP_SWEEP:
		return "ip-sweep";
	case VPP_SDK_SG_PORT_SCAN:
		return "port-scan";
	default:
		return NULL;
	}
}

int vpp_sdk_scanguard_attack_from_name(const char *name, enum vpp_sdk_scanguard_attack *out)
{
	if (!name || !out)
		return -EINVAL;
	if (strcmp(name, "ip-sweep") == 0) {
		*out = VPP_SDK_SG_IP_SWEEP;
		return 0;
	}
	if (strcmp(name, "port-scan") == 0) {
		*out = VPP_SDK_SG_PORT_SCAN;
		return 0;
	}
	return -EINVAL;
}

const char *vpp_sdk_scanguard_action_str(uint8_t actions, char *buf, size_t len)
{
	static const struct {
		uint8_t bit;
		const char *name;
	} names[] = {
		{ VPP_SDK_SG_ACTION_ALERT, "alert" },
		{ VPP_SDK_SG_ACTION_DROP, "drop" },
		{ VPP_SDK_SG_ACTION_BLOCK, "block" },
		{ VPP_SDK_SG_ACTION_COPY_COUNT, "copy-count" },
	};
	size_t i, used = 0;

	if (!buf || len == 0)
		return NULL;
	buf[0] = '\0';
	if (actions == 0) {
		snprintf(buf, len, "none");
		return buf;
	}
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		int w;

		if (!(actions & names[i].bit))
			continue;
		w = snprintf(buf + used, len - used, "%s%s", used ? " " : "", names[i].name);
		if (w < 0 || (size_t)w >= len - used)
			break;
		used += (size_t)w;
	}
	return buf;
}

const char *vpp_sdk_scanguard_suspend_reason_str(enum vpp_sdk_scanguard_suspend_reason r)
{
	switch (r) {
	case VPP_SDK_SG_SUSPEND_NONE:
		return "none";
	case VPP_SDK_SG_SUSPEND_AUTO_MITIGATION_OFF:
		return "auto-mitigation-off";
	case VPP_SDK_SG_SUSPEND_AUTO_BLOCK_OFF:
		return "auto-block-off";
	case VPP_SDK_SG_SUSPEND_GATE_DENIED:
		return "gate-denied";
	case VPP_SDK_SG_SUSPEND_URPF_DENIED:
		return "urpf-denied";
	case VPP_SDK_SG_SUSPEND_POLICY_SKIP:
		return "policy-skip";
	case VPP_SDK_SG_SUSPEND_TABLE_FULL:
		return "table-full";
	case VPP_SDK_SG_SUSPEND_SGCORE_UNAVAILABLE:
		return "sgcore-unavailable";
	default:
		return "unknown";
	}
}
