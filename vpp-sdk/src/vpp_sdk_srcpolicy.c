/*
 * vpp_sdk_srcpolicy.c - sgcore 源策略（srcpolicy）SDK 业务层（v1.1）。
 *
 * 职责（依据 srcpolicy/06-SDK-API设计.md v1.1，评审见 07）：
 *   - 参数校验（前缀主机位、老化范围、reason 格式、门槛位、配置范围）；
 *   - 影子：永久条目（allow/protect/block 手工）、全局参数、BLOCK 策略、紧急停用；
 *     条目带 want（true 应存在；false 为墓碑，应不存在）与 unsure（结果未知）标记；
 *   - 对账：reconcile() 重放影子并对 unsure 条目读回核对；reconcile_full() 全量比对；
 *   - 版本协商：连接后 caps_get，版本不一致时写操作返回 -ENOSYS；
 *   - 裁决（verdict）不进入影子；告警与审计为接口预留，返回 -ENOSYS。
 *
 * 后端通过 struct vpp_sdk_srcpolicy_ops 注入（见 vpp_sdk_srcpolicy_internal.h）。
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_srcpolicy.h"
#include "vpp_sdk_srcpolicy_internal.h"

/* 单次快照的最大行数（与插件表容量上限一致）。 */
#define SR_DUMP_MAX VPP_SDK_SRCPOLICY_BLOCK_LOAD_MAX
#define SR_VERDICT_DUMP_MAX VPP_SDK_SRCPOLICY_VERDICT_CAP_MAX
/* 对账时下发的 reason（影子中的条目保存各自的 reason，这里只用于参数与删除）。 */
#define SR_RECONCILE_REASON "sdk-reconcile"
/* BLOCK 为主机条目，统一按 /32 前缀保存。 */
#define SR_HOST_LEN 32

enum sr_kind {
	SR_ALLOW = 0,
	SR_PROTECT,
	SR_BLOCK,
	SR_KINDS,
};

struct sr_ent {
	struct vpp_sdk_srcpolicy_prefix p;
	char reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
	bool want;	/* true：应存在；false：墓碑，应不存在 */
	bool unsure;	/* 结果未知，对账时读回核对 */
};

struct sr_tbl {
	struct sr_ent *v;
	size_t n;
	size_t cap;
};

/* 插件快照的一行（对账比对用）。 */
struct sr_row {
	struct vpp_sdk_srcpolicy_prefix p;
	bool manual;
	bool permanent;
};

static struct {
	const struct vpp_sdk_srcpolicy_ops *ops;

	bool linked;		/* 最近一次后端调用的结果不是 -ENODEV */
	bool version_bad;	/* caps 版本与 SDK 期望不一致：写操作返回 -ENOSYS */

	bool am_known;
	bool am_on;
	bool bp_known;
	struct vpp_sdk_srcpolicy_block_policy bp;
	bool g_known;
	struct vpp_sdk_srcpolicy_global g;

	struct sr_tbl tbl[SR_KINDS];

	bool pending;
	bool shadow_short;	/* 有写入已生效但未能记入影子（-ENOMEM），需上层重做 */
} sr;

/* ---------------- 内部工具 ---------------- */

static const struct vpp_sdk_srcpolicy_ops *ops(void)
{
	return sr.ops ? sr.ops : &vpp_sdk_srcpolicy_be_ops;
}

void vpp_sdk_srcpolicy_set_backend(const struct vpp_sdk_srcpolicy_ops *o)
{
	sr.ops = o;
}

/* 记录连接状态：成功视为已连接，-ENODEV 视为未连接。 */
static int note(int rv)
{
	if (rv == 0)
		sr.linked = true;
	else if (rv == -ENODEV)
		sr.linked = false;
	return rv;
}

static int wgate(void)
{
	return sr.version_bad ? -ENOSYS : 0;
}

/* 结果可写入影子（期望状态）：成功、未连接、超时。 */
static bool shadow_ok(int rv)
{
	return rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT;
}

static void mark_pending(int rv)
{
	if (rv == -ENODEV || rv == -ETIMEDOUT)
		sr.pending = true;
}

static int reason_ok(const char *r)
{
	size_t n;
	const char *p;

	if (!r)
		return -EINVAL;
	n = strlen(r);
	if (n < 1 || n > VPP_SDK_SRCPOLICY_REASON_MAX)
		return -EINVAL;
	for (p = r; *p; p++)
		if (!isprint((unsigned char)*p) || *p == ' ')
			return -EINVAL;
	return 0;
}

static int prefix_ok(const struct vpp_sdk_srcpolicy_prefix *p)
{
	unsigned int i, bits;

	if (!p || p->len > VPP_SDK_SRCPOLICY_PREFIX_LEN_MAX)
		return -EINVAL;
	/* 主机位必须为 0：逐字节检查 mask 之外的位 */
	for (i = 0; i < 4; i++) {
		uint8_t host_mask;

		if (p->len >= (i + 1) * 8)
			bits = 0;
		else if (p->len <= i * 8)
			bits = 8;
		else
			bits = (i + 1) * 8 - p->len;
		host_mask = (uint8_t)((1u << bits) - 1u);
		if (p->addr[i] & host_mask)
			return -EINVAL;
	}
	return 0;
}

static int expire_ok(uint32_t expire_min)
{
	return expire_min <= VPP_SDK_SRCPOLICY_EXPIRE_MIN_MAX ? 0 : -EINVAL;
}

/* 门槛位：未定义位 -EINVAL；SYN_COMPLETE 为 phase 2，返回 -ENOSYS（05 §5.1）。 */
static int gate_ok(uint32_t gate)
{
	if (gate & ~VPP_SDK_SRCPOLICY_GATE_MASK_ALL)
		return -EINVAL;
	if (gate & VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE)
		return -ENOSYS;
	return 0;
}

static int global_ok(const struct vpp_sdk_srcpolicy_global *g)
{
	if (g->verdict_drop_cap < VPP_SDK_SRCPOLICY_VERDICT_CAP_MIN ||
	    g->verdict_drop_cap > VPP_SDK_SRCPOLICY_VERDICT_CAP_MAX)
		return -EINVAL;
	if (g->audit_retain > VPP_SDK_SRCPOLICY_AUDIT_RETAIN_MAX)
		return -EINVAL;
	if (g->verdict_hyst_pct < VPP_SDK_SRCPOLICY_HYST_MIN ||
	    g->verdict_hyst_pct > VPP_SDK_SRCPOLICY_HYST_MAX)
		return -EINVAL;
	return 0;
}

static bool pfx_eq(const struct vpp_sdk_srcpolicy_prefix *a, const struct vpp_sdk_srcpolicy_prefix *b)
{
	return a->len == b->len && memcmp(a->addr, b->addr, 4) == 0;
}

static struct vpp_sdk_srcpolicy_prefix host_pfx(const struct vpp_sdk_srcpolicy_ip4 *a)
{
	struct vpp_sdk_srcpolicy_prefix p;

	memcpy(p.addr, a->addr, sizeof(p.addr));
	p.len = SR_HOST_LEN;
	return p;
}

#ifdef VPP_SDK_SRCPOLICY_TEST
static int sr_test_fail_grow;

void vpp_sdk_srcpolicy_test_fail_grow(int n)
{
	sr_test_fail_grow = n;
}
#endif

static int vec_grow(void **arr, size_t *cap, size_t need, size_t elem)
{
	void *n;
	size_t nc;

	if (need <= *cap)
		return 0;
#ifdef VPP_SDK_SRCPOLICY_TEST
	if (sr_test_fail_grow > 0) {
		sr_test_fail_grow--;
		return -ENOMEM;
	}
#endif
	nc = *cap ? *cap * 2 : 16;
	while (nc < need)
		nc *= 2;
	n = realloc(*arr, nc * elem);
	if (!n)
		return -ENOMEM;
	*arr = n;
	*cap = nc;
	return 0;
}

static void copy_reason(char *dst, const char *src)
{
	size_t n = strlen(src);

	if (n > VPP_SDK_SRCPOLICY_REASON_MAX)
		n = VPP_SDK_SRCPOLICY_REASON_MAX;
	memcpy(dst, src, n);
	dst[n] = '\0';
}

/* ---------------- 影子表 ---------------- */

static struct sr_ent *tbl_find(struct sr_tbl *t, const struct vpp_sdk_srcpolicy_prefix *p)
{
	size_t i;

	for (i = 0; i < t->n; i++)
		if (pfx_eq(&t->v[i].p, p))
			return &t->v[i];
	return NULL;
}

/* 插入或更新。内存不足返回 -ENOMEM，条目不入影子。 */
static int tbl_put(struct sr_tbl *t, const struct vpp_sdk_srcpolicy_prefix *p, const char *reason,
		   bool want, bool unsure)
{
	struct sr_ent *e = tbl_find(t, p);

	if (!e) {
		if (vec_grow((void **)&t->v, &t->cap, t->n + 1, sizeof(*t->v)))
			return -ENOMEM;
		e = &t->v[t->n++];
		memset(e, 0, sizeof(*e));
		e->p = *p;
	}
	if (reason)
		copy_reason(e->reason, reason);
	e->want = want;
	e->unsure = unsure;
	return 0;
}

static void tbl_remove_at(struct sr_tbl *t, size_t i)
{
	memmove(&t->v[i], &t->v[i + 1], (t->n - i - 1) * sizeof(*t->v));
	t->n--;
}

static void tbl_drop(struct sr_tbl *t, const struct vpp_sdk_srcpolicy_prefix *p)
{
	size_t i;

	for (i = 0; i < t->n; i++) {
		if (pfx_eq(&t->v[i].p, p)) {
			tbl_remove_at(t, i);
			return;
		}
	}
}

static bool any_unsure(void)
{
	int k;
	size_t i;

	for (k = 0; k < SR_KINDS; k++)
		for (i = 0; i < sr.tbl[k].n; i++)
			if (sr.tbl[k].v[i].unsure || !sr.tbl[k].v[i].want)
				return true;
	return false;
}

/*
 * 写操作结果对影子的更新（单条目）。
 *   成功（0 或 -ENOENT）：永久添加入影子；其它（删除、带老化添加）出影子；
 *   未连接（-ENODEV）：永久添加入影子；其它记为墓碑（对账时删除插件中的残留）；
 *   超时（-ETIMEDOUT）：结果未知，永久添加记为 unsure，其它记为 unsure 墓碑。
 */
/*
 * 返回值：后端结果，或影子记录失败时的 -ENOMEM。
 * 后端返回 0 而影子记录失败时，插件已生效但影子缺项：返回 -ENOMEM，
 * 置 shadow_short 与 pending（sticky，直到 reset_shadow）。后端返回错误时保留后端结果。
 */
static int settle(enum sr_kind k, const struct vpp_sdk_srcpolicy_prefix *p, const char *reason,
		  bool del, bool persistent, int rv)
{
	bool want = !del && persistent;
	struct sr_tbl *t = &sr.tbl[k];
	int put = 0;

	if (rv == 0 || rv == -ENOENT) {
		if (want)
			put = tbl_put(t, p, reason, true, false);
		else
			tbl_drop(t, p);
	} else if (rv == -ENODEV) {
		put = want ? tbl_put(t, p, reason, true, false) : tbl_put(t, p, reason, false, true);
		sr.pending = true;
	} else if (rv == -ETIMEDOUT) {
		put = tbl_put(t, p, reason, want, true);
		sr.pending = true;
	}
	if (put) {
		sr.shadow_short = true;
		sr.pending = true;
		if (rv == 0)
			return -ENOMEM;
	}
	return rv;
}

/*
 * 清除操作结果对影子的更新。成功：删除所有永久条目（墓碑保留）；
 * 未连接或超时：永久条目转为墓碑（unsure），对账时删除插件中的残留。
 */
static void settle_clear(enum sr_kind k, int rv)
{
	struct sr_tbl *t = &sr.tbl[k];
	size_t i = 0;

	if (rv != 0 && rv != -ENODEV && rv != -ETIMEDOUT)
		return;
	if (rv != 0)
		sr.pending = true;
	while (i < t->n) {
		if (!t->v[i].want) {
			i++;
			continue;
		}
		if (rv == 0) {
			tbl_remove_at(t, i);
			continue;
		}
		t->v[i].want = false;
		t->v[i].unsure = true;
		i++;
	}
}

/* ---------------- 后端分发 ---------------- */

static int be_add(enum sr_kind k, const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire, const char *reason)
{
	struct vpp_sdk_srcpolicy_ip4 a;
	int rv;

	switch (k) {
	case SR_ALLOW:
		rv = ops()->allow_add(p, expire, reason);
		break;
	case SR_PROTECT:
		rv = ops()->protect_add(p, reason);
		break;
	default:
		memcpy(a.addr, p->addr, sizeof(a.addr));
		rv = ops()->block_add(&a, expire, reason);
		break;
	}
	return note(rv);
}

static int be_del(enum sr_kind k, const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	struct vpp_sdk_srcpolicy_ip4 a;
	int rv;

	switch (k) {
	case SR_ALLOW:
		rv = ops()->allow_del(p, reason);
		break;
	case SR_PROTECT:
		rv = ops()->protect_del(p, reason);
		break;
	default:
		memcpy(a.addr, p->addr, sizeof(a.addr));
		rv = ops()->block_del(&a, reason);
		break;
	}
	return note(rv);
}

static int be_clear_pfx(enum sr_kind k, const char *reason)
{
	int rv = k == SR_ALLOW ? ops()->allow_clear(reason) : ops()->protect_clear(reason);

	return note(rv);
}

/*
 * 取插件快照（对账用）。block 只保留手工条目的判断由调用方通过 manual 标记完成。
 * 调用方须持锁；*out 由调用方释放。
 */
static int snap_fetch(enum sr_kind k, struct sr_row **out, size_t *n)
{
	struct sr_row *rows = NULL;
	size_t m = 0, i;
	int rv;

	*out = NULL;
	*n = 0;
	if (k == SR_BLOCK) {
		struct vpp_sdk_srcpolicy_entry *b = calloc(SR_DUMP_MAX, sizeof(*b));

		if (!b)
			return -ENOMEM;
		rv = note(ops()->block_dump(b, SR_DUMP_MAX, &m));
		if (rv == 0) {
			rows = calloc(m ? m : 1, sizeof(*rows));
			if (!rows)
				rv = -ENOMEM;
		}
		if (rv == 0)
			for (i = 0; i < m; i++) {
				rows[i].p = host_pfx(&b[i].addr);
				rows[i].manual = b[i].origin == VPP_SDK_SRCPOLICY_ORIGIN_MANUAL;
				rows[i].permanent = b[i].permanent;
			}
		free(b);
	} else {
		struct vpp_sdk_srcpolicy_pfx_entry *a = calloc(SR_DUMP_MAX, sizeof(*a));

		if (!a)
			return -ENOMEM;
		rv = note(k == SR_ALLOW ? ops()->allow_dump(a, SR_DUMP_MAX, &m)
					: ops()->protect_dump(a, SR_DUMP_MAX, &m));
		if (rv == 0) {
			rows = calloc(m ? m : 1, sizeof(*rows));
			if (!rows)
				rv = -ENOMEM;
		}
		if (rv == 0)
			for (i = 0; i < m; i++) {
				rows[i].p = a[i].prefix;
				rows[i].manual = true;
				rows[i].permanent = a[i].permanent;
			}
		free(a);
	}
	if (rv) {
		free(rows);
		return rv;
	}
	*out = rows;
	*n = m;
	return 0;
}

/* 快照中是否存在该手工条目（不论永久或带老化）。 */
static bool row_find(const struct sr_row *rows, size_t n, const struct vpp_sdk_srcpolicy_prefix *p)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (rows[i].manual && pfx_eq(&rows[i].p, p))
			return true;
	return false;
}

/* ---------------- 参数下发与对账 ---------------- */

/* 按固定顺序下发全局参数：紧急停用 → BLOCK 策略 → 全局参数（调用方持锁）。 */
static int params_push(const char *reason)
{
	int first = 0, rv;

	if (sr.am_known) {
		rv = note(ops()->auto_mitigation_set(sr.am_on, reason));
		if (rv && !first)
			first = rv;
	}
	if (sr.bp_known) {
		rv = note(ops()->block_policy_set(&sr.bp, reason));
		if (rv && !first)
			first = rv;
	}
	if (sr.g_known) {
		rv = note(ops()->global_set(&sr.g, reason));
		if (rv && !first)
			first = rv;
	}
	mark_pending(first);
	return first;
}

/* 连接握手：读取 caps 并做版本协商。未连接返回 -ENODEV；版本不一致返回 -ENOSYS。 */
static int handshake(void)
{
	struct vpp_sdk_srcpolicy_caps c;
	int rv;

	rv = note(ops()->caps_get(&c));
	if (rv) {
		mark_pending(rv);
		return rv;
	}
	sr.version_bad = c.version != VPP_SDK_SRCPOLICY_VERSION_EXPECT;
	return sr.version_bad ? -ENOSYS : 0;
}

/*
 * 重放对账（单类）：墓碑 → 删除；unsure → 先读回，存在则确认，不存在则添加；
 * 其它永久条目 → 直接添加。单项失败记录第一个错误，继续后续项。
 */
static int replay_kind(enum sr_kind k)
{
	struct sr_tbl *t = &sr.tbl[k];
	struct sr_row *snap = NULL;
	size_t sn = 0, i = 0;
	bool snapped = false;
	int first = 0, rv;

	while (i < t->n) {
		struct sr_ent *e = &t->v[i];

		if (!e->want) {
			rv = be_del(k, &e->p, SR_RECONCILE_REASON);
			if (rv == 0 || rv == -ENOENT) {
				tbl_remove_at(t, i);
				continue;
			}
			if (!first)
				first = rv;
			i++;
			continue;
		}
		if (e->unsure) {
			if (!snapped) {
				(void)snap_fetch(k, &snap, &sn);
				snapped = true;
			}
			if (row_find(snap, sn, &e->p)) {
				e->unsure = false;
				i++;
				continue;
			}
		}
		rv = be_add(k, &e->p, 0, e->reason);
		if (rv == 0)
			e->unsure = false;
		if (rv && !first)
			first = rv;
		i++;
	}
	free(snap);
	return first;
}

/*
 * 全量比对（单类）：以影子为准，插件中多出的永久手工条目删除，
 * 影子中缺失的永久条目补齐，墓碑在插件中存在则删除。
 * 带老化的手工条目不属于影子，不处理；自动条目不处理（manual=false）。
 */
static int full_kind(enum sr_kind k)
{
	struct sr_tbl *t = &sr.tbl[k];
	struct sr_row *snap = NULL;
	size_t sn = 0, i = 0, j;
	int first = 0, rv;

	rv = snap_fetch(k, &snap, &sn);
	if (rv)
		return rv;

	while (i < t->n) {
		struct sr_ent *e = &t->v[i];
		bool present = row_find(snap, sn, &e->p);

		if (!e->want) {
			if (present) {
				rv = be_del(k, &e->p, SR_RECONCILE_REASON);
				if (rv != 0 && rv != -ENOENT) {
					if (!first)
						first = rv;
					i++;
					continue;
				}
			}
			tbl_remove_at(t, i);
			continue;
		}
		if (present) {
			e->unsure = false;
		} else {
			rv = be_add(k, &e->p, 0, e->reason);
			if (rv == 0)
				e->unsure = false;
			else if (!first)
				first = rv;
		}
		i++;
	}
	for (j = 0; j < sn; j++) {
		if (!snap[j].manual || !snap[j].permanent)
			continue;
		if (tbl_find(t, &snap[j].p))
			continue;
		rv = be_del(k, &snap[j].p, SR_RECONCILE_REASON);
		if (rv && rv != -ENOENT && !first)
			first = rv;
	}
	free(snap);
	return first;
}

/* ---------------- 能力与状态 ---------------- */

int vpp_sdk_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->caps_get(out));
	if (rv == 0)
		sr.version_bad = out->version != VPP_SDK_SRCPOLICY_VERSION_EXPECT;
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->sync_status_get(out));
	if (rv == 0)
		out->pending = sr.pending;
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->stats_get(out));
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 初始化与全局参数 ---------------- */

int vpp_sdk_srcpolicy_init(const struct vpp_sdk_srcpolicy_config *cfg, const char *reason)
{
	struct vpp_sdk_srcpolicy_config c = {
		.auto_mitigation = true,
		.auto_block = false,
		.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT,
		.verdict_drop_cap = VPP_SDK_SRCPOLICY_VERDICT_CAP_DEFAULT,
		.audit_retain = VPP_SDK_SRCPOLICY_AUDIT_RETAIN_DEFAULT,
		.verdict_hyst_pct = VPP_SDK_SRCPOLICY_HYST_DEFAULT,
	};
	struct vpp_sdk_srcpolicy_global g;
	int rv;

	rv = reason_ok(reason);
	if (rv)
		return rv;
	if (cfg)
		c = *cfg;
	rv = gate_ok(c.gate_mask);
	if (rv)
		return rv;
	g.verdict_drop_cap = c.verdict_drop_cap;
	g.audit_retain = c.audit_retain;
	g.verdict_hyst_pct = c.verdict_hyst_pct;
	rv = global_ok(&g);
	if (rv)
		return rv;

	vpp_sdk_lock();
	if (sr.linked) {
		vpp_sdk_unlock();
		return -EBUSY;
	}
	sr.am_known = true;
	sr.am_on = c.auto_mitigation;
	sr.bp_known = true;
	sr.bp.auto_block = c.auto_block;
	sr.bp.gate_mask = c.gate_mask;
	sr.g_known = true;
	sr.g = g;
	rv = params_push(reason);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_global_set(const struct vpp_sdk_srcpolicy_global *g, const char *reason)
{
	int rv;

	if (!g)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = global_ok(g);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = note(ops()->global_set(g, reason));
	if (shadow_ok(rv)) {
		sr.g_known = true;
		sr.g = *g;
	}
	mark_pending(rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->global_get(out));
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 开关与门槛 ---------------- */

int vpp_sdk_srcpolicy_auto_mitigation_set(bool on, const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = note(ops()->auto_mitigation_set(on, reason));
	if (shadow_ok(rv)) {
		sr.am_known = true;
		sr.am_on = on;
	}
	mark_pending(rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_auto_mitigation_get(bool *on)
{
	int rv;

	if (!on)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->auto_mitigation_get(on));
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_policy_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason)
{
	int rv;

	if (!p)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = gate_ok(p->gate_mask);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = note(ops()->block_policy_set(p, reason));
	if (shadow_ok(rv)) {
		sr.bp_known = true;
		sr.bp = *p;
	}
	mark_pending(rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_policy_get(struct vpp_sdk_srcpolicy_block_policy *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->block_policy_get(out));
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 分页 dump 辅助 ---------------- */

static int page_args(uint32_t max, bool have_cb)
{
	if (!have_cb || max == 0 || max > VPP_SDK_SRCPOLICY_DUMP_PAGE_MAX)
		return -EINVAL;
	return 0;
}

/* 计算本页的起点、条数与下一页起点（到末尾为 0）。 */
static void page_span(size_t n, uint32_t start, uint32_t max, size_t *from, size_t *cnt, uint32_t *next)
{
	*from = start < n ? start : n;
	*cnt = n - *from < max ? n - *from : max;
	if (next)
		*next = (*from + *cnt < n) ? (uint32_t)(*from + *cnt) : 0;
}

/* ---------------- allow ---------------- */

int vpp_sdk_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason)
{
	int rv = prefix_ok(p);

	if (rv)
		return rv;
	rv = expire_ok(expire_min);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_add(SR_ALLOW, p, expire_min, reason);
	rv = settle(SR_ALLOW, p, reason, false, expire_min == 0, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_del(SR_ALLOW, p, reason);
	rv = settle(SR_ALLOW, p, reason, true, true, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_clear(const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_clear_pfx(SR_ALLOW, reason);
	settle_clear(SR_ALLOW, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
				 uint32_t *next)
{
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	size_t n = 0, from = 0, cnt = 0, i;
	uint32_t nx = 0;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(SR_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = note(ops()->allow_dump(rows, SR_DUMP_MAX, &n));
	if (rv == 0) {
		page_span(n, start, max, &from, &cnt, &nx);
		for (i = 0; i < cnt; i++)
			cb(&rows[from + i], arg);
		if (next)
			*next = nx;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- protect（永久，无 expire） ---------------- */

int vpp_sdk_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_add(SR_PROTECT, p, 0, reason);
	rv = settle(SR_PROTECT, p, reason, false, true, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_del(SR_PROTECT, p, reason);
	rv = settle(SR_PROTECT, p, reason, true, true, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_clear(const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = be_clear_pfx(SR_PROTECT, reason);
	settle_clear(SR_PROTECT, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
				   uint32_t *next)
{
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	size_t n = 0, from = 0, cnt = 0, i;
	uint32_t nx = 0;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(SR_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = note(ops()->protect_dump(rows, SR_DUMP_MAX, &n));
	if (rv == 0) {
		page_span(n, start, max, &from, &cnt, &nx);
		for (i = 0; i < cnt; i++)
			cb(&rows[from + i], arg);
		if (next)
			*next = nx;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- block ---------------- */

int vpp_sdk_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix p;
	int rv;

	if (!addr)
		return -EINVAL;
	rv = expire_ok(expire_min);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	p = host_pfx(addr);
	vpp_sdk_lock();
	rv = be_add(SR_BLOCK, &p, expire_min, reason);
	rv = settle(SR_BLOCK, &p, reason, false, expire_min == 0, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix p;
	int rv;

	if (!addr)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	p = host_pfx(addr);
	vpp_sdk_lock();
	rv = be_del(SR_BLOCK, &p, reason);
	rv = settle(SR_BLOCK, &p, reason, true, true, rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason)
{
	int rv;

	if (scope != VPP_SDK_SRCPOLICY_CLEAR_MANUAL && scope != VPP_SDK_SRCPOLICY_CLEAR_AUTO &&
	    scope != VPP_SDK_SRCPOLICY_CLEAR_ALL)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = note(ops()->block_clear(scope, reason));
	/* 影子只保存手工永久条目；AUTO 清除不影响影子（06 §11.2） */
	if (scope != VPP_SDK_SRCPOLICY_CLEAR_AUTO)
		settle_clear(SR_BLOCK, rv);
	else
		mark_pending(rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_entry_cb cb, void *arg,
				 uint32_t *next)
{
	struct vpp_sdk_srcpolicy_entry *rows;
	size_t n = 0, from = 0, cnt = 0, i;
	uint32_t nx = 0;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(SR_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = note(ops()->block_dump(rows, SR_DUMP_MAX, &n));
	if (rv == 0) {
		page_span(n, start, max, &from, &cnt, &nx);
		for (i = 0; i < cnt; i++)
			cb(&rows[from + i], arg);
		if (next)
			*next = nx;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- 持久 DROP 裁决（不进入影子） ---------------- */

int vpp_sdk_srcpolicy_verdict_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_verdict_cb cb, void *arg,
				   uint32_t *next)
{
	struct vpp_sdk_srcpolicy_verdict_entry *rows;
	size_t n = 0, from = 0, cnt = 0, i;
	uint32_t nx = 0;
	int rv = page_args(max, cb != NULL);

	if (rv)
		return rv;
	rows = calloc(SR_VERDICT_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = note(ops()->verdict_dump(rows, SR_VERDICT_DUMP_MAX, &n));
	if (rv == 0) {
		page_span(n, start, max, &from, &cnt, &nx);
		for (i = 0; i < cnt; i++)
			cb(&rows[from + i], arg);
		if (next)
			*next = nx;
	}
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

int vpp_sdk_srcpolicy_verdict_usage_get(struct vpp_sdk_srcpolicy_verdict_usage *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = note(ops()->verdict_usage_get(out));
	vpp_sdk_unlock();
	return rv;
}

/*
 * 裁决清除。all == true 为清除全部；否则过滤字段全为"任意"时返回 -EINVAL，
 * 防止误清全部（R-3）。
 */
int vpp_sdk_srcpolicy_verdict_clear(const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *reason)
{
	int rv;

	if (!f)
		return -EINVAL;
	if (f->attack < -1 || f->attack > 1)
		return -EINVAL;
	if (!f->all && f->sw_if_index == VPP_SDK_SRCPOLICY_IF_ANY && f->attack == -1 && !f->has_src)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;
	rv = wgate();
	if (rv)
		return rv;

	vpp_sdk_lock();
	rv = note(ops()->verdict_clear(f, reason));
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 告警与审计（接口预留，插件侧待实现） ---------------- */

int vpp_sdk_srcpolicy_alert_register(vpp_sdk_srcpolicy_alert_cb cb, void *arg)
{
	(void)arg;
	if (!cb)
		return -EINVAL;
	return -ENOSYS;
}

int vpp_sdk_srcpolicy_poll(uint32_t timeout_ms)
{
	(void)timeout_ms;
	return -ENOSYS;
}

int vpp_sdk_srcpolicy_audit_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_audit_cb cb, void *arg,
				 uint32_t *next)
{
	(void)start;
	(void)arg;
	(void)next;
	if (page_args(max, cb != NULL))
		return -EINVAL;
	return -ENOSYS;
}

/* ---------------- 对账与影子（§11.3） ---------------- */

/*
 * 对账顺序（scanguard/09 §8.2、scanguard/02 §5.3）：
 *   握手（版本）→ 紧急停用 → BLOCK 策略 → 全局参数 → allow → protect → block。
 * 单项失败记录第一个错误，继续后续项。
 */
int vpp_sdk_srcpolicy_reconcile(void)
{
	int first, rv, k;

	vpp_sdk_lock();
	rv = handshake();
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	first = params_push(SR_RECONCILE_REASON);
	for (k = 0; k < SR_KINDS; k++) {
		rv = replay_kind(k);
		if (rv && !first)
			first = rv;
	}
	sr.pending = first == -ENODEV || first == -ETIMEDOUT || any_unsure() || sr.shadow_short;
	vpp_sdk_unlock();
	return first;
}

int vpp_sdk_srcpolicy_reconcile_full(void)
{
	int first, rv, k;

	vpp_sdk_lock();
	rv = handshake();
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	first = params_push(SR_RECONCILE_REASON);
	for (k = 0; k < SR_KINDS; k++) {
		rv = full_kind(k);
		if (rv && !first)
			first = rv;
	}
	sr.pending = first == -ENODEV || first == -ETIMEDOUT || any_unsure() || sr.shadow_short;
	vpp_sdk_unlock();
	return first;
}

bool vpp_sdk_srcpolicy_has_state(void)
{
	int k;

	if (sr.am_known || sr.bp_known || sr.g_known)
		return true;
	for (k = 0; k < SR_KINDS; k++)
		if (sr.tbl[k].n)
			return true;
	return false;
}

bool vpp_sdk_srcpolicy_pending(void)
{
	return sr.pending;
}

int vpp_sdk_srcpolicy_reset_shadow(bool confirm)
{
	const struct vpp_sdk_srcpolicy_ops *keep;
	int k;

	if (!confirm)
		return -EINVAL;
	vpp_sdk_lock();
	keep = sr.ops;
	for (k = 0; k < SR_KINDS; k++)
		free(sr.tbl[k].v);
	memset(&sr, 0, sizeof(sr));
	sr.ops = keep;
	vpp_sdk_unlock();
	return 0;
}

const char *vpp_sdk_srcpolicy_gate_name(uint32_t gate_mask, char *buf, size_t len)
{
	if (!buf || len == 0)
		return NULL;
	if (gate_mask == VPP_SDK_SRCPOLICY_GATE_NONE) {
		snprintf(buf, len, "none");
		return buf;
	}
	buf[0] = '\0';
	if (gate_mask & VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE)
		snprintf(buf, len, "syn-complete");
	if (gate_mask & VPP_SDK_SRCPOLICY_GATE_URPF_STRICT)
		snprintf(buf + strlen(buf), len - strlen(buf), "%s%s",
			 buf[0] ? " " : "", "urpf-strict");
	return buf;
}
