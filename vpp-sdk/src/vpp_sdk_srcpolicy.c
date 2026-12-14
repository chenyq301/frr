/*
 * vpp_sdk_srcpolicy.c - sgcore 源策略（srcpolicy）SDK 业务层。
 *
 * 职责：
 *   - 参数校验（前缀主机位、老化范围、reason 格式、门槛位）；
 *   - 影子：永久条目（allow/protect/block 手工）、全局参数、策略、紧急停用；
 *   - 断线重连后的对账（按固定顺序重放影子）；
 *   - 错误语义：-ENODEV 写入影子并标记待对账；-ETIMEDOUT 结果未知、影子不变。
 *
 * 不做：插件侧的冲突判定（白黑互斥、表满、-EBUSY）由插件返回，本层透传。
 * 后端通过 struct vpp_sdk_srcpolicy_ops 注入（见 vpp_sdk_srcpolicy_internal.h）。
 */
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_srcpolicy.h"
#include "vpp_sdk_srcpolicy_internal.h"

/* 单次 dump 的最大条目数（与插件 block 表容量一致）。 */
#define SR_DUMP_MAX VPP_SDK_SRCPOLICY_BLOCK_SIZE_DEFAULT
/* 对账时的 reason（影子中的条目保存各自的 reason，这里只用于全局项）。 */
#define SR_RECONCILE_REASON "sdk-reconcile"

struct sr_pfx {
	struct vpp_sdk_srcpolicy_prefix p;
	char reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
};

struct sr_blk {
	struct vpp_sdk_srcpolicy_ip4 a;
	char reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
};

static struct {
	const struct vpp_sdk_srcpolicy_ops *ops;

	bool am_known;
	bool am_on;
	bool bp_known;
	struct vpp_sdk_srcpolicy_block_policy bp;
	bool g_known;
	struct vpp_sdk_srcpolicy_global g;

	struct sr_pfx *allow;
	size_t n_allow, cap_allow;
	struct sr_pfx *protect;
	size_t n_protect, cap_protect;
	struct sr_blk *block;
	size_t n_block, cap_block;

	bool pending;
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

static bool pfx_eq(const struct vpp_sdk_srcpolicy_prefix *a, const struct vpp_sdk_srcpolicy_prefix *b)
{
	return a->len == b->len && memcmp(a->addr, b->addr, 4) == 0;
}

static bool addr_eq(const struct vpp_sdk_srcpolicy_ip4 *a, const struct vpp_sdk_srcpolicy_ip4 *b)
{
	return memcmp(a->addr, b->addr, 4) == 0;
}

static int vec_grow(void **arr, size_t *cap, size_t need, size_t elem)
{
	void *n;
	size_t nc;

	if (need <= *cap)
		return 0;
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

/* 永久前缀条目：插入或更新（allow 与 protect 共用）。 */
static int pfx_upsert(struct sr_pfx **arr, size_t *n, size_t *cap,
		      const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	size_t i;
	int rv;

	for (i = 0; i < *n; i++) {
		if (pfx_eq(&(*arr)[i].p, p)) {
			copy_reason((*arr)[i].reason, reason);
			return 0;
		}
	}
	rv = vec_grow((void **)arr, cap, *n + 1, sizeof(**arr));
	if (rv)
		return rv;
	(*arr)[*n].p = *p;
	copy_reason((*arr)[*n].reason, reason);
	(*n)++;
	return 0;
}

static void pfx_remove(struct sr_pfx *arr, size_t *n, const struct vpp_sdk_srcpolicy_prefix *p)
{
	size_t i;

	for (i = 0; i < *n; i++) {
		if (pfx_eq(&arr[i].p, p)) {
			memmove(&arr[i], &arr[i + 1], (*n - i - 1) * sizeof(*arr));
			(*n)--;
			return;
		}
	}
}

static int blk_upsert(const struct vpp_sdk_srcpolicy_ip4 *a, const char *reason)
{
	size_t i;
	int rv;

	for (i = 0; i < sr.n_block; i++) {
		if (addr_eq(&sr.block[i].a, a)) {
			copy_reason(sr.block[i].reason, reason);
			return 0;
		}
	}
	rv = vec_grow((void **)&sr.block, &sr.cap_block, sr.n_block + 1, sizeof(*sr.block));
	if (rv)
		return rv;
	sr.block[sr.n_block].a = *a;
	copy_reason(sr.block[sr.n_block].reason, reason);
	sr.n_block++;
	return 0;
}

static void blk_remove(const struct vpp_sdk_srcpolicy_ip4 *a)
{
	size_t i;

	for (i = 0; i < sr.n_block; i++) {
		if (addr_eq(&sr.block[i].a, a)) {
			memmove(&sr.block[i], &sr.block[i + 1], (sr.n_block - i - 1) * sizeof(*sr.block));
			sr.n_block--;
			return;
		}
	}
}

/*
 * 前缀类写操作的影子更新。add 只对永久条目生效；del 总是尝试删除。
 * 返回值仅为影子更新的状态（内存不足），不改变后端结果。
 */
struct pfx_op {
	struct sr_pfx **arr;
	size_t *n;
	size_t *cap;
	struct vpp_sdk_srcpolicy_prefix p;
	const char *reason;
	bool del;
};

static void pfx_apply(struct pfx_op *x)
{
	if (x->del)
		pfx_remove(*x->arr, x->n, &x->p);
	else
		(void)pfx_upsert(x->arr, x->n, x->cap, &x->p, x->reason);
}

struct blk_op {
	struct vpp_sdk_srcpolicy_ip4 a;
	const char *reason;
	bool del;
};

static void blk_apply(struct blk_op *x)
{
	if (x->del)
		blk_remove(&x->a);
	else
		(void)blk_upsert(&x->a, x->reason);
}

/*
 * 写操作的统一结果处理：
 *   rv == 0       : 成功，永久条目更新影子；
 *   rv == -ENODEV : 未连接，永久条目更新影子并标记待对账，返回 -ENODEV；
 *   其它          : 失败（含 -ETIMEDOUT），影子不变，原样返回。
 * 带老化的添加（persistent=false）不进入影子。
 */
static int write_pfx(int rv, bool persistent, struct pfx_op *x)
{
	if (rv == 0 || rv == -ENODEV) {
		if (persistent)
			pfx_apply(x);
		if (rv == -ENODEV)
			sr.pending = true;
	}
	return rv;
}

static int write_blk(int rv, bool persistent, struct blk_op *x)
{
	if (rv == 0 || rv == -ENODEV) {
		if (persistent)
			blk_apply(x);
		if (rv == -ENODEV)
			sr.pending = true;
	}
	return rv;
}

/* ---------------- 能力与状态 ---------------- */

int vpp_sdk_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->caps_get(out);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->sync_status_get(out);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->stats_get(out);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 全局开关与参数 ---------------- */

int vpp_sdk_srcpolicy_auto_mitigation_set(bool on, const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	vpp_sdk_lock();
	rv = ops()->auto_mitigation_set(on, reason);
	if (rv == 0 || rv == -ENODEV) {
		sr.am_known = true;
		sr.am_on = on;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_auto_mitigation_get(bool *on)
{
	int rv;

	if (!on)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->auto_mitigation_get(on);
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
	if (p->gate_mask & ~VPP_SDK_SRCPOLICY_GATE_MASK_ALL)
		return -EINVAL;
	/* phase 1：SYN_COMPLETE 尚未实现（scanguard/05 §5.1） */
	if (p->gate_mask & VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = ops()->block_policy_set(p, reason);
	if (rv == 0 || rv == -ENODEV) {
		sr.bp_known = true;
		sr.bp = *p;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_policy_get(struct vpp_sdk_srcpolicy_block_policy *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->block_policy_get(out);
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
	if (g->limit_pps < VPP_SDK_SRCPOLICY_LIMIT_PPS_MIN || g->limit_pps > VPP_SDK_SRCPOLICY_LIMIT_PPS_MAX)
		return -EINVAL;
	if (g->sync_period_ms < VPP_SDK_SRCPOLICY_SYNC_PERIOD_MS_MIN ||
	    g->sync_period_ms > VPP_SDK_SRCPOLICY_SYNC_PERIOD_MS_MAX)
		return -EINVAL;

	vpp_sdk_lock();
	rv = ops()->global_set(g, reason);
	if (rv == 0 || rv == -ENODEV) {
		sr.g_known = true;
		sr.g = *g;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	vpp_sdk_lock();
	rv = ops()->global_get(out);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 通用 dump 辅助 ---------------- */

static int dump_pfx(int (*fn)(struct vpp_sdk_srcpolicy_pfx_entry *, size_t, size_t *),
		    vpp_sdk_srcpolicy_prefix_cb cb, void *arg)
{
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	size_t n = 0, i;
	int rv;

	if (!cb)
		return -EINVAL;
	rows = calloc(SR_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = fn(rows, SR_DUMP_MAX, &n);
	if (rv == 0)
		for (i = 0; i < n; i++)
			cb(&rows[i], arg);
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- allow ---------------- */

int vpp_sdk_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason)
{
	int rv = prefix_ok(p);
	struct pfx_op op;

	if (rv)
		return rv;
	rv = expire_ok(expire_min);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op = (struct pfx_op){ &sr.allow, &sr.n_allow, &sr.cap_allow, *p, reason, false };
	vpp_sdk_lock();
	rv = ops()->allow_add(p, expire_min, reason);
	rv = write_pfx(rv, expire_min == 0, &op);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);
	struct pfx_op op;

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op = (struct pfx_op){ &sr.allow, &sr.n_allow, &sr.cap_allow, *p, reason, true };
	vpp_sdk_lock();
	rv = ops()->allow_del(p, reason);
	rv = write_pfx(rv, true, &op);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_clear(const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	vpp_sdk_lock();
	rv = ops()->allow_clear(reason);
	if (rv == 0 || rv == -ENODEV) {
		sr.n_allow = 0;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_allow_dump(vpp_sdk_srcpolicy_prefix_cb cb, void *arg)
{
	return dump_pfx(ops()->allow_dump, cb, arg);
}

/* ---------------- protect（永久，无 expire） ---------------- */

int vpp_sdk_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);
	struct pfx_op op;

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op = (struct pfx_op){ &sr.protect, &sr.n_protect, &sr.cap_protect, *p, reason, false };
	vpp_sdk_lock();
	rv = ops()->protect_add(p, reason);
	rv = write_pfx(rv, true, &op);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	int rv = prefix_ok(p);
	struct pfx_op op;

	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op = (struct pfx_op){ &sr.protect, &sr.n_protect, &sr.cap_protect, *p, reason, true };
	vpp_sdk_lock();
	rv = ops()->protect_del(p, reason);
	rv = write_pfx(rv, true, &op);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_clear(const char *reason)
{
	int rv = reason_ok(reason);

	if (rv)
		return rv;
	vpp_sdk_lock();
	rv = ops()->protect_clear(reason);
	if (rv == 0 || rv == -ENODEV) {
		sr.n_protect = 0;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_protect_dump(vpp_sdk_srcpolicy_prefix_cb cb, void *arg)
{
	return dump_pfx(ops()->protect_dump, cb, arg);
}

/* ---------------- block ---------------- */

int vpp_sdk_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason)
{
	int rv;
	struct blk_op op;

	if (!addr)
		return -EINVAL;
	rv = expire_ok(expire_min);
	if (rv)
		return rv;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op.a = *addr;
	op.reason = reason;
	op.del = false;
	vpp_sdk_lock();
	rv = ops()->block_add(addr, expire_min, reason);
	rv = write_blk(rv, expire_min == 0, &op);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason)
{
	int rv;
	struct blk_op op;

	if (!addr)
		return -EINVAL;
	rv = reason_ok(reason);
	if (rv)
		return rv;

	op.a = *addr;
	op.reason = reason;
	op.del = true;
	vpp_sdk_lock();
	rv = ops()->block_del(addr, reason);
	rv = write_blk(rv, true, &op);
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

	vpp_sdk_lock();
	rv = ops()->block_clear(scope, reason);
	if (rv == 0 || rv == -ENODEV) {
		/* 影子只保存手工永久条目；AUTO 清除不影响影子 */
		if (scope != VPP_SDK_SRCPOLICY_CLEAR_AUTO)
			sr.n_block = 0;
		if (rv == -ENODEV)
			sr.pending = true;
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_srcpolicy_block_dump(vpp_sdk_srcpolicy_entry_cb cb, void *arg)
{
	struct vpp_sdk_srcpolicy_entry *rows;
	size_t n = 0, i;
	int rv;

	if (!cb)
		return -EINVAL;
	rows = calloc(SR_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return -ENOMEM;
	vpp_sdk_lock();
	rv = ops()->block_dump(rows, SR_DUMP_MAX, &n);
	if (rv == 0)
		for (i = 0; i < n; i++)
			cb(&rows[i], arg);
	vpp_sdk_unlock();
	free(rows);
	return rv;
}

/* ---------------- 对账与影子 ---------------- */

/*
 * 对账顺序（scanguard/09 §8.2、scanguard/02 §5.3）：
 *   紧急停用 → BLOCK 策略 → 全局参数 → allow → protect → block（手工永久）。
 * 策略先于名单，避免黑名单先于许可生效。单项失败记录第一个错误，继续后续项。
 */
int vpp_sdk_srcpolicy_reconcile(void)
{
	int first = 0, rv;
	size_t i;

	vpp_sdk_lock();
	if (sr.am_known) {
		rv = ops()->auto_mitigation_set(sr.am_on, SR_RECONCILE_REASON);
		if (rv && !first)
			first = rv;
	}
	if (sr.bp_known) {
		rv = ops()->block_policy_set(&sr.bp, SR_RECONCILE_REASON);
		if (rv && !first)
			first = rv;
	}
	if (sr.g_known) {
		rv = ops()->global_set(&sr.g, SR_RECONCILE_REASON);
		if (rv && !first)
			first = rv;
	}
	for (i = 0; i < sr.n_allow; i++) {
		rv = ops()->allow_add(&sr.allow[i].p, 0, sr.allow[i].reason);
		if (rv && !first)
			first = rv;
	}
	for (i = 0; i < sr.n_protect; i++) {
		rv = ops()->protect_add(&sr.protect[i].p, sr.protect[i].reason);
		if (rv && !first)
			first = rv;
	}
	for (i = 0; i < sr.n_block; i++) {
		rv = ops()->block_add(&sr.block[i].a, 0, sr.block[i].reason);
		if (rv && !first)
			first = rv;
	}
	sr.pending = (first == -ENODEV);
	vpp_sdk_unlock();
	return first;
}

bool vpp_sdk_srcpolicy_has_state(void)
{
	return sr.am_known || sr.bp_known || sr.g_known || sr.n_allow || sr.n_protect || sr.n_block;
}

bool vpp_sdk_srcpolicy_pending(void)
{
	return sr.pending;
}

void vpp_sdk_srcpolicy_fini(void)
{
	const struct vpp_sdk_srcpolicy_ops *keep = sr.ops;

	free(sr.allow);
	free(sr.protect);
	free(sr.block);
	memset(&sr, 0, sizeof(sr));
	sr.ops = keep;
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
