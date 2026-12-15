// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_sgcore.c - sgcore（srcpolicy）源策略 HSL 适配层实现。
 *
 * 设计依据：
 *   - SDK-API使用手册-srcpolicy与scanguard.md v1.0
 *   - srcpolicy/10-HSAI与HSL模块设计.md v1.1
 *
 * 实现要点：
 *   1. HSL 只实现 FRR CLI 所需操作，不直接调用 vpp_sdk_*（只调用
 *      hsai_srcpolicy_*）；
 *   2. 期望状态只保存永久配置（allow/protect/永久手工 block + reason、
 *      BLOCK 策略、全局参数缓存），用于 running-config 与断线时展示；
 *   3. SDK 返回 0/-ENODEV/-ETIMEDOUT 时表示期望状态已被 SDK 影子接受，
 *      需要同步更新 HSL 期望缓存；-ENODEV/-ETIMEDOUT 同时置 pending；
 *   4. dump 类接口统一先缓冲 SDK 分页结果（collect 回调只拷内存），
 *      等 SDK 返回、锁释放后再调用 zebra 回调；
 *   5. 所有对外返回值统一映射为 HSL 状态码（hsl_status_from_errno）。
 */
#include "hsl/hsl_sgcore.h"
#include "hsai/hsai_srcpolicy.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 内部日志宏：统一带上 sgcore 模块位。 */
#define SG_LOG(fmt, ...) HSL_LOG(HSL_DBG_SGCORE, fmt, ##__VA_ARGS__)
#define SG_ENTER(fmt, ...) HSL_ENTER(HSL_DBG_SGCORE, fmt, ##__VA_ARGS__)

/*
 * 期望状态中的一条永久条目。
 *   - allow/protect 使用 prefix 字段；
 *   - block 使用 addr 字段，prefix 固定视作 /32；
 *   - reason 为该条目最近一次写入的原因（供 running-config 回显）。
 */
struct sg_perm_entry {
	bool used;
	struct hsl_ip4 addr;
	struct hsl_prefix4 prefix;
	char reason[HSL_SGCORE_REASON_MAX + 1];
};

/* HSL sgcore 单例状态（仅在 zebra 主线程访问，无内部锁）。 */
struct hsl_sgcore_main {
	bool inited;
	bool pending;
	int last_errno;
	struct hsl_sgcore_block_policy bp;
	uint32_t g_verdict_cap;
	uint32_t g_audit_retain;
	uint32_t g_hyst_pct;
	bool g_known;
	bool sgcore_avail;
	bool sgcore_avail_known;
	struct sg_perm_entry allow[HSL_SGCORE_MAX_ALLOW];
	struct sg_perm_entry protect[HSL_SGCORE_MAX_PROTECT];
	struct sg_perm_entry block[HSL_SGCORE_MAX_MANUAL_BLOCK];
	uint32_t block_in_use;
};

static struct hsl_sgcore_main m;

/* ---------------- 基础工具 ---------------- */

/* 校验 reason：1..63 字节、可打印字符、不得包含空格/控制字符（与 SDK 一致）。 */
static bool sg_reason_ok(const char *reason)
{
	size_t len;
	const unsigned char *p;

	if (!reason)
		return false;
	len = strlen(reason);
	if (len < 1 || len > HSL_SGCORE_REASON_MAX)
		return false;
	for (p = (const unsigned char *)reason; *p; p++) {
		if (*p == ' ' || !isprint(*p))
			return false;
	}
	return true;
}

/* 校验 IPv4 前缀：len<=32 且主机位全为 0（与 SDK 校验一致）。 */
static bool sg_prefix_ok(const struct hsl_prefix4 *p)
{
	unsigned int i;
	unsigned int bits;

	if (!p || p->len > VPP_SDK_SRCPOLICY_PREFIX_LEN_MAX)
		return false;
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
			return false;
	}
	return true;
}

/* SDK 影子已接受本次调用（成功/未连接/超时），期望状态需要同步更新。 */
static bool sg_shadow_ok(int rv)
{
	return rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT;
}

/*
 * 调用收尾：映射错误码、记录最近错误、在未连接/超时时置 pending。
 * 返回 HSL 状态码（0 / 负数）。
 */
static int sg_done(int rv)
{
	int rc = hsl_status_from_errno(rv);

	m.last_errno = rc;
	if (rv == -ENODEV || rv == -ETIMEDOUT)
		m.pending = true;
	return rc;
}

static bool sg_prefix_eq(const struct hsl_prefix4 *a,
			 const struct hsl_prefix4 *b)
{
	return a->len == b->len && memcmp(a->addr, b->addr, 4) == 0;
}

static bool sg_addr_eq(const struct hsl_ip4 *a, const struct hsl_ip4 *b)
{
	return memcmp(a->addr, b->addr, 4) == 0;
}

/*
 * 在永久条目表中按前缀查找（allow/protect）。
 * 返回下标；未找到返回 -1。
 */
static int sg_perm_find_pfx(const struct sg_perm_entry *tbl, size_t cap,
			    const struct hsl_prefix4 *p)
{
	size_t i;

	for (i = 0; i < cap; i++) {
		if (tbl[i].used && sg_prefix_eq(&tbl[i].prefix, p))
			return (int)i;
	}
	return -1;
}

/* 在永久条目表中按主机地址查找（block）。返回下标；未找到返回 -1。 */
static int sg_perm_find_addr(const struct sg_perm_entry *tbl, size_t cap,
			     const struct hsl_ip4 *a)
{
	size_t i;

	for (i = 0; i < cap; i++) {
		if (tbl[i].used && sg_addr_eq(&tbl[i].addr, a))
			return (int)i;
	}
	return -1;
}

/*
 * upsert 一条永久前缀条目（allow/protect）。
 * 返回 true 成功；表满返回 false。
 */
static bool sg_perm_upsert_pfx(struct sg_perm_entry *tbl, size_t cap,
			       const struct hsl_prefix4 *p, const char *reason)
{
	int idx = sg_perm_find_pfx(tbl, cap, p);
	size_t i;
	struct sg_perm_entry *e;

	if (idx >= 0) {
		e = &tbl[idx];
	} else {
		for (i = 0; i < cap; i++) {
			if (!tbl[i].used) {
				e = &tbl[i];
				break;
			}
		}
		if (i == cap)
			return false;
	}
	memset(e, 0, sizeof(*e));
	e->used = true;
	e->prefix = *p;
	snprintf(e->reason, sizeof(e->reason), "%s", reason);
	return true;
}

/* 删除指定前缀的永久条目（allow/protect/block 均可用 prefix 表示）。 */
static void sg_perm_remove_pfx(struct sg_perm_entry *tbl, size_t cap,
			       const struct hsl_prefix4 *p)
{
	int idx = sg_perm_find_pfx(tbl, cap, p);

	if (idx >= 0)
		memset(&tbl[idx], 0, sizeof(tbl[idx]));
}

/*
 * upsert 一条永久手工黑名单条目（block）。
 * 返回 true 成功；表满返回 false。
 */
static bool sg_perm_upsert_addr(struct sg_perm_entry *tbl, size_t cap,
				const struct hsl_ip4 *addr, const char *reason)
{
	int idx = sg_perm_find_addr(tbl, cap, addr);
	size_t i;
	struct sg_perm_entry *e;

	if (idx >= 0) {
		e = &tbl[idx];
	} else {
		for (i = 0; i < cap; i++) {
			if (!tbl[i].used) {
				e = &tbl[i];
				break;
			}
		}
		if (i == cap)
			return false;
	}
	memset(e, 0, sizeof(*e));
	e->used = true;
	e->addr = *addr;
	e->prefix.addr[0] = addr->addr[0];
	e->prefix.addr[1] = addr->addr[1];
	e->prefix.addr[2] = addr->addr[2];
	e->prefix.addr[3] = addr->addr[3];
	e->prefix.len = 32;
	snprintf(e->reason, sizeof(e->reason), "%s", reason);
	return true;
}

/* 删除指定主机地址的永久手工黑名单条目。 */
static void sg_perm_remove_addr(struct sg_perm_entry *tbl, size_t cap,
				const struct hsl_ip4 *addr)
{
	int idx = sg_perm_find_addr(tbl, cap, addr);

	if (idx >= 0)
		memset(&tbl[idx], 0, sizeof(tbl[idx]));
}

/* ---------------- 生命周期与对账 ---------------- */

/*
 * 初始化 HSL sgcore：
 *   - 设置 CLI 默认期望状态；
 *   - 调 hsai_srcpolicy_init(NULL, "boot") 让 SDK 使用默认参数；
 *   - 若 SDK 返回 -EBUSY（之前已初始化/已连接），回读 BLOCK 策略与全局参数
 *     覆盖 HSL 缓存，不视为失败。
 */
void hsl_sgcore_init(void)
{
	int rv;

	SG_ENTER("init");

	memset(&m, 0, sizeof(m));
	m.bp.auto_block = false;
	m.bp.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	m.g_verdict_cap = HSL_SGCORE_VERDICT_CAP_DEFAULT;
	m.g_audit_retain = HSL_SGCORE_AUDIT_RETAIN_DEFAULT;
	m.g_hyst_pct = HSL_SGCORE_HYST_DEFAULT;
	m.g_known = true;
	m.sgcore_avail = false;
	m.sgcore_avail_known = false;
	m.inited = true;

	rv = hsai_srcpolicy_init(NULL, "boot");
	if (rv == -EBUSY) {
		struct vpp_sdk_srcpolicy_block_policy bp;
		struct vpp_sdk_srcpolicy_global g;

		SG_LOG("init: SDK already initialized (-EBUSY), read back");

		memset(&bp, 0, sizeof(bp));
		if (hsai_srcpolicy_block_policy_get(&bp) == 0) {
			m.bp.auto_block = bp.auto_block;
			m.bp.gate_mask = bp.gate_mask;
		}

		memset(&g, 0, sizeof(g));
		if (hsai_srcpolicy_global_get(&g) == 0) {
			m.g_verdict_cap = g.verdict_drop_cap;
			m.g_audit_retain = g.audit_retain;
			m.g_hyst_pct = g.verdict_hyst_pct;
			m.g_known = true;
		}
	} else if (rv == -ENODEV || rv == -ETIMEDOUT) {
		/* SDK 已把默认参数写入影子，待重连后 reconcile 下发。 */
		m.pending = true;
		m.last_errno = hsl_status_from_errno(rv);
		SG_LOG("init: VPP not connected rv=%d, pending", rv);
	} else if (rv != 0) {
		m.last_errno = hsl_status_from_errno(rv);
		SG_LOG("init: hsai_srcpolicy_init rv=%d rc=%s", rv,
		       hsl_status_str(m.last_errno));
	} else {
		SG_LOG("init: ok");
	}
}

void hsl_sgcore_fini(void)
{
	SG_ENTER("fini");
	memset(&m, 0, sizeof(m));
	m.inited = false;
}

/*
 * 对账：调用 SDK reconcile 按影子重放。
 * 成功清 pending/last_errno；失败保留 pending 并映射返回。
 */
int hsl_sgcore_reconcile(void)
{
	int rv;
	int rc;

	SG_ENTER("reconcile");

	if (!m.inited)
		return HSL_ERR_INVAL;

	rv = hsai_srcpolicy_reconcile();
	if (rv == 0) {
		m.pending = false;
		m.last_errno = 0;
		m.sgcore_avail_known = false;
		SG_LOG("reconcile: ok");
		return HSL_OK;
	}
	rc = sg_done(rv);
	SG_LOG("reconcile: rv=%d rc=%d", rv, rc);
	return rc;
}

bool hsl_sgcore_pending(void)
{
	return m.inited && m.pending;
}

/* ---------------- BLOCK 策略 ---------------- */

/*
 * 开启 BLOCK 许可：auto_block=true，gate_mask 由是否要求 uRPF strict 决定
 * （urpf_strict=true -> URPF_STRICT；false -> NONE）。
 */
int hsl_sgcore_block_enable(bool urpf_strict, const char *reason)
{
	struct vpp_sdk_srcpolicy_block_policy p;
	int rv;

	SG_ENTER("block_enable urpf=%d", urpf_strict ? 1 : 0);

	if (!sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&p, 0, sizeof(p));
	p.auto_block = true;
	p.gate_mask = urpf_strict ? VPP_SDK_SRCPOLICY_GATE_URPF_STRICT
				  : VPP_SDK_SRCPOLICY_GATE_NONE;

	rv = hsai_srcpolicy_block_policy_set(&p, reason);
	if (sg_shadow_ok(rv)) {
		m.bp.auto_block = p.auto_block;
		m.bp.gate_mask = p.gate_mask;
	}
	return sg_done(rv);
}

/*
 * 关闭 BLOCK 许可：仍有带 BLOCK 动作的 profile 时返回 HSL_ERR_BUSY，
 * 不调用 HSAI；否则 auto_block=false、gate_mask=0。
 */
int hsl_sgcore_block_disable(const char *reason)
{
	struct vpp_sdk_srcpolicy_block_policy p;
	int rv;

	SG_ENTER("block_disable in_use=%u", m.block_in_use);

	if (!sg_reason_ok(reason))
		return HSL_ERR_INVAL;
	if (m.block_in_use > 0)
		return HSL_ERR_BUSY;

	memset(&p, 0, sizeof(p));
	p.auto_block = false;
	p.gate_mask = VPP_SDK_SRCPOLICY_GATE_NONE;

	rv = hsai_srcpolicy_block_policy_set(&p, reason);
	if (sg_shadow_ok(rv)) {
		m.bp.auto_block = p.auto_block;
		m.bp.gate_mask = p.gate_mask;
	}
	return sg_done(rv);
}

int hsl_sgcore_block_get(struct hsl_sgcore_block_policy *out)
{
	if (!out)
		return HSL_ERR_INVAL;
	*out = m.bp;
	return HSL_OK;
}

/*
 * CLI v3.5：firewall block urpf-strict enable|disable。
 * BLOCK 总许可固定开启（auto_block=true），只切换 uRPF strict 门槛；
 * 默认 disable 对应 gate_mask=none（由 hsl_scanguard_init 首次下发）。
 */
int hsl_sgcore_block_urpf_strict_set(bool urpf_strict, const char *reason)
{
	SG_ENTER("block_urpf_strict_set urpf=%d", urpf_strict ? 1 : 0);
	return hsl_sgcore_block_enable(urpf_strict, reason);
}

int hsl_sgcore_block_urpf_strict_get(bool *urpf_strict)
{
	if (!urpf_strict)
		return HSL_ERR_INVAL;
	*urpf_strict =
		(m.bp.gate_mask == VPP_SDK_SRCPOLICY_GATE_URPF_STRICT);
	return HSL_OK;
}

const char *hsl_sgcore_gate_name(uint32_t gate_mask, char *buf, size_t len)
{
	return hsai_srcpolicy_gate_name(gate_mask, buf, len);
}

/* ---------------- 白名单（allow） ---------------- */

int hsl_sgcore_whitelist_add(const struct hsl_prefix4 *p,
			     uint32_t expire_min, const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix sdk_p;
	int rv;

	SG_ENTER("whitelist_add expire=%u", expire_min);

	if (!sg_prefix_ok(p) || expire_min > HSL_SGCORE_EXPIRE_MIN_MAX ||
	    !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_p, 0, sizeof(sdk_p));
	memcpy(sdk_p.addr, p->addr, 4);
	sdk_p.len = p->len;

	rv = hsai_srcpolicy_allow_add(&sdk_p, expire_min, reason);
	if (sg_shadow_ok(rv)) {
		if (expire_min == 0) {
			if (!sg_perm_upsert_pfx(m.allow,
						HSL_SGCORE_MAX_ALLOW, p,
						reason)) {
				m.last_errno = HSL_ERR_NOSPC;
				return HSL_ERR_NOSPC;
			}
		} else {
			/* 临时条目覆盖同前缀的永久期望项（与插件语义一致）。 */
			sg_perm_remove_pfx(m.allow, HSL_SGCORE_MAX_ALLOW, p);
		}
	}
	return sg_done(rv);
}

int hsl_sgcore_whitelist_del(const struct hsl_prefix4 *p,
			     const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix sdk_p;
	int rv;
	int rc;

	SG_ENTER("whitelist_del");

	if (!sg_prefix_ok(p) || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_p, 0, sizeof(sdk_p));
	memcpy(sdk_p.addr, p->addr, 4);
	sdk_p.len = p->len;

	rv = hsai_srcpolicy_allow_del(&sdk_p, reason);
	if (rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT || rv == -ENOENT)
		sg_perm_remove_pfx(m.allow, HSL_SGCORE_MAX_ALLOW, p);
	rc = sg_done(rv);
	return rc;
}

int hsl_sgcore_whitelist_clear(const char *reason)
{
	int rv;

	SG_ENTER("whitelist_clear");

	if (!sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	rv = hsai_srcpolicy_allow_clear(reason);
	if (sg_shadow_ok(rv))
		memset(m.allow, 0, sizeof(m.allow));
	return sg_done(rv);
}

/* ---------------- 保护前缀（protect） ---------------- */

int hsl_sgcore_protect_add(const struct hsl_prefix4 *p, const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix sdk_p;
	int rv;

	SG_ENTER("protect_add");

	if (!sg_prefix_ok(p) || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_p, 0, sizeof(sdk_p));
	memcpy(sdk_p.addr, p->addr, 4);
	sdk_p.len = p->len;

	rv = hsai_srcpolicy_protect_add(&sdk_p, reason);
	if (sg_shadow_ok(rv)) {
		if (!sg_perm_upsert_pfx(m.protect, HSL_SGCORE_MAX_PROTECT,
					p, reason)) {
			m.last_errno = HSL_ERR_NOSPC;
			return HSL_ERR_NOSPC;
		}
	}
	return sg_done(rv);
}

int hsl_sgcore_protect_del(const struct hsl_prefix4 *p, const char *reason)
{
	struct vpp_sdk_srcpolicy_prefix sdk_p;
	int rv;

	SG_ENTER("protect_del");

	if (!sg_prefix_ok(p) || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_p, 0, sizeof(sdk_p));
	memcpy(sdk_p.addr, p->addr, 4);
	sdk_p.len = p->len;

	rv = hsai_srcpolicy_protect_del(&sdk_p, reason);
	if (rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT || rv == -ENOENT)
		sg_perm_remove_pfx(m.protect, HSL_SGCORE_MAX_PROTECT, p);
	return sg_done(rv);
}

/* ---------------- 黑名单（block） ---------------- */

int hsl_sgcore_blacklist_add(const struct hsl_ip4 *addr,
			     uint32_t expire_min, const char *reason)
{
	struct vpp_sdk_srcpolicy_ip4 sdk_a;
	int rv;

	SG_ENTER("blacklist_add expire=%u", expire_min);

	if (!addr || expire_min > HSL_SGCORE_EXPIRE_MIN_MAX ||
	    !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_a, 0, sizeof(sdk_a));
	memcpy(sdk_a.addr, addr->addr, 4);

	rv = hsai_srcpolicy_block_add(&sdk_a, expire_min, reason);
	if (sg_shadow_ok(rv)) {
		if (expire_min == 0) {
			if (!sg_perm_upsert_addr(m.block,
						 HSL_SGCORE_MAX_MANUAL_BLOCK,
						 addr, reason)) {
				m.last_errno = HSL_ERR_NOSPC;
				return HSL_ERR_NOSPC;
			}
		} else {
			/* 临时黑名单覆盖同地址永久手工项。 */
			sg_perm_remove_addr(m.block,
					    HSL_SGCORE_MAX_MANUAL_BLOCK,
					    addr);
		}
	}
	return sg_done(rv);
}

int hsl_sgcore_blacklist_del(const struct hsl_ip4 *addr,
			     const char *reason)
{
	struct vpp_sdk_srcpolicy_ip4 sdk_a;
	int rv;

	SG_ENTER("blacklist_del");

	if (!addr || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_a, 0, sizeof(sdk_a));
	memcpy(sdk_a.addr, addr->addr, 4);

	rv = hsai_srcpolicy_block_del(&sdk_a, reason);
	if (rv == 0 || rv == -ENODEV || rv == -ETIMEDOUT || rv == -ENOENT)
		sg_perm_remove_addr(m.block, HSL_SGCORE_MAX_MANUAL_BLOCK,
				    addr);
	return sg_done(rv);
}

int hsl_sgcore_blacklist_clear(enum hsl_sgcore_clear_scope scope,
			       const char *reason)
{
	enum vpp_sdk_srcpolicy_clear_scope sdk_scope;
	int rv;

	SG_ENTER("blacklist_clear scope=%d", (int)scope);

	if (!sg_reason_ok(reason))
		return HSL_ERR_INVAL;
	switch (scope) {
	case HSL_SGCORE_CLEAR_MANUAL:
		sdk_scope = VPP_SDK_SRCPOLICY_CLEAR_MANUAL;
		break;
	case HSL_SGCORE_CLEAR_AUTO:
		sdk_scope = VPP_SDK_SRCPOLICY_CLEAR_AUTO;
		break;
	case HSL_SGCORE_CLEAR_ALL:
		sdk_scope = VPP_SDK_SRCPOLICY_CLEAR_ALL;
		break;
	default:
		return HSL_ERR_INVAL;
	}

	rv = hsai_srcpolicy_block_clear(sdk_scope, reason);
	if (sg_shadow_ok(rv) &&
	    (scope == HSL_SGCORE_CLEAR_MANUAL || scope == HSL_SGCORE_CLEAR_ALL))
		memset(m.block, 0, sizeof(m.block));
	return sg_done(rv);
}

/* ---------------- dump 缓冲实现 ---------------- */

/* 前缀 dump 缓冲上下文。 */
struct sg_pfx_collect {
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	size_t cap;
	size_t n;
};

static void sg_collect_pfx(const struct vpp_sdk_srcpolicy_pfx_entry *e,
			   void *arg)
{
	struct sg_pfx_collect *c = arg;

	if (!e || !c || c->n >= c->cap)
		return;
	c->rows[c->n++] = *e;
}

/* blacklist dump 缓冲上下文。 */
struct sg_entry_collect {
	struct vpp_sdk_srcpolicy_entry *rows;
	size_t cap;
	size_t n;
};

static void sg_collect_entry(const struct vpp_sdk_srcpolicy_entry *e,
			     void *arg)
{
	struct sg_entry_collect *c = arg;

	if (!e || !c || c->n >= c->cap)
		return;
	c->rows[c->n++] = *e;
}

/* verdict dump 缓冲上下文。 */
struct sg_verdict_collect {
	struct vpp_sdk_srcpolicy_verdict_entry *rows;
	size_t cap;
	size_t n;
};

static void sg_collect_verdict(
	const struct vpp_sdk_srcpolicy_verdict_entry *e, void *arg)
{
	struct sg_verdict_collect *c = arg;

	if (!e || !c || c->n >= c->cap)
		return;
	c->rows[c->n++] = *e;
}

/*
 * 拉取全部 allow/protect 行（SDK 分页），转换后回调。
 * 缓冲在 SDK 锁释放后才交给调用方回调。
 */
static int sg_dump_pfx(bool is_allow, hsl_sgcore_prefix_cb cb, void *arg)
{
	struct sg_pfx_collect ctx;
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	uint32_t start = 0;
	uint32_t next = 0;
	int rv;
	size_t i;

	if (!cb)
		return HSL_ERR_INVAL;

	rows = calloc(HSL_SGCORE_MAX_ALLOW, sizeof(*rows));
	if (!rows)
		return HSL_ERR_NOMEM;
	ctx.rows = rows;
	ctx.cap = HSL_SGCORE_MAX_ALLOW;
	ctx.n = 0;

	do {
		next = 0;
		rv = is_allow ? hsai_srcpolicy_allow_dump(
					start, HSL_SGCORE_DUMP_PAGE_MAX,
					sg_collect_pfx, &ctx, &next)
			      : hsai_srcpolicy_protect_dump(
					start, HSL_SGCORE_DUMP_PAGE_MAX,
					sg_collect_pfx, &ctx, &next);
		if (rv != 0) {
			free(rows);
			return sg_done(rv);
		}
		start = next;
	} while (next != 0 && ctx.n < ctx.cap);

	if (next != 0)
		SG_LOG("dump pfx: truncated at %zu rows", ctx.n);

	for (i = 0; i < ctx.n; i++) {
		struct hsl_sgcore_prefix_entry out;

		memset(&out, 0, sizeof(out));
		memcpy(out.prefix.addr, rows[i].prefix.addr, 4);
		out.prefix.len = rows[i].prefix.len;
		out.permanent = rows[i].permanent;
		out.remaining_s = rows[i].remaining_s;
		out.hits = rows[i].hits;
		snprintf(out.reason, sizeof(out.reason), "%s",
			 rows[i].reason);
		cb(&out, arg);
	}

	free(rows);
	return HSL_OK;
}

int hsl_sgcore_whitelist_dump(hsl_sgcore_prefix_cb cb, void *arg)
{
	SG_ENTER("whitelist_dump");
	return sg_dump_pfx(true, cb, arg);
}

int hsl_sgcore_protect_dump(hsl_sgcore_prefix_cb cb, void *arg)
{
	SG_ENTER("protect_dump");
	return sg_dump_pfx(false, cb, arg);
}

/*
 * 期望状态 dump（不访问 SDK）：输出永久 allow/protect 条目，
 * 供 zebra 生成 show firewall running-config。
 */
static int sg_expected_dump_pfx(const struct sg_perm_entry *tbl, size_t cap,
				hsl_sgcore_prefix_cb cb, void *arg)
{
	size_t i;

	if (!cb)
		return HSL_ERR_INVAL;
	for (i = 0; i < cap; i++) {
		struct hsl_sgcore_prefix_entry out;

		if (!tbl[i].used)
			continue;
		memset(&out, 0, sizeof(out));
		out.prefix = tbl[i].prefix;
		out.permanent = true;
		out.remaining_s = 0;
		out.hits = 0;
		snprintf(out.reason, sizeof(out.reason), "%s", tbl[i].reason);
		cb(&out, arg);
	}
	return HSL_OK;
}

int hsl_sgcore_whitelist_expected_dump(hsl_sgcore_prefix_cb cb, void *arg)
{
	SG_ENTER("whitelist_expected_dump");
	return sg_expected_dump_pfx(m.allow, HSL_SGCORE_MAX_ALLOW, cb, arg);
}

int hsl_sgcore_protect_expected_dump(hsl_sgcore_prefix_cb cb, void *arg)
{
	SG_ENTER("protect_expected_dump");
	return sg_expected_dump_pfx(m.protect, HSL_SGCORE_MAX_PROTECT, cb,
				    arg);
}

/* 拉取全部黑名单行（SDK 分页），缓冲后回调。 */
int hsl_sgcore_blacklist_dump(hsl_sgcore_entry_cb cb, void *arg)
{
	struct sg_entry_collect ctx;
	struct vpp_sdk_srcpolicy_entry *rows;
	uint32_t start = 0;
	uint32_t next = 0;
	int rv;
	size_t i;

	SG_ENTER("blacklist_dump");
	if (!cb)
		return HSL_ERR_INVAL;

	rows = calloc(HSL_SGCORE_MAX_MANUAL_BLOCK, sizeof(*rows));
	if (!rows)
		return HSL_ERR_NOMEM;
	ctx.rows = rows;
	ctx.cap = HSL_SGCORE_MAX_MANUAL_BLOCK;
	ctx.n = 0;

	do {
		next = 0;
		rv = hsai_srcpolicy_block_dump(start,
					       HSL_SGCORE_DUMP_PAGE_MAX,
					       sg_collect_entry, &ctx, &next);
		if (rv != 0) {
			free(rows);
			return sg_done(rv);
		}
		start = next;
	} while (next != 0 && ctx.n < ctx.cap);

	if (next != 0)
		SG_LOG("dump block: truncated at %zu rows", ctx.n);

	for (i = 0; i < ctx.n; i++) {
		struct hsl_sgcore_entry out;

		memset(&out, 0, sizeof(out));
		memcpy(out.addr.addr, rows[i].addr.addr, 4);
		out.permanent = rows[i].permanent;
		out.remaining_s = rows[i].remaining_s;
		out.origin = (rows[i].origin == VPP_SDK_SRCPOLICY_ORIGIN_AUTO)
				     ? HSL_SGCORE_ORIGIN_AUTO
				     : HSL_SGCORE_ORIGIN_MANUAL;
		switch (rows[i].owner) {
		case VPP_SDK_SRCPOLICY_OWNER_SCANGUARD:
			out.owner = HSL_SGCORE_OWNER_SCANGUARD;
			break;
		case VPP_SDK_SRCPOLICY_OWNER_DDOSGUARD:
			out.owner = HSL_SGCORE_OWNER_DDOSGUARD;
			break;
		default:
			out.owner = HSL_SGCORE_OWNER_MANUAL;
			break;
		}
		out.attack = rows[i].attack;
		out.reason_count = rows[i].reason_count;
		out.hits = rows[i].hits;
		snprintf(out.reason, sizeof(out.reason), "%s",
			 rows[i].reason);
		cb(&out, arg);
	}

	free(rows);
	return HSL_OK;
}

/* 期望状态黑名单 dump（仅永久手工条目，供 running-config）。 */
int hsl_sgcore_blacklist_expected_dump(hsl_sgcore_entry_cb cb, void *arg)
{
	size_t i;

	SG_ENTER("blacklist_expected_dump");
	if (!cb)
		return HSL_ERR_INVAL;
	for (i = 0; i < HSL_SGCORE_MAX_MANUAL_BLOCK; i++) {
		struct hsl_sgcore_entry out;

		if (!m.block[i].used)
			continue;
		memset(&out, 0, sizeof(out));
		out.addr = m.block[i].addr;
		out.permanent = true;
		out.remaining_s = 0;
		out.origin = HSL_SGCORE_ORIGIN_MANUAL;
		out.owner = HSL_SGCORE_OWNER_MANUAL;
		out.attack = -1;
		out.reason_count = 1;
		out.hits = 0;
		snprintf(out.reason, sizeof(out.reason), "%s",
			 m.block[i].reason);
		cb(&out, arg);
	}
	return HSL_OK;
}

/* ---------------- 裁决上限 ---------------- */

/*
 * 修改裁决上限：SDK global_set 是全量替换，必须保留缓存的
 * audit_retain / verdict_hyst_pct。缓存未知时先 global_get 回读。
 */
int hsl_sgcore_verdict_cap_set(uint32_t cap, const char *reason)
{
	struct vpp_sdk_srcpolicy_global g;
	int rv;

	SG_ENTER("verdict_cap_set cap=%u", cap);

	if (cap < HSL_SGCORE_VERDICT_CAP_MIN ||
	    cap > HSL_SGCORE_VERDICT_CAP_MAX || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	if (!m.g_known) {
		struct vpp_sdk_srcpolicy_global cur;

		memset(&cur, 0, sizeof(cur));
		rv = hsai_srcpolicy_global_get(&cur);
		if (rv == 0) {
			m.g_audit_retain = cur.audit_retain;
			m.g_hyst_pct = cur.verdict_hyst_pct;
			m.g_known = true;
		} else if (rv == -ENODEV || rv == -ETIMEDOUT) {
			m.g_audit_retain =
				HSL_SGCORE_AUDIT_RETAIN_DEFAULT;
			m.g_hyst_pct = HSL_SGCORE_HYST_DEFAULT;
			m.pending = true;
		} else {
			return sg_done(rv);
		}
	}

	memset(&g, 0, sizeof(g));
	g.verdict_drop_cap = cap;
	g.audit_retain = m.g_audit_retain;
	g.verdict_hyst_pct = m.g_hyst_pct;

	rv = hsai_srcpolicy_global_set(&g, reason);
	if (sg_shadow_ok(rv)) {
		m.g_verdict_cap = cap;
		m.g_known = true;
	}
	return sg_done(rv);
}

int hsl_sgcore_verdict_cap_get(uint32_t *cap)
{
	if (!cap)
		return HSL_ERR_INVAL;
	*cap = m.g_verdict_cap;
	return HSL_OK;
}

int hsl_sgcore_verdict_usage_get(struct hsl_sgcore_verdict_usage *out)
{
	struct vpp_sdk_srcpolicy_verdict_usage u;
	int rv;

	SG_ENTER("verdict_usage_get");
	if (!out)
		return HSL_ERR_INVAL;

	memset(&u, 0, sizeof(u));
	rv = hsai_srcpolicy_verdict_usage_get(&u);
	if (rv == 0) {
		memset(out, 0, sizeof(*out));
		out->live = u.live;
		out->cap = u.cap;
		out->full = u.full;
		out->recover_at = u.recover_at;
		out->hyst_pct = u.hyst_pct;
		out->rejected = u.rejected;
	}
	return sg_done(rv);
}

/* 判断一条 SDK verdict 是否匹配 HSL 过滤条件。 */
static bool sg_verdict_match(const struct hsl_sgcore_verdict_filter *f,
			     const struct vpp_sdk_srcpolicy_verdict_entry *e)
{
	bool src_any;

	if (!f || f->all)
		return true;
	if (f->sw_if_index != HSL_SGCORE_IF_ANY &&
	    f->sw_if_index != e->sw_if_index)
		return false;
	if (f->attack >= 0 && f->attack != e->attack)
		return false;
	if (f->has_src) {
		/* SDK 语义：src 为 0.0.0.0 视为任意源（手册 L-S4）。 */
		src_any = (f->src.addr[0] == 0 && f->src.addr[1] == 0 &&
			   f->src.addr[2] == 0 && f->src.addr[3] == 0);
		if (!src_any &&
		    memcmp(f->src.addr, e->src.addr, 4) != 0)
			return false;
	}
	return true;
}

/* 拉取全部 verdict 行（SDK 分页），按过滤条件转换后回调。 */
int hsl_sgcore_verdict_dump(hsl_sgcore_verdict_cb cb, void *arg,
			    const struct hsl_sgcore_verdict_filter *filter)
{
	struct sg_verdict_collect ctx;
	struct vpp_sdk_srcpolicy_verdict_entry *rows;
	uint32_t start = 0;
	uint32_t next = 0;
	int rv;
	size_t i;

	SG_ENTER("verdict_dump");
	if (!cb)
		return HSL_ERR_INVAL;

	rows = calloc(HSL_SGCORE_VERDICT_DUMP_MAX, sizeof(*rows));
	if (!rows)
		return HSL_ERR_NOMEM;
	ctx.rows = rows;
	ctx.cap = HSL_SGCORE_VERDICT_DUMP_MAX;
	ctx.n = 0;

	do {
		next = 0;
		rv = hsai_srcpolicy_verdict_dump(start,
						 HSL_SGCORE_DUMP_PAGE_MAX,
						 sg_collect_verdict, &ctx,
						 &next);
		if (rv != 0) {
			free(rows);
			return sg_done(rv);
		}
		start = next;
	} while (next != 0 && ctx.n < ctx.cap);

	if (next != 0)
		SG_LOG("dump verdict: truncated at %zu rows", ctx.n);

	for (i = 0; i < ctx.n; i++) {
		struct hsl_sgcore_verdict_entry out;

		if (!sg_verdict_match(filter, &rows[i]))
			continue;
		memset(&out, 0, sizeof(out));
		out.sw_if_index = rows[i].sw_if_index;
		out.attack = rows[i].attack;
		memcpy(out.src.addr, rows[i].src.addr, 4);
		memcpy(out.dst.addr, rows[i].dst.addr, 4);
		out.since_ms = rows[i].since_ms;
		out.hits = rows[i].hits;
		cb(&out, arg);
	}

	free(rows);
	return HSL_OK;
}

int hsl_sgcore_verdict_clear(const struct hsl_sgcore_verdict_filter *f,
			     const char *reason)
{
	struct vpp_sdk_srcpolicy_verdict_filter sdk_f;
	int rv;

	SG_ENTER("verdict_clear all=%d", (f && f->all) ? 1 : 0);

	if (!f || !sg_reason_ok(reason))
		return HSL_ERR_INVAL;

	memset(&sdk_f, 0, sizeof(sdk_f));
	sdk_f.all = f->all;
	sdk_f.sw_if_index = f->sw_if_index;
	sdk_f.attack = f->attack;
	sdk_f.has_src = f->has_src;
	memcpy(sdk_f.src.addr, f->src.addr, 4);

	rv = hsai_srcpolicy_verdict_clear(&sdk_f, reason);
	return sg_done(rv);
}

/* ---------------- 统计与同步状态 ---------------- */

int hsl_sgcore_stats_get(struct hsl_sgcore_stats *out)
{
	struct vpp_sdk_srcpolicy_stats s;
	int rv;

	SG_ENTER("stats_get");
	if (!out)
		return HSL_ERR_INVAL;

	memset(&s, 0, sizeof(s));
	rv = hsai_srcpolicy_stats_get(&s);
	if (rv == 0) {
		memset(out, 0, sizeof(*out));
		out->allow_hits = s.allow_hits;
		out->block_hits = s.block_hits;
		out->block_denied = s.block_denied;
		out->urpf_denied = s.urpf_denied;
		out->gate_denied = s.gate_denied;
		out->policy_skip = s.policy_skip;
		out->table_full = s.table_full;
		out->verdict_drop_rejected = s.verdict_drop_rejected;
	}
	return sg_done(rv);
}

int hsl_sgcore_sync_status_get(struct hsl_sgcore_sync_status *out)
{
	struct vpp_sdk_srcpolicy_sync_status s;
	int rv;

	SG_ENTER("sync_status_get");
	if (!out)
		return HSL_ERR_INVAL;

	memset(&s, 0, sizeof(s));
	rv = hsai_srcpolicy_sync_status_get(&s);
	if (rv == 0) {
		memset(out, 0, sizeof(*out));
		out->proc_stalled = s.proc_stalled;
		out->last_tick_age_ms = s.last_tick_age_ms;
		out->urpf_ok_age_ms = s.urpf_ok_age_ms;
		out->req_dropped = s.req_dropped;
		out->pending = s.pending || m.pending;
		return HSL_OK;
	}
	if (rv == -ENODEV) {
		memset(out, 0, sizeof(*out));
		out->pending = m.pending;
	}
	return sg_done(rv);
}

/* ---------------- HSL 内部协同接口 ---------------- */

void hsl_sgcore_note_block_in_use(uint32_t count)
{
	m.block_in_use = count;
	SG_LOG("note_block_in_use count=%u", count);
}

uint32_t hsl_sgcore_block_in_use_count(void)
{
	return m.block_in_use;
}

bool hsl_sgcore_auto_block_allowed(void)
{
	return m.inited && m.bp.auto_block;
}

/*
 * 查询 sgcore 插件是否可用（供 scanguard V-6 预检）。
 * 首次调用或对账后重新通过 HSAI caps_get 刷新并缓存；
 * 调用失败返回 false 且不缓存（下次可重试）。
 */
bool hsl_sgcore_sgcore_is_available(void)
{
	struct vpp_sdk_srcpolicy_caps caps;
	int rv;

	if (!m.inited)
		return false;
	if (m.sgcore_avail_known)
		return m.sgcore_avail;

	memset(&caps, 0, sizeof(caps));
	rv = hsai_srcpolicy_caps_get(&caps);
	if (rv == 0) {
		m.sgcore_avail_known = true;
		m.sgcore_avail = caps.sgcore_available;
		SG_LOG("caps refreshed version=%u sgcore_available=%d",
		       caps.version, caps.sgcore_available ? 1 : 0);
		return m.sgcore_avail;
	}
	SG_LOG("caps_get failed rv=%d", rv);
	return false;
}
