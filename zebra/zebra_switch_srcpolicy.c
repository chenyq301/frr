// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_srcpolicy.c - src-policy 模块 zebra 数据层实现
 *
 * 职责见头文件。核心约束：
 *   - CLI 输入只接受 IPv4 主机 A.B.C.D（白名单/黑名单均不支持前缀）；
 *   - reason 可选：NULL/空 => 内部统一记 "-"（SDK 写接口要求非空）；
 *     提供时校验字符集 [A-Za-z0-9_.:/-]、长度 1..63；
 *   - 删除/清空/清除命令不带 reason，本层向 HAL 传 "-"；
 *   - 本层不保存配置，show 走 HAL 实时 dump，running-config 走
 *     HAL 期望状态 dump（HSL 中保存永久手工条目）。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, ...)，由
 *       "debug zebra hal src-policy" 控制。
 */
#include <zebra.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "log.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_hal_srcpolicy.h"
#include "zebra/zebra_switch_srcpolicy.h"

#define SP_DBG(fmt, ...)                                                      \
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, fmt, ##__VA_ARGS__)

/* ---------------- 基础工具 ---------------- */

/* 解析 IPv4 主机地址（点分十进制）为网络序 4 字节。 */
static int sp_parse_addr4(const char *addr_str, uint8_t out[4])
{
	struct in_addr a;

	if (!addr_str || !addr_str[0])
		return -EINVAL;
	if (inet_pton(AF_INET, addr_str, &a) != 1)
		return -EINVAL;
	memcpy(out, &a.s_addr, 4);
	return 0;
}

int zebra_srcpolicy_reason_check(const char *reason)
{
	size_t len;
	const unsigned char *p;

	if (!reason || !reason[0])
		return 0; /* 可选：未提供 */
	len = strlen(reason);
	if (len < 1 || len > ZEBRA_SRCPOLICY_REASON_MAX)
		return -EINVAL;
	for (p = (const unsigned char *)reason; *p; p++) {
		if (isalnum(*p))
			continue;
		if (*p == '_' || *p == '-' || *p == '.' || *p == '/' ||
		    *p == ':')
			continue;
		return -EINVAL;
	}
	return 0;
}

const char *zebra_srcpolicy_reason_display(const char *reason)
{
	if (!reason || !reason[0])
		return "-";
	return reason;
}

/* 校验并规范化 reason 到定长缓冲；未提供时写入 "-"。 */
static int sp_reason_prepare(const char *reason, char out[ZEBRA_SRCPOLICY_REASON_MAX + 1])
{
	int rv = zebra_srcpolicy_reason_check(reason);

	if (rv)
		return rv;
	if (!reason || !reason[0])
		snprintf(out, ZEBRA_SRCPOLICY_REASON_MAX + 1, "-");
	else
		snprintf(out, ZEBRA_SRCPOLICY_REASON_MAX + 1, "%s", reason);
	return 0;
}

const char *zebra_srcpolicy_origin_str(int origin)
{
	switch (origin) {
	case HSL_SGCORE_ORIGIN_MANUAL:
		return "manual";
	case HSL_SGCORE_ORIGIN_AUTO:
		return "auto";
	default:
		return "unknown";
	}
}

const char *zebra_srcpolicy_attack_str(int attack)
{
	switch (attack) {
	case -1:
		return "-";
	case 0:
		return "ip-sweep";
	case 1:
		return "port-scan";
	default:
		return "unknown";
	}
}

void zebra_srcpolicy_remaining_str(bool permanent, uint32_t remaining_s,
				   char *buf, size_t len)
{
	if (!buf || !len)
		return;
	if (permanent) {
		snprintf(buf, len, "forever");
		return;
	}
	if (remaining_s >= 60)
		snprintf(buf, len, "%u min", remaining_s / 60);
	else
		snprintf(buf, len, "%u s", remaining_s);
}

/* ---------------- 生命周期 ---------------- */

void zebra_srcpolicy_init(void)
{
	SP_DBG("src-policy zebra init");
	(void)zebra_hal_srcpolicy_init();
}

void zebra_srcpolicy_fini(void)
{
	SP_DBG("src-policy zebra fini");
	zebra_hal_srcpolicy_fini();
}

int zebra_srcpolicy_reconcile(void)
{
	int rc = zebra_hal_srcpolicy_reconcile();

	SP_DBG("src-policy reconcile rc=%d", rc);
	return rc;
}

/* ---------------- 行数据转换 ---------------- */

static void sp_fill_black_row(const struct hsl_sgcore_entry *e,
			      struct zebra_srcpolicy_blacklist_row *row)
{
	memset(row, 0, sizeof(*row));
	if (!inet_ntop(AF_INET, e->addr.addr, row->addr, sizeof(row->addr)))
		snprintf(row->addr, sizeof(row->addr), "0.0.0.0");
	row->origin = (int)e->origin;
	row->owner = (int)e->owner;
	row->attack = e->attack;
	row->permanent = e->permanent;
	row->remaining_s = e->remaining_s;
	row->reason_count = e->reason_count;
	row->hits = e->hits;
	snprintf(row->reason, sizeof(row->reason), "%s",
		 zebra_srcpolicy_reason_display(e->reason));
}

static void sp_fill_whitelist_row(const struct hsl_sgcore_prefix_entry *e,
				  struct zebra_srcpolicy_whitelist_row *row)
{
	memset(row, 0, sizeof(*row));
	if (!inet_ntop(AF_INET, e->prefix.addr, row->addr, sizeof(row->addr)))
		snprintf(row->addr, sizeof(row->addr), "0.0.0.0");
	row->prefix_len = e->prefix.len;
	row->permanent = e->permanent;
	row->remaining_s = e->remaining_s;
	row->hits = e->hits;
	snprintf(row->reason, sizeof(row->reason), "%s",
		 zebra_srcpolicy_reason_display(e->reason));
}

/* ---------------- 黑名单写操作 ---------------- */

int zebra_srcpolicy_blacklist_add(const char *addr_str, uint32_t expire_min,
				  const char *reason)
{
	struct hsl_ip4 addr;
	char rbuf[ZEBRA_SRCPOLICY_REASON_MAX + 1];
	int rc;

	if (sp_parse_addr4(addr_str, addr.addr) != 0)
		return -EINVAL;
	if (expire_min > ZEBRA_SRCPOLICY_EXPIRE_MIN_MAX)
		return -EINVAL;
	if (sp_reason_prepare(reason, rbuf) != 0)
		return -EINVAL;

	rc = zebra_hal_srcpolicy_blacklist_add(&addr, expire_min, rbuf);
	SP_DBG("blacklist add addr=%s expire=%u reason=%s rc=%d", addr_str,
	       expire_min, rbuf, rc);
	return rc;
}

int zebra_srcpolicy_blacklist_del(const char *addr_str)
{
	struct hsl_ip4 addr;
	int rc;

	if (sp_parse_addr4(addr_str, addr.addr) != 0)
		return -EINVAL;
	rc = zebra_hal_srcpolicy_blacklist_del(&addr, "-");
	SP_DBG("blacklist del addr=%s rc=%d", addr_str, rc);
	return rc;
}

int zebra_srcpolicy_blacklist_clear_auto(void)
{
	return zebra_hal_srcpolicy_blacklist_clear(HSL_SGCORE_CLEAR_AUTO,
						   "-");
}

int zebra_srcpolicy_blacklist_clear_manual(void)
{
	return zebra_hal_srcpolicy_blacklist_clear(HSL_SGCORE_CLEAR_MANUAL,
						   "-");
}

int zebra_srcpolicy_blacklist_clear_all(void)
{
	return zebra_hal_srcpolicy_blacklist_clear(HSL_SGCORE_CLEAR_ALL,
						   "-");
}

/* ---------------- 白名单写操作 ---------------- */

int zebra_srcpolicy_whitelist_add(const char *addr_str, uint32_t expire_min,
				  const char *reason)
{
	struct hsl_prefix4 prefix;
	char rbuf[ZEBRA_SRCPOLICY_REASON_MAX + 1];
	int rc;

	memset(&prefix, 0, sizeof(prefix));
	if (sp_parse_addr4(addr_str, prefix.addr) != 0)
		return -EINVAL;
	prefix.len = 32;
	if (expire_min > ZEBRA_SRCPOLICY_EXPIRE_MIN_MAX)
		return -EINVAL;
	if (sp_reason_prepare(reason, rbuf) != 0)
		return -EINVAL;

	rc = zebra_hal_srcpolicy_whitelist_add(&prefix, expire_min, rbuf);
	SP_DBG("whitelist add addr=%s expire=%u reason=%s rc=%d", addr_str,
	       expire_min, rbuf, rc);
	return rc;
}

int zebra_srcpolicy_whitelist_del(const char *addr_str)
{
	struct hsl_prefix4 prefix;
	int rc;

	memset(&prefix, 0, sizeof(prefix));
	if (sp_parse_addr4(addr_str, prefix.addr) != 0)
		return -EINVAL;
	prefix.len = 32;
	rc = zebra_hal_srcpolicy_whitelist_del(&prefix, "-");
	SP_DBG("whitelist del addr=%s rc=%d", addr_str, rc);
	return rc;
}

int zebra_srcpolicy_whitelist_clear(void)
{
	return zebra_hal_srcpolicy_whitelist_clear("-");
}

/* ---------------- 遍历：实时 dump ---------------- */

struct sp_black_walk_ctx {
	zebra_srcpolicy_blacklist_row_cb cb;
	void *arg;
	bool has_filter;
	uint8_t filter[4];
};

static void sp_black_walk_cb(const struct hsl_sgcore_entry *e, void *arg)
{
	struct sp_black_walk_ctx *ctx = arg;
	struct zebra_srcpolicy_blacklist_row row;

	if (!ctx || !ctx->cb || !e)
		return;
	if (ctx->has_filter && memcmp(e->addr.addr, ctx->filter, 4) != 0)
		return;
	sp_fill_black_row(e, &row);
	ctx->cb(&row, ctx->arg);
}

int zebra_srcpolicy_blacklist_walk(zebra_srcpolicy_blacklist_row_cb cb,
				   void *arg, const char *filter_addr)
{
	struct sp_black_walk_ctx ctx;
	int rc;

	if (!cb)
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	if (filter_addr && filter_addr[0]) {
		if (sp_parse_addr4(filter_addr, ctx.filter) != 0)
			return -EINVAL;
		ctx.has_filter = true;
	}
	rc = zebra_hal_srcpolicy_blacklist_dump(sp_black_walk_cb, &ctx);
	return rc;
}

struct sp_white_walk_ctx {
	zebra_srcpolicy_whitelist_row_cb cb;
	void *arg;
	bool has_filter;
	uint8_t filter[4];
};

static void sp_white_walk_cb(const struct hsl_sgcore_prefix_entry *e,
			     void *arg)
{
	struct sp_white_walk_ctx *ctx = arg;
	struct zebra_srcpolicy_whitelist_row row;

	if (!ctx || !ctx->cb || !e)
		return;
	/*
	 * CLI 只创建 /32 主机条目；过滤按精确主机匹配（仅 /32 且地址相同）。
	 * 兼容显示非 /32 前缀条目的场景，但不参与主机过滤匹配。
	 */
	if (ctx->has_filter &&
	    (e->prefix.len != 32 ||
	     memcmp(e->prefix.addr, ctx->filter, 4) != 0))
		return;
	sp_fill_whitelist_row(e, &row);
	ctx->cb(&row, ctx->arg);
}

int zebra_srcpolicy_whitelist_walk(zebra_srcpolicy_whitelist_row_cb cb,
				   void *arg, const char *filter_addr)
{
	struct sp_white_walk_ctx ctx;
	int rc;

	if (!cb)
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	if (filter_addr && filter_addr[0]) {
		if (sp_parse_addr4(filter_addr, ctx.filter) != 0)
			return -EINVAL;
		ctx.has_filter = true;
	}
	rc = zebra_hal_srcpolicy_whitelist_dump(sp_white_walk_cb, &ctx);
	return rc;
}

/* ---------------- 遍历：期望状态（running-config） ---------------- */

int zebra_srcpolicy_blacklist_perm_walk(zebra_srcpolicy_blacklist_row_cb cb,
					void *arg)
{
	struct sp_black_walk_ctx ctx;

	if (!cb)
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	return zebra_hal_srcpolicy_blacklist_expected_dump(sp_black_walk_cb,
							   &ctx);
}

int zebra_srcpolicy_whitelist_perm_walk(zebra_srcpolicy_whitelist_row_cb cb,
					void *arg)
{
	struct sp_white_walk_ctx ctx;

	if (!cb)
		return -EINVAL;
	memset(&ctx, 0, sizeof(ctx));
	ctx.cb = cb;
	ctx.arg = arg;
	return zebra_hal_srcpolicy_whitelist_expected_dump(sp_white_walk_cb,
							    &ctx);
}
