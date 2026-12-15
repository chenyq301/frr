// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_sgcore.h - sgcore（srcpolicy）源策略 HSL 对象/适配层。
 *
 * 分层与设计原则（v1.1）：
 *   - HSAI（hsai_srcpolicy）保留 SDK 全部能力；
 *   - HSL 只满足 FRR CLI（scanguard/08-CLI设计说明 v3.2）需求：
 *       BLOCK 许可/门槛、黑名单、白名单、保护前缀、裁决上限、
 *       裁决查询/清除、同步状态/统计、show/running-config 期望状态；
 *   - HSL 不暴露紧急停用、通用全局参数、caps_get、reconcile_full、
 *     protect_clear、告警/审计预留等非 CLI 能力；
 *   - HSL 不包含 vpp_sdk*.h / vapi*.h，只通过 hsai_srcpolicy_* 访问后端；
 *   - 期望状态只保存永久配置（供 running-config 与断线时 show）；
 *     临时条目与裁决不进入期望状态（与 SDK 影子语义一致）。
 */
#ifndef HSL_SGCORE_H
#define HSL_SGCORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsl_types.h"

/* 限值（与 SDK/手册一致）。 */
#define HSL_SGCORE_REASON_MAX		63
#define HSL_SGCORE_EXPIRE_MIN_MAX	1000
#define HSL_SGCORE_VERDICT_CAP_MIN	1
#define HSL_SGCORE_VERDICT_CAP_MAX	65536
#define HSL_SGCORE_VERDICT_CAP_DEFAULT	16384
#define HSL_SGCORE_AUDIT_RETAIN_DEFAULT	1000
#define HSL_SGCORE_HYST_DEFAULT		10
#define HSL_SGCORE_IF_ANY		0xFFFFFFFFu
#define HSL_SGCORE_DUMP_PAGE_MAX	256
#define HSL_SGCORE_VERDICT_DUMP_MAX	65536
#define HSL_SGCORE_MAX_ALLOW		4096
#define HSL_SGCORE_MAX_PROTECT		4096
#define HSL_SGCORE_MAX_MANUAL_BLOCK	8192

/* 条目来源/归属/清除范围（数值与 SDK 逐值一致）。 */
enum hsl_sgcore_origin {
	HSL_SGCORE_ORIGIN_MANUAL = 0,
	HSL_SGCORE_ORIGIN_AUTO = 1,
};
enum hsl_sgcore_owner {
	HSL_SGCORE_OWNER_MANUAL = 0,
	HSL_SGCORE_OWNER_SCANGUARD = 1,
	HSL_SGCORE_OWNER_DDOSGUARD = 2,
};
enum hsl_sgcore_clear_scope {
	HSL_SGCORE_CLEAR_MANUAL = 0,
	HSL_SGCORE_CLEAR_AUTO = 1,
	HSL_SGCORE_CLEAR_ALL = 2,
};

/* BLOCK 策略（show block / running-config）。 */
struct hsl_sgcore_block_policy {
	bool auto_block;
	uint32_t gate_mask;
};

/* 统计（只读快照，供 show firewall sync status 等展示）。 */
struct hsl_sgcore_stats {
	uint64_t allow_hits;
	uint64_t block_hits;
	uint64_t block_denied;
	uint64_t urpf_denied;
	uint64_t gate_denied;
	uint64_t policy_skip;
	uint64_t table_full;
	uint64_t verdict_drop_rejected;
};

/* 同步状态（show firewall sync status）。 */
struct hsl_sgcore_sync_status {
	bool proc_stalled;
	uint64_t last_tick_age_ms;
	uint64_t urpf_ok_age_ms;
	uint64_t req_dropped;
	bool pending;
};

/* allow/protect dump 行。 */
struct hsl_sgcore_prefix_entry {
	struct hsl_prefix4 prefix;
	bool permanent;
	uint32_t remaining_s;
	uint64_t hits;
	char reason[HSL_SGCORE_REASON_MAX + 1];
};

/* blacklist dump 行。 */
struct hsl_sgcore_entry {
	struct hsl_ip4 addr;
	bool permanent;
	uint32_t remaining_s;
	enum hsl_sgcore_origin origin;
	enum hsl_sgcore_owner owner;
	int attack;
	uint32_t reason_count;
	uint64_t hits;
	char reason[HSL_SGCORE_REASON_MAX + 1];
};

/* verdict dump 行。 */
struct hsl_sgcore_verdict_entry {
	uint32_t sw_if_index;
	int attack;
	struct hsl_ip4 src;
	struct hsl_ip4 dst;
	uint64_t since_ms;
	uint64_t hits;
};

/* verdict 用量。 */
struct hsl_sgcore_verdict_usage {
	uint32_t live;
	uint32_t cap;
	bool full;
	uint32_t recover_at;
	uint32_t hyst_pct;
	uint64_t rejected;
};

/* verdict 查询/清除过滤条件（语义同 SDK；all=true 才表示全部）。 */
struct hsl_sgcore_verdict_filter {
	bool all;
	uint32_t sw_if_index; /* HSL_SGCORE_IF_ANY 表示任意接口 */
	int attack;           /* -1 任意；0 ip-sweep；1 port-scan */
	bool has_src;
	struct hsl_ip4 src;
};

typedef void (*hsl_sgcore_prefix_cb)(const struct hsl_sgcore_prefix_entry *e,
				     void *arg);
typedef void (*hsl_sgcore_entry_cb)(const struct hsl_sgcore_entry *e,
				    void *arg);
typedef void (*hsl_sgcore_verdict_cb)(
	const struct hsl_sgcore_verdict_entry *e, void *arg);

/* ---------------- 生命周期与对账（支撑 CLI/同步恢复） ---------------- */
void hsl_sgcore_init(void);
void hsl_sgcore_fini(void);
int hsl_sgcore_reconcile(void);
bool hsl_sgcore_pending(void);

/* ---------------- BLOCK 策略 ---------------- */
int hsl_sgcore_block_enable(bool urpf_strict, const char *reason);
int hsl_sgcore_block_disable(const char *reason);
int hsl_sgcore_block_get(struct hsl_sgcore_block_policy *out);
/*
 * CLI v3.5：firewall block urpf-strict enable|disable。
 * auto_block 固定开启（true），仅切换 gate_mask：
 *   urpf_strict=true  -> URPF_STRICT (0x02)
 *   urpf_strict=false -> NONE        (0x00)（默认 disable）
 */
int hsl_sgcore_block_urpf_strict_set(bool urpf_strict, const char *reason);
int hsl_sgcore_block_urpf_strict_get(bool *urpf_strict);
const char *hsl_sgcore_gate_name(uint32_t gate_mask, char *buf, size_t len);

/* ---------------- 白名单 ---------------- */
int hsl_sgcore_whitelist_add(const struct hsl_prefix4 *p,
			     uint32_t expire_min, const char *reason);
int hsl_sgcore_whitelist_del(const struct hsl_prefix4 *p,
			     const char *reason);
int hsl_sgcore_whitelist_clear(const char *reason);
int hsl_sgcore_whitelist_dump(hsl_sgcore_prefix_cb cb, void *arg);
int hsl_sgcore_whitelist_expected_dump(hsl_sgcore_prefix_cb cb, void *arg);

/* ---------------- 保护前缀 ---------------- */
int hsl_sgcore_protect_add(const struct hsl_prefix4 *p, const char *reason);
int hsl_sgcore_protect_del(const struct hsl_prefix4 *p, const char *reason);
int hsl_sgcore_protect_dump(hsl_sgcore_prefix_cb cb, void *arg);
int hsl_sgcore_protect_expected_dump(hsl_sgcore_prefix_cb cb, void *arg);

/* ---------------- 黑名单 ---------------- */
int hsl_sgcore_blacklist_add(const struct hsl_ip4 *addr,
			     uint32_t expire_min, const char *reason);
int hsl_sgcore_blacklist_del(const struct hsl_ip4 *addr,
			     const char *reason);
int hsl_sgcore_blacklist_clear(enum hsl_sgcore_clear_scope scope,
			       const char *reason);
int hsl_sgcore_blacklist_dump(hsl_sgcore_entry_cb cb, void *arg);
int hsl_sgcore_blacklist_expected_dump(hsl_sgcore_entry_cb cb, void *arg);

/* ---------------- 裁决上限、查询与清除 ---------------- */
int hsl_sgcore_verdict_cap_set(uint32_t cap, const char *reason);
int hsl_sgcore_verdict_cap_get(uint32_t *cap);
int hsl_sgcore_verdict_usage_get(struct hsl_sgcore_verdict_usage *out);
int hsl_sgcore_verdict_dump(hsl_sgcore_verdict_cb cb, void *arg,
			    const struct hsl_sgcore_verdict_filter *filter);
int hsl_sgcore_verdict_clear(const struct hsl_sgcore_verdict_filter *f,
			     const char *reason);

/* ---------------- 统计与同步状态 ---------------- */
int hsl_sgcore_stats_get(struct hsl_sgcore_stats *out);
int hsl_sgcore_sync_status_get(struct hsl_sgcore_sync_status *out);

/* ---------------- HSL 内部协同接口（非 zebra CLI API） ---------------- */
void hsl_sgcore_note_block_in_use(uint32_t count);
uint32_t hsl_sgcore_block_in_use_count(void);
bool hsl_sgcore_auto_block_allowed(void);
bool hsl_sgcore_sgcore_is_available(void);

#endif /* HSL_SGCORE_H */
