// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_scanguard.h - scanguard 模块 zebra 数据层（CLI 适配）
 *
 * 分层：
 *   zebra_switch_scanguard_cli.c（CLI 命令/展示/running-config）
 *     -> zebra_scanguard_*（本文件：参数校验/行转换/laguard 候选配置同步）
 *       -> zebra_hal_scanguard_*（HAL：HSL 调用封装 + 错误码映射）
 *         -> hsl_fwzone_* / hsl_scanguard_* / hsl_sgcore_*
 *
 * 说明：
 *   - scanguard 与 laguard 共用 firewall profile/zone 容器；profile/zone 的
 *     创建/删除/成员/绑定由 laguard NB 候选配置驱动，本层在 laguard 重建后
 *     通过 zebra_scanguard_sync_from_laguard() 增量同步到 scanguard HSL fwzone；
 *   - 本层不包含 HSL/HSAI/SDK 头，只含 HAL 头；
 *   - 本层不保存业务状态（权威期望状态在 HSL）。
 */
#ifndef ZEBRA_SWITCH_SCANGUARD_H
#define ZEBRA_SWITCH_SCANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;
struct vty;

#define ZEBRA_SCANGUARD_ATTACK_MAX 2
#define ZEBRA_SCANGUARD_IFNAME_MAX 63
#define ZEBRA_SCANGUARD_AUDIT_MAX 4096

/* 检测类（与 HSL/SDK 数值一致）。 */
enum zebra_scanguard_attack {
	ZEBRA_SCANGUARD_IP_SWEEP = 0,
	ZEBRA_SCANGUARD_PORT_SCAN = 1,
};

/* 动作位（仅 alert/drop/block；无 copy-count）。 */
#define ZEBRA_SCANGUARD_ACT_ALERT 0x01
#define ZEBRA_SCANGUARD_ACT_DROP 0x02
#define ZEBRA_SCANGUARD_ACT_BLOCK 0x04

/* 固定参数（CLI v3.5：窗口 1s、告警限速 1/s、裁决上限 16384）。 */
#define ZEBRA_SCANGUARD_WINDOW_MS_FIXED 1000
#define ZEBRA_SCANGUARD_ALERT_RATE_FIXED 1
#define ZEBRA_SCANGUARD_VERDICT_CAP 16384
#define ZEBRA_SCANGUARD_MAX_RATE_DEFAULT 4000
#define ZEBRA_SCANGUARD_BLOCK_TIME_DEFAULT 20

/* profile 单类检测配置（show profile / running-config 用）。 */
struct zebra_scanguard_attack_cfg {
	bool enabled;
	uint8_t actions;
	uint32_t max_rate;
	uint32_t block_time_min;
};

/* zone 行（含成员接口；show zone/zone_get 用）。 */
struct zebra_scanguard_zone_row {
	char name[32];
	uint16_t priority;
	char profile[32];
	uint16_t if_count;
	char interfaces[64][64];
};

/* show status 行（配置 + effective）。 */
struct zebra_scanguard_status_row {
	char ifname[ZEBRA_SCANGUARD_IFNAME_MAX + 1];
	int attack;
	bool enabled;
	uint8_t actions;
	uint32_t max_rate;
	uint32_t block_time_min;
	uint8_t effective_actions;
	bool block_suspended;
	int suspend_reason;
	uint64_t degraded_since_ms;
	uint64_t last_trigger_ms;
};

/* show statistics 行。 */
struct zebra_scanguard_stats_row {
	char ifname[ZEBRA_SCANGUARD_IFNAME_MAX + 1];
	int attack;
	uint64_t triggered;
	uint64_t matched;
	uint64_t dropped;
	uint64_t alerted;
	uint64_t alert_dropped;
	uint64_t block_requested;
	uint64_t block_denied;
	uint64_t verdict_drop_rejected;
	uint64_t table_full;
	uint64_t skipped_allow;
	uint64_t skipped_detected;
};

/* show zone 每接口状态行。 */
struct zebra_scanguard_if_state {
	char ifname[ZEBRA_SCANGUARD_IFNAME_MAX + 1];
	bool configured;
	bool realized;
	uint64_t realized_ms;
	bool pending;
	int last_errno;
};

/* show verdict 用量与行。 */
struct zebra_scanguard_verdict_usage {
	uint32_t live;
	uint32_t cap;
	bool full;
	uint32_t recover_at;
	uint32_t hyst_pct;
	uint64_t rejected;
};

struct zebra_scanguard_verdict_row {
	char src[INET_ADDRSTRLEN];
	char dst[INET_ADDRSTRLEN];
	int attack;
	uint32_t sw_if_index;
	uint64_t since_ms;
	uint64_t hits;
	char action[16];
	char reason[32];
};

/* show audit 行。 */
struct zebra_scanguard_audit_row {
	int op; /* 1 attack_set / 2 if_clear / 3 global_set */
	uint64_t ts_ms;
	char ifname[ZEBRA_SCANGUARD_IFNAME_MAX + 1];
	int attack;
	char reason[64];
};

/* show block 行。 */
struct zebra_scanguard_block_row {
	bool auto_block;
	bool urpf_strict;
	uint32_t gate_mask;
};

/* 隐藏命令 show firewall sync status 行。 */
struct zebra_scanguard_sync_status {
	bool proc_stalled;
	uint64_t last_tick_age_ms;
	uint64_t urpf_ok_age_ms;
	uint64_t req_dropped;
	bool pending;
	uint64_t urpf_denied;
	uint64_t gate_denied;
	uint64_t policy_skip;
	uint64_t table_full;
	uint64_t verdict_drop_rejected;
	uint64_t block_denied;
};

typedef void (*zebra_scanguard_status_cb)(
	const struct zebra_scanguard_status_row *row, void *arg);
typedef void (*zebra_scanguard_stats_cb)(
	const struct zebra_scanguard_stats_row *row, void *arg);
typedef void (*zebra_scanguard_verdict_cb)(
	const struct zebra_scanguard_verdict_row *row, void *arg);
typedef void (*zebra_scanguard_audit_cb)(
	const struct zebra_scanguard_audit_row *row, void *arg);

/* ---------------- 生命周期 ---------------- */
void zebra_scanguard_init(void);
void zebra_scanguard_fini(void);
int zebra_scanguard_reconcile(void);
bool zebra_scanguard_pending(void);

/* ---------------- profile 攻击配置 ---------------- */
int zebra_scanguard_attack_enable(const char *profile, int attack,
				  bool enable);
int zebra_scanguard_attack_set_max_rate(const char *profile, int attack,
					uint32_t max_rate);
int zebra_scanguard_attack_set_block_time(const char *profile, int attack,
					  uint32_t block_time_min);
int zebra_scanguard_attack_action_add(const char *profile, int attack,
				      uint8_t action);
int zebra_scanguard_attack_action_del(const char *profile, int attack,
				      uint8_t action);
int zebra_scanguard_attack_clear(const char *profile, int attack);
int zebra_scanguard_attack_get(const char *profile, int attack,
			       struct zebra_scanguard_attack_cfg *out);

/* ---------------- zone / 接口状态 ---------------- */
int zebra_scanguard_zone_get(const char *name,
			     struct zebra_scanguard_zone_row *out);
int zebra_scanguard_if_state_get(const char *ifname,
				 struct zebra_scanguard_if_state *out);

/* ---------------- BLOCK urpf-strict ---------------- */
int zebra_scanguard_block_urpf_strict_set(bool enable);
int zebra_scanguard_block_get(struct zebra_scanguard_block_row *out);

/* ---------------- show 查询遍历 ---------------- */
/* ifname 为 NULL 表示全部接口；attack 为 -1 表示两类。 */
int zebra_scanguard_status_walk(zebra_scanguard_status_cb cb, void *arg,
				const char *ifname, int attack);
int zebra_scanguard_stats_walk(zebra_scanguard_stats_cb cb, void *arg,
			       const char *ifname, int attack);
int zebra_scanguard_stats_get(const char *ifname, int attack,
			      struct zebra_scanguard_stats_row *out);
int zebra_scanguard_verdict_usage_get(
	struct zebra_scanguard_verdict_usage *out);
/* addr_filter 为 NULL/空表示全部；非空按源 IPv4 主机精确过滤。 */
int zebra_scanguard_verdict_walk(zebra_scanguard_verdict_cb cb, void *arg,
				 const char *addr_filter);
int zebra_scanguard_audit_walk(zebra_scanguard_audit_cb cb, void *arg);
int zebra_scanguard_sync_status_get(struct zebra_scanguard_sync_status *out);

/* ---------------- 工具 ---------------- */
const char *zebra_scanguard_attack_name(int attack);
int zebra_scanguard_attack_from_name(const char *name);
const char *zebra_scanguard_action_name(uint8_t action);
void zebra_scanguard_action_mask_str(uint8_t actions, char *buf, size_t len);
const char *zebra_scanguard_suspend_reason_str(int reason);

/* ---------------- 与 laguard 候选配置同步 ---------------- */
/* 由 laguard NB rebuild 调用：增量同步 profile/zone/成员/绑定到 scanguard fwzone。 */
int zebra_scanguard_sync_from_laguard(const struct lyd_node *root);

/* ---------------- CLI（zebra_switch_scanguard_cli.c） ---------------- */
void scanguard_cli_init(void);
/* 输出 profile 内部的 scanguard 配置行（由 laguard 配置写回调用）。 */
int scanguard_cli_profile_config_write(struct vty *vty, const char *profile);
/* 输出 scanguard 全局配置行（firewall block urpf-strict）。 */
int scanguard_cli_config_write(struct vty *vty);
/* 在共享 show firewall profile/zone 详情中追加 scanguard 信息。 */
void scanguard_cli_show_profile(struct vty *vty, const char *profile);
void scanguard_cli_show_zone(struct vty *vty, const char *zone);

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SWITCH_SCANGUARD_H */
