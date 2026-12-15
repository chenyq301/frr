// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_scanguard.h - scanguard（扫描探测防护）HSL 对象/适配层。
 *
 * 分层与设计原则（v1.2，对应 CLI v3.5）：
 *   - HSAI（hsai_scanguard）完整镜像 SDK 全部 29 个函数；
 *   - HSL 只满足 FRR CLI 业务模型需求：
 *       profile 内 ip-sweep/port-scan 字段配置、展开差集、pending/realized、
 *       状态/统计/审计查询、reconcile；
 *   - CLI 业务裁剪：
 *       无 window 配置（固定 1s）；动作只有 alert/drop/block（无 copy-count）；
 *       无 alert-rate 配置（固定 1/s）；无 verdict 相关（归 srcpolicy）；
 *       无 import/caps_get/has_state/reset_shadow/告警订阅等非 CLI 能力；
 *   - HSL 不包含 vpp_sdk*.h / vapi*.h，只通过 hsai_scanguard_* 访问后端；
 *   - profile/zone/接口归属对象在共享 hsl_fwzone 中，本模块注册钩子接收变更；
 *   - 期望状态只保存 profile 攻击配置（供 running-config/profile show）；
 *     接口 applied/pending 表用于差集下发与 show zone 状态。
 */
#ifndef HSL_SCANGUARD_H
#define HSL_SCANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsl_types.h"
#include "hsl_fwzone.h"

/* 限值（与 SDK / CLI v3.5 一致）。 */
#define HSL_SG_IFNAME_MAX		63
#define HSL_SG_REASON_MAX		63
#define HSL_SG_ATTACK_MAX		2
#define HSL_SG_DUMP_PAGE_MAX		256
#define HSL_SG_DUMP_ROWS_MAX		4096
#define HSL_SG_MAX_IFS			512

#define HSL_SG_MAX_RATE_MIN		1
#define HSL_SG_MAX_RATE_MAX		10000
#define HSL_SG_MAX_RATE_DEFAULT		4000
/* 统计窗口固定 1 秒，CLI 不提供 window 配置。 */
#define HSL_SG_WINDOW_MS_FIXED		1000
#define HSL_SG_BLOCK_TIME_MIN_MIN	1
#define HSL_SG_BLOCK_TIME_MIN_MAX	1000
#define HSL_SG_BLOCK_TIME_MIN_DEFAULT	20
/* 告警限速固定 1 个/秒，CLI 不提供 alert-rate 配置。 */
#define HSL_SG_ALERT_RATE_FIXED		1

/* 动作位（CLI 业务只暴露 alert/drop/block，数值与 SDK 一致；无 copy-count）。 */
#define HSL_SG_ACT_ALERT		0x01
#define HSL_SG_ACT_DROP			0x02
#define HSL_SG_ACT_BLOCK		0x04
#define HSL_SG_ACT_ALL			0x07
#define HSL_SG_ACT_DISPOSITION_MASK	(HSL_SG_ACT_DROP | HSL_SG_ACT_BLOCK)

/* 内部合成 reason（满足 SDK 1..63 无空白字符要求；CLI 无用户 reason）。 */
#define HSL_SG_REASON_APPLY		"hsl_sg_apply"
#define HSL_SG_REASON_CLEAR		"hsl_sg_clear"
#define HSL_SG_REASON_ALERT_RATE	"hsl_sg_alert_rate"

/* 检测类（与 SDK 数值一致：0 ip-sweep，1 port-scan）。 */
enum hsl_sg_attack {
	HSL_SG_IP_SWEEP = 0,
	HSL_SG_PORT_SCAN = 1,
};

/* profile 内单类检测配置（CLI 业务模型；窗口固定不在此结构）。 */
struct hsl_scanguard_attack_cfg {
	bool enabled;
	uint8_t actions;	/* HSL_SG_ACT_* */
	uint32_t max_rate;	/* 固定 1 秒窗口内不同目的数（1..10000） */
	uint32_t block_time_min;/* 自动黑名单老化分钟（1..1000） */
};

/* 挂起原因（与 SDK v3.5 数值逐值一致）。 */
enum hsl_sg_suspend_reason {
	HSL_SG_SUSPEND_NONE = 0,
	HSL_SG_SUSPEND_AUTO_MITIGATION_OFF = 1,
	HSL_SG_SUSPEND_AUTO_BLOCK_OFF = 2,
	HSL_SG_SUSPEND_GATE_DENIED = 3,
	HSL_SG_SUSPEND_URPF_DENIED = 4,
	HSL_SG_SUSPEND_POLICY_SKIP = 5,
	HSL_SG_SUSPEND_TABLE_FULL = 6,
	HSL_SG_SUSPEND_SGCORE_UNAVAILABLE = 7,
};

/* effective 状态（show status）。 */
struct hsl_scanguard_attack_status {
	uint8_t effective_actions;
	bool block_suspended;
	enum hsl_sg_suspend_reason suspend_reason;
	uint64_t degraded_since_ms;
	uint64_t last_trigger_ms;
};

/* attack_dump 行（配置与状态）。 */
struct hsl_scanguard_attack_entry {
	char ifname[HSL_SG_IFNAME_MAX + 1];
	enum hsl_sg_attack attack;
	struct hsl_scanguard_attack_cfg cfg;
	struct hsl_scanguard_attack_status status;
};

/* 统计快照（CLI v3.5 不显示 copied，故本结构不暴露该字段）。 */
struct hsl_scanguard_stats {
	uint64_t triggered;
	uint64_t matched;
	uint64_t dropped;
	uint64_t alerted;
	uint64_t alert_dropped;
	uint64_t block_requested;
	uint64_t block_denied;
	uint64_t table_full;
	uint64_t skipped_allow;
	uint64_t skipped_detected;
};

struct hsl_scanguard_stats_entry {
	char ifname[HSL_SG_IFNAME_MAX + 1];
	enum hsl_sg_attack attack;
	struct hsl_scanguard_stats s;
};

/* show firewall zone 的接口状态（每接口两类检测类汇总）。 */
struct hsl_scanguard_if_state {
	char ifname[HSL_SG_IFNAME_MAX + 1];
	bool configured;	/* 所属 zone 绑定了 profile */
	bool realized;		/* 两类检测类均已成功下发 */
	uint64_t realized_ms;	/* 最近一次全部成功的时刻（墙钟毫秒） */
	bool pending;		/* 有失败/未连接项待重试 */
	int last_errno;		/* 最近一次 HSL_ERR_*（无错误为 0） */
};

enum hsl_sg_audit_op {
	HSL_SG_AUDIT_ATTACK_SET = 1,
	HSL_SG_AUDIT_IF_CLEAR = 2,
	HSL_SG_AUDIT_GLOBAL_SET = 3,
};

struct hsl_scanguard_audit {
	enum hsl_sg_audit_op op;
	uint64_t ts_ms;
	char ifname[HSL_SG_IFNAME_MAX + 1];
	int attack; /* ATTACK_SET 有效，其它为 -1 */
	char reason[HSL_SG_REASON_MAX + 1];
};

typedef void (*hsl_scanguard_attack_cb)(
	const struct hsl_scanguard_attack_entry *e, void *arg);
typedef void (*hsl_scanguard_stats_cb)(
	const struct hsl_scanguard_stats_entry *e, void *arg);
typedef void (*hsl_scanguard_audit_cb)(const struct hsl_scanguard_audit *a,
				       void *arg);

/* ---------------- 生命周期与对账 ---------------- */
/* 调用方应先完成 hsl_fwzone_init() 与 hsl_sgcore_init()。 */
void hsl_scanguard_init(void);
void hsl_scanguard_fini(void);
int hsl_scanguard_reconcile(void);
bool hsl_scanguard_pending(void);

/* ---------------- profile 内攻击配置（字段级） ---------------- */
int hsl_scanguard_attack_enable(const char *profile,
				enum hsl_sg_attack attack, bool enable);
int hsl_scanguard_attack_set_max_rate(const char *profile,
				      enum hsl_sg_attack attack,
				      uint32_t max_rate);
int hsl_scanguard_attack_set_block_time(const char *profile,
					enum hsl_sg_attack attack,
					uint32_t block_time_min);
int hsl_scanguard_attack_action_add(const char *profile,
				    enum hsl_sg_attack attack,
				    uint8_t action);
int hsl_scanguard_attack_action_del(const char *profile,
				    enum hsl_sg_attack attack,
				    uint8_t action);
/* 重置该类为默认配置（disabled/actions=0/4000/20）。 */
int hsl_scanguard_attack_clear(const char *profile,
			       enum hsl_sg_attack attack);
/* 从 HSL 期望状态读取配置（不访问 SDK）。 */
int hsl_scanguard_attack_get(const char *profile,
			     enum hsl_sg_attack attack,
			     struct hsl_scanguard_attack_cfg *out);

/* ---------------- 状态、统计、接口状态与审计查询 ---------------- */
int hsl_scanguard_attack_status_get(const char *ifname,
				    enum hsl_sg_attack attack,
				    struct hsl_scanguard_attack_status *out);
int hsl_scanguard_attack_dump(hsl_scanguard_attack_cb cb, void *arg);
int hsl_scanguard_stats_get(const char *ifname,
			    enum hsl_sg_attack attack,
			    struct hsl_scanguard_stats *out);
int hsl_scanguard_stats_dump(hsl_scanguard_stats_cb cb, void *arg);
int hsl_scanguard_if_state_get(const char *ifname,
			       struct hsl_scanguard_if_state *out);
int hsl_scanguard_audit_dump(hsl_scanguard_audit_cb cb, void *arg);

#endif /* HSL_SCANGUARD_H */
