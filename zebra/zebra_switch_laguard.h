// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard.h - 经典攻击防护（laguard）zebra 适配层
 *
 * 职责（严格限定为"数据管理"）：
 *   - 保存 CLI/NB 下发的 profile / zone / global 配置；
 *   - 参数校验；
 *   - 调用 HSL（hsl_laguard_*），并把错误码翻译成 errno；
 *   - 为 show 提供只读查询；
 *   - 提供告警排空接口给 show / 日志。
 *
 * 不做：
 *   - 不解析报文、不做检测；
 *   - 不直接调 HSAI/VPP。
 */
#ifndef ZEBRA_SWITCH_LAGUARD_H
#define ZEBRA_SWITCH_LAGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_LAGUARD_MAL_MAX	 9

/* CLI help 字符串（天融信风格命令前缀）。 */
#define FIREWALL_STR "Firewall configuration\n"

#define ZEBRA_LAGUARD_ATTACK_MAX 27

/* malformed 类型（与 HSL 的 hsl_laguard_mal_type 一一对应）。 */
enum zebra_laguard_mal {
	ZEBRA_LAGUARD_MAL_LAND = 0,
	ZEBRA_LAGUARD_MAL_LAND_PORT,
	ZEBRA_LAGUARD_MAL_PING_OF_DEATH,
	ZEBRA_LAGUARD_MAL_JUMBO,
	ZEBRA_LAGUARD_MAL_SMURF,
	ZEBRA_LAGUARD_MAL_FRAGGLE,
	ZEBRA_LAGUARD_MAL_TEARDROP,
	ZEBRA_LAGUARD_MAL_FRAG_ANOMALY,
	ZEBRA_LAGUARD_MAL_ICMP,
};

/* 动作（CLI 名 -> 位图）。 */
enum zebra_laguard_action {
	ZEBRA_LAGUARD_ACT_NONE,
	ZEBRA_LAGUARD_ACT_DROP,
	ZEBRA_LAGUARD_ACT_FORWARD_TO_CPU,
	ZEBRA_LAGUARD_ACT_COPY_TO_CPU,
	ZEBRA_LAGUARD_ACT_ALERT,
	ZEBRA_LAGUARD_ACT_DROP_ALERT,  /* drop + log */
	ZEBRA_LAGUARD_ACT_COPY_ALERT,  /* copy + log */
};

/* 初始化 / 释放（zebra 启动时调用）。 */
void zebra_laguard_init(void);
/* CLI 安装（zebra 启动时调用，挂在 zebra 进程内）。 */
void laguard_cli_init(void);
/* running-config 写回（由 zebra 的 config_write_protocol 调用）。 */
struct vty;
int laguard_cli_config_write(struct vty *vty);
void zebra_laguard_fini(void);

/* ---------------- profile ---------------- */
int zebra_laguard_profile_set(const char *name, const char *desc);
int zebra_laguard_profile_del(const char *name);
int zebra_laguard_profile_set_malformed(const char *name, int mal,
					bool enabled, int action);
int zebra_laguard_profile_del_malformed(const char *name, int mal);

/* ---------------- zone ---------------- */
int zebra_laguard_zone_set(const char *name, int priority,
			   const char *profile);
/* 设置 zone 描述。 */
int zebra_laguard_zone_set_desc(const char *name, const char *desc);
int zebra_laguard_zone_del(const char *name);
int zebra_laguard_zone_add_if(const char *zone, const char *ifname);
int zebra_laguard_zone_del_if(const char *zone, const char *ifname);
/* 解绑 zone 的 profile（refcount--，并撤销该 zone 接口上的规则）。 */
int zebra_laguard_zone_unbind_profile(const char *zone);

/* ---------------- global ---------------- */
struct zebra_laguard_global {
	uint32_t hold_ms;
	uint32_t tombstone_ms;
	uint32_t max_groups;
	uint32_t max_frag_per_group;
	uint32_t mtu_limit;
	uint8_t alert_enable;
	uint32_t alert_threshold;
	int punt_mode; /* 0=drop 1=socket */
};

int zebra_laguard_global_set(const struct zebra_laguard_global *g);

/* ---------------- 查询（show 用） ---------------- */
struct zebra_laguard_profile_row {
	char name[32];
	char desc[64];
	uint16_t refcount;
	uint8_t enabled_count;
};

struct zebra_laguard_zone_row {
	char name[32];
	char desc[64];
	uint16_t priority;
	char profile[32];
	uint16_t if_count;
	char interfaces[64][IFNAMSIZ];
};

struct zebra_laguard_alert_row {
	double ts;
	char zone[32];
	char profile[32];
	char ifname[IFNAMSIZ];
	uint8_t attack;
	uint8_t proto;
	uint8_t af;
	uint8_t src[16];
	uint8_t dst[16];
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t pkt_len;
};

int zebra_laguard_profile_dump(struct zebra_laguard_profile_row *rows, size_t *n);
int zebra_laguard_profile_malformed_get(const char *name, int mal,
					uint8_t *enabled, uint32_t *actions);
int zebra_laguard_zone_dump(struct zebra_laguard_zone_row *rows, size_t *n);
int zebra_laguard_zone_get(const char *name,
			   struct zebra_laguard_zone_row *row);
int zebra_laguard_global_get(struct zebra_laguard_global *g);
int zebra_laguard_alert_drain(struct zebra_laguard_alert_row *rows, size_t *n);
int zebra_laguard_if_effective(const char *ifname, int *mal_enabled,
			       uint32_t *actions);
const char *zebra_laguard_attack_name(int attack);
int zebra_laguard_if_rule_get(const char *ifname, int attack,
			      uint16_t *actions);
void zebra_laguard_stats_get(uint64_t *apply_ok, uint64_t *apply_fail,
			     uint64_t *alerts_seen, uint64_t *alerts_suppressed,
			     uint64_t *alerts_dropped, uint64_t *punt_received);

/* ---------------- 按攻击分类统计 ---------------- */

/* 从 VPP 拉取全部检测点的命中计数（不改变配置，幂等）。 */
int zebra_laguard_attack_stats_sync(void);

struct zebra_laguard_attack_row {
	uint64_t packets;
	uint64_t alerts;
	uint8_t enabled;
	uint16_t actions;
};

/* 读取单类攻击统计（含已同步的 packets）。 */
int zebra_laguard_attack_stats_get(uint8_t attack,
				   struct zebra_laguard_attack_row *out);

/* 名称/动作工具（CLI 帮助与回显）。 */
const char *zebra_laguard_mal_name(int mal);
int zebra_laguard_mal_from_name(const char *s);
const char *zebra_laguard_action_name(int action);
/* HSL 动作位图 -> CLI 可读名称（drop / alert / drop-alert / count）。 */
const char *zebra_laguard_action_mask_name(uint16_t mask);

/* 告警轮询：把 HSL 队列里的告警取出来并 zlog_warn。 */
void zebra_laguard_alert_poll(void);


/* ---------------- 攻击类别（展示口径） ---------------- */

/*
 * 类别是 zebra 层的"展示与配置口径"，与 HSL 的 9 个检测组是两个层次：
 *
 *   LAND          <- land(含 land-v6) + land-port
 *   PING_OF_DEATH <- ping-of-death
 *   TEARDROP      <- teardrop（泪滴，偏移重叠）
 *   FRAG_ANOMALY  <- frag-anomaly（其余分片异常）
 *   JUMBO         <- jumbo
 *   SMURF         <- smurf
 *   FRAGGLE       <- fraggle
 *   ICMP          <- icmp
 *
 * teardrop 与 fragment 保持并列：天融信（teardrop 与"碎片"分列）、
 * 华为（firewall defend teardrop 与 firewall defend ip-fragment 分列）
 * 都是分开的，因此不做合并。
 *   （ipproto-reserved 是原子检测点，但不属于任何 HSL 组，暂不暴露 CLI）
 *
 * HSL 仍保存完整的 9 组 / 27 个检测点，归类只在下发与展示时展开，
 * 不改变 HSL 的存储与差集撤销逻辑。
 */
enum zebra_laguard_category {
	ZLG_CAT_LAND = 0,
	ZLG_CAT_PING_OF_DEATH,
	ZLG_CAT_TEARDROP,
	ZLG_CAT_FRAG_ANOMALY,
	ZLG_CAT_JUMBO,
	ZLG_CAT_SMURF,
	ZLG_CAT_FRAGGLE,
	ZLG_CAT_ICMP,
	ZLG_CAT_MAX,
};

/* 类别名（CLI 提示与 show 使用）。 */
const char *zebra_laguard_cat_name(enum zebra_laguard_category cat);
/* 名字 -> 类别；兼容旧组名（land-port / teardrop / frag-anomaly）。无法识别返回 -1。 */
int zebra_laguard_cat_from_name(const char *name);
/* 类别 -> HSL 检测组展开；返回写入 out 的个数。 */
int zebra_laguard_cat_expand(enum zebra_laguard_category cat, int *out,
			     int max);
/* 原子攻击编号（0..26, SDK 枚举）-> 类别；-1 表示不归类。 */
int zebra_laguard_attack_cat_of_attack(int attack);
/* 原子攻击编号 -> 类别名；不归类时返回 "-"。 */
const char *zebra_laguard_attack_cat_name(int attack);
/* HSL 检测组索引 -> 组名（zebra 侧字面量表）；越界返回 NULL。 */
const char *zebra_laguard_hsl_group_name(int group);

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SWITCH_LAGUARD_H */
