// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_laguard.h - 经典攻击防护（laguard）对象层
 *
 * 对象模型（三层，与 zebra CLI 一致）：
 *   profile（策略模板） --绑定--> zone（区域） --包含--> interface
 *
 * 职责：
 *   - 保存 profile / zone / 接口归属的唯一运行态副本；
 *   - 把 profile 的 malformed 规则"展开"到 zone 内的每个接口，调用 HSAI；
 *   - 维护每个接口当前已下发的攻击位图（applied_mask），用于换 profile 时做差集撤销；
 *   - 聚合 SDK 告警（带 zone 标签、限速去重）；
 *   - punt 副本策略（一期 drop，socket 模式列入遗留）。
 *
 * 与 zebra 的关系：
 *   zebra_switch_laguard.c 是适配层，负责 CLI 数据管理；
 *   本文件是平台无关对象层，不依赖 zebra。
 */

#ifndef HSL_LAGUARD_H
#define HSL_LAGUARD_H

#include "hsl_types.h"

#define HSL_LAGUARD_MAX_PROFILES 32
#define HSL_LAGUARD_MAX_ZONES	32
#define HSL_LAGUARD_MAX_ZONE_IFS 64
#define HSL_LAGUARD_MAX_IFS	512
#define HSL_LAGUARD_NAME_LEN	32
#define HSL_LAGUARD_DESC_LEN	64
#define HSL_LAGUARD_ALERT_RING	128
#define HSL_LAGUARD_IFNAME_LEN	32
#define HSL_LAGUARD_DEFAULT_PRIO 50

/* SDK 的 27 个攻击，与 vpp_sdk_laguard_attack_t 逐值一致。 */
#define HSL_LAGUARD_ATTACK_MAX 27

/* 动作位，与 vpp_sdk_laguard_action 逐值一致。 */
#define HSL_LAGUARD_ACT_NONE		0x0000
#define HSL_LAGUARD_ACT_DROP		0x0001
#define HSL_LAGUARD_ACT_FORWARD_TO_CPU	0x0002
#define HSL_LAGUARD_ACT_COPY_TO_CPU	0x0004
#define HSL_LAGUARD_ACT_ALERT		0x0008
#define HSL_LAGUARD_ACT_ALL		0x000f

/* 去向动作互斥掩码。 */
#define HSL_LAGUARD_ACT_DISPOSITION_MASK                              \
	(HSL_LAGUARD_ACT_DROP | HSL_LAGUARD_ACT_FORWARD_TO_CPU         \
	 | HSL_LAGUARD_ACT_COPY_TO_CPU)

/*
 * CLI 层面的 malformed 类型（组名）。
 * 每个类型展开为若干个 SDK 原子攻击，见 hsl_laguard.c: lag_type_attacks[]。
 */
enum hsl_laguard_mal_type {
	HSL_LAGUARD_MAL_LAND = 0,
	HSL_LAGUARD_MAL_LAND_PORT,
	HSL_LAGUARD_MAL_PING_OF_DEATH,
	HSL_LAGUARD_MAL_JUMBO,
	HSL_LAGUARD_MAL_SMURF,
	HSL_LAGUARD_MAL_FRAGGLE,
	HSL_LAGUARD_MAL_TEARDROP,
	HSL_LAGUARD_MAL_FRAG_ANOMALY,
	HSL_LAGUARD_MAL_ICMP,
	HSL_LAGUARD_MAL_MAX,
};

/* punt 副本模式。 */
enum hsl_laguard_punt_mode {
	HSL_LAGUARD_PUNT_DROP = 0,
	HSL_LAGUARD_PUNT_SOCKET,	/* 一期只记录配置，不发包（遗留） */
};

/*
 * global 参数出厂默认值：hsl_laguard_init() 初始化与 show running-config
 * 判断共用同一份定义，避免多处魔法数字漂移。
 * 数值调整依据：hold 1s / tomb 5s / max-groups 8096 每线程 /
 * max-frag 32 不变 / mtu 9000 不变 / alert 默认关 / 抑制窗口 30s。
 */
#define HSL_LAGUARD_DFLT_HOLD_MS		1000
#define HSL_LAGUARD_DFLT_TOMBSTONE_MS		5000
#define HSL_LAGUARD_DFLT_MAX_GROUPS		8096
#define HSL_LAGUARD_DFLT_MAX_FRAG_PER_GROUP	32
#define HSL_LAGUARD_DFLT_MTU_LIMIT		9000
#define HSL_LAGUARD_DFLT_ALERT_ENABLE		0
#define HSL_LAGUARD_DFLT_ALERT_THRESHOLD	30
#define HSL_LAGUARD_DFLT_PUNT_MODE		HSL_LAGUARD_PUNT_DROP

/* 一条 malformed 规则（profile 内）。 */
struct hsl_laguard_mal_rule {
	bool used;
	uint8_t enabled;
	uint16_t actions;	/* HSL_LAGUARD_ACT_* */
};

/* profile：策略模板，可被多个 zone 引用。 */
struct hsl_laguard_profile {
	bool used;
	char name[HSL_LAGUARD_NAME_LEN];
	char desc[HSL_LAGUARD_DESC_LEN];
	uint16_t refcount;	/* 被多少 zone 引用 */
	struct hsl_laguard_mal_rule rule[HSL_LAGUARD_MAL_MAX];
};

/* zone：区域，一组接口 + 默认优先级 + 绑定的 profile。 */
struct hsl_laguard_zone {
	bool used;
	char name[HSL_LAGUARD_NAME_LEN];
	char desc[HSL_LAGUARD_DESC_LEN];
	uint16_t priority;
	/* 接口用名字标识：SDK 以 ifname 定位 VPP 接口最可靠，
	 * 不依赖 Linux ifindex 与 VPP sw_if_index 的映射。 */
	char interfaces[HSL_LAGUARD_MAX_ZONE_IFS][HSL_LAGUARD_IFNAME_LEN];
	uint16_t if_count;
	int profile;		/* profile 索引；-1 = 未绑定 */
};

/* 一个接口当前已下发的状态（差集撤销的依据）。 */
struct hsl_laguard_if_state {
	bool used;
	char ifname[HSL_LAGUARD_IFNAME_LEN];
	uint32_t applied_mask;	/* 位 i = 攻击 i 已下发 */
	uint16_t applied_actions[HSL_LAGUARD_ATTACK_MAX];
	int zone;		/* 所属 zone 索引；-1 = 无 */
};

/* 告警条目（HSL 聚合后，带 zone 标签）。 */
struct hsl_laguard_alert {
	double ts;
	char zone[HSL_LAGUARD_NAME_LEN];	/* 已解析好的 zone 名 */
	char profile[HSL_LAGUARD_NAME_LEN];
	char ifname[HSL_LAGUARD_IFNAME_LEN];
	uint8_t attack;
	uint8_t af;
	uint8_t action_taken;
	uint8_t proto;
	uint8_t src[16];
	uint8_t dst[16];
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t pkt_len;
};

/* 全局参数（对应 laguard_set_global）。 */
struct hsl_laguard_global {
	uint32_t hold_ms;
	uint32_t tombstone_ms;
	uint32_t max_groups;
	uint32_t max_frag_per_group;
	uint32_t mtu_limit;
	uint8_t alert_enable;
	uint32_t alert_threshold;	/* 秒，同(attack,src)抑制窗口 */
	enum hsl_laguard_punt_mode punt_mode;
	char punt_socket[108];
	uint32_t punt_max_rate;
};

/*
 * 单类攻击的统计。
 *
 * 字段语义：
 *   packets : 数据面命中该攻击的包数（来自 VPP 插件的累加计数器）；
 *   alerts  : HSL **实际收下**的告警条数（已过去重与队列检查）；
 *   enabled : 是否有任一接口当前使能了该攻击（聚合值）；
 *   actions : 使能时的动作位图（取最近一次下发的值）。
 *
 * 注意：packets 与 alerts 不是一回事——
 *   - 攻击动作为 drop 且未配 alert 时，packets 增长但 alerts 不变；
 *   - 告警被去重/队列满丢弃时，不会计入 alerts。
 */
struct hsl_laguard_attack_stats {
	uint64_t packets;
	uint64_t alerts;
	uint8_t enabled;
	uint16_t actions;
};

/* 统计。 */
struct hsl_laguard_stats {
	uint64_t alerts_seen;
	uint64_t alerts_suppressed;
	uint64_t alerts_dropped;
	uint64_t punt_received;
	uint64_t punt_dropped;
	uint64_t apply_ok;
	uint64_t apply_fail;

	/* 按攻击分类统计（27 个检测点）。 */
	struct hsl_laguard_attack_stats attack[HSL_LAGUARD_ATTACK_MAX];
};

/* 主结构（单例）。 */
struct hsl_laguard_main {
	struct hsl_laguard_profile profiles[HSL_LAGUARD_MAX_PROFILES];
	struct hsl_laguard_zone zones[HSL_LAGUARD_MAX_ZONES];
	struct hsl_laguard_if_state ifs[HSL_LAGUARD_MAX_IFS];
	int n_ifs;
	struct hsl_laguard_global global;
	struct hsl_laguard_stats stats;
	struct hsl_laguard_alert alert_ring[HSL_LAGUARD_ALERT_RING];
	uint16_t alert_head;
	uint16_t alert_tail;
	/* 攻击使能/动作的聚合视图：
	 * 位 i = 至少有一个接口下发了攻击 i；actions_any 记录最近一次动作。 */
	uint32_t attack_enabled_any;
	uint16_t attack_actions_any[HSL_LAGUARD_ATTACK_MAX];
	/* 告警计数（按攻击），与 stats.attack[].packets 分离维护。 */
	uint64_t attack_alerts[HSL_LAGUARD_ATTACK_MAX];
	bool inited;
};

extern struct hsl_laguard_main hsl_laguard_m;

/* ---------------- 生命周期 ---------------- */
void hsl_laguard_init(void);
void hsl_laguard_fini(void);

/* ---------------- profile ---------------- */
int hsl_laguard_profile_create(const char *name);
int hsl_laguard_profile_delete(const char *name);
int hsl_laguard_profile_find(const char *name);
const char *hsl_laguard_profile_name(int idx);
int hsl_laguard_profile_set_desc(int idx, const char *desc);
int hsl_laguard_profile_set_rule(int idx, enum hsl_laguard_mal_type type,
				 bool enabled, uint16_t actions);
int hsl_laguard_profile_get_rule(int idx, enum hsl_laguard_mal_type type,
				 uint8_t *enabled, uint16_t *actions);

/* ---------------- zone ---------------- */
int hsl_laguard_zone_create(const char *name);
int hsl_laguard_zone_delete(const char *name);
int hsl_laguard_zone_find(const char *name);
const char *hsl_laguard_zone_name(int idx);
int hsl_laguard_zone_set_priority(int idx, uint16_t prio);
/* 设置 zone 描述（zone 视图下的 description 命令）。 */
int hsl_laguard_zone_set_desc(int idx, const char *desc);
int hsl_laguard_zone_add_if(int idx, const char *ifname);
int hsl_laguard_zone_del_if(int idx, const char *ifname);
int hsl_laguard_zone_bind_profile(int idx, const char *profile);
int hsl_laguard_zone_unbind_profile(int idx);
int hsl_laguard_zone_of_if(const char *ifname);	/* -1 = 无 zone */

/* ---------------- 展开下发 ---------------- */
/* 重新计算并下发一个 zone 内所有接口的配置（差集）。 */
int hsl_laguard_zone_apply(int zone_idx);
/* 重新下发所有 zone（reconcile / VPP 重连后调用）。 */
int hsl_laguard_apply_all(void);

/* ---------------- 告警 ---------------- */
/* SDK 告警入口（由 hsl_sdk_ctc.c 调用）。 */
void hsl_laguard_alert_add(const char *ifname, uint8_t attack, uint8_t af,
			   uint8_t action_taken, uint8_t proto,
			   const uint8_t *src, const uint8_t *dst,
			   uint16_t src_port, uint16_t dst_port,
			   uint32_t pkt_len, uint64_t ts_ms);
/* 取一条告警；返回 1 表示取到，0 表示空。 */
int hsl_laguard_alert_pop(struct hsl_laguard_alert *out);
/* 清空告警环形队列。 */
void hsl_laguard_alert_clear(void);

/* ---------------- 全局 / 查询 ---------------- */
int hsl_laguard_global_set(const struct hsl_laguard_global *g);
void hsl_laguard_stats_get(struct hsl_laguard_stats *out);
void hsl_laguard_stats_reset(void);

/* ---------------- 按攻击分类统计 ---------------- */

/* 告警被 HSL 收下时递增对应的 alerts 计数。 */
void hsl_laguard_attack_alert_count(uint8_t attack);
/* 写入某攻击的数据面命中包数（覆盖写，值来自 VPP）。 */
void hsl_laguard_attack_packets_set(uint8_t attack, uint64_t packets);
/* 读取单条攻击统计。 */
int hsl_laguard_attack_stats_get(uint8_t attack,
				 struct hsl_laguard_attack_stats *out);

/* 类型/攻击名称工具（CLI 展示用）。 */
const char *hsl_laguard_mal_name(int type);
int hsl_laguard_mal_from_name(const char *name);
const char *hsl_laguard_attack_name(int attack);
uint32_t hsl_laguard_mal_to_mask(int type);	/* 组名 -> 攻击位图 */
uint32_t hsl_laguard_all_attack_mask(void);

#endif /* HSL_LAGUARD_H */
