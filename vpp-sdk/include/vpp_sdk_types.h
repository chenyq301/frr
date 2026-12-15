/*
 * vpp_sdk_types.h - VPP SDK 公共类型（仅类型，不含函数声明）。
 *
 * 设计目标（T-1）：
 *   - FRR/HSAI 侧只需要类型定义时，包含本头文件即可，不必链接 libvppsdk，
 *     也不需要 vapi/vlib 头文件；
 *   - 本头文件只使用 stdbool/stdint/stddef 的中性类型，任何时候都不得引入
 *     vapi、vlib、vnet、vlibapi 头文件；
 *   - vpp_sdk.h 包含本头文件，已有消费者的编译行为不变。
 *
 * 当前内容（T-2，v1.1）：sgcore 源策略（srcpolicy）的公共类型，依据
 *   srcpolicy/06-SDK-API设计.md v1.1（含 §11 评审修订）。
 *   scanguard v3 攻击类型仍由 vpp_sdk.h 中的 v1 定义承载，待实现阶段整体替换。
 */
#ifndef VPP_SDK_TYPES_H
#define VPP_SDK_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---------------- srcpolicy：源策略（sgcore）公共类型 ---------------- */

/* 源验证门槛位图（gate_mask）。0 表示 none：不做源验证。 */
#define VPP_SDK_SRCPOLICY_GATE_NONE		0x00u
#define VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE	0x01u	/* phase 2；phase 1 返回 -ENOSYS */
#define VPP_SDK_SRCPOLICY_GATE_URPF_STRICT	0x02u
#define VPP_SDK_SRCPOLICY_GATE_MASK_ALL		0x03u

/* 取值范围（与 05 §5、§6 及 CLI 08 一致）。 */
#define VPP_SDK_SRCPOLICY_REASON_MAX		63	/* 不含结尾 NUL；1..63 字节，无空白与控制字符 */
#define VPP_SDK_SRCPOLICY_EXPIRE_MIN_MAX	1000	/* 分钟；0 表示永久 */
#define VPP_SDK_SRCPOLICY_PREFIX_LEN_MAX	32
#define VPP_SDK_SRCPOLICY_DUMP_PAGE_MAX		256	/* 分页 dump 单次上限（R-8） */

/* 任意接口（verdict 过滤）。 */
#define VPP_SDK_SRCPOLICY_IF_ANY		0xFFFFFFFFu

/* 配置取值范围与默认值（C-20、C-21、SDK-1 确认）。 */
#define VPP_SDK_SRCPOLICY_AUDIT_RETAIN_MIN	0	/* 0 表示关闭审计保留（SDK-1） */
#define VPP_SDK_SRCPOLICY_AUDIT_RETAIN_MAX	10000
#define VPP_SDK_SRCPOLICY_AUDIT_RETAIN_DEFAULT	1000
#define VPP_SDK_SRCPOLICY_HYST_MIN		5	/* 恢复迟滞，百分比 */
#define VPP_SDK_SRCPOLICY_HYST_MAX		50
#define VPP_SDK_SRCPOLICY_HYST_DEFAULT		10
#define VPP_SDK_SRCPOLICY_VERDICT_CAP_MIN	1
#define VPP_SDK_SRCPOLICY_VERDICT_CAP_MAX	65536
#define VPP_SDK_SRCPOLICY_VERDICT_CAP_DEFAULT	16384

/* block 负载上限（表容量的 50%，sgcore/01 §4.5）。 */
#define VPP_SDK_SRCPOLICY_BLOCK_LOAD_MAX	8192

/* 主机地址（IPv4，网络序）。用于 block 条目。 */
struct vpp_sdk_srcpolicy_ip4 {
	uint8_t addr[4];
};

/*
 * IPv4 前缀（用于 allow、protect）。
 *   addr : 网络序；主机位必须为 0（SDK 与插件都校验，返回 -EINVAL）。
 *   len  : 0..32。
 */
struct vpp_sdk_srcpolicy_prefix {
	uint8_t addr[4];
	uint8_t len;
};

/* 清除范围（对应 CLI：clear firewall blacklist auto|manual；no firewall blacklist all）。 */
enum vpp_sdk_srcpolicy_clear_scope {
	VPP_SDK_SRCPOLICY_CLEAR_MANUAL = 0,	/* 只清手工条目 */
	VPP_SDK_SRCPOLICY_CLEAR_AUTO = 1,	/* 只清自动条目（不影响影子，R-4） */
	VPP_SDK_SRCPOLICY_CLEAR_ALL = 2,	/* 清手工与自动（华为语义） */
};

/* 条目来源。 */
enum vpp_sdk_srcpolicy_origin {
	VPP_SDK_SRCPOLICY_ORIGIN_MANUAL = 0,
	VPP_SDK_SRCPOLICY_ORIGIN_AUTO = 1,	/* 仅 block 可为 auto */
};

/* 条目归属模块（D-H：黑名单只写一条，owner 为首次写入者）。 */
enum vpp_sdk_srcpolicy_owner {
	VPP_SDK_SRCPOLICY_OWNER_MANUAL = 0,
	VPP_SDK_SRCPOLICY_OWNER_SCANGUARD = 1,
	VPP_SDK_SRCPOLICY_OWNER_DDOSGUARD = 2,
};

/* BLOCK 策略：许可与门槛（CLI：firewall block enable [urpf-strict]）。 */
struct vpp_sdk_srcpolicy_block_policy {
	bool     auto_block;		/* 默认 false：BLOCK 总许可 */
	uint32_t gate_mask;		/* VPP_SDK_SRCPOLICY_GATE_*，默认 URPF_STRICT */
};

/*
 * 初始化配置（vpp_sdk_srcpolicy_init 使用，见 §11.1）。
 * cfg 为 NULL 时全部取默认值；非 NULL 时字段按给出的值生效，须完整填写。
 *   verdict_drop_cap : 1..65536，默认 16384
 *   audit_retain     : 0..10000，默认 1000（C-20，0 关闭审计保留）
 *   verdict_hyst_pct : 5..50，默认 10（C-21）
 */
struct vpp_sdk_srcpolicy_config {
	bool     auto_mitigation;	/* 默认 true（D-1、Q-1） */
	bool     auto_block;		/* 默认 false */
	uint32_t gate_mask;		/* 默认 URPF_STRICT */
	uint32_t verdict_drop_cap;
	uint32_t audit_retain;
	uint32_t verdict_hyst_pct;
};

/* 全局参数（全量替换，§11.1）。不含开关与门槛，二者由 auto_mitigation、block_policy 接口设置。 */
struct vpp_sdk_srcpolicy_global {
	uint32_t verdict_drop_cap;	/* 1..65536 */
	uint32_t audit_retain;		/* 0..10000（C-20） */
	uint32_t verdict_hyst_pct;	/* 5..50（C-21） */
};

/* 能力（只读，启动参数与插件常量）。连接后先读取，用于版本协商（R-6）。 */
struct vpp_sdk_srcpolicy_caps {
	uint32_t version;
	uint32_t workers;
	uint32_t allow_max;
	uint32_t protect_max;
	uint32_t block_slots;		/* 表槽位数；负载上限见 VPP_SDK_SRCPOLICY_BLOCK_LOAD_MAX */
	uint32_t verdict_slots;
	uint32_t verdict_cap_max;
	bool     sgcore_available;	/* 符号解析结果；写操作的 -ENOSYS 表示功能不支持（R-13） */
};

/* block 条目（dump 结果）。reason 为最近一次写入的原因，NUL 结尾。 */
struct vpp_sdk_srcpolicy_entry {
	struct vpp_sdk_srcpolicy_ip4 addr;
	bool     permanent;		/* true 时 remaining_s 为 0 */
	uint32_t remaining_s;		/* 剩余秒数（R-12：输入用分钟，输出用秒） */
	enum vpp_sdk_srcpolicy_origin origin;
	enum vpp_sdk_srcpolicy_owner  owner;
	int      attack;		/* 自动条目有效；手工为 -1 */
	uint32_t reason_count;		/* 累计写入次数（D-H） */
	uint64_t hits;
	char     reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
};

/* allow、protect 条目（dump 结果）。 */
struct vpp_sdk_srcpolicy_pfx_entry {
	struct vpp_sdk_srcpolicy_prefix prefix;
	bool     permanent;
	uint32_t remaining_s;
	uint64_t hits;
	char     reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
};

/* 持久 DROP 裁决（dump 结果，不进入影子）。 */
struct vpp_sdk_srcpolicy_verdict_entry {
	uint32_t sw_if_index;
	int      attack;		/* 0 ip-sweep，1 port-scan */
	struct vpp_sdk_srcpolicy_ip4 src;
	struct vpp_sdk_srcpolicy_ip4 dst;	/* port-scan 有效，ip-sweep 为 0 */
	uint64_t since_ms;
	uint64_t hits;
};

/* 裁决表用量（S-6：独立消息 sgcore_verdict_usage_get）。 */
struct vpp_sdk_srcpolicy_verdict_usage {
	uint32_t live;
	uint32_t cap;
	bool     full;
	uint32_t recover_at;		/* 恢复告警阈值 = cap * (100 - hyst) / 100 */
	uint32_t hyst_pct;
	uint64_t rejected;		/* 满表未写入的次数 */
};

/*
 * 裁决清除的过滤条件（R-3）。
 *   all == true 为清除全部的唯一方式。
 *   all == false 且 sw_if_index == ANY、attack == -1、has_src == false 时返回 -EINVAL。
 */
struct vpp_sdk_srcpolicy_verdict_filter {
	bool     all;
	uint32_t sw_if_index;		/* VPP_SDK_SRCPOLICY_IF_ANY 表示任意接口 */
	int      attack;		/* -1 任意；0 ip-sweep；1 port-scan */
	bool     has_src;
	struct vpp_sdk_srcpolicy_ip4 src;
};

/* 统计（只读快照，无清零；口径见 scanguard/05 §11.1）。 */
struct vpp_sdk_srcpolicy_stats {
	/* 数据面（按报文） */
	uint64_t allow_hits;
	uint64_t block_hits;
	/* 控制面（按事件） */
	uint64_t block_denied;
	uint64_t urpf_denied;
	uint64_t gate_denied;
	uint64_t policy_skip;
	uint64_t table_full;
	uint64_t verdict_drop_rejected;
	uint64_t req_pushed;
	uint64_t req_dropped;
	uint64_t txn_reentry;
	/* 表用量 */
	uint32_t allow_count;
	uint32_t protect_count;
	uint32_t block_live;
	uint32_t verdict_live;
};

/* 同步与进程状态（只读）。P1 无快照与 sync 线程（G-9、G-10）。 */
struct vpp_sdk_srcpolicy_sync_status {
	bool     proc_stalled;		/* sgcore-proc 心跳超过阈值 */
	uint64_t last_tick_age_ms;
	uint64_t urpf_ok_age_ms;	/* uRPF 状态距上次轮询的时间 */
	uint64_t req_dropped;
	bool     pending;		/* SDK 影子有待对账或 unsure 的条目 */
};

/* 告警（接口预留，R-7；插件侧待实现）。 */
enum vpp_sdk_srcpolicy_alert_kind {
	VPP_SDK_SRCPOLICY_ALERT_VERDICT_FULL = 1,
	VPP_SDK_SRCPOLICY_ALERT_VERDICT_RECOVERED = 2,
};

struct vpp_sdk_srcpolicy_alert {
	enum vpp_sdk_srcpolicy_alert_kind kind;
	uint32_t cap;
	uint32_t hyst_pct;
	uint64_t ts_ms;
};

/* 审计条目（接口预留，C-20；插件侧待实现）。 */
struct vpp_sdk_srcpolicy_audit_entry {
	uint64_t ts_ms;
	char     op[32];
	char     reason[VPP_SDK_SRCPOLICY_REASON_MAX + 1];
};

/* 回调类型（dump 回调持锁执行，只读；禁止在回调中调用写接口，R-17）。 */
typedef void (*vpp_sdk_srcpolicy_prefix_cb)(const struct vpp_sdk_srcpolicy_pfx_entry *e, void *arg);
typedef void (*vpp_sdk_srcpolicy_entry_cb)(const struct vpp_sdk_srcpolicy_entry *e, void *arg);
typedef void (*vpp_sdk_srcpolicy_verdict_cb)(const struct vpp_sdk_srcpolicy_verdict_entry *e, void *arg);
typedef void (*vpp_sdk_srcpolicy_alert_cb)(const struct vpp_sdk_srcpolicy_alert *a, void *arg);
typedef void (*vpp_sdk_srcpolicy_audit_cb)(const struct vpp_sdk_srcpolicy_audit_entry *e, void *arg);

/* ---------------- scanguard：扫描探测防护公共类型（v3.5） ---------------- */

/* 动作位图（与插件 SG_ACT_* 数值一致）。0x08 保留（原 LIMIT，扫描类不使用）。 */
#define VPP_SDK_SG_ACTION_ALERT		0x01
#define VPP_SDK_SG_ACTION_DROP		0x02
#define VPP_SDK_SG_ACTION_BLOCK		0x04
#define VPP_SDK_SG_ACTION_COPY_COUNT	0x10
#define VPP_SDK_SG_ACTION_ALL		0x17

/* 取值范围（02 §3、§7）。 */
#define VPP_SDK_SG_IFNAME_MAX		63	/* 不含结尾 NUL */
#define VPP_SDK_SG_REASON_MAX		63	/* 不含结尾 NUL；1..63 字节，无空白（C-16） */
#define VPP_SDK_SG_MAX_RATE_MIN		1
#define VPP_SDK_SG_MAX_RATE_MAX		10000
#define VPP_SDK_SG_WINDOW_MS_MIN	100
#define VPP_SDK_SG_WINDOW_MS_MAX	60000
#define VPP_SDK_SG_WINDOW_MS_DEFAULT	1000
#define VPP_SDK_SG_BLOCK_TIME_MIN_MIN	1
#define VPP_SDK_SG_BLOCK_TIME_MIN_MAX	1000
#define VPP_SDK_SG_BLOCK_TIME_MIN_DEFAULT 20
#define VPP_SDK_SG_ALERT_RATE_MIN	1
#define VPP_SDK_SG_ALERT_RATE_MAX	100000
#define VPP_SDK_SG_ALERT_RATE_DEFAULT	100
#define VPP_SDK_SG_DUMP_PAGE_MAX	256	/* 分页 dump 单次上限 */

/* 检测类（与插件 attack 字段一致：0 ip-sweep，1 port-scan）。 */
enum vpp_sdk_scanguard_attack {
	VPP_SDK_SG_IP_SWEEP = 0,
	VPP_SDK_SG_PORT_SCAN = 1,
	VPP_SDK_SG_ATTACK_MAX = 2,
};

/* 地址（网络序）。 */
struct vpp_sdk_scanguard_ip4 {
	uint8_t addr[4];
};

/* 攻击配置（configured）。 */
struct vpp_sdk_scanguard_attack_cfg {
	bool     enabled;
	uint8_t  actions;		/* VPP_SDK_SG_ACTION_* 位图 */
	uint32_t max_rate;		/* 窗口内不同目的数 */
	uint32_t window_ms;
	uint32_t block_time_min;
};

/* 挂起原因（effective 与 configured 的差异，02 §5.1）。 */
enum vpp_sdk_scanguard_suspend_reason {
	VPP_SDK_SG_SUSPEND_NONE = 0,
	VPP_SDK_SG_SUSPEND_AUTO_MITIGATION_OFF,	/* 紧急停用（SG-3） */
	VPP_SDK_SG_SUSPEND_AUTO_BLOCK_OFF,
	VPP_SDK_SG_SUSPEND_GATE_DENIED,
	VPP_SDK_SG_SUSPEND_URPF_DENIED,
	VPP_SDK_SG_SUSPEND_POLICY_SKIP,
	VPP_SDK_SG_SUSPEND_TABLE_FULL,
	VPP_SDK_SG_SUSPEND_SGCORE_UNAVAILABLE,
};

/* 攻击状态（effective，只读）。插件未提供 P-3 字段时，suspend_reason 等为 0。 */
struct vpp_sdk_scanguard_attack_status {
	uint8_t  effective_actions;
	bool     block_suspended;
	enum vpp_sdk_scanguard_suspend_reason suspend_reason;
	uint64_t degraded_since_ms;	/* 0 表示未降级 */
	uint64_t last_trigger_ms;	/* 0 表示从未触发 */
};

/* attack dump 条目：配置与状态。ifname 为插件接口名（SDK 端口表中的名称）。 */
struct vpp_sdk_scanguard_attack_entry {
	char     ifname[VPP_SDK_SG_IFNAME_MAX + 1];
	enum vpp_sdk_scanguard_attack attack;
	struct vpp_sdk_scanguard_attack_cfg cfg;
	struct vpp_sdk_scanguard_attack_status status;
};

/* 全局参数（scanguard 侧）。裁决上限与迟滞属于 srcpolicy（02 §1.1）。 */
struct vpp_sdk_scanguard_global {
	uint32_t alert_rate_per_s;
};

/* 能力（只读）。 */
struct vpp_sdk_scanguard_caps {
	uint32_t version;		/* 应等于 VPP_SDK_SCANGUARD_VERSION_EXPECT */
	uint32_t attack_mask;		/* bit0 ip-sweep，bit1 port-scan */
	uint32_t workers;
	bool     sgcore_available;
	uint32_t alert_rate_per_s;	/* 插件当前值 */
	uint32_t max_ifs;		/* P-6：接口数上限（影子与插件共同受限） */
	uint32_t alert_ring;		/* P-6：告警环深度 */
	uint32_t audit_retain;		/* P-6：审计保留条数（C-20，sgcore 参数） */
};

/* 统计（快照，无清零；口径见 01 §3.7）。 */
struct vpp_sdk_scanguard_stats {
	uint64_t triggered;
	uint64_t matched;
	uint64_t dropped;
	uint64_t copied;
	uint64_t alerted;
	uint64_t alert_dropped;
	uint64_t block_requested;
	uint64_t block_denied;		/* 子计数 */
	uint64_t table_full;
	uint64_t skipped_allow;
	uint64_t skipped_detected;
};

struct vpp_sdk_scanguard_stats_entry {
	char     ifname[VPP_SDK_SG_IFNAME_MAX + 1];
	enum vpp_sdk_scanguard_attack attack;
	struct vpp_sdk_scanguard_stats s;
};

/* 告警。kind 为 DETECT（scanguard 产生）或 VERDICT_*（sgcore 产生，02 §5.4）。 */
enum vpp_sdk_scanguard_alert_kind {
	VPP_SDK_SG_ALERT_DETECT = 0,
	VPP_SDK_SG_ALERT_VERDICT_FULL = 1,
	VPP_SDK_SG_ALERT_VERDICT_RECOVERED = 2,
};

struct vpp_sdk_scanguard_alert {
	enum vpp_sdk_scanguard_alert_kind kind;
	char     ifname[VPP_SDK_SG_IFNAME_MAX + 1];	/* DETECT 有效 */
	enum vpp_sdk_scanguard_attack attack;		/* DETECT 有效 */
	uint8_t  action;		/* DETECT：实际去向，VPP_SDK_SG_ACTION_* 位图 */
	struct vpp_sdk_scanguard_ip4 src;
	struct vpp_sdk_scanguard_ip4 dst;
	uint16_t dport;
	uint32_t count;
	uint32_t cap;			/* VERDICT_* 有效 */
	uint32_t hyst_pct;		/* VERDICT_* 有效：C-21 当前值 */
	uint64_t ts_ms;
	uint64_t degraded_since_ms;
};

/* 审计（C-20）：插件环形记录，事件推送与分页查询（P-8）。 */
enum vpp_sdk_scanguard_audit_op {
	VPP_SDK_SG_AUDIT_ATTACK_SET = 1,
	VPP_SDK_SG_AUDIT_IF_CLEAR,
	VPP_SDK_SG_AUDIT_GLOBAL_SET,
};

struct vpp_sdk_scanguard_audit {
	enum vpp_sdk_scanguard_audit_op op;
	uint64_t ts_ms;
	char     ifname[VPP_SDK_SG_IFNAME_MAX + 1];
	int      attack;		/* ATTACK_SET 有效，其它为 -1 */
	char     reason[VPP_SDK_SG_REASON_MAX + 1];
};

/* 回调（dump 持锁只读；alert 在 poll 中执行，不持锁）。 */
typedef void (*vpp_sdk_scanguard_attack_cb)(const struct vpp_sdk_scanguard_attack_entry *e, void *arg);
typedef void (*vpp_sdk_scanguard_stats_cb)(const struct vpp_sdk_scanguard_stats_entry *e, void *arg);
typedef void (*vpp_sdk_scanguard_alert_cb)(const struct vpp_sdk_scanguard_alert *a, void *arg);
typedef void (*vpp_sdk_scanguard_audit_cb)(const struct vpp_sdk_scanguard_audit *a, void *arg);

#endif /* VPP_SDK_TYPES_H */
