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
 * 当前内容（T-2）：sgcore 源策略（srcpolicy）的公共类型，对应
 *   scanguard/05-统一源策略与协同设计.md §11.2 与 scanguard/09 设计报告。
 *   scanguard v3 攻击类型仍由 vpp_sdk.h 中的 v1 定义承载，待实现阶段整体替换。
 */
#ifndef VPP_SDK_TYPES_H
#define VPP_SDK_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---------------- srcpolicy：源策略（sgcore）公共类型 ---------------- */

/* 源验证门槛位图（gate_mask）。0 表示 none：不做源验证，必须携带 reason。 */
#define VPP_SDK_SRCPOLICY_GATE_NONE		0x00u
#define VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE	0x01u	/* phase 2；phase 1 返回 -ENOSYS */
#define VPP_SDK_SRCPOLICY_GATE_URPF_STRICT	0x02u
#define VPP_SDK_SRCPOLICY_GATE_MASK_ALL		0x03u

/* 取值范围（与 05 §5、§6 及 CLI 08 一致）。 */
#define VPP_SDK_SRCPOLICY_REASON_MAX		63	/* 不含结尾 NUL */
#define VPP_SDK_SRCPOLICY_EXPIRE_MIN_MAX	1000	/* 分钟；0 表示永久 */
#define VPP_SDK_SRCPOLICY_LIMIT_PPS_MIN		1
#define VPP_SDK_SRCPOLICY_LIMIT_PPS_MAX		1000000
#define VPP_SDK_SRCPOLICY_SYNC_PERIOD_MS_MIN	1
#define VPP_SDK_SRCPOLICY_SYNC_PERIOD_MS_MAX	1000
#define VPP_SDK_SRCPOLICY_PREFIX_LEN_MAX	32

/* 设计默认容量（运行时以 caps 为准）。 */
#define VPP_SDK_SRCPOLICY_ALLOW_SIZE_DEFAULT	4096
#define VPP_SDK_SRCPOLICY_PROTECT_SIZE_DEFAULT	4096
#define VPP_SDK_SRCPOLICY_BLOCK_SIZE_DEFAULT	16384

/* 主机地址（IPv4，网络序）。用于 block 条目。 */
struct vpp_sdk_srcpolicy_ip4 {
	uint8_t addr[4];
};

/*
 * IPv4 前缀（用于 allow、protect）。
 *   addr : 网络序；主机位必须为 0（SDK 与插件都校验，见 test_srcpolicy_types）。
 *   len  : 0..32。
 */
struct vpp_sdk_srcpolicy_prefix {
	uint8_t addr[4];
	uint8_t len;
};

/* 清除范围（对应 CLI：clear firewall blacklist auto|manual；no firewall blacklist all）。 */
enum vpp_sdk_srcpolicy_clear_scope {
	VPP_SDK_SRCPOLICY_CLEAR_MANUAL = 0,	/* 只清手工条目 */
	VPP_SDK_SRCPOLICY_CLEAR_AUTO = 1,	/* 只清自动条目 */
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
 * 全局参数（全量替换）。
 *   limit_pps      : 仅供 ddosguard 源级 LIMIT 使用（05 §6），扫描类不使用。
 *   sync_period_ms : worker_sync 发布周期，默认 20。
 */
struct vpp_sdk_srcpolicy_global {
	uint32_t limit_pps;
	uint32_t sync_period_ms;
};

/* 能力（只读，启动参数与插件常量）。 */
struct vpp_sdk_srcpolicy_caps {
	uint32_t version;
	uint32_t workers;
	uint32_t sync_cpu;
	uint32_t allow_size;
	uint32_t protect_size;
	uint32_t block_size;
	uint32_t src_table_size;
	uint64_t sync_elem_budget;
	uint64_t worker_elem_budget;
};

/* block 条目（dump 结果）。reason 为最近一次写入的原因，NUL 结尾。 */
struct vpp_sdk_srcpolicy_entry {
	struct vpp_sdk_srcpolicy_ip4 addr;
	bool     permanent;		/* true 时 remaining_s 为 0 */
	uint32_t remaining_s;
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

/* 统计（只读快照，无清零；口径见 scanguard/05 §11.1）。 */
struct vpp_sdk_srcpolicy_stats {
	uint64_t allow_hits;
	uint64_t block_hits;
	uint64_t block_denied;
	uint64_t urpf_denied;
	uint64_t gate_denied;
	uint64_t policy_skip;
	uint64_t table_full;
	uint64_t sgcore_unavailable;
};

/* worker_sync 状态（只读）。 */
struct vpp_sdk_srcpolicy_sync_status {
	bool     stalled;		/* 心跳超过 sync_stall_ms */
	uint64_t heartbeat_age_ms;
	uint64_t snap_version;
	uint32_t retire_pending;	/* 尚未回收的旧快照数 */
	uint64_t urpf_ok_age_ms;	/* uRPF 状态距上次轮询的时间 */
	uint64_t sync_dropped;		/* 事件环满丢弃的批数 */
	uint64_t block_req_dropped;	/* 阻断请求环满丢弃数 */
};

/* 回调类型（dump 回调持锁执行，只读，见 scanguard/02 §3.4）。 */
typedef void (*vpp_sdk_srcpolicy_prefix_cb)(const struct vpp_sdk_srcpolicy_pfx_entry *e, void *arg);
typedef void (*vpp_sdk_srcpolicy_entry_cb)(const struct vpp_sdk_srcpolicy_entry *e, void *arg);

#endif /* VPP_SDK_TYPES_H */
