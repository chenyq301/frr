// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_srcpolicy.h - sgcore 源策略（srcpolicy）HSAI 边界。
 *
 * 分层位置：
 *   hsl/hsl_sgcore.c（FRR CLI 适配层）
 *     -> hsai_srcpolicy_*（本文件：与 vpp-sdk 一一对应的能力封装）
 *       -> vpp_sdk_srcpolicy_*（SDK：校验、影子、对账、下发）
 *
 * 设计原则（R-A：HSAI = SDK）：
 *   1. 本文件与 include/vpp_sdk_srcpolicy.h 的函数一一对应（34 个），
 *      函数名只把前缀 vpp_sdk_srcpolicy_ 换成 hsai_srcpolicy_；
 *   2. 参数、结构体、枚举、回调 typedef 全部直接使用 vpp_sdk_types.h，
 *      不复制定义；
 *   3. 返回值透传 SDK 的 0 / 负 errno，不做错误码转换；
 *   4. HSAI 不做业务判断、不保存状态；影子与重放由 SDK 负责；
 *   5. 本头文件不包含 vpp_sdk.h / vpp_sdk_srcpolicy.h / vapi/vlib 头，
 *      FRR/HSAI 侧只依赖纯类型头 vpp_sdk_types.h。
 *
 * 回调与锁约定：
 *   - dump 回调在 SDK 持锁期间执行，只能读；禁止在回调中调用任何 SDK
 *     写接口（HSL 侧已通过缓冲避免在回调中重入 SDK）；
 *   - alert/audit 回调（当前 SDK 预留返回 -ENOSYS）在 poll 锁外执行。
 *
 * 非 VPP 构建（未定义 HSL_USE_VPP_SDK）：
 *   - 写/读/对账/预留接口统一返回 -ENOSYS；
 *   - has_state/pending 返回 false；caps_get 清零后返回 -ENOSYS；
 *   - gate_name 使用本地纯字符串实现，保证 CLI 展示可用。
 */
#ifndef HSAI_SRCPOLICY_H
#define HSAI_SRCPOLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 仅包含纯类型头；该路径由 zebra/subdir.am 无条件加入（vpp-sdk/include）。 */
#include "vpp_sdk_types.h"

/* ---------------- 初始化与全局参数 ---------------- */

/*
 * 初始化 srcpolicy（仅一次；连接后重复调用由 SDK 返回 -EBUSY）。
 * cfg 为 NULL 时全部取 SDK 默认值；未连接时写入影子并返回 -ENODEV。
 */
int hsai_srcpolicy_init(const struct vpp_sdk_srcpolicy_config *cfg,
			const char *reason);

/* 全量替换三个全局参数（裁决上限、审计保留、恢复迟滞）。 */
int hsai_srcpolicy_global_set(const struct vpp_sdk_srcpolicy_global *g,
			      const char *reason);
/* 读取插件当前全局参数。 */
int hsai_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out);

/* ---------------- 能力与状态（只读） ---------------- */

/* 读取插件能力并执行版本协商（sgcore_available 结果同时刷新）。 */
int hsai_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out);
/* 读取同步状态（心跳、uRPF 年龄、请求丢弃、SDK 影子 pending）。 */
int hsai_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out);
/* 读取统计快照（无清零）。 */
int hsai_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out);

/* ---------------- 开关与门槛 ---------------- */

/* 紧急停用开关（保留 SDK 能力；当前 FRR CLI 不暴露）。 */
int hsai_srcpolicy_auto_mitigation_set(bool on, const char *reason);
int hsai_srcpolicy_auto_mitigation_get(bool *on);

/* BLOCK 许可与门槛（gate_mask 见 VPP_SDK_SRCPOLICY_GATE_*）。 */
int hsai_srcpolicy_block_policy_set(
	const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason);
int hsai_srcpolicy_block_policy_get(
	struct vpp_sdk_srcpolicy_block_policy *out);

/* ---------------- 白名单（allow）与保护前缀（protect） ---------------- */

/* allow_add：expire_min 0 为永久，1..1000 分钟；冲突返回 -EEXIST。 */
int hsai_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p,
			     uint32_t expire_min, const char *reason);
/* allow_del：条目不存在返回 -ENOENT。 */
int hsai_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p,
			     const char *reason);
/* allow_clear：清空全部白名单并同步清理 SDK 影子中的永久项。 */
int hsai_srcpolicy_allow_clear(const char *reason);
/* allow_dump：分页查询；max 取值 1..256；*next 为 0 表示到末尾。 */
int hsai_srcpolicy_allow_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
			      uint32_t *next);

/* protect_*：保护前缀永久生效、不可被 BLOCK（无过期时间参数）。 */
int hsai_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p,
			       const char *reason);
int hsai_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p,
			       const char *reason);
/* protect_clear 保留 SDK 能力（当前 FRR CLI 只有逐条删除，不使用本函数）。 */
int hsai_srcpolicy_protect_clear(const char *reason);
int hsai_srcpolicy_protect_dump(uint32_t start, uint32_t max,
				vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
				uint32_t *next);

/* ---------------- 黑名单（block，主机地址） ---------------- */

/* block_add：expire_min 0 为永久，1..1000 分钟；与白名单/保护冲突 -EEXIST，
 * 表满 -ENOSPC；重复添加由 SDK 更新条目。 */
int hsai_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr,
			     uint32_t expire_min, const char *reason);
int hsai_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr,
			     const char *reason);
/* block_clear：MANUAL 只清手工；AUTO 只清自动（不动影子）；ALL 清全部。 */
int hsai_srcpolicy_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope,
			       const char *reason);
int hsai_srcpolicy_block_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_entry_cb cb, void *arg,
			      uint32_t *next);

/* ---------------- 持久 DROP 裁决（verdict，不进入影子） ---------------- */

/* verdict_dump：分页查询裁决条目。 */
int hsai_srcpolicy_verdict_dump(uint32_t start, uint32_t max,
				vpp_sdk_srcpolicy_verdict_cb cb, void *arg,
				uint32_t *next);
/* verdict_usage_get：读取裁决表用量（live/cap/full/recover_at/hyst/rejected）。 */
int hsai_srcpolicy_verdict_usage_get(
	struct vpp_sdk_srcpolicy_verdict_usage *out);
/* verdict_clear：all=true 才能清全部；all=false 时按接口/检测类/源过滤，
 * 三个条件全为“任意”返回 -EINVAL；无匹配返回 -ENOENT。 */
int hsai_srcpolicy_verdict_clear(
	const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *reason);

/* ---------------- 告警与审计（SDK 预留，当前返回 -ENOSYS） ---------------- */

int hsai_srcpolicy_alert_register(vpp_sdk_srcpolicy_alert_cb cb, void *arg);
int hsai_srcpolicy_poll(uint32_t timeout_ms);
int hsai_srcpolicy_audit_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_audit_cb cb, void *arg,
			      uint32_t *next);

/* ---------------- 对账与影子 ---------------- */

/* reconcile：按 SDK 影子重放；unsure 条目先读回核对。 */
int hsai_srcpolicy_reconcile(void);
/* reconcile_full：额外清理插件中多出的永久手工条目（保留 SDK 能力）。 */
int hsai_srcpolicy_reconcile_full(void);
/* has_state：SDK 影子是否有内容。 */
bool hsai_srcpolicy_has_state(void);
/* pending：SDK 影子是否有待对账或 unsure 内容。 */
bool hsai_srcpolicy_pending(void);
/* reset_shadow：清空 SDK 影子；confirm 必须为 true，否则返回 -EINVAL。 */
int hsai_srcpolicy_reset_shadow(bool confirm);

/* ---------------- 工具 ---------------- */

/* gate_name：把 gate_mask 转为可读字符串（none/urpf-strict/syn-complete）。
 * buf 为 NULL 或 len 为 0 返回 NULL。 */
const char *hsai_srcpolicy_gate_name(uint32_t gate_mask, char *buf,
				     size_t len);

#endif /* HSAI_SRCPOLICY_H */
