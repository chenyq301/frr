// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_scanguard.h - scanguard（扫描探测防护）HSAI 边界。
 *
 * 分层位置：
 *   hsl/hsl_scanguard.c（FRR CLI 适配层）
 *     -> hsai_scanguard_*（本文件：与 vpp-sdk 一一对应的能力封装）
 *       -> vpp_sdk_scanguard_*（SDK：校验、影子、对账、下发）
 *
 * 设计原则（R-A：HSAI = SDK）：
 *   1. 本文件与 include/vpp_sdk_scanguard.h 的函数一一对应（29 个），
 *      函数名只把前缀 vpp_sdk_scanguard_ 换成 hsai_scanguard_；
 *   2. 参数、结构体、枚举、回调 typedef 全部直接使用 vpp_sdk_types.h，
 *      不复制定义；
 *   3. 返回值透传 SDK 的 0 / 负 errno，不做错误码转换；
 *   4. HSAI 不做业务判断、不保存状态；影子与重放由 SDK 负责；
 *   5. 本头文件不包含 vpp_sdk.h / vpp_sdk_scanguard.h / vapi/vlib 头，
 *      FRR/HSAI 侧只依赖纯类型头 vpp_sdk_types.h。
 *
 * 回调与锁约定：
 *   - dump 回调在 SDK 持锁期间执行，只能读；禁止在回调中调用任何 SDK
 *     写接口（HSL 侧已通过缓冲避免在回调中重入 SDK）；
 *   - alert/audit 回调在 poll() 锁外执行。
 *
 * 非 VPP 构建（未定义 HSL_USE_VPP_SDK）：
 *   - 读写/对账/预留/回调注册/分页接口统一返回 -ENOSYS；
 *   - available/attack_supported/has_state/pending 返回 false；
 *   - alert_dropped 返回 0；caps_get 清零后返回 -ENOSYS；
 *   - 工具函数使用本地纯实现，语义与 SDK 一致。
 */
#ifndef HSAI_SCANGUARD_H
#define HSAI_SCANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* 仅包含纯类型头；该路径由 zebra/subdir.am 无条件加入（vpp-sdk/include）。 */
#include "vpp_sdk_types.h"

/* ---------------- 能力 ---------------- */

/* 查询 SDK 是否已连接、握手完成、版本一致且至少有一类检测可用。 */
bool hsai_scanguard_available(void);
/* 查询当前插件是否支持指定检测类（依赖握手后的 attack_mask）。 */
bool hsai_scanguard_attack_supported(enum vpp_sdk_scanguard_attack attack);
/* 读取插件能力并完成版本协商。 */
int hsai_scanguard_caps_get(struct vpp_sdk_scanguard_caps *out);

/* ---------------- 全局（告警限速） ---------------- */

/* 设置全局告警限速（1..100000）；CLI v3.5 固定为 1/s，由 HSL 内部调用。 */
int hsai_scanguard_global_set(const struct vpp_sdk_scanguard_global *g,
			      const char *reason);
/* 读取插件当前全局告警限速。 */
int hsai_scanguard_global_get(struct vpp_sdk_scanguard_global *out);

/* ---------------- 攻击配置（按接口与检测类） ---------------- */

/* 整组替换某接口某检测类配置；未知接口返回 -ENODEV（不写影子）。 */
int hsai_scanguard_attack_set(const char *ifname,
			      enum vpp_sdk_scanguard_attack attack,
			      const struct vpp_sdk_scanguard_attack_cfg *cfg,
			      const char *reason);
/* 读取某接口某检测类配置；无配置返回 -ENOENT。 */
int hsai_scanguard_attack_get(const char *ifname,
			      enum vpp_sdk_scanguard_attack attack,
			      struct vpp_sdk_scanguard_attack_cfg *out);
/* 读取某接口某检测类的 effective 状态与挂起原因。 */
int hsai_scanguard_attack_status_get(const char *ifname,
				     enum vpp_sdk_scanguard_attack attack,
				     struct vpp_sdk_scanguard_attack_status *out);
/* 分页查询所有已配置行；max 取值 1..256；*next 为 0 表示到末尾。 */
int hsai_scanguard_attack_dump(uint32_t start, uint32_t max,
			       vpp_sdk_scanguard_attack_cb cb, void *arg,
			       uint32_t *next);
/* 清除某接口的两类检测配置。 */
int hsai_scanguard_if_clear(const char *ifname, const char *reason);

/* ---------------- 统计 ---------------- */

/* 读取某接口某检测类统计快照（无清零）。 */
int hsai_scanguard_stats_get(const char *ifname,
			     enum vpp_sdk_scanguard_attack attack,
			     struct vpp_sdk_scanguard_stats *out);
/* 分页查询统计快照；max 取值 1..256；*next 为 0 表示到末尾。 */
int hsai_scanguard_stats_dump(uint32_t start, uint32_t max,
			      vpp_sdk_scanguard_stats_cb cb, void *arg,
			      uint32_t *next);

/* ---------------- 告警与审计 ---------------- */

/* 注册/取消告警回调（回调在 poll() 锁外执行）。 */
int hsai_scanguard_alert_register(vpp_sdk_scanguard_alert_cb cb, void *arg);
int hsai_scanguard_alert_unregister(void);
/* 投递 SDK 队列中已到达的告警/审计事件。 */
int hsai_scanguard_poll(uint32_t timeout_ms);
/* 返回 SDK 告警队列因满而丢弃的条数。 */
uint64_t hsai_scanguard_alert_dropped(void);
/* 注册/取消审计回调。 */
int hsai_scanguard_audit_register(vpp_sdk_scanguard_audit_cb cb, void *arg);
int hsai_scanguard_audit_unregister(void);
/* 分页查询审计环；max 取值 1..256；*next 为 0 表示到末尾。 */
int hsai_scanguard_audit_dump(uint32_t start, uint32_t max,
			      vpp_sdk_scanguard_audit_cb cb, void *arg,
			      uint32_t *next);

/* ---------------- 导入与对账 ---------------- */

/* 影子为空时从插件导入配置；影子非空返回 -EBUSY。 */
int hsai_scanguard_import(void);
/* 握手后按影子重放（幂等）；unsure 项先读回核对。 */
int hsai_scanguard_reconcile(void);
/* 影子是否有内容。 */
bool hsai_scanguard_has_state(void);
/* 影子是否有待对账或 unsure 内容。 */
bool hsai_scanguard_pending(void);
/* 清空 SDK 影子；confirm 必须为 true，否则返回 -EINVAL。 */
int hsai_scanguard_reset_shadow(bool confirm);

/* ---------------- 工具 ---------------- */

/* 检测类枚举转名称（ip-sweep/port-scan）；未知返回 NULL。 */
const char *hsai_scanguard_attack_name(enum vpp_sdk_scanguard_attack attack);
/* 检测类名称转枚举；未知名返回 -EINVAL。 */
int hsai_scanguard_attack_from_name(const char *name,
				    enum vpp_sdk_scanguard_attack *out);
/* 动作位图转文本（alert/drop/block/copy-count）；空位图为 none。 */
const char *hsai_scanguard_action_str(uint8_t actions, char *buf,
				      size_t len);
/* 校验动作位图；SDK 语义保留 copy-count，HSL 业务层会额外裁剪。 */
int hsai_scanguard_action_validate(enum vpp_sdk_scanguard_attack attack,
				   uint8_t actions);
/* 挂起原因枚举转文本；未知返回 unknown。 */
const char *hsai_scanguard_suspend_reason_str(
	enum vpp_sdk_scanguard_suspend_reason r);

#endif /* HSAI_SCANGUARD_H */
