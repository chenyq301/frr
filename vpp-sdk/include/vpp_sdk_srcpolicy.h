/*
 * vpp_sdk_srcpolicy.h - sgcore 源策略（srcpolicy）SDK 公共函数。
 *
 * 类型见 vpp_sdk_types.h。本头文件只声明函数。
 * 依据：srcpolicy/06-SDK-API设计.md v1.1（§11 为准），评审见 07-SDK-API评审报告.md。
 *
 * 语义：
 *   - 所有写操作必须携带 reason（1..63 字节，不含空白与控制字符，C-16）；
 *   - 永久条目（expire_min=0 或 protect）进入影子；带老化的条目不进入影子（与华为一致）；
 *     裁决表（verdict）不进入影子；
 *   - init() 只调用一次，连接后再次调用返回 -EBUSY；之后的修改用 global_set()；
 *   - 插件未连接（-ENODEV）：条目写入影子并标记待对账，返回 -ENODEV；
 *   - 超时（-ETIMEDOUT）：结果未知，条目标记为 unsure，由 reconcile() 读回核对；
 *   - 连接恢复后默认执行 reconcile_full()（全量对账）；
 *   - 版本不一致：写操作返回 -ENOSYS，读操作可用；
 *   - 清除类接口同步清理影子中对应的永久条目；block_clear(AUTO) 不影响影子；
 *   - 功能未实现（SYN_COMPLETE 门槛、插件缺失、告警与审计未实现）返回 -ENOSYS；
 *   - dump 回调持锁执行，只读；分页 dump 单次上限 VPP_SDK_SRCPOLICY_DUMP_PAGE_MAX；
 *   - sw_if_index 使用 VPP_SDK_SRCPOLICY_IF_ANY（0xFFFFFFFF）表示任意接口；
 *   - 与 scanguard 联动的 -EPERM（auto_block 未开启）不由本文件的 block 接口返回。
 */
#ifndef VPP_SDK_SRCPOLICY_H
#define VPP_SDK_SRCPOLICY_H

#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

/* ---- 初始化（仅一次，连接前可调用，§11.1） ---- */
int vpp_sdk_srcpolicy_init(const struct vpp_sdk_srcpolicy_config *cfg, const char *reason);

/* ---- 全局参数（连接后修改，全量替换，§11.1） ---- */
int vpp_sdk_srcpolicy_global_set(const struct vpp_sdk_srcpolicy_global *g, const char *reason);
int vpp_sdk_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out);

/* ---- 能力与状态（只读） ---- */
int vpp_sdk_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out);
int vpp_sdk_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out);
int vpp_sdk_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out);

/* ---- 开关与门槛 ---- */
int vpp_sdk_srcpolicy_auto_mitigation_set(bool on, const char *reason);
int vpp_sdk_srcpolicy_auto_mitigation_get(bool *on);
int vpp_sdk_srcpolicy_block_policy_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason);
int vpp_sdk_srcpolicy_block_policy_get(struct vpp_sdk_srcpolicy_block_policy *out);

/*
 * ---- 白名单（allow，前缀）与保护前缀（protect，永久） ----
 * expire_min 范围 0..1000（0 为永久）；与手工 block 冲突返回 -EEXIST。
 * 分页 dump：返回本次写入的行数；*next 为下一个起始下标，到末尾时为 0。
 */
int vpp_sdk_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason);
int vpp_sdk_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_allow_clear(const char *reason);
int vpp_sdk_srcpolicy_allow_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb, void *arg, uint32_t *next);

int vpp_sdk_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_protect_clear(const char *reason);
int vpp_sdk_srcpolicy_protect_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb, void *arg, uint32_t *next);

/*
 * ---- 黑名单（block，主机） ----
 * expire_min 0..1000；重复添加只延长不缩短（缩短需先删除再添加，R-9）；
 * 与 allow、protect 覆盖冲突返回 -EEXIST；表满手工添加返回 -ENOSPC。
 * block_clear: MANUAL 只清手工；AUTO 只清自动（不影响影子）；ALL 清全部。
 */
int vpp_sdk_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason);
int vpp_sdk_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason);
int vpp_sdk_srcpolicy_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason);
int vpp_sdk_srcpolicy_block_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_entry_cb cb, void *arg, uint32_t *next);

/*
 * ---- 持久 DROP 裁决（不进入影子） ----
 * verdict_clear 必须携带 reason；过滤条件见 vpp_sdk_srcpolicy_verdict_filter（R-3）。
 */
int vpp_sdk_srcpolicy_verdict_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_verdict_cb cb, void *arg, uint32_t *next);
int vpp_sdk_srcpolicy_verdict_usage_get(struct vpp_sdk_srcpolicy_verdict_usage *out);
int vpp_sdk_srcpolicy_verdict_clear(const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *reason);

/* ---- 告警与审计（接口预留，R-7；插件侧待实现，未实现前返回 -ENOSYS） ---- */
int vpp_sdk_srcpolicy_alert_register(vpp_sdk_srcpolicy_alert_cb cb, void *arg);
int vpp_sdk_srcpolicy_poll(uint32_t timeout_ms);
int vpp_sdk_srcpolicy_audit_dump(uint32_t start, uint32_t max, vpp_sdk_srcpolicy_audit_cb cb, void *arg, uint32_t *next);

/* ---- 对账与影子（§11.3） ---- */
/* reconcile：按影子重放；unsure 条目先读回核对。 */
int vpp_sdk_srcpolicy_reconcile(void);
/* reconcile_full：dump 插件手工条目，删除影子中不存在的条目，补齐缺失条目；自动条目不处理。 */
int vpp_sdk_srcpolicy_reconcile_full(void);
bool vpp_sdk_srcpolicy_has_state(void);
bool vpp_sdk_srcpolicy_pending(void);
/* reset_shadow：清空影子。confirm 必须为 true，否则返回 -EINVAL（R-11）。 */
int vpp_sdk_srcpolicy_reset_shadow(bool confirm);

/* ---- 工具 ---- */
const char *vpp_sdk_srcpolicy_gate_name(uint32_t gate_mask, char *buf, size_t len);

#endif /* VPP_SDK_SRCPOLICY_H */
