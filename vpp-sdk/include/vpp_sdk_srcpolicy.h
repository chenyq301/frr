/*
 * vpp_sdk_srcpolicy.h - sgcore 源策略（srcpolicy）SDK 公共函数。
 *
 * 类型见 vpp_sdk_types.h（T-2）。本头文件只声明函数。
 *
 * 语义（见 scanguard/05 §11.2、scanguard/02、scanguard/08）：
 *   - 所有写操作必须携带 reason（1..63 字节，不含空白与控制字符）；
 *   - 永久条目（expire_min=0 或 protect）进入影子，断线后重连重放；
 *     带老化的条目不进入影子（与华为一致，不持久化）；
 *   - 插件未连接（-ENODEV）：永久条目写入影子并返回 -ENODEV（待对账）；
 *   - 超时（-ETIMEDOUT）：结果未知，影子不更新，调用方可调用
 *     vpp_sdk_srcpolicy_reconcile() 以影子为准全量重放；
 *   - 功能未实现（phase 1 的 SYN_COMPLETE 门槛、插件缺失）返回 -ENOSYS；
 *   - dump 回调持锁执行，只读。
 */
#ifndef VPP_SDK_SRCPOLICY_H
#define VPP_SDK_SRCPOLICY_H

#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

/* ---- 能力与状态（只读） ---- */
int vpp_sdk_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out);
int vpp_sdk_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out);
int vpp_sdk_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out);

/* ---- 全局开关与参数 ---- */
int vpp_sdk_srcpolicy_auto_mitigation_set(bool on, const char *reason);
int vpp_sdk_srcpolicy_auto_mitigation_get(bool *on);
int vpp_sdk_srcpolicy_block_policy_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason);
int vpp_sdk_srcpolicy_block_policy_get(struct vpp_sdk_srcpolicy_block_policy *out);
int vpp_sdk_srcpolicy_global_set(const struct vpp_sdk_srcpolicy_global *g, const char *reason);
int vpp_sdk_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out);

/* ---- 白名单（allow，前缀） ---- */
int vpp_sdk_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason);
int vpp_sdk_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_allow_clear(const char *reason);
int vpp_sdk_srcpolicy_allow_dump(vpp_sdk_srcpolicy_prefix_cb cb, void *arg);

/* ---- 保护前缀（protect，不可被 BLOCK，永久） ---- */
int vpp_sdk_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
int vpp_sdk_srcpolicy_protect_clear(const char *reason);
int vpp_sdk_srcpolicy_protect_dump(vpp_sdk_srcpolicy_prefix_cb cb, void *arg);

/* ---- 黑名单（block，主机） ---- */
int vpp_sdk_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason);
int vpp_sdk_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason);
int vpp_sdk_srcpolicy_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason);
int vpp_sdk_srcpolicy_block_dump(vpp_sdk_srcpolicy_entry_cb cb, void *arg);

/* ---- 对账与影子 ---- */
int vpp_sdk_srcpolicy_reconcile(void);
bool vpp_sdk_srcpolicy_has_state(void);
bool vpp_sdk_srcpolicy_pending(void);
void vpp_sdk_srcpolicy_fini(void);

/* ---- 工具 ---- */
const char *vpp_sdk_srcpolicy_gate_name(uint32_t gate_mask, char *buf, size_t len);

#endif /* VPP_SDK_SRCPOLICY_H */
