/*
 * vpp_sdk_scanguard.h - scanguard（扫描探测防护）SDK 公共函数（v3.5）。
 *
 * 类型见 vpp_sdk_types.h。依据：scanguard/02-VPP-SDK接口设计.md（v3.5）。
 *
 * 语义：
 *   - 接口以 ifname 寻址；未知接口返回 -ENODEV（不写影子）；
 *   - 所有写操作必须携带 reason（1..63 字节，无空白与控制字符，C-16）；
 *   - 未连接（-ENODEV）：写入影子并标记 pending，连接后 reconcile() 重放；
 *   - 超时（-ETIMEDOUT）：结果未知，attack_set 标记 unsure，reconcile() 重发（幂等）；
 *   - 版本不一致：写操作返回 -ENOSYS，读操作可用；
 *   - 列表接口分页（max 1..256），回调持锁只读；alert 回调在 poll() 中执行，不持锁；
 *   - 持久 DROP 裁决与 BLOCK 名单、门槛、紧急停用不在本模块：见 vpp_sdk_srcpolicy.h。
 */
#ifndef VPP_SDK_SCANGUARD_H
#define VPP_SDK_SCANGUARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

/* ---- 能力 ---- */
bool vpp_sdk_scanguard_available(void);
bool vpp_sdk_scanguard_attack_supported(enum vpp_sdk_scanguard_attack attack);
int vpp_sdk_scanguard_caps_get(struct vpp_sdk_scanguard_caps *out);

/* ---- 全局（告警限速） ---- */
int vpp_sdk_scanguard_global_set(const struct vpp_sdk_scanguard_global *g, const char *reason);
int vpp_sdk_scanguard_global_get(struct vpp_sdk_scanguard_global *out);

/* ---- 攻击配置（按接口与检测类） ---- */
int vpp_sdk_scanguard_attack_set(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				 const struct vpp_sdk_scanguard_attack_cfg *cfg, const char *reason);
int vpp_sdk_scanguard_attack_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				 struct vpp_sdk_scanguard_attack_cfg *out);
int vpp_sdk_scanguard_attack_status_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
					struct vpp_sdk_scanguard_attack_status *out);
int vpp_sdk_scanguard_attack_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_attack_cb cb, void *arg,
				  uint32_t *next);	/* 分页：序号为已配置行的顺序（接口、类） */
int vpp_sdk_scanguard_if_clear(const char *ifname, const char *reason);

/* ---- 统计 ---- */
int vpp_sdk_scanguard_stats_get(const char *ifname, enum vpp_sdk_scanguard_attack attack,
				struct vpp_sdk_scanguard_stats *out);
int vpp_sdk_scanguard_stats_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_stats_cb cb, void *arg,
				 uint32_t *next);

/* ---- 告警与审计 ---- */
int      vpp_sdk_scanguard_alert_register(vpp_sdk_scanguard_alert_cb cb, void *arg);
int      vpp_sdk_scanguard_alert_unregister(void);
int      vpp_sdk_scanguard_poll(uint32_t timeout_ms);
uint64_t vpp_sdk_scanguard_alert_dropped(void);
int      vpp_sdk_scanguard_audit_register(vpp_sdk_scanguard_audit_cb cb, void *arg);
int      vpp_sdk_scanguard_audit_unregister(void);
int      vpp_sdk_scanguard_audit_dump(uint32_t start, uint32_t max, vpp_sdk_scanguard_audit_cb cb, void *arg,
				      uint32_t *next);

/* ---- 导入与对账（02 §6） ---- */
int  vpp_sdk_scanguard_import(void);		/* 影子为空时从插件导入；否则 -EBUSY */
int  vpp_sdk_scanguard_reconcile(void);
bool vpp_sdk_scanguard_has_state(void);
bool vpp_sdk_scanguard_pending(void);
int  vpp_sdk_scanguard_reset_shadow(bool confirm);	/* confirm=false 返回 -EINVAL */

/* ---- 工具 ---- */
const char *vpp_sdk_scanguard_attack_name(enum vpp_sdk_scanguard_attack attack);
int vpp_sdk_scanguard_attack_from_name(const char *name, enum vpp_sdk_scanguard_attack *out);
const char *vpp_sdk_scanguard_action_str(uint8_t actions, char *buf, size_t len);
int vpp_sdk_scanguard_action_validate(enum vpp_sdk_scanguard_attack attack, uint8_t actions);
const char *vpp_sdk_scanguard_suspend_reason_str(enum vpp_sdk_scanguard_suspend_reason r);

#endif /* VPP_SDK_SCANGUARD_H */
