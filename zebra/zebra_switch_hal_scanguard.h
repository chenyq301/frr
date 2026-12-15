// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_hal_scanguard.h - scanguard HAL 适配层声明
 *
 * 分层：
 *   zebra_switch_scanguard_cli.c（CLI）
 *     -> zebra_switch_scanguard.c（zebra 数据层：参数校验/行转换）
 *       -> zebra_hal_scanguard_*（本层：错误码映射 + HSL 调用封装）
 *         -> hsl_fwzone_* / hsl_scanguard_* / hsl_sgcore_*（HSL 对象层）
 *
 * 职责：
 *   - 把 HSL 状态码转换为 errno 返回给 zebra 数据层/CLI；
 *   - 不保存业务状态、不解析报文；
 *   - profile/zone 共享对象走 hsl_fwzone；攻击配置/状态/统计/审计走
 *     hsl_scanguard；BLOCK urpf-strict/裁决/同步状态走 hsl_sgcore。
 */
#ifndef ZEBRA_SWITCH_HAL_SCANGUARD_H
#define ZEBRA_SWITCH_HAL_SCANGUARD_H

#include <stdbool.h>
#include <stdint.h>

#include "hsl/hsl_fwzone.h"
#include "hsl/hsl_scanguard.h"
#include "hsl/hsl_sgcore.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 初始化/释放 HSL scanguard 对象层（调用前须先完成 hsl_sgcore_init）。 */
int zebra_hal_scanguard_init(void);
void zebra_hal_scanguard_fini(void);

/* HSL 状态码 -> errno 负值；0 表示成功。 */
int zebra_hal_scanguard_errno(int hsl_rc);

/* 对账与 pending（顺序：先 sgcore 后 scanguard）。 */
int zebra_hal_scanguard_reconcile(void);
bool zebra_hal_scanguard_pending(void);

/* ---------------- profile / zone（hsl_fwzone） ---------------- */

int zebra_hal_scanguard_profile_create(const char *name);
int zebra_hal_scanguard_profile_delete(const char *name);
int zebra_hal_scanguard_profile_set_desc(const char *name, const char *desc);
int zebra_hal_scanguard_profile_dump(hsl_fwzone_profile_cb cb, void *arg);

int zebra_hal_scanguard_zone_create(const char *name);
int zebra_hal_scanguard_zone_delete(const char *name);
int zebra_hal_scanguard_zone_set_priority(const char *name, uint16_t prio);
int zebra_hal_scanguard_zone_add_if(const char *zone, const char *ifname);
int zebra_hal_scanguard_zone_del_if(const char *zone, const char *ifname);
int zebra_hal_scanguard_zone_bind_profile(const char *zone,
					  const char *profile);
int zebra_hal_scanguard_zone_unbind_profile(const char *zone);
int zebra_hal_scanguard_zone_dump(hsl_fwzone_zone_cb cb, void *arg);
int zebra_hal_scanguard_zone_find(const char *name);
int zebra_hal_scanguard_zone_profile_idx(int zone_idx);
int zebra_hal_scanguard_zone_if_foreach(int zone_idx,
					void (*fn)(const char *, void *),
					void *arg);

/* ---------------- profile 攻击配置 ---------------- */

int zebra_hal_scanguard_attack_enable(const char *profile,
				      enum hsl_sg_attack attack,
				      bool enable);
int zebra_hal_scanguard_attack_set_max_rate(const char *profile,
					    enum hsl_sg_attack attack,
					    uint32_t max_rate);
int zebra_hal_scanguard_attack_set_block_time(const char *profile,
					      enum hsl_sg_attack attack,
					      uint32_t block_time_min);
int zebra_hal_scanguard_attack_action_add(const char *profile,
					  enum hsl_sg_attack attack,
					  uint8_t action);
int zebra_hal_scanguard_attack_action_del(const char *profile,
					  enum hsl_sg_attack attack,
					  uint8_t action);
int zebra_hal_scanguard_attack_clear(const char *profile,
				     enum hsl_sg_attack attack);
int zebra_hal_scanguard_attack_get(const char *profile,
				   enum hsl_sg_attack attack,
				   struct hsl_scanguard_attack_cfg *out);

/* ---------------- 查询（status/stats/if_state/audit） ---------------- */

int zebra_hal_scanguard_attack_status_get(
	const char *ifname, enum hsl_sg_attack attack,
	struct hsl_scanguard_attack_status *out);
int zebra_hal_scanguard_attack_dump(hsl_scanguard_attack_cb cb, void *arg);
int zebra_hal_scanguard_stats_get(const char *ifname, enum hsl_sg_attack attack,
				  struct hsl_scanguard_stats *out);
int zebra_hal_scanguard_stats_dump(hsl_scanguard_stats_cb cb, void *arg);
int zebra_hal_scanguard_if_state_get(const char *ifname,
				     struct hsl_scanguard_if_state *out);
int zebra_hal_scanguard_audit_dump(hsl_scanguard_audit_cb cb, void *arg);

/* ---------------- BLOCK urpf-strict（hsl_sgcore） ---------------- */

int zebra_hal_scanguard_block_urpf_strict_set(bool enable,
					      const char *reason);
int zebra_hal_scanguard_block_urpf_strict_get(bool *enable);
int zebra_hal_scanguard_block_get(struct hsl_sgcore_block_policy *out);

/* ---------------- 持久裁决与同步状态（hsl_sgcore） ---------------- */

int zebra_hal_scanguard_verdict_usage_get(
	struct hsl_sgcore_verdict_usage *out);
int zebra_hal_scanguard_verdict_dump(hsl_sgcore_verdict_cb cb, void *arg,
				     const struct hsl_sgcore_verdict_filter *f);
int zebra_hal_scanguard_sgcore_stats_get(struct hsl_sgcore_stats *out);
int zebra_hal_scanguard_sgcore_sync_status_get(
	struct hsl_sgcore_sync_status *out);

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SWITCH_HAL_SCANGUARD_H */
