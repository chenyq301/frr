// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_hal_srcpolicy.h - src-policy HAL 适配层声明
 *
 * 分层：
 *   zebra_switch_srcpolicy_cli.c / zebra_switch_srcpolicy.c（zebra 数据层）
 *     -> zebra_hal_srcpolicy_*（本层：错误码映射 + HSL 调用封装）
 *       -> hsl_sgcore_*（HSL 对象/期望状态适配层）
 *
 * 职责：
 *   - 把 HSL 状态码转换为 errno 返回给 zebra 数据层/CLI；
 *   - 不保存业务状态、不解析报文；
 *   - 黑名单总开关（firewall blacklist enable）按计划留在 P-2，
 *     本层当前不提供对应封装。
 */
#ifndef ZEBRA_SWITCH_HAL_SRCPOLICY_H
#define ZEBRA_SWITCH_HAL_SRCPOLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "hsl/hsl_sgcore.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 初始化/释放 HSL src-policy 对象层。 */
int zebra_hal_srcpolicy_init(void);
void zebra_hal_srcpolicy_fini(void);

/*
 * HSL 状态码 -> errno 负值。
 * 说明：CLI/zebra 层统一以负 errno 判断结果，0 表示成功。
 */
int zebra_hal_srcpolicy_errno(int hsl_rc);

/* ---------------- 黑名单 ---------------- */

int zebra_hal_srcpolicy_blacklist_add(const struct hsl_ip4 *addr,
				      uint32_t expire_min,
				      const char *reason);
int zebra_hal_srcpolicy_blacklist_del(const struct hsl_ip4 *addr,
				      const char *reason);
int zebra_hal_srcpolicy_blacklist_clear(enum hsl_sgcore_clear_scope scope,
					const char *reason);

/* 实时 dump（从插件读取，包含自动/临时条目）。 */
int zebra_hal_srcpolicy_blacklist_dump(hsl_sgcore_entry_cb cb, void *arg);
/* 期望状态 dump（永久手工条目，供 running-config）。 */
int zebra_hal_srcpolicy_blacklist_expected_dump(hsl_sgcore_entry_cb cb,
						void *arg);

/* ---------------- 白名单 ---------------- */

int zebra_hal_srcpolicy_whitelist_add(const struct hsl_prefix4 *prefix,
				      uint32_t expire_min,
				      const char *reason);
int zebra_hal_srcpolicy_whitelist_del(const struct hsl_prefix4 *prefix,
				      const char *reason);
int zebra_hal_srcpolicy_whitelist_clear(const char *reason);

int zebra_hal_srcpolicy_whitelist_dump(hsl_sgcore_prefix_cb cb, void *arg);
int zebra_hal_srcpolicy_whitelist_expected_dump(hsl_sgcore_prefix_cb cb,
						void *arg);

/* ---------------- 对账/状态（供恢复流程使用） ---------------- */

int zebra_hal_srcpolicy_reconcile(void);
bool zebra_hal_srcpolicy_pending(void);

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SWITCH_HAL_SRCPOLICY_H */
