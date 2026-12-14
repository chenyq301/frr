/*
 * vpp_sdk_srcpolicy_internal.h - srcpolicy 业务层与后端的内部接口。
 *
 * 业务层（vpp_sdk_srcpolicy.c）只通过 struct vpp_sdk_srcpolicy_ops 访问插件：
 *   - 生产：vpp_sdk_srcpolicy_be.c 提供的 vapi 后端（当前为 -ENOSYS 桩，
 *     待 sgcore .api 生成后替换，见 srcpolicy/05-研制总结.md）；
 *   - 测试：tests/mock_srcpolicy.c 注入内存实现。
 */
#ifndef VPP_SDK_SRCPOLICY_INTERNAL_H
#define VPP_SDK_SRCPOLICY_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

struct vpp_sdk_srcpolicy_ops {
	int (*caps_get)(struct vpp_sdk_srcpolicy_caps *out);
	int (*sync_status_get)(struct vpp_sdk_srcpolicy_sync_status *out);
	int (*stats_get)(struct vpp_sdk_srcpolicy_stats *out);

	int (*auto_mitigation_set)(bool on, const char *reason);
	int (*auto_mitigation_get)(bool *on);
	int (*block_policy_set)(const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason);
	int (*block_policy_get)(struct vpp_sdk_srcpolicy_block_policy *out);
	int (*global_set)(const struct vpp_sdk_srcpolicy_global *g, const char *reason);
	int (*global_get)(struct vpp_sdk_srcpolicy_global *out);

	int (*allow_add)(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason);
	int (*allow_del)(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
	int (*allow_clear)(const char *reason);
	/* rows 容量为 cap；超出返回 -ENOSPC；*n 返回实际条数 */
	int (*allow_dump)(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n);

	int (*protect_add)(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
	int (*protect_del)(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason);
	int (*protect_clear)(const char *reason);
	int (*protect_dump)(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n);

	int (*block_add)(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason);
	int (*block_del)(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason);
	int (*block_clear)(enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason);
	int (*block_dump)(struct vpp_sdk_srcpolicy_entry *rows, size_t cap, size_t *n);
};

/* 设置后端；NULL 恢复默认后端（vpp_sdk_srcpolicy_be.c）。 */
void vpp_sdk_srcpolicy_set_backend(const struct vpp_sdk_srcpolicy_ops *ops);

/* 默认后端（vapi 桩，全部返回 -ENOSYS）。 */
extern const struct vpp_sdk_srcpolicy_ops vpp_sdk_srcpolicy_be_ops;

/* 粗粒度 SDK 锁与错误记录（由 vpp_sdk.c 实现；测试中由 mock 提供）。 */
void vpp_sdk_lock(void);
void vpp_sdk_unlock(void);
void vpp_sdk_set_error(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* VPP_SDK_SRCPOLICY_INTERNAL_H */
