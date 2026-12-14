/*
 * vpp_sdk_srcpolicy_be.c - srcpolicy 默认后端（vapi 桩）。
 *
 * sgcore 插件的 .api 尚未生成（scanguard/05 §12），因此本文件的所有函数
 * 返回 -ENOSYS，表示"插件不支持该功能"（vpp-sdk 约定）。
 * 业务层的影子与校验仍然工作；实际下发在 vapi 后端接入后生效。
 *
 * 接入 vapi 时只替换本文件，不改业务层。
 */
#include <errno.h>

#include "vpp_sdk_srcpolicy_internal.h"

static int nosys(void) { return -ENOSYS; }

static int be_caps_get(struct vpp_sdk_srcpolicy_caps *out) { (void)out; return nosys(); }
static int be_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out) { (void)out; return nosys(); }
static int be_stats_get(struct vpp_sdk_srcpolicy_stats *out) { (void)out; return nosys(); }
static int be_am_set(bool on, const char *r) { (void)on; (void)r; return nosys(); }
static int be_am_get(bool *on) { (void)on; return nosys(); }
static int be_bp_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *r) { (void)p; (void)r; return nosys(); }
static int be_bp_get(struct vpp_sdk_srcpolicy_block_policy *o) { (void)o; return nosys(); }
static int be_g_set(const struct vpp_sdk_srcpolicy_global *g, const char *r) { (void)g; (void)r; return nosys(); }
static int be_g_get(struct vpp_sdk_srcpolicy_global *o) { (void)o; return nosys(); }
static int be_pfx_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t e, const char *r) { (void)p; (void)e; (void)r; return nosys(); }
static int be_pfx_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *r) { (void)p; (void)r; return nosys(); }
static int be_pfx_add2(const struct vpp_sdk_srcpolicy_prefix *p, const char *r) { (void)p; (void)r; return nosys(); }
static int be_pfx_del2(const struct vpp_sdk_srcpolicy_prefix *p, const char *r) { (void)p; (void)r; return nosys(); }
static int be_clear(const char *r) { (void)r; return nosys(); }
static int be_pfx_dump(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n) { (void)rows; (void)cap; (void)n; return nosys(); }
static int be_blk_add(const struct vpp_sdk_srcpolicy_ip4 *a, uint32_t e, const char *r) { (void)a; (void)e; (void)r; return nosys(); }
static int be_blk_del(const struct vpp_sdk_srcpolicy_ip4 *a, const char *r) { (void)a; (void)r; return nosys(); }
static int be_blk_clear(enum vpp_sdk_srcpolicy_clear_scope s, const char *r) { (void)s; (void)r; return nosys(); }
static int be_blk_dump(struct vpp_sdk_srcpolicy_entry *rows, size_t cap, size_t *n) { (void)rows; (void)cap; (void)n; return nosys(); }
static int be_v_dump(struct vpp_sdk_srcpolicy_verdict_entry *rows, size_t cap, size_t *n) { (void)rows; (void)cap; (void)n; return nosys(); }
static int be_v_usage(struct vpp_sdk_srcpolicy_verdict_usage *out) { (void)out; return nosys(); }
static int be_v_clear(const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *r) { (void)f; (void)r; return nosys(); }

const struct vpp_sdk_srcpolicy_ops vpp_sdk_srcpolicy_be_ops = {
	.caps_get = be_caps_get,
	.sync_status_get = be_sync_status_get,
	.stats_get = be_stats_get,
	.auto_mitigation_set = be_am_set,
	.auto_mitigation_get = be_am_get,
	.block_policy_set = be_bp_set,
	.block_policy_get = be_bp_get,
	.global_set = be_g_set,
	.global_get = be_g_get,
	.allow_add = be_pfx_add,
	.allow_del = be_pfx_del,
	.allow_clear = be_clear,
	.allow_dump = be_pfx_dump,
	.protect_add = be_pfx_add2,
	.protect_del = be_pfx_del2,
	.protect_clear = be_clear,
	.protect_dump = be_pfx_dump,
	.block_add = be_blk_add,
	.block_del = be_blk_del,
	.block_clear = be_blk_clear,
	.block_dump = be_blk_dump,
	.verdict_dump = be_v_dump,
	.verdict_usage_get = be_v_usage,
	.verdict_clear = be_v_clear,
};
