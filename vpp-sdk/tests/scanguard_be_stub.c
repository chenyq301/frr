/* SPDX-License-Identifier: Apache-2.0
 * scanguard_be_stub.c - 测试用默认后端桩：全部返回 -ENOSYS。
 *
 * 业务层 vpp_sdk_scanguard.c 引用默认后端 vpp_sdk_scanguard_be_ops；单元测试不链接
 * vapi 后端（src/vpp_sdk_scanguard_be.c），由本桩提供符号。测试通过 set_backend 注入 mock。
 */
#include <errno.h>
#include <stddef.h>

#include "vpp_sdk_scanguard_internal.h"

static bool s_connected(void) { return false; }
static int s_resolve(const char *n, uint32_t *s) { (void)n; (void)s; return -ENOSYS; }
static int s_ifname(uint32_t s, char *b, size_t l) { (void)s; (void)b; (void)l; return -ENOSYS; }
static int s_caps(struct vpp_sdk_scanguard_caps *o, uint32_t *f) { (void)o; (void)f; return -ENOSYS; }
static int s_gset(uint32_t r, const char *q) { (void)r; (void)q; return -ENOSYS; }
static int s_gget(struct vpp_sdk_scanguard_global *o) { (void)o; return -ENOSYS; }
static int s_aset(uint32_t s, int a, const struct vpp_sdk_scanguard_attack_cfg *c, const char *q)
{ (void)s; (void)a; (void)c; (void)q; return -ENOSYS; }
static int s_iclr(uint32_t s, const char *q) { (void)s; (void)q; return -ENOSYS; }
static int s_rows(uint32_t s, struct vpp_sdk_scanguard_row *r, size_t c, size_t *n)
{ (void)s; (void)r; (void)c; (void)n; return -ENOSYS; }
static int s_stats(uint32_t s, int a, struct vpp_sdk_scanguard_stats *o) { (void)s; (void)a; (void)o; return -ENOSYS; }
static int s_want(bool e) { (void)e; return -ENOSYS; }
static int s_disp(uint32_t t) { (void)t; return -ENOSYS; }
static int s_block(bool *a) { (void)a; return -ENOSYS; }

const struct vpp_sdk_scanguard_ops vpp_sdk_scanguard_be_ops = {
	.connected = s_connected,
	.resolve_if = s_resolve,
	.ifname_of = s_ifname,
	.caps_get = s_caps,
	.global_set = s_gset,
	.global_get = s_gget,
	.attack_set = s_aset,
	.if_clear = s_iclr,
	.attack_rows = s_rows,
	.stats_get = s_stats,
	.want_alerts = s_want,
	.dispatch = s_disp,
	.block_allowed = s_block,
};
