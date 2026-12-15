// SPDX-License-Identifier: Apache-2.0
/*
 * test_srcpolicy_live.c - srcpolicy（sgcore）SDK 在线联调（需要运行中的 VPP，加载 sgcore 插件）。
 *
 * 阶段（由驱动脚本调用）：
 *   setup    ：init（连接前可用，连接后 -EBUSY）、caps、全局参数读回（裁决上限 / 审计 / 迟滞）、
 *              紧急停用、BLOCK 策略、allow / protect / block 增删与 dump、过期字段、
 *              与 allow 的冲突（-EEXIST）、统计、裁决用量、同步状态、批量清除。
 *   restart  ：本进程配置后，驱动脚本停止 VPP、再启动并重建接口；重连后经 reconcile 写回影子。
 *
 * 用法：test_srcpolicy_live <phase>     退出码 0 全部通过，1 有失败。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpp_sdk.h"
#include "vpp_sdk_srcpolicy.h"

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...)                                                   \
	do {                                                                    \
		if (cond) {                                                     \
			g_pass++;                                               \
			printf("PASS: " fmt "\n", ##__VA_ARGS__);               \
		} else {                                                        \
			g_fail++;                                               \
			printf("FAIL: " fmt " (%s:%d)\n", ##__VA_ARGS__,        \
			       __FILE__, __LINE__);                             \
		}                                                               \
	} while (0)

#define MAX_ROWS 64
static struct vpp_sdk_srcpolicy_pfx_entry g_pfx[MAX_ROWS];
static int g_n_pfx;
static struct vpp_sdk_srcpolicy_entry g_blk[MAX_ROWS];
static int g_n_blk;
static struct vpp_sdk_srcpolicy_verdict_entry g_vd[MAX_ROWS];
static int g_n_vd;

static void on_pfx(const struct vpp_sdk_srcpolicy_pfx_entry *e, void *arg)
{
	(void)arg;
	if (g_n_pfx < MAX_ROWS)
		g_pfx[g_n_pfx++] = *e;
}

static void on_blk(const struct vpp_sdk_srcpolicy_entry *e, void *arg)
{
	(void)arg;
	if (g_n_blk < MAX_ROWS)
		g_blk[g_n_blk++] = *e;
}

static void on_vd(const struct vpp_sdk_srcpolicy_verdict_entry *e, void *arg)
{
	(void)arg;
	if (g_n_vd < MAX_ROWS)
		g_vd[g_n_vd++] = *e;
}

static struct vpp_sdk_srcpolicy_prefix pfx(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t len)
{
	struct vpp_sdk_srcpolicy_prefix p = { { a, b, c, d }, len };
	return p;
}

static struct vpp_sdk_srcpolicy_ip4 host(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	struct vpp_sdk_srcpolicy_ip4 h = { { a, b, c, d } };
	return h;
}

static const struct vpp_sdk_srcpolicy_pfx_entry *find_pfx(const struct vpp_sdk_srcpolicy_prefix *p, int want_perm)
{
	int i;

	for (i = 0; i < g_n_pfx; i++)
		if (g_pfx[i].prefix.len == p->len && !memcmp(g_pfx[i].prefix.addr, p->addr, 4))
			return (want_perm < 0 || (int)g_pfx[i].permanent == want_perm) ? &g_pfx[i] : NULL;
	return NULL;
}

static const struct vpp_sdk_srcpolicy_entry *find_blk(const struct vpp_sdk_srcpolicy_ip4 *h)
{
	int i;

	for (i = 0; i < g_n_blk; i++)
		if (!memcmp(g_blk[i].addr.addr, h->addr, 4))
			return &g_blk[i];
	return NULL;
}

static void dump_all(void)
{
	uint32_t nx = 0;

	g_n_pfx = 0;
	(void)vpp_sdk_srcpolicy_allow_dump(0, 256, on_pfx, NULL, &nx);
	g_n_blk = 0;
	(void)vpp_sdk_srcpolicy_block_dump(0, 256, on_blk, NULL, &nx);
}

static int phase_setup(void)
{
	struct vpp_sdk_srcpolicy_caps caps;
	struct vpp_sdk_srcpolicy_global g = { 8192, 500, 20 }, gout;
	struct vpp_sdk_srcpolicy_block_policy bp = { true, VPP_SDK_SRCPOLICY_GATE_URPF_STRICT }, bout;
	struct vpp_sdk_srcpolicy_prefix p;
	struct vpp_sdk_srcpolicy_ip4 h;
	struct vpp_sdk_srcpolicy_stats st;
	struct vpp_sdk_srcpolicy_verdict_usage vu;
	struct vpp_sdk_srcpolicy_sync_status ss;
	struct vpp_sdk_srcpolicy_config cfg;
	const struct vpp_sdk_srcpolicy_pfx_entry *pe;
	const struct vpp_sdk_srcpolicy_entry *be;
	uint32_t nx = 0;
	bool on = false;
	int rv;

	memset(&cfg, 0, sizeof(cfg));
	cfg.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	cfg.verdict_drop_cap = VPP_SDK_SRCPOLICY_VERDICT_CAP_DEFAULT;
	cfg.audit_retain = VPP_SDK_SRCPOLICY_AUDIT_RETAIN_DEFAULT;
	cfg.verdict_hyst_pct = VPP_SDK_SRCPOLICY_HYST_DEFAULT;
	cfg.auto_mitigation = true;
	rv = vpp_sdk_srcpolicy_init(&cfg, "live_init");
	CHECK(rv == 0, "init defaults pushed to plugin rv=%d", rv);
	CHECK(vpp_sdk_srcpolicy_init(&cfg, "live_init2") == -EBUSY, "init after connection -> -EBUSY");

	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	CHECK(rv == 0 && caps.version == 1, "caps version 1 rv=%d got=%u", rv, caps.version);
	CHECK(caps.block_slots == 16384 && caps.allow_max == 4096 && caps.verdict_cap_max == 65536,
	      "caps: block 16384, allow 4096, verdict cap max 65536");
	CHECK(caps.sgcore_available, "sgcore available");

	rv = vpp_sdk_srcpolicy_global_set(&g, "live_g");
	CHECK(rv == 0, "global_set 8192/500/20 rv=%d", rv);
	rv = vpp_sdk_srcpolicy_global_get(&gout);
	CHECK(rv == 0 && gout.verdict_drop_cap == 8192 && gout.audit_retain == 500 && gout.verdict_hyst_pct == 20,
	      "global_get reads back 8192/500/20 rv=%d", rv);
	CHECK(vpp_sdk_srcpolicy_global_set(&g, "bad reason") == -EINVAL, "global reason with space -> -EINVAL");

	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, "live_am");
	CHECK(rv == 0, "auto_mitigation off rv=%d", rv);
	CHECK(vpp_sdk_srcpolicy_auto_mitigation_get(&on) == 0 && on == false, "auto_mitigation reads off");
	CHECK(vpp_sdk_srcpolicy_auto_mitigation_set(true, "live_am") == 0, "auto_mitigation on again");

	rv = vpp_sdk_srcpolicy_block_policy_set(&bp, "live_bp");
	CHECK(rv == 0, "block policy auto_block on, URPF gate rv=%d", rv);
	CHECK(vpp_sdk_srcpolicy_block_policy_get(&bout) == 0 && bout.auto_block && bout.gate_mask == 2,
	      "block policy reads back (auto_block 1, gate 2)");

	p = pfx(10, 50, 0, 0, 16);
	CHECK(vpp_sdk_srcpolicy_allow_add(&p, 0, "live_mgmt") == 0, "allow 10.50.0.0/16 permanent");
	p = pfx(10, 51, 0, 0, 16);
	CHECK(vpp_sdk_srcpolicy_allow_add(&p, 5, "live_tmp") == 0, "allow 10.51.0.0/16 expire 5 min");
	p = pfx(192, 168, 7, 0, 24);
	CHECK(vpp_sdk_srcpolicy_protect_add(&p, "live_core") == 0, "protect 192.168.7.0/24");

	h = host(198, 51, 100, 7);
	CHECK(vpp_sdk_srcpolicy_block_add(&h, 0, "live_blk") == 0, "block 198.51.100.7 permanent");
	h = host(198, 51, 100, 8);
	CHECK(vpp_sdk_srcpolicy_block_add(&h, 10, "live_blk2") == 0, "block 198.51.100.8 expire 10 min");

	dump_all();
	p = pfx(10, 50, 0, 0, 16);
	pe = find_pfx(&p, 1);
	CHECK(pe != NULL && strcmp(pe->reason, "live_mgmt") == 0, "allow dump: permanent 10.50.0.0/16 with reason");
	p = pfx(10, 51, 0, 0, 16);
	pe = find_pfx(&p, 0);
	CHECK(pe != NULL && pe->remaining_s > 250 && pe->remaining_s <= 300,
	      "allow dump: timed 10.51.0.0/16 remaining ~300 s (got %u)", pe ? pe->remaining_s : 0);
	h = host(198, 51, 100, 7);
	be = find_blk(&h);
	CHECK(be != NULL && be->permanent && be->origin == VPP_SDK_SRCPOLICY_ORIGIN_MANUAL &&
	      be->owner == VPP_SDK_SRCPOLICY_OWNER_MANUAL && be->attack == -1 && be->reason_count == 1 &&
	      strcmp(be->reason, "live_blk") == 0,
	      "block dump: manual permanent entry with cold data (SDK-4)");
	h = host(198, 51, 100, 8);
	be = find_blk(&h);
	CHECK(be != NULL && !be->permanent && be->remaining_s > 550 && be->remaining_s <= 600,
	      "block dump: timed entry remaining ~600 s (got %u)", be ? be->remaining_s : 0);

	p = pfx(192, 168, 7, 0, 24);
	g_n_pfx = 0;
	CHECK(vpp_sdk_srcpolicy_protect_dump(0, 256, on_pfx, NULL, &nx) == 0 && g_n_pfx == 1,
	      "protect dump lists 192.168.7.0/24");

	p = pfx(198, 51, 100, 0, 24);
	CHECK(vpp_sdk_srcpolicy_allow_add(&p, 0, "live_conf") == -EEXIST,
	      "allow overlapping a manual block -> -EEXIST (plugin)");

	CHECK(vpp_sdk_srcpolicy_stats_get(&st) == 0 && st.allow_count >= 2 && st.protect_count >= 1 &&
	      st.block_live >= 2, "stats: allow/protect/block counts");

	CHECK(vpp_sdk_srcpolicy_verdict_usage_get(&vu) == 0 && vu.cap == 8192 && vu.hyst_pct == 20 &&
	      vu.recover_at == 6553 && !vu.full, "verdict usage: cap 8192, hyst 20, recover_at 6553");
	g_n_vd = 0;
	CHECK(vpp_sdk_srcpolicy_verdict_dump(0, 256, on_vd, NULL, &nx) == 0, "verdict dump rv");

	CHECK(vpp_sdk_srcpolicy_sync_status_get(&ss) == 0 && !ss.proc_stalled && ss.last_tick_age_ms < 1000 &&
	      !ss.pending, "sync status: proc alive, nothing pending");

	CHECK(vpp_sdk_srcpolicy_block_clear(VPP_SDK_SRCPOLICY_CLEAR_MANUAL, "live_clr") == 0,
	      "block_clear manual");
	dump_all();
	h = host(198, 51, 100, 7);
	CHECK(find_blk(&h) == NULL, "manual block removed from plugin");
	p = pfx(10, 50, 0, 0, 16);
	CHECK(vpp_sdk_srcpolicy_allow_del(&p, "live_del") == 0, "allow_del 10.50.0.0/16");
	CHECK(vpp_sdk_srcpolicy_allow_clear("live_clr") == 0, "allow_clear");
	dump_all();
	CHECK(g_n_pfx == 0, "allow empty after clear (got %d)", g_n_pfx);
	CHECK(vpp_sdk_srcpolicy_protect_clear("live_clr") == 0, "protect_clear");
	CHECK(vpp_sdk_srcpolicy_block_clear(VPP_SDK_SRCPOLICY_CLEAR_ALL, "live_clr") == 0, "block_clear all");

	{
		struct vpp_sdk_srcpolicy_global d = { 16384, 1000, 10 };

		CHECK(vpp_sdk_srcpolicy_global_set(&d, "live_def") == 0, "restore default global");
	}
	return 0;
}

static int phase_restart(void)
{
	struct vpp_sdk_srcpolicy_global g = { 4096, 300, 15 }, gout;
	struct vpp_sdk_srcpolicy_block_policy bp = { true, VPP_SDK_SRCPOLICY_GATE_URPF_STRICT }, bout;
	struct vpp_sdk_srcpolicy_prefix p = pfx(10, 60, 0, 0, 16);
	struct vpp_sdk_srcpolicy_ip4 h = host(203, 0, 113, 9);
	FILE *f;
	int i, rv;

	CHECK(vpp_sdk_srcpolicy_global_set(&g, "live_rst") == 0, "global 4096/300/15 before restart");
	CHECK(vpp_sdk_srcpolicy_block_policy_set(&bp, "live_rst") == 0, "block policy before restart");
	CHECK(vpp_sdk_srcpolicy_allow_add(&p, 0, "live_rst") == 0, "allow 10.60.0.0/16 before restart");
	CHECK(vpp_sdk_srcpolicy_block_add(&h, 0, "live_rst") == 0, "block 203.0.113.9 before restart");

	f = fopen("/w/run/await_restart", "w");
	if (f)
		fclose(f);
	for (i = 0; i < 120; i++) {
		if (access("/w/run/restart_down", F_OK) == 0)
			break;
		sleep(1);
	}
	{
		/* 停机期间的调用必须失败，SDK 由此标记连接丢失，之后 init_once 才会重连并对账 */
		struct vpp_sdk_srcpolicy_stats st;

		CHECK(vpp_sdk_srcpolicy_stats_get(&st) != 0, "calls fail while VPP is down");
	}
	for (i = 0; i < 180; i++) {
		if (access("/w/run/restart_up", F_OK) == 0)
			break;
		sleep(1);
	}
	for (i = 0; i < 120; i++) {
		rv = vpp_sdk_init_once();
		if (rv == 0 && vpp_sdk_srcpolicy_pending() == false)
			break;
		sleep(1);
	}
	CHECK(rv == 0, "SDK reconnected after VPP restart rv=%d", rv);
	CHECK(vpp_sdk_srcpolicy_global_get(&gout) == 0 && gout.verdict_drop_cap == 4096 && gout.audit_retain == 300 &&
	      gout.verdict_hyst_pct == 15, "global restored by reconcile");
	CHECK(vpp_sdk_srcpolicy_block_policy_get(&bout) == 0 && bout.auto_block, "block policy restored");
	dump_all();
	{
		struct vpp_sdk_srcpolicy_prefix q = pfx(10, 60, 0, 0, 16);
		const struct vpp_sdk_srcpolicy_pfx_entry *pe = find_pfx(&q, 1);

		CHECK(pe != NULL, "permanent allow restored by reconcile");
	}
	CHECK(find_blk(&h) != NULL, "permanent block restored by reconcile");
	return 0;
}

int main(int argc, char **argv)
{
	const char *phase = argc > 1 ? argv[1] : "setup";
	const char *sock = getenv("VPP_SDK_TEST_API");
	int rv;

	rv = vpp_sdk_init(sock ? sock : "/w/run/api.sock");
	if (rv != 0) {
		printf("FAIL: vpp_sdk_init rv=%d (%s)\n", rv, vpp_sdk_last_error());
		return 1;
	}
	if (!strcmp(phase, "setup"))
		phase_setup();
	else if (!strcmp(phase, "restart"))
		phase_restart();
	else {
		printf("unknown phase %s\n", phase);
		return 2;
	}
	printf("RESULT %s: %d passed, %d failed\n", phase, g_pass, g_fail);
	return g_fail ? 1 : 0;
}
