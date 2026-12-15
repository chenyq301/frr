// SPDX-License-Identifier: Apache-2.0
/*
 * test_scanguard_live.c - scanguard SDK 在线联调（需要运行中的 VPP，加载 sgcore 与 scanguard 插件）。
 *
 * 阶段（由 live 驱动脚本按顺序调用，阶段之间 VPP 状态保留）：
 *   setup    ：能力与握手、全局（P-1 读回）、攻击配置、dump、状态（P-3）、统计、
 *              BLOCK 许可（插件终判 -EPERM）、接收 DETECT 告警；
 *   import   ：新进程、影子为空，导入插件状态；紧急停用时状态应显示 AUTO_MITIGATION_OFF（P-4）；
 *   verdict  ：接收 VERDICT_FULL / VERDICT_RECOVERED（P-7，裁决表满与恢复，迟滞来自 sgcore）；
 *   cleanup  ：接口清除、恢复全局。
 *
 * 环境变量：
 *   VPP_SDK_TEST_API   VPP API socket 路径（默认 /w/run/api.sock）；
 *   VPP_SDK_PORTMAPPING_FILE 端口映射（pg0、pg1 的 vpp_name 绑定）。
 *
 * 用法：test_scanguard_live <phase>
 * 退出码：0 全部通过，1 有失败。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpp_sdk.h"
#include "vpp_sdk_scanguard.h"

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

/* ---- 回调收集 ---- */
#define MAX_ENT 64
static struct vpp_sdk_scanguard_attack_entry g_attacks[MAX_ENT];
static int g_n_attacks;
static struct vpp_sdk_scanguard_alert g_alerts[256];
static int g_n_alerts;
static struct vpp_sdk_scanguard_audit g_audits[256];
static int g_n_audits;

static void on_attack(const struct vpp_sdk_scanguard_attack_entry *e, void *arg)
{
	(void)arg;
	if (g_n_attacks < MAX_ENT)
		g_attacks[g_n_attacks++] = *e;
}

static void on_alert(const struct vpp_sdk_scanguard_alert *a, void *arg)
{
	(void)arg;
	if (g_n_alerts < 256)
		g_alerts[g_n_alerts++] = *a;
}

static void on_audit(const struct vpp_sdk_scanguard_audit *a, void *arg)
{
	(void)arg;
	if (g_n_audits < 256)
		g_audits[g_n_audits++] = *a;
}

static int count_audit_reason(const char *reason)
{
	int i, n = 0;

	for (i = 0; i < g_n_audits; i++)
		if (!strcmp(g_audits[i].reason, reason))
			n++;
	return n;
}

static int dump_attacks_paged(int page)
{
	uint32_t start = 0, next = 0;
	int total = 0, rv;

	g_n_attacks = 0;
	do {
		int before = g_n_attacks;

		rv = vpp_sdk_scanguard_attack_dump(start, (uint32_t)page, on_attack, NULL, &next);
		if (rv)
			return rv;
		total += g_n_attacks - before;
		start = next;
	} while (next != 0 && total < 1000);
	return total;
}

static const struct vpp_sdk_scanguard_attack_entry *find_attack(const char *ifname, int attack)
{
	int i;

	for (i = 0; i < g_n_attacks; i++)
		if (!strcmp(g_attacks[i].ifname, ifname) && (int)g_attacks[i].attack == attack)
			return &g_attacks[i];
	return NULL;
}

static int count_alerts(int kind, const char *ifname)
{
	int i, n = 0;

	for (i = 0; i < g_n_alerts; i++)
		if ((int)g_alerts[i].kind == kind && (!ifname || !strcmp(g_alerts[i].ifname, ifname)))
			n++;
	return n;
}

static void dump_attacks(void)
{
	int rv;
	uint32_t next = 0;

	g_n_attacks = 0;
	rv = vpp_sdk_scanguard_attack_dump(0, 256, on_attack, NULL, &next);
	CHECK(rv == 0, "attack_dump rv=%d", rv);
}

/* 轮询告警直到满足条件或超时（毫秒）。 */
static void poll_until(int timeout_ms, int kind, const char *ifname, int want)
{
	int waited = 0;

	while (waited < timeout_ms) {
		(void)vpp_sdk_scanguard_poll(200);
		waited += 200;
		if (want && count_alerts(kind, ifname) >= want)
			break;
	}
}

static int phase_setup(void)
{
	struct vpp_sdk_scanguard_caps caps;
	struct vpp_sdk_scanguard_global g = { 200 };
	struct vpp_sdk_scanguard_global gout;
	struct vpp_sdk_scanguard_attack_cfg c;
	struct vpp_sdk_scanguard_attack_cfg got;
	struct vpp_sdk_scanguard_attack_status st;
	struct vpp_sdk_scanguard_stats stats;
	int rv;

	rv = vpp_sdk_scanguard_audit_register(on_audit, NULL);
	CHECK(rv == 0, "audit_register rv=%d", rv);

	rv = vpp_sdk_scanguard_caps_get(&caps);
	CHECK(rv == 0, "caps_get rv=%d", rv);
	CHECK(caps.version == 1, "caps version 1 (got %u)", caps.version);
	CHECK(caps.attack_mask == 3, "attack_mask 3 (got %u)", caps.attack_mask);
	CHECK(caps.sgcore_available, "sgcore available");
	CHECK(caps.max_ifs == 256, "caps max_ifs 256 (P-6, got %u)", caps.max_ifs);
	CHECK(caps.alert_ring == 1024, "caps alert_ring 1024 (P-6, got %u)", caps.alert_ring);
	CHECK(caps.audit_retain == 1000, "caps audit_retain 1000 (C-20, got %u)", caps.audit_retain);
	CHECK(vpp_sdk_scanguard_available(), "SDK reports scanguard available");

	rv = vpp_sdk_scanguard_global_set(&g, "live_rate");
	CHECK(rv == 0, "global_set 200 rv=%d", rv);
	rv = vpp_sdk_scanguard_global_get(&gout);
	CHECK(rv == 0 && gout.alert_rate_per_s == 200, "global_get reads plugin value 200 (P-1) rv=%d got=%u",
	      rv, gout.alert_rate_per_s);

	c = (struct vpp_sdk_scanguard_attack_cfg){ true, VPP_SDK_SG_ACTION_ALERT | VPP_SDK_SG_ACTION_DROP, 5, 1000, 20 };
	rv = vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &c, "live_as");
	CHECK(rv == 0, "attack_set pg0 ip-sweep ALERT|DROP rv=%d", rv);
	c = (struct vpp_sdk_scanguard_attack_cfg){ true, VPP_SDK_SG_ACTION_ALERT, 5, 1000, 20 };
	rv = vpp_sdk_scanguard_attack_set("pg1", VPP_SDK_SG_PORT_SCAN, &c, "live_ps");
	CHECK(rv == 0, "attack_set pg1 port-scan ALERT rv=%d", rv);

	c = (struct vpp_sdk_scanguard_attack_cfg){ true, VPP_SDK_SG_ACTION_BLOCK, 5, 1000, 20 };
	rv = vpp_sdk_scanguard_attack_set("pg1", VPP_SDK_SG_IP_SWEEP, &c, "live_blk");
	CHECK(rv == -EPERM, "BLOCK with auto_block off rejected by plugin (-EPERM) rv=%d", rv);

	rv = vpp_sdk_scanguard_attack_get("pg0", VPP_SDK_SG_IP_SWEEP, &got);
	CHECK(rv == 0 && got.enabled && got.max_rate == 5 && got.actions == 0x03,
	      "attack_get pg0 reads configured value rv=%d", rv);

	dump_attacks();
	CHECK(find_attack("pg0", VPP_SDK_SG_IP_SWEEP) != NULL, "attack_dump lists pg0 ip-sweep");
	CHECK(find_attack("pg1", VPP_SDK_SG_PORT_SCAN) != NULL, "attack_dump lists pg1 port-scan");
	rv = dump_attacks_paged(1);
	CHECK(rv == 2, "attack_dump paged by 1 visits every row once (P-2, got %d)", rv);

	rv = vpp_sdk_scanguard_attack_status_get("pg0", VPP_SDK_SG_IP_SWEEP, &st);
	CHECK(rv == 0 && st.effective_actions == 0x03 && !st.block_suspended &&
		      st.suspend_reason == VPP_SDK_SG_SUSPEND_NONE,
	      "status pg0: effective ALERT|DROP, not suspended rv=%d", rv);

	rv = vpp_sdk_scanguard_stats_get("pg0", VPP_SDK_SG_IP_SWEEP, &stats);
	CHECK(rv == 0, "stats_get pg0 rv=%d", rv);

	rv = vpp_sdk_scanguard_alert_register(on_alert, NULL);
	CHECK(rv == 0, "alert_register rv=%d", rv);
	(void)vpp_sdk_scanguard_poll(0);
	CHECK(count_audit_reason("live_rate") == 1, "audit event for global_set (P-8)");
	CHECK(count_audit_reason("live_as") == 1 && count_audit_reason("live_ps") == 1,
	      "audit events for both attack_set calls (P-8)");
	CHECK(count_audit_reason("live_blk") == 0, "rejected BLOCK write not audited");
	poll_until(8000, VPP_SDK_SG_ALERT_DETECT, "pg0", 1);
	CHECK(count_alerts(VPP_SDK_SG_ALERT_DETECT, "pg0") >= 1,
	      "DETECT alert for pg0 ip-sweep delivered (got %d)", count_alerts(VPP_SDK_SG_ALERT_DETECT, "pg0"));
	if (g_n_alerts > 0)
		CHECK(g_alerts[0].attack == VPP_SDK_SG_IP_SWEEP && g_alerts[0].src.addr[0] == 10,
		      "alert fields: attack ip-sweep, src from traffic");
	(void)vpp_sdk_scanguard_alert_unregister();
	{
		struct vpp_sdk_scanguard_audit rows[16];
		size_t n = 0;
		uint32_t next = 0;

		(void)rows;
		(void)n;
		g_n_audits = 0;
		rv = vpp_sdk_scanguard_audit_dump(0, 256, on_audit, NULL, &next);
		CHECK(rv == 0 && next == 0 && g_n_audits >= 3, "audit_dump returns retained records (P-8, got %d)", g_n_audits);
		g_n_audits = 0;
		rv = vpp_sdk_scanguard_audit_dump(0, 1, on_audit, NULL, &next);
		CHECK(rv == 0 && g_n_audits == 1 && next == 1, "audit_dump paged: page 1 of size 1, next 1");
	}
	(void)vpp_sdk_scanguard_audit_unregister();
	return 0;
}

static int phase_import(void)
{
	struct vpp_sdk_scanguard_attack_cfg got;
	struct vpp_sdk_scanguard_attack_status st;
	int rv;

	(void)vpp_sdk_scanguard_caps_get(NULL);
	rv = vpp_sdk_scanguard_import();
	CHECK(rv == 0, "import into empty shadow rv=%d", rv);
	CHECK(vpp_sdk_scanguard_import() == -EBUSY, "second import -> -EBUSY");

	rv = vpp_sdk_scanguard_attack_get("pg0", VPP_SDK_SG_IP_SWEEP, &got);
	CHECK(rv == 0 && got.max_rate == 5 && got.actions == 0x03,
	      "imported pg0 config matches plugin rv=%d", rv);

	rv = vpp_sdk_scanguard_attack_status_get("pg0", VPP_SDK_SG_IP_SWEEP, &st);
	CHECK(rv == 0 && st.block_suspended && st.suspend_reason == VPP_SDK_SG_SUSPEND_AUTO_MITIGATION_OFF,
	      "auto_mitigation off: DROP suspended, reason AUTO_MITIGATION_OFF (P-4) rv=%d reason=%d", rv,
	      (int)st.suspend_reason);
	CHECK(st.effective_actions == VPP_SDK_SG_ACTION_ALERT, "effective actions ALERT only (Q-1) got=0x%x",
	      st.effective_actions);
	CHECK(st.degraded_since_ms == 0, "not degraded (sgcore available)");
	CHECK(st.last_trigger_ms > 0, "last_trigger_ms set by setup-phase trigger (P-3) got=%llu",
	      (unsigned long long)st.last_trigger_ms);

	rv = vpp_sdk_scanguard_attack_status_get("pg1", VPP_SDK_SG_PORT_SCAN, &st);
	CHECK(rv == 0 && !st.block_suspended && st.effective_actions == VPP_SDK_SG_ACTION_ALERT,
	      "pg1 ALERT-only config unaffected by auto_mitigation off rv=%d", rv);

	rv = vpp_sdk_scanguard_reconcile();
	CHECK(rv == 0, "reconcile after import rv=%d", rv);
	return 0;
}

static int phase_verdict(void)
{
	int rv;

	rv = vpp_sdk_scanguard_alert_register(on_alert, NULL);
	CHECK(rv == 0, "alert_register rv=%d", rv);
	poll_until(14000, VPP_SDK_SG_ALERT_VERDICT_FULL, NULL, 1);
	CHECK(count_alerts(VPP_SDK_SG_ALERT_VERDICT_FULL, NULL) >= 1, "VERDICT_FULL delivered");
	{
		int i;

		for (i = 0; i < g_n_alerts; i++)
			if (g_alerts[i].kind == VPP_SDK_SG_ALERT_VERDICT_FULL) {
				CHECK(g_alerts[i].cap == 4, "VERDICT_FULL carries cap 4 (got %u)", g_alerts[i].cap);
				CHECK(g_alerts[i].hyst_pct == 10, "VERDICT_FULL carries hysteresis 10 (got %u)",
				      g_alerts[i].hyst_pct);
				break;
			}
	}
	poll_until(14000, VPP_SDK_SG_ALERT_VERDICT_RECOVERED, NULL, 1);
	CHECK(count_alerts(VPP_SDK_SG_ALERT_VERDICT_RECOVERED, NULL) >= 1, "VERDICT_RECOVERED delivered");
	(void)vpp_sdk_scanguard_alert_unregister();
	return 0;
}

/* BLOCK 拒绝原因：由 shell 先开启 auto_block 与门控，发送 BLOCK 配置后触发流量。 */
static int phase_block(const char *expect)
{
	struct vpp_sdk_scanguard_attack_cfg c = { true, VPP_SDK_SG_ACTION_BLOCK, 5, 1000, 20 };
	struct vpp_sdk_scanguard_attack_status st;
	int rv, want = !strcmp(expect, "urpf") ? VPP_SDK_SG_SUSPEND_URPF_DENIED
					       : VPP_SDK_SG_SUSPEND_POLICY_SKIP;

	if (!strcmp(expect, "urpf")) {
		rv = vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &c, "live_blk2");
		CHECK(rv == 0, "BLOCK accepted with auto_block on rv=%d", rv);
	}
	sleep(4);
	rv = vpp_sdk_scanguard_attack_status_get("pg0", VPP_SDK_SG_IP_SWEEP, &st);
	CHECK(rv == 0 && st.block_suspended && (int)st.suspend_reason == want && st.effective_actions == 0x02,
	      "BLOCK denied by sgcore (%s): reason %d, effective DROP rv=%d reason=%d eff=0x%x",
	      expect, want, rv, (int)st.suspend_reason, st.effective_actions);
	return 0;
}

/* 无 sgcore：能力标记不可用，DROP 被 SDK 拒绝，ALERT 仍可用。 */
static int phase_nosgcore(void)
{
	struct vpp_sdk_scanguard_caps caps;
	struct vpp_sdk_scanguard_attack_cfg c = { true, VPP_SDK_SG_ACTION_DROP, 5, 1000, 20 };
	struct vpp_sdk_scanguard_attack_cfg a = { true, VPP_SDK_SG_ACTION_ALERT, 5, 1000, 20 };
	struct vpp_sdk_scanguard_attack_status st;
	int rv;

	rv = vpp_sdk_scanguard_caps_get(&caps);
	CHECK(rv == 0 && !caps.sgcore_available, "caps: sgcore unavailable rv=%d", rv);
	CHECK(vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &c, "live_nosg") == -ENOSYS,
	      "DROP refused without sgcore (-ENOSYS)");
	rv = vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &a, "live_nosg");
	CHECK(rv == 0, "ALERT accepted without sgcore rv=%d", rv);
	rv = vpp_sdk_scanguard_attack_status_get("pg0", VPP_SDK_SG_IP_SWEEP, &st);
	CHECK(rv == 0 && !st.block_suspended && st.effective_actions == VPP_SDK_SG_ACTION_ALERT,
	      "status without sgcore: ALERT effective, not suspended rv=%d", rv);
	return 0;
}

/*
 * 重启重连：本进程配置后，驱动脚本停止 VPP、再启动并重建接口；
 * 本进程在 VPP 不可用期间的调用必须失败，恢复后经 init_once 重连，
 * 对账应把影子中的攻击配置与全局参数写回新的 VPP。
 */
static int phase_restart(void)
{
	struct vpp_sdk_scanguard_attack_cfg c = { true, VPP_SDK_SG_ACTION_ALERT | VPP_SDK_SG_ACTION_DROP, 5, 1000, 20 };
	struct vpp_sdk_scanguard_attack_cfg got;
	struct vpp_sdk_scanguard_global g = { 300 }, gout;
	FILE *f;
	int rv, i;

	rv = vpp_sdk_scanguard_global_set(&g, "live_rst");
	CHECK(rv == 0, "global_set 300 before restart rv=%d", rv);
	rv = vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &c, "live_rst");
	CHECK(rv == 0, "attack_set before restart rv=%d", rv);

	f = fopen("/w/run/await_restart", "w");
	if (f)
		fclose(f);
	for (i = 0; i < 120; i++) {
		if (access("/w/run/restart_down", F_OK) == 0)
			break;
		sleep(1);
	}
	rv = vpp_sdk_scanguard_attack_get("pg0", VPP_SDK_SG_IP_SWEEP, &got);
	CHECK(rv != 0, "calls fail while VPP is down (rv=%d)", rv);

	for (i = 0; i < 180; i++) {
		if (access("/w/run/restart_up", F_OK) == 0)
			break;
		sleep(1);
	}
	for (i = 0; i < 120; i++) {
		rv = vpp_sdk_init_once();
		if (rv == 0 && vpp_sdk_scanguard_available())
			break;
		sleep(1);
	}
	CHECK(rv == 0, "SDK reconnected after VPP restart (rv=%d)", rv);
	rv = vpp_sdk_scanguard_attack_get("pg0", VPP_SDK_SG_IP_SWEEP, &got);
	CHECK(rv == 0 && got.enabled && got.max_rate == 5 && got.actions == 0x03,
	      "attack config restored by reconcile after restart rv=%d", rv);
	rv = vpp_sdk_scanguard_global_get(&gout);
	CHECK(rv == 0 && gout.alert_rate_per_s == 300, "global restored by reconcile (got %u)", gout.alert_rate_per_s);
	rv = vpp_sdk_scanguard_reconcile();
	CHECK(rv == 0, "reconcile idempotent after restore rv=%d", rv);
	return 0;
}

static int phase_cleanup(void)
{
	struct vpp_sdk_scanguard_global g = { 100 };
	int rv;

	struct vpp_sdk_scanguard_attack_cfg base = { true, VPP_SDK_SG_ACTION_ALERT | VPP_SDK_SG_ACTION_DROP, 5, 1000, 20 };

	rv = vpp_sdk_scanguard_attack_set("pg0", VPP_SDK_SG_IP_SWEEP, &base, "live_done");
	CHECK(rv == 0, "pg0 ip-sweep restored to ALERT|DROP after BLOCK tests rv=%d", rv);
	rv = vpp_sdk_scanguard_if_clear("pg1", "live_done");
	CHECK(rv == 0, "if_clear pg1 rv=%d", rv);
	dump_attacks();
	CHECK(find_attack("pg1", VPP_SDK_SG_PORT_SCAN) == NULL, "pg1 removed from plugin");
	rv = vpp_sdk_scanguard_global_set(&g, "live_done");
	CHECK(rv == 0, "global restored rv=%d", rv);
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
	else if (!strcmp(phase, "import"))
		phase_import();
	else if (!strcmp(phase, "verdict"))
		phase_verdict();
	else if (!strcmp(phase, "cleanup"))
		phase_cleanup();
	else if (!strcmp(phase, "block-urpf"))
		phase_block("urpf");
	else if (!strcmp(phase, "block-policy"))
		phase_block("policy");
	else if (!strcmp(phase, "restart"))
		phase_restart();
	else if (!strcmp(phase, "nosgcore"))
		phase_nosgcore();
	else {
		printf("unknown phase %s\n", phase);
		return 2;
	}
	printf("RESULT %s: %d passed, %d failed\n", phase, g_pass, g_fail);
	return g_fail ? 1 : 0;
}
