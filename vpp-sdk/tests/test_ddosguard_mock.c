/* SPDX-License-Identifier: Apache-2.0
 * test_ddosguard_mock.c - ddosguard SDK 业务层单元测试（纯逻辑，无 VPP）
 *
 * 覆盖：能力降级、名称/枚举、动作互斥、前缀解析、默认表、
 *       接口/攻击/ victim / 封禁/ 全局配置的影子幂等、
 *       统计、告警队列出队、reconcile。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

extern int mock_dd_calls;

static int fails;

#define CHECK(cond, name)						\
	do {								\
		if (cond)						\
			printf("PASS %s\n", name);			\
		else {							\
			printf("FAIL %s (line %d)\n", name, __LINE__);	\
			fails++;					\
		}							\
	} while (0)

static void
test_names_and_actions(void)
{
	CHECK(!strcmp(vpp_sdk_ddosguard_attack_name(0), "syn-flood-dst"),
	      "name: D01");
	CHECK(vpp_sdk_ddosguard_attack_from_name("src-flood") == 5,
	      "name: src-flood -> 5");
	CHECK(vpp_sdk_ddosguard_attack_from_name("nope") < 0, "name: unknown");
	CHECK(vpp_sdk_ddosguard_action_classify(
		VPP_SDK_DDOSGUARD_ACTION_DROP) == 0, "classify: drop");
	CHECK(vpp_sdk_ddosguard_action_classify(
		VPP_SDK_DDOSGUARD_ACTION_DROP |
		VPP_SDK_DDOSGUARD_ACTION_LIMIT) < 0,
	      "classify: mutually exclusive");
	CHECK(vpp_sdk_ddosguard_action_classify(0xff) < 0,
	      "classify: unknown bits");
}

static void
test_prefix_parse(void)
{
	uint8_t af, plen, addr[16];

	CHECK(vpp_sdk_ddosguard_parse_prefix("10.0.0.1/32", &af, &plen, addr)
	      == 0 && af == 4 && plen == 32 && addr[0] == 10, "parse: v4");
	CHECK(vpp_sdk_ddosguard_parse_prefix("2001:db8::1", &af, &plen, addr)
	      == 0 && af == 6 && plen == 128, "parse: v6 default plen");
	CHECK(vpp_sdk_ddosguard_parse_prefix("bad/99", &af, &plen, addr) < 0,
	      "parse: invalid");
}

static void
test_shadow_and_idempotency(void)
{
	struct vpp_sdk_ddosguard_attack cfg;
	struct vpp_sdk_ddosguard_global g;
	int before;

	/* 初始化默认表 */
	(void) vpp_sdk_ddosguard_available();
	CHECK(vpp_sdk_ddosguard_shadow.attacks[0].threshold_pps == 10000,
	      "defaults: D01 pps=10000");
	CHECK(vpp_sdk_ddosguard_shadow.global.enforce ==
	      VPP_SDK_DDOSGUARD_ENFORCE_OFF, "defaults: enforce off");

	memset(&cfg, 0, sizeof(cfg));
	cfg.attack = 0;
	cfg.enabled = 1;
	cfg.actions = VPP_SDK_DDOSGUARD_ACTION_ALERT;
	cfg.threshold_pps = 5000;
	cfg.window_ms = 1000;
	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_attack_set(0, &cfg) == 0, "attack_set: first");
	CHECK(mock_dd_calls == before + 1, "attack_set: sends once");
	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_attack_set(0, &cfg) == 0,
	      "attack_set: idempotent");
	CHECK(mock_dd_calls == before, "attack_set: no duplicate message");
	CHECK(vpp_sdk_ddosguard_attack_set(99, &cfg) == -EINVAL,
	      "attack_set: invalid id");

	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_if_set("eth0", ~0, 1, 0) == 0, "if_set: first");
	CHECK(mock_dd_calls == before + 1, "if_set: sends once");
	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_if_set("eth0", ~0, 1, 0) == 0,
	      "if_set: idempotent");
	CHECK(mock_dd_calls == before, "if_set: no duplicate message");

	memset(&g, 0, sizeof(g));
	g.enforce = VPP_SDK_DDOSGUARD_ENFORCE_MANUAL;
	g.alert_rate_per_s = 100;
	g.max_blocks = 16384;
	g.limit_pps_src = 1000;
	g.limit_pps_victim = 20000;
	g.rule_ttl_s = 60;
	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_global_set(&g) == 0, "global_set: first");
	CHECK(mock_dd_calls == before + 1, "global_set: sends once");
	before = mock_dd_calls;
	CHECK(vpp_sdk_ddosguard_global_set(&g) == 0, "global_set: idempotent");
	CHECK(mock_dd_calls == before, "global_set: no duplicate message");
}

static void
test_victim_block_prefix(void)
{
	uint32_t n = 0;
	struct vpp_sdk_ddosguard_stats stats[11];

	CHECK(vpp_sdk_ddosguard_victim_add("10.0.0.1/32", 0) == 0,
	      "victim_add");
	CHECK(vpp_sdk_ddosguard_victim_add("10.0.0.1/32", 0) == 0,
	      "victim_add: idempotent");
	CHECK(vpp_sdk_ddosguard_shadow.n_victims == 1, "victim: shadow count");
	CHECK(vpp_sdk_ddosguard_victim_del("10.0.0.1/32", 0) == 0,
	      "victim_del");
	CHECK(vpp_sdk_ddosguard_shadow.n_victims == 0,
	      "victim: shadow removed");

	CHECK(vpp_sdk_ddosguard_prefix_add(
		VPP_SDK_DDOSGUARD_KIND_WHITELIST_SRC, "192.0.2.0/24", 0) == 0,
	      "prefix_add: whitelist");
	CHECK(vpp_sdk_ddosguard_prefix_del(
		VPP_SDK_DDOSGUARD_KIND_WHITELIST_SRC, "192.0.2.0/24", 0) == 0,
	      "prefix_del: whitelist");

	CHECK(vpp_sdk_ddosguard_block_add("203.0.113.9", 0, 0, 1) == 0,
	      "block_add: manual");
	CHECK(vpp_sdk_ddosguard_block_add("203.0.113.9", 0, 0, 1) == 0,
	      "block_add: idempotent");
	CHECK(vpp_sdk_ddosguard_shadow.n_blocks == 1, "block: shadow count");
	CHECK(vpp_sdk_ddosguard_block_del("203.0.113.9", 0) == 0,
	      "block_del");
	CHECK(vpp_sdk_ddosguard_shadow.n_blocks == 0, "block: shadow removed");

	CHECK(vpp_sdk_ddosguard_stats_get(stats, &n) == 0 && n == 0,
	      "stats_get: mock empty");
	CHECK(vpp_sdk_ddosguard_block_dump(NULL, NULL) == -EINVAL,
	      "block_dump: null cb");
}

static int g_alerts;
static void
alert_cb(const struct vpp_sdk_ddosguard_alert *ev, void *arg)
{
	(void) ev;
	(void) arg;
	g_alerts++;
}

static void
test_alert_queue(void)
{
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;
	struct vpp_sdk_ddosguard_alert e;

	memset(&e, 0, sizeof(e));
	e.attack = 0;
	sh->alert_q[sh->alert_tail] = e;
	sh->alert_tail = (sh->alert_tail + 1) % VPP_SDK_DDOSGUARD_ALERT_QUEUE;
	CHECK(vpp_sdk_ddosguard_alert_register(alert_cb, NULL) == 0,
	      "alert_register");
	CHECK(sh->alert_wanted, "alert: wanted");
	CHECK(vpp_sdk_ddosguard_poll(0) == 1 && g_alerts == 1,
	      "poll: drains one alert");
	CHECK(sh->alert_head == sh->alert_tail, "poll: queue empty");
}

static void
test_unavailable(void)
{
	vpp_sdk_ddosguard_caps.all_ok = false;
	CHECK(vpp_sdk_ddosguard_attack_set(0, NULL) == -ENOSYS,
	      "unavailable: -ENOSYS");
	CHECK(vpp_sdk_ddosguard_if_set("eth0", ~0, 1, 0) == -ENOSYS,
	      "unavailable: if_set -ENOSYS");
	CHECK(vpp_sdk_ddosguard_reconcile() == -ENOSYS,
	      "unavailable: reconcile -ENOSYS");
	vpp_sdk_ddosguard_caps.all_ok = true;
}

int
main(void)
{
	printf("=== test_ddosguard_mock ===\n");
	mock_lag_setup_ports();
	vpp_sdk_ddosguard_caps.all_ok = true;
	memset(&vpp_sdk_ddosguard_shadow, 0,
	       sizeof(vpp_sdk_ddosguard_shadow));

	test_names_and_actions();
	test_prefix_parse();
	test_shadow_and_idempotency();
	test_victim_block_prefix();
	test_alert_queue();
	test_unavailable();

	printf("RESULT: %s (%d failed)\n", fails ? "FAIL" : "PASS", fails);
	return fails ? 1 : 0;
}
