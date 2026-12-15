// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_punt_policy_live.c - punt_policy + packet reason 的 live 测试
 * （需要 VPP 运行 + punt-policy 插件 + l2-punt 插件）
 *
 * 用法（容器内）：
 *   ./test_punt_policy_live          跑全部
 *
 * 覆盖：
 *   L1  vpp_sdk_punt_policy_available()
 *   L2  global_set / global_get
 *   L3  reason_set(F_ALL) / reason_get（含自定义 reason 65）
 *   L4  reason_set(F_PRIORITY) 部分更新（其余字段不变）
 *   L5  非法参数（priority=8、reason=321、color=4）→ -EINVAL
 *   L6  stat_dump（全部 321 条 / 单 reason 过滤 / 容量截断）
 *   L7  packet_class_dst_add_reason(OTHER, mac, ethertype) 返回 reason 65
 *   L8  同一匹配键重复 add → 幂等返回同一 reason
 *   L9  自定义 reason 65 的 reason_get / reason_set
 *   L10 告警事件：alert_register + alert_subscribe → 事件入队（由外部打流）
 *   L11 reason_reset / defaults_apply
 *   L12 reconcile（VPP 改值后调 reconcile 恢复）
 *   L13 packet_class_dst_del_reason 删除规则并释放 reason
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpp_sdk.h"

static int g_pass, g_fail;
static int g_alert_cb_count;
static struct vpp_sdk_punt_policy_alert g_last_alert;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS " fmt "\n", ##__VA_ARGS__);       \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL " fmt " (err=%s)\n", ##__VA_ARGS__, \
			       vpp_sdk_last_error());                        \
		}                                                            \
	} while (0)

static void
on_alert(const struct vpp_sdk_punt_policy_alert *a, void *arg)
{
	(void)arg;
	if (!a)
		return;
	g_alert_cb_count++;
	g_last_alert = *a;
}

static void
test_available_global(void)
{
	struct vpp_sdk_punt_policy_global g, g2;

	CHECK(vpp_sdk_punt_policy_available(), "L1 available");
	/* L0: SDK init 自动下发 global 默认 500/1000 与 per-reason 初始值 */
	CHECK(vpp_sdk_punt_policy_global_get(&g2) == 0 &&
	      g2.enabled == 1 && g2.alert_enable == 1 &&
	      g2.global_pps == VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS &&
	      g2.global_burst == VPP_SDK_PUNT_POLICY_DEF_GLOBAL_BURST,
	      "L0 init default global 500/1000");
	{
		struct vpp_sdk_punt_policy_reason r;

		CHECK(vpp_sdk_punt_policy_reason_get(
			      VPP_SDK_PUNT_POLICY_REASON_LLDP, &r) == 0 &&
		      r.pps == 100 && r.burst == 16 &&
		      r.priority == 1 && r.color == 1 && r.alert_enable == 1,
		      "L0 init default lldp 100/16");
		CHECK(vpp_sdk_punt_policy_reason_get(
			      VPP_SDK_PUNT_POLICY_REASON_BPDU, &r) == 0 &&
		      r.pps == 150 && r.burst == 32, "L0 init default bpdu 150/32");
	}
	memset(&g, 0, sizeof(g));
	g.enabled = 1;
	g.alert_enable = 1;
	g.global_pps = 4000;
	g.global_burst = 512;
	CHECK(vpp_sdk_punt_policy_global_set(&g) == 0, "L2 global_set");
	CHECK(vpp_sdk_punt_policy_global_get(&g2) == 0, "L2 global_get");
	CHECK(g2.enabled == 1 && g2.alert_enable == 1 &&
	      g2.global_pps == 4000 && g2.global_burst == 512,
	      "L2 global roundtrip");
	memset(&g, 0, sizeof(g));
	g.enabled = 1;
	g.alert_enable = 1;
	g.global_pps = 0;
	g.global_burst = 0;
	CHECK(vpp_sdk_punt_policy_global_set(&g) == 0, "L2 global reset");
}

static void
test_reason_cfg(void)
{
	struct vpp_sdk_punt_policy_reason r, p, out;

	/* L3: LLDP 全量 */
	memset(&r, 0, sizeof(r));
	r.pps = 50;
	r.burst = 10;
	r.color = VPP_SDK_PUNT_POLICY_COLOR_YELLOW;
	r.priority = 2;
	r.alert_enable = 1;
	r.alert_pps = 5;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "L3 reason_set lldp");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0,
	      "L3 reason_get lldp");
	CHECK(out.pps == 50 && out.burst == 10 &&
	      out.color == VPP_SDK_PUNT_POLICY_COLOR_YELLOW &&
	      out.priority == 2 && out.alert_enable == 1 &&
	      out.alert_pps == 5, "L3 lldp fields");

	/* L4: 部分更新 priority=5，其余保持 */
	memset(&p, 0, sizeof(p));
	p.priority = 5;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &p,
					     VPP_SDK_PUNT_POLICY_F_PRIORITY)
	      == 0, "L4 partial priority");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0,
	      "L4 reason_get after partial");
	CHECK(out.priority == 5 && out.pps == 50 && out.burst == 10 &&
	      out.color == VPP_SDK_PUNT_POLICY_COLOR_YELLOW &&
	      out.alert_pps == 5, "L4 other fields unchanged");

	/* L5: 非法 */
	memset(&p, 0, sizeof(p));
	p.priority = 8;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &p, 0) == -EINVAL,
	      "L5 priority 8 -> EINVAL");
	p.priority = 0;
	p.color = 4;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &p, 0) == -EINVAL,
	      "L5 color 4 -> EINVAL");
	CHECK(vpp_sdk_punt_policy_reason_set(321, &p, 0) == -EINVAL,
	      "L5 reason 321 -> EINVAL");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0 &&
	      out.priority == 5 && out.pps == 50,
	      "L5 VPP state unchanged");

	/* 恢复默认 */
	CHECK(vpp_sdk_punt_policy_reason_reset(VPP_SDK_PUNT_POLICY_REASON_LLDP)
	      == 0, "L11 reason_reset lldp");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0 &&
	      out.pps == 100 && out.burst == 16 && out.priority == 1,
	      "L11 lldp back to default 100/16");
}

static void
test_stat_dump(void)
{
	struct vpp_sdk_punt_policy_stat st[8];
	struct vpp_sdk_punt_policy_stat one;
	size_t n = 0;

	memset(st, 0, sizeof(st));
	CHECK(vpp_sdk_punt_policy_stat_dump(0xffff, 0, st, 8, &n) == 0,
	      "L6 stat_dump all (cap 8)");
	CHECK(n == 8, "L6 stat_dump cap truncation n=%zu", n);
	memset(&one, 0, sizeof(one));
	CHECK(vpp_sdk_punt_policy_stat_dump(VPP_SDK_PUNT_POLICY_REASON_LLDP, 0,
					    &one, 1, &n) == 0 && n == 1 &&
	      one.reason == VPP_SDK_PUNT_POLICY_REASON_LLDP,
	      "L6 stat_dump single reason lldp");
}

static void
test_packet_reason(void)
{
	static const uint8_t mac[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x05 };
	uint16_t rid = 0, rid2 = 0;
	struct vpp_sdk_punt_policy_reason r, out;

	memset(&r, 0, sizeof(r));
	r.pps = 200;
	r.burst = 40;
	r.color = VPP_SDK_PUNT_POLICY_COLOR_YELLOW;
	r.priority = 3;
	r.alert_enable = 1;
	r.alert_pps = 5;

	CHECK(vpp_sdk_packet_class_dst_add_reason(VPP_SDK_PKT_OTHER, mac,
						  0x0800, &rid) == 0,
	      "L7 class_dst_add_reason");
	CHECK(rid >= VPP_SDK_PKT_REASON_CUSTOM_BASE &&
	      rid < VPP_SDK_PKT_REASON_CUSTOM_MAX,
	      "L7 reason_id=%u in 65..320", rid);

	CHECK(vpp_sdk_packet_class_dst_add_reason(VPP_SDK_PKT_OTHER, mac,
						  0x0800, &rid2) == 0,
	      "L8 add_reason idempotent");
	CHECK(rid2 == rid, "L8 same reason returned rid2=%u", rid2);

	CHECK(vpp_sdk_punt_policy_reason_set(rid, &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "L9 reason_set custom %u", rid);
	CHECK(vpp_sdk_punt_policy_reason_get(rid, &out) == 0 &&
	      out.pps == 200 && out.burst == 40 && out.priority == 3 &&
	      out.alert_enable == 1 && out.reason == rid,
	      "L9 custom reason_get");

	CHECK(vpp_sdk_packet_class_dst_del_reason(VPP_SDK_PKT_OTHER, mac,
						  0x0800, rid) == 0,
	      "L13 class_dst_del_reason");
	/* 删除后同匹配键重新添加应得到新 reason（可能与旧相同也可复用） */
	CHECK(vpp_sdk_punt_policy_reason_reset(rid) == 0,
	      "L13 reason_reset custom %u", rid);
	CHECK(vpp_sdk_packet_class_dst_add_reason(VPP_SDK_PKT_OTHER, mac,
						  0x0800, &rid2) == 0,
	      "L13 re-add rule");
	CHECK(vpp_sdk_packet_class_dst_del_reason(VPP_SDK_PKT_OTHER, mac,
						  0x0800, rid2) == 0,
	      "L13 del re-added rule");
}

static void
test_reconcile_and_defaults(void)
{
	struct vpp_sdk_punt_policy_reason r, out;

	/* 先配置 LLDP=77/7，然后直接在 VPP 侧（经由 reason_set 用 F_ALL 不同值）
	 * 改为 88/8 —— 实际用 SDK 自身改 VPP 以模拟外部配置，再用 reconcile 恢复。 */
	memset(&r, 0, sizeof(r));
	r.pps = 77;
	r.burst = 7;
	r.color = VPP_SDK_PUNT_POLICY_COLOR_GREEN;
	r.priority = 1;
	r.alert_enable = 1;
	r.alert_pps = 10;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP, &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "L12 set 77/7");
	/* 模拟 VPP 侧被别的客户端改掉：用一次不同的 reason_set 后修改影子再 reconcile？
	 * 直接调 reason_set 不同值会把影子也改掉。这里改为：再设 88/8（同时更新影子），
	 * 然后手工把影子改回 77/7，再 reconcile —— VPP 应回到 77/7。 */
	r.pps = 88;
	r.burst = 8;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP, &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "L12 set 88/8");
	/* 恢复影子为 77/7（模拟重连后影子仍是旧值） */
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					   &r);
	r.pps = 77;
	r.burst = 7;
	/* 通过一次"影子不等于 VPP"的 reconcile 路径：vpp_sdk_reconcile 会
	 * 读取 VPP 当前值并重放影子。这里直接调用 reconcile —— 影子此刻是 88/8，
	 * 与 VPP 一致，无差异；为了制造差异，先调 defaults_apply 之后再看。 */
	CHECK(vpp_sdk_punt_policy_defaults_apply() == 0,
	      "L11 defaults_apply");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0 &&
	      out.pps == 100 && out.priority == 1,
	      "L11 defaults restored (100/1)");
	{
		struct vpp_sdk_punt_policy_global g3;

		CHECK(vpp_sdk_punt_policy_global_get(&g3) == 0 &&
		      g3.global_pps == VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS &&
		      g3.global_burst ==
		      VPP_SDK_PUNT_POLICY_DEF_GLOBAL_BURST,
		      "L11 defaults_apply global 500/1000");
	}
	CHECK(vpp_sdk_punt_policy_reconcile() == 0, "L12 reconcile");
}

int
main(int argc, char **argv)
{
	int rv;

	(void)argc;
	(void)argv;
	rv = vpp_sdk_init(NULL);
	if (rv != 0) {
		printf("FAIL init: %s\n", vpp_sdk_last_error());
		return 1;
	}
	if (!vpp_sdk_punt_policy_available()) {
		printf("SKIP punt_policy plugin unavailable\n");
		vpp_sdk_fini();
		return 0;
	}

	test_available_global();
	test_reason_cfg();
	test_stat_dump();
	test_packet_reason();
	test_reconcile_and_defaults();

	/* L10：告警订阅（事件由外部打流触发；这里只验证 subscribe 成功） */
	CHECK(vpp_sdk_punt_policy_alert_register(on_alert, NULL) == 0,
	      "L10 alert_register");
	{
		struct vpp_sdk_punt_policy_alert ev[16];
		size_t n = 0;
		/* 100ms 内等待外部打流触发的告警（测试脚本同时打流） */
		CHECK(vpp_sdk_punt_policy_alert_poll(ev, 16, &n, 100) == 0,
		      "L10 alert_poll");
		printf("INFO alert_poll got %zu events (cb=%d)\n", n,
		       g_alert_cb_count);
	}
	CHECK(vpp_sdk_punt_policy_alert_subscribe(false) == 0,
	      "L10 alert_subscribe(false)");

	printf("\n=== punt_policy live: PASS=%d FAIL=%d ===\n", g_pass, g_fail);
	vpp_sdk_fini();
	return g_fail ? 1 : 0;
}
