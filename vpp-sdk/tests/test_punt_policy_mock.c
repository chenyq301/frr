/* SPDX-License-Identifier: Apache-2.0
 * test_punt_policy_mock.c - punt_policy SDK 业务层单元测试（纯逻辑，无 VPP）
 *
 * 覆盖：名称/反查、默认表（0..7 + 8..64 预留 + 65..320 自定义）、
 *       参数校验、mask 部分更新、影子幂等、global 配置、
 *       reconcile 初始、告警队列（直接调用事件回调入队/出队/溢出）。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

#include <vapi/punt_policy.api.vapi.h>

/* VAPI_EMIT_TYPES_ONLY 下不生成 vapi_msg_id_* 变量定义（由 .api.vapi.h 的
 * 构造函数在真实链接时注册）；单元测试里手工给出桩定义即可。 */
vapi_msg_id_t vapi_msg_id_punt_policy_global_set;
vapi_msg_id_t vapi_msg_id_punt_policy_global_get;
vapi_msg_id_t vapi_msg_id_punt_policy_reason_set;
vapi_msg_id_t vapi_msg_id_punt_policy_reason_get;
vapi_msg_id_t vapi_msg_id_punt_policy_stat_dump;
vapi_msg_id_t vapi_msg_id_punt_policy_want_alert;
vapi_msg_id_t vapi_msg_id_punt_policy_alert;

extern int mock_pp_calls;
extern int mock_pp_last_reason_set;
extern uint32_t mock_pp_last_mask;
extern struct vpp_sdk_punt_policy_reason mock_pp_last_cfg;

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
test_names(void)
{
	int i;

	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(0), "bpdu"), "name: 0");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(3), "lldp"), "name: 3");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(6), "other"), "name: 6");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(7), "FWD_CPU"),
	      "name: 7 (FWD_CPU)");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(8), "IP_EXCEPTION"),
	      "name: 8 (IP_EXCEPTION)");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(9), "custom"),
	      "name: 9 (reserved->custom)");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(64), "custom"),
	      "name: 64");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(65), "custom"),
	      "name: 65 (custom)");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(320), "custom"),
	      "name: 320");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(321), "unknown"),
	      "name: 321 unknown");
	CHECK(!strcmp(vpp_sdk_punt_policy_reason_name(-1), "unknown"),
	      "name: -1 unknown");
	CHECK(!strcmp(vpp_sdk_punt_policy_color_name(0), "none"), "color 0");
	CHECK(!strcmp(vpp_sdk_punt_policy_color_name(1), "green"), "color 1");
	CHECK(!strcmp(vpp_sdk_punt_policy_color_name(2), "yellow"),
	      "color 2");
	CHECK(!strcmp(vpp_sdk_punt_policy_color_name(3), "red"), "color 3");
	CHECK(!strcmp(vpp_sdk_punt_policy_color_name(4), "unknown"),
	      "color 4 unknown");
	CHECK(!strcmp(vpp_sdk_punt_policy_alert_reason_name(1),
		      "rate-exceeded"), "alert_reason 1");
	CHECK(!strcmp(vpp_sdk_punt_policy_alert_reason_name(2),
		      "burst-exceeded"), "alert_reason 2");
	CHECK(!strcmp(vpp_sdk_punt_policy_alert_reason_name(3),
		      "color-red"), "alert_reason 3");
	CHECK(vpp_sdk_punt_policy_reason_from_name("lldp") == 3,
	      "from_name lldp");
	CHECK(vpp_sdk_punt_policy_reason_from_name("custom") < 0,
	      "from_name custom -1");
	CHECK(vpp_sdk_punt_policy_color_from_name("yellow") == 2,
	      "color from_name yellow");
	for (i = 0; i < 9; i++)
		CHECK(vpp_sdk_punt_policy_reason_from_name(
			      vpp_sdk_punt_policy_reason_name(i)) == i,
		      "from_name roundtrip");
}

static void
test_defaults(void)
{
	struct vpp_sdk_punt_policy_reason r;

	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_LLDP, &r);
	CHECK(r.pps == 100 && r.burst == 16 && r.color == 1 &&
	      r.priority == 1 && r.alert_enable == 1 && r.alert_pps == 10,
	      "default: lldp 100/16 green prio1");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_BPDU, &r);
	CHECK(r.pps == 150 && r.burst == 32 && r.color == 1 &&
	      r.priority == 0, "default: bpdu 150/32 green prio0");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_LACP, &r);
	CHECK(r.pps == 150 && r.burst == 32, "default: lacp 150/32");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_EAPOL, &r);
	CHECK(r.pps == 100 && r.burst == 16, "default: eapol 100/16");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_PTP, &r);
	CHECK(r.pps == 50 && r.burst == 8, "default: ptp 50/8");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_ARP, &r);
	CHECK(r.pps == 200 && r.burst == 32, "default: arp 200/32");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_OTHER, &r);
	CHECK(r.pps == 100 && r.burst == 16, "default: other 100/16");
	/* 各 reason 默认 pps 合计 850 > global 500（单协议风暴不能吃光总配额） */
	{
		int sum = 150 + 150 + 100 + 100 + 50 + 200 + 100;

		CHECK(sum == 850 &&
		      (unsigned) sum > VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS,
		      "default: per-reason sum 850 > global 500");
	}
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_FWD_CPU,
					   &r);
	CHECK(r.pps == 2000 && r.burst == 256 && r.color == 2 &&
	      r.priority == 5 && r.alert_enable == 1,
	      "default: 7 FWD_CPU 2000/256 yellow prio5 alert");
	vpp_sdk_punt_policy_reason_default(
		VPP_SDK_PUNT_POLICY_REASON_IP_EXCEPTION, &r);
	CHECK(r.pps == 2000 && r.burst == 256 && r.color == 2 &&
	      r.priority == 5 && r.alert_enable == 1,
	      "default: 8 IP_EXCEPTION 2000/256 yellow prio5 alert");
	vpp_sdk_punt_policy_reason_default(VPP_SDK_PUNT_POLICY_REASON_RESERVED,
					   &r);
	CHECK(r.pps == 0 && r.burst == 0 && r.color == 0 && r.priority == 7 &&
	      r.alert_enable == 0, "default: reserved(9) all zero");
	vpp_sdk_punt_policy_reason_default(65, &r);
	CHECK(r.pps == 0 && r.alert_enable == 0 && r.color == 0,
	      "default: 65 (custom) all zero");
	vpp_sdk_punt_policy_reason_default(320, &r);
	CHECK(r.reason == 320 && r.pps == 0, "default: 320 reason echoed");
}

static void
test_shadow_validation_idempotency(void)
{
	struct vpp_sdk_punt_policy_reason r, p, out;
	struct vpp_sdk_punt_policy_global g;
	int before;

	/* 强制能力可用（mock 薄封装全部返回 0） */
	vpp_sdk_punt_policy_caps.all_ok = true;
	(void) vpp_sdk_punt_policy_available();
	CHECK(vpp_sdk_punt_policy_shadow.global.global_pps == 500 &&
	      vpp_sdk_punt_policy_shadow.global.global_burst == 1000,
	      "default: global 500/1000");

	memset(&r, 0, sizeof(r));
	r.pps = 50;
	r.burst = 10;
	r.color = VPP_SDK_PUNT_POLICY_COLOR_YELLOW;
	r.priority = 2;
	r.alert_enable = 1;
	r.alert_pps = 5;
	before = mock_pp_calls;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "reason_set: full");
	CHECK(mock_pp_calls == before + 1, "reason_set: sends once");
	CHECK(mock_pp_last_reason_set == VPP_SDK_PUNT_POLICY_REASON_LLDP &&
	      mock_pp_last_mask == VPP_SDK_PUNT_POLICY_F_ALL &&
	      mock_pp_last_cfg.pps == 50, "reason_set: payload");
	before = mock_pp_calls;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &r,
					     VPP_SDK_PUNT_POLICY_F_ALL) == 0,
	      "reason_set: idempotent");
	CHECK(mock_pp_calls == before, "reason_set: no duplicate message");

	/* 部分更新：仅 priority */
	memset(&p, 0, sizeof(p));
	p.priority = 5;
	before = mock_pp_calls;
	CHECK(vpp_sdk_punt_policy_reason_set(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &p,
					     VPP_SDK_PUNT_POLICY_F_PRIORITY)
	      == 0, "reason_set: partial priority");
	CHECK(mock_pp_calls == before + 1 &&
	      mock_pp_last_cfg.priority == 5 &&
	      mock_pp_last_cfg.pps == 50 &&
	      mock_pp_last_cfg.color == VPP_SDK_PUNT_POLICY_COLOR_YELLOW,
	      "reason_set: merged keeps other fields");
	CHECK(vpp_sdk_punt_policy_reason_get(VPP_SDK_PUNT_POLICY_REASON_LLDP,
					     &out) == 0 && out.priority == 1,
	      "reason_get: mock returns default");

	/* 校验 */
	CHECK(vpp_sdk_punt_policy_reason_set(321, &r, 0) == -EINVAL,
	      "reason_set: reason 321 invalid");
	CHECK(vpp_sdk_punt_policy_reason_set(0xffff, &r, 0) == -EINVAL,
	      "reason_set: reason 0xffff invalid");
	memset(&r, 0, sizeof(r));
	r.priority = 8;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &r, 0) == -EINVAL,
	      "reason_set: priority 8 invalid");
	r.priority = 0;
	r.color = 4;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &r, 0) == -EINVAL,
	      "reason_set: color 4 invalid");
	r.color = 0;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &r, 0x80000000u) == -EINVAL,
	      "reason_set: unknown mask bit invalid");
	r.pps = 0x80000000u;
	CHECK(vpp_sdk_punt_policy_reason_set(3, &r, 0) == -EINVAL,
	      "reason_set: pps > 2^31-1 invalid");

	/* 自定义 reason 65 配置 */
	memset(&r, 0, sizeof(r));
	r.pps = 200;
	r.burst = 40;
	r.color = VPP_SDK_PUNT_POLICY_COLOR_YELLOW;
	r.priority = 3;
	r.alert_enable = 1;
	CHECK(vpp_sdk_punt_policy_reason_set(65, &r, 0) == 0,
	      "reason_set: custom 65");
	CHECK(mock_pp_last_reason_set == 65, "reason_set: custom reason echoed");

	/* global */
	memset(&g, 0, sizeof(g));
	g.enabled = 1;
	g.alert_enable = 1;
	g.global_pps = 4000;
	g.global_burst = 512;
	before = mock_pp_calls;
	CHECK(vpp_sdk_punt_policy_global_set(&g) == 0, "global_set: first");
	CHECK(mock_pp_calls == before + 1, "global_set: sends once");
	before = mock_pp_calls;
	CHECK(vpp_sdk_punt_policy_global_set(&g) == 0, "global_set: idempotent");
	CHECK(mock_pp_calls == before, "global_set: no duplicate");
	memset(&g, 0, sizeof(g));
	g.global_pps = 100;
	CHECK(vpp_sdk_punt_policy_global_set(&g) == 0, "global_set: burst auto");
	CHECK(vpp_sdk_punt_policy_shadow.global.global_burst == 100,
	      "global_set: burst=pps");
}

static void
test_alert_queue(void)
{
	struct vpp_sdk_punt_policy_alert out[4];
	struct vpp_sdk_punt_policy_alert a;
	size_t n = 0;
	uint64_t rx = 0, drop = 0;
	vapi_payload_punt_policy_alert p;
	int i;

	/* 清空队列与统计 */
	vpp_sdk_punt_policy_shadow.alert_head = 0;
	vpp_sdk_punt_policy_shadow.alert_tail = 0;
	vpp_sdk_punt_policy_shadow.alert_rx = 0;
	vpp_sdk_punt_policy_shadow.alert_dropped = 0;
	vpp_sdk_punt_policy_shadow.alert_cb = NULL;

	memset(&p, 0, sizeof(p));
	p.reason = 65;
	p.alert_reason = VPP_SDK_PUNT_POLICY_ALERT_RATE_EXCEEDED;
	p.color = VPP_SDK_PUNT_POLICY_COLOR_YELLOW;
	p.priority = 3;
	strcpy((char *) p.reason_name, "custom");
	p.sw_if_index = 7;
	p.cfg_pps = 200;
	p.observed_pps = 300;
	p.dropped = 100;
	p.duration_ms = 50;
	p.ts_ms = 1234;
	for (i = 0; i < 3; i++)
		(void) vpp_sdk_punt_policy_alert_event_cb(NULL, NULL, &p);
	CHECK(vpp_sdk_punt_policy_alert_poll(out, 4, &n, 0) == 0 && n == 3,
	      "alert poll: 3 events");
	CHECK(out[0].reason == 65 && !strcmp(out[0].reason_name, "custom") &&
	      out[0].alert_reason == 1 && out[0].cfg_pps == 200 &&
	      out[0].observed_pps == 300 && out[0].dropped == 100 &&
	      out[0].ts_ms == 1234, "alert fields");
	CHECK(vpp_sdk_punt_policy_alert_poll(out, 4, &n, 0) == 0 && n == 0,
	      "alert poll: empty after drain");

	/* 队列容量 256（环形队列剩 255 个可用）：溢出计数 */
	for (i = 0; i < 300; i++)
		(void) vpp_sdk_punt_policy_alert_event_cb(NULL, NULL, &p);
	vpp_sdk_punt_policy_alert_stats(&rx, &drop);
	CHECK(rx == 303 && drop > 0, "alert queue: overflow counted");
	/* 部分 poll */
	CHECK(vpp_sdk_punt_policy_alert_poll(out, 2, &n, 0) == 0 && n == 2,
	      "alert poll: partial");
}

int
main(void)
{
	test_names();
	test_defaults();
	test_shadow_validation_idempotency();
	test_alert_queue();
	printf("\n=== punt_policy mock: %s (fails=%d) ===\n",
	       fails ? "FAIL" : "PASS", fails);
	return fails ? 1 : 0;
}
