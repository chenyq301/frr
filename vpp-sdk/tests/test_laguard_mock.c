/*
 * SPDX-License-Identifier: Apache-2.0
 * test_laguard_mock.c - laguard SDK 业务层单元测试（纯逻辑，无需 VPP）
 *
 * 覆盖：
 *   T1 动作互斥校验（DROP/FORWARD_TO_CPU/COPY_TO_CPU）
 *   T2 名称/枚举双向转换
 *   T3 actions 字符串格式化
 *   T4 影子状态幂等（重复 set 不发消息）
 *   T5 影子状态按接口隔离
 *   T6 默认策略（set_defaults / interface_ensure override 语义）
 *   T7 告警队列满时丢最旧并计数
 *   T8 插件不可用时返回 -ENOSYS
 *
 * 构建方式见 Makefile 的 TEST_LAGUARD 目标：
 *   链接 vpp_sdk_laguard.c + mock_vpp_sdk.c（后者提供 vapi 桩），
 *   用 -DVAPI_EMIT_TYPES_ONLY 让 vapi 头只发类型不生成实现。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

/* 事件 payload 需要 vapi 生成类型。 */
#include <vapi/laguard.api.vapi.h>

static int failures;

#define CHECK(cond, what)                                                     \
	do {                                                                  \
		if (!(cond)) {                                                \
			printf("FAIL %s (%s:%d)\n", (what), __FILE__, __LINE__); \
			failures++;                                           \
		} else {                                                      \
			printf("PASS %s\n", (what));                          \
		}                                                             \
	} while (0)

/* 让 caps 全部可用，模拟"插件已加载"。 */
static void caps_enable(void)
{
	memset(&vpp_sdk_laguard_caps, 0, sizeof(vpp_sdk_laguard_caps));
	vpp_sdk_laguard_caps.all_ok = true;
	vpp_sdk_laguard_caps.attack_enable_disable = true;
	vpp_sdk_laguard_caps.attack_set_action = true;
	vpp_sdk_laguard_caps.attack_get = true;
	vpp_sdk_laguard_caps.attack_dump = true;
	vpp_sdk_laguard_caps.interface_set = true;
	vpp_sdk_laguard_caps.interface_get = true;
	vpp_sdk_laguard_caps.attack_enable_all = true;
	vpp_sdk_laguard_caps.attack_set_action_all = true;
	vpp_sdk_laguard_caps.set_global = true;
	vpp_sdk_laguard_caps.get_global = true;
	vpp_sdk_laguard_caps.stats_dump = true;
	vpp_sdk_laguard_caps.group_stats_dump = true;
	vpp_sdk_laguard_caps.group_flush = true;
	vpp_sdk_laguard_caps.want_alert = true;
	vpp_sdk_laguard_caps.alert_event = true;
}

static void shadow_reset(void)
{
	memset(&vpp_sdk_laguard_shadow, 0, sizeof(vpp_sdk_laguard_shadow));
	vpp_sdk_laguard_shadow.inited = true;
	/* 端口映射：业务层按 Linux 接口名解析 sw_if_index。 */
	mock_lag_setup_ports();
}

/* ---------------- T1 动作互斥 ---------------- */

static void test_actions(void)
{
	CHECK(vpp_sdk_laguard_action_classify(0) == 3, "actions: NONE 合法（只转发）");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_DROP) == 0,
	      "actions: DROP 合法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU) == 1,
	      "actions: FORWARD_TO_CPU 合法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU) == 2,
	      "actions: COPY_TO_CPU 合法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_DROP
				      | VPP_SDK_LAGUARD_ACTION_ALERT) == 0,
	      "actions: DROP|ALERT 合法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_DROP
				      | VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU) < 0,
	      "actions: DROP|COPY 非法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_DROP
				      | VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU) < 0,
	      "actions: DROP|FORWARD 非法");
	CHECK(vpp_sdk_laguard_action_classify(VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU
				      | VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU) < 0,
	      "actions: FORWARD|COPY 非法");
	CHECK(vpp_sdk_laguard_action_classify(0x8000) < 0, "actions: 未知位非法");
}

/* ---------------- T2 名称转换 ---------------- */

static void test_names(void)
{
	int i;

	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
		const char *n = vpp_sdk_laguard_attack_name(i);
		int back = vpp_sdk_laguard_attack_from_name(n);

		CHECK(back == i, "names: 双向转换一致");
	}
	CHECK(vpp_sdk_laguard_attack_from_name("no-such-attack") < 0,
	      "names: 未知名称返回 -1");
	CHECK(strcmp(vpp_sdk_laguard_attack_name(VPP_SDK_LAGUARD_ATTACK_TEARDROP),
		     "teardrop") == 0,
	      "names: teardrop 名称正确");
	CHECK(strcmp(vpp_sdk_laguard_attack_name(999), "unknown") == 0,
	      "names: 越界返回 unknown");
}

/* ---------------- T3 动作字符串 ---------------- */

static void test_action_str(void)
{
	char buf[128];

	CHECK(strcmp(vpp_sdk_laguard_action_str(0, buf, sizeof(buf)), "none") == 0,
	      "action_str: 0 -> none");
	CHECK(strcmp(vpp_sdk_laguard_action_str(VPP_SDK_LAGUARD_ACTION_DROP
						| VPP_SDK_LAGUARD_ACTION_ALERT,
						buf, sizeof(buf)),
		     "drop+alert") == 0,
	      "action_str: drop+alert");
	CHECK(strcmp(vpp_sdk_laguard_action_str(
			     VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU, buf,
			     sizeof(buf)),
		     "copy-to-cpu") == 0,
	      "action_str: copy-to-cpu");
}

/* ---------------- T4/T5 影子状态 ---------------- */

static void test_shadow(void)
{
	struct vpp_sdk_laguard_ifcfg *c;
	int rv;

	caps_enable();
	shadow_reset();
	mock_reset();

	rv = vpp_sdk_laguard_attack_set_action("eth0", 1, VPP_SDK_LAGUARD_ATTACK_TEARDROP,
					       VPP_SDK_LAGUARD_ACTION_DROP);
	CHECK(rv == 0, "shadow: 首次 set_action 成功");
	c = lag_ifcfg_find("eth0");
	CHECK(c != NULL, "shadow: 创建了 eth0 的表项");
	CHECK(c && c->actions[VPP_SDK_LAGUARD_ATTACK_TEARDROP] ==
			  VPP_SDK_LAGUARD_ACTION_DROP,
	      "shadow: action 已记录");

	/* 幂等：同样的配置不应再发消息 */
	mock_reset();
	rv = vpp_sdk_laguard_attack_set_action("eth0", 1, VPP_SDK_LAGUARD_ATTACK_TEARDROP,
					       VPP_SDK_LAGUARD_ACTION_DROP);
	CHECK(rv == 0, "shadow: 重复 set 返回 0");
	CHECK(mock_lag_calls == 0, "shadow: 重复 set 不发消息（幂等）");

	/* 不同接口互不影响 */
	rv = vpp_sdk_laguard_attack_set_action("eth1", 2, VPP_SDK_LAGUARD_ATTACK_LAND,
					       VPP_SDK_LAGUARD_ACTION_ALERT);
	CHECK(rv == 0, "shadow: eth1 独立配置成功");
	c = lag_ifcfg_find("eth0");
	CHECK(c && c->actions[VPP_SDK_LAGUARD_ATTACK_LAND] == 0,
	      "shadow: eth0 未受 eth1 影响");

	/* 非法动作被拒 */
	rv = vpp_sdk_laguard_attack_set_action(
		"eth0", 1, VPP_SDK_LAGUARD_ATTACK_TEARDROP,
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU);
	CHECK(rv == -EINVAL, "shadow: 非法动作返回 -EINVAL");
}

/* ---------------- T6 默认策略 ---------------- */

static void test_defaults(void)
{
	uint8_t en[VPP_SDK_LAGUARD_ATTACK_MAX] = { 0 };
	uint16_t ac[VPP_SDK_LAGUARD_ATTACK_MAX] = { 0 };
	int rv;

	caps_enable();
	shadow_reset();
	mock_reset();

	/* 自定义默认：只开 Land */
	en[VPP_SDK_LAGUARD_ATTACK_LAND] = 1;
	ac[VPP_SDK_LAGUARD_ATTACK_LAND] = VPP_SDK_LAGUARD_ACTION_DROP;
	rv = vpp_sdk_laguard_set_defaults(en, ac);
	CHECK(rv == 0, "defaults: set_defaults 成功");
	CHECK(vpp_sdk_laguard_shadow.defaults_set, "defaults: 已记录");

	/* 首次 ensure：套用默认 */
	rv = vpp_sdk_laguard_interface_ensure("eth9", 9, 0);
	CHECK(rv == 0, "defaults: 首次 ensure 成功");
	CHECK(mock_lag_last_enabled[VPP_SDK_LAGUARD_ATTACK_LAND] == 1,
	      "defaults: 套用了默认 enabled");

	/* 已配置且 override=0：不再覆盖 */
	mock_reset();
	rv = vpp_sdk_laguard_interface_ensure("eth9", 9, 0);
	CHECK(rv == 0, "defaults: 重复 ensure 成功");
	CHECK(mock_lag_calls == 0, "defaults: override=0 不覆盖已配置");

	/* override=1：强制覆盖 */
	mock_reset();
	rv = vpp_sdk_laguard_interface_ensure("eth9", 9, 1);
	CHECK(rv == 0, "defaults: override=1 成功");
	CHECK(mock_lag_calls > 0, "defaults: override=1 重新下发");
}

/* ---------------- T7 告警队列 ---------------- */

static void test_alert_queue(void)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	vapi_payload_laguard_alert ev;
	int i;

	shadow_reset();
	/* 环形队列实际可存 CAPACITY-1 条（head==tail 表示空）。 */
	for (i = 0; i < VPP_SDK_LAGUARD_ALERT_QUEUE + 8; i++) {
		memset(&ev, 0, sizeof(ev));
		ev.attack = (uint8_t)i;
		(void)vpp_sdk_laguard_alert_event_cb(NULL, NULL, &ev);
	}
	CHECK(sh->alert_dropped == 9, "alert: 队列满丢最旧并计数");
	CHECK(sh->alert_q_head != sh->alert_q_tail, "alert: 队列非空");
	{
		uint32_t stored = (sh->alert_q_tail + VPP_SDK_LAGUARD_ALERT_QUEUE
				   - sh->alert_q_head)
				  % VPP_SDK_LAGUARD_ALERT_QUEUE;

		CHECK(stored == VPP_SDK_LAGUARD_ALERT_QUEUE - 1,
		      "alert: 队列容量为 CAPACITY-1");
		CHECK(sh->alert_q[sh->alert_q_head].attack == 9,
		      "alert: 丢弃的是最旧的 9 条");
	}
}

/* ---------------- T8 插件不可用 ---------------- */

static void test_unavailable(void)
{
	int rv;

	memset(&vpp_sdk_laguard_caps, 0, sizeof(vpp_sdk_laguard_caps));
	CHECK(!vpp_sdk_laguard_available(), "caps: 不可用");
	rv = vpp_sdk_laguard_attack_set_action("eth0", 1, 0,
					       VPP_SDK_LAGUARD_ACTION_DROP);
	CHECK(rv == -ENOSYS, "caps: 不可用时返回 -ENOSYS");
	rv = vpp_sdk_laguard_get_stats(0, 0, NULL, NULL);
	CHECK(rv == -EINVAL, "stats: 空指针返回 -EINVAL");
	CHECK(!vpp_sdk_laguard_attack_supported(
		      VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT),
	      "caps: ICMP_AMP_LIMIT 一期不支持");
}

int main(void)
{
	printf("=== laguard SDK unit tests ===\n");
	test_actions();
	test_names();
	test_action_str();
	test_shadow();
	test_defaults();
	test_alert_queue();
	test_unavailable();
	printf("=== %s (%d failure(s)) ===\n", failures ? "FAILED" : "OK",
	       failures);
	return failures ? 1 : 0;
}
