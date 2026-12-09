/*
 * SPDX-License-Identifier: Apache-2.0
 * test_laguard_integration.c - laguard SDK 集成测试（需要真实 VPP + 插件）
 *
 * 覆盖：
 *   I-01 vpp_sdk_init 后 laguard 能力探测成功
 *   I-02 set_action + enable → VPP 侧配置生效
 *   I-03 影子幂等（重复设置不报错）
 *   I-04 非法动作被 SDK 提前拒绝（-EINVAL），VPP 无变化
 *   I-05 interface_set 覆盖写 + interface_get 回读一致
 *   I-06 attack_enable_all / set_action_all
 *   I-07 set_defaults + interface_ensure
 *   I-08 get_stats / get_group_stats 可用
 *   I-09 get_global 读到 punt_reason[4]
 *   I-10 插件不可用时降级（用 VPP_SDK_DISABLE 模拟，单独进程执行）
 *
 * 用法：
 *   ./test_laguard_integration [ifname]
 *
 * 说明：
 *   - ifname 默认 pg0（测试环境里 packet-generator 接口）；
 *   - 退出码 0 全部通过。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"

static int failures;
static const char *ifname = "pg0";

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (!(cond)) {                                               \
			printf("FAIL " fmt "\n", ##__VA_ARGS__);              \
			failures++;                                          \
		} else {                                                     \
			printf("PASS " fmt "\n", ##__VA_ARGS__);              \
		}                                                            \
	} while (0)

int main(int argc, char **argv)
{
	struct vpp_sdk_laguard_rule rule;
	struct vpp_sdk_laguard_rule rules[VPP_SDK_LAGUARD_ATTACK_MAX];
	struct vpp_sdk_laguard_stat stats[64];
	struct vpp_sdk_laguard_group_stats gs;
	struct vpp_sdk_laguard_global g;
	uint8_t en[VPP_SDK_LAGUARD_ATTACK_MAX];
	uint16_t ac[VPP_SDK_LAGUARD_ATTACK_MAX];
	uint32_t mask;
	uint16_t got_actions[VPP_SDK_LAGUARD_ATTACK_MAX];
	size_t n;
	char abuf[64];
	int rv;

	if (argc > 1)
		ifname = argv[1];

	/* ---------------- I-01 连接与能力 ---------------- */
	rv = vpp_sdk_init(NULL);
	CHECK(rv == 0, "I-01 vpp_sdk_init (%s)", vpp_sdk_last_error());
	if (rv != 0)
		return 1;
	CHECK(vpp_sdk_laguard_available(),
	      "I-01 laguard plugin detected (%s)", vpp_sdk_last_error());

	/* ---------------- I-02 set_action + enable ---------------- */
	rv = vpp_sdk_laguard_attack_set_action(
		ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_TEARDROP,
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT);
	CHECK(rv == 0, "I-02 set_action teardrop=drop+alert (%s)",
	      vpp_sdk_last_error());

	rv = vpp_sdk_laguard_attack_enable_disable(
		ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_TEARDROP, 1);
	CHECK(rv == 0, "I-02 enable teardrop (%s)", vpp_sdk_last_error());

	rv = vpp_sdk_laguard_attack_get(ifname, ~0U,
					VPP_SDK_LAGUARD_ATTACK_TEARDROP, &rule);
	CHECK(rv == 0, "I-02 attack_get (%s)", vpp_sdk_last_error());
	CHECK(rule.enabled == 1, "I-02 VPP 侧 enabled=1");
	CHECK(rule.actions == (VPP_SDK_LAGUARD_ACTION_DROP
			       | VPP_SDK_LAGUARD_ACTION_ALERT),
	      "I-02 VPP 侧 actions=drop+alert (got %s)",
	      vpp_sdk_laguard_action_str(rule.actions, abuf, sizeof(abuf)));

	/* ---------------- I-03 影子幂等 ---------------- */
	rv = vpp_sdk_laguard_attack_set_action(
		ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_TEARDROP,
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT);
	CHECK(rv == 0, "I-03 重复 set_action 幂等成功");
	rv = vpp_sdk_laguard_attack_enable_disable(
		ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_TEARDROP, 1);
	CHECK(rv == 0, "I-03 重复 enable 幂等成功");

	/* ---------------- I-04 非法动作 ---------------- */
	rv = vpp_sdk_laguard_attack_set_action(
		ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_LAND,
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU);
	CHECK(rv == -EINVAL, "I-04 非法动作被拒绝（got %d）", rv);
	rv = vpp_sdk_laguard_attack_get(ifname, ~0U, VPP_SDK_LAGUARD_ATTACK_LAND,
					&rule);
	CHECK(rv == 0 && rule.actions == 0, "I-04 VPP 侧未被改动");

	/* ---------------- I-05 interface_set / get ---------------- */
	memset(en, 0, sizeof(en));
	memset(ac, 0, sizeof(ac));
	en[VPP_SDK_LAGUARD_ATTACK_LAND] = 1;
	ac[VPP_SDK_LAGUARD_ATTACK_LAND] = VPP_SDK_LAGUARD_ACTION_DROP;
	en[VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO] = 1;
	ac[VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO] = VPP_SDK_LAGUARD_ACTION_ALERT;
	rv = vpp_sdk_laguard_interface_set(ifname, ~0U, en, ac);
	CHECK(rv == 0, "I-05 interface_set (%s)", vpp_sdk_last_error());

	rv = vpp_sdk_laguard_interface_get(ifname, ~0U, &mask, got_actions);
	CHECK(rv == 0, "I-05 interface_get (%s)", vpp_sdk_last_error());
	CHECK(mask == ((1u << VPP_SDK_LAGUARD_ATTACK_LAND)
		       | (1u << VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO)),
	      "I-05 回读 enable_mask 一致 (0x%x)", mask);
	CHECK(got_actions[VPP_SDK_LAGUARD_ATTACK_LAND]
		      == VPP_SDK_LAGUARD_ACTION_DROP,
	      "I-05 回读 land actions 一致");
	CHECK(got_actions[VPP_SDK_LAGUARD_ATTACK_TEARDROP] == 0,
	      "I-05 覆盖写：teardrop 已被关闭");

	/* ---------------- I-06 批量 ---------------- */
	rv = vpp_sdk_laguard_attack_enable_all(
		VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN, 1, NULL, ~0U, 1);
	CHECK(rv == 0, "I-06 enable_all frag-align (%s)", vpp_sdk_last_error());
	rv = vpp_sdk_laguard_attack_set_action_all(
		VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN, VPP_SDK_LAGUARD_ACTION_ALERT,
		NULL, ~0U, 1);
	CHECK(rv == 0, "I-06 set_action_all frag-align=alert (%s)",
	      vpp_sdk_last_error());

	/* ---------------- I-07 默认策略 ---------------- */
	rv = vpp_sdk_laguard_set_defaults(en, ac);
	CHECK(rv == 0, "I-07 set_defaults");
	rv = vpp_sdk_laguard_interface_ensure(ifname, ~0U, 1);
	CHECK(rv == 0, "I-07 interface_ensure override=1 (%s)",
	      vpp_sdk_last_error());
	rv = vpp_sdk_laguard_interface_get(ifname, ~0U, &mask, got_actions);
	CHECK(rv == 0 && mask == ((1u << VPP_SDK_LAGUARD_ATTACK_LAND)
				  | (1u << VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO)),
	      "I-07 ensure 后配置等于默认策略 (mask=0x%x)", mask);

	/* ---------------- I-08 统计 ---------------- */
	rv = vpp_sdk_laguard_get_stats(~0U, VPP_SDK_LAGUARD_ATTACK_MAX, stats, &n);
	CHECK(rv == 0 && n > 0, "I-08 get_stats 返回 %zu 条", n);
	rv = vpp_sdk_laguard_get_group_stats(&gs);
	CHECK(rv == 0, "I-08 get_group_stats (%s)", vpp_sdk_last_error());

	/* ---------------- I-09 全局参数 ---------------- */
	rv = vpp_sdk_laguard_get_global(&g);
	CHECK(rv == 0, "I-09 get_global (%s)", vpp_sdk_last_error());
	CHECK(g.group_timeout_ms > 0, "I-09 group_timeout_ms=%u",
	      g.group_timeout_ms);
	CHECK(g.punt_reason[0] != 0, "I-09 punt_reason[0]=%u（ip4-drop）",
	      g.punt_reason[0]);
	CHECK(strcmp(vpp_sdk_laguard_attack_name(VPP_SDK_LAGUARD_ATTACK_TEARDROP),
		     "teardrop") == 0,
	      "I-09 名称工具正确");

	/* ---------------- 降级检查 ---------------- */
	CHECK(vpp_sdk_laguard_attack_supported(VPP_SDK_LAGUARD_ATTACK_LAND),
	      "I-10 land 受支持");
	CHECK(!vpp_sdk_laguard_attack_supported(
		      VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT),
	      "I-10 icmp-amp-limit 一期不支持");

	vpp_sdk_fini();
	printf("=== %s (%d failure(s)) ===\n", failures ? "FAILED" : "OK",
	       failures);
	return failures ? 1 : 0;
}
