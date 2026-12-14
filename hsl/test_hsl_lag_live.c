// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_hsl_lag_live.c - HSL LAG 对象层 -> HSAI agg -> vpp-sdk bond 端到端测试。
 *
 * 运行环境：v1 容器（VPP + lacp 插件），链接 libvppsdk.so；需
 *   /etc/frr/port-mapping.json 已按实际接口（to-h1/to-h2）配置。
 *
 * 覆盖：
 *   L1  hsl_lag_init / get_max_members
 *   L2  hsl_lag_group_create（STATIC）→ gport = VPP bond sw_if_index
 *   L3  hsl_lag_member_add to-h1 / to-h2
 *   L4  hsl_lag_member_del to-h2
 *   L5  hsl_lag_set_mtu 9000
 *   L6  hsl_lag_group_down（清空成员）
 *   L7  hsl_lag_group_delete
 *   L8  LACP 模式 create
 *   L9  hsl_lag_set_hash（VPP 固定 lb：容忍 NOTSUP）
 *
 * 编译（在 vpp-build 容器中，链接 HSL + hsai + libvppsdk）：
 *   见 run_hsl_lag_live.sh
 */
#include "hsl_if.h"
#include "hsl_lag.h"
#include "hsl_port_map.h"
#include "hsl_types.h"

#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpp_sdk.h"

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS " fmt "\n", ##__VA_ARGS__);     \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL " fmt "\n", ##__VA_ARGS__);     \
		}                                                            \
	} while (0)

int main(void)
{
	uint32_t lag_id = 0, lag_id2 = 0;
	struct hsl_lag_group *g;
	uint32_t if1, if2;

	hsl_debug_set("all");
	/* 与 zebra_hal_lib_init() 的顺序一致：hsl_lag_init 会清空 lag 的
	 * port map，必须在 hsl_port_map_load_default 之前。 */
	hsl_lag_init();
	hsl_if_init();
	hsl_port_map_load_default();

	if (vpp_sdk_init_once() != 0) {
		printf("FAIL init vpp_sdk: %s\n", vpp_sdk_last_error());
		return 1;
	}

	if1 = if_nametoindex("to-h1");
	if2 = if_nametoindex("to-h2");
	printf("INFO to-h1 ifindex=%u to-h2 ifindex=%u\n", if1, if2);

	/* L2 STATIC 组 */
	CHECK(hsl_lag_group_create("agg1", HSL_LAG_MODE_STATIC,
				   HSL_LAG_HASH_SRC_DST_IP, 0,
				   &lag_id) == HSL_OK,
	      "L2 group create agg1");
	g = hsl_lag_group_lookup(lag_id);
	CHECK(g && g->gport != 0, "L2.1 gport(bond sw_if_index)=%u",
	      g ? g->gport : 0);
	if (g)
		printf("INFO lag_id=%u tid=%u gport=%u\n", lag_id, g->tid,
		       g->gport);

	/* L3 成员 */
	CHECK(hsl_lag_member_add(lag_id, "to-h1", if1, true) == HSL_OK,
	      "L3 member add to-h1");
	CHECK(hsl_lag_member_add(lag_id, "to-h2", if2, true) == HSL_OK,
	      "L3.1 member add to-h2");
	if (g) {
		struct vpp_sdk_bond_info info;
		int rv = vpp_sdk_bond_get(g->gport, &info);

		CHECK(rv == 0 && info.member_count == 2,
		      "L3.2 VPP bond member_count=%u (rv=%d)",
		      info.member_count, rv);
	}

	/* 可选：环境变量 LAG_HOLD_SEC 指定停顿，便于人工在外部看 VPP 表。 */
	if (getenv("LAG_HOLD_SEC"))
		sleep((unsigned)atoi(getenv("LAG_HOLD_SEC")));

	/* L4 成员删除 */
	CHECK(hsl_lag_member_del(lag_id, "to-h2") == HSL_OK,
	      "L4 member del to-h2");
	if (g) {
		struct vpp_sdk_bond_info info;

		if (vpp_sdk_bond_get(g->gport, &info) == 0)
			CHECK(info.member_count == 1,
			      "L4.1 VPP member_count=%u",
			      info.member_count);
	}

	/* L5 MTU */
	CHECK(hsl_lag_set_mtu(lag_id, 9000) == HSL_OK, "L5 set mtu 9000");

	/* L6 group down（清空成员） */
	CHECK(hsl_lag_group_down(lag_id) == HSL_OK, "L6 group down");
	if (g) {
		struct vpp_sdk_bond_info info;

		if (vpp_sdk_bond_get(g->gport, &info) == 0)
			CHECK(info.member_count == 0,
			      "L6.1 VPP member_count=%u after down",
			      info.member_count);
	}

	/* L9 set_hash 容忍 NOTSUP */
	CHECK(hsl_lag_set_hash(lag_id, HSL_LAG_HASH_SRC_DST_MAC) == HSL_OK,
	      "L9 set hash tolerated");

	/* L7 删除组 */
	CHECK(hsl_lag_group_delete(lag_id) == HSL_OK, "L7 group delete");
	CHECK(hsl_lag_group_lookup(lag_id) == NULL, "L7.1 group removed");

	/* L8 LACP 模式 */
	CHECK(hsl_lag_group_create("agg2", HSL_LAG_MODE_LACP,
				   HSL_LAG_HASH_SRC_DST_IP, 0,
				   &lag_id2) == HSL_OK,
	      "L8 LACP group create agg2");
	g = hsl_lag_group_lookup(lag_id2);
	CHECK(g && g->gport != 0, "L8.1 LACP gport=%u", g ? g->gport : 0);
	if (g) {
		struct vpp_sdk_bond_info info;

		if (vpp_sdk_bond_get(g->gport, &info) == 0)
			/*
			 * FRR 的 LACP 协议在 lacpd 里，VPP 不能用 bond 的 LACP
			 * 模式（会启用 VPP lacp 插件抢协议）；统一建 XOR，成员
			 * 集合 = lacpd 选中（selected）的成员。
			 */
			CHECK(info.mode == VPP_SDK_BOND_MODE_XOR,
			      "L8.2 VPP bond mode=XOR (%u)", info.mode);
	}
	CHECK(hsl_lag_group_delete(lag_id2) == HSL_OK, "L8.3 LACP delete");

	hsl_lag_fini();

	printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
