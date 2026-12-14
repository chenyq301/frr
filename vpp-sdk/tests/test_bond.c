// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_bond.c - bond 模块纯逻辑单元测试（不依赖 VPP）。
 *
 * 覆盖：
 *   - mode / lb 校验
 *   - 成员集合差集（replace_members 的 diff）
 *   - 影子表增删查
 *   - 边界与非法输入
 *
 * 用法：make tests/test_bond && ./tests/test_bond
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_bond.h"

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS " fmt "\n", ##__VA_ARGS__);       \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL " fmt "\n", ##__VA_ARGS__);       \
		}                                                            \
	} while (0)

/* U1：mode/lb 校验。 */
static void test_validate(void)
{
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_ROUND_ROBIN, 0) == 0,
	      "U1.1 RR/L2 合法");
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_ACTIVE_BACKUP, 0) ==
		      0,
	      "U1.2 AB/L2 合法");
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_XOR, VPP_SDK_BOND_LB_L34) ==
		      0,
	      "U1.3 XOR/L34 合法");
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_LACP, VPP_SDK_BOND_LB_L23) ==
		      0,
	      "U1.4 LACP/L23 合法");
	CHECK(vpp_bond_validate_mode_lb(0, 0) == -EINVAL, "U1.5 mode=0 非法");
	CHECK(vpp_bond_validate_mode_lb(6, 0) == -EINVAL, "U1.6 mode=6 非法");
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_XOR, 3) == -EINVAL,
	      "U1.7 lb=3 非法");
	CHECK(vpp_bond_validate_mode_lb(VPP_SDK_BOND_MODE_XOR, 255) == -EINVAL,
	      "U1.8 lb=255 非法");
}

/* U2：差集（全新增）。 */
static void test_diff_add(void)
{
	uint32_t cur[] = { 10 };
	uint32_t want[] = { 10, 11, 12 };
	uint32_t to_add[8], to_del[8];
	uint32_t nadd = 8, ndel = 8;
	int rc;

	rc = vpp_bond_diff_members(cur, 1, want, 3, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == 0, "U2.1 diff 成功");
	CHECK(nadd == 2, "U2.2 to_add=2 (got %u)", nadd);
	CHECK(ndel == 0, "U2.3 to_del=0 (got %u)", ndel);
	CHECK(nadd == 2 && to_add[0] == 11 && to_add[1] == 12,
	      "U2.4 to_add=[11,12]");
}

/* U3：差集（全删除）。 */
static void test_diff_del(void)
{
	uint32_t cur[] = { 10, 11 };
	uint32_t want[1] = { 0 };
	uint32_t to_add[8], to_del[8];
	uint32_t nadd = 8, ndel = 8;
	int rc;

	rc = vpp_bond_diff_members(cur, 2, NULL, 0, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == 0, "U3.1 diff 成功 (want 空)");
	CHECK(nadd == 0, "U3.2 to_add=0");
	CHECK(ndel == 2 && to_del[0] == 10 && to_del[1] == 11,
	      "U3.3 to_del=[10,11]");

	/* 目标集合含 0 应被忽略。 */
	nadd = 8;
	ndel = 8;
	rc = vpp_bond_diff_members(cur, 2, want, 1, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == 0 && nadd == 0 && ndel == 2,
	      "U3.4 want[0]=0 被忽略");
}

/* U4：差集（混合：换成员）。 */
static void test_diff_replace(void)
{
	uint32_t cur[] = { 10, 11, 12 };
	uint32_t want[] = { 11, 13 };
	uint32_t to_add[8], to_del[8];
	uint32_t nadd = 8, ndel = 8;
	int rc;

	rc = vpp_bond_diff_members(cur, 3, want, 2, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == 0, "U4.1 diff 成功");
	CHECK(nadd == 1 && to_add[0] == 13, "U4.2 to_add=[13]");
	CHECK(ndel == 2 && to_del[0] == 10 && to_del[1] == 12,
	      "U4.3 to_del=[10,12]");
}

/* U5：差集（相同集合 = 无操作）。 */
static void test_diff_same(void)
{
	uint32_t cur[] = { 10, 11 };
	uint32_t want[] = { 11, 10 };
	uint32_t to_add[8], to_del[8];
	uint32_t nadd = 8, ndel = 8;
	int rc;

	rc = vpp_bond_diff_members(cur, 2, want, 2, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == 0 && nadd == 0 && ndel == 0, "U5.1 无变化");
}

/* U6：差集（容量不足 -> -ENOSPC）。 */
static void test_diff_enospc(void)
{
	uint32_t cur[] = { 10 };
	uint32_t want[] = { 10, 11, 12, 13 };
	uint32_t to_add[1], to_del[1];
	uint32_t nadd = 1, ndel = 1;
	int rc;

	rc = vpp_bond_diff_members(cur, 1, want, 4, to_add, &nadd, to_del,
				   &ndel);
	CHECK(rc == -ENOSPC, "U6.1 缓冲区不足 -> ENOSPC");
}

/* U7：差集（非法参数）。 */
static void test_diff_invalid(void)
{
	uint32_t cur[] = { 1 };
	uint32_t to_add[4], to_del[4];
	uint32_t nadd = 4, ndel = 4;

	CHECK(vpp_bond_diff_members(NULL, 1, cur, 1, to_add, &nadd,
				    to_del, &ndel) == -EINVAL,
	      "U7.1 cur=NULL 拒绝");
	CHECK(vpp_bond_diff_members(cur, 1, cur, 1, to_add, &nadd,
				    to_del, &ndel) == 0,
	      "U7.2 正常 cur=want");
	CHECK(vpp_bond_diff_members(cur, 1, cur, 1, to_add, NULL,
				    to_del, &ndel) == -EINVAL,
	      "U7.3 nadd=NULL 拒绝");
	{
		uint32_t n0 = 0;

		CHECK(vpp_bond_diff_members(cur, 1, cur, 1, NULL, &n0,
					    to_del, &ndel) == 0,
		      "U7.4 容量 0 且无新增可 to_add=NULL");
		CHECK(n0 == 0, "U7.5 nadd=0");
	}
}

/* U8：影子表增删查。 */
static void test_shadow(void)
{
	struct vpp_sdk_bond_shadow *g;

	vpp_bond_shadow_reset();
	CHECK(vpp_bond_shadow_find_idx(100) == NULL, "U8.1 空表查不到");

	g = vpp_bond_shadow_alloc();
	CHECK(g != NULL, "U8.2 分配成功");
	g->id = 5;
	g->sw_if_index = 100;
	g->mode = VPP_SDK_BOND_MODE_XOR;
	g->lb = VPP_SDK_BOND_LB_L2;
	g->nmembers = 2;
	g->members[0] = 10;
	g->members[1] = 11;

	CHECK(vpp_bond_shadow_find_idx(100) == g, "U8.3 按 idx 查到");
	CHECK(vpp_bond_shadow_find_id(5) == g, "U8.4 按 id 查到");
	CHECK(vpp_bond_shadow_find_id(6) == NULL, "U8.5 错误 id 查不到");

	vpp_bond_shadow_remove(100);
	CHECK(vpp_bond_shadow_find_idx(100) == NULL, "U8.6 移除后查不到");
	CHECK(vpp_bond_shadow_find_id(5) == NULL, "U8.7 移除后 id 查不到");

	/* 填满表：第 64 个之后分配失败。 */
	for (int i = 0; i < VPP_SDK_BOND_MAX_GROUPS; i++) {
		g = vpp_bond_shadow_alloc();
		CHECK(g != NULL, "U8.8.%d 分配第 %d 项", i, i);
		if (g) {
			g->id = (uint32_t)(i + 1);
			g->sw_if_index = (uint32_t)(1000 + i);
		}
	}
	CHECK(vpp_bond_shadow_alloc() == NULL, "U8.9 表满分配失败");
	vpp_bond_shadow_reset();
	CHECK(vpp_bond_shadow_find_idx(1000) == NULL, "U8.10 复位后为空");
}

int main(void)
{
	printf("=== bond 模块单元测试 ===\n");

	test_validate();
	test_diff_add();
	test_diff_del();
	test_diff_replace();
	test_diff_same();
	test_diff_enospc();
	test_diff_invalid();
	test_shadow();

	printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
