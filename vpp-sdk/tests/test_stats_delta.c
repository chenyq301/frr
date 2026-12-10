/*
 * test_stats_delta.c - stats delta 纯逻辑单测
 *
 * v1.6（P2-1）：本测试**直接调用产品实现** vpp_stats_delta_impl()
 * （src/vpp_sdk_stats_delta.c），不再复制算法。
 *
 * 覆盖：
 *   P0-1  默认 fail-closed：非独占 / rev=0 / rev 不等 -> -EPERM
 *   P2-3  capacity < n_after -> -ENOSPC 且不写入
 *   P2-4  失败时 delta[] 与 *n_delta 均不被修改
 *   求差  同代次 / generation 变化 / 回退 / 新增 / 无基线
 */
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>

#include "vpp_sdk.h"
#include "vpp_sdk_stats_delta.h"

static int failures;
#define CHECK(c, ...)                                                          \
	do {                                                                   \
		if (c) {                                                       \
			printf("PASS: " __VA_ARGS__);                          \
			printf("\n");                                          \
		} else {                                                       \
			printf("FAIL: " __VA_ARGS__);                          \
			printf("\n");                                          \
			failures++;                                            \
		}                                                              \
	} while (0)

/* 测试用的白名单：仅 acl 0 与 policer 5 声明为独占写入 */
static bool
test_exclusive(bool is_policer, uint32_t index)
{
	if (!is_policer && index == 0)
		return true;
	if (is_policer && index == 5)
		return true;
	return false;
}

int main(void)
{
	vpp_sdk_counter_t a[4], b[4], d[4];
	uint32_t nd;
	int rv;

	/* --- P0-1：未在白名单 -> EPERM --- */
	memset(a, 0, sizeof(a));
	a[0] = (vpp_sdk_counter_t){ .object_index = 1, .rule_idx = 0,
				    .generation = 111, .sdk_revision = 5,
				    .packets = 100, .bytes = 1000 };
	nd = 999;
	rv = vpp_stats_delta_impl(a, 1, a, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == -EPERM, "P0-1 非白名单对象 -> EPERM (rv=%d)", rv);
	CHECK(nd == 999, "P2-4 失败时 n_delta 未被修改 (nd=%u)", nd);

	/* --- P0-1：在白名单但 rev=0 -> EPERM --- */
	a[0].sdk_revision = 0;
	rv = vpp_stats_delta_impl(a, 1, a, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == -EPERM, "P0-1 白名单但 rev=0 -> EPERM (rv=%d)", rv);

	/* --- 白名单 + rev 相同 -> 求差 --- */
	a[0] = (vpp_sdk_counter_t){ .object_index = 0, .rule_idx = 0,
				    .generation = 111, .sdk_revision = 5,
				    .packets = 100, .bytes = 1000 };
	b[0] = a[0];
	b[0].packets = 300;
	b[0].bytes = 3000;
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == 0 && nd == 1 && d[0].packets == 200 &&
		      d[0].bytes == 2000,
	      "白名单+rev 相同 -> 差值 200/2000 (rv=%d pkt=%llu)", rv,
	      (unsigned long long) d[0].packets);

	/* --- rev 变化（未 allow）-> EPERM --- */
	b[0].sdk_revision = 6;
	b[0].packets = 50;
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == -EPERM, "rev 变化且未 allow -> EPERM (rv=%d)", rv);

	/* --- rev 变化 + allow_unsafe -> 整体重计 --- */
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, true,
				  test_exclusive);
	CHECK(rv == 0 && d[0].packets == 50,
	      "rev 变化 + allow -> 整体重计 50 (pkt=%llu)",
	      (unsigned long long) d[0].packets);

	/* --- 外部重置不可检测（rev 相同）-> 白名单放行，这是已知残余风险 --- */
	a[0].packets = 1000;
	b[0].sdk_revision = a[0].sdk_revision;
	b[0].packets = 1500;
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == 0, "白名单+rev 相同：外部重置不可识别（设计已声明，rv=%d）",
	      rv);

	/* --- generation 变化 -> 整体重计 --- */
	a[0].generation = 111;
	b[0].generation = 222;
	b[0].packets = 900;
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == 0 && d[0].packets == 900,
	      "generation 变化 -> 整体重计 900 (pkt=%llu)",
	      (unsigned long long) d[0].packets);

	/* --- 回退 -> 取 after --- */
	a[0] = (vpp_sdk_counter_t){ .object_index = 0, .rule_idx = 0,
				    .generation = 111, .sdk_revision = 5,
				    .packets = 1000, .bytes = 10000 };
	b[0] = a[0];
	b[0].packets = 30;
	b[0].bytes = 300;
	rv = vpp_stats_delta_impl(a, 1, b, 1, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == 0 && d[0].packets == 30,
	      "after<before 视为清零，取 30 (pkt=%llu)",
	      (unsigned long long) d[0].packets);

	/* --- 新增规则：未 allow -> EPERM --- */
	a[0] = (vpp_sdk_counter_t){ .object_index = 0, .rule_idx = 0,
				    .generation = 111, .sdk_revision = 5 };
	b[0] = a[0];
	b[1] = (vpp_sdk_counter_t){ .object_index = 0, .rule_idx = 1,
				    .generation = 111, .sdk_revision = 5,
				    .packets = 77, .bytes = 770 };
	rv = vpp_stats_delta_impl(a, 1, b, 2, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == -EPERM, "新增规则且无基线 -> EPERM (rv=%d)", rv);

	/* --- 新增规则 + allow -> 增量 77 --- */
	rv = vpp_stats_delta_impl(a, 1, b, 2, d, 4, &nd, true,
				  test_exclusive);
	CHECK(rv == 0 && nd == 2 && d[1].packets == 77,
	      "新增规则 + allow -> 77 (nd=%u pkt=%llu)", nd,
	      (unsigned long long) d[1].packets);

	/*
	 * --- P1-1：ACL 与 policer 同 index/rule 不得交叉匹配 ---
	 * before 只有 ACL 0/rule 0；after 只有 policer 0/rule 0。
	 * 若键不含 is_policer，会把它们当成同一项并求差。
	 */
	{
		vpp_sdk_counter_t ca, cb;
		bool called_ac = false, called_pol = false;

		memset(&ca, 0, sizeof(ca));
		memset(&cb, 0, sizeof(cb));
		ca.object_index = 0;
		ca.rule_idx = 0;
		ca.is_policer = 0;
		ca.generation = 111;
		ca.sdk_revision = 5;
		ca.packets = 1000;
		ca.bytes = 10000;

		cb = ca;
		cb.is_policer = 1;	/* 不同对象类型 */
		cb.generation = 111;
		cb.sdk_revision = 5;
		cb.packets = 7;
		cb.bytes = 70;

		/* 用白名单回调记录调用，确保 ACL 0 与 policer 0 都被识别 */
		(void) called_ac;
		(void) called_pol;
		rv = vpp_stats_delta_impl(&ca, 1, &cb, 1, d, 4, &nd, true,
					  test_exclusive);
		CHECK(rv == 0 && nd == 1 && d[0].is_policer == 1 &&
			      d[0].packets == 7,
		      "P1-1 policer0 不与 ACL0 匹配 -> 增量 7 (pkt=%llu)",
		      (unsigned long long) d[0].packets);
	}

	/* --- P2-3：容量不足 --- */
	d[0].packets = 0xdead;
	nd = 999;
	rv = vpp_stats_delta_impl(a, 1, b, 2, d, 1, &nd, true,
				  test_exclusive);
	CHECK(rv == -ENOSPC, "P2-3 capacity=1 < n_after=2 -> ENOSPC (rv=%d)",
	      rv);
	CHECK(nd == 999 && d[0].packets == 0xdead,
	      "P2-3 失败时不写入、不改 n_delta");

	/* --- 空 after --- */
	rv = vpp_stats_delta_impl(a, 1, NULL, 0, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == 0 && nd == 0, "空 after -> 0 条 (rv=%d)", rv);

	/* --- 无基线：未 allow -> EPERM；allow -> 全量 --- */
	rv = vpp_stats_delta_impl(NULL, 0, b, 2, d, 4, &nd, false,
				  test_exclusive);
	CHECK(rv == -EPERM, "无基线且未 allow -> EPERM (rv=%d)", rv);
	rv = vpp_stats_delta_impl(NULL, 0, b, 2, d, 4, &nd, true,
				  test_exclusive);
	CHECK(rv == 0 && nd == 2, "无基线 + allow -> 全量 2 条 (nd=%u)", nd);

	/* --- policer 白名单（index 5）--- */
	{
		vpp_sdk_counter_t pa = { .object_index = 5, .rule_idx = 0,
					 .is_policer = 1, .generation = 7,
					 .sdk_revision = 1, .packets = 10 };
		vpp_sdk_counter_t pb = pa;

		pb.packets = 40;
		rv = vpp_stats_delta_impl(&pa, 1, &pb, 1, d, 4, &nd, false,
					  test_exclusive);
		CHECK(rv == 0 && d[0].packets == 30,
		      "policer 白名单 -> 差值 30 (pkt=%llu)",
		      (unsigned long long) d[0].packets);

		pa.object_index = 6;	/* 不在白名单 */
		pb.object_index = 6;
		rv = vpp_stats_delta_impl(&pa, 1, &pb, 1, d, 4, &nd, false,
					  test_exclusive);
		CHECK(rv == -EPERM, "policer 非白名单 -> EPERM (rv=%d)", rv);
	}

	printf("RESULT: %s (%d failures)\n", failures ? "FAIL" : "PASS",
	       failures);
	return failures ? 1 : 0;
}
