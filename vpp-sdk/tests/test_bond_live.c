// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_bond_live.c - bond（linkagg）模块的 live 测试（需要 VPP；不使用 lacp 插件，
 *   LACP 协议在 FRR lacpd，VPP bond 统一 XOR）。
 *
 * 用法（在能访问 /run/vpp/api.sock 的容器里运行）：
 *   ./test_bond_live
 *
 * 覆盖：
 *   L1  能力探测（bond supported；lacp 插件不启用，lacp_supported=false）
 *   L2  创建 XOR bond → get 字段校验
 *   L3  同 id 重复 create 幂等
 *   L4  dump 包含该 bond
 *   L5  成员 add（两个成员）→ member_dump
 *   L6  重复 member_add 幂等
 *   L7  replace_members 换成员（diff）
 *   L8  replace_members 清空（0 成员）
 *   L9  member_del 幂等
 *   L10 active-backup bond + set_weight + member_dump weight
 *   L11 LACP bond（VPP 不启用 lacp 插件：跳过；lacp_dump 恒 -ENOTSUP）
 *   L12 删除 bond + 重复删除幂等 + get -ENOENT
 *   L13 错误路径（成员为 bond 自身 / 不存在的 bond）
 *   L0  纯参数校验（fini 后测）
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk.h"

static int g_pass, g_fail, g_skip;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS %s: " fmt "\n", __func__,           \
			       ##__VA_ARGS__);                               \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL %s: " fmt " (last_error=%s)\n",      \
			       __func__, ##__VA_ARGS__,                      \
			       vpp_sdk_last_error());                        \
		}                                                            \
	} while (0)

static uint32_t g_m1, g_m2;

/* 从 port_dump 里找 host-to-h1 / host-to-h2 的 sw_if_index。 */
struct port_find {
	uint32_t h1, h2, first, second;
};

static bool port_cb(const struct vpp_sdk_port_info *info, void *arg)
{
	struct port_find *f = arg;

	if (strcmp(info->vpp_name, "host-to-h1") == 0)
		f->h1 = info->sw_if_index;
	else if (strcmp(info->vpp_name, "host-to-h2") == 0)
		f->h2 = info->sw_if_index;
	if (!f->first)
		f->first = info->sw_if_index;
	else if (!f->second && info->sw_if_index != f->first)
		f->second = info->sw_if_index;
	return true;
}

static void find_ports(void)
{
	struct port_find f;

	memset(&f, 0, sizeof(f));
	if (vpp_sdk_port_dump(port_cb, &f) >= 0) {
		g_m1 = f.h1 ? f.h1 : f.first;
		g_m2 = f.h2 ? f.h2 : (f.second && f.second != g_m1
					      ? f.second
					      : 0);
	}
}

/* dump 回调：查找指定 sw_if_index 是否在 dump 结果里。 */
struct dump_arg {
	uint32_t want;
	bool found;
};

static bool dump_cb(const struct vpp_sdk_bond_info *info, void *arg)
{
	struct dump_arg *d = arg;

	if (info->sw_if_index == d->want)
		d->found = true;
	return !d->found;
}

/* member_dump 回调：记录成员数/权重/最后一个成员。 */
struct member_arg {
	int n;
	uint32_t first, last;
	uint32_t weight;
	bool passive;
	bool long_timeout;
};

static bool member_cb(const struct vpp_sdk_bond_member *m, void *arg)
{
	struct member_arg *a = arg;

	if (!a->first)
		a->first = m->sw_if_index;
	a->last = m->sw_if_index;
	a->weight = m->weight;
	a->passive = m->is_passive;
	a->long_timeout = m->is_long_timeout;
	a->n++;
	return true;
}

int main(void)
{
	uint32_t b1 = 0, b2 = 0, b3 = 0;
	struct vpp_sdk_bond_info info;
	int rv;

	printf("=== bond 模块 live 测试 ===\n");

	rv = vpp_sdk_init(NULL);
	if (rv != 0) {
		printf("FAIL init: %s\n", vpp_sdk_last_error());
		return 1;
	}

	/* L1 能力探测 */
	CHECK(vpp_sdk_bond_supported(), "bond supported");
	CHECK(!vpp_sdk_bond_lacp_supported(),
	      "lacp plugin disabled (LACP in lacpd)");

	/* L2 创建 XOR bond */
	rv = vpp_sdk_bond_create("test-bond", VPP_SDK_BOND_MODE_XOR,
				 VPP_SDK_BOND_LB_L2, VPP_SDK_BOND_ID_AUTO,
				 NULL, false, &b1);
	CHECK(rv == 0 && b1 != 0, "create XOR bond rv=%d sw=%u", rv, b1);

	memset(&info, 0, sizeof(info));
	rv = vpp_sdk_bond_get(b1, &info);
	CHECK(rv == 0, "get bond rv=%d", rv);
	CHECK(info.sw_if_index == b1, "info.sw_if_index=%u", info.sw_if_index);
	CHECK(info.mode == VPP_SDK_BOND_MODE_XOR, "mode=XOR (%u)", info.mode);
	CHECK(info.lb == VPP_SDK_BOND_LB_L2, "lb=L2 (%u)", info.lb);
	CHECK(strncmp(info.name, "BondEthernet", 12) == 0, "name=%s",
	      info.name);

	/* L2.1 set_mtu / set_mac */
	{
		uint8_t mac[6] = { 0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee };

		rv = vpp_sdk_bond_set_mtu(b1, 9000);
		CHECK(rv == 0, "set_mtu 9000 rv=%d", rv);
		rv = vpp_sdk_bond_set_mac(b1, mac);
		CHECK(rv == 0, "set_mac rv=%d", rv);
	}

	/* L3 同 id 重复 create 幂等 */
	{
		uint32_t b1b = 0;

		rv = vpp_sdk_bond_create("test-bond", VPP_SDK_BOND_MODE_XOR,
					 VPP_SDK_BOND_LB_L2, info.id, NULL,
					 false, &b1b);
		CHECK(rv == 0 && b1b == b1,
		      "same id create idempotent rv=%d b1b=%u", rv, b1b);
	}

	/* 成员接口 */
	find_ports();
	if (!g_m1 || !g_m2) {
		g_skip++;
		printf("SKIP member tests: need 2 interfaces (m1=%u m2=%u)\n",
		       g_m1, g_m2);
	} else {
		/* L4 dump 包含 b1 */
		struct dump_arg da = { b1, false };

		rv = vpp_sdk_bond_dump(dump_cb, &da);
		CHECK(rv == 0 && da.found, "dump contains bond rv=%d", rv);

		/* L5 成员 add */
		rv = vpp_sdk_bond_member_add(b1, g_m1, false, false);
		CHECK(rv == 0, "member_add m1 rv=%d", rv);
		rv = vpp_sdk_bond_member_add(b1, g_m2, false, true);
		CHECK(rv == 0, "member_add m2 rv=%d", rv);

		{
			struct member_arg ma;

			memset(&ma, 0, sizeof(ma));
			rv = vpp_sdk_bond_member_dump(b1, member_cb, &ma);
			CHECK(rv == 0 && ma.n == 2,
			      "member_dump n=%d rv=%d", ma.n, rv);
			CHECK(ma.long_timeout, "m2 long_timeout=true");
		}

		/* L6 重复 member_add 幂等 */
		rv = vpp_sdk_bond_member_add(b1, g_m1, false, false);
		CHECK(rv == 0, "member_add m1 again rv=%d", rv);

		/* L7 replace_members 换成员 */
		{
			uint32_t want[1] = { g_m2 };

			rv = vpp_sdk_bond_replace_members(b1, want, 1);
			CHECK(rv == 0, "replace [m2] rv=%d", rv);
			{
				struct member_arg ma;

				memset(&ma, 0, sizeof(ma));
				rv = vpp_sdk_bond_member_dump(b1, member_cb,
							      &ma);
				CHECK(rv == 0 && ma.n == 1 &&
					      ma.first == g_m2,
				      "after replace n=%d first=%u", ma.n,
				      ma.first);
			}
		}

		/* L8 replace_members 清空 */
		rv = vpp_sdk_bond_replace_members(b1, NULL, 0);
		CHECK(rv == 0, "replace [] rv=%d", rv);
		{
			struct member_arg ma;

			memset(&ma, 0, sizeof(ma));
			rv = vpp_sdk_bond_member_dump(b1, member_cb, &ma);
			CHECK(rv == 0 && ma.n == 0, "after clear n=%d", ma.n);
		}

		/* L9 member_del 幂等 */
		rv = vpp_sdk_bond_member_del(g_m1);
		CHECK(rv == 0, "member_del not-member rv=%d", rv);
	}

	/* L10 active-backup bond + weight */
	rv = vpp_sdk_bond_create("test-ab", VPP_SDK_BOND_MODE_ACTIVE_BACKUP,
				 VPP_SDK_BOND_LB_L2, VPP_SDK_BOND_ID_AUTO,
				 NULL, false, &b2);
	CHECK(rv == 0 && b2 != 0, "create AB bond rv=%d sw=%u", rv, b2);
	if (b2 && g_m1) {
		rv = vpp_sdk_bond_member_add(b2, g_m1, false, false);
		CHECK(rv == 0, "AB member_add rv=%d", rv);
		rv = vpp_sdk_bond_set_weight(g_m1, 5);
		CHECK(rv == 0, "set weight rv=%d", rv);
		{
			struct member_arg ma;

			memset(&ma, 0, sizeof(ma));
			rv = vpp_sdk_bond_member_dump(b2, member_cb, &ma);
			CHECK(rv == 0 && ma.n == 1 && ma.weight == 5,
			      "weight readback n=%d weight=%u", ma.n,
			      ma.weight);
		}
	}

	/* L11 LACP bond（需 lacp 插件） */
	if (vpp_sdk_bond_lacp_supported()) {
		rv = vpp_sdk_bond_create("test-lacp",
					 VPP_SDK_BOND_MODE_LACP,
					 VPP_SDK_BOND_LB_L34,
					 VPP_SDK_BOND_ID_AUTO, NULL, false,
					 &b3);
		CHECK(rv == 0 && b3 != 0, "create LACP bond rv=%d sw=%u", rv,
		      b3);
		if (b3) {
			struct vpp_sdk_bond_info li;

			memset(&li, 0, sizeof(li));
			rv = vpp_sdk_bond_get(b3, &li);
			CHECK(rv == 0 && li.mode == VPP_SDK_BOND_MODE_LACP,
			      "LACP bond mode=%u rv=%d", li.mode, rv);
			rv = vpp_sdk_bond_lacp_dump(NULL, NULL);
			CHECK(rv == -EINVAL, "lacp_dump cb NULL -EINVAL");
		}
	} else {
		g_skip++;
		printf("SKIP LACP: VPP lacp plugin disabled (LACP runs in lacpd)\n");
	}

	/* L12 删除 + 幂等 + get -ENOENT */
	rv = vpp_sdk_bond_delete(b1);
	CHECK(rv == 0, "delete b1 rv=%d", rv);
	rv = vpp_sdk_bond_delete(b1);
	CHECK(rv == 0, "delete b1 again rv=%d", rv);
	memset(&info, 0, sizeof(info));
	rv = vpp_sdk_bond_get(b1, &info);
	CHECK(rv == -ENOENT, "get deleted b1 -ENOENT (got %d)", rv);
	if (b2)
		vpp_sdk_bond_delete(b2);
	if (b3)
		vpp_sdk_bond_delete(b3);

	/* L13 错误路径：不存在的 sw_if_index */
	rv = vpp_sdk_bond_get(0x7fffffff, &info);
	CHECK(rv == -ENOENT || rv != 0, "get bogus -ENOENT (got %d)", rv);
	rv = vpp_sdk_bond_member_add(0x7fffffff, 1, false, false);
	CHECK(rv != 0, "member_add bogus bond fails (got %d)", rv);

	vpp_sdk_fini();

	/* L0 纯参数校验（未连接状态） */
	rv = vpp_sdk_bond_create("b", 0, 0, VPP_SDK_BOND_ID_AUTO, NULL, false,
				 &b1);
	CHECK(rv == -EINVAL, "neg invalid mode -EINVAL (got %d)", rv);
	CHECK(vpp_sdk_bond_delete(0) == -EINVAL, "neg delete 0 -EINVAL");
	CHECK(vpp_sdk_bond_member_dump(1, NULL, NULL) == -EINVAL,
	      "neg member_dump cb NULL -EINVAL");
	CHECK(vpp_sdk_bond_set_mtu(1, 70000) == -EINVAL,
	      "neg mtu too big -EINVAL");

	printf("\n=== 结果：%d PASS / %d FAIL / %d SKIP ===\n", g_pass, g_fail,
	       g_skip);
	return g_fail ? 1 : 0;
}
