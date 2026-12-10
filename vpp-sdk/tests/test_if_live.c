// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_if_live.c - if 模块（port / subif / svi）的 live 测试。
 *
 * 用法（在能访问 /run/vpp/api.sock 的容器里运行）：
 *   test_if_live                         # 跑全部用例
 *   test_if_live port                    # 只跑 port 用例
 *   test_if_live subif | svi | neg       # 分组
 *
 * 覆盖：每个公共 API 至少调用一次，并校验返回值与副作用。
 * 失败时打印 "FAIL <用例>: <描述>" 并以非 0 退出。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk.h"

static int g_pass, g_fail;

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

/* 端口 dump 回调：统计顶层口。 */
static bool port_cb(const struct vpp_sdk_port_info *info, void *arg)
{
	int *n = arg;

	(*n)++;
	printf("  port dump: %s -> %s idx=%u admin=%d link=%d mtu=%u\n",
	       info->linux_name, info->vpp_name, info->sw_if_index,
	       info->admin_up, info->link_up, info->mtu);
	return true;
}

/* 子接口 dump 回调。 */
static bool subif_cb(const struct vpp_sdk_subif_info *info, void *arg)
{
	int *n = arg;

	(*n)++;
	printf("  subif dump: parent=%u idx=%u sub_id=%u mode=%u "
	       "outer=%u inner=%u mtu=%u admin=%d\n",
	       info->parent_sw_if_index, info->sw_if_index, info->sub_id,
	       info->tag_mode, info->outer_vid, info->inner_vid, info->mtu,
	       info->admin_up);
	return true;
}

/* SVI 地址 dump 回调。 */
static void addr_cb(uint16_t vlan, const char *addr, void *arg)
{
	int *n = arg;

	(*n)++;
	printf("  svi %u addr: %s\n", vlan, addr);
}

/* ------------------------------------------------------------------ */
/* port                                                                */
/* ------------------------------------------------------------------ */

/*
 * port 用例需要一个“真实存在但尚未被 VPP 接管”的 Linux 接口。
 *
 * 说明：
 *   - af_packet_create_v3 的前提是 Linux 接口存在（-71 = LINK_DOWN
 *     的常见原因是接口不存在或未 up）；
 *   - 测试脚本会在容器里用 `ip link add` 创建一对 veth，
 *     调用方把一端名字传进来（默认 to-sdk）。
 */
static void test_port(const char *ifname)
{
	uint32_t idx = 0, idx2 = 0;
	struct vpp_sdk_port_info info;
	int n = 0;
	int rv;

	/* 1. create：to-h3 不存在时应创建成功。 */
	rv = vpp_sdk_port_create(ifname, &idx);
	CHECK(rv == 0 && idx != 0, "port_create(%s) -> idx=%u", ifname, idx);

	/* 2. create 幂等：第二次返回同一索引。 */
	rv = vpp_sdk_port_create(ifname, &idx2);
	CHECK(rv == 0 && idx2 == idx, "port_create 幂等 idx=%u vs %u", idx,
	      idx2);

	/* 3. port_sw_if_index。 */
	CHECK(vpp_sdk_port_sw_if_index(ifname) == idx,
	      "port_sw_if_index(%s) = %u", ifname,
	      vpp_sdk_port_sw_if_index(ifname));

	/* 4. port_mapped。 */
	CHECK(vpp_sdk_port_mapped(ifname), "port_mapped(%s)", ifname);

	/* 5. set_admin up。 */
	rv = vpp_sdk_port_set_admin(ifname, true);
	CHECK(rv == 0, "port_set_admin(up) rv=%d", rv);

	/* 6. set_mtu。 */
	rv = vpp_sdk_port_set_mtu(ifname, 9000);
	CHECK(rv == 0, "port_set_mtu(9000) rv=%d", rv);

	/* 7. enable_ip ipv4。 */
	rv = vpp_sdk_port_enable_ip(ifname, false, true);
	CHECK(rv == 0, "port_enable_ip(v4) rv=%d", rv);

	/* 8. enable_ip ipv6。 */
	rv = vpp_sdk_port_enable_ip(ifname, true, true);
	CHECK(rv == 0, "port_enable_ip(v6) rv=%d", rv);

	/* 9. port_get。 */
	memset(&info, 0, sizeof(info));
	rv = vpp_sdk_port_get(ifname, &info);
	CHECK(rv == 0 && info.sw_if_index == idx && info.admin_up,
	      "port_get rv=%d idx=%u admin=%d mtu=%u", rv, info.sw_if_index,
	      info.admin_up, info.mtu);

	/* 10. port_dump。 */
	rv = vpp_sdk_port_dump(port_cb, &n);
	CHECK(rv > 0 && n > 0, "port_dump rv=%d count=%d", rv, n);

	/* 11. set_admin down。 */
	rv = vpp_sdk_port_set_admin(ifname, false);
	CHECK(rv == 0, "port_set_admin(down) rv=%d", rv);

	/* 12. delete（先 down 再删）。 */
	rv = vpp_sdk_port_delete(ifname);
	CHECK(rv == 0, "port_delete(%s) rv=%d", ifname, rv);

	/* 13. delete 幂等。 */
	rv = vpp_sdk_port_delete(ifname);
	CHECK(rv == 0, "port_delete 幂等 rv=%d", rv);

	/* 14. 不存在的端口：-ENODEV / -ENOENT。 */
	rv = vpp_sdk_port_set_mtu("no-such-port", 1500);
	CHECK(rv == -ENODEV || rv == -ENOENT,
	      "port_set_mtu(不存在) rv=%d", rv);
}

/* ------------------------------------------------------------------ */
/* subif                                                               */
/* ------------------------------------------------------------------ */

static void test_subif(const char *parent)
{
	struct vpp_sdk_subif_info si;
	uint32_t sub_idx = 0, sub_idx2 = 0, found = 0;
	int n = 0;
	int rv;

	/* 前置：父口必须在映射中（lab 拓扑为 to-h1）。 */
	rv = vpp_sdk_port_get(parent, NULL);
	if (rv != 0 && !vpp_sdk_port_mapped(parent)) {
		printf("SKIP %s: parent %s not mapped\n", __func__, parent);
		return;
	}

	/* 1. 创建 802.1Q 子接口。 */
	rv = vpp_sdk_subif_create(parent, 300, VPP_SDK_SUBIF_ONE_TAG, 300,
				  0, &sub_idx);
	CHECK(rv == 0 && sub_idx != 0, "subif_create(%s.300) rv=%d idx=%u",
	      parent, rv, sub_idx);

	/* 2. 幂等。 */
	rv = vpp_sdk_subif_create(parent, 300, VPP_SDK_SUBIF_ONE_TAG, 300,
				  0, &sub_idx2);
	CHECK(rv == 0 && sub_idx2 == sub_idx, "subif_create 幂等 %u vs %u",
	      sub_idx, sub_idx2);

	/* 3. subif_get。 */
	memset(&si, 0, sizeof(si));
	rv = vpp_sdk_subif_get(parent, 300, &si);
	CHECK(rv == 0 && si.sub_id == 300 && si.outer_vid == 300 &&
	      si.tag_mode == VPP_SDK_SUBIF_ONE_TAG,
	      "subif_get rv=%d sub_id=%u outer=%u mode=%u mtu=%u", rv,
	      si.sub_id, si.outer_vid, si.tag_mode, si.mtu);

	/* 4. subif_lookup。 */
	rv = vpp_sdk_subif_lookup(parent, 300, 300, 0, &found);
	CHECK(rv == 0 && found == sub_idx, "subif_lookup rv=%d idx=%u", rv,
	      found);

	/* 5. subif_dump。 */
	rv = vpp_sdk_subif_dump(parent, subif_cb, &n);
	CHECK(rv > 0 && n > 0, "subif_dump rv=%d count=%d", rv, n);

	/* 6. set_mtu。 */
	rv = vpp_sdk_subif_set_mtu(sub_idx, 1500);
	CHECK(rv == 0, "subif_set_mtu rv=%d", rv);

	/* 7. set_admin down/up。 */
	rv = vpp_sdk_subif_set_admin(sub_idx, false);
	CHECK(rv == 0, "subif_set_admin(down) rv=%d", rv);
	rv = vpp_sdk_subif_set_admin(sub_idx, true);
	CHECK(rv == 0, "subif_set_admin(up) rv=%d", rv);

	/* 8. QinQ 子接口。 */
	rv = vpp_sdk_subif_create(parent, 400, VPP_SDK_SUBIF_TWO_TAG, 400,
				  401, NULL);
	CHECK(rv == 0, "subif_create QinQ(400/401) rv=%d", rv);

	/* 9. 删除。 */
	rv = vpp_sdk_subif_delete(parent, 400);
	CHECK(rv == 0, "subif_delete QinQ rv=%d", rv);
	rv = vpp_sdk_subif_delete(parent, 300);
	CHECK(rv == 0, "subif_delete(%s.300) rv=%d", parent, rv);

	/* 10. 删除幂等。 */
	rv = vpp_sdk_subif_delete(parent, 300);
	CHECK(rv == 0, "subif_delete 幂等 rv=%d", rv);
}

/* ------------------------------------------------------------------ */
/* svi                                                                 */
/* ------------------------------------------------------------------ */

static void test_svi(void)
{
	const uint16_t vlan = 500;
	struct vpp_sdk_svi_info si;
	uint32_t bvi = 0, bvi2 = 0, vrf = 0;
	int n = 0;
	int rv;

	/* 1. 创建 SVI。 */
	rv = vpp_sdk_svi_create(vlan, &bvi);
	CHECK(rv == 0 && bvi != 0, "svi_create(%u) rv=%d bvi=%u", vlan, rv,
	      bvi);

	/* 2. 幂等。 */
	rv = vpp_sdk_svi_create(vlan, &bvi2);
	CHECK(rv == 0 && bvi2 == bvi, "svi_create 幂等 %u vs %u", bvi, bvi2);

	/* 3. 加 IPv4 地址。 */
	rv = vpp_sdk_svi_add_addr(vlan, "10.50.0.254/24");
	CHECK(rv == 0, "svi_add_addr(v4) rv=%d", rv);

	/* 4. 重复加同一地址：幂等。 */
	rv = vpp_sdk_svi_add_addr(vlan, "10.50.0.254/24");
	CHECK(rv == 0, "svi_add_addr 幂等 rv=%d", rv);

	/* 5. 加 IPv6 地址。 */
	rv = vpp_sdk_svi_add_addr(vlan, "2001:db8:50::1/64");
	CHECK(rv == 0, "svi_add_addr(v6) rv=%d", rv);

	/* 6. dump 地址。 */
	rv = vpp_sdk_svi_dump_addr(vlan, addr_cb, &n);
	CHECK(rv >= 2, "svi_dump_addr rv=%d count=%d", rv, n);

	/* 7. svi_get。 */
	memset(&si, 0, sizeof(si));
	rv = vpp_sdk_svi_get(vlan, &si);
	CHECK(rv == 0 && si.bvi_sw_if_index == bvi && si.bvi_in_bd,
	      "svi_get rv=%d bvi=%u in_bd=%d mtu=%u", rv,
	      si.bvi_sw_if_index, si.bvi_in_bd, si.mtu);

	/*
	 * 8. set/get table。
	 *
	 * 注意：VPP 对“把接口设置到它已所在的表”返回 -114
	 * （ADDRESS_FOUND_FOR_INTERFACE），因此这里接受 0 或 -114，
	 * 只要能确认调用链路通即可。
	 */
	rv = vpp_sdk_svi_set_table(vlan, false, 0);
	CHECK(rv == 0 || rv == -114, "svi_set_table(0) rv=%d", rv);
	rv = vpp_sdk_svi_get_table(vlan, false, &vrf);
	CHECK(rv == 0 && vrf == 0, "svi_get_table rv=%d vrf=%u", rv, vrf);

	/* 9. set_mtu / set_admin。 */
	rv = vpp_sdk_svi_set_mtu(vlan, 1500);
	CHECK(rv == 0, "svi_set_mtu rv=%d", rv);

	/* 10. unnumbered（借用自身地址，验证 API 可用）。 */
	rv = vpp_sdk_svi_set_unnumbered(vlan, vlan, true);
	CHECK(rv == 0, "svi_set_unnumbered(on) rv=%d", rv);
	rv = vpp_sdk_svi_set_unnumbered(vlan, vlan, false);
	CHECK(rv == 0, "svi_set_unnumbered(off) rv=%d", rv);

	/* 11. 删地址。 */
	rv = vpp_sdk_svi_del_addr(vlan, "2001:db8:50::1/64");
	CHECK(rv == 0, "svi_del_addr(v6) rv=%d", rv);
	rv = vpp_sdk_svi_del_addr(vlan, "10.50.0.254/24");
	CHECK(rv == 0, "svi_del_addr(v4) rv=%d", rv);

	/* 12. del_all（应为空，幂等）。 */
	rv = vpp_sdk_svi_del_all_addr(vlan);
	CHECK(rv == 0, "svi_del_all_addr rv=%d", rv);

	/* 13. admin down/up。 */
	rv = vpp_sdk_svi_set_admin(vlan, false);
	CHECK(rv == 0, "svi_set_admin(down) rv=%d", rv);
	rv = vpp_sdk_svi_set_admin(vlan, true);
	CHECK(rv == 0, "svi_set_admin(up) rv=%d", rv);

	/* 14. 删除 SVI。 */
	rv = vpp_sdk_svi_delete(vlan);
	CHECK(rv == 0, "svi_delete(%u) rv=%d", vlan, rv);

	/* 15. 删除幂等。 */
	rv = vpp_sdk_svi_delete(vlan);
	CHECK(rv == 0, "svi_delete 幂等 rv=%d", rv);
}

/* ------------------------------------------------------------------ */
/* 参数校验（不需要 VPP）                                              */
/* ------------------------------------------------------------------ */

static void test_negative(void)
{
	CHECK(vpp_sdk_port_create(NULL, NULL) == -EINVAL,
	      "port_create(NULL) 返回 -EINVAL");
	CHECK(vpp_sdk_port_set_admin("x", true) != 0,
	      "port_set_admin(未映射) 返回错误");
	CHECK(vpp_sdk_subif_create("to-h1", 0, VPP_SDK_SUBIF_ONE_TAG, 10, 0,
				   NULL) == -EINVAL,
	      "subif_create(sub_id=0) 返回 -EINVAL");
	CHECK(vpp_sdk_subif_create("to-h1", 10, 9, 10, 0, NULL) == -EINVAL,
	      "subif_create(非法 tag_mode) 返回 -EINVAL");
	CHECK(vpp_sdk_svi_create(0, NULL) == -EINVAL,
	      "svi_create(vlan=0) 返回 -EINVAL");
	CHECK(vpp_sdk_svi_add_addr(500, "bad-address") == -EINVAL,
	      "svi_add_addr(格式错误) 返回 -EINVAL");
}

int main(int argc, char **argv)
{
	const char *group = argc > 1 ? argv[1] : "all";
	const char *parent = getenv("IF_PARENT") ? getenv("IF_PARENT")
						 : "to-h1";
	int rv;

	rv = vpp_sdk_init(NULL);
	if (rv != 0) {
		fprintf(stderr, "vpp_sdk_init failed: %s\n",
			vpp_sdk_last_error());
		return 2;
	}
	printf("connected: %s\n", vpp_sdk_port_mapped("to-h1") ? "to-h1 mapped" : "to-h1 NOT mapped");

	if (!strcmp(group, "all") || !strcmp(group, "port"))
		test_port(getenv("IF_TEST_PORT") ? getenv("IF_TEST_PORT")
				       : "to-sdk");
	if (!strcmp(group, "all") || !strcmp(group, "subif"))
		test_subif(parent);
	if (!strcmp(group, "all") || !strcmp(group, "svi"))
		test_svi();
	if (!strcmp(group, "all") || !strcmp(group, "neg"))
		test_negative();

	printf("\nPASS=%d FAIL=%d\n", g_pass, g_fail);
	vpp_sdk_fini();
	return g_fail ? 1 : 0;
}
