// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_route_live.c - route / nbr 模块的 live 测试（需要 VPP）。
 *
 * 用法（在能访问 /run/vpp/api.sock 的容器里运行）：
 *   test_route_live                  # 全部
 *   test_route_live table|nbr|route|v6|neg|if
 *
 * 覆盖设计文档 03 第 6.2 节 L1~L18：
 *   table : 创建 / 重复创建(幂等) / 存在性 / 删除 / 删除非空表 / table 0 保护
 *   nbr   : 设置 / 查询 / 删除 / 不存在 / 静态标志 / 参数校验
 *   route : 设置 / 重复设置 / 覆盖 / 查询 / 遍历 / 删除 / ECMP /
 *           blackhole / 不存在 / flush
 *   if    : IPv6 使能开关 / 绑定 VRF / 查询 VRF
 *   v6    : IPv6 全套
 *   neg   : 纯参数校验（不需要 VPP 连接）
 *
 * 测试接口：
 *   本程序需要一个可用的接口。用环境变量 TEST_SW_IF_INDEX 指定；
 *   未指定时自动从 port_dump 里取第一个端口，取不到则跳过依赖
 *   接口的用例（记为 SKIP，不算失败）。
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

#define SKIP(fmt, ...)                                                       \
	do {                                                                 \
		g_skip++;                                                    \
		printf("SKIP %s: " fmt "\n", __func__, ##__VA_ARGS__);    \
	} while (0)

/* 测试接口索引（0 表示不可用）。 */
static uint32_t g_if = 0;

/* 测试用地址/前缀，全部落在文档地址段（198.18/15、2001:db8::/32）。 */
#define NBR4_A "198.18.0.2"
#define NBR4_B "198.18.0.3"
#define IF4_ADDR "198.18.0.1/24"
#define RT4_A "198.19.0.0/24"
#define RT4_B "198.19.1.0/24"
#define RT4_C "198.19.2.0/24"
#define RT4_D "198.19.3.0/24"
#define NBR6_A "2001:db8:100::2"
#define RT6_A "2001:db8:200::/64"

/* 测试用表 ID（避开 0 与常用值）。 */
#define TBL4 1001
#define TBL4B 1002
#define TBL6 1003

static const uint8_t MAC_A[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0a};
static const uint8_t MAC_B[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x0b};

/* dump 回调：统计条数。 */
static bool route_count_cb(const struct vpp_sdk_route_info *r, void *arg)
{
	int *n = arg;

	(*n)++;
	return true;
}

static bool nbr_count_cb(const struct vpp_sdk_nbr_info *n, void *arg)
{
	int *c = arg;

	(*c)++;
	return true;
}

/* dump 回调：遇到指定前缀就记录。 */
struct route_find_ctx {
	const char *want;
	struct vpp_sdk_route_info found;
	bool hit;
};

static bool route_find_cb(const struct vpp_sdk_route_info *r, void *arg)
{
	struct route_find_ctx *c = arg;

	if (strcmp(r->prefix, c->want) == 0) {
		c->found = *r;
		c->hit = true;
		return false; /* 找到即停止 */
	}
	return true;
}

/* ------------------------------------------------------------------ */
/* 参数校验（neg，不需要 VPP）                                          */
/* ------------------------------------------------------------------ */

static void test_neg(void)
{
	struct vpp_sdk_route_path p = {.type = VPP_SDK_PATH_NORMAL,
				       .nh = "10.0.0.1"};

	/* route_set 参数校验。 */
	CHECK(vpp_sdk_route_set(0, false, NULL, &p, 1) == -EINVAL, "NULL 前缀");
	CHECK(vpp_sdk_route_set(0, false, "10.1.0.5/24", &p, 1) == -EINVAL,
	      "主机位非 0");
	CHECK(vpp_sdk_route_set(0, false, "10.1.0.0/33", &p, 1) == -EINVAL,
	      "长度越界");
	CHECK(vpp_sdk_route_set(0, false, "10.1.0.0/24", NULL, 1) == -EINVAL,
	      "NULL 路径");
	CHECK(vpp_sdk_route_set(0, false, "10.1.0.0/24", &p, 0) == -EINVAL,
	      "路径数 0");
	CHECK(vpp_sdk_route_set(0, false, "10.1.0.0/24", &p,
				VPP_SDK_ROUTE_MAX_PATHS + 1) == -EINVAL,
	      "路径数超上限");
	{
		/* 前缀 AF 与 ipv6 参数不一致。 */
		CHECK(vpp_sdk_route_set(0, true, "10.1.0.0/24", &p, 1) ==
			      -EINVAL,
		      "AF 不一致");
	}
	{
		/* NORMAL 路径缺下一跳。 */
		struct vpp_sdk_route_path q = {.type = VPP_SDK_PATH_NORMAL};

		CHECK(vpp_sdk_route_set(0, false, "10.1.0.0/24", &q, 1) ==
			      -EINVAL,
		      "NORMAL 缺下一跳");
	}
	{
		/* DROP 路径不需要下一跳。 */
		struct vpp_sdk_route_path d = {.type = VPP_SDK_PATH_DROP};

		/* 注意：这一步能过参数校验，但 VPP 未连接会返回 -ENODEV。 */
		int rc = vpp_sdk_route_set(0, false, "10.1.0.0/24", &d, 1);

		CHECK(rc == -ENODEV || rc == 0, "DROP 通过参数校验 rc=%d", rc);
	}

	/* route_del / route_get 参数校验。 */
	CHECK(vpp_sdk_route_del(0, false, NULL) == -EINVAL, "del NULL");
	CHECK(vpp_sdk_route_del(0, false, "10.1.0.9/24") == -EINVAL,
	      "del 主机位非 0");
	CHECK(vpp_sdk_route_get(0, true, "10.1.0.0/24", NULL) == -EINVAL,
	      "get AF 不一致");

	/* nbr 参数校验。 */
	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, MAC_A, 0, 0) == -EINVAL,
	      "sw_if_index=0");
	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, NULL, 1, 0) == -EINVAL,
	      "NULL mac");
	{
		static const uint8_t zero[6] = {0};

		CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, zero, 1, 0) == -EINVAL,
		      "MAC 全 0");
	}
	CHECK(vpp_sdk_nbr_set(0, false, "bad-ip", MAC_A, 1, 0) == -EINVAL,
	      "非法 IP");
	CHECK(vpp_sdk_nbr_del(false, NBR4_A, 0) == -EINVAL, "del sw_if_index=0");
	CHECK(vpp_sdk_nbr_get(false, NBR4_A, 0, NULL) == -EINVAL,
	      "get sw_if_index=0");

	/* table 参数校验。 */
	CHECK(vpp_sdk_table_del(0, false) == -EINVAL, "table_del(0)");
	{
		bool e = false;

		CHECK(vpp_sdk_table_exists(0, false, &e) == 0 && e,
		      "table 0 恒存在");
		CHECK(vpp_sdk_table_exists(0, false, NULL) == -EINVAL,
		      "exists NULL 输出");
		CHECK(vpp_sdk_table_add(0, false, NULL) == 0, "table_add(0) 直接成功");
	}

	/* dump 参数校验。 */
	CHECK(vpp_sdk_route_dump(0, false, NULL, NULL) == -EINVAL,
	      "route_dump NULL cb");
	CHECK(vpp_sdk_nbr_dump(false, 0xffffffff, NULL, NULL) == -EINVAL,
	      "nbr_dump NULL cb");

	/* if 参数校验。 */
	CHECK(vpp_sdk_if_set_ip_enable(0, true, true) == -EINVAL,
	      "if_set_ip_enable 0");
	CHECK(vpp_sdk_if_set_table(0, false, 0) == -EINVAL, "if_set_table 0");
	CHECK(vpp_sdk_if_get_table(0, false, NULL) == -EINVAL,
	      "if_get_table NULL");
}

/* ------------------------------------------------------------------ */
/* table                                                               */
/* ------------------------------------------------------------------ */

static void test_table(void)
{
	bool e = false;

	CHECK(vpp_sdk_table_exists(TBL4, false, &e) == 0 && !e,
	      "表 %d 初始不存在", TBL4);

	CHECK(vpp_sdk_table_add(TBL4, false, "route-test-4") == 0,
	      "创建表 %d", TBL4);
	CHECK(vpp_sdk_table_add(TBL4, false, "route-test-4") == 0,
	      "重复创建（幂等）");

	CHECK(vpp_sdk_table_exists(TBL4, false, &e) == 0 && e,
	      "表 %d 已存在", TBL4);

	/* 同 ID 的 IPv6 表是独立对象。 */
	CHECK(vpp_sdk_table_exists(TBL4, true, &e) == 0, "查询 v6 表");
	CHECK(!e, "v4 表不影响 v6 同等 ID 表");

	CHECK(vpp_sdk_table_add(TBL4B, false, "route-test-4b") == 0,
	      "创建表 %d", TBL4B);
	CHECK(vpp_sdk_table_del(TBL4B, false) == 0, "删除空表 %d", TBL4B);
	CHECK(vpp_sdk_table_exists(TBL4B, false, &e) == 0 && !e,
	      "删除后不存在");
}

/* ------------------------------------------------------------------ */
/* nbr                                                                 */
/* ------------------------------------------------------------------ */

static void test_nbr(void)
{
	struct vpp_sdk_nbr_info info;
	int n = 0;

	if (!g_if) {
		SKIP("无可用接口");
		return;
	}

	/* 先清理可能的残留（前一次测试异常退出）。 */
	(void)vpp_sdk_nbr_del(false, NBR4_A, g_if);
	(void)vpp_sdk_nbr_del(false, NBR4_B, g_if);

	CHECK(vpp_sdk_nbr_get(false, NBR4_A, g_if, &info) == -ENOENT,
	      "未设置时查询返回 -ENOENT");

	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, MAC_A, g_if,
			      VPP_SDK_NBR_F_STATIC) == 0,
	      "设置静态邻居 %s", NBR4_A);

	CHECK(vpp_sdk_nbr_get(false, NBR4_A, g_if, &info) == 0,
	      "查询邻居 %s", NBR4_A);
	CHECK(memcmp(info.mac, MAC_A, 6) == 0, "MAC 一致");
	CHECK(info.sw_if_index == g_if, "sw_if_index=%u", info.sw_if_index);
	CHECK(info.flags & VPP_SDK_NBR_F_STATIC, "STATIC 标志");
	CHECK(strcmp(info.ip, NBR4_A) == 0, "IP 文本=%s", info.ip);

	/* 重复设置（幂等）+ 改 MAC。 */
	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, MAC_B, g_if,
			      VPP_SDK_NBR_F_STATIC) == 0,
	      "重复设置并改 MAC");
	CHECK(vpp_sdk_nbr_get(false, NBR4_A, g_if, &info) == 0, "再查询");
	CHECK(memcmp(info.mac, MAC_B, 6) == 0, "MAC 已更新");

	CHECK(vpp_sdk_nbr_set(0, false, NBR4_B, MAC_B, g_if, 0) == 0,
	      "设置非静态邻居 %s", NBR4_B);
	CHECK(vpp_sdk_nbr_get(false, NBR4_B, g_if, &info) == 0, "查询");
	CHECK(!(info.flags & VPP_SDK_NBR_F_STATIC), "非静态无 STATIC 标志");

	/* dump 覆盖全部邻居。 */
	n = 0;
	CHECK(vpp_sdk_nbr_dump(false, 0xffffffff, nbr_count_cb, &n) >= 0,
	      "dump 全部邻居");
	CHECK(n >= 2, "dump 至少 2 条，实际 %d", n);

	/* 按接口 dump。 */
	n = 0;
	CHECK(vpp_sdk_nbr_dump(false, g_if, nbr_count_cb, &n) >= 0,
	      "dump 指定接口");
	CHECK(n >= 2, "接口上至少 2 条，实际 %d", n);

	CHECK(vpp_sdk_nbr_del(false, NBR4_A, g_if) == 0, "删除 %s", NBR4_A);
	CHECK(vpp_sdk_nbr_get(false, NBR4_A, g_if, &info) == -ENOENT,
	      "删除后 -ENOENT");
	{
		int rc = vpp_sdk_nbr_del(false, NBR4_A, g_if);

		CHECK(rc == 0, "重复删除（幂等）rc=%d", rc);
	}
	CHECK(vpp_sdk_nbr_del(false, NBR4_B, g_if) == 0, "删除 %s", NBR4_B);

	/* 全 0 MAC 与 sw_if_index=0 已在 neg 覆盖。 */
	/* 不存在的接口：VPP 会报错，SDK 原样返回。 */
	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, MAC_A, 0xffff, 0) != 0,
	      "非法接口被拒绝");
}

/* ------------------------------------------------------------------ */
/* route                                                               */
/* ------------------------------------------------------------------ */

static void test_route(void)
{
	struct vpp_sdk_route_path p;
	struct vpp_sdk_route_info info;
	struct route_find_ctx find;
	int n;

	if (!g_if) {
		SKIP("无可用接口");
		return;
	}

	/* 清理残留。 */
	(void)vpp_sdk_route_del(0, false, RT4_A);
	(void)vpp_sdk_route_del(0, false, RT4_B);
	(void)vpp_sdk_route_del(0, false, RT4_C);
	(void)vpp_sdk_route_del(0, false, RT4_D);

	memset(&p, 0, sizeof(p));
	p.type = VPP_SDK_PATH_NORMAL;
	p.weight = 1;

	/* L7：单路径路由（下一跳未解析也可下发）。 */
	strcpy(p.nh, NBR4_A);
	CHECK(vpp_sdk_route_set(0, false, RT4_A, &p, 1) == 0,
	      "下发 %s via %s", RT4_A, NBR4_A);

	CHECK(vpp_sdk_route_get(0, false, RT4_A, &info) == 0, "查询 %s", RT4_A);
	CHECK(strcmp(info.prefix, RT4_A) == 0, "前缀=%s", info.prefix);
	CHECK(info.n_paths == 1, "路径数=%u", info.n_paths);
	CHECK(info.paths[0].type == VPP_SDK_PATH_NORMAL, "路径类型 NORMAL");
	CHECK(strcmp(info.paths[0].nh, NBR4_A) == 0, "下一跳=%s",
	      info.paths[0].nh);
	CHECK(!info.ipv6, "ipv6=false");

	/* L8：重复设置（幂等）。 */
	CHECK(vpp_sdk_route_set(0, false, RT4_A, &p, 1) == 0,
	      "重复设置（幂等）");

	/* 覆盖：改下一跳。 */
	strcpy(p.nh, NBR4_B);
	CHECK(vpp_sdk_route_set(0, false, RT4_A, &p, 1) == 0, "改下一跳");
	CHECK(vpp_sdk_route_get(0, false, RT4_A, &info) == 0, "再查询");
	CHECK(info.n_paths == 1 && strcmp(info.paths[0].nh, NBR4_B) == 0,
	      "下一跳已更新为 %s", info.paths[0].nh);

	/* L12：dump 能找到。 */
	memset(&find, 0, sizeof(find));
	find.want = RT4_A;
	n = vpp_sdk_route_dump(0, false, route_find_cb, &find);
	CHECK(n >= 0, "dump 全部路由 n=%d", n);
	CHECK(find.hit, "dump 结果包含 %s", RT4_A);

	/* 全表 dump 条数应与单条查找一致（后者返回 0 表示找到）。 */
	n = 0;
	CHECK(vpp_sdk_route_dump(0, false, route_count_cb, &n) >= 1,
	      "计数 dump n=%d", n);

	/* L13：blackhole。 */
	{
		struct vpp_sdk_route_path bh = {.type = VPP_SDK_PATH_DROP};

		CHECK(vpp_sdk_route_set(0, false, RT4_C, &bh, 1) == 0,
		      "下发 blackhole %s", RT4_C);
		CHECK(vpp_sdk_route_get(0, false, RT4_C, &info) == 0, "查询");
		CHECK(info.paths[0].type == VPP_SDK_PATH_DROP, "类型 DROP");
		CHECK(vpp_sdk_route_del(0, false, RT4_C) == 0, "删除 blackhole");
	}

	/* L9：ECMP 4 路径。 */
	{
		struct vpp_sdk_route_path ecmp[4];
		char nh[4][32];
		uint8_t w;

		memset(ecmp, 0, sizeof(ecmp));
		for (w = 0; w < 4; w++) {
			snprintf(nh[w], sizeof(nh[w]), "198.18.0.%u", 10 + w);
			ecmp[w].type = VPP_SDK_PATH_NORMAL;
			ecmp[w].weight = 1;
			strcpy(ecmp[w].nh, nh[w]);
		}
		CHECK(vpp_sdk_route_set(0, false, RT4_D, ecmp, 4) == 0,
		      "下发 ECMP 4 路径");
		CHECK(vpp_sdk_route_get(0, false, RT4_D, &info) == 0, "查询");
		CHECK(info.n_paths == 4, "路径数=%u", info.n_paths);
		CHECK(vpp_sdk_route_del(0, false, RT4_D) == 0, "删除 ECMP");
	}

	/* L11：不存在的前缀。 */
	CHECK(vpp_sdk_route_get(0, false, "198.19.250.0/24", &info) ==
		      -ENOENT,
	      "不存在返回 -ENOENT");

	/* L10：删除。 */
	CHECK(vpp_sdk_route_del(0, false, RT4_A) == 0, "删除 %s", RT4_A);
	CHECK(vpp_sdk_route_get(0, false, RT4_A, &info) == -ENOENT,
	      "删除后 -ENOENT");
	CHECK(vpp_sdk_route_del(0, false, RT4_A) == 0, "重复删除（幂等）");
}

/* L16：flush 只删非保留项。 */
static void test_route_flush(void)
{
	struct vpp_sdk_route_path p;
	int before, after, deleted;

	memset(&p, 0, sizeof(p));
	p.type = VPP_SDK_PATH_NORMAL;
	strcpy(p.nh, NBR4_A);

	CHECK(vpp_sdk_route_set(0, false, RT4_B, &p, 1) == 0, "准备 %s", RT4_B);
	CHECK(vpp_sdk_route_set(0, false, RT4_A, &p, 1) == 0, "准备 %s", RT4_A);

	before = vpp_sdk_route_dump(0, false, route_count_cb, &before);
	CHECK(before >= 2, "flush 前 n=%d", before);

	deleted = vpp_sdk_route_flush(0, false);
	CHECK(deleted >= 2, "flush 删除 %d 条", deleted);

	after = vpp_sdk_route_dump(0, false, route_count_cb, &after);
	CHECK(after < before, "flush 后 n=%d", after);
	/* 默认路由 0.0.0.0/0 必须保留。 */
	{
		struct route_find_ctx find = {.want = "0.0.0.0/0"};

		vpp_sdk_route_dump(0, false, route_find_cb, &find);
		CHECK(find.hit, "默认路由 0.0.0.0/0 被保留");
	}
}

/* ------------------------------------------------------------------ */
/* VRF 表内路由                                                         */
/* ------------------------------------------------------------------ */

static void test_table_route(void)
{
	struct vpp_sdk_route_path p;
	struct vpp_sdk_route_info info;
	int n = 0;

	memset(&p, 0, sizeof(p));
	p.type = VPP_SDK_PATH_NORMAL;
	strcpy(p.nh, NBR4_A);

	/* test_table 会删掉 TBL4，这里重新建。 */
	CHECK(vpp_sdk_table_add(TBL4, false, "route-test-4") == 0,
	      "重建表 %d", TBL4);
	CHECK(vpp_sdk_route_set(TBL4, false, "198.19.100.0/24", &p, 1) == 0,
	      "表 %d 下发路由", TBL4);
	CHECK(vpp_sdk_route_get(TBL4, false, "198.19.100.0/24", &info) == 0,
	      "表内查询");
	CHECK(info.table_id == TBL4, "table_id=%u", info.table_id);

	/* 默认表里不应看到它。 */
	CHECK(vpp_sdk_route_get(0, false, "198.19.100.0/24", &info) == -ENOENT,
	      "默认表看不到该路由");

	(void)vpp_sdk_route_dump(TBL4, false, route_count_cb, &n);
	CHECK(n >= 1, "表 %d dump n=%d", TBL4, n);

	/*
	 * L15：VPP 允许删除非空表（连带清掉表内路由），与 Linux/CTC 不同。
	 * 这里验证该行为，避免上层误以为需要先 flush。
	 */
	{
		bool e = true;

		CHECK(vpp_sdk_table_del(TBL4, false) == 0,
		      "删除非空表成功（VPP 连带清路由）");
		CHECK(vpp_sdk_table_exists(TBL4, false, &e) == 0 && !e,
		      "删除后表不存在");
	}
}

/* ------------------------------------------------------------------ */
/* 接口属性（IPv6 开关 / VRF 绑定）                                      */
/* ------------------------------------------------------------------ */

static void test_if_attrs(void)
{
	uint32_t vrf = 0xdead;

	if (!g_if) {
		SKIP("无可用接口");
		return;
	}

	/*
	 * L1：IPv6 使能开关。
	 *
	 * 先关闭再打开：VPP 的 ip6_links 表按 sw_if_index 索引，若接口
	 * 被删除重建，旧索引上的 ip6 上下文可能残留，直接使能会返回
	 * -81（INVALID_SW_IF_INDEX）。先 disable 可以清掉残留状态。
	 */
	(void)vpp_sdk_if_set_ip_enable(g_if, true, false);
	{
		int rc = vpp_sdk_if_set_ip_enable(g_if, true, true);

		CHECK(rc == 0, "使能 IPv6 rc=%d err=%s", rc,
		      vpp_sdk_last_error());
	}
	/* 重复使能幂等。 */
	CHECK(vpp_sdk_if_set_ip_enable(g_if, true, true) == 0,
	      "重复使能（幂等）");

	/* L14：绑定 VRF（需要表存在）。 */
	CHECK(vpp_sdk_table_add(TBL6, false, "route-test-vrf") == 0,
	      "创建表 %d", TBL6);
	CHECK(vpp_sdk_if_get_table(g_if, false, &vrf) == 0,
	      "查询当前 VRF（初值=%u）", vrf);
	CHECK(vpp_sdk_if_set_table(g_if, false, TBL6) == 0,
	      "绑定接口到表 %d", TBL6);
	vrf = 0xdead;
	CHECK(vpp_sdk_if_get_table(g_if, false, &vrf) == 0 &&
		      vrf == TBL6,
	      "查询已是 %u（期望 %d）", vrf, TBL6);

	/* 恢复默认表。 */
	CHECK(vpp_sdk_if_set_table(g_if, false, 0) == 0, "恢复默认表");
	vrf = 0xdead;
	CHECK(vpp_sdk_if_get_table(g_if, false, &vrf) == 0 && vrf == 0,
	      "已恢复 %u", vrf);
	CHECK(vpp_sdk_table_del(TBL6, false) == 0, "删除表 %d", TBL6);
}

/* ------------------------------------------------------------------ */
/* IPv6 全套                                                           */
/* ------------------------------------------------------------------ */

static void test_v6(void)
{
	struct vpp_sdk_route_path p;
	struct vpp_sdk_route_info info;
	struct vpp_sdk_nbr_info ninfo;
	int n = 0;

	if (!g_if) {
		SKIP("无可用接口");
		return;
	}

	(void)vpp_sdk_route_del(0, true, RT6_A);
	(void)vpp_sdk_nbr_del(true, NBR6_A, g_if);

	/* 先使能 IPv6（ND 的前置条件）。 */
	CHECK(vpp_sdk_if_set_ip_enable(g_if, true, true) == 0, "使能 IPv6");

	/* L17-a：IPv6 邻居。 */
	CHECK(vpp_sdk_nbr_set(0, true, NBR6_A, MAC_A, g_if,
			      VPP_SDK_NBR_F_STATIC) == 0,
	      "设置 IPv6 邻居 %s", NBR6_A);
	CHECK(vpp_sdk_nbr_get(true, NBR6_A, g_if, &ninfo) == 0, "查询");
	CHECK(ninfo.ipv6, "ipv6=true");
	CHECK(memcmp(ninfo.mac, MAC_A, 6) == 0, "MAC 一致");
	CHECK(strcmp(ninfo.ip, NBR6_A) == 0, "IP=%s", ninfo.ip);

	n = 0;
	CHECK(vpp_sdk_nbr_dump(true, 0xffffffff, nbr_count_cb, &n) >= 0, "dump");
	CHECK(n >= 1, "IPv6 dump n=%d", n);

	/* L17-b：IPv6 路由。 */
	memset(&p, 0, sizeof(p));
	p.type = VPP_SDK_PATH_NORMAL;
	strcpy(p.nh, NBR6_A);
	CHECK(vpp_sdk_route_set(0, true, RT6_A, &p, 1) == 0,
	      "下发 %s via %s", RT6_A, NBR6_A);
	CHECK(vpp_sdk_route_get(0, true, RT6_A, &info) == 0, "查询");
	CHECK(info.ipv6, "ipv6=true");
	CHECK(info.n_paths == 1, "路径数=%u", info.n_paths);
	CHECK(strcmp(info.paths[0].nh, NBR6_A) == 0, "下一跳=%s",
	      info.paths[0].nh);

	/* IPv6 blackhole。 */
	{
		struct vpp_sdk_route_path bh = {.type = VPP_SDK_PATH_DROP};

		CHECK(vpp_sdk_route_set(0, true, "2001:db8:200:1::/64", &bh, 1) ==
			      0,
		      "IPv6 blackhole");
		CHECK(vpp_sdk_route_get(0, true, "2001:db8:200:1::/64", &info) ==
			      0,
		      "查询");
		CHECK(info.paths[0].type == VPP_SDK_PATH_DROP, "DROP");
		CHECK(vpp_sdk_route_del(0, true, "2001:db8:200:1::/64") == 0,
		      "删除");
	}

	/* 删除 + 验证。 */
	CHECK(vpp_sdk_route_del(0, true, RT6_A) == 0, "删除 IPv6 路由");
	CHECK(vpp_sdk_route_get(0, true, RT6_A, &info) == -ENOENT,
	      "删除后 -ENOENT");
	CHECK(vpp_sdk_nbr_del(true, NBR6_A, g_if) == 0, "删除 IPv6 邻居");
	CHECK(vpp_sdk_nbr_get(true, NBR6_A, g_if, &ninfo) == -ENOENT,
	      "删除后 -ENOENT");
}

/* ------------------------------------------------------------------ */
/* 相邻查询：确认 route 能被邻居解析                                     */
/* ------------------------------------------------------------------ */

static void test_resolved(void)
{
	struct vpp_sdk_route_path p;
	struct vpp_sdk_route_info info;

	if (!g_if) {
		SKIP("无可用接口");
		return;
	}

	/* 先建邻居，再下发指向它的路由，并确认 VPP 把它标记为 resolved
	 * （这里只校验 VPP 接受且能查回下一跳，不解析 VPP 内部状态）。 */
	CHECK(vpp_sdk_nbr_set(0, false, NBR4_A, MAC_A, g_if,
			      VPP_SDK_NBR_F_STATIC) == 0,
	      "建邻居 %s", NBR4_A);
	memset(&p, 0, sizeof(p));
	p.type = VPP_SDK_PATH_NORMAL;
	strcpy(p.nh, NBR4_A);
	CHECK(vpp_sdk_route_set(0, false, RT4_A, &p, 1) == 0, "下发路由");
	CHECK(vpp_sdk_route_get(0, false, RT4_A, &info) == 0, "查询");
	CHECK(info.n_paths == 1, "路径数=%u", info.n_paths);

	(void)vpp_sdk_route_del(0, false, RT4_A);
	(void)vpp_sdk_nbr_del(false, NBR4_A, g_if);
}

/* ------------------------------------------------------------------ */

/* 从 SDK 端口表里取一个可用接口索引。 */
static bool pick_port_cb(const struct vpp_sdk_port_info *info, void *arg)
{
	uint32_t *out = arg;

	if (info->sw_if_index) {
		*out = info->sw_if_index;
		return false;
	}
	return true;
}

int main(int argc, char **argv)
{
	const char *group = argc > 1 ? argv[1] : "all";
	const char *env;
	int rv;

	printf("=== route/nbr live 测试 (group=%s) ===\n", group);

	/* neg 不需要连接 VPP。 */
	if (strcmp(group, "neg") == 0) {
		test_neg();
		printf("\n=== 结果：%d PASS / %d FAIL / %d SKIP ===\n", g_pass,
		       g_fail, g_skip);
		return g_fail ? 1 : 0;
	}

	rv = vpp_sdk_init(NULL);
	if (rv) {
		printf("FAIL init: %s\n", vpp_sdk_last_error());
		return 1;
	}

	/* 接口索引：环境变量优先，否则从端口表取第一个。 */
	env = getenv("TEST_SW_IF_INDEX");
	if (env && env[0])
		g_if = (uint32_t)strtoul(env, NULL, 0);
	else
		vpp_sdk_port_dump(pick_port_cb, &g_if);
	printf("测试接口 sw_if_index=%u\n", g_if);

	if (strcmp(group, "all") == 0 || strcmp(group, "table") == 0)
		test_table();
	if (strcmp(group, "all") == 0 || strcmp(group, "if") == 0)
		test_if_attrs();
	if (strcmp(group, "all") == 0 || strcmp(group, "nbr") == 0)
		test_nbr();
	if (strcmp(group, "all") == 0 || strcmp(group, "route") == 0) {
		test_route();
		test_resolved();
		test_route_flush();
		test_table_route();
	}
	if (strcmp(group, "all") == 0 || strcmp(group, "v6") == 0)
		test_v6();
	if (strcmp(group, "all") == 0)
		test_neg();

	vpp_sdk_fini();
	printf("\n=== 结果：%d PASS / %d FAIL / %d SKIP ===\n", g_pass, g_fail,
	       g_skip);
	return g_fail ? 1 : 0;
}
