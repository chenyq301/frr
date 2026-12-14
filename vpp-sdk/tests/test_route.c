// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_route.c - route / nbr 模块的纯逻辑单元测试（不依赖 VPP）。
 *
 * 覆盖范围：
 *   - 前缀解析（vpp_route_parse_prefix）：主机位、长度、格式；
 *   - 地址解析（vpp_route_parse_addr）：IPv4/IPv6、拒绝带 '/'；
 *   - 格式化（vpp_route_format_prefix / format_addr）：往返一致；
 *   - 地址比较（vpp_route_addr_equal）；
 *   - 影子表：记录/查找/删除/失效/容量上限。
 *
 * 这些函数全部来自 src/vpp_sdk_route_prefix.c 与 src/vpp_sdk_route.c
 * 中的纯逻辑部分，链接时用 -DVPP_SDK_ROUTE_UNIT_TEST 屏蔽 vapi。
 *
 * 用法：make test_route && ./tests/test_route
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_route.h"

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS %s: " fmt "\n", __func__,           \
			       ##__VA_ARGS__);                               \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL %s: " fmt "\n", __func__,           \
			       ##__VA_ARGS__);                               \
		}                                                            \
	} while (0)

/* ------------------------------------------------------------------ */
/* 前缀解析                                                             */
/* ------------------------------------------------------------------ */

/* U1：合法 IPv4 前缀。 */
static void test_parse_prefix4_ok(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("10.1.0.0/24", &a) == 0, "10.1.0.0/24");
	CHECK(a.af == VPP_ROUTE_AF4, "af=%u", a.af);
	CHECK(a.len == 24, "len=%u", a.len);
	CHECK(a.addr[0] == 10 && a.addr[1] == 1 && a.addr[3] == 0,
	      "bytes=%u.%u.%u.%u", a.addr[0], a.addr[1], a.addr[2], a.addr[3]);
}

/* U2：主机位非 0 必须拒绝。 */
static void test_parse_prefix4_host_bits(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("10.1.0.5/24", &a) == -EINVAL,
	      "10.1.0.5/24 应拒绝");
	CHECK(vpp_route_parse_prefix("10.1.0.1/32", &a) == 0,
	      "10.1.0.1/32 合法（/32 无主机位）");
	CHECK(vpp_route_parse_prefix("10.1.0.128/25", &a) == 0,
	      "10.1.0.128/25 合法（主机位为 0）");
	CHECK(vpp_route_parse_prefix("10.1.0.255/25", &a) == -EINVAL,
	      "10.1.0.255/25 应拒绝");
}

/* U3：长度越界。 */
static void test_parse_prefix_len_range(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("10.0.0.0/33", &a) == -EINVAL, "/33");
	CHECK(vpp_route_parse_prefix("0.0.0.0/0", &a) == 0, "/0");
	CHECK(a.len == 0, "len=%u", a.len);
	/* 前缀长度 0 意味着整个地址都是主机位，非 0 必须拒绝。 */
	CHECK(vpp_route_parse_prefix("10.0.0.0/0", &a) == -EINVAL,
	      "10.0.0.0/0 主机位非 0");
}

/* U4：非法文本。 */
static void test_parse_prefix_invalid(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("abc/8", &a) == -EINVAL, "abc/8");
	CHECK(vpp_route_parse_prefix("10.0.0.0/", &a) == -EINVAL, "空长度");
	CHECK(vpp_route_parse_prefix("10.0.0.0/x", &a) == -EINVAL, "非数字长度");
	CHECK(vpp_route_parse_prefix("", &a) == -EINVAL, "空串");
	CHECK(vpp_route_parse_prefix(NULL, &a) == -EINVAL, "NULL 文本");
	CHECK(vpp_route_parse_prefix("10.0.0.0/24", NULL) == -EINVAL,
	      "NULL 输出");
}

/* U5：IPv6 前缀合法。 */
static void test_parse_prefix6_ok(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("2001:db8::/64", &a) == 0, "2001:db8::/64");
	CHECK(a.af == VPP_ROUTE_AF6, "af=%u", a.af);
	CHECK(a.len == 64, "len=%u", a.len);
}

/* U6：IPv6 主机位非 0。 */
static void test_parse_prefix6_host_bits(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("2001:db8::1/64", &a) == -EINVAL,
	      "2001:db8::1/64 应拒绝");
	CHECK(vpp_route_parse_prefix("2001:db8::1/128", &a) == 0,
	      "2001:db8::1/128 合法");
	CHECK(vpp_route_parse_prefix("fd00::/8", &a) == 0, "fd00::/8 合法");
}

/* 无 '/' 时按主机路由。 */
static void test_parse_prefix_no_slash(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("10.9.9.9", &a) == 0, "10.9.9.9");
	CHECK(a.len == 32, "len=%u", a.len);
	CHECK(vpp_route_parse_prefix("2001:db8::9", &a) == 0, "v6 无长度");
	CHECK(a.len == 128, "len=%u", a.len);
}

/* ------------------------------------------------------------------ */
/* 地址解析                                                             */
/* ------------------------------------------------------------------ */

/* 地址解析允许非 0 主机位（下一跳/邻居）。 */
static void test_parse_addr(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_addr("10.0.0.1", false, &a) == 0, "10.0.0.1");
	CHECK(a.af == VPP_ROUTE_AF4 && a.len == 32, "af/len");
	CHECK(vpp_route_parse_addr("fe80::1", true, &a) == 0, "fe80::1");
	CHECK(a.af == VPP_ROUTE_AF6 && a.len == 128, "af/len");
	/* 带 '/' 的文本要用 parse_prefix，不应被接受。 */
	CHECK(vpp_route_parse_addr("10.0.0.1/24", false, &a) == -EINVAL,
	      "带 '/' 应拒绝");
	CHECK(vpp_route_parse_addr("fe80::1", false, &a) == -EINVAL,
	      "v6 文本按 v4 解析应失败");
	CHECK(vpp_route_parse_addr("10.0.0.1", true, &a) == -EINVAL,
	      "v4 文本按 v6 解析应失败");
	CHECK(vpp_route_parse_addr("", false, &a) == -EINVAL, "空串");
	CHECK(vpp_route_parse_addr(NULL, false, &a) == -EINVAL, "NULL");
}

/* ------------------------------------------------------------------ */
/* 格式化                                                               */
/* ------------------------------------------------------------------ */

/* U14：解析 -> 格式化 -> 再解析 往返一致。 */
static void test_format_roundtrip(void)
{
	struct vpp_route_addr a, b;
	char buf[64];

	CHECK(vpp_route_parse_prefix("10.1.2.0/24", &a) == 0, "parse");
	CHECK(vpp_route_format_prefix(&a, buf, sizeof(buf)) > 0, "format");
	CHECK(strcmp(buf, "10.1.2.0/24") == 0, "buf=%s", buf);
	CHECK(vpp_route_parse_prefix(buf, &b) == 0, "re-parse");
	CHECK(vpp_route_addr_equal(&a, &b), "往返一致");

	CHECK(vpp_route_parse_prefix("2001:db8::/64", &a) == 0, "v6 parse");
	CHECK(vpp_route_format_prefix(&a, buf, sizeof(buf)) > 0, "v6 format");
	CHECK(strcmp(buf, "2001:db8::/64") == 0, "buf=%s", buf);
}

/* 缓冲区太小必须报错而不是截断。 */
static void test_format_small_buffer(void)
{
	struct vpp_route_addr a;
	char buf[8];

	CHECK(vpp_route_parse_prefix("10.1.2.0/24", &a) == 0, "parse");
	CHECK(vpp_route_format_prefix(&a, buf, sizeof(buf)) < 0, "空间不足");
	CHECK(vpp_route_format_prefix(&a, buf, 0) < 0, "长度 0");
}

/* 单地址格式化。 */
static void test_format_addr(void)
{
	struct vpp_route_addr a;
	char buf[64];

	CHECK(vpp_route_parse_addr("10.0.0.2", false, &a) == 0, "parse");
	CHECK(vpp_route_format_addr(false, a.addr, buf, sizeof(buf)) > 0,
	      "format");
	CHECK(strcmp(buf, "10.0.0.2") == 0, "buf=%s", buf);
}

/* 地址比较：不同 AF 不相等；IPv4 只比前 4 字节。 */
static void test_addr_equal(void)
{
	struct vpp_route_addr a, b;

	CHECK(vpp_route_parse_addr("10.0.0.1", false, &a) == 0, "a");
	CHECK(vpp_route_parse_addr("10.0.0.1", false, &b) == 0, "b");
	CHECK(vpp_route_addr_equal(&a, &b), "相等");

	CHECK(vpp_route_parse_addr("10.0.0.2", false, &b) == 0, "b2");
	CHECK(!vpp_route_addr_equal(&a, &b), "不等");

	CHECK(vpp_route_parse_addr("::1", true, &b) == 0, "v6");
	CHECK(!vpp_route_addr_equal(&a, &b), "不同 AF 不相等");

	/* IPv4 场景下高 12 字节即使有脏数据也不参与比较。 */
	memset(b.addr, 0xff, 16);
	memcpy(b.addr, a.addr, 4);
	b.af = VPP_ROUTE_AF4;
	CHECK(vpp_route_addr_equal(&a, &b), "IPv4 只比 4 字节");
}

/* ------------------------------------------------------------------ */
/* 影子表                                                               */
/* ------------------------------------------------------------------ */

/* 记录 -> 查找 -> 更新 -> 删除。 */
static void test_shadow_route(void)
{
	struct vpp_route_addr a;
	struct vpp_route_shadow *r;

	CHECK(vpp_route_parse_prefix("10.5.0.0/16", &a) == 0, "parse");
	vpp_route_shadow_clear();

	CHECK(vpp_route_shadow_find(0, false, a.addr, a.len) == NULL,
	      "未记录时查不到");
	r = vpp_route_shadow_record(0, false, a.addr, a.len, 1);
	CHECK(r && r->installed && r->n_paths == 1, "记录成功");
	CHECK(vpp_route_shadow_find(0, false, a.addr, a.len) == r, "能查到");

	/* 重复记录应命中同一条并更新 n_paths。 */
	r = vpp_route_shadow_record(0, false, a.addr, a.len, 4);
	CHECK(r && r->n_paths == 4, "更新 n_paths=%u", r ? r->n_paths : 0);

	vpp_route_shadow_forget(0, false, a.addr, a.len);
	CHECK(vpp_route_shadow_find(0, false, a.addr, a.len) == NULL,
	      "删除后查不到");
}

/* 影子表按 (table, af, prefix) 区分，互不干扰。 */
static void test_shadow_route_key(void)
{
	struct vpp_route_addr a;

	CHECK(vpp_route_parse_prefix("10.5.0.0/16", &a) == 0, "parse");
	vpp_route_shadow_clear();

	vpp_route_shadow_record(0, false, a.addr, a.len, 1);
	CHECK(vpp_route_shadow_find(100, false, a.addr, a.len) == NULL,
	      "不同 table 是不同键");
	CHECK(vpp_route_shadow_find(0, true, a.addr, a.len) == NULL,
	      "不同 AF 是不同键");
}

/* 邻居影子表。 */
static void test_shadow_nbr(void)
{
	uint8_t ip[16] = {10, 0, 0, 2};
	uint8_t mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
	struct vpp_nbr_shadow *n;

	vpp_route_shadow_clear();
	CHECK(vpp_nbr_shadow_find(false, ip, 7) == NULL, "未记录时查不到");
	n = vpp_nbr_shadow_record(false, ip, 7, mac);
	CHECK(n && n->installed, "记录成功");
	CHECK(vpp_nbr_shadow_find(false, ip, 7) == n, "能查到");
	CHECK(vpp_nbr_shadow_find(false, ip, 8) == NULL,
	      "不同接口是不同键");
	CHECK(vpp_nbr_shadow_find(true, ip, 7) == NULL, "不同 AF 是不同键");

	vpp_nbr_shadow_forget(false, ip, 7);
	CHECK(vpp_nbr_shadow_find(false, ip, 7) == NULL, "删除后查不到");
}

/* 重连失效：installed 清零但键保留。 */
static void test_shadow_invalidate(void)
{
	struct vpp_route_addr a;
	struct vpp_route_shadow *r;
	uint8_t ip[16] = {10, 0, 0, 2};
	uint8_t mac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
	struct vpp_nbr_shadow *n;

	CHECK(vpp_route_parse_prefix("10.6.0.0/16", &a) == 0, "parse");
	vpp_route_shadow_clear();

	r = vpp_route_shadow_record(0, false, a.addr, a.len, 1);
	n = vpp_nbr_shadow_record(false, ip, 7, mac);
	CHECK(r && n, "记录成功");

	vpp_route_shadow_invalidate();
	CHECK(r->installed == false, "路由 installed 已清零");
	CHECK(n->installed == false, "邻居 installed 已清零");
	CHECK(vpp_route_shadow_find(0, false, a.addr, a.len) == r,
	      "键仍保留");
}

/* 容量上限：超出后返回 NULL 并计数，不崩溃。 */
static void test_shadow_capacity(void)
{
	struct vpp_route_shadow_table *t;
	uint8_t pfx[16] = {0};
	int filled = 0;

	vpp_route_shadow_clear();
	t = vpp_route_shadow_get();
	CHECK(t != NULL, "分配影子表");

	/* 用 /32 前缀逐个填满（地址递增）。 */
	for (uint32_t i = 0; i < VPP_SDK_ROUTE_SHADOW_MAX + 8; i++) {
		pfx[0] = (i >> 16) & 0xff;
		pfx[1] = (i >> 8) & 0xff;
		pfx[2] = i & 0xff;
		pfx[3] = 0;
		if (vpp_route_shadow_record(0, false, pfx, 32, 1))
			filled++;
	}
	CHECK(filled == VPP_SDK_ROUTE_SHADOW_MAX, "填满 %d 条", filled);
	CHECK(t->dropped_route == 8, "丢弃计数=%u", t->dropped_route);

	vpp_route_shadow_clear();
}

int main(void)
{
	printf("=== route 模块单元测试 ===\n");

	test_parse_prefix4_ok();
	test_parse_prefix4_host_bits();
	test_parse_prefix_len_range();
	test_parse_prefix_invalid();
	test_parse_prefix6_ok();
	test_parse_prefix6_host_bits();
	test_parse_prefix_no_slash();
	test_parse_addr();
	test_format_roundtrip();
	test_format_small_buffer();
	test_format_addr();
	test_addr_equal();
	test_shadow_route();
	test_shadow_route_key();
	test_shadow_nbr();
	test_shadow_invalidate();
	test_shadow_capacity();

	printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
