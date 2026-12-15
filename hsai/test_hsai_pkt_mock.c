// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_hsai_pkt_mock.c - HSAI packet 层（hsai_pkt_port_reason_set/del）的
 * mock 单元测试。
 *
 * 做法：链接真实的 hsai/hsai.c + hsai/hsai_vpp_pkt.c，用本文件提供的
 * mock vpp_sdk_packet_*（以及 hsai.c 引用的其它未实现后端桩），验证
 * HSAI 中性动作 -> VPP SDK 动作的映射、参数校验与错误码映射；不依赖
 * VPP 运行时、不链接 libvppsdk。
 *
 * 编译（Docker frr-build:latest）：
 *   gcc -std=gnu99 -Wall -O0 -g -DHSL_USE_VPP_SDK \
 *       -I. -Iinclude -Ilib -Ilib/assert -Ivpp-sdk/include -I/vpp/include \
 *       hsai/hsai.c hsai/hsai_vpp_pkt.c tests/hsai/test_hsai_pkt_mock.c ...
 */
#include "hsai/hsai.h"
#include "hsai/hsai_pkt.h"
#include "hsai/hsai_vpp_pkt.h"
/* 只声明测试用到的 vpp_sdk packet 类型（避免与 mock 函数原型冲突）。 */
struct vpp_sdk_pkt_rx {
	uint32_t sw_if_index;
	uint8_t cls;
	uint8_t action;
	uint16_t len;
};
#define VPP_SDK_PKT_COPY 2
#define VPP_SDK_PKT_FWD_CPU 6
#define VPP_SDK_PKT_IP_EXCEPTION 7
#define VPP_SDK_PKT_FWD 0
typedef void (*vpp_sdk_pkt_rx_cb_t)(const struct vpp_sdk_pkt_rx *rx,
				    const uint8_t *data, void *arg);

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

static int pass;
static int fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			pass++;                                              \
			printf("  PASS  " fmt "\n", ##__VA_ARGS__);           \
		} else {                                                     \
			fail++;                                              \
			printf("  FAIL  " fmt "\n", ##__VA_ARGS__);           \
		}                                                            \
	} while (0)

/* ---------------------------------------------------------------- mock */

struct sdk_call {
	int op;			/* 0=port_reason_set 1=port_reason_del
				   2=port_action_set 3=global_class_set */
	uint32_t sw;
	uint16_t reason;
	uint8_t cls;
	bool enable;
	int action;
};

static struct sdk_call calls[32];
static int n_calls;
static int sdk_ret;

static void record(int op, uint32_t sw, uint16_t reason, uint8_t cls,
		   bool enable, int action)
{
	if (n_calls < (int)(sizeof(calls) / sizeof(calls[0]))) {
		calls[n_calls].op = op;
		calls[n_calls].sw = sw;
		calls[n_calls].reason = reason;
		calls[n_calls].cls = cls;
		calls[n_calls].enable = enable;
		calls[n_calls].action = action;
		n_calls++;
	}
}

/* mock vpp_sdk packet API（hsai_vpp_pkt.c 调用到的符号）。 */
int vpp_sdk_packet_global_class_set(int cls, bool enable, int action)
{
	record(3, 0xffffffffu, (uint16_t)cls, (uint8_t)cls, enable, action);
	return sdk_ret;
}
int vpp_sdk_packet_port_action_set(uint32_t sw, int cls, int action)
{
	record(2, sw, (uint16_t)cls, (uint8_t)cls, true, action);
	return sdk_ret;
}
int vpp_sdk_packet_port_reason_set(uint32_t sw, uint16_t reason, int action)
{
	record(0, sw, reason, 0, action != 0 /* FWD=0 -> enable=false */,
	       action);
	return sdk_ret;
}
int vpp_sdk_packet_port_reason_del(uint32_t sw, uint16_t reason)
{
	record(1, sw, reason, 0, false, 0);
	return sdk_ret;
}
int vpp_sdk_packet_class_dst_add(int cls, const uint8_t *mac, uint16_t et)
{
	(void)cls;
	(void)mac;
	(void)et;
	return sdk_ret;
}
int vpp_sdk_packet_class_dst_del(int cls, const uint8_t *mac, uint16_t et)
{
	(void)cls;
	(void)mac;
	(void)et;
	return sdk_ret;
}
int vpp_sdk_packet_tx(uint32_t sw, uint32_t flags, const void *data, size_t len)
{
	(void)sw;
	(void)flags;
	(void)data;
	(void)len;
	return sdk_ret;
}
int vpp_sdk_packet_set_l2_inject_if(uint32_t sw)
{
	(void)sw;
	return sdk_ret;
}
bool vpp_sdk_packet_supported(void)
{
	return true;
}
static vpp_sdk_pkt_rx_cb_t rx_cb;
static void *rx_cb_arg;
int vpp_sdk_packet_rx_start(vpp_sdk_pkt_rx_cb_t cb, void *arg)
{
	rx_cb = cb;
	rx_cb_arg = arg;
	return 0;
}

/* hsai_vpp_ready() 在 hsai_vpp_vlan.c 中；单测直接桩为就绪。 */
int hsai_vpp_ready(void)
{
	return 0;
}

/* hsai.c 引用的其余后端函数（非 packet 路径）桩，原型见 hsai_vpp_*.h。 */
#include "hsai/hsai_vpp_vlan.h"
#include "hsai/hsai_vpp_if.h"
#include "hsai/hsai_vpp_nbr.h"
#include "hsai/hsai_vpp_route.h"
#include "hsai/hsai_vpp_agg.h"
int hsai_vpp_vlan_create(uint16_t vlan) { (void)vlan; return 0; }
int hsai_vpp_vlan_delete(uint16_t vlan) { (void)vlan; return 0; }
int hsai_vpp_vlan_port_apply(uint32_t i, bool e, bool t, uint16_t a, uint16_t n,
			     const uint8_t *m)
{ (void)i;(void)e;(void)t;(void)a;(void)n;(void)m; return 0; }
int hsai_vpp_vlan_port_apply_gport(uint32_t g, bool e, bool t, uint16_t a,
				   uint16_t n, const uint8_t *m)
{ (void)g;(void)e;(void)t;(void)a;(void)n;(void)m; return 0; }
int hsai_vpp_vlan_probe(uint16_t v, bool *ex, bool *ow)
{ (void)v; if (ex) *ex = false; if (ow) *ow = false; return 0; }
int hsai_vpp_if_port_get(uint32_t i, struct hsai_if_port_info *info)
{ (void)i;(void)info; return -ENOSYS; }
int hsai_vpp_if_port_set_admin(uint32_t i, bool u) { (void)i;(void)u; return 0; }
int hsai_vpp_if_port_set_mtu(uint32_t i, uint32_t m) { (void)i;(void)m; return 0; }
int hsai_vpp_if_addr_add_del(uint32_t g, const char *a, bool add, bool del)
{ (void)g;(void)a;(void)add;(void)del; return 0; }
int hsai_vpp_if_svi_create(uint16_t v, uint32_t i, const char *n, uint32_t *g,
			   uint16_t *l)
{ (void)v;(void)i;(void)n;(void)g;(void)l; return 0; }
int hsai_vpp_if_svi_delete(uint16_t v) { (void)v; return 0; }
int hsai_vpp_if_svi_get(uint16_t v, struct hsai_if_svi_info *n)
{ (void)v;(void)n; return -ENOSYS; }
int hsai_vpp_if_svi_set_admin(uint16_t v, bool u) { (void)v;(void)u; return 0; }
int hsai_vpp_if_svi_add_addr(uint16_t v, const char *a) { (void)v;(void)a; return 0; }
int hsai_vpp_if_svi_del_addr(uint16_t v, const char *a) { (void)v;(void)a; return 0; }
int hsai_vpp_nbr_add(uint16_t v, uint32_t i, const uint8_t m[6], uint32_t g,
		     uint8_t f, uint32_t *a)
{ (void)v;(void)i;(void)m;(void)g;(void)f; if (a) *a = 0; return 0; }
int hsai_vpp_nbr_del(uint16_t v, uint32_t i, uint32_t g)
{ (void)v;(void)i;(void)g; return 0; }
int hsai_vpp_nbr_get(uint16_t v, uint32_t i, uint32_t g, bool *e)
{ (void)v;(void)i;(void)g; if (e) *e = false; return 0; }
int hsai_vpp_route_add(uint16_t v, uint32_t p, uint8_t l, uint32_t n, uint8_t t,
		       uint8_t f)
{ (void)v;(void)p;(void)l;(void)n;(void)t;(void)f; return 0; }
int hsai_vpp_route_add_gport(uint16_t v, uint32_t p, uint8_t l, uint32_t n,
			     uint8_t t, uint8_t f, uint32_t g)
{ (void)v;(void)p;(void)l;(void)n;(void)t;(void)f;(void)g; return 0; }
int hsai_vpp_route_del(uint16_t v, uint32_t p, uint8_t l)
{ (void)v;(void)p;(void)l; return 0; }
int hsai_vpp_route_get(uint16_t v, uint32_t p, uint8_t l, bool *e)
{ (void)v;(void)p;(void)l; if (e) *e = false; return 0; }
int hsai_vpp_agg_module_init(void) { return 0; }
bool hsai_vpp_agg_lacp_supported(void) { return false; }
int hsai_vpp_agg_group_create_ex(uint8_t t, uint8_t m, uint8_t l, uint8_t *p,
				 uint32_t *g)
{ (void)t;(void)m;(void)l;(void)p;(void)g; return 0; }
int hsai_vpp_agg_group_destroy(uint8_t t) { (void)t; return 0; }
int hsai_vpp_agg_group_get(uint8_t t, struct hsai_agg_group_info *o)
{ (void)t;(void)o; return 0; }
int hsai_vpp_agg_group_get_ports(uint8_t t, uint32_t *g, uint16_t *c)
{ (void)t;(void)g; if (c) *c = 0; return 0; }
int hsai_vpp_agg_group_get_max_members(uint16_t *m) { if (m) *m = 32; return 0; }
int hsai_vpp_agg_group_set_admin(uint8_t t, bool up) { (void)t; (void)up; return 0; }
int hsai_vpp_agg_group_gport_get(uint8_t t, uint32_t *g) { (void)t; if (g) *g = 0; return 0; }
int hsai_vpp_agg_group_member_port_add_ex(uint8_t t, uint32_t g, bool p, bool l)
{ (void)t;(void)g;(void)p;(void)l; return 0; }
int hsai_vpp_agg_group_member_port_del(uint8_t t, uint32_t g) { (void)t;(void)g; return 0; }
int hsai_vpp_agg_group_member_dump(uint8_t t, hsai_agg_member_cb cb, void *a)
{ (void)t;(void)cb;(void)a; return 0; }
int hsai_vpp_agg_group_replace_ports(uint8_t t, const uint32_t *g, uint16_t c)
{ (void)t;(void)g;(void)c; return 0; }
int hsai_vpp_agg_group_mtu_set(uint8_t t, uint32_t m) { (void)t;(void)m; return 0; }
int hsai_vpp_agg_group_member_weight_set(uint8_t t, uint32_t g, uint32_t w)
{ (void)t;(void)g;(void)w; return 0; }
int hsai_vpp_agg_group_mac_set(uint8_t t, const uint8_t *m) { (void)t;(void)m; return 0; }
int hsai_vpp_agg_group_load_balance_set(uint8_t t, uint8_t l) { (void)t;(void)l; return 0; }
int hsai_vpp_agg_group_load_balance_get(uint8_t t, uint8_t *l) { (void)t;(void)l; return 0; }
int hsai_vpp_agg_group_global_load_balance_set(uint8_t l) { (void)l; return 0; }
int hsai_vpp_agg_group_global_load_balance_get(uint8_t *l) { if (l) *l = 0; return 0; }

/* RX 回调记录器（H8）：保存 meta 与调用次数。 */
static struct hsai_pkt_meta *g_test_meta;
static void test_rx_cb(const struct hsai_pkt_meta *meta, const uint8_t *data,
		       size_t len, void *cookie)
{
	(void)len;
	(void)data;
	if (meta && g_test_meta)
		*g_test_meta = *meta;
	(*(int *)cookie)++;
}

/* --------------------------------------------------------------- 用例 */

int main(void)
{
	int rc;

	printf("=== hsai packet mock 测试 ===\n");

	printf("\n[H1] 动作枚举数值与 VPP SDK 对齐\n");
	CHECK(HSAI_PKT_ACTION_FWD == 0, "FWD=0");
	CHECK(HSAI_PKT_ACTION_DISCARD == 1, "DROP=1");
	CHECK(HSAI_PKT_ACTION_COPY == 2, "COPY=2");
	CHECK(HSAI_PKT_ACTION_REDIRECT == 3, "REDIRECT=3");
	CHECK(HSAI_PKT_ACTION_EXCEPTION == 4, "EXCEPTION=4");
	CHECK(HSAI_PKT_ACTION_FORWARD_TO_CPU == 5, "FORWARD_TO_CPU=5");

	printf("\n[H2] hsai_pkt_port_reason_set 映射\n");
	n_calls = 0;
	sdk_ret = 0;
	rc = hsai_pkt_port_reason_set(0x2000, HSAI_PKT_CLASS_ARP,
				      HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_OK, "ARP+EXCEPTION -> OK (rc=%d)", rc);
	CHECK(n_calls == 1 && calls[0].op == 0, "调用 vpp_sdk_packet_port_reason_set");
	CHECK(calls[0].sw == 0x2000 && calls[0].reason == 5,
	      "sw=0x2000 reason=5 (got sw=%u reason=%u)", calls[0].sw,
	      calls[0].reason);
	CHECK(calls[0].action == 4, "action=4(EXCEPTION) got=%d",
	      calls[0].action);
	CHECK(calls[0].enable == true, "enable=true");

	n_calls = 0;
	rc = hsai_pkt_port_reason_set(0x2000, 65, HSAI_PKT_ACTION_FORWARD_TO_CPU);
	CHECK(rc == HSAI_STATUS_OK, "custom(65)+FORWARD_TO_CPU -> OK (rc=%d)",
	      rc);
	CHECK(n_calls == 1 && calls[0].reason == 65 &&
		      calls[0].action == 5,
	      "reason=65 action=5 (got %u/%d)", calls[0].reason,
	      calls[0].action);

	n_calls = 0;
	rc = hsai_pkt_port_reason_set(0x2000, 320, HSAI_PKT_ACTION_COPY);
	CHECK(rc == HSAI_STATUS_OK, "边界 reason=320+COPY -> OK (rc=%d)", rc);
	CHECK(calls[0].reason == 320 && calls[0].action == 2,
	      "reason=320 action=2(COPY)");

	printf("\n[H3] FWD 清除规则（enable=false）\n");
	n_calls = 0;
	rc = hsai_pkt_port_reason_set(0x2000, 5, HSAI_PKT_ACTION_FWD);
	CHECK(rc == HSAI_STATUS_OK, "FWD -> OK (rc=%d)", rc);
	CHECK(n_calls == 1 && calls[0].action == 0 && calls[0].enable == false,
	      "action=0(FWD) enable=false (got action=%d enable=%d)",
	      calls[0].action, calls[0].enable);

	printf("\n[H4] hsai_pkt_port_reason_del\n");
	n_calls = 0;
	rc = hsai_pkt_port_reason_del(0x2000, 5);
	CHECK(rc == HSAI_STATUS_OK, "del -> OK (rc=%d)", rc);
	CHECK(n_calls == 1 && calls[0].op == 1 && calls[0].reason == 5,
	      "调用 vpp_sdk_packet_port_reason_del(reason=5)");

	printf("\n[H5] 参数校验\n");
	n_calls = 0;
	rc = hsai_pkt_port_reason_set(0, 5, HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_INVALID && n_calls == 0,
	      "gport=0 -> INVALID");
	rc = hsai_pkt_port_reason_set(0x2000, 321, HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_INVALID && n_calls == 0,
	      "reason=321 -> INVALID");
	rc = hsai_pkt_port_reason_set(0x2000, 5, HSAI_PKT_ACTION_MAX);
	CHECK(rc == HSAI_STATUS_INVALID && n_calls == 0,
	      "action=MAX -> INVALID");
	rc = hsai_pkt_port_reason_del(0, 5);
	CHECK(rc == HSAI_STATUS_INVALID, "del gport=0 -> INVALID");
	rc = hsai_pkt_port_reason_del(0x2000, 321);
	CHECK(rc == HSAI_STATUS_INVALID, "del reason=321 -> INVALID");

	printf("\n[H6] 后端错误码映射\n");
	sdk_ret = -ENODEV;
	rc = hsai_pkt_port_reason_set(0x2000, 5, HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_NOTSUP, "-ENODEV -> NOTSUP (got %d)", rc);
	sdk_ret = -ENOSYS;
	rc = hsai_pkt_port_reason_set(0x2000, 5, HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_NOTSUP, "-ENOSYS -> NOTSUP (got %d)", rc);
	sdk_ret = -EINVAL;
	rc = hsai_pkt_port_reason_del(0x2000, 5);
	CHECK(rc == HSAI_STATUS_INVALID, "-EINVAL -> INVALID (got %d)", rc);
	sdk_ret = 0;

	printf("\n[H7] 其它动作映射（global/class API 不被破坏）\n");
	n_calls = 0;
	rc = hsai_pkt_global_class_set(HSAI_PKT_CLASS_LLDP, true,
				       HSAI_PKT_ACTION_EXCEPTION);
	CHECK(rc == HSAI_STATUS_OK && n_calls == 1 &&
		      calls[0].op == 3 && calls[0].action == 4,
	      "global LLDP=EXCEPTION -> action=4");
	n_calls = 0;
	rc = hsai_pkt_port_action_set(0x2000, HSAI_PKT_CLASS_BPDU,
				      HSAI_PKT_ACTION_FORWARD_TO_CPU);
	CHECK(rc == HSAI_STATUS_OK && n_calls == 1 && calls[0].op == 2 &&
		      calls[0].action == 5,
	      "port BPDU=FORWARD_TO_CPU -> action=5");

	printf("\n[H8] RX 上送：FWD_CPU / IP_EXCEPTION（vpp_pkt_cb 转换）\n");
	CHECK(HSAI_PKT_ACTION_FWD_CPU == 6 &&
		      HSAI_PKT_ACTION_IP_EXCEPTION == 7,
	      "HSAI FWD_CPU=6 / IP_EXCEPTION=7");
	CHECK(HSAI_PKT_REASON_FWD_CPU == 7 &&
		      HSAI_PKT_REASON_IP_EXCEPTION == 8,
	      "HSAI reason FWD_CPU=7 / IP_EXCEPTION=8");
	{
		static struct hsai_pkt_meta got;
		static uint8_t frame[60];
		struct vpp_sdk_pkt_rx rx = {0};
		int got_n = 0;

		memset(&got, 0, sizeof(got));
		memset(frame, 0, sizeof(frame));
		frame[12] = 0x08;
		frame[13] = 0x00;
		frame[26] = 10; frame[29] = 1;
		frame[30] = 10; frame[33] = 2;
		frame[34] = 0x45;

		rx_cb = NULL;
		g_test_meta = &got;
		rc = hsai_pkt_init(test_rx_cb, &got_n);
		CHECK(rc == HSAI_STATUS_OK && rx_cb != NULL,
		      "hsai_pkt_init 启动 rx（rx_cb 已注册）");

		/* FWD_CPU（action=6）：gport=1 -> meta.action=6 reason=7 */
		rx.sw_if_index = 1;
		rx.action = VPP_SDK_PKT_FWD_CPU;
		rx.len = sizeof(frame);
		if (rx_cb)
			rx_cb(&rx, frame, rx_cb_arg);
		CHECK(got_n == 1, "FWD_CPU 回调触发 (%d)", got_n);
		CHECK(got.action == HSAI_PKT_ACTION_FWD_CPU,
		      "meta.action=FWD_CPU(6) got=%u", got.action);
		CHECK(got.reason == HSAI_PKT_REASON_FWD_CPU,
		      "meta.reason=7 got=%u", got.reason);
		CHECK(got.cls == HSAI_PKT_CLASS_OTHER && got.ethertype == 0x0800,
		      "meta.cls=OTHER(6) ethertype=0x0800");

		/* IP_EXCEPTION（action=7）：gport=2 -> meta.action=7 reason=8 */
		rx.sw_if_index = 2;
		rx.action = VPP_SDK_PKT_IP_EXCEPTION;
		if (rx_cb)
			rx_cb(&rx, frame, rx_cb_arg);
		CHECK(got_n == 2, "IP_EXCEPTION 回调触发 (%d)", got_n);
		CHECK(got.action == HSAI_PKT_ACTION_IP_EXCEPTION &&
			      got.reason == HSAI_PKT_REASON_IP_EXCEPTION &&
			      got.gport == 2,
		      "meta.action=IP_EXCEPTION(7) reason=8 gport=2");

		/* 普通 L2 上送（action=2 COPY）：reason 仍为 cls */
		rx.action = VPP_SDK_PKT_COPY;
		frame[12] = 0x88;
		frame[13] = 0xcc;
		if (rx_cb)
			rx_cb(&rx, frame, rx_cb_arg);
		CHECK(got.action == VPP_SDK_PKT_COPY &&
			      got.cls == HSAI_PKT_CLASS_LLDP &&
			      got.reason == HSAI_PKT_CLASS_LLDP,
		      "COPY+LLDP reason 仍为 cls(3)");

		/* FWD_CPU/IP_EXCEPTION 不可作为配置动作 */
		n_calls = 0;
		rc = hsai_pkt_port_reason_set(0x2000, HSAI_PKT_REASON_FWD_CPU,
					      HSAI_PKT_ACTION_FWD_CPU);
		CHECK(rc == HSAI_STATUS_OK && n_calls == 1 &&
			      calls[0].action == VPP_SDK_PKT_FWD,
		      "配置路径 FWD_CPU 动作降级 FWD（防御）");
	}
	printf("\n=== 结果：%d PASS / %d FAIL ===\n", pass, fail);
	return fail ? 1 : 0;
}
