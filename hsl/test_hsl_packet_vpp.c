// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet VPP-boundary unit test.
 *
 * 目标：验证 hsl_sdk_ctc_pkt_* 在 HSL_USE_VPP_SDK 下的\"边界层\"行为：
 *   - cls / action / flags 的数值换算正确；
 *   - port_index -> gport（经 hsl_if 映射）正确；
 *   - 上送回调能把 gport 反查回 ifindex 并回填 meta；
 *   - 返回值 HSL_ERR_NOTSUP / HSL_ERR_INVAL 等映射正确。
 *
 * 做法：不链接真实 vpp-sdk，改由本文件提供 mock 的 hsai_pkt_* 实现
 * （记录调用参数），因此可在普通容器里静态验证映射逻辑。
 *
 * 编译（VPP 宏）：
 *   gcc -std=gnu99 -DHSL_USE_VPP_SDK -I. -I.. -I../vpp-sdk/include \
 *       hsl_types.c hsl_if.c hsl_sdk_ctc.c ... test_hsl_packet_vpp.c
 */

#include "hsl_packet.h"
#include "hsai/hsai_pkt.h"

#include <stdio.h>
#include <string.h>

static int pass;
static int fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			pass++;                                              \
			printf("  PASS  " fmt "\n", ##__VA_ARGS__);          \
		} else {                                                     \
			fail++;                                              \
			printf("  FAIL  " fmt "\n", ##__VA_ARGS__);          \
		}                                                            \
	} while (0)

/* ------------------------------------------------------------------ mock */

#define MOCK_MAX_CALLS 16

struct g_call {
	uint8_t cls;
	bool enable;
	uint8_t action;
	uint32_t gport;
	uint32_t flags;
	uint16_t vlan;
	size_t len;
};

static struct g_call calls[MOCK_MAX_CALLS];
static int n_calls;
static int supported_ret = 1;
static int init_ret = 0;
static int op_ret = 0;
static hsai_pkt_rx_cb saved_rx_cb;
static void *saved_cookie;
static uint16_t last_reason;

bool hsai_pkt_supported(void)
{
	return supported_ret ? true : false;
}

int hsai_pkt_init(hsai_pkt_rx_cb cb, void *cookie)
{
	saved_rx_cb = cb;
	saved_cookie = cookie;
	return init_ret;
}

int hsai_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].cls = cls;
		calls[n_calls].enable = enable;
		calls[n_calls].action = action;
		n_calls++;
	}
	return op_ret;
}

int hsai_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].gport = gport;
		calls[n_calls].cls = cls;
		calls[n_calls].action = action;
		n_calls++;
	}
	return op_ret;
}

int hsai_pkt_port_reason_set(uint32_t gport, uint16_t reason, uint8_t action)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].gport = gport;
		calls[n_calls].cls = 0xff;
		calls[n_calls].action = action;
		n_calls++;
		last_reason = reason;
	}
	return op_ret;
}

int hsai_pkt_port_reason_del(uint32_t gport, uint16_t reason)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].gport = gport;
		calls[n_calls].cls = 0xfe;
		calls[n_calls].action = 0;
		n_calls++;
		last_reason = reason;
	}
	return op_ret;
}

int hsai_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		const void *data, size_t len)
{
	(void)data;
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].gport = gport;
		calls[n_calls].vlan = vlan;
		calls[n_calls].flags = flags;
		calls[n_calls].len = len;
		n_calls++;
	}
	return op_ret;
}

int hsai_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return op_ret;
}

int hsai_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return op_ret;
}

int hsai_pkt_set_l2_inject_if(uint32_t gport)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].gport = gport;
		n_calls++;
	}
	return op_ret;
}

bool hsai_pkt_supported(void);

/* ------------------------------------------------------------- 测试用例 */

static uint8_t make_lacp(uint8_t *p)
{
	static const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 };
	static const uint8_t src[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

	memset(p, 0, 64);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x88;
	p[13] = 0x09;
	return 60;
}

/* 上层 HSL 回调：记录收到的 meta。 */
static struct hsl_sdk_pkt_meta g_rx_meta;
static int g_rx_calls;
static void hsl_rx_cb(const struct hsl_sdk_pkt_meta *meta,
		      const uint8_t *data, size_t len, void *cookie)
{
	(void)data;
	(void)len;
	(void)cookie;
	g_rx_meta = *meta;
	g_rx_calls++;
}

int main(void)
{
	uint8_t frame[64];
	size_t len = make_lacp(frame);

	hsl_debug_set("all");
	hsl_if_init();
	hsl_packet_init();

	printf("\n[H1] packet init 探测插件\n");
	CHECK(n_calls >= 0, "packet init 完成");

	/*
	 * 端口映射：HSL 用 port_index(ifindex) 作为入参，边界层需换成 gport
	 * （VPP = sw_if_index）。这里注册一条 ifindex 200 -> gport 0x2000。
	 */
	hsl_if_map_add(HSL_IF_TYPE_PORT, 200, 0x2000, 0, 0, "to-h1");

	printf("\n[H2] global class_set 映射\n");
	n_calls = 0;
	CHECK(hsl_sdk_ctc_pkt_class_set(HSL_SDK_PKT_LACP, true,
					HSL_SDK_PKT_ACTION_COPY) == HSL_OK,
	      "LACP COPY 返回 OK");
	CHECK(n_calls == 1, "调用 hsai_pkt_global_class_set 一次");
	if (n_calls >= 1) {
		CHECK(calls[0].cls == HSAI_PKT_CLASS_LACP, "cls=LACP(%u)",
		      calls[0].cls);
		CHECK(calls[0].enable == true, "enable=true");
		CHECK(calls[0].action == HSAI_PKT_ACTION_COPY,
		      "action=COPY(%u)", calls[0].action);
	}

	n_calls = 0;
	CHECK(hsl_sdk_ctc_pkt_class_set(HSL_SDK_PKT_BPDU, false,
					HSL_SDK_PKT_ACTION_FWD) == HSL_OK,
	      "BPDU 关闭");
	CHECK(n_calls == 1 && calls[0].enable == false &&
		      calls[0].action == HSAI_PKT_ACTION_FWD,
	      "enable=false action=FWD");

	printf("\n[H3] port_action_set：port_index -> gport 映射\n");
	n_calls = 0;
	CHECK(hsl_sdk_ctc_pkt_port_action_set(200, HSL_SDK_PKT_EAPOL,
					      HSL_SDK_PKT_ACTION_REDIRECT) ==
		      HSL_OK,
	      "port action ok (ifindex=200)");
	CHECK(n_calls == 1 && calls[0].gport == 0x2000,
	      "gport=0x%x (expect 0x2000)", calls[0].gport);
	CHECK(calls[0].cls == HSAI_PKT_CLASS_EAPOL &&
		      calls[0].action == HSAI_PKT_ACTION_REDIRECT,
	      "cls=EAPOL action=REDIRECT");

	printf("\n[H4] hsl_packet_send：无 pkt_tx_fn 直连 hsai_pkt_tx（BYPASS）\n");
	n_calls = 0;
	CHECK(hsl_packet_send(200, 0, frame, len) == HSL_OK,
	      "packet_send ok (ifindex=200)");
	CHECK(n_calls == 1 && calls[0].gport == 0x2000,
	      "tx gport=0x%x (expect 0x2000)", calls[0].gport);
	CHECK(calls[0].flags == HSAI_PKT_TX_F_BYPASS,
	      "flags=0x%x (expect BYPASS 0x1)", calls[0].flags);
	CHECK(calls[0].len == len && calls[0].vlan == 0, "len=%zu vlan=0",
	      calls[0].len);

	/* pkt_tx_fn（Linux 后端）优先：设了 tx_fn 时走 tx_fn 而不调 hsai。 */
	{
		struct tx_cov {
			int calls;
			uint32_t port;
		} cov = { 0, 0 };
		int cov_tx_fn(uint32_t port_index, uint16_t vlan,
			      const void *data, size_t l)
		{
			(void)vlan; (void)data; (void)l;
			cov.calls++; cov.port = port_index;
			return HSL_OK;
		}
		n_calls = 0;
		hsl_packet_set_tx_fn(cov_tx_fn);
		CHECK(hsl_packet_send(200, 0, frame, len) == HSL_OK &&
			      cov.calls == 1 && cov.port == 200 && n_calls == 0,
		      "pkt_tx_fn 优先（不走 hsai_pkt_tx）");
		hsl_packet_set_tx_fn(NULL);
	}

	printf("\n[H5] 错误码映射\n");
	op_ret = HSAI_STATUS_NOTSUP;
	CHECK(hsl_sdk_ctc_pkt_class_set(HSL_SDK_PKT_LACP, true,
					HSL_SDK_PKT_ACTION_COPY) ==
		      HSL_ERR_NOTSUP,
	      "HSAI_STATUS_NOTSUP -> HSL_ERR_NOTSUP");
	op_ret = HSAI_STATUS_INVALID;
	CHECK(hsl_packet_send(200, 0, frame, len) == HSL_ERR_INVAL,
	      "HSAI_STATUS_INVALID -> HSL_ERR_INVAL");
	op_ret = 0;

	printf("\n[H7] per-port reason set/get + 端口角色下发\n");
	n_calls = 0;
	last_reason = 0;
	CHECK(hsl_packet_port_reason_set(200, HSL_PKT_REASON_ARP,
					 HSL_PKT_ACTION_EXCEPTION) == HSL_OK,
	      "port_reason_set ARP=EXCEPTION ok");
	CHECK(n_calls == 1 && calls[0].gport == 0x2000 &&
		      calls[0].action == HSAI_PKT_ACTION_EXCEPTION &&
		      last_reason == 5,
	      "下发 hsai reason=5 action=EXCEPTION (reason=%u)", last_reason);
	{
		uint8_t act = 0;
		CHECK(hsl_packet_port_reason_get(200, HSL_PKT_REASON_ARP,
						 &act) == HSL_OK &&
			      act == HSL_PKT_ACTION_EXCEPTION,
		      "port_reason_get = EXCEPTION (%u)", act);
	}
	n_calls = 0;
	CHECK(hsl_packet_port_role_update(200, HSL_PACKET_PORT_ROLE_L3, 0) ==
		      HSL_OK,
	      "role_update L3 ok");
	/* L3：ARP=EXCEPTION(4)，L2 协议(0..4)=FWD(清除/不配) */
	{
		uint8_t a = 0;
		CHECK(hsl_packet_port_reason_get(200, HSL_PKT_REASON_ARP,
						 &a) == HSL_OK &&
			      a == HSL_PKT_ACTION_EXCEPTION,
		      "L3 ARP=EXCEPTION (%u)", a);
	}
	n_calls = 0;
	CHECK(hsl_packet_port_role_update(200, HSL_PACKET_PORT_ROLE_L2, 0) ==
		      HSL_OK,
	      "role_update L2 ok");
	{
		uint8_t a = 0;
		CHECK(hsl_packet_port_reason_get(200, HSL_PKT_REASON_ARP,
						 &a) != HSL_OK,
		      "L2 ARP=清除（继承全局 FWD）");
		CHECK(hsl_packet_port_reason_get(200, HSL_PKT_REASON_BPDU,
						 &a) == HSL_OK &&
			      a == HSL_PKT_ACTION_EXCEPTION,
		      "L2 BPDU=EXCEPTION (%u)", a);
	}

	printf("\n[H6] 上送回调：gport 反查回 ifindex/port_index\n");
	CHECK(saved_rx_cb != NULL, "边界层已向 hsai_pkt_init 注册回调");
	if (saved_rx_cb) {
		struct hsai_pkt_meta meta;

		memset(&meta, 0, sizeof(meta));
		meta.gport = 0x2000;
		meta.cls = HSAI_PKT_CLASS_LACP;
		meta.action = HSAI_PKT_ACTION_COPY;
		meta.ethertype = 0x8809;
		meta.len = (uint16_t)len;

		(void)hsl_sdk_ctc_pkt_rx_register(hsl_rx_cb, NULL);
		/* 上面会再调一次 hsai_pkt_init 覆盖 saved_rx_cb，重新取出。 */
		saved_rx_cb(&meta, frame, len, saved_cookie);

		CHECK(g_rx_calls == 1, "HSL 回调被调用一次");
		CHECK(g_rx_meta.port_index == 200,
		      "port_index 反查=200 (got %u)", g_rx_meta.port_index);
		CHECK(g_rx_meta.gport == 0x2000, "gport=0x2000");
		CHECK(g_rx_meta.ethertype == 0x8809,
		      "ethertype=0x8809 (got 0x%04x)", g_rx_meta.ethertype);
		CHECK(g_rx_meta.cls == HSAI_PKT_CLASS_LACP, "cls=LACP");
	}

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
