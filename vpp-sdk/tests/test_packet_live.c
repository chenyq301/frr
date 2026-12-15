// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_packet_live.c - packet 模块的 live 测试（需要 VPP + l2-punt 插件）
 *
 * 覆盖：
 *   L1  vpp_sdk_packet_supported()
 *   L2  vpp_sdk_packet_global_class_set()
 *   L3  vpp_sdk_packet_rx_start()（含独占）
 *   L4  收到上送报文（外部打流）
 *   L5  vpp_sdk_packet_tx() 模式 A（BYPASS）
 *   L6  参数校验
 *   C1  IP 路由 CPU nexthop 上送（FWD_CPU action=6 / IP_EXCEPTION action=7）
 *       需要 VPP 侧已通过 fib_cpu_tool 下发 10.40.1.1/32(nh=1) 与
 *       10.40.1.0/24(nh=2) CPU 路由，并由外部向 host-p1 发往 10.40.1.1 与
 *       10.40.1.99 的 IP 报文（见 run-fib-cpu-poc.sh）。
 *
 * 用法（容器内）：
 *   ./test_packet_live            跑全部
 *   ./test_packet_live neg        只跑参数校验
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vpp_sdk.h"

static int g_pass, g_fail;
static volatile int g_rx_count;
static volatile uint32_t g_rx_sw_if;
static volatile uint16_t g_rx_etype;
static volatile uint8_t g_rx_action;
static volatile uint32_t g_cpu_rx_count;
static volatile uint32_t g_fwd_cpu_count;
static volatile uint32_t g_ip_exc_count;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			g_pass++;                                            \
			printf("PASS " fmt "\n", ##__VA_ARGS__);       \
		} else {                                                     \
			g_fail++;                                            \
			printf("FAIL " fmt " (err=%s)\n", ##__VA_ARGS__, \
			       vpp_sdk_last_error());                        \
		}                                                            \
	} while (0)

/* 上送回调：只记录，不做重活（运行在 SDK 收包线程）。 */
static void on_pkt(const struct vpp_sdk_pkt_rx *rx, const uint8_t *frame,
		   void *arg)
{
	(void)arg;
	(void)frame;
	g_rx_count++;
	g_rx_sw_if = rx->sw_if_index;
	g_rx_action = rx->action;
	if (rx->action == VPP_SDK_PKT_FWD_CPU) {
		g_cpu_rx_count++;
		g_fwd_cpu_count++;
	} else if (rx->action == VPP_SDK_PKT_IP_EXCEPTION) {
		g_cpu_rx_count++;
		g_ip_exc_count++;
	}
	if (rx->len >= 14)
		g_rx_etype = ((uint16_t)frame[12] << 8) | frame[13];
}

/* 参数校验（不需要 VPP）。 */
static void test_neg(void)
{
	CHECK(vpp_sdk_packet_global_class_set(VPP_SDK_PKT_CLASS_MAX, true,
					      VPP_SDK_PKT_COPY) == -EINVAL,
	      "N1 非法 class 被拒绝");
	CHECK(vpp_sdk_packet_rx_start(NULL, NULL) == -EINVAL,
	      "N2 NULL 回调被拒绝");
	CHECK(vpp_sdk_packet_tx(1, VPP_SDK_PKT_TX_F_BYPASS, NULL, 60) ==
		      -EINVAL,
	      "N3 NULL 数据被拒绝");
	CHECK(vpp_sdk_packet_tx(1, 0, "x", 10) == -EINVAL,
	      "N4 帧太短被拒绝");
	CHECK(vpp_sdk_packet_port_action_set(0, VPP_SDK_PKT_LACP,
					     VPP_SDK_PKT_COPY) == -EINVAL,
	      "N5 sw_if_index=0 被拒绝");
}

int main(int argc, char **argv)
{
	const char *group = argc > 1 ? argv[1] : "all";
	int rv, i;
	uint8_t frame[64];

	printf("=== packet 模块 live 测试 (group=%s) ===\n", group);

	if (strcmp(group, "cpu") == 0) {
		/*
		 * C1：IP 路由 CPU nexthop 上送。依赖 VPP 侧 CPU 路由与外部发包：
		 *   等待 10 秒，收到 FWD_CPU(6)/IP_EXCEPTION(7) 各至少 1 个。
		 */
		rv = vpp_sdk_init(NULL);
		if (rv != VPP_SDK_OK) {
			printf("FAIL init: %s\n", vpp_sdk_last_error());
			return 1;
		}
		CHECK(vpp_sdk_packet_supported(), "C0 l2-punt 插件可用");
		g_rx_count = 0;
		g_cpu_rx_count = 0;
		g_fwd_cpu_count = 0;
		g_ip_exc_count = 0;
		rv = vpp_sdk_packet_rx_start(on_pkt, NULL);
		CHECK(rv == 0, "C1 启动收包 rc=%d", rv);
		if (rv == 0) {
			printf("--- 等待 CPU nexthop 上送报文 10 秒（请另行发 10.40.1.1 / 10.40.1.99）---\n");
			fflush(stdout);
			for (i = 0; i < 50 && g_cpu_rx_count < 2; i++)
				usleep(200000);
			CHECK(g_fwd_cpu_count >= 1,
			      "C1.1 收到 FWD_CPU(6) 报文（%u 个）",
			      g_fwd_cpu_count);
			CHECK(g_ip_exc_count >= 1,
			      "C1.2 收到 IP_EXCEPTION(7) 报文（%u 个）",
			      g_ip_exc_count);
			{
				/* 参数校验：FWD_CPU/IP_EXCEPTION 不可用于配置 */
				CHECK(vpp_sdk_packet_port_reason_set(
					      1, VPP_SDK_PKT_REASON_FWD_CPU,
					      VPP_SDK_PKT_FWD_CPU) == -EINVAL,
				      "C1.3 FWD_CPU 作为配置动作被拒绝");
				CHECK(vpp_sdk_packet_port_reason_set(
					      1,
					      VPP_SDK_PKT_REASON_IP_EXCEPTION,
					      VPP_SDK_PKT_IP_EXCEPTION) ==
					      -EINVAL,
				      "C1.4 IP_EXCEPTION 作为配置动作被拒绝");
				CHECK(vpp_sdk_packet_global_class_set(
					      VPP_SDK_PKT_OTHER, true,
					      VPP_SDK_PKT_FWD_CPU) == -EINVAL,
				      "C1.5 global_class_set 拒绝 FWD_CPU 动作");
				CHECK(vpp_sdk_packet_port_action_set(
					      1, VPP_SDK_PKT_OTHER,
					      VPP_SDK_PKT_IP_EXCEPTION) ==
					      -EINVAL,
				      "C1.6 port_action_set 拒绝 IP_EXCEPTION 动作");
			}
		}
		vpp_sdk_fini();
		printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass,
		       g_fail);
		return g_fail ? 1 : 0;
	}

	if (strcmp(group, "neg") == 0) {
		vpp_sdk_init(NULL);
		test_neg();
		vpp_sdk_fini();
		printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass,
		       g_fail);
		return g_fail ? 1 : 0;
	}

	rv = vpp_sdk_init(NULL);
	if (rv != VPP_SDK_OK) {
		printf("FAIL init: %s\n", vpp_sdk_last_error());
		return 1;
	}

	/* L1 */
	CHECK(vpp_sdk_packet_supported(), "L1 l2-punt 插件可用");

	/* L2 */
	rv = vpp_sdk_packet_global_class_set(VPP_SDK_PKT_LACP, true,
					     VPP_SDK_PKT_COPY);
	CHECK(rv == 0, "L2 配置 LACP=COPY rc=%d", rv);

	/* L3 */
	g_rx_count = 0;
	rv = vpp_sdk_packet_rx_start(on_pkt, NULL);
	CHECK(rv == 0, "L3 启动收包 rc=%d", rv);

	if (rv == 0) {
		/* 独占：再次 start 应返回 -EALREADY。 */
		CHECK(vpp_sdk_packet_rx_start(on_pkt, NULL) == -EALREADY,
		      "L3.1 重复 start 返回 -EALREADY");

		/* L4：等外部打流。 */
		printf("--- 等待上送报文 8 秒（请另开终端：perl sendlacp.pl host-p1）---\n");
		fflush(stdout);
		for (i = 0; i < 40 && g_rx_count == 0; i++)
			usleep(200000);

		CHECK(g_rx_count > 0, "L4 收到上送报文（%d 个）",
		      g_rx_count);
		if (g_rx_count > 0) {
			CHECK(g_rx_etype == 0x8809,
			      "L4.1 ethertype=0x8809 (0x%04x)", g_rx_etype);
			CHECK(g_rx_sw_if != 0, "L4.2 sw_if_index=%u",
			      g_rx_sw_if);
		}
	}

	/* L5：模式 A 发送（BYPASS）。用一个合法以太帧。 */
	memset(frame, 0, sizeof(frame));
	frame[0] = 0x01;
	frame[1] = 0x80;
	frame[2] = 0xc2;
	frame[5] = 0x02;	/* LACP 目的 MAC */
	frame[6] = 0x02;
	frame[11] = 0x01;	/* 源 MAC */
	frame[12] = 0x88;
	frame[13] = 0x09;	/* LACP ethertype */
	memset(frame + 14, 0x01, 46);
	rv = vpp_sdk_packet_tx(g_rx_sw_if ? g_rx_sw_if : 1,
			       VPP_SDK_PKT_TX_F_BYPASS, frame, 60);
	/* 发送成功或被 VPP 接受都算通过；仅在 startup.conf 缺 punt 时失败。 */
	CHECK(rv == 0 || rv == -ENOTSUP,
	      "L5 模式 A 发送 rc=%d（-ENOTSUP 表示未配 punt socket）",
	      rv);

	/* L6：参数校验（连接状态下行为一致）。 */
	test_neg();

	/*
	 * L7：per-port × reason 动作（vpp_sdk_packet_port_reason_set/del）。
	 *
	 * 用一个有效 sw_if_index（L1 时已确认插件可用；这里用 1 不行时退回
	 * 依赖 L4 收到的 sw_if_index，或直接跳过——插件 API 本身会校验）。
	 * 该组用例依赖新版 l2-punt 插件（l2_punt_itf_reason_set 消息）。
	 */
	if (vpp_sdk_packet_supported()) {
		uint32_t sw = g_rx_sw_if ? g_rx_sw_if : 1;

		CHECK(vpp_sdk_packet_port_reason_set(0, VPP_SDK_PKT_ARP,
						     VPP_SDK_PKT_EXCEPTION) ==
			      -EINVAL,
		      "L7.1 sw_if_index=0 被拒绝");
		CHECK(vpp_sdk_packet_port_reason_set(sw,
						     VPP_SDK_PKT_REASON_CUSTOM_MAX,
						     VPP_SDK_PKT_EXCEPTION) ==
			      -EINVAL,
		      "L7.2 reason 超范围被拒绝");
		CHECK(vpp_sdk_packet_port_reason_set(sw, VPP_SDK_PKT_ARP,
						     VPP_SDK_PKT_ACTION_MAX) ==
			      -EINVAL,
		      "L7.3 action 超范围被拒绝");
		rv = vpp_sdk_packet_port_reason_set(sw, VPP_SDK_PKT_ARP,
						    VPP_SDK_PKT_EXCEPTION);
		CHECK(rv == 0, "L7.4 per-port reason ARP=EXCEPTION rc=%d", rv);
		rv = vpp_sdk_packet_port_reason_set(
			sw, VPP_SDK_PKT_OTHER, VPP_SDK_PKT_FORWARD_TO_CPU);
		CHECK(rv == 0, "L7.5 per-port reason OTHER=FORWARD_TO_CPU rc=%d",
		      rv);
		rv = vpp_sdk_packet_port_reason_set(
			sw, VPP_SDK_PKT_REASON_CUSTOM_BASE,
			VPP_SDK_PKT_COPY);
		CHECK(rv == 0, "L7.6 per-port reason custom(65)=COPY rc=%d",
		      rv);
		rv = vpp_sdk_packet_port_reason_del(sw, VPP_SDK_PKT_ARP);
		CHECK(rv == 0, "L7.7 per-port reason ARP del rc=%d", rv);
		rv = vpp_sdk_packet_port_reason_set(
			sw, VPP_SDK_PKT_ARP, VPP_SDK_PKT_FWD);
		CHECK(rv == 0, "L7.8 per-port reason ARP=FWD(清除) rc=%d", rv);
		rv = vpp_sdk_packet_port_reason_del(
			sw, VPP_SDK_PKT_REASON_CUSTOM_BASE);
		CHECK(rv == 0, "L7.9 custom(65) del rc=%d", rv);
	}

	vpp_sdk_fini();
	printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
