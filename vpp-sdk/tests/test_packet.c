// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_packet.c - packet 模块的纯逻辑单元测试（不依赖 VPP）。
 *
 * 覆盖：
 *   - punt 报文解析（desc 8 字节 + 以太帧）
 *   - 以太帧目的 MAC / ethertype 解析（含 802.3 LLC）
 *   - 插件动作值映射
 *   - 边界与非法输入
 *
 * 用法：make test_packet && ./tests/test_packet
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_packet.h"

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

/* 构造一条 punt 报文：desc + 以太帧。 */
static size_t build_punt(uint8_t *buf, uint32_t sw_if_index, uint32_t action,
			 const uint8_t *frame, size_t flen)
{
	memcpy(buf, &sw_if_index, 4);
	memcpy(buf + 4, &action, 4);
	memcpy(buf + 8, frame, flen);
	return 8 + flen;
}

/* 构造一个 LACP 以太帧（14 字节头 + 填充）。 */
static size_t build_lacp(uint8_t *frame)
{
	static const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x02 };
	static const uint8_t src[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };

	memcpy(frame, dst, 6);
	memcpy(frame + 6, src, 6);
	frame[12] = 0x88;
	frame[13] = 0x09;
	memset(frame + 14, 0x01, 46);
	return 60;
}

/* 构造一个 802.3 BPDU 帧（长度字段 + LLC DSAP 0x42）。 */
static size_t build_bpdu(uint8_t *frame)
{
	static const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x00 };
	static const uint8_t src[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x03 };

	memcpy(frame, dst, 6);
	memcpy(frame + 6, src, 6);
	frame[12] = 0x00;	/* 长度字段 38 */
	frame[13] = 0x26;
	frame[14] = 0x42;	/* LLC DSAP = BPDU */
	frame[15] = 0x42;	/* SSAP */
	frame[16] = 0x03;	/* UI */
	memset(frame + 17, 0x02, 21);
	return 38;
}

/* U1：正常 punt 报文解析。 */
static void test_parse_punt(void)
{
	uint8_t frame[64], buf[128];
	size_t flen = build_lacp(frame);
	size_t n = build_punt(buf, 1, 2, frame, flen);
	struct vpp_sdk_pkt_rx rx;
	const uint8_t *f;
	size_t l;

	CHECK(vpp_pkt_parse(buf, n, &rx, &f, &l) == 0, "U1 解析成功");
	CHECK(rx.sw_if_index == 1, "U1.1 sw_if_index=1");
	CHECK(rx.action == 2, "U1.2 action=COPY(2)");
	CHECK(rx.len == flen, "U1.3 len=%u", (unsigned)rx.len);
	CHECK(l == flen, "U1.4 帧长一致");
	CHECK(f == buf + 8, "U1.5 帧指针 = buf+8");
	CHECK(memcmp(f, frame, flen) == 0, "U1.6 帧内容一致");
}

/* U2：长度不足应报错。 */
static void test_parse_short(void)
{
	uint8_t buf[8] = { 0 };
	struct vpp_sdk_pkt_rx rx;
	const uint8_t *f;
	size_t l;

	CHECK(vpp_pkt_parse(buf, 7, &rx, &f, &l) == -EINVAL,
	      "U2.1 7 字节应拒绝");
	CHECK(vpp_pkt_parse(buf, 8, &rx, &f, &l) == 0,
	      "U2.2 恰好 8 字节（空帧）可解析");
	CHECK(rx.len == 0, "U2.3 空帧 len=0");
	CHECK(vpp_pkt_parse(NULL, 16, &rx, &f, &l) == -EINVAL,
	      "U2.4 NULL 应拒绝");
	CHECK(vpp_pkt_parse(buf, 8, NULL, &f, &l) == -EINVAL,
	      "U2.5 NULL 输出应拒绝");
}

/* U3：LACP 以太帧解析。 */
static void test_parse_lacp(void)
{
	uint8_t frame[64];
	size_t flen = build_lacp(frame);
	uint8_t dst[6];
	uint16_t et;

	CHECK(vpp_pkt_parse_ethertype(frame, flen, dst, &et) == 0, "U3 解析");
	CHECK(et == 0x8809, "U3.1 ethertype=0x8809");
	CHECK(dst[0] == 0x01 && dst[5] == 0x02, "U3.2 目的 MAC 正确");
}

/* U4：802.3 BPDU 帧解析（LLC DSAP）。 */
static void test_parse_bpdu(void)
{
	uint8_t frame[64];
	size_t flen = build_bpdu(frame);
	uint8_t dst[6];
	uint16_t et;

	CHECK(vpp_pkt_parse_ethertype(frame, flen, dst, &et) == 0, "U4 解析");
	CHECK(et == 0x42, "U4.1 LLC DSAP=0x42（BPDU）");
	CHECK(dst[0] == 0x01 && dst[5] == 0x00, "U4.2 目的 MAC 正确");
}

/* U5：以太帧过短。 */
static void test_parse_short_frame(void)
{
	uint8_t frame[20] = { 0 };
	uint8_t dst[6];
	uint16_t et;

	CHECK(vpp_pkt_parse_ethertype(frame, 13, dst, &et) == -EINVAL,
	      "U5.1 13 字节应拒绝");

	/* 14 字节：必须是 EtherType 形式（>=0x600），否则会走 802.3 分支。 */
	frame[12] = 0x88;
	frame[13] = 0x09;
	CHECK(vpp_pkt_parse_ethertype(frame, 14, dst, &et) == 0,
	      "U5.2 14 字节 EtherType 帧可解析");
	CHECK(et == 0x8809, "U5.2b ethertype=0x8809");

	/* 802.3 帧但不足 15 字节（缺 LLC DSAP）。 */
	frame[12] = 0x00;
	frame[13] = 0x26;
	CHECK(vpp_pkt_parse_ethertype(frame, 14, dst, &et) == -EINVAL,
	      "U5.3 802.3 但缺 LLC 应拒绝");
}

/* U6：动作映射（与 VPP l2_punt.api 的 l2_punt_action 数值一致）。 */
static void test_action_map(void)
{
	CHECK(vpp_pkt_action_from_vpp(2) == VPP_SDK_PKT_COPY, "U6.1 2=COPY");
	CHECK(vpp_pkt_action_from_vpp(3) == VPP_SDK_PKT_REDIRECT,
	      "U6.2 3=REDIRECT");
	CHECK(vpp_pkt_action_from_vpp(4) == VPP_SDK_PKT_EXCEPTION,
	      "U6.3 4=EXCEPTION");
	CHECK(vpp_pkt_action_from_vpp(5) == VPP_SDK_PKT_FORWARD_TO_CPU,
	      "U6.4 5=FORWARD_TO_CPU");
	CHECK(vpp_pkt_action_from_vpp(6) == VPP_SDK_PKT_FWD_CPU,
	      "U6.5 6=FWD_CPU");
	CHECK(vpp_pkt_action_from_vpp(7) == VPP_SDK_PKT_IP_EXCEPTION,
	      "U6.6 7=IP_EXCEPTION");
	CHECK(vpp_pkt_action_from_vpp(0) == VPP_SDK_PKT_COPY,
	      "U6.7 0 兜底为 COPY");
	CHECK(vpp_pkt_action_from_vpp(99) == VPP_SDK_PKT_COPY,
	      "U6.8 未知值兜底为 COPY");
	CHECK(VPP_SDK_PKT_FWD_CPU == 6 && VPP_SDK_PKT_IP_EXCEPTION == 7,
	      "U6.9 FWD_CPU=6 / IP_EXCEPTION=7 与 VPP l2_punt_action 一致");
	CHECK(VPP_SDK_PKT_REASON_FWD_CPU == 7 &&
		      VPP_SDK_PKT_REASON_IP_EXCEPTION == 8,
	      "U6.10 pkt reason FWD_CPU=7 / IP_EXCEPTION=8");
}

/* U8：IP 路由 CPU nexthop 上送报文解析（action=6 FWD_CPU / 7 IP_EXCEPTION）。 */
static void test_parse_cpu_punt(void)
{
	uint8_t frame[64], buf[128];
	size_t flen = build_lacp(frame);
	size_t n;
	struct vpp_sdk_pkt_rx rx;
	const uint8_t *f;
	size_t l;

	n = build_punt(buf, 1, 6, frame, flen);
	CHECK(vpp_pkt_parse(buf, n, &rx, &f, &l) == 0, "U8.1 FWD_CPU 解析成功");
	CHECK(rx.action == VPP_SDK_PKT_FWD_CPU, "U8.2 action=FWD_CPU(6)");
	CHECK(rx.sw_if_index == 1 && l == flen, "U8.3 sw_if_index/len 正确");

	n = build_punt(buf, 2, 7, frame, flen);
	CHECK(vpp_pkt_parse(buf, n, &rx, &f, &l) == 0,
	      "U8.4 IP_EXCEPTION 解析成功");
	CHECK(rx.action == VPP_SDK_PKT_IP_EXCEPTION,
	      "U8.5 action=IP_EXCEPTION(7)");
	CHECK(rx.sw_if_index == 2 && l == flen, "U8.6 sw_if_index/len 正确");
}

/* U7：帧很短但 desc 完整（防御）。 */
static void test_parse_tiny_frame(void)
{
	uint8_t buf[10] = { 0 };
	struct vpp_sdk_pkt_rx rx;
	const uint8_t *f;
	size_t l;

	/* desc 8 字节 + 2 字节帧：应解析成功但帧太短。 */
	buf[0] = 5;
	CHECK(vpp_pkt_parse(buf, 10, &rx, &f, &l) == 0, "U7 可解析");
	CHECK(rx.sw_if_index == 5, "U7.1 sw_if_index=5");
	CHECK(l == 2, "U7.2 帧长=2");
	{
		uint8_t dst[6];
		uint16_t et;

		CHECK(vpp_pkt_parse_ethertype(f, l, dst, &et) == -EINVAL,
		      "U7.3 帧太短，ethertype 解析失败");
	}
}

int main(void)
{
	printf("=== packet 模块单元测试 ===\n");

	test_parse_punt();
	test_parse_short();
	test_parse_lacp();
	test_parse_bpdu();
	test_parse_short_frame();
	test_action_map();
	test_parse_cpu_punt();
	test_parse_tiny_frame();

	printf("\n=== 结果：%d PASS / %d FAIL ===\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
