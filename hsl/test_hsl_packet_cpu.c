// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_hsl_packet_cpu.c - HSL packet 对象层：IP 路由 CPU nexthop 上送分流测试
 *
 * 覆盖：
 *   - hsl_packet_rx_action(FWD_CPU)      -> 报文交内核（hsl_packet_send 发回入口）
 *   - hsl_packet_rx_action(IP_EXCEPTION) -> 调 IP_EXCEPTION 回调（zebra_arp 发 ARP）
 *   - 普通 action（COPY）/未指定          -> 仍走端口/class 策略 + consumer
 *   - hsl_packet_action_str / meta.action 取值
 *
 * 编译（host 单元测试）：
 *   gcc -std=gnu99 -Wall -O0 -g -I. -I.. \
 *       hsl_types.c hsl_if.c hsl_route.c hsl_sdk_ctc.c hsl_packet.c \
 *       hsl_packet_lacpd.c hsl_packet_lldpd.c hsl_laguard.c \
 *       hsl_packet_linux.c hsl_lag.c hsl_port_map.c \
 *       test_hsai_stub.c test_hsl_packet_cpu.c
 */
#include "hsl_packet.h"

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

static int tx_calls;
static uint32_t tx_port;
static uint16_t tx_vlan;
static uint8_t tx_buf[128];
static size_t tx_len;

static int fake_tx(uint32_t port_index, uint16_t vlan, const void *data,
		   size_t len)
{
	tx_calls++;
	tx_port = port_index;
	tx_vlan = vlan;
	tx_len = len;
	if (len > sizeof(tx_buf))
		len = sizeof(tx_buf);
	memcpy(tx_buf, data, len);
	return HSL_OK;
}

static int ip_exc_calls;
static uint32_t ip_exc_port;
static uint16_t ip_exc_vlan;
static uint8_t ip_exc_buf[128];
static size_t ip_exc_len;

static void fake_ip_exception(uint32_t port_index, uint16_t vlan,
			      const uint8_t *frame, size_t len, void *cookie)
{
	(void)cookie;
	ip_exc_calls++;
	ip_exc_port = port_index;
	ip_exc_vlan = vlan;
	ip_exc_len = len;
	if (len > sizeof(ip_exc_buf))
		len = sizeof(ip_exc_buf);
	memcpy(ip_exc_buf, frame, len);
}

static int other_consumer_calls;
static uint8_t other_consumer_action;

static void other_consumer(const struct hsl_pkt_meta *meta,
			   const uint8_t *data, size_t len, void *cookie)
{
	(void)data;
	(void)len;
	(void)cookie;
	other_consumer_calls++;
	other_consumer_action = meta->action;
}

static size_t build_ipv4(uint8_t frame[64], uint8_t last_src, uint8_t last_dst)
{
	memset(frame, 0, 64);
	memset(frame, 0xff, 6);
	frame[6] = 0x02;
	frame[11] = 0x01;
	frame[12] = 0x08;
	frame[13] = 0x00;
	frame[14] = 0x45; /* IPv4 */
	frame[14 + 12] = 10; frame[14 + 15] = last_src;
	frame[14 + 16] = 10; frame[14 + 19] = last_dst;
	return 60;
}

int main(void)
{
	uint8_t frame[64];
	size_t flen;

	printf("HSL packet CPU nexthop 分流测试\n");
	hsl_packet_init();
	hsl_packet_set_tx_fn(fake_tx);
	hsl_packet_set_ip_exception_cb(fake_ip_exception, NULL);
	hsl_packet_set_switch_mode(HSL_PACKET_MODE_ASIC);
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_OTHER,
					   other_consumer, NULL);
	/* 由 hsl_if_map_add 注册端口 1 并下发端口角色/规则 */
	hsl_if_init();
	CHECK(hsl_if_map_add(HSL_IF_TYPE_PORT, 1, 1, 0, 0, "test-port") == HSL_OK,
	      "map port 1");

	flen = build_ipv4(frame, 2, 1);

	printf("\n[1] FWD_CPU：报文交内核（hsl_packet_send 回入口）\n");
	tx_calls = 0;
	ip_exc_calls = 0;
	other_consumer_calls = 0;
	hsl_packet_rx_action(1, frame, flen, 0, 0, HSL_PKT_REASON_FWD_CPU,
			     HSL_PKT_ACTION_FWD_CPU);
	CHECK(tx_calls == 1, "FWD_CPU 调用 hsl_packet_send 一次 (%d)", tx_calls);
	CHECK(tx_port == 1 && tx_vlan == 0, "发回入口 port=1 vlan=0");
	CHECK(tx_len == flen && memcmp(tx_buf, frame, flen) == 0,
	      "帧内容一致 (%zu)", tx_len);
	CHECK(ip_exc_calls == 0, "FWD_CPU 不触发 IP_EXCEPTION 回调");
	CHECK(other_consumer_calls == 0, "FWD_CPU 不走 consumer");

	printf("\n[2] IP_EXCEPTION：触发 zebra_arp ARP request 回调\n");
	tx_calls = 0;
	ip_exc_calls = 0;
	other_consumer_calls = 0;
	hsl_packet_rx_action(1, frame, flen, 0, 0,
			     HSL_PKT_REASON_IP_EXCEPTION,
			     HSL_PKT_ACTION_IP_EXCEPTION);
	CHECK(ip_exc_calls == 1, "IP_EXCEPTION 回调一次 (%d)", ip_exc_calls);
	CHECK(ip_exc_port == 1 && ip_exc_vlan == 0, "回调 port=1 vlan=0");
	CHECK(ip_exc_len == flen && memcmp(ip_exc_buf, frame, flen) == 0,
	      "回调帧内容一致");
	CHECK(tx_calls == 0, "IP_EXCEPTION 不直接发帧");
	CHECK(other_consumer_calls == 0, "IP_EXCEPTION 不走 consumer");

	printf("\n[3] 普通 COPY / 未指定动作仍走 consumer（meta.action 携带）\n");
	tx_calls = 0;
	ip_exc_calls = 0;
	other_consumer_calls = 0;
	/* OTHER class 默认 disabled，先使能并设置端口 class 动作为 COPY */
	(void)hsl_packet_class_set(HSL_PKT_CLASS_OTHER, true,
				   HSL_PKT_ACTION_COPY);
	(void)hsl_packet_port_action_set(1, HSL_PKT_CLASS_OTHER,
					 HSL_PKT_ACTION_COPY);
	hsl_packet_rx_action(1, frame, flen, 0, 0, HSL_PKT_REASON_OTHER,
			     HSL_PKT_ACTION_COPY);
	CHECK(other_consumer_calls == 1, "COPY 走 consumer (%d)",
	      other_consumer_calls);
	CHECK(other_consumer_action == HSL_PKT_ACTION_COPY,
	      "meta.action=COPY(2) got=%u", other_consumer_action);
	CHECK(tx_calls == 0 && ip_exc_calls == 0,
	      "COPY 不触发内核/IP_EXCEPTION 分支");

	other_consumer_calls = 0;
	/* 旧接口 hsl_packet_rx 等价于 action=UNSPECIFIED，仍走 consumer */
	hsl_packet_rx(1, frame, flen, 0, 0, HSL_PKT_REASON_OTHER);
	CHECK(other_consumer_calls == 1,
	      "hsl_packet_rx 旧接口仍走 consumer (%d)",
	      other_consumer_calls);
	CHECK(other_consumer_action == HSL_PKT_ACTION_UNSPECIFIED,
	      "旧接口 meta.action=UNSPECIFIED(0xFF) got=%u",
	      other_consumer_action);

	printf("\n[4] 动作字符串/数值\n");
	CHECK(HSL_PKT_ACTION_FWD_CPU == 6, "FWD_CPU=6");
	CHECK(HSL_PKT_ACTION_IP_EXCEPTION == 7, "IP_EXCEPTION=7");
	CHECK(strcmp(hsl_packet_action_str(HSL_PKT_ACTION_FWD_CPU), "fwd-cpu") == 0,
	      "action_str FWD_CPU");
	CHECK(strcmp(hsl_packet_action_str(HSL_PKT_ACTION_IP_EXCEPTION),
		     "ip-exception") == 0,
	      "action_str IP_EXCEPTION");

	/* 无回调时 IP_EXCEPTION 不崩溃 */
	hsl_packet_set_ip_exception_cb(NULL, NULL);
	hsl_packet_rx_action(1, frame, flen, 0, 0, 0,
			     HSL_PKT_ACTION_IP_EXCEPTION);
	CHECK(1, "IP_EXCEPTION 无回调时安全返回");

	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_OTHER,
					     other_consumer, NULL);
	hsl_packet_set_tx_fn(NULL);
	hsl_if_map_del(1);
	hsl_packet_fini();

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
