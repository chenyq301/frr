// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet LACP kernel-bridge test.
 *
 * Verifies:
 *   - linux mode: LACP is not delivered to the ZAPI consumer, and is not
 *     injected into the kernel by HSL (the kernel/lacpd owns it);
 *   - asic mode: LACP is injected into the kernel callback and is not
 *     delivered to the ZAPI consumer;
 *   - other protocol classes still reach their consumers.
 */

#include "hsl_packet.h"

#include <stdio.h>
#include <string.h>

static int pass;
static int fail;
static int kernel_calls;
static size_t kernel_len;
static int lacp_consumer_calls;
static int bpdu_consumer_calls;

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

static int kernel_send(const void *data, size_t len)
{
	(void)data;
	kernel_calls++;
	kernel_len = len;
	return HSL_OK;
}

static void lacp_consumer(const struct hsl_pkt_meta *meta,
			  const uint8_t *data, size_t len, void *cookie)
{
	(void)meta;
	(void)data;
	(void)len;
	(void)cookie;
	lacp_consumer_calls++;
}

static void bpdu_consumer(const struct hsl_pkt_meta *meta,
			  const uint8_t *data, size_t len, void *cookie)
{
	(void)meta;
	(void)data;
	(void)len;
	(void)cookie;
	bpdu_consumer_calls++;
}

static void build_lacp(uint8_t frame[124])
{
	memset(frame, 0, 124);
	frame[0] = 0x01;
	frame[1] = 0x80;
	frame[2] = 0xc2;
	frame[3] = 0x00;
	frame[4] = 0x00;
	frame[5] = 0x02;
	frame[6] = 0x02;
	frame[7] = 0x11;
	frame[8] = 0x22;
	frame[9] = 0x33;
	frame[10] = 0x44;
	frame[11] = 0x55;
	frame[12] = 0x88;
	frame[13] = 0x09;
	frame[16] = 0x01; /* LACP subtype */
}

static void build_bpdu(uint8_t frame[64])
{
	memset(frame, 0, 64);
	frame[0] = 0x01;
	frame[1] = 0x80;
	frame[2] = 0xc2;
	frame[3] = 0x00;
	frame[4] = 0x00;
	frame[5] = 0x00;
	frame[6] = 0x02;
	frame[7] = 0x11;
	frame[8] = 0x22;
	frame[9] = 0x33;
	frame[10] = 0x44;
	frame[11] = 0x55;
	frame[12] = 0x00;
	frame[13] = 0x26; /* 802.3 length */
	frame[14] = 0x42;
	frame[15] = 0x43;
}

int main(void)
{
	uint8_t lacp[124];
	uint8_t bpdu[64];

	printf("HSL packet LACP kernel-bridge test\n");
	build_lacp(lacp);
	build_bpdu(bpdu);

	hsl_packet_init();
	hsl_packet_set_kernel_send_fn(kernel_send);
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_LACP,
					   lacp_consumer, NULL);
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_BPDU,
					   bpdu_consumer, NULL);

	printf("\n[1] linux mode: kernel owns LACP\n");
	hsl_packet_set_switch_mode(HSL_PACKET_MODE_LINUX);
	kernel_calls = 0;
	lacp_consumer_calls = 0;
	hsl_packet_rx(1, lacp, sizeof(lacp), 0, 0, 0);
	CHECK(kernel_calls == 0, "linux: no kernel injection");
	CHECK(lacp_consumer_calls == 0, "linux: no ZAPI consumer delivery");

	printf("\n[2] asic mode: LACP -> kernel callback\n");
	hsl_packet_set_switch_mode(HSL_PACKET_MODE_ASIC);
	kernel_calls = 0;
	kernel_len = 0;
	lacp_consumer_calls = 0;
	hsl_packet_rx(1, lacp, sizeof(lacp), 0, 0, 0);
	CHECK(kernel_calls == 1, "asic: kernel callback called");
	CHECK(kernel_len == sizeof(lacp), "asic: full frame length (%zu)",
	      kernel_len);
	CHECK(lacp_consumer_calls == 0, "asic: no ZAPI consumer delivery");

	printf("\n[3] non-LACP classes still use consumers\n");
	bpdu_consumer_calls = 0;
	hsl_packet_rx(1, bpdu, sizeof(bpdu), 0, 0, 0);
	CHECK(bpdu_consumer_calls == 1, "BPDU consumer still called");

	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_LACP,
					     lacp_consumer, NULL);
	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_BPDU,
					     bpdu_consumer, NULL);
	hsl_packet_set_kernel_send_fn(NULL);
	hsl_packet_fini();

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
