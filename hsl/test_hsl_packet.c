// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet unit test.
 *
 * Builds the HSL packet object layer with the simulated HSAI boundary and
 * feeds manually constructed BPDU/LACP/EAPOL/LLDP/ARP frames through it.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "hsl_packet.h"
#include "hsl_packet_lldpd.h"

static int pass;
static int fail;

#define CHECK(cond, fmt, ...)                                                  \
	do {                                                                   \
		if (cond) {                                                    \
			pass++;                                                \
			printf("  PASS  " fmt "\n", ##__VA_ARGS__);            \
		} else {                                                       \
			fail++;                                                \
			printf("  FAIL  " fmt "\n", ##__VA_ARGS__);            \
		}                                                              \
	} while (0)

struct seen {
	unsigned int bpdu;
	unsigned int lacp;
	unsigned int eapol;
	unsigned int lldp;
	unsigned int arp;
	unsigned int other;
};

/* LLDP 直连通道测试状态（lldpd 侧接收 socket + 临时目录）。 */
static int test_lldpd_fd = -1;
static char *test_lldpd_dir;

static void rx_cb(const struct hsl_pkt_meta *meta, const uint8_t *data,
		  size_t len, void *cookie)
{
	struct seen *seen = cookie;

	(void)data;
	(void)len;
	switch (meta->cls) {
	case HSL_PKT_CLASS_BPDU:
		seen->bpdu++;
		break;
	case HSL_PKT_CLASS_LACP:
		seen->lacp++;
		break;
	case HSL_PKT_CLASS_EAPOL:
		seen->eapol++;
		break;
	case HSL_PKT_CLASS_LLDP:
		seen->lldp++;
		break;
	case HSL_PKT_CLASS_ARP:
		seen->arp++;
		break;
	default:
		seen->other++;
		break;
	}
}

static size_t build_bpdu(uint8_t *p)
{
	static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 0};
	static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

	memset(p, 0, 128);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x00;
	p[13] = 0x26;
	p[14] = 0x42;
	p[15] = 0x42;
	p[16] = 0x03;
	p[17] = 0x00;
	p[18] = 0x00;
	p[19] = 0x00;
	p[20] = 0x00;
	p[21] = 0x00;
	p[22] = 0x80;
	p[23] = 0x00;
	memcpy(p + 24, src, 6);
	p[34] = 0x80;
	p[35] = 0x00;
	memcpy(p + 36, src, 6);
	p[42] = 0x80;
	p[43] = 0x01;
	p[46] = 0x14;
	p[48] = 0x02;
	p[50] = 0x0f;
	return 52;
}

static size_t build_lacp(uint8_t *p)
{
	static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 2};
	static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};
	static const uint8_t partner[6] = {0x02, 0, 0, 0, 0, 2};

	memset(p, 0, 160);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x88;
	p[13] = 0x09;
	p[14] = 0x01;
	p[15] = 0x01;
	p[16] = 0x01;
	p[17] = 0x14;
	p[18] = 0x80;
	p[19] = 0x00;
	memcpy(p + 20, src, 6);
	p[26] = 0x00;
	p[27] = 0x01;
	p[28] = 0x80;
	p[29] = 0x00;
	p[30] = 0x00;
	p[31] = 0x01;
	p[32] = 0x3f;
	p[35] = 0x02;
	p[36] = 0x14;
	p[37] = 0x80;
	p[38] = 0x00;
	memcpy(p + 39, partner, 6);
	p[45] = 0x00;
	p[46] = 0x01;
	p[47] = 0x80;
	p[48] = 0x00;
	p[49] = 0x00;
	p[50] = 0x01;
	p[51] = 0x3f;
	p[54] = 0x03;
	p[55] = 0x10;
	return 124;
}

static size_t build_eapol(uint8_t *p)
{
	static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 3};
	static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

	memset(p, 0, 64);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x88;
	p[13] = 0x8e;
	p[14] = 0x02;
	p[15] = 0x01;
	return 18;
}

static size_t build_lldp(uint8_t *p)
{
	static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 0x0e};
	static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};
	size_t off = 14;

	memset(p, 0, 128);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x88;
	p[13] = 0xcc;
	p[off++] = 0x02;
	p[off++] = 0x07;
	p[off++] = 0x04;
	memcpy(p + off, src, 6);
	off += 6;
	p[off++] = 0x04;
	p[off++] = 0x04;
	p[off++] = 0x05;
	memcpy(p + off, "pkt", 3);
	off += 3;
	p[off++] = 0x06;
	p[off++] = 0x02;
	p[off++] = 0x00;
	p[off++] = 0x78;
	p[off++] = 0x00;
	p[off++] = 0x00;
	return off;
}

static size_t build_arp(uint8_t *p)
{
	static const uint8_t dst[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

	memset(p, 0, 64);
	memcpy(p, dst, 6);
	memcpy(p + 6, src, 6);
	p[12] = 0x08;
	p[13] = 0x06;
	p[14] = 0x00;
	p[15] = 0x01;
	p[16] = 0x08;
	p[17] = 0x00;
	p[18] = 0x06;
	p[19] = 0x04;
	p[20] = 0x00;
	p[21] = 0x01;
	memcpy(p + 22, src, 6);
	p[28] = 10;
	p[31] = 1;
	p[38] = 10;
	p[41] = 2;
	return 42;
}

/*
 * LLDP 直连通道测试辅助：在临时目录建 lldpd 侧接收 socket（lldpd-lldp.sock），
 * 通过 FRR_LACP_SOCK_DIR 让 HSL 的 hsl_packet_lldpd 把 LLDPDU 直送这里。
 * 返回 fd（-1 失败）；lldpd_path 输出 socket 路径。
 */
static int lldpd_test_sock(const char *dir, char *path, size_t pathlen)
{
	struct sockaddr_un addr;
	int fd;

	snprintf(path, pathlen, "%s/%s", dir,
		 HSL_PACKET_LLDP_LLDPD_SOCK_NAME);
	unlink(path);
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

/* 非阻塞读取 lldpd socket 一帧；返回 >0 时 buf 为 8 字节 hdr + 以太帧。 */
static ssize_t lldpd_test_recv(int fd, uint8_t *buf, size_t buflen)
{
	ssize_t n;

	do {
		n = recv(fd, buf, buflen, MSG_DONTWAIT);
	} while (n < 0 && errno == EINTR);
	return n;
}

int main(void)
{
	struct seen seen = {0};
	uint8_t frame[256];
	size_t len;
	struct hsl_packet_class_cfg cfg;
	const struct hsl_packet_stats *st;

	printf("HSL packet unit test\n");

	/*
	 * LLDP 直连 lldpd：用临时目录充当 /run/frr，建 lldpd 接收 socket，
	 * 验证 hsl_packet_rx 对 LLDP 帧直送 lldpd（不经过 consumer）。
	 */
	{
		char dir[] = "/tmp/hsl-pkt-lldp-XXXXXX";
		char lldpd_path[108];

		if (mkdtemp(dir)) {
			setenv("FRR_LACP_SOCK_DIR", dir, 1);
			test_lldpd_fd = lldpd_test_sock(dir, lldpd_path,
							sizeof(lldpd_path));
			test_lldpd_dir = strdup(dir);
		}
	}

	hsl_packet_init();
	CHECK(hsl_packet_port_add(1, 0x100, "p1") == HSL_OK,
	      "port add");

	CHECK(hsl_packet_consumer_register(HSL_PKT_CLASS_BPDU, rx_cb, &seen) ==
		      HSL_OK,
	      "register BPDU consumer");
	CHECK(hsl_packet_consumer_register(HSL_PKT_CLASS_LACP, rx_cb, &seen) ==
		      HSL_OK,
	      "register LACP consumer");
	CHECK(hsl_packet_consumer_register(HSL_PKT_CLASS_EAPOL, rx_cb, &seen) ==
		      HSL_OK,
	      "register EAPOL consumer");
	CHECK(hsl_packet_consumer_register(HSL_PKT_CLASS_LLDP, rx_cb, &seen) ==
		      HSL_OK,
	      "register LLDP consumer");
	CHECK(hsl_packet_consumer_register(HSL_PKT_CLASS_ARP, rx_cb, &seen) ==
		      HSL_OK,
	      "register ARP consumer");

	len = build_bpdu(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.bpdu == 1, "BPDU classified and dispatched");

	len = build_lacp(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.lacp == 0,
	      "LACP not dispatched in linux mode (kernel owns LACP)");

	len = build_eapol(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.eapol == 1, "EAPOL classified and dispatched");

	/*
	 * LLDP 直连 lldpd（不走 consumer）：hsl_packet_rx 把完整帧经 AF_UNIX
	 * 数据报直送 lldpd-lldp.sock（8 字节 wire_hdr + 以太帧）。
	 */
	len = build_lldp(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	{
		uint8_t wire[HSL_LLDP_WIRE_MAX];
		ssize_t wn = test_lldpd_fd >= 0
			     ? lldpd_test_recv(test_lldpd_fd, wire,
					       sizeof(wire))
			     : -1;
		struct hsl_packet_lldp_wire_hdr hdr;

		CHECK(wn > 0, "LLDP delivered to lldpd socket (n=%zd)", wn);
		if (wn >= (ssize_t)sizeof(hdr)) {
			memcpy(&hdr, wire, sizeof(hdr));
			CHECK(hdr.port_index == 1 && hdr.len == len &&
				      wn == (ssize_t)(sizeof(hdr) + len) &&
				      memcmp(wire + sizeof(hdr), frame, len) ==
					      0,
			      "LLDP wire hdr port=1 len=%zu frame 一致",
			      len);
		}
		CHECK(seen.lldp == 0, "LLDP 不走 consumer（直连 lldpd）");
	}
	CHECK(hsl_packet_lldp_stats_get()->rx_deliver_ok == 1,
	      "LLDP deliver stats rx_deliver_ok=1");

	len = build_arp(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.arp == 1, "ARP classified and dispatched");

	/* Disable LLDP and verify drop counter. */
	CHECK(hsl_packet_class_set(HSL_PKT_CLASS_LLDP, false,
				   HSL_PKT_ACTION_REDIRECT) == HSL_OK,
	      "disable LLDP class");
	{
		uint64_t drop0 = hsl_packet_stats_get()->drop_disabled;
		uint64_t ok0 = hsl_packet_lldp_stats_get()->rx_deliver_ok;
		uint8_t wire[HSL_LLDP_WIRE_MAX];

		len = build_lldp(frame);
		hsl_packet_rx(1, frame, len, 0, 0, 0);
		CHECK(hsl_packet_lldp_stats_get()->rx_deliver_ok == ok0 &&
			      (test_lldpd_fd < 0 ||
			       lldpd_test_recv(test_lldpd_fd, wire,
					       sizeof(wire)) <= 0),
		      "disabled LLDP not delivered to lldpd");
		CHECK(seen.lldp == 0, "disabled LLDP not dispatched to consumer");
		CHECK(hsl_packet_stats_get()->drop_disabled > drop0,
		      "disabled drop counted");
	}

	/* Per-port discard for EAPOL. */
	CHECK(hsl_packet_port_action_set(1, HSL_PKT_CLASS_EAPOL,
					 HSL_PKT_ACTION_DISCARD) == HSL_OK,
	      "set EAPOL discard on p1");
	len = build_eapol(frame);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.eapol == 1, "discarded EAPOL not dispatched");

	/* Restore and verify class get. */
	CHECK(hsl_packet_class_set(HSL_PKT_CLASS_LLDP, true,
				   HSL_PKT_ACTION_REDIRECT) == HSL_OK,
	      "enable LLDP class");
	CHECK(hsl_packet_class_get(HSL_PKT_CLASS_LLDP, &cfg) == HSL_OK &&
		      cfg.enabled,
	      "LLDP class get");

	/* Simulated HSAI RX path. */
	len = build_bpdu(frame);
	hsl_sdk_ctc_pkt_sim_rx(1, 0, frame, len);
	hsl_packet_rx(1, frame, len, 0, 0, 0);
	CHECK(seen.bpdu >= 2, "simulated HSAI RX path");

	st = hsl_packet_stats_get();
	printf("  stats: bpdu=%llu lacp=%llu eapol=%llu lldp=%llu arp=%llu drop_disabled=%llu\n",
	       (unsigned long long)st->rx_packets[HSL_PKT_CLASS_BPDU],
	       (unsigned long long)st->rx_packets[HSL_PKT_CLASS_LACP],
	       (unsigned long long)st->rx_packets[HSL_PKT_CLASS_EAPOL],
	       (unsigned long long)st->rx_packets[HSL_PKT_CLASS_LLDP],
	       (unsigned long long)st->rx_packets[HSL_PKT_CLASS_ARP],
	       (unsigned long long)st->drop_disabled);

	hsl_packet_fini();
	if (test_lldpd_fd >= 0)
		close(test_lldpd_fd);
	if (test_lldpd_dir) {
		char p[128];

		snprintf(p, sizeof(p), "%s/%s", test_lldpd_dir,
			 HSL_PACKET_LLDP_LLDPD_SOCK_NAME);
		unlink(p);
		rmdir(test_lldpd_dir);
		free(test_lldpd_dir);
		test_lldpd_dir = NULL;
	}
	printf("[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
