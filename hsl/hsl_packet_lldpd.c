// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_packet_lldpd.c - HSL 与 lldpd 的 LLDP 报文直连通道实现。
 *
 * 与 hsl_packet_lacpd.c 同构（见 hsl_packet_lldpd.h 说明）。要点：
 *   - 双向都是 AF_UNIX SOCK_DGRAM：不依赖 zebra 的 ZAPI packet broker，
 *     LLDPDU 在 HSL 与 lldpd 两个进程间直传；
 *   - HSL 侧 socket 非阻塞，由 zebra 主事件循环监听（event_add_read），
 *     读取后调用 hsl_packet_send() 经 HSAI/VPP 发出；
 *   - HSL 送 lldpd 侧用 sendto()（非阻塞），lldpd 侧 socket 不存在/队列满
 *     只计数并告警，不阻塞 VPP 收包线程。
 */
#include "hsl_packet_lldpd.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "hsl_packet.h"
#include "hsl_types.h"

/* HSL 侧接收 socket（收 lldpd 发来的 LLDPDU）。 */
static int lldp_tx_fd = -1;
static char lldp_tx_path[108];
/* HSL -> lldpd 的发送 socket（无连接）。 */
static int lldp_deliver_fd = -1;
static struct hsl_packet_lldp_stats lldp_stats;

const char *hsl_packet_lldp_sock_dir(void)
{
	const char *dir = getenv(HSL_PACKET_LLDP_SOCK_DIR_ENV);

	if (dir && dir[0])
		return dir;
	return HSL_PACKET_LLDP_SOCK_DIR_DEFAULT;
}

int hsl_packet_lldp_sock_path(const char *name, char *buf, size_t buflen)
{
	int n;

	if (!name || !name[0] || !buf || !buflen)
		return -1;
	n = snprintf(buf, buflen, "%s/%s", hsl_packet_lldp_sock_dir(), name);
	if (n < 0 || (size_t)n >= buflen)
		return -1;
	return 0;
}

/* 填充 sockaddr_un；路径过长返回 -1。 */
static int lldp_fill_addr(struct sockaddr_un *addr, const char *path)
{
	size_t len;

	if (!addr || !path)
		return -1;
	len = strlen(path);
	if (len == 0 || len >= sizeof(addr->sun_path))
		return -1;
	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	memcpy(addr->sun_path, path, len + 1);
	return 0;
}

static int lldp_set_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL, 0);

	if (flags < 0)
		return -1;
	return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void hsl_packet_lldpd_fini(void)
{
	if (lldp_tx_fd >= 0) {
		close(lldp_tx_fd);
		lldp_tx_fd = -1;
		if (lldp_tx_path[0])
			unlink(lldp_tx_path);
		lldp_tx_path[0] = '\0';
	}
	if (lldp_deliver_fd >= 0) {
		close(lldp_deliver_fd);
		lldp_deliver_fd = -1;
	}
}

int hsl_packet_lldpd_init(void)
{
	struct sockaddr_un addr;
	char path[108];
	int fd;

	if (hsl_packet_lldp_sock_path(HSL_PACKET_LLDP_HSL_SOCK_NAME, path,
				      sizeof(path)) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lldp: socket path too long (dir=%s)",
			hsl_packet_lldp_sock_dir());
		return HSL_ERR_INVAL;
	}

	/* 发送端（HSL -> lldpd）：无连接 socket，按需 sendto。 */
	if (lldp_deliver_fd < 0) {
		lldp_deliver_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lldp_deliver_fd >= 0)
			(void)lldp_set_nonblock(lldp_deliver_fd);
		else
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lldp: socket(deliver) failed: %s",
				strerror(errno));
	}

	/* 接收端（lldpd -> HSL）：绑定并监听。 */
	if (lldp_tx_fd >= 0)
		return HSL_OK;

	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lldp: socket(rx) failed: %s", strerror(errno));
		return HSL_ERR_SDK;
	}
	unlink(path);
	if (lldp_fill_addr(&addr, path) < 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lldp: bind %s failed: %s", path, strerror(errno));
		close(fd);
		return HSL_ERR_SDK;
	}
	if (lldp_set_nonblock(fd) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lldp: set nonblock %s failed: %s", path,
			strerror(errno));
		close(fd);
		unlink(path);
		return HSL_ERR_SDK;
	}
	lldp_tx_fd = fd;
	snprintf(lldp_tx_path, sizeof(lldp_tx_path), "%s", path);

	HSL_LOG(HSL_DBG_PKT | HSL_DBG_API,
		"lldp: HSL side socket ready path=%s (direct lldpd channel)",
		lldp_tx_path);
	return HSL_OK;
}

int hsl_packet_lldpd_tx_fd(void)
{
	return lldp_tx_fd;
}

/*
 * 读取 lldpd 发来的帧（AF_UNIX SOCK_DGRAM）并 hsl_packet_send 发出。
 *
 * 数据报格式：struct hsl_packet_lldp_wire_hdr + 以太帧。
 * 非法帧（长度不足/port_index=0/超长）丢弃并计数。
 */
int hsl_packet_lldpd_tx_recv(void)
{
	uint8_t buf[HSL_LLDP_WIRE_MAX];
	int count = 0;

	if (lldp_tx_fd < 0)
		return 0;

	for (;;) {
		ssize_t n;
		struct hsl_packet_lldp_wire_hdr hdr;
		const uint8_t *frame;
		size_t flen;
		int ret;

		n = recv(lldp_tx_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lldp: recv from lldpd failed: %s",
				strerror(errno));
			break;
		}
		count++;
		lldp_stats.tx_from_lldpd++;
		if ((size_t)n < sizeof(hdr)) {
			lldp_stats.tx_send_fail++;
			continue;
		}
		memcpy(&hdr, buf, sizeof(hdr));
		frame = buf + sizeof(hdr);
		flen = (size_t)n - sizeof(hdr);
		if (hdr.port_index == 0 || hdr.len != flen || flen < 14) {
			lldp_stats.tx_send_fail++;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lldp: bad TX datagram port=%u len=%u actual=%zu",
				hdr.port_index, hdr.len, flen);
			continue;
		}

		/*
		 * 发路径：hsl_packet_send -> hsai_pkt_tx(BYPASS) ->
		 * vpp_sdk_packet_tx -> PUNT_L2 直出成员口。
		 * 运行在 zebra 主事件循环线程，调用 hsai_pkt_tx 安全。
		 */
		ret = hsl_packet_send(hdr.port_index, 0, frame, flen);
		if (ret == HSL_OK) {
			lldp_stats.tx_send_ok++;
			HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
				"lldp: TX LLDPDU port=%u len=%zu via HSL/HSAI/VPP",
				hdr.port_index, flen);
		} else {
			lldp_stats.tx_send_fail++;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lldp: hsl_packet_send port=%u len=%zu failed: %d",
				hdr.port_index, flen, ret);
		}
	}
	return count;
}

int hsl_packet_lldp_deliver(uint32_t port_index, const uint8_t *data,
			    size_t len)
{
	struct sockaddr_un addr;
	struct hsl_packet_lldp_wire_hdr hdr;
	uint8_t buf[HSL_LLDP_WIRE_MAX];
	char path[108];
	ssize_t n;

	lldp_stats.rx_from_vpp++;
	if (!data || port_index == 0 || len < 14 ||
	    sizeof(hdr) + len > sizeof(buf)) {
		lldp_stats.rx_deliver_fail++;
		return HSL_ERR_INVAL;
	}
	if (hsl_packet_lldp_sock_path(HSL_PACKET_LLDP_LLDPD_SOCK_NAME, path,
				      sizeof(path)) < 0 ||
	    lldp_fill_addr(&addr, path) < 0) {
		lldp_stats.rx_deliver_fail++;
		return HSL_ERR_INVAL;
	}
	if (lldp_deliver_fd < 0) {
		lldp_deliver_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lldp_deliver_fd < 0) {
			lldp_stats.rx_deliver_fail++;
			return HSL_ERR_SDK;
		}
		(void)lldp_set_nonblock(lldp_deliver_fd);
	}

	hdr.port_index = port_index;
	hdr.len = (uint32_t)len;
	memcpy(buf, &hdr, sizeof(hdr));
	memcpy(buf + sizeof(hdr), data, len);

	n = sendto(lldp_deliver_fd, buf, sizeof(hdr) + len, MSG_DONTWAIT,
		   (struct sockaddr *)&addr, sizeof(addr));
	if (n != (ssize_t)(sizeof(hdr) + len)) {
		lldp_stats.rx_deliver_fail++;
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lldp: deliver to lldpd (%s) failed: %s", path,
			n < 0 ? strerror(errno) : "short write");
		return HSL_ERR_SDK;
	}
	lldp_stats.rx_deliver_ok++;
	return HSL_OK;
}

const struct hsl_packet_lldp_stats *hsl_packet_lldp_stats_get(void)
{
	return &lldp_stats;
}
