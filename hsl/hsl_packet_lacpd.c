// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_packet_lacpd.c - HSL 与 lacpd 的 LACP 报文直连通道实现。
 *
 * 见 hsl_packet_lacpd.h 的协议说明。要点：
 *   - 双向都是 AF_UNIX SOCK_DGRAM：不依赖 zebra 的 ZAPI packet broker，
 *     LACPDU 在 HSL 与 lacpd 两个进程间直传；
 *   - HSL 侧 socket 非阻塞，由 zebra 主事件循环监听（event_add_read），
 *     读取后调用 hsl_packet_send() 经 HSAI/VPP 发出；
 *   - HSL 送 lacpd 侧用 sendto()（非阻塞），lacpd 侧 socket 不存在/队列满
 *     只计数并告警，不阻塞 VPP 收包线程。
 */
#include "hsl_packet_lacpd.h"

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

/* HSL 侧接收 socket（收 lacpd 发来的 LACPDU）。 */
static int lacp_tx_fd = -1;
static char lacp_tx_path[108];
/* HSL -> lacpd 的发送 socket（无连接）。 */
static int lacp_deliver_fd = -1;
static struct hsl_packet_lacp_stats lacp_stats;

const char *hsl_packet_lacp_sock_dir(void)
{
	const char *dir = getenv(HSL_PACKET_LACP_SOCK_DIR_ENV);

	if (dir && dir[0])
		return dir;
	return HSL_PACKET_LACP_SOCK_DIR_DEFAULT;
}

int hsl_packet_lacp_sock_path(const char *name, char *buf, size_t buflen)
{
	int n;

	if (!name || !name[0] || !buf || !buflen)
		return -1;
	n = snprintf(buf, buflen, "%s/%s", hsl_packet_lacp_sock_dir(), name);
	if (n < 0 || (size_t)n >= buflen)
		return -1;
	return 0;
}

/* 填充 sockaddr_un；路径过长返回 -1。 */
static int lacp_fill_addr(struct sockaddr_un *addr, const char *path)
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

static int lacp_set_nonblock(int fd)
{
	int flags = fcntl(fd, F_GETFL, 0);

	if (flags < 0)
		return -1;
	return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void hsl_packet_lacpd_fini(void)
{
	if (lacp_tx_fd >= 0) {
		close(lacp_tx_fd);
		lacp_tx_fd = -1;
		if (lacp_tx_path[0])
			unlink(lacp_tx_path);
		lacp_tx_path[0] = '\0';
	}
	if (lacp_deliver_fd >= 0) {
		close(lacp_deliver_fd);
		lacp_deliver_fd = -1;
	}
}

int hsl_packet_lacpd_init(void)
{
	struct sockaddr_un addr;
	char path[108];
	int fd;

	if (hsl_packet_lacp_sock_path(HSL_PACKET_LACP_HSL_SOCK_NAME, path,
				      sizeof(path)) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lacp: socket path too long (dir=%s)",
			hsl_packet_lacp_sock_dir());
		return HSL_ERR_INVAL;
	}

	/* 发送端（HSL -> lacpd）：无连接 socket，按需 sendto。 */
	if (lacp_deliver_fd < 0) {
		lacp_deliver_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lacp_deliver_fd >= 0)
			(void)lacp_set_nonblock(lacp_deliver_fd);
		else
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lacp: socket(deliver) failed: %s",
				strerror(errno));
	}

	/* 接收端（lacpd -> HSL）：绑定并监听。 */
	if (lacp_tx_fd >= 0)
		return HSL_OK;

	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lacp: socket(rx) failed: %s", strerror(errno));
		return HSL_ERR_SDK;
	}
	unlink(path);
	if (lacp_fill_addr(&addr, path) < 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lacp: bind %s failed: %s", path, strerror(errno));
		close(fd);
		return HSL_ERR_SDK;
	}
	if (lacp_set_nonblock(fd) < 0) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lacp: set nonblock %s failed: %s", path,
			strerror(errno));
		close(fd);
		unlink(path);
		return HSL_ERR_SDK;
	}
	lacp_tx_fd = fd;
	snprintf(lacp_tx_path, sizeof(lacp_tx_path), "%s", path);

	HSL_LOG(HSL_DBG_PKT | HSL_DBG_API,
		"lacp: HSL side socket ready path=%s (direct lacpd channel)",
		lacp_tx_path);
	return HSL_OK;
}

int hsl_packet_lacpd_tx_fd(void)
{
	return lacp_tx_fd;
}

/*
 * 读取 lacpd 发来的帧（AF_UNIX SOCK_DGRAM）并 hsl_packet_send 发出。
 *
 * 数据报格式：struct hsl_packet_lacp_wire_hdr + 以太帧。
 * 非法帧（长度不足/port_index=0/超长）丢弃并计数。
 */
int hsl_packet_lacpd_tx_recv(void)
{
	uint8_t buf[HSL_LACP_WIRE_MAX];
	int count = 0;

	if (lacp_tx_fd < 0)
		return 0;

	for (;;) {
		ssize_t n;
		struct hsl_packet_lacp_wire_hdr hdr;
		const uint8_t *frame;
		size_t flen;
		int ret;

		n = recv(lacp_tx_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lacp: recv from lacpd failed: %s",
				strerror(errno));
			break;
		}
		count++;
		lacp_stats.tx_from_lacpd++;
		if ((size_t)n < sizeof(hdr)) {
			lacp_stats.tx_send_fail++;
			continue;
		}
		memcpy(&hdr, buf, sizeof(hdr));
		frame = buf + sizeof(hdr);
		flen = (size_t)n - sizeof(hdr);
		/* 头部 len 与实际帧长不一致或 prot 为 0：记失败丢弃。 */
		if (hdr.port_index == 0 || hdr.len != flen || flen < 14) {
			lacp_stats.tx_send_fail++;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lacp: bad TX datagram port=%u len=%u actual=%zu",
				hdr.port_index, hdr.len, flen);
			continue;
		}

		/*
		 * 发路径：hsl_packet_send -> hsai_pkt_tx(BYPASS) ->
		 * vpp_sdk_packet_tx -> PUNT_L2 直出成员口。
		 * 注意：运行在 zebra 主事件循环线程（非 vpp-sdk 收包线程），
		 * 调用 hsai_pkt_tx 是安全的。
		 */
		ret = hsl_packet_send(hdr.port_index, 0, frame, flen);
		if (ret == HSL_OK) {
			lacp_stats.tx_send_ok++;
			HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
				"lacp: TX %s port=%u len=%zu via HSL/HSAI/VPP",
				"LACPDU", hdr.port_index, flen);
		} else {
			lacp_stats.tx_send_fail++;
			HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
				"lacp: hsl_packet_send port=%u len=%zu failed: %d",
				hdr.port_index, flen, ret);
		}
	}
	return count;
}

int hsl_packet_lacp_deliver(uint32_t port_index, const uint8_t *data,
			    size_t len)
{
	struct sockaddr_un addr;
	struct hsl_packet_lacp_wire_hdr hdr;
	uint8_t buf[HSL_LACP_WIRE_MAX];
	char path[108];
	ssize_t n;

	lacp_stats.rx_from_vpp++;
	if (!data || port_index == 0 || len < 14 ||
	    sizeof(hdr) + len > sizeof(buf)) {
		lacp_stats.rx_deliver_fail++;
		return HSL_ERR_INVAL;
	}
	if (hsl_packet_lacp_sock_path(HSL_PACKET_LACP_LACPD_SOCK_NAME, path,
				      sizeof(path)) < 0 ||
	    lacp_fill_addr(&addr, path) < 0) {
		lacp_stats.rx_deliver_fail++;
		return HSL_ERR_INVAL;
	}
	if (lacp_deliver_fd < 0) {
		lacp_deliver_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lacp_deliver_fd < 0) {
			lacp_stats.rx_deliver_fail++;
			return HSL_ERR_SDK;
		}
		(void)lacp_set_nonblock(lacp_deliver_fd);
	}

	hdr.port_index = port_index;
	hdr.len = (uint32_t)len;
	memcpy(buf, &hdr, sizeof(hdr));
	memcpy(buf + sizeof(hdr), data, len);

	n = sendto(lacp_deliver_fd, buf, sizeof(hdr) + len, MSG_DONTWAIT,
		   (struct sockaddr *)&addr, sizeof(addr));
	if (n != (ssize_t)(sizeof(hdr) + len)) {
		lacp_stats.rx_deliver_fail++;
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"lacp: deliver to lacpd (%s) failed: %s", path,
			n < 0 ? strerror(errno) : "short write");
		return HSL_ERR_SDK;
	}
	lacp_stats.rx_deliver_ok++;
	return HSL_OK;
}

const struct hsl_packet_lacp_stats *hsl_packet_lacp_stats_get(void)
{
	return &lacp_stats;
}
