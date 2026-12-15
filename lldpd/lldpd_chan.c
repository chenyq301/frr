// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * lldpd_chan.c - LLDPDU 的 HSL 直连通道（lldpd 侧）。
 *
 * 与 lacpd 的 HSL 直连通道（lacpd_lacp_channel_*）同构：
 *   收（HSL -> lldpd）：
 *     lldpd 绑定 UNIX socket {sockdir}/lldpd-lldp.sock；
 *     hsl_packet_rx（zebra 进程）在策略判定后经 hsl_packet_lldp_deliver
 *     用 AF_UNIX SOCK_DGRAM 发来一帧（hsl_packet_lldp_wire_hdr + 以太帧），
 *     本进程 event 回调读后按 ifindex 找端口 -> lldpd_recv -> 邻居状态机。
 *   发（lldpd -> HSL）：
 *     interfaces_send_helper 组装以太帧后经 AF_UNIX SOCK_DGRAM 发往
 *     {sockdir}/hsl-lldp.sock（zebra 进程 hsl_packet_lldpd_tx_recv 读后
 *     hsl_packet_send -> hsai_pkt_tx -> vpp_sdk_packet_tx -> VPP）。
 *
 * 不再使用成员口 AF_PACKET socket。socket 目录默认 /run/frr，可用环境变量
 * FRR_LACP_SOCK_DIR 覆盖（与 LACP 通道共用目录）。
 * 线格式与 hsl/hsl_packet_lldpd.h 一致（常量定义在此重复一份）。
 */
#include <zebra.h>

#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "frrevent.h"
#include "if.h"
#include "memory.h"
#include "vrf.h"
#include "vty.h"

#include "lldpd.h"

#define LLDPD_CHAN_SOCK_DIR_DEFAULT "/run/frr"
#define LLDPD_CHAN_SOCK_DIR_ENV "FRR_LACP_SOCK_DIR"
#define LLDPD_CHAN_HSL_SOCK_NAME "hsl-lldp.sock"
#define LLDPD_CHAN_LLDPD_SOCK_NAME "lldpd-lldp.sock"
#define LLDPD_CHAN_WIRE_MAX (2048 + 16)

struct lldpd_chan_wire_hdr {
	uint32_t port_index;
	uint32_t len;
};

static int lldpd_chan_rx_fd = -1;
static struct event *lldpd_chan_rx_event;
static char lldpd_chan_rx_path[108];
static int lldpd_chan_tx_fd = -1;
static uint64_t lldpd_chan_rx_pdus;
static uint64_t lldpd_chan_tx_pdus;
static uint64_t lldpd_chan_rx_drop;
static uint64_t lldpd_chan_tx_drop;

static const char *lldpd_chan_sock_dir(void)
{
	const char *dir = getenv(LLDPD_CHAN_SOCK_DIR_ENV);

	if (dir && dir[0])
		return dir;
	return LLDPD_CHAN_SOCK_DIR_DEFAULT;
}

static int lldpd_chan_sock_path(const char *name, char *buf, size_t buflen)
{
	int n = snprintf(buf, buflen, "%s/%s", lldpd_chan_sock_dir(), name);

	if (n < 0 || (size_t)n >= buflen)
		return -1;
	return 0;
}

static int lldpd_chan_fill_addr(struct sockaddr_un *addr, const char *path)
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

static struct lldpd_hardware *lldpd_chan_hw_by_ifindex(uint32_t ifindex)
{
	struct lldpd_hardware *hw;

	if (!lldpd)
		return NULL;
	TAILQ_FOREACH (hw, &lldpd->g_hardware, h_entries)
		if (hw->h_ifindex == ifindex)
			return hw;
	return NULL;
}

static void lldpd_chan_rx_read(struct event *event);

void lldpd_chan_init(void)
{
	struct sockaddr_un addr;
	char path[108];
	int fd;

	if (lldpd_chan_rx_fd >= 0)
		return;
	if (lldpd_chan_sock_path(LLDPD_CHAN_LLDPD_SOCK_NAME, path,
				 sizeof(path)) < 0) {
		zlog_err("LLDP: channel socket path too long (dir=%s)",
			 lldpd_chan_sock_dir());
		return;
	}
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		zlog_err("LLDP: channel socket(AF_UNIX) failed: %s",
			 strerror(errno));
		return;
	}
	if (lldpd_privs.change)
		lldpd_privs.change(ZPRIVS_RAISE);
	unlink(path);
	if (lldpd_chan_fill_addr(&addr, path) < 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		if (lldpd_privs.change)
			lldpd_privs.change(ZPRIVS_LOWER);
		zlog_err("LLDP: channel bind %s failed: %s", path,
			 strerror(errno));
		close(fd);
		return;
	}
	if (lldpd_privs.change)
		lldpd_privs.change(ZPRIVS_LOWER);

	{
		int flags = fcntl(fd, F_GETFL, 0);

		if (flags >= 0)
			(void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}

	lldpd_chan_rx_fd = fd;
	snprintf(lldpd_chan_rx_path, sizeof(lldpd_chan_rx_path), "%s", path);
	event_add_read(lldpd_master, lldpd_chan_rx_read, NULL, fd,
		       &lldpd_chan_rx_event);
	zlog_info("LLDP: HSL LLDP direct channel ready path=%s (no AF_PACKET, no ZAPI broker)",
		  lldpd_chan_rx_path);
}

void lldpd_chan_fini(void)
{
	event_cancel(&lldpd_chan_rx_event);
	if (lldpd_chan_rx_fd >= 0) {
		close(lldpd_chan_rx_fd);
		lldpd_chan_rx_fd = -1;
	}
	if (lldpd_chan_rx_path[0]) {
		unlink(lldpd_chan_rx_path);
		lldpd_chan_rx_path[0] = '\0';
	}
	if (lldpd_chan_tx_fd >= 0) {
		close(lldpd_chan_tx_fd);
		lldpd_chan_tx_fd = -1;
	}
}

static void lldpd_chan_rx_read(struct event *event)
{
	uint8_t buf[LLDPD_CHAN_WIRE_MAX];
	struct lldpd_chan_wire_hdr hdr;
	const uint8_t *frame;
	size_t flen;

	lldpd_chan_rx_event = NULL;
	if (lldpd_chan_rx_fd < 0)
		return;

	for (;;) {
		ssize_t n;

		n = recv(lldpd_chan_rx_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			zlog_warn("LLDP: channel recv failed: %s",
				  strerror(errno));
			break;
		}
		if ((size_t)n < sizeof(hdr)) {
			lldpd_chan_rx_drop++;
			continue;
		}
		memcpy(&hdr, buf, sizeof(hdr));
		frame = buf + sizeof(hdr);
		flen = (size_t)n - sizeof(hdr);
		if (hdr.port_index == 0 || hdr.len != flen) {
			lldpd_chan_rx_drop++;
			zlog_debug("LLDP: malformed HSL frame port=%u len=%u actual=%zu",
				   hdr.port_index, hdr.len, flen);
			continue;
		}
		lldpd_chan_rx_pdus++;
		lldpd_chan_rx_frame(hdr.port_index, frame, flen);
	}

	if (lldpd_chan_rx_fd >= 0)
		event_add_read(lldpd_master, lldpd_chan_rx_read, NULL,
			       lldpd_chan_rx_fd, &lldpd_chan_rx_event);
}

/*
 * 接收一帧 LLDPDU（port_index = 成员口 Linux ifindex，frame = 完整以太帧）。
 */
void lldpd_chan_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len)
{
	struct lldpd_hardware *hw;

	if (!lldpd || !frame || len < 14)
		return;
	hw = lldpd_chan_hw_by_ifindex(ifindex);
	if (!hw) {
		if (lldpd_debug_packets)
			zlog_debug("LLDP: RX unknown ifindex=%u len=%zu",
				   ifindex, len);
		return;
	}
	if (lldpd_debug_packets)
		zlog_debug("LLDP: RX %s size=%zu", hw->h_ifname, len);
	lldpd_recv(lldpd, hw, (char *)frame, len);
}

/*
 * 发送一帧 LLDPDU（lldpd -> HSL）：经 AF_UNIX SOCK_DGRAM 发给 zebra 进程的
 * hsl-lldp.sock。返回 0 成功，-1 失败。
 */
int lldpd_chan_tx(uint32_t ifindex, const void *data, size_t len)
{
	struct sockaddr_un addr;
	struct lldpd_chan_wire_hdr hdr;
	uint8_t buf[LLDPD_CHAN_WIRE_MAX];
	char path[108];
	ssize_t ret;

	if (ifindex == 0 || !data || len < 14 ||
	    sizeof(hdr) + len > sizeof(buf)) {
		lldpd_chan_tx_drop++;
		return -1;
	}
	if (lldpd_chan_sock_path(LLDPD_CHAN_HSL_SOCK_NAME, path,
				 sizeof(path)) < 0 ||
	    lldpd_chan_fill_addr(&addr, path) < 0) {
		lldpd_chan_tx_drop++;
		return -1;
	}
	if (lldpd_chan_tx_fd < 0) {
		lldpd_chan_tx_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lldpd_chan_tx_fd < 0) {
			lldpd_chan_tx_drop++;
			zlog_warn("LLDP: channel socket(AF_UNIX tx) failed: %s",
				  strerror(errno));
			return -1;
		}
	}

	hdr.port_index = ifindex;
	hdr.len = (uint32_t)len;
	memcpy(buf, &hdr, sizeof(hdr));
	memcpy(buf + sizeof(hdr), data, len);

	ret = sendto(lldpd_chan_tx_fd, buf, sizeof(hdr) + len, MSG_DONTWAIT,
		     (struct sockaddr *)&addr, sizeof(addr));
	if (ret != (ssize_t)(sizeof(hdr) + len)) {
		lldpd_chan_tx_drop++;
		zlog_warn("LLDP: channel sendto(%s) failed: %s", path,
			  ret < 0 ? strerror(errno) : "short write");
		return -1;
	}
	lldpd_chan_tx_pdus++;
	if (lldpd_debug_packets)
		zlog_debug("LLDP: TX ifindex=%u len=%zu via HSL direct channel",
			   ifindex, len);
	return 0;
}

void lldpd_chan_show(struct vty *vty)
{
	vty_out(vty, "  channel: rx_pdus=%llu rx_drop=%llu tx_pdus=%llu tx_drop=%llu\n",
		(unsigned long long)lldpd_chan_rx_pdus,
		(unsigned long long)lldpd_chan_rx_drop,
		(unsigned long long)lldpd_chan_tx_pdus,
		(unsigned long long)lldpd_chan_tx_drop);
}
