// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet Linux AF_PACKET backend.
 */

#include "hsl_packet_linux.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "hsl_packet.h"

#ifndef PACKET_IGNORE_OUTGOING
#define PACKET_IGNORE_OUTGOING 23
#endif

static int pkt_fd = -1;
static int kernel_fd = -1;
static int kernel_ifindex = -1;
static char kernel_ifname[IFNAMSIZ] = "pkt-kernel";
static uint32_t kernel_tx_ifindex;

static int pkt_kernel_tap_open(void)
{
	struct ifreq ifr;
	int fd;

	fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: open /dev/net/tun failed: %s",
			strerror(errno));
		return -1;
	}

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", kernel_ifname);
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: TUNSETIFF(%s) failed: %s",
			kernel_ifname, strerror(errno));
		close(fd);
		return -1;
	}
	snprintf(kernel_ifname, sizeof(kernel_ifname), "%s", ifr.ifr_name);

	/* Bring the TAP up so the kernel stack accepts injected frames. */
	{
		int s = socket(AF_INET, SOCK_DGRAM, 0);

		if (s >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s",
				 kernel_ifname);
			if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
				ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
				(void)ioctl(s, SIOCSIFFLAGS, &ifr);
			}
			close(s);
		}
	}

	return fd;
}

const char *hsl_packet_linux_kernel_ifname(void)
{
	return kernel_ifname;
}

int hsl_packet_linux_inject_kernel(const void *data, size_t len)
{
	ssize_t n;

	if (kernel_fd < 0)
		return HSL_ERR_NOTSUP;
	if (!data || !len)
		return HSL_ERR_INVAL;

	n = write(kernel_fd, data, len);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			return HSL_ERR_BUSY;
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: kernel inject failed: %s",
			strerror(errno));
		return HSL_ERR_SDK;
	}
	return HSL_OK;
}

int hsl_packet_linux_fd(void)
{
	return pkt_fd;
}

int hsl_packet_linux_kernel_fd(void)
{
	return kernel_fd;
}

void hsl_packet_linux_set_kernel_tx_ifindex(uint32_t ifindex)
{
	kernel_tx_ifindex = ifindex;
}

/*
 * Kernel -> AF_PACKET TX path.
 *
 * When the Linux bond sends a LACPDU on the kernel TAP, the frame is read
 * here and sent out through the HSL AF_PACKET socket on the configured member
 * port.  The caller (zebra packet broker) registers an event for
 * hsl_packet_linux_kernel_fd() and calls this function when it is readable.
 *
 * 重要（D001 修复）：
 *   - 本函数**必须**把 TAP fd 读空再返回，否则 epoll 会持续报告可读，
 *     zebra 主循环将 100% CPU 空转；
 *   - 当 kernel_tx_ifindex == 0（没有 LACP 成员）时，仍然要读取并丢弃
 *     这些帧，只跳过转发，不能提前 return。
 */
void hsl_packet_linux_kernel_read(void)
{
	uint8_t buf[HSL_PACKET_MAX_FRAME];
	bool forward = (kernel_fd >= 0 && kernel_tx_ifindex != 0);

	if (kernel_fd < 0)
		return;

	for (;;) {
		ssize_t n = read(kernel_fd, buf, sizeof(buf));

		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
				"packet linux: kernel read failed: %s",
				strerror(errno));
			break;
		}
		if (!n)
			break;
		/* 没有可选成员时只排空、不转发。 */
		if (!forward)
			continue;
		if (n < 14)
			continue;
		(void)hsl_packet_linux_send(kernel_tx_ifindex, 0, buf,
					    (size_t)n);
	}
}

int hsl_packet_linux_init(void)
{
	struct sockaddr_ll sll;
	int one = 1;

	if (pkt_fd >= 0)
		return HSL_OK;

	pkt_fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
			htons(ETH_P_ALL));
	if (pkt_fd < 0) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: socket(AF_PACKET) failed: %s",
			strerror(errno));
		return HSL_ERR_SDK;
	}

	(void)setsockopt(pkt_fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one,
			 sizeof(one));

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = 0;
	if (bind(pkt_fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: bind(AF_PACKET) failed: %s",
			strerror(errno));
		close(pkt_fd);
		pkt_fd = -1;
		return HSL_ERR_SDK;
	}

	kernel_fd = pkt_kernel_tap_open();
	if (kernel_fd >= 0) {
		kernel_ifindex = (int)if_nametoindex(kernel_ifname);
		HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
			"packet linux: kernel TAP %s fd=%d ifindex=%d ready",
			kernel_ifname, kernel_fd, kernel_ifindex);
	}

	hsl_packet_set_tx_fn(hsl_packet_linux_send);
	hsl_packet_set_kernel_send_fn(hsl_packet_linux_inject_kernel);
	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet linux: AF_PACKET fd=%d ready", pkt_fd);
	return HSL_OK;
}

void hsl_packet_linux_fini(void)
{
	if (pkt_fd >= 0) {
		close(pkt_fd);
		pkt_fd = -1;
	}
	if (kernel_fd >= 0) {
		close(kernel_fd);
		kernel_fd = -1;
	}
	hsl_packet_set_tx_fn(NULL);
	hsl_packet_set_kernel_send_fn(NULL);
	kernel_tx_ifindex = 0;
}

void hsl_packet_linux_read(void)
{
	uint8_t buf[HSL_PACKET_MAX_FRAME];

	if (pkt_fd < 0)
		return;

	for (;;) {
		struct sockaddr_ll from;
		socklen_t fromlen = sizeof(from);
		ssize_t n;

		n = recvfrom(pkt_fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &fromlen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
				"packet linux: recvfrom failed: %s",
				strerror(errno));
			break;
		}

		if (n < 14)
			continue;
		if (from.sll_pkttype == PACKET_OUTGOING)
			continue;
		if (kernel_ifindex >= 0 &&
		    from.sll_ifindex == kernel_ifindex)
			continue;

		hsl_packet_rx(from.sll_ifindex, buf, (size_t)n, 0, 0, 0);
	}
}

int hsl_packet_linux_send(uint32_t ifindex, uint16_t vlan, const void *data,
			  size_t len)
{
	struct sockaddr_ll sll;
	const uint8_t *frame = data;

	(void)vlan;

	if (pkt_fd < 0)
		return HSL_ERR_NOTSUP;
	if (!data || len < 14)
		return HSL_ERR_INVAL;

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_ifindex = (int)ifindex;
	sll.sll_halen = ETH_ALEN;
	memcpy(sll.sll_addr, frame, ETH_ALEN);
	sll.sll_protocol = htons((uint16_t)((frame[12] << 8) | frame[13]));

	if (sendto(pkt_fd, data, len, 0, (struct sockaddr *)&sll,
		   sizeof(sll)) < 0) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
			"packet linux: sendto ifindex=%u failed: %s", ifindex,
			strerror(errno));
		return HSL_ERR_SDK;
	}

	return HSL_OK;
}
