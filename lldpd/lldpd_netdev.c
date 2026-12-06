// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LLDP raw socket / netdev glue.
 */

#include <zebra.h>

#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "frrevent.h"
#include "if.h"
#include "vrf.h"
#include "log.h"
#include "privs.h"

#include "lldpd.h"

#ifndef ETH_P_LLDP
#define ETH_P_LLDP 0x88cc
#endif

static const uint8_t lldp_multicast[ETHER_ADDR_LEN] = {
	0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e,
};

bool lldpd_broker_active;

static void lldpd_netdev_read(struct event *event)
{
	struct lldpd_hardware *hw = EVENT_ARG(event);
	uint8_t buf[2048];
	struct sockaddr_ll sll;
	socklen_t slen = sizeof(sll);
	ssize_t n;

	if (!hw || hw->fd < 0)
		return;

	n = recvfrom(hw->fd, buf, sizeof(buf), 0, (struct sockaddr *)&sll,
		     &slen);
	if (n > 0 && !lldpd_broker_active &&
	    sll.sll_pkttype != PACKET_OUTGOING &&
	    !(sll.sll_halen == ETHER_ADDR_LEN &&
	      !memcmp(sll.sll_addr, hw->h_lladdr, ETHER_ADDR_LEN))) {
		if (lldpd_debug_packets)
			zlog_debug("LLDP: RX %s size=%zd", hw->h_ifname, n);
		lldpd_recv(lldpd, hw, (char *)buf, (size_t)n);
	} else if (n > 0) {
		hw->h_rx_discarded_cnt++;
	}

	if (hw->fd >= 0)
		event_add_read(lldpd_master, lldpd_netdev_read, hw, hw->fd,
			       &hw->rx_event);
}

int lldpd_netdev_open(struct lldpd_hardware *hw)
{
	struct sockaddr_ll sll = {};
	struct packet_mreq mr = {};
	int fd;

	if (!hw)
		return 0;
	if (hw->fd >= 0) {
		if (!hw->rx_event_valid) {
			event_add_read(lldpd_master, lldpd_netdev_read, hw,
				       hw->fd, &hw->rx_event);
			hw->rx_event_valid = 1;
		}
		return 0;
	}

	if (lldpd_privs.change)
		lldpd_privs.change(ZPRIVS_RAISE);
	fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_LLDP));
	if (fd < 0) {
		zlog_warn("LLDP: socket on %s failed: %s", hw->h_ifname,
			  strerror(errno));
		if (lldpd_privs.change)
			lldpd_privs.change(ZPRIVS_LOWER);
		return -1;
	}

	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_LLDP);
	sll.sll_ifindex = hw->h_ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		zlog_warn("LLDP: bind %s failed: %s", hw->h_ifname,
			  strerror(errno));
		close(fd);
		if (lldpd_privs.change)
			lldpd_privs.change(ZPRIVS_LOWER);
		return -1;
	}

	mr.mr_ifindex = hw->h_ifindex;
	mr.mr_type = PACKET_MR_MULTICAST;
	mr.mr_alen = ETHER_ADDR_LEN;
	memcpy(mr.mr_address, lldp_multicast, ETHER_ADDR_LEN);
	if (setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr,
		       sizeof(mr)) < 0)
		zlog_warn("LLDP: multicast membership on %s failed: %s",
			  hw->h_ifname, strerror(errno));
	if (lldpd_privs.change)
		lldpd_privs.change(ZPRIVS_LOWER);

	hw->fd = fd;
	event_add_read(lldpd_master, lldpd_netdev_read, hw, fd,
		       &hw->rx_event);
	hw->rx_event_valid = 1;
	return 0;
}

void lldpd_netdev_close(struct lldpd_hardware *hw)
{
	if (!hw)
		return;

	if (hw->rx_event_valid) {
		event_cancel(&hw->rx_event);
		hw->rx_event_valid = 0;
	}
	if (hw->fd >= 0) {
		close(hw->fd);
		hw->fd = -1;
	}
}

int interfaces_send_helper(struct lldpd *cfg, struct lldpd_hardware *hw,
			   char *buffer, size_t size)
{
	struct sockaddr_ll dst = {};
	ssize_t n;

	(void)cfg;

	if (!hw || hw->fd < 0)
		return -1;
	if (size < 2 * ETHER_ADDR_LEN + 2)
		return -1;

	dst.sll_family = AF_PACKET;
	dst.sll_protocol = htons(ETH_P_LLDP);
	dst.sll_ifindex = hw->h_ifindex;
	dst.sll_halen = ETHER_ADDR_LEN;
	memcpy(dst.sll_addr, lldp_multicast, ETHER_ADDR_LEN);

	n = sendto(hw->fd, buffer, size, 0, (struct sockaddr *)&dst,
		   sizeof(dst));
	if (n < 0 || (size_t)n != size)
		return -1;
	return 0;
}

static uint16_t lldpd_speed_to_mau(uint32_t speed_mbps, uint8_t duplex)
{
	if (!speed_mbps)
		return 0;
	if (speed_mbps >= 10000)
		return 33; /* 10GBASE-R */
	if (speed_mbps >= 1000)
		return duplex == 1 ? 29 : 30; /* 1000BASE-T HD/FD */
	if (speed_mbps >= 100)
		return duplex == 1 ? 15 : 16; /* 100BASE-TX HD/FD */
	if (speed_mbps >= 10)
		return duplex == 1 ? 10 : 11; /* 10BASE-T HD/FD */
	return 0;
}

void lldpd_netdev_set_macphy(struct lldpd_hardware *hw)
{
	if (!hw)
		return;

#ifdef ENABLE_DOT3
	hw->h_lport.p_macphy.autoneg_support = hw->speed ? 1 : 0;
	hw->h_lport.p_macphy.autoneg_enabled =
		(hw->autoneg == 1) ? 0 : (hw->speed ? 1 : 0);
	hw->h_lport.p_macphy.autoneg_advertised = 0;
	hw->h_lport.p_macphy.mau_type =
		lldpd_speed_to_mau(hw->speed, hw->duplex);
#endif
}

void lldpd_netdev_update_lladdr(struct lldpd_hardware *hw)
{
	struct interface *ifp;

	if (!hw)
		return;
	ifp = if_lookup_by_name(hw->h_ifname, VRF_DEFAULT);
	if (ifp && ifp->hw_addr_len == ETHER_ADDR_LEN)
		memcpy(hw->h_lladdr, ifp->hw_addr, ETHER_ADDR_LEN);
}
