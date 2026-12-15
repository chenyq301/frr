// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * LLDP raw socket / netdev glue.
 */

#include <zebra.h>

#include <sys/ioctl.h>
#include <unistd.h>

#include "frrevent.h"
#include "if.h"
#include "vrf.h"
#include "log.h"
#include "privs.h"

#include "lldpd.h"

/*
 * LLDPDU 收发统一走 HSL 直连通道（lldpd_chan.c，与 LACP 的 HSL 直连通道
 * 同构）：收包由 HSL（zebra 进程）经 lldpd-lldp.sock 送上，本进程事件
 * 回调 lldpd_chan_rx_read -> lldpd_recv；发包 interfaces_send_helper ->
 * lldpd_chan_tx -> hsl-lldp.sock -> HSL/HSAI/VPP。
 * 成员口不再开 AF_PACKET socket（内核对 LLDP 不再有收发路径）。
 */
bool lldpd_broker_active;

int lldpd_netdev_open(struct lldpd_hardware *hw)
{
	/*
	 * 兼容旧调用点：通道在 lldpd_chan_init()（启动时）已就绪，这里只
	 * 标记逻辑上的“已打开”，不创建任何 socket。
	 */
	if (!hw)
		return 0;
	hw->fd = 0;
	return 0;
}

void lldpd_netdev_close(struct lldpd_hardware *hw)
{
	if (!hw)
		return;
	hw->fd = -1;
}

int interfaces_send_helper(struct lldpd *cfg, struct lldpd_hardware *hw,
			   char *buffer, size_t size)
{
	(void)cfg;

	if (!hw || hw->h_ifindex == 0)
		return -1;
	if (size < 2 * ETHER_ADDR_LEN + 2)
		return -1;

	/*
	 * 发路径：lldpd_chan_tx -> hsl-lldp.sock -> HSL hsl_packet_send ->
	 * hsai_pkt_tx(BYPASS) -> vpp_sdk_packet_tx -> PUNT_L2 直出成员口。
	 */
	return lldpd_chan_tx((uint32_t)hw->h_ifindex, buffer, size);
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
