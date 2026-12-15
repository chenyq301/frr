// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP table, proxy ARP, gratuitous ARP and ACD.
 */

#ifndef _ZEBRA_ARP_H
#define _ZEBRA_ARP_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#include "lib/ipaddr.h"

/*
 * VPP 模式 ARP 内核屏蔽宏（用户确认：代码使用宏将内核 ARP 屏蔽掉）。
 *
 * 定义 ZEBRA_ARP_VPP_ONLY（默认开启）时：
 *   - 屏蔽内核 AF_PACKET raw socket 收/发包（gratuitous / proxy / ACD）；
 *   - 屏蔽静态 ARP 的 "ip neigh" 内核下发；
 *   - 屏蔽内核 netlink 邻居通知进入 zebra_arp（zebra_neigh.c）；
 *   - ARP 发包统一走 hsl_packet_send() -> hsai_pkt_tx() -> vpp_sdk_packet_tx()；
 *   - ACD 收包合并进 zebra_arp_rx_frame()（由 l2-punt/arp 弧上送）；
 *   - ARP Request 的本机应答与 proxy ARP 应答在 zebra_arp_rx_frame() 内完成。
 * 关闭方式：编译时 -DZEBRA_ARP_VPP_ONLY=0（或改此处）恢复内核路径。
 */
#ifndef ZEBRA_ARP_VPP_ONLY
#define ZEBRA_ARP_VPP_ONLY 1
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct vty;
struct json_object;
struct stream;

void zebra_arp_init(void);
void zebra_arp_terminate(void);

/* Called by zebra_neigh.c for kernel neighbor changes. */
void zebra_arp_neigh_add(struct interface *ifp, struct ipaddr *ip,
			 struct ethaddr *mac, uint16_t ndm_state);
void zebra_arp_neigh_del(struct interface *ifp, struct ipaddr *ip);
void zebra_arp_neigh_del_all(struct interface *ifp);
void zebra_arp_rx_frame(struct interface *ifp, const uint8_t *frame,
			size_t len);

/* CLI / dataplane helpers. */
int zebra_arp_static_add(struct interface *ifp, struct in_addr ip,
			 struct ethaddr *mac, bool add);
int zebra_arp_proxy_set(struct interface *ifp, bool enable);
int zebra_arp_send_gratuitous(struct interface *ifp, struct in_addr ip);
/*
 * 发送 ARP Request（IP_EXCEPTION 上送触发：VPP 网段路由 CPU nexthop 2
 * 命中、目的 IP 未解析时，由 zebra_arp 向目标 IP 发 ARP Request）。
 * 源 IP 取接口上的 IPv4 地址（找不到时用 0.0.0.0）。
 */
int zebra_arp_send_request(struct interface *ifp, struct in_addr ip);
int zebra_arp_acd_start(struct interface *ifp, struct in_addr ip);
void zebra_arp_acd_stop(struct interface *ifp);
void zebra_arp_show(struct vty *vty, const char *ifname, bool use_json);
void zebra_arp_show_acd(struct vty *vty, bool use_json);
void zebra_arp_config_write(struct vty *vty);

void zebra_arp_vty_init(void);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_ARP_H */
