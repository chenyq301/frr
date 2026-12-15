// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ARP table and Cisco-like ARP features.
 *
 * The ARP table is fed by the kernel neighbor notifications.  Static ARP,
 * proxy ARP, gratuitous ARP and ACD are handled here.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "command.h"
#include "frrevent.h"
#include "if.h"
#include "json.h"
#include "log.h"
#include "memory.h"
#include "monotime.h"
#include "prefix.h"
#include "privs.h"
#include "vty.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/rib.h"
#include "zebra/zebra_arp.h"

/* VPP 模式 ARP 发包走 HSL/HSAI/SDK：hsl_packet_send -> hsai_pkt_tx -> vpp_sdk_packet_tx */
#include "hsl/hsl_packet.h"
#include "zebra/zebra_arp_hal.h"
#include "zebra/zebra_hal_route.h"
#include "zebra/zebra_neigh.h"
#include "zebra/zebra_router.h"

#include "zebra/zebra_arp_clippy.c"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_ARP_ENT, "zebra ARP entry");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_ARP_IF, "zebra ARP iface");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_ARP_STATIC, "zebra ARP static");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_ARP_ACD, "zebra ARP ACD");

struct zebra_arp_entry {
	RB_ENTRY(zebra_arp_entry) rb;
	ns_id_t ns_id;
	ifindex_t ifindex;
	struct ipaddr ip;
	struct ethaddr mac;
	uint16_t ndm_state;
	bool static_entry;
	bool host_route;
	time_t last_update;
};

struct zebra_arp_if {
	struct zebra_arp_if *next;
	ifindex_t ifindex;
	char name[IFNAMSIZ];
	bool gratuitous;
	bool acd;
	bool proxy;
};

enum zebra_arp_acd_state {
	ZEBRA_ARP_ACD_PROBING,
	ZEBRA_ARP_ACD_ANNOUNCING,
	ZEBRA_ARP_ACD_DEFEND,
	ZEBRA_ARP_ACD_CONFLICT,
};

struct zebra_arp_acd {
	struct zebra_arp_acd *next;
	ifindex_t ifindex;
	char name[IFNAMSIZ];
	struct in_addr ip;
	uint8_t mac[6];

	int fd;
	struct event *read_event;
	struct event *timer;
	int probes;
	int conflicts;
	enum zebra_arp_acd_state state;
};

struct zebra_arp_static {
	struct zebra_arp_static *next;
	ifindex_t ifindex;
	char ifname[IFNAMSIZ];
	struct in_addr ip;
	struct ethaddr mac;
};

RB_HEAD(zebra_arp_rb, zebra_arp_entry);
static struct zebra_arp_rb zebra_arp_head;
static struct zebra_arp_if *zebra_arp_ifs;
static struct zebra_arp_acd *zebra_arp_acds;
static struct zebra_arp_static *zebra_arp_statics;

static int zebra_arp_cmp(const struct zebra_arp_entry *a,
			 const struct zebra_arp_entry *b)
{
	if (a->ns_id != b->ns_id)
		return a->ns_id < b->ns_id ? -1 : 1;
	if (a->ifindex != b->ifindex)
		return a->ifindex < b->ifindex ? -1 : 1;
	return ipaddr_cmp(&a->ip, &b->ip);
}

RB_PROTOTYPE(zebra_arp_rb, zebra_arp_entry, rb, zebra_arp_cmp);
RB_GENERATE(zebra_arp_rb, zebra_arp_entry, rb, zebra_arp_cmp);

/* -------------------------------------------------------------------------
 * Table
 * ------------------------------------------------------------------------- */

static struct zebra_arp_entry *zebra_arp_find(struct interface *ifp,
					      const struct ipaddr *ip)
{
	struct zebra_arp_entry key = {};

	key.ns_id = ifp->vrf->vrf_id;
	key.ifindex = ifp->ifindex;
	key.ip = *ip;
	return RB_FIND(zebra_arp_rb, &zebra_arp_head, &key);
}

static struct zebra_arp_if *zebra_arp_if_get(struct interface *ifp)
{
	struct zebra_arp_if *a;

	for (a = zebra_arp_ifs; a; a = a->next)
		if (a->ifindex == (ifindex_t)ifp->ifindex)
			return a;
	a = XCALLOC(MTYPE_ZEBRA_ARP_IF, sizeof(*a));
	a->ifindex = ifp->ifindex;
	snprintf(a->name, sizeof(a->name), "%s", ifp->name);
	a->next = zebra_arp_ifs;
	zebra_arp_ifs = a;
	return a;
}

static struct zebra_arp_if *zebra_arp_if_find(struct interface *ifp)
{
	struct zebra_arp_if *a;

	for (a = zebra_arp_ifs; a; a = a->next)
		if (a->ifindex == (ifindex_t)ifp->ifindex)
			return a;
	return NULL;
}

#ifndef RT_TABLE_MAIN
#define RT_TABLE_MAIN 254
#endif

/*
 * ARP HOST route.
 *
 * A resolved IPv4 neighbor is published as a /32 route on the ingress
 * interface.  This is the "HOST" object used by the switch forwarding
 * plane: (vrf, l3if, ip) -> mac + egress.  Routes that point at this
 * neighbor can then resolve through the /32 host route.  The route is
 * rebuilt on ARP delete and refreshed with rib_update().
 */
static void zebra_arp_host_route_add(struct interface *ifp,
				     const struct ipaddr *ip)
{
	struct prefix_ipv4 p = {};
	struct nexthop nh = {};

	if (!ifp || !ip || ip->ipa_type != IPADDR_V4)
		return;

	p.family = AF_INET;
	p.prefixlen = IPV4_MAX_BITLEN;
	p.prefix = ip->ipaddr_v4;

	nh.type = NEXTHOP_TYPE_IFINDEX;
	nh.ifindex = ifp->ifindex;
	nh.vrf_id = ifp->vrf->vrf_id;
	SET_FLAG(nh.flags, NEXTHOP_FLAG_ACTIVE);

	(void)rib_add(AFI_IP, SAFI_UNICAST, ifp->vrf->vrf_id,
		      ZEBRA_ROUTE_STATIC, 0, 0, (struct prefix *)&p, NULL,
		      &nh, 0, RT_TABLE_MAIN, 0, 0, 1, 0, false, false);

	rib_update(RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("ARP: HOST route add %pI4/32 dev %s ifindex=%u",
			   &p.prefix, ifp->name, ifp->ifindex);
}

static void zebra_arp_host_route_del(struct interface *ifp,
				     const struct ipaddr *ip)
{
	struct prefix_ipv4 p = {};
	struct nexthop nh = {};

	if (!ifp || !ip || ip->ipa_type != IPADDR_V4)
		return;

	p.family = AF_INET;
	p.prefixlen = IPV4_MAX_BITLEN;
	p.prefix = ip->ipaddr_v4;

	nh.type = NEXTHOP_TYPE_IFINDEX;
	nh.ifindex = ifp->ifindex;
	nh.vrf_id = ifp->vrf->vrf_id;

	rib_delete(AFI_IP, SAFI_UNICAST, ifp->vrf->vrf_id,
		   ZEBRA_ROUTE_STATIC, 0, 0, (struct prefix *)&p, NULL, &nh,
		   0, RT_TABLE_MAIN, 0, 1, false);

	rib_update(RIB_UPDATE_OTHER, ZEBRA_ROUTE_ALL);

	if (IS_ZEBRA_DEBUG_RIB)
		zlog_debug("ARP: HOST route del %pI4/32 dev %s ifindex=%u",
			   &p.prefix, ifp->name, ifp->ifindex);
}

void zebra_arp_neigh_add(struct interface *ifp, struct ipaddr *ip,
			 struct ethaddr *mac, uint16_t ndm_state)
{
	struct zebra_arp_entry *e;

	if (!ifp || !ip || !mac || ip->ipa_type != IPADDR_V4)
		return;

	e = zebra_arp_find(ifp, ip);
	if (!e) {
		e = XCALLOC(MTYPE_ZEBRA_ARP_ENT, sizeof(*e));
		e->ns_id = ifp->vrf->vrf_id;
		e->ifindex = ifp->ifindex;
		e->ip = *ip;
		RB_INSERT(zebra_arp_rb, &zebra_arp_head, e);
	}
	e->mac = *mac;
	e->ndm_state = ndm_state;
	e->static_entry = !!(ndm_state & NUD_PERMANENT);
	e->last_update = monotime(NULL);

	/* Publish the HOST object before/with the /32 RIB host route. */
	(void)zebra_hal_host_add(ifp, ip, mac, e->static_entry);

	if (!e->host_route) {
		zebra_arp_host_route_add(ifp, ip);
		e->host_route = true;
	}
}

void zebra_arp_neigh_del(struct interface *ifp, struct ipaddr *ip)
{
	struct zebra_arp_entry *e;

	if (!ifp || !ip || ip->ipa_type != IPADDR_V4)
		return;
	e = zebra_arp_find(ifp, ip);
	if (e) {
		(void)zebra_hal_host_del(ifp, ip);
		if (e->host_route)
			zebra_arp_host_route_del(ifp, ip);
		RB_REMOVE(zebra_arp_rb, &zebra_arp_head, e);
		XFREE(MTYPE_ZEBRA_ARP_ENT, e);
	}
}

void zebra_arp_neigh_del_all(struct interface *ifp)
{
	struct zebra_arp_entry *e, *next;
	struct zebra_arp_entry key = {};

	if (!ifp)
		return;
	key.ns_id = ifp->vrf->vrf_id;
	key.ifindex = ifp->ifindex;
	for (e = RB_NFIND(zebra_arp_rb, &zebra_arp_head, &key);
	     e && e->ns_id == key.ns_id && e->ifindex == key.ifindex;
	     e = next) {
		next = RB_NEXT(zebra_arp_rb, e);
		(void)zebra_hal_host_del(ifp, &e->ip);
		if (e->host_route)
			zebra_arp_host_route_del(ifp, &e->ip);
		RB_REMOVE(zebra_arp_rb, &zebra_arp_head, e);
		XFREE(MTYPE_ZEBRA_ARP_ENT, e);
	}
}

/* 前向声明：ARP 收包回复/proxy/ACD 检查用到的发包与地址判断辅助函数。 */
static void zebra_arp_acd_conflict(struct zebra_arp_acd *a,
				   const uint8_t *mac, const char *why);
static int zebra_arp_mac(struct interface *ifp, uint8_t mac[6]);
#if !ZEBRA_ARP_VPP_ONLY
static int zebra_arp_raw_socket(struct interface *ifp);
#endif
static int zebra_arp_send_frame(struct interface *ifp, const uint8_t *dst,
				const uint8_t *src, uint16_t op,
				struct in_addr spa, struct in_addr tpa,
				const uint8_t *tha);
static bool zebra_arp_addr_on_link(struct vrf *vrf, struct in_addr ip);

/*
 * ACD 冲突检查（VPP 模式：收包统一来自 zebra_arp_rx_frame，不再为每个 ACD
 * 实例开内核 AF_PACKET socket）。
 *
 * 规则与原 zebra_arp_acd_read 一致：
 *   - spa == 被检测 IP 且 sha != 本口 MAC → duplicate address；
 *   - tpa == 被检测 IP 且 spa == 0 且 sha != 本口 MAC → probe conflict。
 * 注意：probe 报文 spa=0，必须在 spa 合法性过滤之前调用。
 */
static void zebra_arp_acd_rx_check(struct interface *ifp, const uint8_t *sha,
				   struct in_addr spa, struct in_addr tpa)
{
	struct zebra_arp_acd *a;

	for (a = zebra_arp_acds; a; a = a->next) {
		if (a->ifindex != (ifindex_t)ifp->ifindex)
			continue;
		if (spa.s_addr == a->ip.s_addr &&
		    memcmp(sha, a->mac, 6) != 0)
			zebra_arp_acd_conflict(a, sha, "duplicate address");
		else if (tpa.s_addr == a->ip.s_addr &&
			 spa.s_addr == INADDR_ANY &&
			 memcmp(sha, a->mac, 6) != 0)
			zebra_arp_acd_conflict(a, sha, "probe conflict");
	}
}

/*
 * ARP Request 处理（VPP 模式：REDIRECT 上送后由 zebra_arp 应答，VPP 自带
 * arp-reply 不再处理该帧）。
 *
 *   1) tpa 是本机地址（if_lookup_address_local）→ 回本机 ARP Reply；
 *   2) 接口开启 proxy ARP 且 tpa 非本机、非 on-link → 用本口 MAC 代答
 *      （原 zebra_arp_proxy_read 逻辑迁入）；
 *   3) 否则不回。
 */
static void zebra_arp_handle_request(struct interface *ifp,
				     const uint8_t *sha, struct in_addr spa,
				     struct in_addr tpa, const uint8_t *tha)
{
	struct zebra_arp_if *ai;
	uint8_t mac[6];
	bool local_tpa;

	if (!ifp || !sha || !spa.s_addr || !tpa.s_addr)
		return;

	{
		struct interface *owner = NULL;

		local_tpa = (owner = if_lookup_address_local(
				     &tpa, AF_INET, ifp->vrf->vrf_id)) != NULL;
		/*
		 * 请求从成员口（to-hX）上送，而本机地址在 SVI（vlanN）上：
		 * 回复需用地址所属接口（SVI）的 MAC（= VPP BVI MAC），
		 * 这样对端把后续报文发给 BVI MAC，VPP 才会把帧送往 BVI(L3)。
		 */
		if (local_tpa) {
			struct interface *reply_ifp = owner ? owner : ifp;

			if (zebra_arp_mac(reply_ifp, mac) < 0)
				return;
			(void)tha;
			(void)zebra_arp_send_frame(ifp, sha, mac, ARPOP_REPLY,
						   tpa, spa, sha);
			zlog_debug(
				"ARP: reply on %s (via %s) for %pI4: %pI4 is-at %02x:%02x:%02x:%02x:%02x:%02x",
				ifp->name, reply_ifp->name, &spa, &tpa,
				mac[0], mac[1], mac[2], mac[3], mac[4],
				mac[5]);
			return;
		}
	}

	ai = zebra_arp_if_find(ifp);
	if (!ai || !ai->proxy)
		return;

	/*
	 * Proxy ARP：只代理 off-link 目标；请求者/目标为本机地址或 on-link
	 * 的不代答（与原 zebra_arp_proxy_read 一致）。
	 */
	if (if_lookup_address_local(&spa, AF_INET, ifp->vrf->vrf_id))
		return;
	if (zebra_arp_addr_on_link(ifp->vrf, tpa))
		return;
	if (zebra_arp_mac(ifp, mac) < 0)
		return;
	(void)zebra_arp_send_frame(ifp, sha, mac, ARPOP_REPLY, tpa, spa, sha);
	zlog_debug(
		"ARP: proxy reply on %s: %pI4 is-at %02x:%02x:%02x:%02x:%02x:%02x",
		ifp->name, &tpa, mac[0], mac[1], mac[2], mac[3], mac[4],
		mac[5]);
}

/*
 * ARP frame from the HSL packet broker.
 *
 * The switch traps ARP to CPU; zebra's ARP module learns the sender as a
 * dynamic neighbor.  zebra_neigh_add() updates the neighbor table and
 * zebra_arp_neigh_add() publishes the /32 HOST route.  In VPP mode the same
 * entry also handles ARP Request reply, proxy ARP reply and ACD conflict
 * detection (see zebra_arp.h ZEBRA_ARP_VPP_ONLY).
 */
void zebra_arp_rx_frame(struct interface *ifp, const uint8_t *frame,
			size_t len)
{
	const uint8_t *arp;
	struct ethaddr mac;
	struct ipaddr ip;
	struct in_addr spa, tpa;
	uint16_t op;

	if (!ifp || !frame || len < 14 + 28)
		return;
	if (ntohs(*(const uint16_t *)(frame + 12)) != ETH_P_ARP)
		return;

	arp = frame + 14;
	if (ntohs(*(const uint16_t *)(arp)) != ARPHRD_ETHER)
		return;
	if (ntohs(*(const uint16_t *)(arp + 2)) != ETH_P_IP)
		return;
	if (arp[4] != ETH_ALEN || arp[5] != 4)
		return;

	op = ntohs(*(const uint16_t *)(arp + 6));
	if (op != ARPOP_REQUEST && op != ARPOP_REPLY)
		return;

	memcpy(mac.octet, arp + 8, ETH_ALEN);
	memcpy(&spa, arp + 14, sizeof(spa));
	memcpy(&tpa, arp + 24, sizeof(tpa));

	/*
	 * ACD 冲突检测在前：probe 报文 spa=0，会被下面的 spa 过滤拦掉；
	 * VPP 模式 ACD 不再有独立内核 socket，收包统一从这里进入。
	 */
#if ZEBRA_ARP_VPP_ONLY
	zebra_arp_acd_rx_check(ifp, mac.octet, spa, tpa);
#endif

	if (spa.s_addr == INADDR_ANY || IN_MULTICAST(ntohl(spa.s_addr)) ||
	    spa.s_addr == INADDR_BROADCAST)
		return;

	memset(&ip, 0, sizeof(ip));
	ip.ipa_type = IPADDR_V4;
	ip.ipaddr_v4 = spa;

	if (IS_ZEBRA_DEBUG_NEIGH)
		zlog_debug("ARP: RX %s from %pI4 %pEA ifindex=%u",
			   op == ARPOP_REQUEST ? "request" : "reply", &spa,
			   &mac, ifp->ifindex);

	zebra_neigh_add(ifp->vrf->vrf_id, ifp, &ip, &mac, NUD_REACHABLE);

	/* 收到 Request：本机地址应答 / proxy ARP 代答（VPP 模式由 zebra 回）。 */
#if ZEBRA_ARP_VPP_ONLY
	if (op == ARPOP_REQUEST)
		zebra_arp_handle_request(ifp, mac.octet, spa, tpa, NULL);
#endif
}

/* -------------------------------------------------------------------------
 * Basic packet helpers
 * ------------------------------------------------------------------------- */

static int zebra_arp_mac(struct interface *ifp, uint8_t mac[6])
{
	struct ifreq ifr;
	int fd;

	if (ifp->hw_addr_len == 6) {
		memcpy(mac, ifp->hw_addr, 6);
		return 0;
	}
	fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifp->name);
	if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
		close(fd);
		return -1;
	}
	memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
	close(fd);
	return 0;
}

/*
 * VPP 模式：ARP 发包统一走 HSL/HSAI/SDK（不再使用内核 AF_PACKET raw socket）。
 *   hsl_packet_send(ifindex, vlan, frame, 60)
 *     -> hsai_pkt_tx(gport, vlan, BYPASS) -> vpp_sdk_packet_tx -> PUNT_L2 直出。
 * VLAN：三层口/SVI 为 untagged（vlan=0）；帧固定补 pad 到 60 字节以太帧最小长。
 */
static int zebra_arp_send_frame(struct interface *ifp, const uint8_t *dst,
				const uint8_t *src, uint16_t op,
				struct in_addr spa, struct in_addr tpa,
				const uint8_t *tha)
{
	uint8_t frame[60] = {};
	struct arphdr *ar;
	uint8_t *p;
	int ret;

	if (!ifp || !dst || !src)
		return -1;

	memcpy(frame, dst, 6);
	memcpy(frame + 6, src, 6);
	frame[12] = ETH_P_ARP >> 8;
	frame[13] = ETH_P_ARP & 0xff;
	ar = (struct arphdr *)(frame + ETH_HLEN);
	ar->ar_hrd = htons(ARPHRD_ETHER);
	ar->ar_pro = htons(ETH_P_IP);
	ar->ar_hln = 6;
	ar->ar_pln = 4;
	ar->ar_op = htons(op);
	p = (uint8_t *)(ar + 1);
	memcpy(p, src, 6);
	memcpy(p + 6, &spa, 4);
	if (tha)
		memcpy(p + 10, tha, 6);
	else
		memset(p + 10, 0, 6);
	memcpy(p + 16, &tpa, 4);

#if ZEBRA_ARP_VPP_ONLY
	ret = hsl_packet_send(ifp->ifindex, 0, frame, sizeof(frame));
	if (ret != HSL_OK)
		zlog_warn("ARP: hsl_packet_send %s on %s failed: %d",
			  op == ARPOP_REPLY ? "reply" : "request", ifp->name,
			  ret);
	else
		zlog_debug("ARP: sent %s on %s via HSL (%zu bytes)",
			   op == ARPOP_REPLY ? "reply" : "request", ifp->name,
			   sizeof(frame));
	return ret == HSL_OK ? (int)sizeof(frame) : -1;
#else
	{
		int fd = zebra_arp_raw_socket(ifp);

		if (fd < 0)
			return -1;
		{
			extern struct zebra_privs_t zserv_privs;

			frr_with_privs(&zserv_privs) {
				ret = send(fd, frame, sizeof(frame), 0);
			}
		}
		close(fd);
		if (ret < 0)
			zlog_warn("ARP: send %s on %s failed: %s",
				  op == ARPOP_REPLY ? "reply" : "request",
				  ifp->name, strerror(errno));
		else
			zlog_debug("ARP: sent %s on %s (%d bytes)",
				   op == ARPOP_REPLY ? "reply" : "request",
				   ifp->name, ret);
		return ret;
	}
#endif
}

#if !ZEBRA_ARP_VPP_ONLY
static int zebra_arp_raw_socket(struct interface *ifp)
{
	extern struct zebra_privs_t zserv_privs;
	struct sockaddr_ll sll;
	int fd;

	frr_with_privs(&zserv_privs) {
		fd = socket(AF_PACKET,
			    SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
			    htons(ETH_P_ARP));
	}
	if (fd < 0)
		return -1;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ARP);
	sll.sll_ifindex = ifp->ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}
#endif

static void zebra_arp_build_gratuitous(struct interface *ifp,
				       struct in_addr ip, uint8_t mac[6])
{
	uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

	/* Gratuitous ARP request and reply（统一经 zebra_arp_send_frame 发出）。 */
	(void)zebra_arp_send_frame(ifp, bcast, mac, ARPOP_REQUEST, ip, ip, NULL);
	(void)zebra_arp_send_frame(ifp, bcast, mac, ARPOP_REPLY, ip, ip, NULL);

	zlog_info("ARP: gratuitous ARP sent on %s for %s", ifp->name,
		  inet_ntoa(ip));
}

int zebra_arp_send_gratuitous(struct interface *ifp, struct in_addr ip)
{
	uint8_t mac[6];

	if (!ifp)
		return -1;
	if (zebra_arp_mac(ifp, mac) < 0)
		return -1;
	zebra_arp_build_gratuitous(ifp, ip, mac);
	return 0;
}

/*
 * 发送 ARP Request：向 ip 询问 MAC。
 *
 * 源 IP 取该接口上第一个 IPv4 地址（if_connected）；报文经 zebra_arp_send_frame
 * -> hsl_packet_send -> hsai_pkt_tx -> vpp_sdk_packet_tx -> VPP PUNT_L2 发出。
 * VPP 模式（ZEBRA_ARP_VPP_ONLY）下不依赖内核 ARP。
 */
int zebra_arp_send_request(struct interface *ifp, struct in_addr ip)
{
	uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
	uint8_t mac[6];
	struct in_addr spa = { .s_addr = 0 };
	struct connected *ifc;

	if (!ifp || !ip.s_addr)
		return -1;
	if (zebra_arp_mac(ifp, mac) < 0)
		return -1;

	if (ifp->connected)
		frr_each (if_connected, ifp->connected, ifc) {
			if (ifc->address && ifc->address->family == AF_INET) {
				spa = ifc->address->u.prefix4;
				break;
			}
		}

	zlog_debug("ARP: send request on %s for %pI4 (spa %pI4)", ifp->name,
		   &ip, &spa);
	return zebra_arp_send_frame(ifp, bcast, mac, ARPOP_REQUEST, spa, ip,
				    NULL);
}

static void zebra_arp_gratuitous_ifp(struct interface *ifp)
{
	struct ifaddrs *ifas, *ifa;
	uint8_t mac[6];

	if (!ifp || zebra_arp_mac(ifp, mac) < 0)
		return;
	if (getifaddrs(&ifas) < 0)
		return;
	for (ifa = ifas; ifa; ifa = ifa->ifa_next) {
		struct sockaddr_in *sin;

		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if (strcmp(ifa->ifa_name, ifp->name))
			continue;
		sin = (struct sockaddr_in *)ifa->ifa_addr;
		if (!sin->sin_addr.s_addr)
			continue;
		zebra_arp_build_gratuitous(ifp, sin->sin_addr, mac);
	}
	freeifaddrs(ifas);
}

/* -------------------------------------------------------------------------
 * Proxy ARP
 *
 * Answered in userspace instead of relying on the kernel proxy_arp sysctl:
 * an interface running proxy ARP answers requests for off-link destinations
 * with its own hardware address.  This mirrors a switch/router answering
 * proxy ARP itself and works even when /proc/sys is read-only.
 * ------------------------------------------------------------------------- */

#if !ZEBRA_ARP_VPP_ONLY
static int zebra_arp_proxy_fd = -1;
static struct event *zebra_arp_proxy_read_ev;

static int zebra_arp_global_socket(void)
{
	extern struct zebra_privs_t zserv_privs;
	struct sockaddr_ll sll;
	int fd;

	frr_with_privs(&zserv_privs) {
		fd = socket(AF_PACKET,
			    SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
			    htons(ETH_P_ARP));
	}
	if (fd < 0) {
		zlog_warn("ARP: cannot open proxy ARP socket: %s",
			  strerror(errno));
		return -1;
	}
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ARP);
	sll.sll_ifindex = 0; /* all interfaces */
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		zlog_warn("ARP: cannot bind proxy ARP socket: %s",
			  strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}
#endif

static bool zebra_arp_addr_on_link(struct vrf *vrf, struct in_addr ip)
{
	struct prefix_ipv4 p = {
		.family = AF_INET,
		.prefixlen = IPV4_MAX_BITLEN,
		.prefix = ip,
	};
	struct connected *ifc;
	struct interface *tmp;

	FOR_ALL_INTERFACES (vrf, tmp)
		frr_each (if_connected, tmp->connected, ifc) {
			if (ifc->address->family != AF_INET)
				continue;
			if (prefix_match(ifc->address, (struct prefix *)&p))
				return true;
		}
	return false;
}

#if !ZEBRA_ARP_VPP_ONLY
static void zebra_arp_proxy_read(struct event *event)
{
	uint8_t buf[256];
	struct sockaddr_ll from;
	socklen_t fromlen;
	ssize_t n;

	zebra_arp_proxy_read_ev = NULL;
	for (;;) {
		struct ethhdr *eth;
		struct arphdr *ar;
		uint8_t *p;
		const uint8_t *sha;
		struct in_addr spa, tpa;
		struct interface *ifp;
		struct zebra_arp_if *ai;
		uint8_t mac[6];

		fromlen = sizeof(from);
		n = recvfrom(zebra_arp_proxy_fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &fromlen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			break;
		}
		if (n < (ssize_t)(ETH_HLEN + sizeof(struct arphdr) + 20))
			continue;
		if (from.sll_pkttype == PACKET_OUTGOING)
			continue;
		eth = (struct ethhdr *)buf;
		if (ntohs(eth->h_proto) != ETH_P_ARP)
			continue;
		ar = (struct arphdr *)(buf + ETH_HLEN);
		if (ntohs(ar->ar_op) != ARPOP_REQUEST)
			continue;
		if (ntohs(ar->ar_hrd) != ARPHRD_ETHER ||
		    ntohs(ar->ar_pro) != ETH_P_IP || ar->ar_hln != 6 ||
		    ar->ar_pln != 4)
			continue;
		ifp = if_lookup_by_index(from.sll_ifindex, VRF_DEFAULT);
		if (!ifp)
			continue;
		ai = zebra_arp_if_find(ifp);
		if (!ai || !ai->proxy)
			continue;

		p = (uint8_t *)(ar + 1);
		sha = p;
		memcpy(&spa, p + 6, 4);
		memcpy(&tpa, p + 16, 4);

		/* Never proxy for a sender or target that is local to this
		 * VRF; the kernel answers those requests itself.
		 */
		if (!spa.s_addr || !tpa.s_addr)
			continue;
		if (if_lookup_address_local(&spa, AF_INET, ifp->vrf->vrf_id))
			continue;
		if (if_lookup_address_local(&tpa, AF_INET, ifp->vrf->vrf_id))
			continue;
		/* Only proxy for off-link destinations. */
		if (zebra_arp_addr_on_link(ifp->vrf, tpa))
			continue;
		if (zebra_arp_mac(ifp, mac) < 0)
			continue;

		(void)zebra_arp_send_frame(ifp, sha, mac, ARPOP_REPLY, tpa, spa,
					   sha);
		zlog_debug("ARP: proxy reply on %s: %pI4 is-at %02x:%02x:%02x:%02x:%02x:%02x",
			   ifp->name, &tpa, mac[0], mac[1], mac[2], mac[3],
			   mac[4], mac[5]);
	}
	if (zebra_arp_proxy_fd >= 0)
		event_add_read(zrouter.master, zebra_arp_proxy_read, NULL,
			       zebra_arp_proxy_fd, &zebra_arp_proxy_read_ev);
}
#endif /* !ZEBRA_ARP_VPP_ONLY */

int zebra_arp_proxy_set(struct interface *ifp, bool enable)
{
	struct zebra_arp_if *ai;

	if (!ifp)
		return -1;
	ai = zebra_arp_if_get(ifp);
	ai->proxy = enable;

#if !ZEBRA_ARP_VPP_ONLY
	{
		struct zebra_arp_if *a;
		bool any = false;

		if (enable) {
			if (zebra_arp_proxy_fd < 0) {
				zebra_arp_proxy_fd =
					zebra_arp_global_socket();
				if (zebra_arp_proxy_fd < 0) {
					ai->proxy = false;
					return -1;
				}
				event_add_read(zrouter.master,
					       zebra_arp_proxy_read, NULL,
					       zebra_arp_proxy_fd,
					       &zebra_arp_proxy_read_ev);
			}
		} else {
			for (a = zebra_arp_ifs; a; a = a->next)
				if (a->proxy)
					any = true;
			if (!any && zebra_arp_proxy_fd >= 0) {
				event_cancel(&zebra_arp_proxy_read_ev);
				close(zebra_arp_proxy_fd);
				zebra_arp_proxy_fd = -1;
			}
		}
	}
#endif

#if ZEBRA_ARP_VPP_ONLY
	/*
	 * VPP 模式：proxy 应答在 zebra_arp_rx_frame -> zebra_arp_handle_request
	 * 内完成（ARP 上送至 zebra_arp，不依赖内核 socket）。
	 */
	(void)enable;
#endif

	zlog_info("ARP: proxy ARP %s on %s", enable ? "enabled" : "disabled",
		  ifp->name);
	return 0;
}

/* -------------------------------------------------------------------------
 * Static ARP
 * ------------------------------------------------------------------------- */

int zebra_arp_static_add(struct interface *ifp, struct in_addr ip,
			 struct ethaddr *mac, bool add)
{
	char ipbuf[INET_ADDRSTRLEN], macbuf[18];
	struct zebra_arp_static *st, **prev;

	if (!ifp || !mac)
		return -1;
	inet_ntop(AF_INET, &ip, ipbuf, sizeof(ipbuf));
	snprintf(macbuf, sizeof(macbuf), "%02x:%02x:%02x:%02x:%02x:%02x",
		 mac->octet[0], mac->octet[1], mac->octet[2], mac->octet[3],
		 mac->octet[4], mac->octet[5]);
#if ZEBRA_ARP_VPP_ONLY
	/* VPP 模式：屏蔽内核 "ip neigh" 下发，静态 ARP 直接进 zebra 邻居/HOST。 */
	(void)ipbuf;
	(void)macbuf;
#else
	{
		int ret = add ? zebra_arp_hal_neigh_add(ifp->name, ipbuf,
							macbuf)
			      : zebra_arp_hal_neigh_del(ifp->name, ipbuf);

		if (ret != 0)
			zlog_warn("ARP: kernel static ARP HAL failed for %s "
				  "on %s (continuing with switch HOST)",
				  ipbuf, ifp->name);
	}
#endif

	/*
	 * On switch SVIs there may be no kernel netdev to program.  Feed the
	 * neighbor table directly so zebra creates the /32 HOST route and HSL
	 * programs the ARP/nexthop.
	 */
	{
		struct ipaddr ipa = {};

		ipa.ipa_type = IPADDR_V4;
		ipa.ipaddr_v4 = ip;
		if (add)
			zebra_neigh_add(ifp->vrf->vrf_id, ifp, &ipa, mac,
					NUD_PERMANENT);
		else
			zebra_neigh_del(ifp->vrf->vrf_id, ifp, &ipa);
	}

	/* Remember the configuration for "show running-config". */
	st = NULL;
	for (prev = &zebra_arp_statics; *prev; prev = &(*prev)->next) {
		if ((*prev)->ifindex == (ifindex_t)ifp->ifindex &&
		    (*prev)->ip.s_addr == ip.s_addr) {
			st = *prev;
			break;
		}
	}
	if (add) {
		if (!st) {
			st = XCALLOC(MTYPE_ZEBRA_ARP_STATIC, sizeof(*st));
			st->ifindex = ifp->ifindex;
			snprintf(st->ifname, sizeof(st->ifname), "%s",
				 ifp->name);
			st->ip = ip;
			st->next = zebra_arp_statics;
			zebra_arp_statics = st;
		}
		st->mac = *mac;
	} else if (st) {
		*prev = st->next;
		XFREE(MTYPE_ZEBRA_ARP_STATIC, st);
	}
	return 0;
}

void zebra_arp_config_write(struct vty *vty)
{
	struct zebra_arp_static *st;
	struct zebra_arp_if *ai;
	char ipbuf[INET_ADDRSTRLEN], macbuf[18];

	for (st = zebra_arp_statics; st; st = st->next) {
		inet_ntop(AF_INET, &st->ip, ipbuf, sizeof(ipbuf));
		snprintf(macbuf, sizeof(macbuf),
			 "%02x:%02x:%02x:%02x:%02x:%02x", st->mac.octet[0],
			 st->mac.octet[1], st->mac.octet[2], st->mac.octet[3],
			 st->mac.octet[4], st->mac.octet[5]);
		vty_out(vty, "arp %s %s interface %s\n", ipbuf, macbuf,
			st->ifname);
	}
	for (ai = zebra_arp_ifs; ai; ai = ai->next) {
		if (ai->proxy)
			vty_out(vty, "arp proxy-arp %s\n", ai->name);
		if (ai->gratuitous)
			vty_out(vty, "arp gratuitous-arp %s\n", ai->name);
		if (ai->acd)
			vty_out(vty, "arp acd %s\n", ai->name);
	}
}

/* -------------------------------------------------------------------------
 * ACD
 * ------------------------------------------------------------------------- */

static const char *zebra_arp_acd_state_str(enum zebra_arp_acd_state s)
{
	switch (s) {
	case ZEBRA_ARP_ACD_PROBING:
		return "probing";
	case ZEBRA_ARP_ACD_ANNOUNCING:
		return "announcing";
	case ZEBRA_ARP_ACD_DEFEND:
		return "defend";
	case ZEBRA_ARP_ACD_CONFLICT:
		return "conflict";
	}
	return "unknown";
}

static void zebra_arp_acd_free(struct zebra_arp_acd *a)
{
	struct zebra_arp_acd **prev;

	if (!a)
		return;
	if (a->read_event)
		event_cancel(&a->read_event);
	if (a->timer)
		event_cancel(&a->timer);
#if !ZEBRA_ARP_VPP_ONLY
	if (a->fd >= 0)
		close(a->fd);
#endif
	prev = &zebra_arp_acds;
	while (*prev) {
		if (*prev == a) {
			*prev = a->next;
			XFREE(MTYPE_ZEBRA_ARP_ACD, a);
			return;
		}
		prev = &(*prev)->next;
	}
}

static void zebra_arp_acd_announce(struct zebra_arp_acd *a)
{
	uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

	struct interface *ifp = if_lookup_by_index(a->ifindex, VRF_DEFAULT);

	if (!ifp)
		return;
	(void)zebra_arp_send_frame(ifp, bcast, a->mac, ARPOP_REQUEST, a->ip,
				   a->ip, NULL);
	(void)zebra_arp_send_frame(ifp, bcast, a->mac, ARPOP_REPLY, a->ip,
				   a->ip, NULL);
}

static void zebra_arp_acd_conflict(struct zebra_arp_acd *a,
				   const uint8_t *mac, const char *why)
{
	char ipbuf[INET_ADDRSTRLEN];

	inet_ntop(AF_INET, &a->ip, ipbuf, sizeof(ipbuf));
	zlog_warn("ARP ACD: conflict on %s for %s (%s) MAC %02x:%02x:%02x:%02x:%02x:%02x",
		  a->name, ipbuf, why, mac[0], mac[1], mac[2], mac[3], mac[4],
		  mac[5]);
	a->conflicts++;
	a->state = ZEBRA_ARP_ACD_CONFLICT;
	zebra_arp_acd_announce(a);
}

#if !ZEBRA_ARP_VPP_ONLY
static void zebra_arp_acd_read(struct event *event)
{
	struct zebra_arp_acd *a = EVENT_ARG(event);
	uint8_t buf[256];
	struct sockaddr_ll from;
	socklen_t fromlen;
	ssize_t n;

	a->read_event = NULL;
	for (;;) {
		struct ethhdr *eth;
		struct arphdr *ar;
		uint8_t *p;
		struct in_addr spa, tpa;
		const uint8_t *sha;

		fromlen = sizeof(from);
		n = recvfrom(a->fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &fromlen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			break;
		}
		if (n < (ssize_t)(ETH_HLEN + sizeof(struct arphdr) + 20))
			continue;
		eth = (struct ethhdr *)buf;
		if (ntohs(eth->h_proto) != ETH_P_ARP)
			continue;
		ar = (struct arphdr *)(buf + ETH_HLEN);
		if (ntohs(ar->ar_hrd) != ARPHRD_ETHER ||
		    ntohs(ar->ar_pro) != ETH_P_IP || ar->ar_hln != 6 ||
		    ar->ar_pln != 4)
			continue;
		p = (uint8_t *)(ar + 1);
		sha = p;
		memcpy(&spa, p + 6, 4);
		memcpy(&tpa, p + 16, 4);
		if (spa.s_addr == a->ip.s_addr &&
		    memcmp(sha, a->mac, 6) != 0)
			zebra_arp_acd_conflict(a, sha, "duplicate address");
		else if (tpa.s_addr == a->ip.s_addr &&
			 spa.s_addr == INADDR_ANY &&
			 memcmp(sha, a->mac, 6) != 0)
			zebra_arp_acd_conflict(a, sha, "probe conflict");
	}
	if (a->fd >= 0)
		event_add_read(zrouter.master, zebra_arp_acd_read, a, a->fd,
			       &a->read_event);
}

#endif /* !ZEBRA_ARP_VPP_ONLY */

static void zebra_arp_acd_timer(struct event *event)
{
	struct zebra_arp_acd *a = EVENT_ARG(event);
	struct interface *ifp;

	a->timer = NULL;
	ifp = if_lookup_by_index(a->ifindex, VRF_DEFAULT);
	if (a->state == ZEBRA_ARP_ACD_PROBING) {
		uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

		if (a->probes < 3) {
			struct in_addr spa = {0};

			(void)zebra_arp_send_frame(ifp, bcast, a->mac,
						   ARPOP_REQUEST, spa, a->ip,
						   NULL);
			a->probes++;
			event_add_timer_msec(zrouter.master,
					     zebra_arp_acd_timer, a, 1000,
					     &a->timer);
		} else {
			a->state = ZEBRA_ARP_ACD_ANNOUNCING;
			zebra_arp_acd_announce(a);
			a->state = ZEBRA_ARP_ACD_DEFEND;
			zlog_info("ARP ACD: %s on %s has no conflict",
				  inet_ntoa(a->ip), a->name);
		}
	}
}

int zebra_arp_acd_start(struct interface *ifp, struct in_addr ip)
{
	struct zebra_arp_acd *a;
	uint8_t mac[6];

	if (!ifp || zebra_arp_mac(ifp, mac) < 0)
		return -1;
	for (a = zebra_arp_acds; a; a = a->next)
		if (a->ifindex == (ifindex_t)ifp->ifindex &&
		    a->ip.s_addr == ip.s_addr)
			return 0;

	a = XCALLOC(MTYPE_ZEBRA_ARP_ACD, sizeof(*a));
	a->ifindex = ifp->ifindex;
	snprintf(a->name, sizeof(a->name), "%s", ifp->name);
	a->ip = ip;
	memcpy(a->mac, mac, 6);
#if ZEBRA_ARP_VPP_ONLY
	/*
	 * VPP 模式：不开内核 AF_PACKET socket；冲突检测在 zebra_arp_rx_frame
	 * -> zebra_arp_acd_rx_check() 中完成（ARP 经 HSL/HSAI/VPP 上送）。
	 */
	a->fd = -1;
#else
	a->fd = zebra_arp_raw_socket(ifp);
	if (a->fd < 0) {
		XFREE(MTYPE_ZEBRA_ARP_ACD, a);
		return -1;
	}
#endif
	a->state = ZEBRA_ARP_ACD_PROBING;
	a->next = zebra_arp_acds;
	zebra_arp_acds = a;
#if !ZEBRA_ARP_VPP_ONLY
	event_add_read(zrouter.master, zebra_arp_acd_read, a, a->fd,
		       &a->read_event);
#endif
	event_add_timer_msec(zrouter.master, zebra_arp_acd_timer, a, 1000,
			     &a->timer);
	zlog_info("ARP ACD: probing %s on %s", inet_ntoa(ip), ifp->name);
	return 0;
}

void zebra_arp_acd_stop(struct interface *ifp)
{
	struct zebra_arp_acd *a, *next;

	for (a = zebra_arp_acds; a; a = next) {
		next = a->next;
		if (!ifp || a->ifindex == (ifindex_t)ifp->ifindex)
			zebra_arp_acd_free(a);
	}
}

/* -------------------------------------------------------------------------
 * Show
 * ------------------------------------------------------------------------- */

void zebra_arp_show(struct vty *vty, const char *ifname, bool use_json)
{
	struct zebra_arp_entry *e;
	json_object *json = use_json ? json_object_new_object() : NULL;
	json_object *arr = use_json ? json_object_new_array() : NULL;

	if (use_json)
		json_object_object_add(json, "arp", arr);
	else
		vty_out(vty, "%-10s %-16s %-18s %-8s %-8s %s\n",
			"Interface", "Address", "Hardware Addr", "Type",
			"State", "Age");

	RB_FOREACH (e, zebra_arp_rb, &zebra_arp_head) {
		struct interface *ifp;
		char ipbuf[INET_ADDRSTRLEN], macbuf[18], state[64];
		time_t age;
		json_object *j;

		ifp = if_lookup_by_index(e->ifindex, VRF_DEFAULT);
		if (ifname && (!ifp || strcmp(ifp->name, ifname)))
			continue;
		inet_ntop(AF_INET, &e->ip.ipaddr_v4, ipbuf, sizeof(ipbuf));
		snprintf(macbuf, sizeof(macbuf),
			 "%02x:%02x:%02x:%02x:%02x:%02x", e->mac.octet[0],
			 e->mac.octet[1], e->mac.octet[2], e->mac.octet[3],
			 e->mac.octet[4], e->mac.octet[5]);
		snprintf(state, sizeof(state), "%s%s",
			 (e->ndm_state & NUD_REACHABLE) ? "REACHABLE" : "STALE",
			 (e->ndm_state & NUD_PERMANENT) ? " PERMANENT" : "");
		age = monotime(NULL) - e->last_update;
		if (use_json) {
			j = json_object_new_object();
			json_object_string_add(j, "interface",
					       ifp ? ifp->name : "-");
			json_object_string_add(j, "address", ipbuf);
			json_object_string_add(j, "mac", macbuf);
			json_object_string_add(j, "type",
					       e->static_entry ? "static"
							       : "dynamic");
			json_object_string_add(j, "state", state);
			json_object_int_add(j, "age", age);
			json_object_array_add(arr, j);
		} else {
			vty_out(vty, "%-10s %-16s %-18s %-8s %-8s %ld\n",
				ifp ? ifp->name : "-", ipbuf, macbuf,
				e->static_entry ? "static" : "dynamic", state,
				(long)age);
		}
	}
	if (use_json)
		vty_json(vty, json);
}

void zebra_arp_show_acd(struct vty *vty, bool use_json)
{
	struct zebra_arp_acd *a;
	json_object *json = use_json ? json_object_new_object() : NULL;
	json_object *arr = use_json ? json_object_new_array() : NULL;

	if (use_json)
		json_object_object_add(json, "acd", arr);
	else
		vty_out(vty, "%-10s %-16s %-12s %-10s\n", "Interface",
			"Address", "State", "Conflicts");
	for (a = zebra_arp_acds; a; a = a->next) {
		if (use_json) {
			json_object *j = json_object_new_object();

			json_object_string_add(j, "interface", a->name);
			json_object_string_add(j, "address",
					       inet_ntoa(a->ip));
			json_object_string_add(
				j, "state",
				zebra_arp_acd_state_str(a->state));
			json_object_int_add(j, "conflicts", a->conflicts);
			json_object_array_add(arr, j);
		} else
			vty_out(vty, "%-10s %-16s %-12s %-10d\n", a->name,
				inet_ntoa(a->ip),
				zebra_arp_acd_state_str(a->state),
				a->conflicts);
	}
	if (use_json)
		vty_json(vty, json);
}

/* -------------------------------------------------------------------------
 * CLI
 * ------------------------------------------------------------------------- */

static struct interface *zebra_arp_if_lookup(const char *name)
{
	return if_lookup_by_name(name, VRF_DEFAULT);
}

DEFPY(zebra_arp_static, zebra_arp_static_cmd,
      "[no$no] arp A.B.C.D$ip X:X:X:X:X:X$mac [interface IFNAME$ifname]",
      NO_STR
      "ARP configuration\n"
      "IP address\n"
      "MAC address\n"
      "Interface\n"
      "Interface name\n")
{
	struct interface *ifp;

	if (!ifname) {
		vty_out(vty, "%% interface is required for static ARP\n");
		return CMD_WARNING;
	}
	ifp = zebra_arp_if_lookup(ifname);
	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	if (zebra_arp_static_add(ifp, ip, &mac->eth_addr, !no) < 0)
		return CMD_WARNING;
	return CMD_SUCCESS;
}

DEFPY(zebra_arp_proxy, zebra_arp_proxy_cmd,
      "[no$no] arp proxy-arp IFNAME$ifname",
      NO_STR
      "ARP configuration\n"
      "Proxy ARP\n"
      "Interface name\n")
{
	struct interface *ifp = zebra_arp_if_lookup(ifname);

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	(void)zebra_arp_proxy_set(ifp, !no);
	return CMD_SUCCESS;
}

DEFPY(zebra_arp_gratuitous, zebra_arp_gratuitous_cmd,
      "[no$no] arp gratuitous-arp IFNAME$ifname",
      NO_STR
      "ARP configuration\n"
      "Gratuitous ARP\n"
      "Interface name\n")
{
	struct interface *ifp = zebra_arp_if_lookup(ifname);
	struct zebra_arp_if *ai;

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	ai = zebra_arp_if_get(ifp);
	ai->gratuitous = !no;
	if (!no)
		zebra_arp_gratuitous_ifp(ifp);
	return CMD_SUCCESS;
}

DEFPY(zebra_arp_acd, zebra_arp_acd_cmd,
      "[no$no] arp acd IFNAME$ifname",
      NO_STR
      "ARP configuration\n"
      "Address Conflict Detection\n"
      "Interface name\n")
{
	struct interface *ifp = zebra_arp_if_lookup(ifname);
	struct zebra_arp_if *ai;
	struct ifaddrs *ifas, *ifa;
	int count = 0;

	if (!ifp) {
		vty_out(vty, "%% Interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	ai = zebra_arp_if_get(ifp);
	if (no) {
		ai->acd = false;
		zebra_arp_acd_stop(ifp);
		return CMD_SUCCESS;
	}
	ai->acd = true;
	if (getifaddrs(&ifas) < 0)
		return CMD_WARNING;
	for (ifa = ifas; ifa; ifa = ifa->ifa_next) {
		struct sockaddr_in *sin;

		if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
			continue;
		if (strcmp(ifa->ifa_name, ifp->name))
			continue;
		sin = (struct sockaddr_in *)ifa->ifa_addr;
		if (zebra_arp_acd_start(ifp, sin->sin_addr) == 0)
			count++;
	}
	freeifaddrs(ifas);
	if (!count)
		vty_out(vty, "%% No IPv4 address on %s\n", ifp->name);
	return CMD_SUCCESS;
}

DEFPY(show_ip_arp, show_ip_arp_cmd,
      "show ip arp [interface IFNAME$ifname] [json$json]",
      SHOW_STR
      "IP information\n"
      "ARP table\n"
      "Interface\n"
      "Interface name\n"
      JSON_STR)
{
	zebra_arp_show(vty, ifname, !!json);
	return CMD_SUCCESS;
}

DEFPY(show_ip_arp_acd, show_ip_arp_acd_cmd,
      "show ip arp acd [json$json]",
      SHOW_STR
      "IP information\n"
      "ARP table\n"
      "Address Conflict Detection\n"
      JSON_STR)
{
	zebra_arp_show_acd(vty, !!json);
	return CMD_SUCCESS;
}

void zebra_arp_vty_init(void)
{
	install_element(CONFIG_NODE, &zebra_arp_static_cmd);
	install_element(CONFIG_NODE, &zebra_arp_proxy_cmd);
	install_element(CONFIG_NODE, &zebra_arp_gratuitous_cmd);
	install_element(CONFIG_NODE, &zebra_arp_acd_cmd);
	install_element(VIEW_NODE, &show_ip_arp_cmd);
	install_element(VIEW_NODE, &show_ip_arp_acd_cmd);
}

void zebra_arp_init(void)
{
	RB_INIT(zebra_arp_rb, &zebra_arp_head);
	zebra_arp_ifs = NULL;
	zebra_arp_acds = NULL;
	zebra_arp_statics = NULL;
}

void zebra_arp_terminate(void)
{
	struct zebra_arp_entry *e, *next;
	struct zebra_arp_if *ai, *ainext;
	struct zebra_arp_static *st, *stnext;

	zebra_arp_acd_stop(NULL);
#if !ZEBRA_ARP_VPP_ONLY
	if (zebra_arp_proxy_fd >= 0) {
		event_cancel(&zebra_arp_proxy_read_ev);
		close(zebra_arp_proxy_fd);
		zebra_arp_proxy_fd = -1;
	}
#endif
	RB_FOREACH_SAFE(e, zebra_arp_rb, &zebra_arp_head, next) {
		RB_REMOVE(zebra_arp_rb, &zebra_arp_head, e);
		XFREE(MTYPE_ZEBRA_ARP_ENT, e);
	}
	for (ai = zebra_arp_ifs; ai; ai = ainext) {
		ainext = ai->next;
		XFREE(MTYPE_ZEBRA_ARP_IF, ai);
	}
	zebra_arp_ifs = NULL;
	for (st = zebra_arp_statics; st; st = stnext) {
		stnext = st->next;
		XFREE(MTYPE_ZEBRA_ARP_STATIC, st);
	}
	zebra_arp_statics = NULL;
}
