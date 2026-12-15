// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra packet broker implementation.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "memory.h"
#include "privs.h"
#include "stream.h"
#include "vrf.h"
#include "vty.h"
#include "zclient.h"

#include "hsl/hsl_packet.h"
#include "hsl/hsl_packet_lacpd.h"
#include "hsl/hsl_packet_lldpd.h"
#include "hsl/hsl_packet_linux.h"
#include "lib/packet_broker.h"
#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zapi_msg.h"
#include "zebra/zebra_arp.h"
#include "zebra/zebra_packet.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_router.h"
#include "zebra/zserv.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_PACKET_SUB, "zebra packet subscription");

extern struct zebra_privs_t zserv_privs;

struct zebra_packet_sub {
	struct zebra_packet_sub *next;
	struct zserv *client;
	uint8_t cls;
	uint32_t ifindex;
	uint16_t vid;
	uint16_t ethertype;
	uint8_t dmac[6];
	uint8_t dmac_mask[6];
	uint32_t flags;
};

static struct zebra_packet_sub *packet_subs;
static struct event *packet_read_event;
static struct event *packet_kernel_event;
static struct event *packet_lacp_event;
static struct event *packet_lldp_event;

/*
 * vpp-sdk 收包线程 -> zebra 主线程投递队列。
 *
 * 为什么需要：hsl_packet 的 consumer 回调（zebra_packet_arp_rx /
 * zebra_packet_hsl_rx）与 IP_EXCEPTION 回调运行在 vpp-sdk 收包线程。
 * 这些回调里会调用 zebra_arp_rx_frame -> zebra_neigh_add ->
 * zebra_hal_host_add -> hsl_host_add -> hsl_route_host_sync ->
 * hsai_route_add_gport -> vpp_sdk_route_set（vapi 同步请求），而 vapi
 * 不是线程安全的，必须由 zebra 主线程串行调用，否则 vpp_sdk_wait 会
 * 与主线程并发 dispatch 导致 5s 超时（-ETIMEDOUT）。因此收包线程只做
 * 拷贝入队，通过 event_add_event 把处理搬到主线程。
 */
enum zebra_packet_rx_kind {
	ZEBRA_PACKET_RX_HSL = 0,
	ZEBRA_PACKET_RX_ARP,
	ZEBRA_PACKET_RX_IP_EXCEPTION,
};

struct zebra_packet_rx_msg {
	struct zebra_packet_rx_msg *next;
	uint8_t kind;
	struct hsl_pkt_meta meta;
	size_t len;
	uint8_t data[];
};

static struct zebra_packet_rx_msg *pkt_rx_head, *pkt_rx_tail;
static pthread_mutex_t pkt_rx_mtx = PTHREAD_MUTEX_INITIALIZER;
static bool pkt_rx_scheduled;
static struct event *pkt_rx_event;

static void zebra_packet_rx_dispatch_main(struct event *event);

static void zebra_packet_rx_enqueue(uint8_t kind,
				    const struct hsl_pkt_meta *meta,
				    const uint8_t *data, size_t len)
{
	struct zebra_packet_rx_msg *msg;
	bool schedule;

	if (!zrouter.master || len > 0xffff)
		return;
	msg = calloc(1, sizeof(*msg) + len);
	if (!msg)
		return;
	msg->kind = kind;
	if (meta)
		msg->meta = *meta;
	msg->len = len;
	if (len)
		memcpy(msg->data, data, len);

	pthread_mutex_lock(&pkt_rx_mtx);
	if (pkt_rx_tail)
		pkt_rx_tail->next = msg;
	else
		pkt_rx_head = msg;
	pkt_rx_tail = msg;
	schedule = !pkt_rx_scheduled;
	if (schedule)
		pkt_rx_scheduled = true;
	pthread_mutex_unlock(&pkt_rx_mtx);

	if (schedule)
		event_add_event(zrouter.master, zebra_packet_rx_dispatch_main,
				NULL, 0, &pkt_rx_event);
}

static void zebra_packet_hsl_rx_worker(const struct hsl_pkt_meta *meta,
				       const uint8_t *data, size_t len);
static void zebra_packet_arp_rx_worker(const struct hsl_pkt_meta *meta,
				       const uint8_t *data, size_t len);
static void zebra_packet_ip_exception_worker(uint32_t port_index,
					     uint16_t vlan,
					     const uint8_t *frame, size_t len);

/* 主线程：逐个弹出并执行收包处理（vapi 调用在 zebra 主线程串行执行）。 */
static void zebra_packet_rx_dispatch_main(struct event *event)
{
	struct zebra_packet_rx_msg *msg;

	(void)event;
	pkt_rx_event = NULL;
	for (;;) {
		pthread_mutex_lock(&pkt_rx_mtx);
		msg = pkt_rx_head;
		pkt_rx_head = msg ? msg->next : NULL;
		if (!pkt_rx_head)
			pkt_rx_tail = NULL;
		if (!msg)
			pkt_rx_scheduled = false;
		pthread_mutex_unlock(&pkt_rx_mtx);
		if (!msg)
			break;

		if (msg->kind == ZEBRA_PACKET_RX_HSL)
			zebra_packet_hsl_rx_worker(&msg->meta, msg->data,
						   msg->len);
		else if (msg->kind == ZEBRA_PACKET_RX_ARP)
			zebra_packet_arp_rx_worker(&msg->meta, msg->data,
						   msg->len);
		else if (msg->kind == ZEBRA_PACKET_RX_IP_EXCEPTION)
			zebra_packet_ip_exception_worker(msg->meta.port_index,
							 msg->meta.vlan,
							 msg->data,
							 msg->len);
		free(msg);
	}
}

static const char *packet_class_str(uint8_t cls)
{
	return hsl_packet_class_str(cls);
}

static bool packet_sub_match(const struct zebra_packet_sub *sub,
			     const struct hsl_pkt_meta *meta)
{
	bool dmac_filter = false;

	if (sub->cls != meta->cls)
		return false;
	if (sub->ifindex && sub->ifindex != meta->port_index)
		return false;
	if (sub->vid && sub->vid != meta->vlan)
		return false;
	if (sub->ethertype && sub->ethertype != meta->ethertype)
		return false;

	for (size_t i = 0; i < 6; i++)
		if (sub->dmac_mask[i]) {
			dmac_filter = true;
			break;
		}
	if (dmac_filter) {
		for (size_t i = 0; i < 6; i++) {
			if ((meta->dst_mac[i] & sub->dmac_mask[i]) !=
			    (sub->dmac[i] & sub->dmac_mask[i]))
				return false;
		}
	}

	return true;
}

static void zebra_packet_send_rx(struct zebra_packet_sub *sub,
				 const struct hsl_pkt_meta *meta,
				 const uint8_t *data, size_t len)
{
	struct stream *s;
	uint16_t send_len;

	if (!sub->client || sub->client->is_closed)
		return;

	send_len = len > (ZEBRA_MAX_PACKET_SIZ - 128)
			   ? (ZEBRA_MAX_PACKET_SIZ - 128)
			   : (uint16_t)len;

	s = stream_new(ZEBRA_MAX_PACKET_SIZ);
	zclient_create_header(s, ZEBRA_PACKET_RX, VRF_DEFAULT);
	stream_putc(s, ZAPI_PACKET_VERSION);
	stream_putc(s, sub->cls);
	stream_putc(s, meta->reason);
	stream_putc(s, meta->flags);
	stream_putl(s, meta->port_index);
	stream_putl(s, meta->gport);
	stream_putw(s, meta->vlan);
	stream_putw(s, meta->outer_vlan);
	stream_putw(s, meta->ethertype);
	stream_put(s, meta->src_mac, 6);
	stream_put(s, meta->dst_mac, 6);
	stream_putq(s, meta->timestamp_ns);
	stream_putw(s, send_len);
	stream_put(s, data, send_len);
	stream_putw_at(s, 0, stream_get_endp(s));

	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("packet: RX %s ifindex=%u len=%zu -> client %d",
			   packet_class_str(sub->cls), meta->port_index, len,
			   sub->client->sock);
	(void)zserv_send_message(sub->client, s);

	if (send_len != len)
		zlog_debug("packet: truncated %s frame from %zu to %u bytes",
			   packet_class_str(meta->cls), len, send_len);
}

static void zebra_packet_hsl_rx(const struct hsl_pkt_meta *meta,
				const uint8_t *data, size_t len, void *cookie);

/*
 * IP 路由 CPU nexthop 2（IP_EXCEPTION）上送回调：
 *   VPP 网段路由（nexthop id=2，reason 8）命中、目的 IP 尚未解析时，
 *   报文经 vpp-sdk -> hsai -> hsl 上送到这里；解析目的 IPv4 后调用
 *   zebra_arp_send_request() 向目的 IP 发 ARP Request（ARP reply 回来后
 *   由 zebra_arp_rx_frame 学习并生成 /32 host route）。
 */
static void zebra_packet_ip_exception_worker(uint32_t port_index,
					     uint16_t vlan,
					     const uint8_t *frame, size_t len)
{
	struct interface *ifp;
	size_t off = 14;
	uint16_t ethertype;
	struct in_addr dst;

	(void)vlan;
	if (!frame || len < 34)
		return;
	ethertype = ((uint16_t)frame[12] << 8) | frame[13];
	if (ethertype == 0x8100) {
		if (len < 38)
			return;
		ethertype = ((uint16_t)frame[16] << 8) | frame[17];
		off = 18;
	}
	if (ethertype != 0x0800 || len < off + 20)
		return;
	/* IPv4 目的地址在 IP 头偏移 16..19。 */
	memcpy(&dst, frame + off + 16, 4);
	if (!dst.s_addr)
		return;
	ifp = if_lookup_by_index(port_index, VRF_DEFAULT);
	if (!ifp)
		return;
	zebra_arp_send_request(ifp, dst);
	if (IS_ZEBRA_DEBUG_PACKET)
		zlog_debug("packet: IP_EXCEPTION ifindex=%u dst=%pI4 -> ARP request",
			   port_index, &dst);
}

/* 收包线程回调：IP_EXCEPTION 只入队，主线程执行 worker（发 ARP request）。 */
static void zebra_packet_ip_exception_rx(uint32_t port_index, uint16_t vlan,
					 const uint8_t *frame, size_t len,
					 void *cookie)
{
	struct hsl_pkt_meta meta;

	(void)cookie;
	if (!frame || len < 34)
		return;
	memset(&meta, 0, sizeof(meta));
	meta.port_index = port_index;
	meta.vlan = vlan;
	zebra_packet_rx_enqueue(ZEBRA_PACKET_RX_IP_EXCEPTION, &meta, frame,
				len);
}

static void zebra_packet_arp_rx_worker(const struct hsl_pkt_meta *meta,
				       const uint8_t *data, size_t len)
{
	struct interface *ifp;

	/*
	 * ARP 动态学习完全走 zebra 自己的 ARP 模块（zebra_arp.c），
	 * 不再把 ARP 帧注入内核 TAP：否则内核 ARP/邻居模块会参与学习，
	 * 与 zebra ARP 表产生两条不同步的路径（内核邻居表 → netlink →
	 * zebra_neigh_add）。
	 *
	 * 动态学习链路：
	 *   VPP l2-punt(ARP class, COPY) → SDK 收包线程 → hsl_packet
	 *   → zebra_packet_arp_rx → zebra_arp_rx_frame
	 *   → zebra_neigh_add → zebra_arp_neigh_add
	 *       → zebra_hal_host_add（HSL host → VPP neighbor）
	 *       → zebra_arp_host_route_add（/32 host route → RIB → dplane → 内核）
	 */
	ifp = if_lookup_by_index(meta->port_index, VRF_DEFAULT);
	if (!ifp && meta->gport) {
		/*
		 * 兜底：若 HSL 侧没有把 gport 反查到 zebra ifindex（例如
		 * 罕见的早于 AGG 登记到达的帧），直接用 gport 经 HAL 映射表
		 * （hsl_if_gport_by_ifindex 的反向）找 zebra 接口。
		 */
		ifindex_t ifidx = 0;

		if (zebra_hal_if_ifindex_by_gport(meta->gport, &ifidx) == 0 &&
		    ifidx != IFINDEX_INTERNAL)
			ifp = if_lookup_by_index(ifidx, VRF_DEFAULT);
	}
	if (ifp) {
		zebra_arp_rx_frame(ifp, data, len);
		if (IS_ZEBRA_DEBUG_PACKET)
			zlog_debug("packet: ARP zebra-arp ifindex=%u len=%zu",
				   meta->port_index, len);
	}
}

/* 收包线程回调：只拷贝入队，主线程执行 worker。 */
static void zebra_packet_arp_rx(const struct hsl_pkt_meta *meta,
				const uint8_t *data, size_t len, void *cookie)
{
	(void)cookie;
	if (!meta || !data)
		return;
	zebra_packet_rx_enqueue(ZEBRA_PACKET_RX_ARP, meta, data, len);
}

static void zebra_packet_hsl_rx_worker(const struct hsl_pkt_meta *meta,
				       const uint8_t *data, size_t len)
{
	struct zebra_packet_sub *sub;

	if (!meta || !data)
		return;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_PACKET,
		      "packet rx cls=%u ifindex=%u vlan=%u len=%zu",
		      meta->cls, meta->port_index, meta->vlan, len);
	for (sub = packet_subs; sub; sub = sub->next) {
		if (!packet_sub_match(sub, meta))
			continue;
		zebra_packet_send_rx(sub, meta, data, len);
	}
}

/* 收包线程回调：只拷贝入队，主线程执行 worker。 */
static void zebra_packet_hsl_rx(const struct hsl_pkt_meta *meta,
				const uint8_t *data, size_t len, void *cookie)
{
	(void)cookie;
	if (!meta || !data)
		return;
	zebra_packet_rx_enqueue(ZEBRA_PACKET_RX_HSL, meta, data, len);
}

static struct zebra_packet_sub *
zebra_packet_sub_find(struct zserv *client, uint8_t cls, uint32_t ifindex,
		      uint16_t vid)
{
	struct zebra_packet_sub *sub;

	for (sub = packet_subs; sub; sub = sub->next)
		if (sub->client == client && sub->cls == cls &&
		    sub->ifindex == ifindex && sub->vid == vid)
			return sub;
	return NULL;
}

static void zebra_packet_sub_free(struct zebra_packet_sub *sub)
{
	struct zebra_packet_sub **prev;

	for (prev = &packet_subs; *prev; prev = &(*prev)->next) {
		if (*prev != sub)
			continue;
		*prev = sub->next;
		XFREE(MTYPE_ZEBRA_PACKET_SUB, sub);
		return;
	}
}

void zread_packet_subscribe(ZAPI_HANDLER_ARGS)
{
	struct zapi_packet_sub req;
	struct zebra_packet_sub *sub;

	(void)hdr;
	(void)zvrf;

	if (zapi_packet_sub_decode(msg, &req) < 0) {
		zlog_warn("packet: malformed subscribe message from client %d",
			  client->sock);
		return;
	}

	if (req.cls == 0 || req.cls >= ZAPI_PKT_CLASS_MAX) {
		zlog_warn("packet: invalid class %u from client %d", req.cls,
			  client->sock);
		return;
	}

	sub = zebra_packet_sub_find(client, req.cls, req.ifindex, req.vid);
	if (!sub) {
		sub = XCALLOC(MTYPE_ZEBRA_PACKET_SUB, sizeof(*sub));
		sub->client = client;
		sub->next = packet_subs;
		packet_subs = sub;
	}

	sub->cls = req.cls;
	sub->ifindex = req.ifindex;
	sub->vid = req.vid;
	sub->ethertype = req.ethertype;
	memcpy(sub->dmac, req.dmac, sizeof(sub->dmac));
	memcpy(sub->dmac_mask, req.dmac_mask, sizeof(sub->dmac_mask));
	sub->flags = req.flags;

	zlog_info("packet: client %d subscribed class=%s ifindex=%u vid=%u",
		  client->sock, packet_class_str(req.cls), req.ifindex,
		  req.vid);
}

void zread_packet_unsubscribe(ZAPI_HANDLER_ARGS)
{
	uint8_t version, cls;
	uint32_t ifindex;
	struct zebra_packet_sub *sub;

	(void)hdr;
	(void)zvrf;

	STREAM_GETC(msg, version);
	if (version != ZAPI_PACKET_VERSION)
		goto stream_failure;
	STREAM_GETC(msg, cls);
	STREAM_GETL(msg, ifindex);

	sub = zebra_packet_sub_find(client, cls, ifindex, 0);
	if (sub)
		zebra_packet_sub_free(sub);

	return;

stream_failure:
	zlog_warn("packet: malformed unsubscribe message from client %d",
		  client->sock);
}

void zread_packet_tx(ZAPI_HANDLER_ARGS)
{
	uint8_t frame[ZEBRA_MAX_PACKET_SIZ];
	struct zapi_packet_tx tx;
	int ret;

	(void)hdr;
	(void)zvrf;

	if (zapi_packet_tx_decode(msg, &tx, frame, sizeof(frame)) < 0) {
		zlog_warn("packet: malformed TX message from client %d",
			  client->sock);
		return;
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_PACKET,
		      "packet tx ifindex=%u vlan=%u len=%u", tx.ifindex,
		      tx.vid, tx.len);
	frr_with_privs(&zserv_privs) {
		ret = hsl_packet_send(tx.ifindex, tx.vid, frame, tx.len);
	}
	if (ret != HSL_OK)
		zlog_warn("packet: TX ifindex=%u len=%u from client %d failed: %d",
			  tx.ifindex, tx.len, client->sock, ret);
}

static int zebra_packet_client_close(struct zserv *client)
{
	struct zebra_packet_sub *sub, *next;

	for (sub = packet_subs; sub; sub = next) {
		next = sub->next;
		if (sub->client == client)
			zebra_packet_sub_free(sub);
	}
	return 0;
}

/*
 * LACP 直连 lacpd 发送路径（用户确认：不在 lacpd -> hsl -> hsai -> vpp-sdk
 * -> vpp 之间经过 zebra ZAPI）：
 *   lacpd 把 LACPDU 发到 hsl-lacp.sock -> 本回调读后 hsl_packet_send() ->
 *   hsai_pkt_tx(BYPASS) -> vpp_sdk_packet_tx -> PUNT_L2 直出。
 * 本回调只做 socket 读取与转发，不解析、不参与协议。
 */
static void zebra_packet_lacp_read(struct event *event)
{
	int fd;

	packet_lacp_event = NULL;
	(void)hsl_packet_lacpd_tx_recv();
	fd = hsl_packet_lacpd_tx_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_lacp_read, NULL,
			       fd, &packet_lacp_event);
}

/*
 * LLDP 直连 lldpd 发送路径（与 LACP 通道同构）：
 *   lldpd 把 LLDPDU 发到 hsl-lldp.sock -> 本回调读后 hsl_packet_send() ->
 *   hsai_pkt_tx(BYPASS) -> vpp_sdk_packet_tx -> PUNT_L2 直出。
 */
static void zebra_packet_lldp_read(struct event *event)
{
	int fd;

	packet_lldp_event = NULL;
	(void)hsl_packet_lldpd_tx_recv();
	fd = hsl_packet_lldpd_tx_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_lldp_read, NULL,
			       fd, &packet_lldp_event);
}

#if !ZEBRA_ARP_VPP_ONLY
static void zebra_packet_linux_read(struct event *event)
{
	(void)event;
	hsl_packet_linux_read();
	event_add_read(zrouter.master, zebra_packet_linux_read, NULL,
		       hsl_packet_linux_fd(), &packet_read_event);
}
#endif

static int packet_test_build(const char *kind, uint8_t *buf, size_t *len)
{
	memset(buf, 0, 256);

	if (!strcmp(kind, "stp")) {
		uint8_t *p = buf;
		static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 0};
		static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

		memcpy(p, dst, 6);
		memcpy(p + 6, src, 6);
		p[12] = 0x00;
		p[13] = 0x26; /* LLC + BPDU length */
		p[14] = 0x42;
		p[15] = 0x42;
		p[16] = 0x03;
		/* BPDU starts at 17. */
		p[17] = 0x00; p[18] = 0x00; /* protocol id */
		p[19] = 0x00;		    /* version */
		p[20] = 0x00;		    /* type: config */
		p[21] = 0x00;		    /* flags */
		p[22] = 0x80; p[23] = 0x00; /* root priority */
		memcpy(p + 24, src, 6);
		p[30] = 0; p[31] = 0; p[32] = 0; p[33] = 0; /* cost */
		p[34] = 0x80; p[35] = 0x00;
		memcpy(p + 36, src, 6);
		p[42] = 0x80; p[43] = 0x01; /* port id */
		p[44] = 0; p[45] = 0;       /* message age */
		p[46] = 0x14; p[47] = 0x00; /* max age 20s */
		p[48] = 0x02; p[49] = 0x00; /* hello 2s */
		p[50] = 0x0f; p[51] = 0x00; /* forward delay 15s */
		*len = 52;
		return 0;
	}

	if (!strcmp(kind, "lacp")) {
		uint8_t *p = buf;
		static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 2};
		static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};
		static const uint8_t partner[6] = {0x02, 0, 0, 0, 0, 2};

		memcpy(p, dst, 6);
		memcpy(p + 6, src, 6);
		p[12] = 0x88; p[13] = 0x09;
		p[14] = 0x01; /* LACP subtype */
		p[15] = 0x01; /* version */
		/* Actor TLV. */
		p[16] = 0x01; p[17] = 0x14;
		p[18] = 0x80; p[19] = 0x00;
		memcpy(p + 20, src, 6);
		p[26] = 0x00; p[27] = 0x01; /* key */
		p[28] = 0x80; p[29] = 0x00;
		p[30] = 0x00; p[31] = 0x01; /* port id */
		p[32] = 0x3f;		    /* state */
		/* Partner TLV. */
		p[35] = 0x02; p[36] = 0x14;
		p[37] = 0x80; p[38] = 0x00;
		memcpy(p + 39, partner, 6);
		p[45] = 0x00; p[46] = 0x01;
		p[47] = 0x80; p[48] = 0x00;
		p[49] = 0x00; p[50] = 0x01;
		p[51] = 0x3f;
		/* Collector TLV. */
		p[54] = 0x03; p[55] = 0x10;
		p[56] = 0x00; p[57] = 0x00;
		*len = 124;
		return 0;
	}

	if (!strcmp(kind, "dot1x")) {
		uint8_t *p = buf;
		static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 3};
		static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

		memcpy(p, dst, 6);
		memcpy(p + 6, src, 6);
		p[12] = 0x88; p[13] = 0x8e;
		p[14] = 0x02; /* EAPOL version */
		p[15] = 0x01; /* EAPOL-Start */
		p[16] = 0x00; p[17] = 0x00;
		*len = 18;
		return 0;
	}

	if (!strcmp(kind, "lldp")) {
		uint8_t *p = buf;
		static const uint8_t dst[6] = {0x01, 0x80, 0xc2, 0, 0, 0x0e};
		static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};
		size_t off = 14;

		memcpy(p, dst, 6);
		memcpy(p + 6, src, 6);
		p[12] = 0x88; p[13] = 0xcc;
		/* Chassis ID: type 1, len 7, subtype 4 + MAC. */
		p[off++] = 0x02; p[off++] = 0x07;
		p[off++] = 0x04;
		memcpy(p + off, src, 6);
		off += 6;
		/* Port ID: type 2, len 4, subtype 5 + "pkt". */
		p[off++] = 0x04; p[off++] = 0x04;
		p[off++] = 0x05;
		memcpy(p + off, "pkt", 3);
		off += 3;
		/* TTL: type 3, len 2, 120s. */
		p[off++] = 0x06; p[off++] = 0x02;
		p[off++] = 0x00; p[off++] = 0x78;
		/* End of LLDPDU. */
		p[off++] = 0x00; p[off++] = 0x00;
		*len = off;
		return 0;
	}

	if (!strcmp(kind, "arp")) {
		uint8_t *p = buf;
		static const uint8_t dst[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
		static const uint8_t src[6] = {0x02, 0, 0, 0, 0, 1};

		memcpy(p, dst, 6);
		memcpy(p + 6, src, 6);
		p[12] = 0x08; p[13] = 0x06;
		p[14] = 0x00; p[15] = 0x01; /* Ethernet */
		p[16] = 0x08; p[17] = 0x00; /* IPv4 */
		p[18] = 0x06; p[19] = 0x04;
		p[20] = 0x00; p[21] = 0x01; /* request */
		memcpy(p + 22, src, 6);
		p[28] = 10; p[29] = 0; p[30] = 0; p[31] = 1;
		memset(p + 32, 0, 6);
		p[38] = 10; p[39] = 0; p[40] = 0; p[41] = 2;
		*len = 42;
		return 0;
	}

	return -1;
}

DEFUN(hsai_packet_rx, hsai_packet_rx_cmd,
      "hsai packet rx <stp|lacp|dot1x|lldp|arp>$kind [IFNAME]",
      "HSAI test helpers\n" "Packet operations\n" "Inject a received packet\n"
      "Spanning Tree BPDU\n" "LACP PDU\n" "802.1X EAPOL-Start\n"
      "LLDP frame\n" "ARP request\n" "Ingress interface\n")
{
	const char *kind = NULL;
	const char *ifname = NULL;
	struct interface *ifp;
	uint8_t frame[256];
	size_t len;

	for (int i = 0; i < argc; i++) {
		const char *a = argv[i]->arg;

		if (!a)
			continue;
		if (!strcmp(a, "stp") || !strcmp(a, "lacp") ||
		    !strcmp(a, "dot1x") || !strcmp(a, "lldp") ||
		    !strcmp(a, "arp"))
			kind = a;
		else if (if_lookup_by_name(a, VRF_DEFAULT))
			ifname = a;
	}
	if (!kind) {
		vty_out(vty, "%% missing packet type\n");
		return CMD_WARNING;
	}
	if (!ifname)
		ifname = "lo";

	ifp = if_lookup_by_name(ifname, VRF_DEFAULT);
	if (!ifp) {
		vty_out(vty, "%% interface %s not found\n", ifname);
		return CMD_WARNING;
	}

	if (packet_test_build(kind, frame, &len) < 0) {
		vty_out(vty, "%% unsupported packet type %s\n", kind);
		return CMD_WARNING;
	}

	hsl_packet_rx(ifp->ifindex, frame, len, 0, 0, 0);
	vty_out(vty, "injected %s frame on %s (%zu bytes)\n", kind,
		ifp->name, len);
	return CMD_SUCCESS;
}

DEFUN(show_packet_broker, show_packet_broker_cmd, "show packet broker",
      SHOW_STR "Packet broker\n" "Packet broker status\n")
{
	struct zebra_packet_sub *sub;

	vty_out(vty, "Packet broker: %s\n",
#if ZEBRA_ARP_VPP_ONLY
		"HSAI/SDK");
#else
		hsl_packet_linux_fd() >= 0 ? "Linux AF_PACKET" : "HSAI/SDK");
#endif

	vty_out(vty, "%-8s %-8s %-10s %-12s\n", "Class", "Enabled",
		"Action", "RX");
	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++) {
		struct hsl_packet_class_cfg cfg;
		const struct hsl_packet_stats *st = hsl_packet_stats_get();

		if (hsl_packet_class_get(cls, &cfg) != HSL_OK)
			continue;
		vty_out(vty, "%-8s %-8s %-10s %-12llu\n",
			hsl_packet_class_str(cls), cfg.enabled ? "yes" : "no",
			hsl_packet_action_str(cfg.action),
			(unsigned long long)st->rx_packets[cls]);
	}

	vty_out(vty, "\nSubscriptions:\n");
	if (!packet_subs)
		vty_out(vty, "  (none)\n");
	for (sub = packet_subs; sub; sub = sub->next)
		vty_out(vty, "  client=%d class=%s ifindex=%u vid=%u\n",
			sub->client ? sub->client->sock : -1,
			packet_class_str(sub->cls), sub->ifindex, sub->vid);

	return CMD_SUCCESS;
}

DEFUN(show_packet_broker_stats, show_packet_broker_stats_cmd,
      "show packet broker stats",
      SHOW_STR "Packet broker\n" "Packet broker status\n" "Statistics\n")
{
	const struct hsl_packet_stats *st = hsl_packet_stats_get();

	vty_out(vty, "Packet broker statistics:\n");
	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++)
		vty_out(vty, "  %-8s rx=%-10llu bytes=%-12llu\n",
			hsl_packet_class_str(cls),
			(unsigned long long)st->rx_packets[cls],
			(unsigned long long)st->rx_bytes[cls]);
	vty_out(vty, "  tx=%llu bytes=%llu\n",
		(unsigned long long)st->tx_packets,
		(unsigned long long)st->tx_bytes);
	vty_out(vty, "  drop: disabled=%llu no-consumer=%llu invalid=%llu send=%llu\n",
		(unsigned long long)st->drop_disabled,
		(unsigned long long)st->drop_no_consumer,
		(unsigned long long)st->drop_invalid,
		(unsigned long long)st->drop_send);

	{
		const struct hsl_packet_lacp_stats *ls =
			hsl_packet_lacp_stats_get();

		vty_out(vty,
			"\nLACP direct channel (HSL <-> lacpd, no ZAPI):\n");
		vty_out(vty,
			"  rx_from_vpp=%llu deliver_ok=%llu deliver_fail=%llu\n",
			(unsigned long long)ls->rx_from_vpp,
			(unsigned long long)ls->rx_deliver_ok,
			(unsigned long long)ls->rx_deliver_fail);
		vty_out(vty,
			"  tx_from_lacpd=%llu send_ok=%llu send_fail=%llu\n",
			(unsigned long long)ls->tx_from_lacpd,
			(unsigned long long)ls->tx_send_ok,
			(unsigned long long)ls->tx_send_fail);
	}

	{
		const struct hsl_packet_lldp_stats *ps =
			hsl_packet_lldp_stats_get();

		vty_out(vty,
			"\nLLDP direct channel (HSL <-> lldpd, no ZAPI):\n");
		vty_out(vty,
			"  rx_from_vpp=%llu deliver_ok=%llu deliver_fail=%llu\n",
			(unsigned long long)ps->rx_from_vpp,
			(unsigned long long)ps->rx_deliver_ok,
			(unsigned long long)ps->rx_deliver_fail);
		vty_out(vty,
			"  tx_from_lldpd=%llu send_ok=%llu send_fail=%llu\n",
			(unsigned long long)ps->tx_from_lldpd,
			(unsigned long long)ps->tx_send_ok,
			(unsigned long long)ps->tx_send_fail);
	}

	return CMD_SUCCESS;
}

#if !ZEBRA_ARP_VPP_ONLY
static void zebra_packet_kernel_read(struct event *event)
{
	int fd;

	packet_kernel_event = NULL;
	hsl_packet_linux_kernel_read();
	fd = hsl_packet_linux_kernel_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_kernel_read, NULL,
			       fd, &packet_kernel_event);
}
#endif

void zebra_packet_init(void)
{
	int fd;
	int kfd;

	/*
	 * The HSL log callback and debug mask are owned by
	 * zebra_hal_lib_init().  Packet code must not reset the global HSL
	 * debug mask here, otherwise "debug hsl <module>" settings are lost.
	 */
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_PACKET, "packet broker init");
	hsl_packet_init();

	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_BPDU,
					   zebra_packet_hsl_rx, NULL);
	/*
	 * LACP 直连 lacpd：hsl_packet.c 在策略判定后把 LACP 帧直接经
	 * AF_UNIX 送给 lacpd（hsl_packet_lacp_deliver），不经过本 consumer
	 * 注册表、也不走 ZAPI packet broker，所以这里不注册 LACP consumer。
	 * 但 HSL 侧接收 socket（hsl-lacp.sock）需要挂到 zebra 事件循环，
	 * 用于接收 lacpd 发来的 LACPDU 并经 hsl_packet_send 下发。
	 */
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_EAPOL,
					   zebra_packet_hsl_rx, NULL);
	/*
	 * LLDP 直连 lldpd（hsl_packet_lldp_deliver），不经过 consumer
	 * 注册表 / ZAPI packet broker，所以这里不注册 LLDP consumer；
	 * HSL 侧接收 socket（hsl-lldp.sock）挂到 zebra 事件循环。
	 */
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_PTP,
					   zebra_packet_hsl_rx, NULL);
	(void)hsl_packet_consumer_register(HSL_PKT_CLASS_ARP,
					   zebra_packet_arp_rx, NULL);
	/* IP 路由 CPU nexthop 2（IP_EXCEPTION）-> zebra_arp 发 ARP Request */
	hsl_packet_set_ip_exception_cb(zebra_packet_ip_exception_rx, NULL);

#if !ZEBRA_ARP_VPP_ONLY
	/*
	 * Linux AF_PACKET 后端（内核收发包）：VPP 模式屏蔽（ZEBRA_ARP_VPP_ONLY）——
	 * 收包统一走 l2-punt/HSAI/VPP 上送；发包 hsl_packet_send 直连 hsai_pkt_tx。
	 * 否则 hsl_packet_linux_init() 会注册 pkt_tx_fn 劫持 hsl_packet_send，
	 * 且 ETH_P_ALL 抓包与 VPP 上送形成双路径。
	 */
	frr_with_privs(&zserv_privs) {
		(void)hsl_packet_linux_init();
	}
	fd = hsl_packet_linux_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_linux_read, NULL,
			       fd, &packet_read_event);

	kfd = hsl_packet_linux_kernel_fd();
	if (kfd >= 0)
		event_add_read(zrouter.master, zebra_packet_kernel_read, NULL,
			       kfd, &packet_kernel_event);
#else
	fd = -1;
	kfd = -1;
#endif

	fd = hsl_packet_lacpd_tx_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_lacp_read, NULL,
			       fd, &packet_lacp_event);

	fd = hsl_packet_lldpd_tx_fd();
	if (fd >= 0)
		event_add_read(zrouter.master, zebra_packet_lldp_read, NULL,
			       fd, &packet_lldp_event);

	hook_register(zserv_client_close, zebra_packet_client_close);

	install_element(VIEW_NODE, &show_packet_broker_cmd);
	install_element(VIEW_NODE, &show_packet_broker_stats_cmd);
	install_element(ENABLE_NODE, &hsai_packet_rx_cmd);

	zlog_info("packet: broker initialized (%s)",
#if ZEBRA_ARP_VPP_ONLY
		  "HSAI/VPP (linux backend masked)");
#else
		  fd >= 0 ? "Linux AF_PACKET" : "no backend");
#endif
}

void zebra_packet_fini(void)
{
	if (packet_read_event)
		event_cancel(&packet_read_event);
	if (packet_kernel_event)
		event_cancel(&packet_kernel_event);
	if (packet_lacp_event)
		event_cancel(&packet_lacp_event);
	if (packet_lldp_event)
		event_cancel(&packet_lldp_event);

#if !ZEBRA_ARP_VPP_ONLY
	hsl_packet_linux_fini();
#endif

	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_BPDU,
					     zebra_packet_hsl_rx, NULL);
	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_EAPOL,
					     zebra_packet_hsl_rx, NULL);
	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_PTP,
					     zebra_packet_hsl_rx, NULL);
	(void)hsl_packet_consumer_unregister(HSL_PKT_CLASS_ARP,
					     zebra_packet_arp_rx, NULL);
	hsl_packet_set_ip_exception_cb(NULL, NULL);

	hsl_packet_fini();
	hook_unregister(zserv_client_close, zebra_packet_client_close);
}
