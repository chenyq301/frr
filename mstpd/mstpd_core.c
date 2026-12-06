// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR adapter for the mstpd protocol core.
 *
 * mstp.c / mstp.h are ported from https://github.com/mstpd/mstpd
 * (GPL-2.0-or-later), authors Vitalii Demianets, Srinivas Aji and
 * contributors.  The Linux bridge / ctl-socket / epoll layers are replaced
 * with FRR event, ZAPI and HAL code.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/filter.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "command.h"
#include "frrevent.h"
#include "hook.h"
#include "if.h"
#include "libfrr.h"
#include "log.h"
#include "memory.h"
#include "monotime.h"
#include "privs.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "mstpd.h"

DEFINE_MGROUP(MSTPD, "mstpd");
DEFINE_MTYPE_STATIC(MSTPD, MSTPD_PORT, "mstpd port");

struct event_loop *master;
struct zclient *mstpd_zclient;
struct mstpd_global mstpd_global = {
	.mode = protoMSTP,
	.priority = 32768,
	.hello_time = 2,
	.max_age = 20,
	.forward_delay = 15,
	.max_hops = 20,
	.tx_hold_count = 6,
	.revision = 0,
};
bridge_t *mstpd_bridge;
bool mstpd_debug;
bool mstpd_force_sync;
bool mstpd_broker_active;

struct mstpd_port_cfg *mstpd_ports;
static int mstpd_packet_fd = -1;
static struct event *mstpd_packet_event;
static struct event *mstpd_second_event;
static uint64_t mstpd_last_second_ms;
static uint8_t mstpd_bridge_mac[6];

int log_level = LOG_LEVEL_INFO;

/* -------------------------------------------------------------------------
 * mstpd logging glue
 * ------------------------------------------------------------------------- */

void vDprintf(int level, const char *fmt, va_list ap)
{
	char buf[1024];

	if (level > log_level && !mstpd_debug)
		return;

	vsnprintf(buf, sizeof(buf), fmt, ap);
	if (level == LOG_LEVEL_ERROR)
		zlog_err("MSTP: %s", buf);
	else if (level == LOG_LEVEL_INFO)
		zlog_info("MSTP: %s", buf);
	else
		zlog_debug("MSTP: %s", buf);
}

void Dprintf(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vDprintf(level, fmt, ap);
	va_end(ap);
}

/* -------------------------------------------------------------------------
 * Helpers
 * ------------------------------------------------------------------------- */

static uint32_t mstpd_fnv1a(const void *data, size_t len, uint32_t hash)
{
	const uint8_t *p = data;
	size_t i;

	for (i = 0; i < len; i++) {
		hash ^= p[i];
		hash *= 16777619u;
	}
	return hash;
}

static void mstpd_make_bridge_mac(void)
{
	char hostname[64] = "mstpd";
	uint32_t h;

	gethostname(hostname, sizeof(hostname) - 1);
	h = mstpd_fnv1a(hostname, strlen(hostname), 2166136261u);
	h = mstpd_fnv1a("mstpd-bridge", 12, h);
	mstpd_bridge_mac[0] = 0x02;
	mstpd_bridge_mac[1] = (h >> 24) & 0xff;
	mstpd_bridge_mac[2] = (h >> 16) & 0xff;
	mstpd_bridge_mac[3] = (h >> 8) & 0xff;
	mstpd_bridge_mac[4] = h & 0xff;
	mstpd_bridge_mac[5] = (h >> 4) & 0xff;
}

static bool mstpd_kernel_link_up(const char *name)
{
	char path[128], buf[8];
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0)
			return buf[0] == '1';
	}
	return false;
}

static uint16_t mstpd_port_number(const char *name, uint32_t ifindex)
{
	uint16_t n = ifindex & 0xffff;

	if (n)
		return n;
	n = mstpd_fnv1a(name, strlen(name), 0) & 0xffff;
	return n ? n : 1;
}

/* -------------------------------------------------------------------------
 * Port / VLAN config
 * ------------------------------------------------------------------------- */

struct mstpd_port_cfg *mstpd_port_find(const char *name)
{
	struct mstpd_port_cfg *port;

	for (port = mstpd_ports; port; port = port->next)
		if (!strcmp(port->name, name))
			return port;
	return NULL;
}

struct mstpd_port_cfg *mstpd_port_get(const char *name)
{
	struct mstpd_port_cfg *port;

	port = mstpd_port_find(name);
	if (port)
		return port;

	port = XCALLOC(MTYPE_MSTPD_PORT, sizeof(*port));
	snprintf(port->name, sizeof(port->name), "%s", name);
	port->p2p = p2pAuto;
	port->port_priority = 128;
	port->configured = true;
	port->next = mstpd_ports;
	mstpd_ports = port;
	return port;
}

void mstpd_port_delete(struct mstpd_port_cfg *port)
{
	struct mstpd_port_cfg **prev;

	if (!port)
		return;

	if (port->prt && mstpd_bridge)
		MSTP_IN_delete_port(port->prt);
	port->prt = NULL;

	prev = &mstpd_ports;
	while (*prev) {
		if (*prev == port) {
			*prev = port->next;
			XFREE(MTYPE_MSTPD_PORT, port);
			return;
		}
		prev = &(*prev)->next;
	}
}

void mstpd_vlan_map_set(struct mstpd_msti *msti, uint16_t vlan)
{
	if (!msti || vlan < 1 || vlan > MSTPD_MAX_VLAN)
		return;
	msti->vlan_map[vlan / 8] |= (1u << (vlan % 8));
}

void mstpd_vlan_map_clear(struct mstpd_msti *msti, uint16_t vlan)
{
	if (!msti || vlan < 1 || vlan > MSTPD_MAX_VLAN)
		return;
	msti->vlan_map[vlan / 8] &= ~(1u << (vlan % 8));
}

bool mstpd_vlan_map_test(const struct mstpd_msti *msti, uint16_t vlan)
{
	if (!msti || vlan < 1 || vlan > MSTPD_MAX_VLAN)
		return false;
	return !!(msti->vlan_map[vlan / 8] & (1u << (vlan % 8)));
}

uint16_t mstpd_vlan_to_mstid(uint16_t vlan)
{
	int i;

	for (i = 1; i <= MAX_STANDARD_MSTIS; i++)
		if (mstpd_global.msti[i].used &&
		    mstpd_vlan_map_test(&mstpd_global.msti[i], vlan))
			return mstpd_global.msti[i].mstid;
	return 0;
}

/* -------------------------------------------------------------------------
 * Core configuration
 * ------------------------------------------------------------------------- */

static void mstpd_set_cist_config(void)
{
	CIST_BridgeConfig cfg;

	memset(&cfg, 0, sizeof(cfg));
	cfg.set_protocol_version = true;
	cfg.protocol_version = mstpd_global.mode;
	cfg.set_bridge_max_age = true;
	cfg.bridge_max_age = mstpd_global.max_age;
	cfg.set_bridge_forward_delay = true;
	cfg.bridge_forward_delay = mstpd_global.forward_delay;
	cfg.set_bridge_hello_time = true;
	cfg.bridge_hello_time = mstpd_global.hello_time;
	cfg.set_max_hops = true;
	cfg.max_hops = mstpd_global.max_hops;
	cfg.set_tx_hold_count = true;
	cfg.tx_hold_count = mstpd_global.tx_hold_count;
	cfg.set_bridge_ageing_time = true;
	cfg.bridge_ageing_time = 300;
	(void)MSTP_IN_set_cist_bridge_config(mstpd_bridge, &cfg);
}

static void mstpd_update_vlan_maps(void)
{
	__u16 vids2fids[MAX_VID + 1];
	__u16 fids2mstids[MAX_FID + 1];
	uint16_t vid, mstid;
	int i;

	memset(vids2fids, 0, sizeof(vids2fids));
	memset(fids2mstids, 0, sizeof(fids2mstids));

	for (vid = 1; vid <= MAX_VID; vid++)
		vids2fids[vid] = vid;

	for (vid = 1; vid <= MAX_VID; vid++) {
		mstid = mstpd_vlan_to_mstid(vid);
		fids2mstids[vid] = mstid;
	}

	(void)MSTP_IN_set_all_vids2fids(mstpd_bridge, vids2fids);
	if (MSTP_IN_set_all_fids2mstids(mstpd_bridge, fids2mstids) == false) {
		/* Some MSTID is not created yet; create the configured ones. */
		for (i = 1; i <= MAX_STANDARD_MSTIS; i++)
			if (mstpd_global.msti[i].used)
				(void)MSTP_IN_create_msti(mstpd_bridge,
							  mstpd_global.msti[i].mstid);
		(void)MSTP_IN_set_all_fids2mstids(mstpd_bridge, fids2mstids);
	}
}

static void mstpd_create_configured_mstis(void)
{
	int i;

	for (i = 1; i <= MAX_STANDARD_MSTIS; i++)
		if (mstpd_global.msti[i].used)
			(void)MSTP_IN_create_msti(mstpd_bridge,
						  mstpd_global.msti[i].mstid);
}

void mstpd_port_refresh(struct mstpd_port_cfg *port)
{
	struct interface *ifp;
	struct ifreq ifr;
	int s;

	if (!port)
		return;

	ifp = if_lookup_by_name(port->name, VRF_DEFAULT);
	if (ifp && ifp->ifindex != IFINDEX_INTERNAL) {
		port->ifindex = ifp->ifindex;
		if (ifp->hw_addr_len == 6)
			memcpy(port->mac, ifp->hw_addr, 6);
	} else {
		port->ifindex = if_nametoindex(port->name);
		s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s",
				 port->name);
			if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0)
				memcpy(port->mac, ifr.ifr_hwaddr.sa_data, 6);
			close(s);
		}
	}

	port->up = mstpd_kernel_link_up(port->name);
	port->speed = 1000;
	port->duplex = 1;
}

void mstpd_port_apply(struct mstpd_port_cfg *port)
{
	CIST_PortConfig ccfg;
	MSTI_PortConfig mcfg;
	per_tree_port_t *ptp;
	uint16_t portno;
	int i;

	if (!port)
		return;

	mstpd_port_refresh(port);
	if (!mstpd_bridge || !port->ifindex)
		return;

	if (!port->prt) {
		port->prt = calloc(1, sizeof(*port->prt));
		if (!port->prt)
			return;
		port->prt->bridge = mstpd_bridge;
		snprintf(port->prt->sysdeps.name,
			 sizeof(port->prt->sysdeps.name), "%s", port->name);
		port->prt->sysdeps.if_index = port->ifindex;
		memcpy(port->prt->sysdeps.macaddr, port->mac, 6);
		port->prt->sysdeps.up = false;
		portno = mstpd_port_number(port->name, port->ifindex);
		if (!MSTP_IN_port_create_and_add_tail(port->prt, portno)) {
			free(port->prt);
			port->prt = NULL;
			return;
		}
	}

	port->prt->sysdeps.if_index = port->ifindex;
	memcpy(port->prt->sysdeps.macaddr, port->mac, 6);
	port->prt->sysdeps.up = port->up;
	port->prt->sysdeps.speed = port->speed;
	port->prt->sysdeps.duplex = port->duplex;

	memset(&ccfg, 0, sizeof(ccfg));
	ccfg.set_admin_external_port_path_cost = true;
	ccfg.admin_external_port_path_cost = port->path_cost;
	ccfg.set_admin_p2p = true;
	ccfg.admin_p2p = port->p2p;
	ccfg.set_admin_edge_port = true;
	ccfg.admin_edge_port = port->edge_port;
	ccfg.set_auto_edge_port = true;
	ccfg.auto_edge_port = true;
	ccfg.set_restricted_role = true;
	ccfg.restricted_role = port->root_guard;
	ccfg.set_restricted_tcn = false;
	ccfg.set_bpdu_guard_port = true;
	ccfg.bpdu_guard_port = port->bpdu_guard;
	ccfg.set_bpdu_filter_port = true;
	ccfg.bpdu_filter_port = port->bpdu_filter;
	ccfg.set_network_port = true;
	ccfg.network_port = port->network_port;
	ccfg.set_dont_txmt = true;
	ccfg.dont_txmt = port->dont_tx;
	(void)MSTP_IN_set_cist_port_config(port->prt, &ccfg);

	memset(&mcfg, 0, sizeof(mcfg));
	mcfg.set_port_priority = true;
	mcfg.port_priority = port->port_priority / 16;
	mcfg.set_admin_internal_port_path_cost = true;
	mcfg.admin_internal_port_path_cost = port->path_cost;

	i = 0;
	list_for_each_entry(ptp, &port->prt->trees, port_list) {
		(void)MSTP_IN_set_msti_port_config(ptp, &mcfg);
		i++;
	}

	MSTP_IN_set_port_enable(port->prt, port->up, port->speed,
				port->duplex);
}

static void mstpd_apply_config_internal(bool apply_ports)
{
	int i;

	zlog_debug("MSTP: apply config full_ports=%s",
		   apply_ports ? "yes" : "no");

	if (!mstpd_global.enabled) {
		if (mstpd_bridge)
			MSTP_IN_set_bridge_enable(mstpd_bridge, false);
		return;
	}

	if (!mstpd_bridge) {
		mstpd_make_bridge_mac();
		mstpd_bridge = calloc(1, sizeof(*mstpd_bridge));
		if (!mstpd_bridge)
			return;
		snprintf(mstpd_bridge->sysdeps.name,
			 sizeof(mstpd_bridge->sysdeps.name), "mstpd");
		memcpy(mstpd_bridge->sysdeps.macaddr, mstpd_bridge_mac, 6);
		mstpd_bridge->sysdeps.up = true;
		mstpd_bridge->stp_enabled = true;
		if (!MSTP_IN_bridge_create(mstpd_bridge, mstpd_bridge_mac)) {
			free(mstpd_bridge);
			mstpd_bridge = NULL;
			return;
		}
	}

	mstpd_set_cist_config();

	if (mstpd_global.region_name_set || mstpd_global.revision_set)
		MSTP_IN_set_mst_config_id(mstpd_bridge, mstpd_global.revision,
					  (uint8_t *)mstpd_global.region_name);

	mstpd_create_configured_mstis();

	(void)MSTP_IN_set_msti_bridge_config(
		GET_CIST_TREE(mstpd_bridge), mstpd_global.priority / 4096);
	for (i = 1; i <= MAX_STANDARD_MSTIS; i++)
		if (mstpd_global.msti[i].used) {
			tree_t *tree;
			__be16 mstid = __cpu_to_be16(mstpd_global.msti[i].mstid);

			list_for_each_entry(tree, &mstpd_bridge->trees,
					    bridge_list) {
				if (tree->MSTID == mstid) {
					(void)MSTP_IN_set_msti_bridge_config(
						tree,
						mstpd_global.msti[i].priority);
					break;
				}
			}
		}

	mstpd_update_vlan_maps();

	if (apply_ports)
		for (struct mstpd_port_cfg *port = mstpd_ports; port;
		     port = port->next)
			if (port->configured)
				mstpd_port_apply(port);

	MSTP_IN_set_bridge_enable(mstpd_bridge, true);
	mstpd_sync_vlan_map();
	mstpd_force_sync = true;
	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		bool was_up;

		if (!port->configured)
			continue;
		was_up = port->up;
		mstpd_port_refresh(port);
		if (port->prt && was_up != port->up)
			MSTP_IN_set_port_enable(port->prt, port->up,
						port->speed, port->duplex);
		mstpd_sync_port_state(port);
	}
	mstpd_force_sync = false;
}

void mstpd_apply_config(void)
{
	mstpd_apply_config_internal(true);
}

void mstpd_apply_bridge_config(void)
{
	mstpd_apply_config_internal(false);
}

/* -------------------------------------------------------------------------
 * BPDU socket
 * ------------------------------------------------------------------------- */

struct mstpd_llc_hdr {
	uint8_t dst[6];
	uint8_t src[6];
	uint16_t len;
	uint8_t dsap;
	uint8_t ssap;
	uint8_t ctrl;
} __attribute__((packed));

static const uint8_t mstpd_bpdu_dst[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x00};

static void mstpd_caps_raise(void)
{
	extern struct zebra_privs_t mstpd_privs;

	if (mstpd_privs.change)
		(void)mstpd_privs.change(ZPRIVS_RAISE);
}

static void mstpd_caps_lower(void)
{
	extern struct zebra_privs_t mstpd_privs;

	if (mstpd_privs.change)
		(void)mstpd_privs.change(ZPRIVS_LOWER);
}

void MSTP_OUT_tx_bpdu(port_t *prt, bpdu_t *bpdu, int size)
{
	struct mstpd_llc_hdr hdr;
	uint8_t frame[1600];
	struct sockaddr_ll sll;
	size_t total;

	if (!prt || !bpdu || mstpd_packet_fd < 0 || size <= 0)
		return;

	memset(&hdr, 0, sizeof(hdr));
	memcpy(hdr.dst, mstpd_bpdu_dst, 6);
	memcpy(hdr.src, prt->sysdeps.macaddr, 6);
	hdr.len = htons(3 + size);
	hdr.dsap = 0x42;
	hdr.ssap = 0x42;
	hdr.ctrl = 0x03;

	total = sizeof(hdr) + size;
	if (total > sizeof(frame))
		return;

	memcpy(frame, &hdr, sizeof(hdr));
	memcpy(frame + sizeof(hdr), bpdu, size);

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_802_2);
	sll.sll_ifindex = prt->sysdeps.if_index;
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, mstpd_bpdu_dst, 6);

	mstpd_caps_raise();
	(void)sendto(mstpd_packet_fd, frame, total, 0,
		     (struct sockaddr *)&sll, sizeof(sll));
	mstpd_caps_lower();

	if (mstpd_debug)
		zlog_debug("mstpd: TX BPDU ifindex=%u len=%zu",
			   prt->sysdeps.if_index, total);
	prt->num_tx_bpdu++;
}

void MSTP_OUT_set_state(per_tree_port_t *ptp, int new_state)
{
	if (!ptp)
		return;
	ptp->state = new_state;
	mstpd_sync_port_state(ptp->port ? mstpd_port_find(ptp->port->sysdeps.name)
					: NULL);
}

void MSTP_OUT_flush_all_fids(per_tree_port_t *ptp)
{
	struct mstpd_port_cfg *port;

	if (!ptp)
		return;
	port = mstpd_port_find(ptp->port->sysdeps.name);
	if (port)
		mstpd_send_fdb_flush(port, __be16_to_cpu(ptp->MSTID));
	MSTP_IN_all_fids_flushed(ptp);
}

void MSTP_OUT_set_ageing_time(port_t *prt, unsigned int ageingTime)
{
	(void)prt;
	(void)ageingTime;
}

void MSTP_OUT_shutdown_port(port_t *prt)
{
	if (!prt)
		return;
	MSTP_IN_set_port_enable(prt, false, 0, 0);
}

void mstpd_bpdu_rx(uint32_t ifindex, const uint8_t *data, size_t len)
{
	struct mstpd_llc_hdr *h;
	struct mstpd_port_cfg *port;
	unsigned int l;

	if (!data || len < sizeof(*h))
		return;
	h = (struct mstpd_llc_hdr *)data;
	if (memcmp(h->dst, mstpd_bpdu_dst, 6) != 0)
		return;
	l = ntohs(h->len);
	if (l < 3 || l > len - ETH_HLEN)
		return;
	if (h->dsap != 0x42 || h->ssap != 0x42 || (h->ctrl & 0x03) != 0x03)
		return;

	for (port = mstpd_ports; port; port = port->next)
		if (port->ifindex == ifindex && port->prt)
			break;
	if (!port || !port->prt || !port->up)
		return;

	if (mstpd_debug)
		zlog_debug("mstpd: RX BPDU ifindex=%u len=%zu", ifindex, len);
	MSTP_IN_rx_bpdu(port->prt, (bpdu_t *)(data + sizeof(*h)),
			l - 3);
	mstpd_sync_port_state(port);
}

static void mstpd_packet_read(struct event *event)
{
	uint8_t buf[2048];
	struct sockaddr_ll from;
	socklen_t fromlen;
	ssize_t n;

	(void)event;
	for (;;) {
		fromlen = sizeof(from);
		n = recvfrom(mstpd_packet_fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &fromlen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			break;
		}
		if (from.sll_pkttype == PACKET_OUTGOING)
			continue;
		if (mstpd_broker_active)
			continue;
		mstpd_bpdu_rx(from.sll_ifindex, buf, n);
	}
	event_add_read(master, mstpd_packet_read, NULL, mstpd_packet_fd,
		       &mstpd_packet_event);
}

void mstpd_packet_init(void)
{
	struct sock_fprog prog;
	struct sock_filter filter[] = {
		{0x28, 0, 0, 0x0000000c}, /* ld [12] */
		{0x25, 3, 0, 0x000005dc}, /* jgt ETH_P_802_2 -> drop */
		{0x30, 0, 0, 0x0000000e}, /* ldb [14] */
		{0x15, 0, 1, 0x00000042}, /* jeq SAP 0x42 */
		{0x6, 0, 0, 0x00000400},  /* accept */
		{0x6, 0, 0, 0x00000000},  /* drop */
	};

	mstpd_caps_raise();
	mstpd_packet_fd = socket(AF_PACKET,
				 SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
				 htons(ETH_P_ALL));
	mstpd_caps_lower();
	if (mstpd_packet_fd < 0) {
		zlog_err("mstpd: cannot open AF_PACKET socket: %s",
			 strerror(errno));
		return;
	}

	prog.len = sizeof(filter) / sizeof(filter[0]);
	prog.filter = filter;
	(void)setsockopt(mstpd_packet_fd, SOL_SOCKET, SO_ATTACH_FILTER,
			 &prog, sizeof(prog));
	event_add_read(master, mstpd_packet_read, NULL, mstpd_packet_fd,
		       &mstpd_packet_event);
}

void mstpd_packet_fini(void)
{
	if (mstpd_packet_event)
		event_cancel(&mstpd_packet_event);
	if (mstpd_packet_fd >= 0)
		close(mstpd_packet_fd);
	mstpd_packet_fd = -1;
}

static uint64_t mstpd_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void mstpd_tick(struct event *event)
{
	uint64_t now = mstpd_now_ms();

	(void)event;
	if (mstpd_bridge && mstpd_global.enabled &&
	    now - mstpd_last_second_ms >= 1000) {
		MSTP_IN_one_second(mstpd_bridge);
		mstpd_last_second_ms = now;
	}

	for (struct mstpd_port_cfg *port = mstpd_ports; port;
	     port = port->next) {
		bool was_up;

		if (!port->configured)
			continue;
		was_up = port->up;
		mstpd_port_refresh(port);
		if (port->prt && was_up != port->up)
			MSTP_IN_set_port_enable(port->prt, port->up,
						port->speed, port->duplex);
		mstpd_sync_port_state(port);
	}

	mstpd_second_event = NULL;
	event_add_timer_msec(master, mstpd_tick, NULL, 100,
			     &mstpd_second_event);
}

void mstpd_core_start(void)
{
	mstpd_packet_init();
	mstpd_last_second_ms = mstpd_now_ms();
	event_add_timer_msec(master, mstpd_tick, NULL, 100,
			     &mstpd_second_event);
}
