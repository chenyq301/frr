// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * lacpd - IEEE 802.1AX Link Aggregation Control Protocol daemon.
 *
 * The daemon owns the LACP control plane only.  It receives interface state
 * from zebra through ZAPI, runs one protocol instance per aggregator, sends
 * and receives LACPDUs on the member ports, and reports the resulting member
 * state back to zebra.  Zebra programs the forwarding plane (Linux bond)
 * through the switch HAL.
 */

#include <zebra.h>

#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/if_tun.h>
#include <net/if_arp.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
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
#include "sigevent.h"
#include "stream.h"
#include "lib/version.h"
#include "vrf.h"
#include "zclient.h"

#include "lacpd.h"

/*
 * LACP 报文的 HSL 直连通道（用户确认：不经过 zebra，不走 ZAPI packet broker）。
 *
 *   收（VPP -> lacpd）：
 *     lacpd 绑定 UNIX socket {sockdir}/lacpd-lacp.sock；
 *     hsl_packet_rx（zebra 进程）在策略判定后经 hsl_packet_lacp_deliver
 *     用 AF_UNIX SOCK_DGRAM 发来一帧（hsl_packet_lacp_wire_hdr + 以太帧），
 *     本进程 event 回调读后走 lacpd_port_rx_frame -> 状态机。
 *   发（lacpd -> VPP）：
 *     lacpd_send_pdu 组装以太帧后经 AF_UNIX SOCK_DGRAM 发往
 *     {sockdir}/hsl-lacp.sock（zebra 进程 hsl_packet_lacpd_tx_recv 读后
 *     hsl_packet_send -> hsai_pkt_tx -> vpp_sdk_packet_tx -> VPP）。
 *
 * 成员口不再开 AF_PACKET socket（不再由内核收发 LACPDU）。
 * socket 目录默认 /run/frr，可用环境变量 FRR_LACP_SOCK_DIR 覆盖。
 * 线格式与 hsl/hsl_packet_lacpd.h 保持一致（此处不 include HSL 头，
 * lacpd 是独立守护进程，只共享常量定义）。
 */
#define LACPD_LACP_SOCK_DIR_DEFAULT "/run/frr"
#define LACPD_LACP_SOCK_DIR_ENV "FRR_LACP_SOCK_DIR"
#define LACPD_LACP_HSL_SOCK_NAME "hsl-lacp.sock"
#define LACPD_LACP_LACPD_SOCK_NAME "lacpd-lacp.sock"
#define LACPD_LACP_WIRE_MAX (2048 + 16)

struct lacpd_lacp_wire_hdr {
	uint32_t port_index;
	uint32_t len;
};

/* HSL 直连通道（lacpd 侧）：接收 socket（HSL -> lacpd）与发送 socket。 */
static int lacpd_lacp_rx_fd = -1;
static struct event *lacpd_lacp_rx_event;
static char lacpd_lacp_rx_path[108];
static int lacpd_lacp_tx_fd = -1;
static uint64_t lacpd_lacp_rx_pdus;
static uint64_t lacpd_lacp_tx_pdus;
static uint64_t lacpd_lacp_rx_drop;
static uint64_t lacpd_lacp_tx_drop;

static const char *lacpd_lacp_sock_dir(void)
{
	const char *dir = getenv(LACPD_LACP_SOCK_DIR_ENV);

	if (dir && dir[0])
		return dir;
	return LACPD_LACP_SOCK_DIR_DEFAULT;
}

static int lacpd_lacp_sock_path(const char *name, char *buf, size_t buflen)
{
	int n = snprintf(buf, buflen, "%s/%s", lacpd_lacp_sock_dir(), name);

	if (n < 0 || (size_t)n >= buflen)
		return -1;
	return 0;
}

static int lacpd_lacp_fill_addr(struct sockaddr_un *addr, const char *path)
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

DEFINE_MGROUP(LACPD, "lacpd");
DEFINE_MTYPE_STATIC(LACPD, LACPD_PORT, "lacpd port");
DEFINE_MTYPE_STATIC(LACPD, LACPD_GROUP, "lacpd group");

struct event_loop *master;
struct zclient *lacpd_zclient;
struct lacpd_global lacpd_global = {
	.system_priority = 32768,
	.system_id_set = false,
};
bool lacpd_debug = false;

static struct lacpd_port *lacpd_ports;
struct lacp_group *lacpd_groups;
static struct event *lacpd_tick_event;
static struct zebra_privs_t lacpd_privs;

struct lacpd_agg {
	int tap_fd;
	struct event *tap_event;
	uint32_t rr;
};

void lacpd_caps_raise(void)
{
	if (lacpd_privs.change)
		(void)lacpd_privs.change(ZPRIVS_RAISE);
}

void lacpd_caps_lower(void)
{
	if (lacpd_privs.change)
		(void)lacpd_privs.change(ZPRIVS_LOWER);
}

static void lacpd_port_refresh(struct lacpd_port *port);
static bool lacpd_enslave_guard_hit(const char *name);
static void lacpd_lacp_channel_init(void);
static void lacpd_lacp_channel_fini(void);
static void lacpd_send_pdu(void *aux, const void *pdu, size_t len);
static void lacpd_tap_read(struct event *event);
static struct lacpd_agg *lacpd_group_agg(struct lacp_group *group);

/* -------------------------------------------------------------------------
 * Utility
 * ------------------------------------------------------------------------- */

static uint32_t lacpd_fnv1a(const void *data, size_t len, uint32_t hash)
{
	const uint8_t *p = data;
	size_t i;

	for (i = 0; i < len; i++) {
		hash ^= p[i];
		hash *= 16777619u;
	}

	return hash;
}

static void lacpd_default_system_id(const char *group_name, uint8_t sys_id[6])
{
	char hostname[64] = "lacpd";
	uint32_t h;

	gethostname(hostname, sizeof(hostname) - 1);
	h = lacpd_fnv1a(hostname, strlen(hostname), 2166136261u);
	h = lacpd_fnv1a(group_name, strlen(group_name), h);

	sys_id[0] = 0x02; /* locally administered, unicast */
	sys_id[1] = (h >> 24) & 0xff;
	sys_id[2] = (h >> 16) & 0xff;
	sys_id[3] = (h >> 8) & 0xff;
	sys_id[4] = h & 0xff;
	sys_id[5] = (h >> 8) & 0xff;

	if (!memcmp(sys_id, "\0\0\0\0\0\0", 6))
		sys_id[5] = 1;
}

static void lacpd_get_system_id(const char *group_name, uint8_t sys_id[6])
{
	if (lacpd_global.system_id_set) {
		memcpy(sys_id, lacpd_global.system_id, 6);
		return;
	}

	lacpd_default_system_id(group_name, sys_id);
}

static uint64_t lacpd_now_ms(void)
{
	return monotime_ns() / 1000000ULL;
}

/* -------------------------------------------------------------------------
 * Userspace aggregation dataplane (TAP + member raw sockets)
 * ------------------------------------------------------------------------- */

static struct lacpd_agg *lacpd_group_agg(struct lacp_group *group)
{
	return group ? group->aux : NULL;
}

static void lacpd_tap_read(struct event *event)
{
	struct lacp_group *group = EVENT_ARG(event);
	struct lacpd_agg *agg = lacpd_group_agg(group);
	uint8_t buf[2048];
	ssize_t n;

	if (!agg || agg->tap_fd < 0)
		return;

	/*
	 * 旧 userspace TAP 数据面已废弃（agg 归 zebra/HSL/VPP，LACP 报文走
	 * HSL 直连通道，成员口不再有 AF_PACKET socket）：读到的帧直接丢弃。
	 */
	for (;;) {
		n = read(agg->tap_fd, buf, sizeof(buf));
		if (n <= 0) {
			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				break;
			if (n < 0 && errno == EINTR)
				continue;
			break;
		}
	}

	event_add_read(master, lacpd_tap_read, group, agg->tap_fd,
		       &agg->tap_event);
}

static int lacpd_tap_create(struct lacp_group *group)
{
	struct lacpd_agg *agg;
	struct ifreq ifr;
	int fd, s;

	if (!group)
		return -1;

	agg = XCALLOC(MTYPE_LACPD_GROUP, sizeof(*agg));
	agg->tap_fd = -1;

	lacpd_caps_raise();
	fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	lacpd_caps_lower();
	if (fd < 0) {
		zlog_warn("lacpd: cannot open /dev/net/tun for %s: %s",
			  group->name, strerror(errno));
		XFREE(MTYPE_LACPD_GROUP, agg);
		return -1;
	}

	memset(&ifr, 0, sizeof(ifr));
	ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", group->name);
	lacpd_caps_raise();
	if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
		lacpd_caps_lower();
		zlog_warn("lacpd: TUNSETIFF %s failed: %s", group->name,
			  strerror(errno));
		close(fd);
		XFREE(MTYPE_LACPD_GROUP, agg);
		return -1;
	}
	lacpd_caps_lower();

	lacpd_caps_raise();
	s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (s >= 0) {
		memset(&ifr, 0, sizeof(ifr));
		snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", group->name);
		ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
		memcpy(ifr.ifr_hwaddr.sa_data, group->sys_id, 6);
		(void)ioctl(s, SIOCSIFHWADDR, &ifr);
		ifr.ifr_mtu = 1500;
		(void)ioctl(s, SIOCSIFMTU, &ifr);
		if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
			ifr.ifr_flags |= IFF_UP;
			(void)ioctl(s, SIOCSIFFLAGS, &ifr);
		}
		close(s);
	}
	lacpd_caps_lower();

	agg->tap_fd = fd;
	group->aux = agg;
	event_add_read(master, lacpd_tap_read, group, fd, &agg->tap_event);

	zlog_info("lacpd: userspace aggregation tap %s ready", group->name);
	return 0;
}

static void lacpd_tap_destroy(struct lacp_group *group)
{
	struct lacpd_agg *agg = lacpd_group_agg(group);

	if (!agg)
		return;

	event_cancel(&agg->tap_event);
	if (agg->tap_fd >= 0)
		close(agg->tap_fd);
	XFREE(MTYPE_LACPD_GROUP, agg);
	group->aux = NULL;
}

/* -------------------------------------------------------------------------
 * Port database
 * ------------------------------------------------------------------------- */

struct lacpd_port *lacpd_port_find(const char *name)
{
	struct lacpd_port *port;

	for (port = lacpd_ports; port; port = port->next)
		if (!strcmp(port->name, name))
			return port;

	return NULL;
}

struct lacpd_port *lacpd_port_get(const char *name)
{
	struct lacpd_port *port;

	port = lacpd_port_find(name);
	if (port)
		return port;

	port = XCALLOC(MTYPE_LACPD_PORT, sizeof(*port));
	snprintf(port->name, sizeof(port->name), "%s", name);
	port->active = true;
	port->fast = false; /* Cisco default: normal (30s) */
	port->mode = LACPD_LAG_ACTIVE;
	port->port_priority = 32768;
	port->next = lacpd_ports;
	lacpd_ports = port;

	lacpd_port_refresh(port);
	return port;
}

void lacpd_port_delete(struct lacpd_port *port)
{
	struct lacpd_port **prev;

	if (!port)
		return;

	if (port->group) {
		/* 数据面归 zebra：if (port->group->static_mode)
		 *	(void)lacpd_bond_release(port->name); */
		lacp_member_del(port->group, port);
		port->group->changed = true;
		port->group = NULL;
	}

	prev = &lacpd_ports;
	while (*prev) {
		if (*prev == port) {
			*prev = port->next;
			XFREE(MTYPE_LACPD_PORT, port);
			return;
		}
		prev = &(*prev)->next;
	}
}

static const char *lacpd_mode_name(enum lacpd_lag_mode mode)
{
	switch (mode) {
	case LACPD_LAG_STATIC:
		return "on";
	case LACPD_LAG_ACTIVE:
		return "active";
	case LACPD_LAG_PASSIVE:
		return "passive";
	}
	return "unknown";
}

static void lacpd_port_remove_from_group(struct lacpd_port *port)
{
	if (!port || !port->group)
		return;

	lacp_member_del(port->group, port);
	port->group->changed = true;
	/* 数据面归 zebra：if (port->group->static_mode)
	 *	(void)lacpd_bond_release(port->name); */
	port->group = NULL;
}

bool lacpd_port_join(struct lacpd_port *port, uint16_t group_id,
		     enum lacpd_lag_mode mode)
{
	struct lacp_group *group;
	char name[IFNAMSIZ];
	bool is_static = mode == LACPD_LAG_STATIC;

	if (!port)
		return false;

	snprintf(name, sizeof(name), "agg%u", group_id);
	group = lacpd_group_find(name);
	if (group) {
		if (group->static_mode != is_static) {
			zlog_err("lacpd: %s: cannot mix static and LACP members in %s",
				 port->name, name);
			return false;
		}
		if (!is_static &&
		    group->active != (mode == LACPD_LAG_ACTIVE)) {
			zlog_err("lacpd: %s: LACP mode mismatch in %s",
				 port->name, name);
			return false;
		}
	}

	/* Moving between groups: drop the old membership first. */
	if (port->group && strcmp(port->group->name, name))
		lacpd_port_remove_from_group(port);

	snprintf(port->aggregator, sizeof(port->aggregator), "%s", name);
	port->group_id = group_id;
	port->mode = mode;
	port->active = mode == LACPD_LAG_ACTIVE;
	port->rejected = false;
	port->reject_reason[0] = '\0';

	lacpd_port_apply(port);
	if (port->rejected) {
		zlog_err("lacpd: %s rejected from %s: %s", port->name, name,
			 port->reject_reason);
		return false;
	}

	return true;
}

void lacpd_port_leave(struct lacpd_port *port)
{
	if (!port)
		return;

	lacpd_port_remove_from_group(port);
	/* 数据面归 zebra：(void)lacpd_bond_member_up(port->name); */
	port->aggregator[0] = '\0';
	port->group_id = 0;
	port->rejected = false;
	port->reject_reason[0] = '\0';
}

void lacpd_port_reject(struct lacpd_port *port, const char *reason)
{
	if (!port)
		return;

	port->rejected = true;
	snprintf(port->reject_reason, sizeof(port->reject_reason), "%s",
		 reason ? reason : "member profile mismatch");
	lacpd_port_remove_from_group(port);
	zlog_err("lacpd: member %s rejected: %s", port->name,
		 port->reject_reason);
}

void lacpd_port_apply(struct lacpd_port *port)
{
	struct lacp_group *group;
	struct lacp_member *member;
	uint16_t port_id, key;
	bool is_static;

	if (!port)
		return;

	lacpd_port_refresh(port);

	if (!port->aggregator[0] || port->rejected) {
		lacpd_port_remove_from_group(port);
		return;
	}

	group = lacpd_group_get(port->aggregator, port->mode);
	if (!group)
		return;

	is_static = group->static_mode;
	if (is_static != (port->mode == LACPD_LAG_STATIC)) {
		zlog_err("lacpd: %s: aggregation group %s mode mismatch",
			 port->name, group->name);
		port->rejected = true;
		snprintf(port->reject_reason, sizeof(port->reject_reason),
			 "static/LACP mode mismatch");
		return;
	}

	if (port->group && port->group != group) {
		lacp_member_del(port->group, port);
		port->group->changed = true;
	}
	port->group = group;
	if (!is_static)
		lacp_group_set_mode(group, port->active, port->fast);

	port_id = port->port_id;
	if (!port_id)
		port_id = port->ifindex ? (port->ifindex & 0xffff) : 1;
	if (!port_id)
		port_id = 1;

	key = port->key ? port->key : 1;

	member = lacp_member_add(group, port, port->name, port_id,
				 port->port_priority, key,
				 port->carrier_up);
	if (member)
		member->group->changed = true;

	/*
	 * 数据面归 zebra：静态组成员不在这里 enslave。
	 * LACP 报文经 HSL 直连通道收发（lacpd_lacp_channel_init 启动时
	 * 建立的 lacpd-lacp.sock），成员口不再开 per-port AF_PACKET socket。
	 */
}

void lacpd_port_show_config(struct vty *vty, const struct lacpd_port *port)
{
	if (!port || !port->aggregator[0])
		return;

	vty_out(vty, " interface %s\n", port->name);
	if (port->protocol_lacp)
		vty_out(vty, "  channel-protocol lacp\n");
	if (port->fast)
		vty_out(vty, "  lacp rate fast\n");
	if (port->port_priority != 32768)
		vty_out(vty, "  lacp port-priority %u\n",
			port->port_priority);
	vty_out(vty, "  channel-group %u mode %s\n", port->group_id,
		lacpd_mode_name(port->mode));
}

/* -------------------------------------------------------------------------
 * HSL LACP direct channel (lacpd <-> HSL, no zebra / no ZAPI broker)
 *
 * 收：HSL（zebra 进程 hsl_packet_rx）经 AF_UNIX 发来一帧：
 *     struct lacpd_lacp_wire_hdr { port_index(ifindex), len } + 以太帧
 *     -> lacpd_lacp_rx_read -> lacpd_port_rx_frame(ifindex, frame, len)
 * 发：lacpd_send_pdu 组装 128 字节 LACPDU 帧，经 AF_UNIX 发往
 *     hsl-lacp.sock（zebra 进程读后 hsl_packet_send -> hsai -> vpp-sdk -> VPP）。
 * 成员口 AF_PACKET socket 已不再使用（内核对 LACP 不再有参与路径）。
 * ------------------------------------------------------------------------- */

static void lacpd_lacp_rx_read(struct event *event);

static struct lacp_member *lacpd_port_member(struct lacpd_port *port)
{
	if (!port || !port->group)
		return NULL;
	return lacp_member_lookup(port->group, port);
}

/* 接收（HSL -> lacpd）：绑定 lacpd-lacp.sock 并挂事件循环。 */
static void lacpd_lacp_channel_init(void)
{
	struct sockaddr_un addr;
	char path[108];
	int fd;

	if (lacpd_lacp_rx_fd >= 0)
		return;
	if (lacpd_lacp_sock_path(LACPD_LACP_LACPD_SOCK_NAME, path,
				 sizeof(path)) < 0) {
		zlog_err("lacpd: LACP socket path too long (dir=%s)",
			 lacpd_lacp_sock_dir());
		return;
	}
	fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	if (fd < 0) {
		zlog_err("lacpd: LACP socket(AF_UNIX) failed: %s",
			 strerror(errno));
		return;
	}
	lacpd_caps_raise();
	unlink(path);
	if (lacpd_lacp_fill_addr(&addr, path) < 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		lacpd_caps_lower();
		zlog_err("lacpd: LACP bind %s failed: %s", path,
			 strerror(errno));
		close(fd);
		return;
	}
	lacpd_caps_lower();

	{
		int flags = fcntl(fd, F_GETFL, 0);

		if (flags >= 0)
			(void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}

	lacpd_lacp_rx_fd = fd;
	snprintf(lacpd_lacp_rx_path, sizeof(lacpd_lacp_rx_path), "%s", path);
	event_add_read(master, lacpd_lacp_rx_read, NULL, fd,
		       &lacpd_lacp_rx_event);
	zlog_info("lacpd: HSL LACP direct channel ready path=%s (no AF_PACKET, no ZAPI broker)",
		  lacpd_lacp_rx_path);
}

static void lacpd_lacp_channel_fini(void)
{
	event_cancel(&lacpd_lacp_rx_event);
	if (lacpd_lacp_rx_fd >= 0) {
		close(lacpd_lacp_rx_fd);
		lacpd_lacp_rx_fd = -1;
	}
	if (lacpd_lacp_rx_path[0]) {
		unlink(lacpd_lacp_rx_path);
		lacpd_lacp_rx_path[0] = '\0';
	}
	if (lacpd_lacp_tx_fd >= 0) {
		close(lacpd_lacp_tx_fd);
		lacpd_lacp_tx_fd = -1;
	}
}

static void lacpd_lacp_rx_read(struct event *event)
{
	uint8_t buf[LACPD_LACP_WIRE_MAX];
	struct lacpd_lacp_wire_hdr hdr;
	const uint8_t *frame;
	size_t flen;

	lacpd_lacp_rx_event = NULL;
	if (lacpd_lacp_rx_fd < 0)
		return;

	for (;;) {
		ssize_t n;

		n = recv(lacpd_lacp_rx_fd, buf, sizeof(buf), 0);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			zlog_warn("lacpd: LACP recv failed: %s",
				  strerror(errno));
			break;
		}
		if ((size_t)n < sizeof(hdr)) {
			lacpd_lacp_rx_drop++;
			continue;
		}
		memcpy(&hdr, buf, sizeof(hdr));
		frame = buf + sizeof(hdr);
		flen = (size_t)n - sizeof(hdr);
		if (hdr.port_index == 0 || hdr.len != flen) {
			lacpd_lacp_rx_drop++;
			zlog_debug("lacpd: malformed HSL LACP frame port=%u len=%u actual=%zu",
				   hdr.port_index, hdr.len, flen);
			continue;
		}
		lacpd_lacp_rx_pdus++;
		lacpd_port_rx_frame(hdr.port_index, frame, flen);
	}

	if (lacpd_lacp_rx_fd >= 0)
		event_add_read(master, lacpd_lacp_rx_read, NULL,
			       lacpd_lacp_rx_fd, &lacpd_lacp_rx_event);
}

static struct lacpd_port *lacpd_port_by_ifindex(uint32_t ifindex)
{
	struct lacpd_port *port;

	for (port = lacpd_ports; port; port = port->next)
		if (port->ifindex == ifindex)
			return port;
	return NULL;
}

/*
 * 接收一帧 LACPDU（port_index = 成员口 Linux ifindex，frame = 完整以太帧）。
 * 由 HSL 直连通道回调调用（lacpd_lacp_rx_read）。
 */
void lacpd_port_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len)
{
	struct lacpd_port *port;
	struct lacp_member *member;

	if (!frame || len < LACP_FRAME_LEN)
		return;
	if (ntohs(*(const uint16_t *)(frame + 12)) != LACP_ETH_TYPE)
		return;

	port = lacpd_port_by_ifindex(ifindex);
	if (!port) {
		if (lacpd_debug)
			zlog_debug("lacpd: RX LACPDU unknown ifindex=%u len=%zu",
				   ifindex, len);
		return;
	}
	member = lacpd_port_member(port);
	if (!member)
		return;

	if (lacpd_debug) {
		struct lacp_pdu *pdu = (struct lacp_pdu *)(frame + 14);

		zlog_debug("lacpd: RX LACPDU %s ifindex=%u len=%zu actor=%02x:%02x:%02x:%02x:%02x:%02x key=%u port=%u state=0x%02x",
			   port->name, ifindex, len, pdu->actor.sys_id[0],
			   pdu->actor.sys_id[1], pdu->actor.sys_id[2],
			   pdu->actor.sys_id[3], pdu->actor.sys_id[4],
			   pdu->actor.sys_id[5], ntohs(pdu->actor.key),
			   ntohs(pdu->actor.port_id), pdu->actor.state);
	}

	if (lacp_member_rx(member, (struct lacp_pdu *)(frame + 14),
			   lacpd_now_ms()))
		port->group->changed = true;
}

/* 发送（lacpd -> HSL）：经 AF_UNIX SOCK_DGRAM 发给 zebra 进程的 hsl-lacp.sock。 */
static void lacpd_send_pdu(void *aux, const void *pdu, size_t len)
{
	struct lacpd_port *port = aux;
	struct sockaddr_un addr;
	struct lacpd_lacp_wire_hdr hdr;
	uint8_t buf[sizeof(hdr) + LACP_FRAME_LEN];
	uint8_t *frame = buf + sizeof(hdr);
	char path[108];
	ssize_t n;
	int ret;

	if (!port || !port->ifindex || len != LACP_PDU_LEN)
		return;

	if (lacpd_lacp_sock_path(LACPD_LACP_HSL_SOCK_NAME, path,
				 sizeof(path)) < 0 ||
	    lacpd_lacp_fill_addr(&addr, path) < 0) {
		lacpd_lacp_tx_drop++;
		return;
	}
	if (lacpd_lacp_tx_fd < 0) {
		lacpd_lacp_tx_fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (lacpd_lacp_tx_fd < 0) {
			lacpd_lacp_tx_drop++;
			zlog_warn("lacpd: LACP socket(AF_UNIX tx) failed: %s",
				  strerror(errno));
			return;
		}
	}

	frame[0] = 0x01;
	frame[1] = 0x80;
	frame[2] = 0xc2;
	frame[3] = 0x00;
	frame[4] = 0x00;
	frame[5] = 0x02;
	memcpy(frame + 6, port->hw_addr, 6);
	frame[12] = (LACP_ETH_TYPE >> 8) & 0xff;
	frame[13] = LACP_ETH_TYPE & 0xff;
	memcpy(frame + 14, pdu, len);

	hdr.port_index = port->ifindex;
	hdr.len = LACP_FRAME_LEN;
	memcpy(buf, &hdr, sizeof(hdr));

	ret = (int)sendto(lacpd_lacp_tx_fd, buf, sizeof(hdr) + LACP_FRAME_LEN,
			  MSG_DONTWAIT, (struct sockaddr *)&addr,
			  sizeof(addr));
	if (ret != (int)(sizeof(hdr) + LACP_FRAME_LEN)) {
		lacpd_lacp_tx_drop++;
		zlog_warn("lacpd: TX LACPDU %s sendto(%s) failed: %s",
			  port->name, path,
			  ret < 0 ? strerror(errno) : "short write");
	} else {
		lacpd_lacp_tx_pdus++;
		if (lacpd_debug)
			zlog_debug("lacpd: TX LACPDU %s ifindex=%u len=%zu via HSL direct channel",
				   port->name, port->ifindex, LACP_FRAME_LEN);
	}
}

/* -------------------------------------------------------------------------
 * Interface integration
 * ------------------------------------------------------------------------- */

static bool lacpd_kernel_link_up(const char *name)
{
	char path[128];
	char buf[8];
	ssize_t n;
	int fd;

	/* sysfs exposes the netif carrier state reliably for veth, physical
	 * NICs and bond slaves.  SIOCGIFFLAGS does not carry IFF_LOWER_UP on
	 * all kernels, so prefer the sysfs carrier attribute. */
	snprintf(path, sizeof(path), "/sys/class/net/%s/carrier", name);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0)
			return buf[0] == '1';
	}

	/* Fallback for systems without sysfs. */
	struct ifreq ifr;
	int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

	if (s < 0)
		return false;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", name);
	bool up = ioctl(s, SIOCGIFFLAGS, &ifr) == 0 &&
		  (ifr.ifr_flags & IFF_UP) && (ifr.ifr_flags & IFF_RUNNING);
	close(s);
	return up;
}

static void lacpd_port_refresh(struct lacpd_port *port)
{
	struct interface *ifp;
	struct lacp_member *member;
	bool carrier;

	if (!port)
		return;

	ifp = if_lookup_by_name(port->name, VRF_DEFAULT);
	if (ifp && ifp->ifindex != IFINDEX_INTERNAL) {
		port->ifindex = ifp->ifindex;
		if (ifp->hw_addr_len == 6)
			memcpy(port->hw_addr, ifp->hw_addr, 6);
	} else {
		struct ifreq ifr;
		int s;

		port->ifindex = if_nametoindex(port->name);
		if (!port->ifindex) {
			port->carrier_up = false;
			member = lacpd_port_member(port);
			if (member)
				lacp_member_carrier_changed(member, false);
			return;
		}

		s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (s >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s",
				 port->name);
			if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0)
				memcpy(port->hw_addr, ifr.ifr_hwaddr.sa_data, 6);
			close(s);
		}
	}

	/* Do not rely solely on the (asynchronously updated) zapi flags:
	 * the kernel is the authoritative source for carrier state. */
	carrier = lacpd_kernel_link_up(port->name);
	if (!carrier && ifp)
		carrier = if_is_operative(ifp);
	member = lacpd_port_member(port);
	if (member && !lacpd_enslave_guard_hit(port->name) &&
	    member->carrier_up != carrier) {
		lacp_member_carrier_changed(member, carrier);
		/* 数据面归 zebra：静态组 carrier 变化不再同步内核 bond。
		 * if (port->mode == LACPD_LAG_STATIC && port->group) { ... }
		 */
	}
	port->carrier_up = carrier;
}

static int lacpd_ifp_real(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);

	if (port) {
		lacpd_port_refresh(port);
		lacpd_port_apply(port);
	}
	return 0;
}

/*
 * 成员口因内核 bond enslave 短暂 DOWN/UP 时的防抖：
 *
 * 内核要求 enslave 到 bond 前成员口先 down（"Device can not be enslaved
 * while up"），zebra 在 enslave 成员到内核 aggN bond 时会先把成员口
 * 临时 down、enslave 后再恢复 up，这会给 lacpd 发一对 ZEBRA_INTERFACE_DOWN
 * /UP 事件。若直接当作 carrier 丢失，LACP 会被打回 EXPIRED，selected
 * 抖动 → 内核/VPP 成员又被移出，形成死循环。
 *
 * 这里记录 zebra 通知的"内核 bond 成员同步中"接口（时间窗内忽略其
 * DOWN/UP 事件，kernel carrier 仍由 sysfs 在定时刷新里判断）。
 */
#define LACPD_MAX_PORTS_ENSLAVE_GUARD 16
struct lacpd_enslave_guard {
	char name[IFNAMSIZ];
	uint64_t until;
};
static struct lacpd_enslave_guard
	lacpd_enslave_guards[LACPD_MAX_PORTS_ENSLAVE_GUARD];

/*
 * 是否处于 enslave 防抖窗口：每个成员口独立计时（一次 channel-group 可能
 * 同时 enslave 多个成员口，不能用单个全局字符串，否则后到的口覆盖先到
 * 的，先到者立刻被 LACP 打回 expired）。
 */
static bool lacpd_enslave_guard_hit(const char *name)
{
	uint64_t now = lacpd_now_ms();
	int i;

	if (!name || !name[0])
		return false;
	for (i = 0; i < LACPD_MAX_PORTS_ENSLAVE_GUARD; i++) {
		if (!lacpd_enslave_guards[i].name[0])
			continue;
		if (strcmp(lacpd_enslave_guards[i].name, name) != 0)
			continue;
		if (now > lacpd_enslave_guards[i].until) {
			lacpd_enslave_guards[i].name[0] = '\0';
			return false;
		}
		return true;
	}
	return false;
}

/* 设置防抖窗口（name 为空：清除所有；ms=0：清除该口）。 */
void lacpd_enslave_guard_set(const char *name, uint64_t ms)
{
	int i, free_idx = -1;

	if (!name || !name[0]) {
		memset(lacpd_enslave_guards, 0,
		       sizeof(lacpd_enslave_guards));
		return;
	}
	for (i = 0; i < LACPD_MAX_PORTS_ENSLAVE_GUARD; i++) {
		if (lacpd_enslave_guards[i].name[0] &&
		    strcmp(lacpd_enslave_guards[i].name, name) == 0) {
			if (!ms) {
				lacpd_enslave_guards[i].name[0] = '\0';
				return;
			}
			lacpd_enslave_guards[i].until =
				lacpd_now_ms() + ms;
			return;
		}
		if (!lacpd_enslave_guards[i].name[0] && free_idx < 0)
			free_idx = i;
	}
	if (!ms || free_idx < 0)
		return;
	snprintf(lacpd_enslave_guards[free_idx].name, IFNAMSIZ, "%s", name);
	lacpd_enslave_guards[free_idx].until = lacpd_now_ms() + ms;
}

static int lacpd_ifp_up(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);
	struct lacp_member *member;

	if (!port)
		return 0;

	port->carrier_up = true;
	member = lacpd_port_member(port);
	if (lacpd_enslave_guard_hit(ifp->name)) {
		/* 防抖窗口：忽略内核 bond enslave 造成的 DOWN/UP 抖动。 */
		return 0;
	}
	if (member)
		lacp_member_carrier_changed(member, true);
	lacpd_port_refresh(port);
	return 0;
}

static int lacpd_ifp_down(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);
	struct lacp_member *member;

	if (!port)
		return 0;

	port->carrier_up = false;
	member = lacpd_port_member(port);
	if (lacpd_enslave_guard_hit(ifp->name)) {
		/* 防抖窗口：不关闭 socket、不把 LACP 打回 expired。 */
		return 0;
	}
	if (member)
		lacp_member_carrier_changed(member, false);
	return 0;
}

/*
 * zebra -> lacpd：成员口即将被内核 bond enslave（内核要求先 down 再
 * enslave，zebra 会临时 down/up 成员口）。对该接口的 DOWN/UP 事件做
 * 短时间防抖，避免 LACP selected 抖动；真实 carrier 仍由 lacpd 定时
 * 刷新（lacpd_port_refresh → sysfs carrier）判断。
 * 消息体：ifname_len(u16) + ifname。
 */
static int zread_lag_member_enslave(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	char name[IFNAMSIZ];
	uint16_t nlen;

	(void)cmd;
	(void)length;
	(void)vrf_id;
	STREAM_GETW(s, nlen);
	if (!nlen || nlen >= sizeof(name))
		goto stream_failure;
	STREAM_GET(name, s, nlen);
	name[nlen] = '\0';
	lacpd_enslave_guard_set(name, 3000);
	zlog_info("lacpd: guard %s for 3000ms (kernel bond enslave)", name);
	return 0;

stream_failure:
	return -1;
}

static int lacpd_ifp_unreal(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);

	if (!port)
		return 0;

	port->ifindex = 0;
	port->carrier_up = false;
	return 0;
}

/* -------------------------------------------------------------------------
 * Group database
 * ------------------------------------------------------------------------- */

struct lacp_group *lacpd_group_find(const char *name)
{
	struct lacp_group *group;

	for (group = lacpd_groups; group; group = group->next)
		if (!strcmp(group->name, name))
			return group;

	return NULL;
}

struct lacp_group *lacpd_group_get(const char *name,
				   enum lacpd_lag_mode mode)
{
	struct lacp_group *group;
	uint8_t sys_id[6];
	struct lacpd_port *port;
	bool active = true, fast = true;
	bool is_static = mode == LACPD_LAG_STATIC;
	uint16_t priority = lacpd_global.system_priority;

	group = lacpd_group_find(name);
	if (group)
		return group;

	/* Use the first configured member's LACP mode as the group mode. */
	for (port = lacpd_ports; port; port = port->next) {
		if (strcmp(port->aggregator, name))
			continue;
		active = port->active;
		fast = port->fast;
		break;
	}

	lacpd_get_system_id(name, sys_id);
	group = lacp_group_new(name, sys_id, priority, active, fast,
			       is_static);
	if (!group)
		return NULL;

	group->next = lacpd_groups;
	lacpd_groups = group;

	/*
	 * agg 端口（agg<N>）与数据面由 zebra 的 channel-group 配置创建/管理，
	 * lacpd 不再创建 TAP/Linux bond；这里仅保留协议组对象。
	 */
	/* if (is_static) {
	 *	if (lacpd_bond_create(name) < 0)
	 *		zlog_warn("lacpd: cannot create Linux bond %s", name);
	 * } else if (lacpd_tap_create(group) < 0) {
	 *	zlog_warn("lacpd: aggregator %s has no userspace dataplane",
	 *		  name);
	 * }
	 */

	zlog_info("lacpd: created %s aggregator %s system-id %02x:%02x:%02x:%02x:%02x:%02x",
		  is_static ? "static" : "LACP", name, sys_id[0], sys_id[1],
		  sys_id[2], sys_id[3], sys_id[4], sys_id[5]);
	return group;
}

void lacpd_group_put(struct lacp_group *group)
{
	struct lacp_group **prev;

	if (!group)
		return;

	prev = &lacpd_groups;
	while (*prev) {
		if (*prev == group) {
			*prev = group->next;
			/* agg 端口由 zebra 管理，lacpd 不销毁。
			 * if (group->static_mode)
			 *	(void)lacpd_bond_destroy(group->name);
			 * else
			 *	lacpd_tap_destroy(group);
			 */
			lacp_group_free(group);
			return;
		}
		prev = &(*prev)->next;
	}
}

void lacpd_update_system(void)
{
	struct lacp_group *group;
	uint8_t sys_id[6];

	for (group = lacpd_groups; group; group = group->next) {
		lacpd_get_system_id(group->name, sys_id);
		lacp_group_set_system(group, sys_id,
				      lacpd_global.system_priority);
		group->changed = true;
	}
}

/* -------------------------------------------------------------------------
 * Zebra synchronisation
 * ------------------------------------------------------------------------- */

static void lacpd_send_group_msg(struct lacp_group *group, uint8_t op)
{
	struct stream *s;
	struct lacp_member *member;
	uint16_t count = 0;
	uint16_t name_len;

	if (!lacpd_zclient || lacpd_zclient->sock < 0)
		return;

	for (member = group->members; member; member = member->next)
		count++;
	if (count > 64)
		count = 64;

	s = lacpd_zclient->obuf;
	stream_reset(s);
	zclient_create_header(s, ZEBRA_LACP_UPDATE, VRF_DEFAULT);

	stream_putc(s, 2); /* message version: mode + selected */
	stream_putc(s, op);
	stream_putc(s, group->static_mode
			       ? 0
			       : (group->active ? 1 : 2));
	name_len = strlen(group->name);
	stream_putw(s, name_len);
	stream_putw(s, count);
	stream_put(s, group->name, name_len);

	group->up = false;
	for (member = group->members; member; member = member->next) {
		struct lacpd_port *port = member->aux;
		struct lacp_info actor;
		uint16_t mlen = strlen(member->name);
		bool selected = lacp_member_may_enable(member);

		if (selected)
			group->up = true;
		lacp_member_get_actor_info(member, &actor);
		stream_putw(s, mlen);
		stream_put(s, member->name, mlen);
		stream_putl(s, port ? port->ifindex : 0);
		stream_putc(s, selected ? 1 : 0);
		stream_putc(s, member->status);
		stream_putc(s, actor.state);
		stream_putc(s, member->partner.state);
		stream_put(s, group->sys_id, 6);
		stream_putw(s, member->key);
		stream_put(s, member->partner.sys_id, 6);
		stream_putw(s, ntohs(member->partner.key));
	}

	/* 数据面归 zebra：if (group->static_mode)
	 *	(void)lacpd_bond_set_up(group->name, group->up); */

	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zclient_send_message(lacpd_zclient);

	group->zebra_present = (count != 0);
	group->changed = false;
}

void lacpd_sync_group(struct lacp_group *group)
{
	if (!group)
		return;

	if (!group->members) {
		if (group->zebra_present)
			lacpd_send_group_msg(group, 1);
		group->changed = false;
		return;
	}

	lacpd_send_group_msg(group, 0);
}

void lacpd_sync_all(void)
{
	struct lacp_group *group;

	for (group = lacpd_groups; group; group = group->next)
		lacpd_sync_group(group);
}

void lacpd_zebra_connected(struct zclient *zc)
{
	(void)zc;
	zlog_info("lacpd: connected to zebra");

	/*
	 * LACPDU 不经 zebra 转发：不走 ZAPI packet broker（不订阅
	 * ZEBRA_PACKET_RX），改用 HSL 直连通道 lacpd-lacp.sock（见
	 * lacpd_lacp_channel_init；VPP -> vpp-sdk -> hsai -> hsl -> lacpd，
	 * 发包对应 lacpd -> hsl -> hsai -> vpp-sdk -> VPP）。
	 * zebra 这里只用于 channel-group 配置/成员状态同步（ZAPI）。
	 */
	lacpd_sync_all();
}

/* -------------------------------------------------------------------------
 * Periodic processing
 * ------------------------------------------------------------------------- */

static void lacpd_tick(struct event *event)
{
	struct lacp_group *group, *next;
	struct lacpd_port *port;
	uint64_t now = lacpd_now_ms();

	/* The LACP daemon can start before zebra learns the interfaces.  Keep
	 * refreshing member ifindex/hw_addr/carrier until they are available. */
	for (port = lacpd_ports; port; port = port->next)
		if (port->aggregator[0])
			lacpd_port_refresh(port);

	for (group = lacpd_groups; group; group = next) {
		next = group->next;
		lacp_group_tick(group, now, lacpd_send_pdu, NULL);
		if (group->changed)
			lacpd_sync_group(group);

		if (!group->members && !group->zebra_present) {
			lacpd_group_put(group);
			continue;
		}
	}

	lacpd_tick_event = NULL;
	event_add_timer_msec(master, lacpd_tick, NULL, 100, &lacpd_tick_event);
}

/* -------------------------------------------------------------------------
 * Daemon plumbing
 * ------------------------------------------------------------------------- */

static zebra_capabilities_t lacpd_caps[] = {ZCAP_NET_RAW, ZCAP_NET_ADMIN};

static struct zebra_privs_t lacpd_privs = {
#if defined(FRR_USER) && defined(FRR_GROUP)
	.user = FRR_USER,
	.group = FRR_GROUP,
#endif
#if defined(VTY_GROUP)
	.vty_group = VTY_GROUP,
#endif
	.caps_p = lacpd_caps,
	.cap_num_p = array_size(lacpd_caps),
	.cap_num_i = 0,
};

static void lacpd_sigint(void)
{
	zlog_notice("lacpd terminating");

	event_cancel(&lacpd_tick_event);
	lacpd_lacp_channel_fini();
	lacpd_zebra_stop();

	frr_fini();
	exit(0);
}

static void lacpd_sighup(void)
{
	zlog_info("lacpd SIGHUP received");
}

static void lacpd_sigusr1(void)
{
	zlog_rotate();
}

static struct frr_signal_t lacpd_signals[] = {
	{.signal = SIGINT, .handler = lacpd_sigint},
	{.signal = SIGTERM, .handler = lacpd_sigint},
	{.signal = SIGHUP, .handler = lacpd_sighup},
	{.signal = SIGUSR1, .handler = lacpd_sigusr1},
};

static const struct frr_yang_module_info *const lacpd_yang_modules[] = {
	&frr_interface_info,
	&frr_vrf_info,
};

FRR_DAEMON_INFO(lacpd, LACP,
	.vty_port = LACPD_VTY_PORT,
	.proghelp = "Implementation of IEEE 802.1AX LACP.",
	.signals = lacpd_signals,
	.n_signals = array_size(lacpd_signals),
	.privs = &lacpd_privs,
	.yang_modules = lacpd_yang_modules,
	.n_yang_modules = array_size(lacpd_yang_modules),
);

int main(int argc, char **argv)
{
	struct event *tick;

	frr_preinit(&lacpd_di, argc, argv);

	while (frr_getopt(argc, argv, NULL) != -1)
		;

	master = frr_init();
	vrf_init(NULL, NULL, NULL, NULL);

	hook_register_prio(if_real, 0, lacpd_ifp_real);
	hook_register_prio(if_up, 0, lacpd_ifp_up);
	hook_register_prio(if_down, 0, lacpd_ifp_down);
	hook_register_prio(if_unreal, 0, lacpd_ifp_unreal);

	if_cmd_init(lacpd_config_write);
	lacpd_vty_init();
	lacpd_zebra_init();
	/* HSL 直连 LACP 通道（收 HSL 送来的 LACPDU / 发 LACPDU 给 HSL）。 */
	lacpd_lacp_channel_init();

	event_add_timer_msec(master, lacpd_tick, NULL, 100, &tick);
	lacpd_tick_event = tick;

	frr_config_fork();
	frr_run(master);

	return 0;
}

static int zread_lag_reject(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	char group[IFNAMSIZ];
	char member[IFNAMSIZ];
	char reason[128];
	uint16_t glen, mlen, rlen;
	struct lacpd_port *port;

	(void)cmd;
	(void)length;
	(void)vrf_id;

	memset(group, 0, sizeof(group));
	memset(member, 0, sizeof(member));
	memset(reason, 0, sizeof(reason));

	STREAM_GETW(s, glen);
	if (!glen || glen >= sizeof(group))
		goto stream_failure;
	STREAM_GET(group, s, glen);
	STREAM_GETW(s, mlen);
	if (!mlen || mlen >= sizeof(member))
		goto stream_failure;
	STREAM_GET(member, s, mlen);
	STREAM_GETW(s, rlen);
	if (rlen >= sizeof(reason))
		goto stream_failure;
	if (rlen)
		STREAM_GET(reason, s, rlen);

	port = lacpd_port_find(member);
	if (port && port->aggregator[0] &&
	    !strcmp(port->aggregator, group))
		lacpd_port_reject(port, reason[0] ? reason : "profile mismatch");

	return 0;

stream_failure:
	zlog_warn("lacpd: malformed LAG reject message");
	return -1;
}

/*
 * zebra -> lacpd：channel-group 配置（ZEBRA_LACP_CFG）。
 *
 * zebra 拥有 channel-group 配置与 agg 端口的创建/删除；lacpd 只据此
 * 更新 LACP 协议状态（把成员加入/移出协议组、开/关成员口 LACP socket），
 * 然后按协议状态机上报 selected（ZEBRA_LACP_UPDATE）。本函数不创建/
 * 删除任何接口。
 * 消息体：op(u8: 0=set 1=del) + mode(u8: 0 on/1 active/2 passive)
 *        + glen(u16) + group + mlen(u16) + member。
 */
static int zread_lacp_cfg(ZAPI_CALLBACK_ARGS)
{
	struct stream *s = zclient->ibuf;
	char group[IFNAMSIZ];
	char member[IFNAMSIZ];
	uint8_t op, mode;
	uint16_t glen, mlen;
	unsigned int gid;
	struct lacpd_port *port;

	(void)cmd;
	(void)length;
	(void)vrf_id;

	memset(group, 0, sizeof(group));
	memset(member, 0, sizeof(member));

	STREAM_GETC(s, op);
	STREAM_GETC(s, mode);
	STREAM_GETW(s, glen);
	if (!glen || glen >= sizeof(group))
		goto stream_failure;
	STREAM_GET(group, s, glen);
	STREAM_GETW(s, mlen);
	if (!mlen || mlen >= sizeof(member))
		goto stream_failure;
	STREAM_GET(member, s, mlen);

	/* 聚合口名只允许 agg<N>，N 即 channel-group 号。 */
	if (strncmp(group, "agg", 3) != 0 || !group[3] || mode > 2) {
		zlog_warn("lacpd: bad channel-group cfg group=%s mode=%u",
			  group, mode);
		return 0;
	}
	gid = (unsigned int)strtoul(group + 3, NULL, 10);
	if (gid == 0 || gid > 4096) {
		zlog_warn("lacpd: bad channel-group id in %s", group);
		return 0;
	}

	port = lacpd_port_get(member);
	if (!port)
		return 0;

	if (op == 0) {
		enum lacpd_lag_mode lm = mode == 0   ? LACPD_LAG_STATIC
					 : mode == 2 ? LACPD_LAG_PASSIVE
						     : LACPD_LAG_ACTIVE;

		if (!lacpd_port_join(port, (uint16_t)gid, lm))
			zlog_err("lacpd: cannot join %s to %s", member, group);
	} else {
		if (port->aggregator[0] && !strcmp(port->aggregator, group))
			lacpd_port_leave(port);
	}
	return 0;

stream_failure:
	zlog_warn("lacpd: malformed LACP cfg message");
	return -1;
}

static zclient_handler *const lacpd_handlers[] = {
	[ZEBRA_LACP_CFG] = zread_lacp_cfg,
	[ZEBRA_LAG_MEMBER_ENSLAVE] = zread_lag_member_enslave,
	[ZEBRA_LAG_REJECT] = zread_lag_reject,
};

void lacpd_zebra_init(void)
{
	lacpd_zclient = zclient_new(master, &zclient_options_default,
				    lacpd_handlers,
				    array_size(lacpd_handlers));
	if (!lacpd_zclient) {
		zlog_err("lacpd: failed to create zebra client");
		return;
	}

	zclient_init(lacpd_zclient, ZEBRA_ROUTE_SYSTEM, 0, &lacpd_privs);
	lacpd_zclient->zebra_connected = lacpd_zebra_connected;
}

void lacpd_zebra_stop(void)
{
	if (!lacpd_zclient)
		return;

	zclient_stop(lacpd_zclient);
	zclient_free(lacpd_zclient);
	lacpd_zclient = NULL;
}

/* -------------------------------------------------------------------------
 * Configuration output
 * ------------------------------------------------------------------------- */

int lacpd_config_write(struct vty *vty)
{
	struct lacpd_port *port;
	int lines = 0;

	if (lacpd_global.system_priority != 32768) {
		vty_out(vty, "lacp system-priority %u\n",
			lacpd_global.system_priority);
		lines++;
	}

	for (port = lacpd_ports; port; port = port->next) {
		if (!port->aggregator[0])
			continue;

		vty_frame(vty, "!\n");
		vty_frame(vty, "interface %s\n", port->name);
		if (port->protocol_lacp)
			vty_out(vty, " channel-protocol lacp\n");
		if (port->fast)
			vty_out(vty, " lacp rate fast\n");
		if (port->port_priority != 32768)
			vty_out(vty, " lacp port-priority %u\n",
				port->port_priority);
		/* channel-group 配置归 zebra（NB 配置输出），lacpd 不重复输出。
		 * vty_out(vty, " channel-group %u mode %s\n",
		 *	port->group_id, lacpd_mode_name(port->mode)); */
		vty_endframe(vty, "exit\n!\n");
		lines += 4;
	}

	return lines;
}
