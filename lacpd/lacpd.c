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

static void lacpd_caps_raise(void)
{
	if (lacpd_privs.change)
		(void)lacpd_privs.change(ZPRIVS_RAISE);
}

static void lacpd_caps_lower(void)
{
	if (lacpd_privs.change)
		(void)lacpd_privs.change(ZPRIVS_LOWER);
}

static void lacpd_port_refresh(struct lacpd_port *port);
static void lacpd_port_close_socket(struct lacpd_port *port);
static void lacpd_port_open_socket(struct lacpd_port *port);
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

	for (;;) {
		struct lacp_member *member, *start;
		uint32_t count = 0, pick, i;
		struct sockaddr_ll sll;
		struct lacpd_port *port;

		n = read(agg->tap_fd, buf, sizeof(buf));
		if (n <= 0) {
			if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
				break;
			if (n < 0 && errno == EINTR)
				continue;
			break;
		}

		for (member = group->members; member; member = member->next)
			count++;
		if (!count)
			continue;

		start = group->members;
		pick = agg->rr++ % count;
		for (i = 0; i < pick && start; i++)
			start = start->next;
		if (!start)
			start = group->members;

		member = start;
		do {
			if (lacp_member_may_enable(member) && member->carrier_up) {
				port = member->aux;
				if (port && port->fd >= 0) {
					memset(&sll, 0, sizeof(sll));
					sll.sll_family = AF_PACKET;
					sll.sll_protocol = htons(ETH_P_ALL);
					sll.sll_ifindex = port->ifindex;
					sll.sll_halen = 6;
					if (n >= 6)
						memcpy(sll.sll_addr, buf, 6);
					lacpd_caps_raise();
					(void)sendto(port->fd, buf, n, 0,
						     (struct sockaddr *)&sll,
						     sizeof(sll));
					lacpd_caps_lower();
					break;
				}
			}
			member = member->next;
			if (!member)
				member = group->members;
		} while (member != start);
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
	port->fast = true;
	port->port_priority = 32768;
	port->fd = -1;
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

	lacpd_port_close_socket(port);
	if (port->group)
		lacp_member_del(port->group, port);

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

void lacpd_port_set_aggregator(struct lacpd_port *port, const char *aggregator)
{
	struct lacp_group *old;

	if (!port)
		return;

	if (aggregator && aggregator[0])
		snprintf(port->aggregator, sizeof(port->aggregator), "%s",
			 aggregator);
	else
		port->aggregator[0] = '\0';

	old = port->group;
	if (old) {
		lacp_member_del(old, port);
		old->changed = true;
		port->group = NULL;
	}

	lacpd_port_apply(port);
}

void lacpd_port_set_mode(struct lacpd_port *port, bool active, bool fast)
{
	if (!port)
		return;

	port->active = active;
	port->fast = fast;
	if (port->group)
		lacp_group_set_mode(port->group, active, fast);
}

void lacpd_port_apply(struct lacpd_port *port)
{
	struct lacp_group *group;
	struct lacp_member *member;
	uint16_t port_id, key;

	if (!port)
		return;

	lacpd_port_refresh(port);

	if (!port->aggregator[0]) {
		if (port->group) {
			lacp_member_del(port->group, port);
			port->group->changed = true;
			port->group = NULL;
		}
		return;
	}

	group = lacpd_group_get(port->aggregator);
	if (!group)
		return;

	if (port->group && port->group != group) {
		lacp_member_del(port->group, port);
		port->group->changed = true;
	}
	port->group = group;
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

	if (port->ifindex && port->fd < 0)
		lacpd_port_open_socket(port);
}

void lacpd_port_show_config(struct vty *vty, const struct lacpd_port *port)
{
	if (!port || !port->aggregator[0])
		return;

	vty_out(vty, " interface %s\n", port->name);
	vty_out(vty, "  lacp aggregator %s\n", port->aggregator);
	vty_out(vty, "  lacp mode %s\n", port->active ? "active" : "passive");
	vty_out(vty, "  lacp timeout %s\n", port->fast ? "short" : "long");
	if (port->port_priority != 32768)
		vty_out(vty, "  lacp port-priority %u\n",
			port->port_priority);
	if (port->key)
		vty_out(vty, "  lacp key %u\n", port->key);
	if (port->port_id)
		vty_out(vty, "  lacp port-id %u\n", port->port_id);
}

/* -------------------------------------------------------------------------
 * Socket handling
 * ------------------------------------------------------------------------- */

static void lacpd_port_close_socket(struct lacpd_port *port)
{
	if (!port || port->fd < 0)
		return;

	event_cancel(&port->read_event);
	close(port->fd);
	port->fd = -1;
}

static struct lacp_member *lacpd_port_member(struct lacpd_port *port)
{
	if (!port || !port->group)
		return NULL;
	return lacp_member_lookup(port->group, port);
}

static void lacpd_port_read(struct event *event);

static void lacpd_port_open_socket(struct lacpd_port *port)
{
	struct sockaddr_ll sll;
	struct packet_mreq mreq;
	int fd;
	bool zero = true;

	if (!port || port->fd >= 0 || !port->ifindex)
		return;

	for (int i = 0; i < 6; i++)
		if (port->hw_addr[i])
			zero = false;
	if (zero)
		return;

	lacpd_caps_raise();
	fd = socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
		    htons(ETH_P_ALL));
	if (fd < 0) {
		lacpd_caps_lower();
		zlog_err("lacpd: socket(AF_PACKET) for %s failed: %s",
			 port->name, strerror(errno));
		return;
	}

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = port->ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		zlog_err("lacpd: bind(%s) failed: %s", port->name,
			 strerror(errno));
		lacpd_caps_lower();
		close(fd);
		return;
	}

	memset(&mreq, 0, sizeof(mreq));
	mreq.mr_ifindex = port->ifindex;
	mreq.mr_type = PACKET_MR_MULTICAST;
	mreq.mr_alen = 6;
	memcpy(mreq.mr_address, lacp_multicast_addr, 6);
	(void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq,
			 sizeof(mreq));

#ifdef PACKET_IGNORE_OUTGOING
	{
		int one = 1;

		(void)setsockopt(fd, SOL_PACKET, PACKET_IGNORE_OUTGOING, &one,
				 sizeof(one));
	}
#endif

	lacpd_caps_lower();

	port->fd = fd;
	event_add_read(master, lacpd_port_read, port, fd, &port->read_event);

	zlog_info("lacpd: member %s (ifindex %u) LACP socket ready",
		  port->name, port->ifindex);
}

static void lacpd_port_read(struct event *event)
{
	struct lacpd_port *port = EVENT_ARG(event);
	struct lacp_member *member;
	uint8_t buf[2048];
	struct sockaddr_ll from;
	socklen_t fromlen;
	ssize_t n;

	port->read_event = NULL;
	if (port->fd < 0)
		return;

	member = lacpd_port_member(port);
	lacpd_caps_raise();
	for (;;) {
		fromlen = sizeof(from);
		n = recvfrom(port->fd, buf, sizeof(buf), 0,
			     (struct sockaddr *)&from, &fromlen);
		if (n < 0) {
			if (errno == EAGAIN || errno == EWOULDBLOCK)
				break;
			if (errno == EINTR)
				continue;
			zlog_warn("lacpd: recvfrom(%s) failed: %s", port->name,
				  strerror(errno));
			break;
		}

		if (from.sll_pkttype == PACKET_OUTGOING)
			continue;
		if (n < 14)
			continue;
		if (from.sll_ifindex != (int)port->ifindex)
			continue;
		if (ntohs(*(uint16_t *)(buf + 12)) != LACP_ETH_TYPE) {
			struct lacpd_agg *agg = lacpd_group_agg(port->group);

			/* Data frame: move it into the userspace bond tap. */
			if (member && agg && agg->tap_fd >= 0 &&
			    lacp_member_may_enable(member) && n >= 14)
				(void)write(agg->tap_fd, buf, n);
			continue;
		}
		if (n < LACP_FRAME_LEN)
			continue;
		if (!member)
			continue;

		/* The Ethernet header is followed by the slow-protocol PDU. */
		if (lacpd_debug) {
			struct lacp_pdu *pdu = (struct lacp_pdu *)(buf + 14);

			zlog_debug("lacpd: %s RX LACPDU actor=%02x:%02x:%02x:%02x:%02x:%02x key=%u port=%u state=0x%02x",
				   port->name, pdu->actor.sys_id[0],
				   pdu->actor.sys_id[1], pdu->actor.sys_id[2],
				   pdu->actor.sys_id[3], pdu->actor.sys_id[4],
				   pdu->actor.sys_id[5],
				   ntohs(pdu->actor.key),
				   ntohs(pdu->actor.port_id),
				   pdu->actor.state);
		}

		if (lacp_member_rx(member, (struct lacp_pdu *)(buf + 14),
				   lacpd_now_ms()))
			port->group->changed = true;
	}
	lacpd_caps_lower();

	if (port->fd >= 0)
		event_add_read(master, lacpd_port_read, port, port->fd,
			       &port->read_event);
}

static void lacpd_send_pdu(void *aux, const void *pdu, size_t len)
{
	struct lacpd_port *port = aux;
	struct sockaddr_ll sll;
	uint8_t frame[LACP_FRAME_LEN];

	if (!port || port->fd < 0 || len != LACP_PDU_LEN)
		return;

	memset(frame, 0, sizeof(frame));
	memcpy(frame, lacp_multicast_addr, 6);
	memcpy(frame + 6, port->hw_addr, 6);
	frame[12] = (LACP_ETH_TYPE >> 8) & 0xff;
	frame[13] = LACP_ETH_TYPE & 0xff;
	memcpy(frame + 14, pdu, len);

	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(ETH_P_ALL);
	sll.sll_ifindex = port->ifindex;
	sll.sll_halen = 6;
	memcpy(sll.sll_addr, lacp_multicast_addr, 6);

	lacpd_caps_raise();
	if (sendto(port->fd, frame, sizeof(frame), 0,
		   (struct sockaddr *)&sll, sizeof(sll)) < 0)
		zlog_warn("lacpd: sendto(%s) failed: %s", port->name,
			  strerror(errno));
	lacpd_caps_lower();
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
			lacpd_port_close_socket(port);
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
	if (member && member->carrier_up != carrier)
		lacp_member_carrier_changed(member, carrier);
	port->carrier_up = carrier;

	if (carrier)
		lacpd_port_open_socket(port);
	else
		lacpd_port_close_socket(port);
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

static int lacpd_ifp_up(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);
	struct lacp_member *member;

	if (!port)
		return 0;

	port->carrier_up = true;
	member = lacpd_port_member(port);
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
	if (member)
		lacp_member_carrier_changed(member, false);
	lacpd_port_close_socket(port);
	return 0;
}

static int lacpd_ifp_unreal(struct interface *ifp)
{
	struct lacpd_port *port = lacpd_port_find(ifp->name);

	if (!port)
		return 0;

	port->ifindex = 0;
	port->carrier_up = false;
	lacpd_port_close_socket(port);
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

struct lacp_group *lacpd_group_get(const char *name)
{
	struct lacp_group *group;
	uint8_t sys_id[6];
	struct lacpd_port *port;
	bool active = true, fast = true;
	uint16_t priority = lacpd_global.system_priority;

	group = lacpd_group_find(name);
	if (group)
		return group;

	/* Use the first configured member's mode as the group mode. */
	for (port = lacpd_ports; port; port = port->next) {
		if (strcmp(port->aggregator, name))
			continue;
		active = port->active;
		fast = port->fast;
		break;
	}

	lacpd_get_system_id(name, sys_id);
	group = lacp_group_new(name, sys_id, priority, active, fast);
	if (!group)
		return NULL;

	group->next = lacpd_groups;
	lacpd_groups = group;
	if (lacpd_tap_create(group) < 0)
		zlog_warn("lacpd: aggregator %s has no userspace dataplane",
			  name);
	zlog_info("lacpd: created aggregator %s system-id %02x:%02x:%02x:%02x:%02x:%02x",
		  name, sys_id[0], sys_id[1], sys_id[2], sys_id[3], sys_id[4],
		  sys_id[5]);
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
			lacpd_tap_destroy(group);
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

	stream_putc(s, 1); /* message version */
	stream_putc(s, op);
	name_len = strlen(group->name);
	stream_putw(s, name_len);
	stream_putw(s, count);
	stream_put(s, group->name, name_len);

	for (member = group->members; member; member = member->next) {
		struct lacpd_port *port = member->aux;
		struct lacp_info actor;
		uint16_t mlen = strlen(member->name);

		lacp_member_get_actor_info(member, &actor);
		stream_putw(s, mlen);
		stream_put(s, member->name, mlen);
		stream_putl(s, port ? port->ifindex : 0);
		stream_putc(s, lacp_member_may_enable(member) ? 1 : 0);
		stream_putc(s, member->status);
		stream_putc(s, actor.state);
		stream_putc(s, member->partner.state);
		stream_put(s, group->sys_id, 6);
		stream_putw(s, member->key);
		stream_put(s, member->partner.sys_id, 6);
		stream_putw(s, ntohs(member->partner.key));
	}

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
	 * trying to bind member sockets until they are available. */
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

	hook_register_prio(if_real, 0, lacpd_ifp_real);
	hook_register_prio(if_up, 0, lacpd_ifp_up);
	hook_register_prio(if_down, 0, lacpd_ifp_down);
	hook_register_prio(if_unreal, 0, lacpd_ifp_unreal);

	if_cmd_init(lacpd_config_write);
	lacpd_vty_init();
	lacpd_zebra_init();

	event_add_timer_msec(master, lacpd_tick, NULL, 100, &tick);
	lacpd_tick_event = tick;

	frr_config_fork();
	frr_run(master);

	return 0;
}

void lacpd_zebra_init(void)
{
	lacpd_zclient = zclient_new(master, &zclient_options_default, NULL, 0);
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

	if (lacpd_global.system_id_set) {
		vty_out(vty,
			"lacp system-id %02x:%02x:%02x:%02x:%02x:%02x\n",
			lacpd_global.system_id[0], lacpd_global.system_id[1],
			lacpd_global.system_id[2], lacpd_global.system_id[3],
			lacpd_global.system_id[4], lacpd_global.system_id[5]);
		lines++;
	}

	for (port = lacpd_ports; port; port = port->next) {
		if (!port->aggregator[0])
			continue;

		vty_frame(vty, "!\n");
		vty_frame(vty, "interface %s\n", port->name);
		vty_out(vty, " lacp aggregator %s\n", port->aggregator);
		vty_out(vty, " lacp mode %s\n",
			port->active ? "active" : "passive");
		vty_out(vty, " lacp timeout %s\n",
			port->fast ? "short" : "long");
		if (port->port_priority != 32768)
			vty_out(vty, " lacp port-priority %u\n",
				port->port_priority);
		if (port->key)
			vty_out(vty, " lacp key %u\n", port->key);
		if (port->port_id)
			vty_out(vty, " lacp port-id %u\n", port->port_id);
		vty_endframe(vty, "exit\n!\n");
		lines += 7;
	}

	return lines;
}
