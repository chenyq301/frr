// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL host / route / FDB observation implementation.
 */

#include "hsl_route.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "hsl_if.h"
#include "hsl_sdk_ctc.h"

/*
 * HSAI route 边界：host route（/32）由 HSL 直接调用 hsai_route_* 下发，
 * 不再经过 hsl_sdk_ctc_host_route_*（已删除）。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_route.h"
/* hsl_lag_group_by_ifindex / hsl_lag_group_find / hsl_lag_name_valid：
 * 聚合口（aggN）不在 hsl_if 表中，host/route 的 gport 需从 LAG 组解析。 */
#include "hsl_lag.h"

static int route_hsai_rc_to_hsl(int rc)
{
	switch (rc) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	case HSAI_STATUS_EXIST:
		return HSL_ERR_EXIST;
	case HSAI_STATUS_NOT_EXIST:
		return HSL_ERR_NOENT;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		return HSL_ERR_SDK;
	}
}

/*
 * 非 VPP/非真实 HSAI 构建（host 单元测试）没有 hsai 后端实现：
 * 提供 hsai_route_* 弱桩，避免 hsl_route.c 直连 hsai_route_* 后链接失败。
 */
#if !defined(HSL_USE_VPP_SDK) && !defined(HSL_USE_REAL_HSAI)
__attribute__((weak)) int hsai_route_add_gport(uint16_t vrf_id,
						uint32_t prefix, uint8_t len,
						uint32_t nh_ip, uint8_t type,
						uint8_t flags, uint32_t gport)
{
	(void)vrf_id; (void)prefix; (void)len; (void)nh_ip;
	(void)type; (void)flags; (void)gport;
	return HSAI_STATUS_OK;
}

__attribute__((weak)) int hsai_route_update_gport(uint16_t vrf_id,
						   uint32_t prefix,
						   uint8_t len,
						   uint32_t nh_ip,
						   uint8_t type, uint8_t flags,
						   uint32_t gport)
{
	(void)vrf_id; (void)prefix; (void)len; (void)nh_ip;
	(void)type; (void)flags; (void)gport;
	return HSAI_STATUS_OK;
}

__attribute__((weak)) int hsai_route_del(uint16_t vrf_id, uint32_t prefix,
					  uint8_t len)
{
	(void)vrf_id; (void)prefix; (void)len;
	return HSAI_STATUS_OK;
}
#endif

static struct hsl_host_entry host_table[HSL_ROUTE_MAX_HOSTS];
static struct hsl_route_entry route_table[HSL_ROUTE_MAX_ROUTES];
static struct hsl_fdb_entry fdb_table[HSL_ROUTE_MAX_FDB];
static struct hsl_route_stats route_stats;
static bool route_inited;

static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static uint32_t prefix_mask(uint8_t len)
{
	if (len == 0)
		return 0;
	if (len >= 32)
		return 0xffffffffu;
	return htonl(0xffffffffu << (32 - len));
}

static struct hsl_host_entry *host_find(uint16_t vrf_id, uint32_t ip)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
		if (host_table[i].used && host_table[i].key.vrf_id == vrf_id &&
		    host_table[i].key.ip == ip)
			return &host_table[i];
	}
	return NULL;
}

static struct hsl_host_entry *host_alloc(void)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
		if (!host_table[i].used) {
			memset(&host_table[i], 0, sizeof(host_table[i]));
			host_table[i].used = true;
			return &host_table[i];
		}
	}
	return NULL;
}

static struct hsl_route_entry *route_find(uint16_t vrf_id, uint32_t prefix,
					  uint8_t len)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		if (route_table[i].used &&
		    route_table[i].vrf_id == vrf_id &&
		    route_table[i].prefix == prefix &&
		    route_table[i].prefix_len == len)
			return &route_table[i];
	}
	return NULL;
}

static struct hsl_route_entry *route_alloc(void)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		if (!route_table[i].used) {
			memset(&route_table[i], 0, sizeof(route_table[i]));
			route_table[i].used = true;
			return &route_table[i];
		}
	}
	return NULL;
}

static struct hsl_fdb_entry *fdb_find(uint16_t vlan, const uint8_t *mac)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_FDB; i++) {
		if (fdb_table[i].used && fdb_table[i].vlan == vlan &&
		    !memcmp(fdb_table[i].mac, mac, 6))
			return &fdb_table[i];
	}
	return NULL;
}

static struct hsl_fdb_entry *fdb_alloc(void)
{
	for (size_t i = 0; i < HSL_ROUTE_MAX_FDB; i++) {
		if (!fdb_table[i].used) {
			memset(&fdb_table[i], 0, sizeof(fdb_table[i]));
			fdb_table[i].used = true;
			return &fdb_table[i];
		}
	}
	return NULL;
}

static void host_log(const struct hsl_host_entry *h, const char *what)
{
	char ip[INET_ADDRSTRLEN];
	char mac[32];

	hsl_ipv4_str(h->key.ip, ip, sizeof(ip));
	hsl_mac_str(h->mac, mac, sizeof(mac));
	HSL_LOG(HSL_DBG_API | HSL_DBG_HOST,
		"HOST %s vrf=%u vlan=%u ip=%s mac=%s gport=%u nh=%u state=%s",
		what, h->key.vrf_id, h->key.vlan, ip, mac, h->gport,
		h->nexthop_id, hsl_host_state_str(h->state));
}

void hsl_route_init(void)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	if (route_inited)
		return;
	memset(host_table, 0, sizeof(host_table));
	memset(route_table, 0, sizeof(route_table));
	memset(fdb_table, 0, sizeof(fdb_table));
	memset(&route_stats, 0, sizeof(route_stats));
	route_inited = true;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ROUTE | HSL_DBG_HOST,
		"ROUTE init");
}

void hsl_route_fini(void)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	if (!route_inited)
		return;
	hsl_route_clear();
	route_inited = false;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ROUTE | HSL_DBG_HOST,
		"ROUTE fini");
}

int hsl_route_clear(void)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	uint32_t hosts = 0, routes = 0, fdb = 0;

	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++)
		if (host_table[i].used)
			hosts++;
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++)
		if (route_table[i].used)
			routes++;
	for (size_t i = 0; i < HSL_ROUTE_MAX_FDB; i++)
		if (fdb_table[i].used)
			fdb++;

	memset(host_table, 0, sizeof(host_table));
	memset(route_table, 0, sizeof(route_table));
	memset(fdb_table, 0, sizeof(fdb_table));
	memset(&route_stats, 0, sizeof(route_stats));

	HSL_LOG(HSL_DBG_API | HSL_DBG_ROUTE | HSL_DBG_HOST,
		"ROUTE clear hosts=%u routes=%u fdb=%u", hosts, routes, fdb);
	return HSL_OK;
}

/* -------------------------------------------------------------------------
 * Host routes
 * ------------------------------------------------------------------------- */

int hsl_route_host_sync(struct hsl_host_entry *host)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_route_entry *route;
	bool is_new;
	int ret;

	if (!host || host->state != HSL_HOST_READY)
		return HSL_ERR_INVAL;

	route = route_find(host->key.vrf_id, host->key.ip, 32);
	is_new = route == NULL;
	if (is_new) {
		route = route_alloc();
		if (!route)
			return HSL_ERR_NOMEM;
	}

	route->used = true;
	route->vrf_id = host->key.vrf_id;
	route->prefix = host->key.ip;
	route->prefix_len = 32;
	route->type = HSL_ROUTE_HOST;
	route->flags = HSL_ROUTE_F_HOST_ROUTE;
	route->nh_ip = host->key.ip;
	route->nexthop_id = host->nexthop_id;
	route->host = host;
	route->state = HSL_ROUTE_PROGRAMMING;
	route->installed = false;
	route->last_update_ns = now_ns();

	/*
	 * host route（/32）：HSL 直接调 HSAI route 模块（hsai_route_*），
	 * 带下一跳出接口 gport 与 HOST_ROUTE 标志（下一跳即主机地址本身）。
	 */
	ret = is_new ? route_hsai_rc_to_hsl(hsai_route_add_gport(
				host->key.vrf_id, host->key.ip, 32,
				host->key.ip, HSAI_ROUTE_TYPE_DEFAULT,
				HSAI_ROUTE_F_HOST_ROUTE, host->gport))
		     : route_hsai_rc_to_hsl(hsai_route_update_gport(
				host->key.vrf_id, host->key.ip, 32,
				host->key.ip, HSAI_ROUTE_TYPE_DEFAULT,
				HSAI_ROUTE_F_HOST_ROUTE, host->gport));
	if (ret != HSL_OK) {
		route->state = HSL_ROUTE_ERROR;
		route->last_error = ret;
		route->last_error_ns = now_ns();
		route_stats.errors++;
		return ret;
	}

	route->state = HSL_ROUTE_READY;
	route->installed = true;

	if (is_new) {
		route_stats.host_routes++;
		route_stats.host_route_adds++;
	} else {
		route_stats.host_route_updates++;
		route->updates++;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_ROUTE,
		"HOST-ROUTE %s vrf=%u ip=0x%08x gport=%u nh=%u",
		is_new ? "add" : "update", host->key.vrf_id, host->key.ip,
		host->gport, host->nexthop_id);
	return HSL_OK;
}

int hsl_route_host_remove(struct hsl_host_entry *host)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_route_entry *route;

	if (!host)
		return HSL_ERR_INVAL;

	route = route_find(host->key.vrf_id, host->key.ip, 32);
	if (!route || route->type != HSL_ROUTE_HOST)
		return HSL_ERR_NOENT;

	if (route->installed)
		(void)route_hsai_rc_to_hsl(hsai_route_del(host->key.vrf_id,
							  host->key.ip, 32));

	route->used = false;
	route_stats.host_routes--;
	route_stats.route_dels++;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ROUTE,
		"HOST-ROUTE del vrf=%u ip=0x%08x", host->key.vrf_id,
		host->key.ip);
	return HSL_OK;
}

void hsl_route_host_ready(struct hsl_host_entry *host)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	uint32_t woken = 0;

	if (!host)
		return;

	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		struct hsl_route_entry *route = &route_table[i];
		int ret;

		if (!route->used || route->state != HSL_ROUTE_WAIT_HOST ||
		    route->nh_ip != host->key.ip ||
		    route->type == HSL_ROUTE_HOST)
			continue;

		route->host = host;
		route->nexthop_id = host->nexthop_id;
		host->refcnt++;
		ret = hsl_sdk_ctc_route_add_gport(route->vrf_id, route->prefix,
						  route->prefix_len,
						  host->key.ip, 0,
						  host->gport);
		if (ret != HSL_OK) {
			host->refcnt--;
			route->host = NULL;
			route->state = HSL_ROUTE_ERROR;
			route->last_error = ret;
			route->last_error_ns = now_ns();
			route_stats.errors++;
			continue;
		}
		route->state = HSL_ROUTE_READY;
		route->installed = true;
		route->last_update_ns = now_ns();
		route->updates++;
		woken++;
	}

	if (woken)
		HSL_LOG(HSL_DBG_ROUTE,
			"ROUTE host-ready vrf=%u nh=0x%08x woken=%u",
			host->key.vrf_id, host->key.ip, woken);
}

void hsl_route_host_update(struct hsl_host_entry *host)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	if (!host)
		return;

	(void)hsl_route_host_sync(host);

	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		struct hsl_route_entry *route = &route_table[i];
		int ret;

		if (!route->used || route->host != host)
			continue;
		if (route->type == HSL_ROUTE_HOST)
			continue;

		ret = hsl_sdk_ctc_route_update(route->vrf_id, route->prefix,
					       route->prefix_len, host->key.ip,
					       0);
		if (ret != HSL_OK) {
			route->state = HSL_ROUTE_ERROR;
			route->last_error = ret;
			route->last_error_ns = now_ns();
			route_stats.errors++;
			continue;
		}
		route->state = HSL_ROUTE_READY;
		route->last_update_ns = now_ns();
		route->updates++;
		route_stats.route_updates++;
	}
}

void hsl_route_host_down(struct hsl_host_entry *host)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	if (!host)
		return;

	host->state = HSL_HOST_STALE;
	host->installed = false;
	(void)hsl_route_host_remove(host);

	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		struct hsl_route_entry *route = &route_table[i];

		if (!route->used || route->host != host ||
		    route->type == HSL_ROUTE_HOST)
			continue;
		if (route->installed)
			(void)hsl_sdk_ctc_route_del(route->vrf_id,
						    route->prefix,
						    route->prefix_len);
		route->installed = false;
		route->state = HSL_ROUTE_WAIT_HOST;
		route->host = NULL;
		route->nexthop_id = 0;
		route_stats.route_dels++;
	}
	host->refcnt = 0;
}

/* -------------------------------------------------------------------------
 * HOST
 * ------------------------------------------------------------------------- */

static int host_resolve_gport(struct hsl_host_entry *host)
{
	struct hsl_if_entry *ifp;
	struct hsl_lag_group *lag;

	if (host->key.vlan != 0) {
		ifp = hsl_if_svi_lookup(host->key.vlan);
		if (!ifp)
			return HSL_ERR_NOENT;
		host->gport = ifp->gport;
		host->l3if_id = ifp->l3if_id;
		if (host->key.ifindex == 0)
			host->key.ifindex = ifp->ifindex;
		return HSL_OK;
	}

	/*
	 * 聚合口（aggN）上的邻居/主机路由（如 AGG1 互联场景的静态 ARP）：
	 * agg 不在 hsl_if 表里，gport 在 hsl_lag 组对象（VPP = bond sw_if_index）；
	 * 按 zebra 登记的内核 bond ifindex（hsl_lag_group_set_ifindex）查找。
	 */
	lag = hsl_lag_group_by_ifindex(host->key.ifindex);
	if (lag && lag->gport) {
		host->gport = lag->gport;
		host->l3if_id = 0;
		return HSL_OK;
	}

	ifp = hsl_if_lookup_ifindex(host->key.ifindex);
	if (!ifp)
		return HSL_ERR_NOENT;
	host->gport = ifp->gport;
	host->l3if_id = ifp->l3if_id;
	return HSL_OK;
}

int hsl_host_add(const struct hsl_host_key *key, const uint8_t *mac,
		 uint8_t source, uint8_t flags)
{
	HSL_ENTER(HSL_DBG_HOST, "");
	struct hsl_host_entry *host;
	int ret;

	if (!route_inited)
		hsl_route_init();
	if (!key || !mac || key->ip == 0)
		return HSL_ERR_INVAL;

	host = host_find(key->vrf_id, key->ip);
	if (host)
		return hsl_host_update(key, mac, flags);

	host = host_alloc();
	if (!host)
		return HSL_ERR_NOMEM;

	host->key = *key;
	memcpy(host->mac, mac, 6);
	host->source = source;
	host->flags = flags;
	host->state = HSL_HOST_PROGRAMMING;
	route_stats.hosts++;
	route_stats.host_adds++;

	if (host_resolve_gport(host) != HSL_OK) {
		host->state = HSL_HOST_WAIT_SVI;
		host_log(host, "wait-svi");
		return HSL_OK;
	}

	ret = hsl_sdk_ctc_host_add(host->key.vrf_id, host->key.ip, host->mac,
				   host->key.vlan, host->gport, 0,
				   &host->arp_id, &host->nexthop_id);
	if (ret != HSL_OK) {
		host->state = HSL_HOST_ERROR;
		host->last_error_ns = now_ns();
		route_stats.errors++;
		host_log(host, "add-failed");
		return ret;
	}

	host->installed = true;
	host->state = HSL_HOST_READY;
	host->last_update_ns = now_ns();
	host_log(host, "add");

	hsl_route_host_ready(host);
	(void)hsl_route_host_sync(host); /* every HOST gets a /32 */

	return HSL_OK;
}

int hsl_host_update(const struct hsl_host_key *key, const uint8_t *mac,
		    uint8_t flags)
{
	HSL_ENTER(HSL_DBG_HOST, "");
	struct hsl_host_entry *host;
	int ret;

	if (!route_inited)
		hsl_route_init();
	if (!key || !mac)
		return HSL_ERR_INVAL;

	host = host_find(key->vrf_id, key->ip);
	if (!host)
		return hsl_host_add(key, mac, HSL_HOST_SRC_ARPD, flags);

	if (host->state == HSL_HOST_READY && host->installed &&
	    host->key.vlan == key->vlan &&
	    host->key.ifindex == key->ifindex &&
	    !memcmp(host->mac, mac, 6)) {
		host->last_update_ns = now_ns();
		return HSL_OK;
	}

	host->key = *key;
	/*
	 * 关键：host 的 vlan/ifindex 可能已变（例如同一 IP 的 ARP 从物理口
	 * 迁移到 SVI vlan10、或接口重建后 ifindex 变化），此时必须按新 key
	 * 重新解析 gport；否则会继续用旧 gport（如物理口 host-to-h1）下发
	 * 邻居/host route，VPP 中 192.168.10.x 的 /32 走物理口而非 bvi0，
	 * SVI 互通失败。
	 */
	if (host_resolve_gport(host) != HSL_OK) {
		if (host->state != HSL_HOST_WAIT_SVI) {
			memcpy(host->mac, mac, 6);
			host->state = HSL_HOST_WAIT_SVI;
			host_log(host, "wait-svi");
			return HSL_OK;
		}
		memcpy(host->mac, mac, 6);
		host_log(host, "still-wait-svi");
		return HSL_OK;
	}

	if (!host->installed) {
		ret = hsl_sdk_ctc_host_add(host->key.vrf_id, host->key.ip,
					   mac, host->key.vlan, host->gport, 0,
					   &host->arp_id, &host->nexthop_id);
	} else {
		ret = hsl_sdk_ctc_host_update(host->key.vrf_id, host->key.ip,
					      mac, host->key.vlan,
					      host->gport);
	}
	if (ret != HSL_OK) {
		host->state = HSL_HOST_ERROR;
		host->last_error_ns = now_ns();
		route_stats.errors++;
		host_log(host, "update-failed");
		return ret;
	}

	memcpy(host->mac, mac, 6);
	host->flags = flags;
	host->installed = true;
	host->state = HSL_HOST_READY;
	host->last_update_ns = now_ns();
	route_stats.host_updates++;
	host_log(host, "update");

	hsl_route_host_ready(host);
	hsl_route_host_update(host);
	return HSL_OK;
}

int hsl_host_del(const struct hsl_host_key *key)
{
	HSL_ENTER(HSL_DBG_HOST, "");
	struct hsl_host_entry *host;
	int ret;

	if (!route_inited)
		hsl_route_init();
	if (!key)
		return HSL_ERR_INVAL;

	host = host_find(key->vrf_id, key->ip);
	if (!host)
		return HSL_ERR_NOENT;

	/* Withdraw dependent prefix routes first (FIB -> HOST ROUTE -> ARP). */
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		struct hsl_route_entry *route = &route_table[i];

		if (!route->used || route->host != host ||
		    route->type == HSL_ROUTE_HOST)
			continue;
		if (route->installed)
			(void)hsl_sdk_ctc_route_del(route->vrf_id,
						    route->prefix,
						    route->prefix_len);
		route->installed = false;
		route->state = HSL_ROUTE_WAIT_HOST;
		route->host = NULL;
		route->nexthop_id = 0;
		route_stats.route_dels++;
	}
	host->refcnt = 0;

	(void)hsl_route_host_remove(host);

	if (host->installed) {
		ret = hsl_sdk_ctc_host_del(host->key.vrf_id, host->key.ip,
					   host->gport);
		if (ret != HSL_OK) {
			host->state = HSL_HOST_ERROR;
			host->last_error_ns = now_ns();
			route_stats.errors++;
			return ret;
		}
	}

	host_log(host, "del");
	host->used = false;
	route_stats.hosts--;
	route_stats.host_dels++;
	return HSL_OK;
}

int hsl_host_flush_ifp(uint16_t vrf_id, uint16_t vlan, uint32_t ifindex)
{
	bool again;

	HSL_ENTER(HSL_DBG_HOST, "vrf=%u vlan=%u ifindex=%u", vrf_id, vlan,
		  ifindex);
	if (!route_inited)
		hsl_route_init();

	do {
		again = false;
		for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
			struct hsl_host_entry *host = &host_table[i];
			struct hsl_host_key key;

			if (!host->used || host->key.vrf_id != vrf_id)
				continue;
			if (vlan != 0) {
				if (host->key.vlan != vlan)
					continue;
			} else if (host->key.vlan != 0 ||
				   host->key.ifindex != ifindex) {
				continue;
			}
			key = host->key;
			(void)hsl_host_del(&key);
			again = true;
			break;
		}
	} while (again);
	return HSL_OK;
}

struct hsl_host_entry *hsl_host_find(uint16_t vrf_id, uint32_t ip)
{
	HSL_ENTER(HSL_DBG_HOST, "vrf=%u ip=%u", vrf_id, ip);
	return host_find(vrf_id, ip);
}

void hsl_host_walk(void (*cb)(const struct hsl_host_entry *e, void *arg),
		   void *arg)
{
	HSL_ENTER(HSL_DBG_HOST, "");
	if (!cb)
		return;
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++)
		if (host_table[i].used)
			cb(&host_table[i], arg);
}

int hsl_route_svi_ready(uint16_t vlan, uint32_t gport, uint16_t l3if)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
		struct hsl_host_entry *host = &host_table[i];
		int ret;

		if (!host->used || host->key.vlan != vlan)
			continue;
		if (host->state != HSL_HOST_WAIT_SVI)
			continue;

		host->gport = gport;
		host->l3if_id = l3if;
		ret = hsl_sdk_ctc_host_add(host->key.vrf_id, host->key.ip,
					   host->mac, host->key.vlan,
					   host->gport, 0, &host->arp_id,
					   &host->nexthop_id);
		if (ret != HSL_OK) {
			host->state = HSL_HOST_ERROR;
			route_stats.errors++;
			continue;
		}
		host->installed = true;
		host->state = HSL_HOST_READY;
		host->last_update_ns = now_ns();
		route_stats.host_updates++;
		hsl_route_host_ready(host);
		hsl_route_host_update(host);
	}
	return HSL_OK;
}

int hsl_route_svi_down(uint16_t vlan)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
		struct hsl_host_entry *host = &host_table[i];

		if (host->used && host->key.vlan == vlan)
			hsl_route_host_down(host);
	}
	return HSL_OK;
}

/* -------------------------------------------------------------------------
 * ROUTE
 * ------------------------------------------------------------------------- */

int hsl_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		  uint32_t nh_ip, uint8_t type, uint8_t flags)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_route_entry *route;
	struct hsl_host_entry *host = NULL;
	int ret;

	if (!route_inited)
		return HSL_ERR_NOTSUP;
	if (len > 32)
		return HSL_ERR_INVAL;

	prefix &= prefix_mask(len);

	if (type == HSL_ROUTE_HOST) {
		host = host_find(vrf_id, nh_ip);
		if (!host)
			return HSL_ERR_NOENT;
		return hsl_route_host_sync(host);
	}

	route = route_find(vrf_id, prefix, len);
	if (route)
		return hsl_route_update(vrf_id, prefix, len, nh_ip, type,
					flags);

	route = route_alloc();
	if (!route)
		return HSL_ERR_NOMEM;

	route->used = true;
	route->vrf_id = vrf_id;
	route->prefix = prefix;
	route->prefix_len = len;
	route->type = type;
	route->flags = flags;
	route->nh_ip = nh_ip;
	route->state = HSL_ROUTE_PROGRAMMING;
	route_stats.route_adds++;

	if (type == HSL_ROUTE_BLACKHOLE ||
	    (flags & HSL_ROUTE_F_BLACKHOLE)) {
		ret = hsl_sdk_ctc_route_add(vrf_id, prefix, len, 0,
					    HSL_ROUTE_F_BLACKHOLE);
		if (ret != HSL_OK) {
			route->state = HSL_ROUTE_ERROR;
			route->last_error = ret;
			route->last_error_ns = now_ns();
			route_stats.errors++;
			return ret;
		}
		route->state = HSL_ROUTE_READY;
		route->installed = true;
		route->last_update_ns = now_ns();
		return HSL_OK;
	}

	if (type == HSL_ROUTE_CONNECTED || type == HSL_ROUTE_LOCAL) {
		ret = hsl_sdk_ctc_route_add(vrf_id, prefix, len, 0,
					    flags);
		if (ret != HSL_OK) {
			route->state = HSL_ROUTE_ERROR;
			route->last_error = ret;
			route->last_error_ns = now_ns();
			route_stats.errors++;
			return ret;
		}
		route->state = HSL_ROUTE_READY;
		route->installed = true;
		route->last_update_ns = now_ns();
		return HSL_OK;
	}

	host = host_find(vrf_id, nh_ip);
	if (!host || host->state != HSL_HOST_READY) {
		route->state = HSL_ROUTE_WAIT_HOST;
		HSL_LOG(HSL_DBG_ROUTE,
			"ROUTE wait-host vrf=%u prefix=0x%08x/%u nh=0x%08x",
			vrf_id, prefix, len, nh_ip);
		return HSL_OK;
	}

	route->host = host;
	route->nexthop_id = host->nexthop_id;
	host->refcnt++;

	ret = hsl_sdk_ctc_route_add_gport(vrf_id, prefix, len, nh_ip, flags,
					  host->gport);
	if (ret != HSL_OK) {
		host->refcnt--;
		route->host = NULL;
		route->state = HSL_ROUTE_ERROR;
		route->last_error = ret;
		route->last_error_ns = now_ns();
		route_stats.errors++;
		return ret;
	}

	route->state = HSL_ROUTE_READY;
	route->installed = true;
	route->last_update_ns = now_ns();
	return HSL_OK;
}

int hsl_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		     uint32_t nh_ip, uint8_t type, uint8_t flags)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_route_entry *route;
	struct hsl_host_entry *host = NULL;
	int ret;

	if (!route_inited)
		return HSL_ERR_NOTSUP;
	if (len > 32)
		return HSL_ERR_INVAL;

	prefix &= prefix_mask(len);

	route = route_find(vrf_id, prefix, len);
	if (!route)
		return hsl_route_add(vrf_id, prefix, len, nh_ip, type, flags);

	if (type == HSL_ROUTE_HOST) {
		host = host_find(vrf_id, nh_ip);
		if (!host)
			return HSL_ERR_NOENT;
		return hsl_route_host_sync(host);
	}

	if (type == HSL_ROUTE_BLACKHOLE ||
	    (flags & HSL_ROUTE_F_BLACKHOLE) ||
	    type == HSL_ROUTE_CONNECTED || type == HSL_ROUTE_LOCAL) {
		ret = route->installed
			      ? hsl_sdk_ctc_route_update(vrf_id, prefix, len,
							 nh_ip, flags)
			      : hsl_sdk_ctc_route_add(vrf_id, prefix, len,
						      nh_ip, flags);
		if (ret != HSL_OK) {
			route->state = HSL_ROUTE_ERROR;
			route->last_error = ret;
			route->last_error_ns = now_ns();
			route_stats.errors++;
			return ret;
		}
		route->state = HSL_ROUTE_READY;
		route->installed = true;
		route->type = type;
		route->flags = flags;
		route->nh_ip = nh_ip;
		route->updates++;
		route->last_update_ns = now_ns();
		route_stats.route_updates++;
		return HSL_OK;
	}

	host = host_find(vrf_id, nh_ip);
	if (!host || host->state != HSL_HOST_READY) {
		if (route->installed)
			(void)hsl_sdk_ctc_route_del(vrf_id, prefix, len);
		if (route->host && route->host->refcnt)
			route->host->refcnt--;
		route->host = NULL;
		route->state = HSL_ROUTE_WAIT_HOST;
		route->installed = false;
		return HSL_OK;
	}

	if (route->host != host) {
		if (route->host && route->host->refcnt)
			route->host->refcnt--;
		route->host = host;
		route->nexthop_id = host->nexthop_id;
		host->refcnt++;
	}

	ret = route->installed
		      ? hsl_sdk_ctc_route_update_gport(vrf_id, prefix, len,
						      nh_ip, flags,
						      host->gport)
		      : hsl_sdk_ctc_route_add_gport(vrf_id, prefix, len, nh_ip,
						    flags, host->gport);
	if (ret != HSL_OK) {
		route->state = HSL_ROUTE_ERROR;
		route->last_error = ret;
		route->last_error_ns = now_ns();
		route_stats.errors++;
		return ret;
	}

	route->state = HSL_ROUTE_READY;
	route->installed = true;
	route->type = type;
	route->flags = flags;
	route->nh_ip = nh_ip;
	route->updates++;
	route->last_update_ns = now_ns();
	route_stats.route_updates++;
	return HSL_OK;
}

int hsl_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_route_entry *route;

	if (!route_inited)
		return HSL_ERR_NOTSUP;
	if (len > 32)
		return HSL_ERR_INVAL;

	prefix &= prefix_mask(len);
	route = route_find(vrf_id, prefix, len);
	if (!route)
		return HSL_ERR_NOENT;

	if (route->type == HSL_ROUTE_HOST && route->host)
		return hsl_route_host_remove(route->host);

	if (route->installed)
		(void)hsl_sdk_ctc_route_del(vrf_id, prefix, len);
	if (route->host && route->host->refcnt)
		route->host->refcnt--;

	route->used = false;
	route_stats.routes--;
	route_stats.route_dels++;
	return HSL_OK;
}

struct hsl_route_entry *hsl_route_find(uint16_t vrf_id, uint32_t prefix,
				       uint8_t len)
{
	return route_find(vrf_id, prefix & prefix_mask(len), len);
}

void hsl_route_walk(void (*cb)(const struct hsl_route_entry *e, void *arg),
		    void *arg)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	if (!cb)
		return;
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++)
		if (route_table[i].used)
			cb(&route_table[i], arg);
}

int hsl_route_bulk_add(uint16_t vrf_id, uint32_t base_prefix, uint8_t len,
		       uint32_t count, uint32_t nh_ip)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	uint32_t step;
	uint32_t base;
	int ret = HSL_OK;

	if (len > 32)
		return HSL_ERR_INVAL;
	step = (len >= 32) ? 1u : (1u << (32 - len));
	base = ntohl(base_prefix);
	base &= ntohl(prefix_mask(len));

	for (uint32_t i = 0; i < count; i++) {
		uint32_t prefix = htonl(base + i * step);

		ret = hsl_route_add(vrf_id, prefix, len, nh_ip,
				    HSL_ROUTE_STATIC, 0);
		if (ret != HSL_OK)
			break;
	}
	return ret;
}

int hsl_route_bulk_update(uint16_t vrf_id, uint32_t nh_ip)
{
	HSL_ENTER(HSL_DBG_ROUTE, "");
	struct hsl_host_entry *host = host_find(vrf_id, nh_ip);
	uint32_t updated = 0;

	if (host) {
		hsl_route_host_update(host);
		return HSL_OK;
	}

	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		struct hsl_route_entry *route = &route_table[i];
		int ret;

		if (!route->used || route->vrf_id != vrf_id ||
		    route->nh_ip != nh_ip)
			continue;
		ret = hsl_sdk_ctc_route_update(route->vrf_id, route->prefix,
					       route->prefix_len, nh_ip, 0);
		if (ret != HSL_OK) {
			route_stats.errors++;
			continue;
		}
		route->updates++;
		route->last_update_ns = now_ns();
		route_stats.route_updates++;
		updated++;
	}
	HSL_LOG(HSL_DBG_ROUTE, "ROUTE bulk update vrf=%u nh=0x%08x n=%u",
		vrf_id, nh_ip, updated);
	return HSL_OK;
}

/* -------------------------------------------------------------------------
 * FDB observation
 * ------------------------------------------------------------------------- */

int hsl_fdb_update(uint16_t vlan, const uint8_t *mac, uint32_t gport,
		   bool refresh_hosts)
{
	HSL_ENTER(HSL_DBG_FDB, "");
	struct hsl_fdb_entry *fdb;
	uint32_t refreshed = 0;

	if (!route_inited)
		hsl_route_init();
	if (!mac || vlan < HSL_ROUTE_MIN_VLAN || vlan > HSL_ROUTE_MAX_VLAN)
		return HSL_ERR_INVAL;

	fdb = fdb_find(vlan, mac);
	if (!fdb) {
		fdb = fdb_alloc();
		if (!fdb)
			return HSL_ERR_NOMEM;
		fdb->vlan = vlan;
		memcpy(fdb->mac, mac, 6);
	}
	fdb->gport = gport;
	fdb->updates++;
	fdb->last_update_ns = now_ns();
	route_stats.fdb_updates++;

	if (refresh_hosts) {
		for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
			struct hsl_host_entry *host = &host_table[i];

			if (!host->used || host->key.vlan != vlan ||
			    memcmp(host->mac, mac, 6))
				continue;
			host->fdb_seen = true;
			host->fdb_gport = gport;
			host->last_fdb_update_ns = now_ns();
			hsl_route_host_update(host);
			refreshed++;
		}
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_FDB,
		"FDB update vlan=%u mac=%02x:%02x:%02x:%02x:%02x:%02x "
		"gport=%u refresh_hosts=%u matched=%u",
		vlan, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], gport,
		refresh_hosts, refreshed);
	return HSL_OK;
}

int hsl_fdb_del(uint16_t vlan, const uint8_t *mac)
{
	HSL_ENTER(HSL_DBG_FDB, "");
	struct hsl_fdb_entry *fdb = fdb_find(vlan, mac);

	if (!fdb)
		return HSL_ERR_NOENT;
	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++) {
		struct hsl_host_entry *host = &host_table[i];

		if (host->used && host->key.vlan == vlan &&
		    !memcmp(host->mac, mac, 6))
			host->fdb_seen = false;
	}
	fdb->used = false;
	return HSL_OK;
}

struct hsl_fdb_entry *hsl_fdb_find(uint16_t vlan, const uint8_t *mac)
{
	HSL_ENTER(HSL_DBG_FDB, "vlan=%u", vlan);
	return fdb_find(vlan, mac);
}

void hsl_fdb_walk(void (*cb)(const struct hsl_fdb_entry *e, void *arg),
		  void *arg)
{
	HSL_ENTER(HSL_DBG_FDB, "");
	if (!cb)
		return;
	for (size_t i = 0; i < HSL_ROUTE_MAX_FDB; i++)
		if (fdb_table[i].used)
			cb(&fdb_table[i], arg);
}

/* -------------------------------------------------------------------------
 * Stats / strings
 * ------------------------------------------------------------------------- */

const struct hsl_route_stats *hsl_route_get_stats(void)
{
	uint32_t hosts = 0, routes = 0, host_routes = 0, fdb = 0;

	for (size_t i = 0; i < HSL_ROUTE_MAX_HOSTS; i++)
		if (host_table[i].used)
			hosts++;
	for (size_t i = 0; i < HSL_ROUTE_MAX_ROUTES; i++) {
		if (!route_table[i].used)
			continue;
		routes++;
		if (route_table[i].type == HSL_ROUTE_HOST)
			host_routes++;
	}
	for (size_t i = 0; i < HSL_ROUTE_MAX_FDB; i++)
		if (fdb_table[i].used)
			fdb++;

	route_stats.hosts = hosts;
	route_stats.routes = routes;
	route_stats.host_routes = host_routes;
	route_stats.fdb_entries = fdb;
	return &route_stats;
}

const char *hsl_host_state_str(uint8_t state)
{
	switch (state) {
	case HSL_HOST_WAIT_SVI:
		return "WAIT_SVI";
	case HSL_HOST_PROGRAMMING:
		return "PROGRAMMING";
	case HSL_HOST_READY:
		return "READY";
	case HSL_HOST_STALE:
		return "STALE";
	case HSL_HOST_ERROR:
		return "ERROR";
	default:
		return "ABSENT";
	}
}

const char *hsl_route_state_str(uint8_t state)
{
	switch (state) {
	case HSL_ROUTE_WAIT_HOST:
		return "WAIT_HOST";
	case HSL_ROUTE_PROGRAMMING:
		return "PROGRAMMING";
	case HSL_ROUTE_READY:
		return "READY";
	case HSL_ROUTE_PARTIAL:
		return "PARTIAL";
	case HSL_ROUTE_STALE:
		return "STALE";
	case HSL_ROUTE_ERROR:
		return "ERROR";
	default:
		return "ABSENT";
	}
}

const char *hsl_route_type_str(uint8_t type)
{
	switch (type) {
	case HSL_ROUTE_CONNECTED:
		return "CONNECTED";
	case HSL_ROUTE_LOCAL:
		return "LOCAL";
	case HSL_ROUTE_STATIC:
		return "STATIC";
	case HSL_ROUTE_DYNAMIC:
		return "DYNAMIC";
	case HSL_ROUTE_BLACKHOLE:
		return "BLACKHOLE";
	case HSL_ROUTE_HOST:
		return "HOST";
	default:
		return "UNKNOWN";
	}
}

void hsl_ipv4_str(uint32_t ip, char *buf, size_t len)
{
	if (!buf || !len)
		return;
	if (!inet_ntop(AF_INET, &ip, buf, len))
		snprintf(buf, len, "0.0.0.0");
}

void hsl_mac_str(const uint8_t *mac, char *buf, size_t len)
{
	if (!buf || !len)
		return;
	if (!mac) {
		snprintf(buf, len, "-");
		return;
	}
	snprintf(buf, len, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1],
		 mac[2], mac[3], mac[4], mac[5]);
}
