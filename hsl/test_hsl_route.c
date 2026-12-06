// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL host / route / FDB linkage unit test.
 *
 * Focus:
 *   - SVI host routes (/32) for 10 hosts;
 *   - 1000 prefix routes behind those hosts;
 *   - FDB update on the SVI VLAN refreshes 10 host routes and 1000 routes;
 *   - delete/error paths.
 */

#include "hsl_route.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>

#include "hsl_if.h"
#include "hsl_sdk_ctc.h"

static int pass;
static int fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			pass++;                                              \
			printf("  PASS  " fmt "\n", ##__VA_ARGS__);          \
		} else {                                                     \
			fail++;                                              \
			printf("  FAIL  " fmt "\n", ##__VA_ARGS__);          \
		}                                                            \
	} while (0)

static uint32_t ip4(const char *s)
{
	struct in_addr a;

	inet_pton(AF_INET, s, &a);
	return a.s_addr;
}

static void mac6(uint8_t mac[6], uint8_t last)
{
	mac[0] = 0x00;
	mac[1] = 0x11;
	mac[2] = 0x22;
	mac[3] = 0x33;
	mac[4] = 0x44;
	mac[5] = last;
}

int main(void)
{
	struct hsl_host_entry *hosts[10];
	struct hsl_host_key key = {};
	uint8_t mac[6];
	uint32_t gport = 0;
	uint16_t l3if = 0;
	uint32_t base = ip4("10.0.0.0");
	const struct hsl_route_stats *st;
	int ret;

	hsl_debug_set("host,route,fdb,error,state");
	hsl_if_init();
	hsl_route_init();

	CHECK(hsl_if_svi_create(10, 100, "vlan10", &gport, &l3if) == HSL_OK,
	      "create SVI vlan10");
	CHECK(gport != 0 && l3if != 0, "SVI gport=%u l3if=%u", gport, l3if);

	printf("\n[HOST] add 10 hosts and host routes\n");
	for (int i = 0; i < 10; i++) {
		char ipbuf[32];

		snprintf(ipbuf, sizeof(ipbuf), "192.168.10.%d", i + 1);
		key.vrf_id = 0;
		key.vlan = 10;
		key.ifindex = 0;
		key.ip = ip4(ipbuf);
		mac6(mac, (uint8_t)(i + 1));

		ret = hsl_host_add(&key, mac, HSL_HOST_SRC_STATIC,
				   HSL_HOST_F_STATIC | HSL_HOST_F_HOST_ROUTE);
		CHECK(ret == HSL_OK, "host add %s", ipbuf);
		hosts[i] = hsl_host_find(0, key.ip);
		CHECK(hosts[i] && hosts[i]->state == HSL_HOST_READY,
		      "host %s READY gport=%u", ipbuf,
		      hosts[i] ? hosts[i]->gport : 0);
		CHECK(hosts[i] && hosts[i]->gport == gport,
		      "host %s uses SVI gport", ipbuf);
	}

	st = hsl_route_get_stats();
	CHECK(st->hosts == 10, "stats hosts=%u", st->hosts);
	CHECK(st->host_routes == 10, "stats host_routes=%u",
	      st->host_routes);
	CHECK(st->routes == 10, "stats routes=%u", st->routes);

	printf("\n[ROUTE] add 1000 routes via the 10 hosts\n");
	for (int i = 0; i < 1000; i++) {
		uint32_t prefix = htonl(ntohl(base) + (uint32_t)i * 256);
		struct hsl_host_entry *h = hosts[i % 10];

		ret = hsl_route_add(0, prefix, 24, h->key.ip,
				    HSL_ROUTE_STATIC, 0);
		if (ret != HSL_OK) {
			CHECK(false, "route add i=%d ret=%d", i, ret);
			break;
		}
	}
	st = hsl_route_get_stats();
	CHECK(st->routes == 1010, "stats routes=%u (10 host + 1000)",
	      st->routes);
	CHECK(st->host_routes == 10, "stats host_routes=%u",
	      st->host_routes);

	printf("\n[FDB] update 10 SVI host entries\n");
	for (int i = 0; i < 10; i++) {
		mac6(mac, (uint8_t)(i + 1));
		ret = hsl_fdb_update(10, mac, 0x2000 + i, true);
		CHECK(ret == HSL_OK, "fdb update host %d", i + 1);
		CHECK(hosts[i]->fdb_seen && hosts[i]->fdb_gport ==
			      (uint32_t)(0x2000 + i),
		      "host %d fdb_seen gport=0x%x", i + 1,
		      hosts[i]->fdb_gport);
	}
	st = hsl_route_get_stats();
	CHECK(st->fdb_entries == 10, "stats fdb_entries=%u",
	      st->fdb_entries);
	CHECK(st->fdb_updates == 10, "stats fdb_updates=%llu",
	      (unsigned long long)st->fdb_updates);
	CHECK(st->host_route_updates >= 10,
	      "stats host_route_updates=%llu",
	      (unsigned long long)st->host_route_updates);
	CHECK(st->route_updates >= 1000, "stats route_updates=%llu",
	      (unsigned long long)st->route_updates);

	printf("\n[ROUTE] bulk update via host1\n");
	{
		uint64_t before = st->route_updates;

		ret = hsl_route_bulk_update(0, hosts[0]->key.ip);
		CHECK(ret == HSL_OK, "bulk update via host1");
		st = hsl_route_get_stats();
		CHECK(st->route_updates > before,
		      "bulk update route_updates=%llu > %llu",
		      (unsigned long long)st->route_updates,
		      (unsigned long long)before);
	}

	printf("\n[HOST] delete host1 withdraws host route and dependent FIB\n");
	key = hosts[0]->key;
	ret = hsl_host_del(&key);
	CHECK(ret == HSL_OK, "delete host1");
	st = hsl_route_get_stats();
	CHECK(st->hosts == 9, "stats hosts=%u", st->hosts);
	CHECK(st->host_routes == 9, "stats host_routes=%u",
	      st->host_routes);

	printf("\n[HOST] failure injection\n");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("hsai_ipuc_arp_ipv4_add", -1) == HSL_OK,
	      "inject arp add failure");
	key.vrf_id = 0;
	key.vlan = 10;
	key.ip = ip4("192.168.10.99");
	mac6(mac, 0x99);
	ret = hsl_host_add(&key, mac, HSL_HOST_SRC_STATIC,
			   HSL_HOST_F_HOST_ROUTE);
	CHECK(ret != HSL_OK, "host add propagates SDK failure");
	st = hsl_route_get_stats();
	CHECK(st->hosts == 10, "failed host still tracked for retry=%u",
	      st->hosts);
	CHECK(st->errors > 0, "stats errors=%llu",
	      (unsigned long long)st->errors);
	hsl_sdk_ctc_fail_clear();

	printf("\n[FDB] delete observation\n");
	mac6(mac, 0x02);
	CHECK(hsl_fdb_del(10, mac) == HSL_OK, "fdb del host2");
	CHECK(hsl_fdb_find(10, mac) == NULL, "fdb host2 removed");

	printf("\n[ROUTE] WAIT_HOST -> READY -> WAIT_HOST -> READY\n");
	{
		struct hsl_route_entry *rt;
		struct hsl_host_key k2 = {};
		uint32_t p50 = ip4("10.9.0.0");

		k2.vrf_id = 0;
		k2.vlan = 10;
		k2.ip = ip4("192.168.10.50");
		CHECK(hsl_route_add(0, p50, 24, k2.ip,
				    HSL_ROUTE_STATIC, 0) == HSL_OK,
		      "route before host accepted");
		rt = hsl_route_find(0, p50, 24);
		CHECK(rt && rt->state == HSL_ROUTE_WAIT_HOST,
		      "route is WAIT_HOST");
		mac6(mac, 0x50);
		CHECK(hsl_host_add(&k2, mac, HSL_HOST_SRC_STATIC,
				   HSL_HOST_F_HOST_ROUTE) == HSL_OK,
		      "host add wakes route");
		CHECK(rt->state == HSL_ROUTE_READY && rt->host != NULL &&
			      rt->host->refcnt >= 1,
		      "route READY after host add ref=%u",
		      rt->host ? rt->host->refcnt : 0);
		CHECK(hsl_host_del(&k2) == HSL_OK, "delete host");
		CHECK(rt->state == HSL_ROUTE_WAIT_HOST,
		      "route back to WAIT_HOST");
		CHECK(rt->host == NULL, "route no longer references deleted host");
		CHECK(hsl_host_add(&k2, mac, HSL_HOST_SRC_STATIC,
				   HSL_HOST_F_HOST_ROUTE) == HSL_OK,
		      "re-add host");
		CHECK(rt->state == HSL_ROUTE_READY,
		      "route READY after host re-add");
		CHECK(hsl_route_del(0, p50, 24) == HSL_OK,
		      "delete dependent route");
		CHECK(hsl_host_del(&k2) == HSL_OK, "delete host again");
	}

	printf("\n[CLEAR]\n");
	CHECK(hsl_route_clear() == HSL_OK, "route clear");
	st = hsl_route_get_stats();
	CHECK(st->hosts == 0 && st->routes == 0 && st->fdb_entries == 0,
	      "clear resets objects");

	hsl_route_fini();
	hsl_if_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
