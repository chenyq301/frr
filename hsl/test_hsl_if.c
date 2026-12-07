// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL IF / SVI unit test.
 *
 * Exercises:
 *   - port-mapping.json load (logic_port <-> ifindex);
 *   - SVI create/delete via the HSAI boundary and returned gport/l3if;
 *   - ifindex <-> gport forward/reverse lookup;
 *   - duplicate/conflict/missing/error paths;
 *   - synthetic ifindex, walk/dump.
 */

#include "hsl_if.h"
#include "hsl_port_map.h"

#include <stdio.h>
#include <string.h>
#include <unistd.h>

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

static void walk_cb(const struct hsl_if_entry *e, void *arg)
{
	unsigned int *count = arg;

	if (e)
		(*count)++;
}

static int write_port_map(char *path, size_t len)
{
	FILE *fp;

	snprintf(path, len, "/tmp/hsl-if-port-map-%d.json", (int)getpid());
	fp = fopen(path, "w");
	if (!fp)
		return -1;
	fprintf(fp,
		"{\n"
		"  \"ports\": [\n"
		"    { \"logic_port\": \"0x2000\", \"ifindex\": 200, \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x2001\", \"ifindex\": 201, \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x0000\", \"ifindex\": 202, \"type\": \"PHY\" }\n"
		"  ]\n"
		"}\n");
	fclose(fp);
	return 0;
}

int main(void)
{
	char map_path[128];
	struct hsl_if_entry *e;
	uint32_t gport = 0, ifindex = 0;
	uint16_t l3if = 0;
	unsigned int count = 0;

	hsl_debug_set("all");
	hsl_if_init();

	printf("\n[IF] port-mapping.json load\n");
	CHECK(write_port_map(map_path, sizeof(map_path)) == 0,
	      "write temporary port-mapping.json");
	CHECK(hsl_port_map_load(map_path) == HSL_OK, "load port-mapping.json");
	CHECK(hsl_port_map_count() == 3, "loaded 3 ports (got %u)",
	      hsl_port_map_count());
	CHECK(hsl_if_gport_by_ifindex(200, &gport) == HSL_OK &&
		      gport == 0x2000,
	      "ifindex 200 -> logic_port 0x2000 (got 0x%x)", gport);
	CHECK(hsl_if_gport_by_ifindex(201, &gport) == HSL_OK &&
		      gport == 0x2001,
	      "ifindex 201 -> logic_port 0x2001 (got 0x%x)", gport);
	CHECK(hsl_if_gport_by_ifindex(202, &gport) == HSL_OK && gport == 0,
	      "ifindex 202 -> logic_port 0x0 (got 0x%x)", gport);
	CHECK(hsl_if_ifindex_by_gport(0x2000, &ifindex) == HSL_OK &&
		      ifindex == 200,
	      "logic_port 0x2000 -> ifindex 200");
	CHECK(hsl_if_gport_by_ifindex(999, &gport) == HSL_ERR_NOENT,
	      "unknown ifindex -> NOENT");
	unlink(map_path);

	printf("\n[SVI] create / lookup / reverse\n");
	CHECK(hsl_if_svi_create(10, 100, "vlan10", &gport, &l3if) == HSL_OK,
	      "create SVI vlan10");
	CHECK(gport == 0x100a, "SVI gport returned (0x%x)", gport);
	CHECK(l3if == 0x10a, "SVI l3if returned (0x%x)", l3if);
	e = hsl_if_svi_lookup(10);
	CHECK(e && e->ifindex == 100 && e->gport == gport,
	      "SVI lookup by VLAN");
	CHECK(hsl_if_lookup_ifindex(100) == e, "SVI lookup by ifindex");
	ifindex = 0;
	CHECK(hsl_if_ifindex_by_gport(gport, &ifindex) == HSL_OK &&
		      ifindex == 100,
	      "gport -> ifindex reverse lookup");
	gport = 0;
	CHECK(hsl_if_gport_by_ifindex(100, &gport) == HSL_OK &&
		      gport == 0x100a,
	      "ifindex -> gport forward lookup");
	CHECK(hsl_if_svi_create(10, 100, "vlan10", NULL, NULL) == HSL_OK,
	      "duplicate SVI create is idempotent");
	CHECK(hsl_if_svi_create(10, 101, "vlan10x", &gport, &l3if) ==
		      HSL_ERR_EXIST,
	      "same VLAN with different ifindex is rejected");

	printf("\n[SVI] type strings / dump\n");
	CHECK(!strcmp(hsl_if_type_str(HSL_IF_TYPE_PORT), "PORT"),
	      "type string PORT");
	CHECK(!strcmp(hsl_if_type_str(HSL_IF_TYPE_SVI), "SVI"),
	      "type string SVI");

	printf("\n[SVI] delete / missing\n");
	CHECK(hsl_if_svi_delete(10) == HSL_OK, "delete SVI vlan10");
	CHECK(hsl_if_svi_lookup(10) == NULL, "SVI removed");
	CHECK(hsl_if_svi_delete(10) == HSL_ERR_NOENT, "delete missing SVI");

	printf("\n[SVI] failure injection\n");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("hsai_svi_create", -1) == HSL_OK,
	      "set hsai_svi_create failure");
	CHECK(hsl_if_svi_create(20, 120, "vlan20", &gport, &l3if) ==
		      HSL_ERR_SDK,
	      "SVI create propagates SDK failure");
	CHECK(hsl_if_svi_lookup(20) == NULL, "failed SVI not stored");

	printf("\n[SVI] synthetic ifindex for FRR pseudo SVI\n");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_if_svi_create(30, 0, "vlan30", &gport, &l3if) == HSL_OK,
	      "create SVI with ifindex 0");
	CHECK(hsl_if_svi_ifindex(30, &ifindex) == HSL_OK &&
		      ifindex == (HSL_IF_SYNTHETIC_IFINDEX_BASE | 30),
	      "synthetic ifindex generated (0x%x)", ifindex);
	CHECK(hsl_if_gport_by_ifindex(ifindex, &gport) == HSL_OK &&
		      gport == 0x101e,
	      "synthetic ifindex -> gport lookup");
	CHECK(hsl_if_svi_delete(30) == HSL_OK, "delete synthetic SVI");

	printf("\n[IF] dump / walk\n");
	count = 0;
	hsl_if_walk(walk_cb, &count);
	CHECK(count == 3, "walk count = %u (3 physical ports)", count);
	hsl_if_dump();

	hsl_if_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
