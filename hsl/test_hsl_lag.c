// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL LAG object unit test.
 *
 * Covers:
 *   - port-mapping.json load (logic_port <-> ifindex);
 *   - group lifecycle and gport returned by the HSAI AGG boundary;
 *   - member add/delete, selected set, up/down, reconcile;
 *   - hash / MTU / MAC / dump and failure paths.
 *
 * HSAI-API traces are emitted to stderr and checked by run_hsl_coverage.sh.
 */

#include "hsl_if.h"
#include "hsl_lag.h"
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

static int write_port_map(char *path, size_t len)
{
	FILE *fp;

	snprintf(path, len, "/tmp/hsl-lag-port-map-%d.json", (int)getpid());
	fp = fopen(path, "w");
	if (!fp)
		return -1;
	fprintf(fp,
		"{\n"
		"  \"ports\": [\n"
		"    { \"logic_port\": \"0x0001\", \"ifindex\": 1, \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x0003\", \"ifindex\": 2, \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x0000\", \"ifindex\": 3, \"type\": \"PHY\" }\n"
		"  ]\n"
		"}\n");
	fclose(fp);
	return 0;
}

int main(void)
{
	char map_path[128];
	uint32_t lag_id = 0;
	struct hsl_lag_group *g;
	struct hsl_lag_member *m;
	const char *selected[] = { "p1", "p2" };
	uint8_t mac[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };

	hsl_debug_set("all");
	hsl_if_init();
	hsl_lag_init();

	printf("\n[LAG] port-mapping.json load / logic_port\n");
	CHECK(write_port_map(map_path, sizeof(map_path)) == 0,
	      "write temporary port-mapping.json");
	CHECK(hsl_port_map_load(map_path) == HSL_OK, "load port-mapping.json");
	CHECK(hsl_port_map_count() == 3, "loaded 3 ports (got %u)",
	      hsl_port_map_count());
	CHECK(hsl_lag_port_index_by_ifindex(1) == 1, "ifindex 1 -> port_index 1");
	CHECK(hsl_lag_port_index_by_ifindex(2) == 2, "ifindex 2 -> port_index 2");
	CHECK(hsl_lag_gport_by_ifindex(1) == 0x0001,
	      "ifindex 1 -> logic_port 0x1 (got 0x%x)",
	      hsl_lag_gport_by_ifindex(1));
	CHECK(hsl_lag_gport_by_ifindex(2) == 0x0003,
	      "ifindex 2 -> logic_port 0x3 (got 0x%x)",
	      hsl_lag_gport_by_ifindex(2));
	CHECK(hsl_lag_gport_by_ifindex(3) == 0x0000,
	      "ifindex 3 -> logic_port 0x0 (got 0x%x)",
	      hsl_lag_gport_by_ifindex(3));
	CHECK(hsl_lag_gport_by_ifindex(999) == HSL_LAG_INVALID_GPORT,
	      "unknown ifindex -> invalid gport");
	CHECK(hsl_lag_port_map_add("p4", 4, 4, 0x0004) == HSL_OK,
	      "manual port map add p4");
	CHECK(hsl_lag_gport_by_ifindex(4) == 0x0004,
	      "p4 logic_port 0x4");
	unlink(map_path);

	printf("\n[LAG] 聚合口命名规则（只允许 agg<N>）\n");
	CHECK(hsl_lag_name_valid("agg1") && hsl_lag_name_valid("agg4096") &&
		      hsl_lag_name_valid("agg12"),
	      "agg<N> 合法");
	CHECK(!hsl_lag_name_valid("Po1") && !hsl_lag_name_valid("agg0") &&
		      !hsl_lag_name_valid("agg") && !hsl_lag_name_valid("agg01") &&
		      !hsl_lag_name_valid("agg4097") &&
		      !hsl_lag_name_valid("agg1x") && !hsl_lag_name_valid(""),
	      "非 agg<N> 非法");
	{
		uint32_t bad_id = 0;

		CHECK(hsl_lag_group_create("Po9", HSL_LAG_MODE_STATIC,
					   HSL_LAG_HASH_SRC_DST_IP, 0,
					   &bad_id) == HSL_ERR_INVAL,
		      "create Po9 被拒绝");
	}

	printf("\n[LAG] group create / gport from HSAI AGG\n");
	CHECK(hsl_lag_group_create("agg1", HSL_LAG_MODE_STATIC,
				   HSL_LAG_HASH_SRC_DST_IP, 1500,
				   &lag_id) == HSL_OK,
	      "create agg1");
	CHECK(lag_id == 1, "agg1 lag_id=%u", lag_id);
	g = hsl_lag_group_find("agg1");
	CHECK(g && g->lag_id == lag_id, "find agg1");
	CHECK(g && g->gport == HSL_CTC_LAG_TID_TO_GPORT(g->tid),
	      "agg1 gport=0x%x logic_port", g ? g->gport : 0);
	CHECK(hsl_lag_group_lookup(lag_id) == g, "lookup agg1 by lag_id");
	CHECK(hsl_lag_group_find("agg404") == NULL, "find missing group");

	printf("\n[LAG] group properties\n");
	CHECK(hsl_lag_set_hash(lag_id, HSL_LAG_HASH_SRC_IP) == HSL_OK,
	      "set group hash");
	CHECK(g && g->hash == HSL_LAG_HASH_SRC_IP, "group hash stored");
	CHECK(hsl_lag_set_mtu(lag_id, 9000) == HSL_OK, "set group MTU");
	CHECK(g && g->mtu == 9000, "group MTU stored");
	CHECK(hsl_lag_set_mac(lag_id, mac) == HSL_ERR_NOTSUP,
	      "LAG MAC is not supported by HSAI AGG");

	printf("\n[LAG] members / selected set\n");
	CHECK(hsl_lag_member_add(lag_id, "p1", 1, true) == HSL_OK,
	      "add selected member p1");
	m = NULL;
	for (uint16_t i = 0; g && i < HSL_LAG_MAX_MEMBERS; i++)
		if (g->members[i].used && !strcmp(g->members[i].name, "p1"))
			m = &g->members[i];
	CHECK(m && m->gport == 0x0001, "p1 member gport=0x%x",
	      m ? m->gport : 0);
	CHECK(hsl_lag_member_add(lag_id, "p2", 2, false) == HSL_OK,
	      "add unselected member p2");
	CHECK(hsl_lag_member_set_selected(lag_id, "p2", true) == HSL_OK,
	      "select p2");
	CHECK(hsl_lag_set_selected(lag_id, selected, 2) == HSL_OK,
	      "set selected set {p1,p2}");
	CHECK(hsl_lag_group_up(lag_id) == HSL_OK, "group up");
	CHECK(hsl_lag_reconcile(lag_id) == HSL_OK, "reconcile");
	CHECK(hsl_lag_member_set_selected(lag_id, "p1", false) == HSL_OK,
	      "deselect p1");

	printf("\n[LAG] delete / down / failure paths\n");
	CHECK(hsl_lag_member_del(lag_id, "p1") == HSL_OK, "delete p1");
	CHECK(hsl_lag_member_del(lag_id, "p404") == HSL_ERR_NOENT,
	      "delete missing member");
	CHECK(hsl_lag_group_down(lag_id) == HSL_OK, "group down");
	CHECK(hsl_lag_group_delete(lag_id) == HSL_OK, "delete agg1");
	CHECK(hsl_lag_group_find("agg1") == NULL, "agg1 removed");
	CHECK(hsl_lag_group_delete(lag_id) == HSL_ERR_NOENT,
	      "delete missing group");

	printf("\n[LAG] HSAI AGG failure injection\n");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("hsai_agg_group_create_ex", -1) == HSL_OK,
	      "arm hsai_agg_group_create_ex failure");
	CHECK(hsl_lag_group_create("agg2", HSL_LAG_MODE_STATIC,
				   HSL_LAG_HASH_SRC_DST_IP, 1500,
				   &lag_id) == HSL_ERR_SDK,
	      "group create propagates HSAI failure");
	CHECK(hsl_lag_group_find("agg2") == NULL, "failed group not stored");
	hsl_sdk_ctc_fail_clear();

	printf("\n[LAG] dump\n");
	CHECK(hsl_lag_group_create("agg3", HSL_LAG_MODE_LACP,
				   HSL_LAG_HASH_SRC_DST_IP, 1500,
				   &lag_id) == HSL_OK,
	      "create agg3");
	hsl_lag_dump();

	hsl_lag_fini();
	hsl_if_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
