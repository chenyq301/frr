// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL LAG object unit test.
 *
 * Covers group lifecycle, port mapping, member add/delete, selected-set
 * programming and up/down transitions through the HSAI boundary.
 */

#include "hsl_lag.h"

#include <stdio.h>
#include <string.h>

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

int main(void)
{
	uint32_t lag_id = 0;
	struct hsl_lag_group *g;

	hsl_debug_set("all");
	hsl_lag_init();

	printf("\n[LAG] port map / group create\n");
	CHECK(hsl_lag_port_map_add("p1", 1, 1, 0x1000) == HSL_OK,
	      "add port map p1");
	CHECK(hsl_lag_port_map_add("p2", 2, 2, 0x2000) == HSL_OK,
	      "add port map p2");
	CHECK(hsl_lag_group_create("Po1", HSL_LAG_MODE_STATIC,
				   HSL_LAG_HASH_SRC_DST_IP, 1500,
				   &lag_id) == HSL_OK,
	      "create Po1");
	CHECK(lag_id != 0, "Po1 lag_id=%u", lag_id);
	g = hsl_lag_group_find("Po1");
	CHECK(g && g->lag_id == lag_id, "find Po1");

	printf("\n[LAG] member add / selected / up\n");
	CHECK(hsl_lag_member_add(lag_id, "p1", 1, true) == HSL_OK,
	      "add selected member p1");
	CHECK(hsl_lag_member_add(lag_id, "p2", 2, false) == HSL_OK,
	      "add unselected member p2");
	CHECK(hsl_lag_member_set_selected(lag_id, "p2", true) == HSL_OK,
	      "select p2");
	CHECK(hsl_lag_group_up(lag_id) == HSL_OK, "group up");
	CHECK(hsl_lag_reconcile(lag_id) == HSL_OK, "reconcile");

	printf("\n[LAG] member delete / down / destroy\n");
	CHECK(hsl_lag_member_set_selected(lag_id, "p1", false) == HSL_OK,
	      "deselect p1");
	CHECK(hsl_lag_member_del(lag_id, "p1") == HSL_OK, "delete p1");
	CHECK(hsl_lag_group_down(lag_id) == HSL_OK, "group down");
	CHECK(hsl_lag_group_delete(lag_id) == HSL_OK, "delete Po1");
	CHECK(hsl_lag_group_find("Po1") == NULL, "Po1 removed");

	hsl_lag_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
