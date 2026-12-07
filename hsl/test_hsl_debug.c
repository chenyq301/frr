// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL / HSAI debug framework unit test.
 *
 * Verifies:
 *   - HSL module name parser and mask control for every HSL module;
 *   - function-entry traces (HSL_ENTER) for every HSL module;
 *   - HSAI boundary debug is ON by default;
 *   - per-module HSAI enable/disable actually filters the boundary trace;
 *   - mask string rendering used by "show debugging".
 */

#include "hsl_acl.h"
#include "hsl_if.h"
#include "hsl_lag.h"
#include "hsl_mirror.h"
#include "hsl_packet.h"
#include "hsl_qos.h"
#include "hsl_route.h"
#include "hsl_sdk_ctc.h"

#include <stdio.h>
#include <string.h>

#define MAX_MSGS 1024
#define MSG_LEN 1024

static char msgs[MAX_MSGS][MSG_LEN];
static int nmsgs;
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

static void log_cb(const char *msg)
{
	if (nmsgs < MAX_MSGS)
		snprintf(msgs[nmsgs], MSG_LEN, "%s", msg);
	nmsgs++;
}

static void clear_msgs(void)
{
	nmsgs = 0;
	msgs[0][0] = '\0';
}

static bool has_msg(const char *needle)
{
	int n = nmsgs < MAX_MSGS ? nmsgs : MAX_MSGS;

	for (int i = 0; i < n; i++)
		if (strstr(msgs[i], needle))
			return true;
	return false;
}

static void test_mask_parser(void)
{
	char buf[256];

	printf("\n[1] debug mask parser\n");
	hsl_debug_set("none");
	CHECK(hsl_debug_get_mask() == 0, "HSL none -> mask 0");

	hsl_debug_set("acl");
	CHECK(hsl_debug_get_mask() == HSL_DBG_ACL, "HSL acl -> ACL bit");

	hsl_debug_set("acl,qos");
	CHECK(hsl_debug_get_mask() == (HSL_DBG_ACL | HSL_DBG_QOS),
	      "HSL acl,qos -> ACL|QOS");

	hsl_debug_set("all");
	CHECK(hsl_debug_get_mask() == HSL_DBG_ALL, "HSL all -> ALL");

	hsl_debug_set("none");
	CHECK(hsl_debug_enable("if", true), "HSL enable if accepted");
	CHECK(hsl_debug_get_mask() == HSL_DBG_IF, "HSL if -> IF bit");
	CHECK(hsl_debug_enable("if", false), "HSL disable if accepted");
	CHECK(hsl_debug_get_mask() == 0, "HSL if disabled -> 0");
	CHECK(!hsl_debug_enable("no-such-module", true),
	      "HSL invalid module rejected");

	hsl_debug_mask_str(buf, sizeof(buf));
	CHECK(!strcmp(buf, "none"), "HSL mask string none (%s)", buf);

	hsl_hsai_debug_set("none");
	CHECK(hsl_hsai_debug_get_mask() == 0, "HSAI none -> mask 0");
	hsl_hsai_debug_set("acl,lag");
	CHECK(hsl_hsai_debug_get_mask() ==
		      (HSL_HSAI_DBG_ACL | HSL_HSAI_DBG_LAG),
	      "HSAI acl,lag -> ACL|LAG");
	hsl_hsai_debug_set("all");
	CHECK(hsl_hsai_debug_get_mask() == HSL_HSAI_DBG_ALL,
	      "HSAI all -> ALL");
	hsl_hsai_debug_mask_str(buf, sizeof(buf));
	CHECK(!strcmp(buf, "all"), "HSAI mask string all (%s)", buf);
	CHECK(!hsl_hsai_debug_enable("no-such-module", true),
	      "HSAI invalid module rejected");
}

struct hsl_entry_case {
	const char *name;
	const char *expect;
	void (*init)(void);
	void (*fini)(void);
};

static void test_hsl_entries(void)
{
	const struct hsl_entry_case cases[] = {
		{"acl", "ENTER hsl_acl_init:", hsl_acl_init, hsl_acl_fini},
		{"if", "ENTER hsl_if_init:", hsl_if_init, hsl_if_fini},
		{"lag", "ENTER hsl_lag_init:", hsl_lag_init, hsl_lag_fini},
		{"mirror", "ENTER hsl_mirror_init:", hsl_mirror_init,
		 hsl_mirror_fini},
		{"packet", "ENTER hsl_packet_init:", hsl_packet_init,
		 hsl_packet_fini},
		{"qos", "ENTER hsl_qos_init:", hsl_qos_init, hsl_qos_fini},
		{"route", "ENTER hsl_route_init:", hsl_route_init,
		 hsl_route_fini},
	};

	printf("\n[2] HSL function-entry traces per module\n");
	hsl_hsai_debug_set("none");
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		clear_msgs();
		hsl_debug_set("none");
		CHECK(hsl_debug_enable(cases[i].name, true),
		      "enable hsl %s", cases[i].name);
		if (cases[i].init)
			cases[i].init();
		CHECK(has_msg(cases[i].expect), "hsl %s entry trace (%s)",
		      cases[i].name, cases[i].expect);
		if (cases[i].fini)
			cases[i].fini();
		hsl_debug_enable(cases[i].name, false);
	}

	/* HOST and FDB are sub-objects of hsl_route; their public lookup
	 * functions must still produce a module-tagged entry trace.
	 */
	hsl_debug_set("none");
	hsl_route_init();
	clear_msgs();
	hsl_debug_enable("host", true);
	(void)hsl_host_find(0, 0);
	CHECK(has_msg("ENTER hsl_host_find:"), "hsl host entry trace");
	hsl_debug_enable("host", false);
	clear_msgs();
	hsl_debug_enable("fdb", true);
	{
		uint8_t mac[6] = {0};

		(void)hsl_fdb_find(0, mac);
	}
	CHECK(has_msg("ENTER hsl_fdb_find:"), "hsl fdb entry trace");
	hsl_debug_enable("fdb", false);
	hsl_route_fini();
}

static void test_hsai_default_and_filter(void)
{
	printf("\n[3] HSAI default-on and per-module filter\n");

	/* QoS only. */
	hsl_debug_set("none");
	hsl_hsai_debug_set("none");
	CHECK(hsl_hsai_debug_enable("qos", true), "HSAI enable qos");
	clear_msgs();
	(void)hsl_sdk_ctc_qos_init();
	CHECK(has_msg("HSAI") && has_msg("QoS HSAI init"),
	      "HSAI qos trace emitted");
	CHECK(!has_msg("ACL HSAI init"), "HSAI ACL trace filtered out");

	/* ACL only. */
	hsl_hsai_debug_set("none");
	CHECK(hsl_hsai_debug_enable("acl", true), "HSAI enable acl");
	clear_msgs();
	(void)hsl_sdk_ctc_acl_init();
	CHECK(has_msg("HSAI") && has_msg("ACL HSAI init"),
	      "HSAI acl trace emitted");
	CHECK(!has_msg("QoS HSAI init"), "HSAI QoS trace filtered out");

	/* Disable all. */
	hsl_hsai_debug_set("none");
	clear_msgs();
	(void)hsl_sdk_ctc_acl_init();
	CHECK(!has_msg("HSAI"), "HSAI all off suppresses boundary trace");

	/* Restore development default for subsequent runs. */
	hsl_hsai_debug_set("all");
	CHECK(hsl_hsai_debug_get_mask() == HSL_HSAI_DBG_ALL,
	      "HSAI all restored");
}

int main(void)
{
	hsl_log_set_callback(log_cb);
	hsl_debug_set("none");
	printf("HSL/HSAI debug framework unit test\n");
	printf("  %s  HSAI default mask is non-zero (0x%x)\n",
	       hsl_hsai_debug_get_mask() ? "PASS" : "FAIL",
	       hsl_hsai_debug_get_mask());
	if (hsl_hsai_debug_get_mask())
		pass++;
	else
		fail++;

	test_mask_parser();
	test_hsl_entries();
	test_hsai_default_and_filter();

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
