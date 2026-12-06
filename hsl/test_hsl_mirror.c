// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL Mirror unit test.
 *
 * Exercises the HSL object layer against the simulated HSAI mirror boundary:
 *   - capability limits (4 sessions, no stats);
 *   - ifindex -> port_index mapping;
 *   - session sync / clear / idempotency;
 *   - source direction change and removal;
 *   - cross-session conflicts;
 *   - source-add and session-add failure rollback;
 *   - lab fallback when no port map exists.
 */

#include "hsl_if.h"
#include "hsl_mirror.h"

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

static void mirror_source(struct hsl_mirror_source *src, const char *name,
			  uint32_t ifindex, uint8_t dir)
{
	memset(src, 0, sizeof(*src));
	src->used = true;
	snprintf(src->ifname, sizeof(src->ifname), "%s", name);
	src->ifindex = ifindex;
	src->dir = dir;
}

static void mirror_session_init(struct hsl_mirror_session *s, uint8_t id,
				const char *dest, uint32_t dest_ifindex)
{
	memset(s, 0, sizeof(*s));
	s->used = true;
	s->id = id;
	s->type = HSL_MIRROR_SESSION_LOCAL_SPAN;
	snprintf(s->dest_ifname, sizeof(s->dest_ifname), "%s", dest);
	s->dest_ifindex = dest_ifindex;
}

int main(void)
{
	struct hsl_mirror_session s;
	struct hsl_mirror_session *lookup;
	uint32_t dest_port = 0;
	uint16_t source_count = 0;
	uint8_t dir = 0;
	bool present = false;

	hsl_debug_set("all");
	hsl_if_init();

	CHECK(hsl_if_map_add(HSL_IF_TYPE_PORT, 10, 0x1000, 0, 0, "p10") ==
		      HSL_OK,
	      "map p10");
	CHECK(hsl_if_map_add(HSL_IF_TYPE_PORT, 20, 0x2000, 0, 0, "p20") ==
		      HSL_OK,
	      "map p20");
	CHECK(hsl_if_map_add(HSL_IF_TYPE_PORT, 30, 0x3000, 0, 0, "p30") ==
		      HSL_OK,
	      "map p30");
	CHECK(hsl_if_port_index_set(10, 1) == HSL_OK, "p10 port_index=1");
	CHECK(hsl_if_port_index_set(20, 2) == HSL_OK, "p20 port_index=2");
	CHECK(hsl_if_port_index_set(30, 3) == HSL_OK, "p30 port_index=3");

	hsl_mirror_init();
	CHECK(hsl_mirror_max_sessions() == 4, "HSL backend max sessions = %d",
	      hsl_mirror_max_sessions());
	CHECK(!hsl_mirror_supports_stats(), "HSL backend stats unsupported");

	printf("\n[Mirror] create session 1\n");
	mirror_session_init(&s, 1, "p20", 20);
	mirror_source(&s.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
	mirror_source(&s.sources[1], "p30", 30, HSL_MIRROR_DIR_BOTH);
	s.source_count = 2;

	CHECK(hsl_mirror_session_sync(&s) == HSL_OK, "sync session 1");
	lookup = hsl_mirror_lookup(1);
	CHECK(lookup && lookup->installed, "session 1 installed");
	CHECK(lookup && lookup->source_count == 2, "session 1 source count");

	CHECK(hsl_sdk_ctc_mirror_session_get(0, &dest_port, &source_count) ==
		      HSL_OK,
	      "SDK session 0 exists");
	CHECK(dest_port == 2, "SDK dest port_index = %u", dest_port);
	CHECK(source_count == 2, "SDK source count = %u", source_count);

	CHECK(hsl_sdk_ctc_mirror_source_get(0, 1, &dir, &present) == HSL_OK &&
		      present && dir == HSL_CTC_MIRROR_DIR_INGRESS,
	      "SDK source p10 ingress");
	CHECK(hsl_sdk_ctc_mirror_source_get(0, 3, &dir, &present) == HSL_OK &&
		      present && dir == HSL_CTC_MIRROR_DIR_BOTH,
	      "SDK source p30 both");

	printf("\n[Mirror] idempotent sync\n");
	CHECK(hsl_mirror_session_sync(&s) == HSL_OK, "sync session 1 again");
	CHECK(hsl_sdk_ctc_mirror_session_get(0, NULL, &source_count) == HSL_OK &&
		      source_count == 2,
	      "SDK source count still 2");

	printf("\n[Mirror] direction change\n");
	s.sources[0].dir = HSL_MIRROR_DIR_EGRESS;
	CHECK(hsl_mirror_session_sync(&s) == HSL_OK, "change p10 to egress");
	CHECK(hsl_sdk_ctc_mirror_source_get(0, 1, &dir, &present) == HSL_OK &&
		      present && dir == HSL_CTC_MIRROR_DIR_EGRESS,
	      "SDK source p10 egress");

	printf("\n[Mirror] source removal\n");
	s.source_count = 1;
	CHECK(hsl_mirror_session_sync(&s) == HSL_OK, "remove p30");
	CHECK(hsl_sdk_ctc_mirror_session_get(0, NULL, &source_count) == HSL_OK &&
		      source_count == 1,
	      "SDK source count = 1");
	CHECK(hsl_sdk_ctc_mirror_source_get(0, 3, NULL, &present) == HSL_OK &&
		      !present,
	      "SDK source p30 removed");

	printf("\n[Mirror] cross-session conflict\n");
	{
		struct hsl_mirror_session s2;

		mirror_session_init(&s2, 2, "p20", 20);
		mirror_source(&s2.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
		s2.source_count = 1;
		CHECK(hsl_mirror_session_sync(&s2) == HSL_ERR_EXIST,
		      "reject dst reuse");
	}
	{
		struct hsl_mirror_session s2;

		mirror_session_init(&s2, 2, "p30", 30);
		mirror_source(&s2.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
		s2.source_count = 1;
		CHECK(hsl_mirror_session_sync(&s2) == HSL_ERR_EXIST,
		      "reject source reuse");
	}

	printf("\n[Mirror] session limit\n");
	mirror_session_init(&s, 5, "p20", 20);
	mirror_source(&s.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
	s.source_count = 1;
	CHECK(hsl_mirror_session_sync(&s) == HSL_ERR_NOTSUP,
	      "session 5 rejected");

	printf("\n[Mirror] clear session 1 before failure tests\n");
	CHECK(hsl_mirror_session_clear(1) == HSL_OK, "clear session 1");
	CHECK(hsl_sdk_ctc_mirror_session_get(0, NULL, NULL) == HSL_ERR_NOENT,
	      "SDK session 0 removed");
	CHECK(hsl_mirror_lookup(1) && !hsl_mirror_lookup(1)->installed,
	      "session 1 not installed");

	printf("\n[Mirror] failure injection\n");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("xnt_tl_mirror_dst_port_en_add", HSL_ERR_SDK) ==
		      HSL_OK,
	      "inject session add failure");
	mirror_session_init(&s, 2, "p30", 30);
	mirror_source(&s.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
	s.source_count = 1;
	CHECK(hsl_mirror_session_sync(&s) == HSL_ERR_SDK,
	      "session add failure propagates");
	CHECK(hsl_sdk_ctc_mirror_session_get(1, NULL, NULL) == HSL_ERR_NOENT,
	      "failed session not present");

	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("xnt_tl_mirror_src_port_en_add", HSL_ERR_SDK) ==
		      HSL_OK,
	      "inject source add failure");
	mirror_session_init(&s, 2, "p30", 30);
	mirror_source(&s.sources[0], "p10", 10, HSL_MIRROR_DIR_INGRESS);
	mirror_source(&s.sources[1], "p20", 20, HSL_MIRROR_DIR_BOTH);
	s.source_count = 2;
	CHECK(hsl_mirror_session_sync(&s) == HSL_ERR_SDK,
	      "source add failure propagates");
	CHECK(hsl_sdk_ctc_mirror_session_get(1, NULL, NULL) == HSL_ERR_NOENT,
	      "source failure rolled back session");

	printf("\n[Mirror] lab fallback port_index\n");
	hsl_sdk_ctc_fail_clear();
	mirror_session_init(&s, 2, "p30", 30);
	mirror_source(&s.sources[0], "p40", 40, HSL_MIRROR_DIR_INGRESS);
	s.source_count = 1;
	CHECK(hsl_mirror_session_sync(&s) == HSL_OK,
	      "sync with unmapped source ifindex");
	CHECK(hsl_sdk_ctc_mirror_source_get(1, 40, &dir, &present) == HSL_OK &&
		      present,
	      "fallback port_index used");

	printf("\n[Mirror] clear\n");
	CHECK(hsl_mirror_session_clear(2) == HSL_OK, "clear session 2");
	CHECK(hsl_sdk_ctc_mirror_session_get(1, NULL, NULL) == HSL_ERR_NOENT,
	      "SDK session 1 removed");
	CHECK(hsl_mirror_lookup(2) && !hsl_mirror_lookup(2)->installed,
	      "session 2 not installed");
	CHECK(hsl_mirror_session_clear(99) == HSL_ERR_INVAL,
	      "invalid clear rejected");

	hsl_mirror_dump();
	CHECK(hsl_mirror_stats(NULL, NULL, NULL, NULL, NULL) == HSL_ERR_NOTSUP,
	      "stats unsupported");

	hsl_mirror_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
