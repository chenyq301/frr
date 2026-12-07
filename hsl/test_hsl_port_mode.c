// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL port-mapping switch-mode parser test.
 *
 * Covers:
 *   - "switch_mode": "linux" -> HSL_SWITCH_MODE_LINUX
 *   - "switch_mode": "asic"  -> HSL_SWITCH_MODE_ASIC
 *   - missing switch_mode    -> default LINUX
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

static int write_map(const char *path, const char *mode)
{
	FILE *fp = fopen(path, "w");

	if (!fp)
		return -1;
	if (mode)
		fprintf(fp,
			"{\n  \"switch_mode\": \"%s\",\n"
			"  \"ports\": [ { \"logic_port\": \"0x0001\", \"ifindex\": 1 } ]\n}\n",
			mode);
	else
		fprintf(fp,
			"{\n  \"ports\": [ { \"logic_port\": \"0x0001\", \"ifindex\": 1 } ]\n}\n");
	fclose(fp);
	return 0;
}

int main(void)
{
	char path[128];

	printf("HSL port-mapping switch-mode test\n");
	hsl_if_init();

	snprintf(path, sizeof(path), "/tmp/hsl-mode-%d.json", (int)getpid());

	CHECK(write_map(path, "linux") == 0, "write linux map");
	CHECK(hsl_port_map_load(path) == HSL_OK, "load linux map");
	CHECK(hsl_port_map_switch_mode() == HSL_SWITCH_MODE_LINUX,
	      "linux mode parsed");
	CHECK(!strcmp(hsl_port_map_switch_mode_str(), "linux"),
	      "linux mode string");

	CHECK(write_map(path, "asic") == 0, "write asic map");
	CHECK(hsl_port_map_load(path) == HSL_OK, "load asic map");
	CHECK(hsl_port_map_switch_mode() == HSL_SWITCH_MODE_ASIC,
	      "asic mode parsed");
	CHECK(!strcmp(hsl_port_map_switch_mode_str(), "asic"),
	      "asic mode string");

	CHECK(write_map(path, NULL) == 0, "write default map");
	CHECK(hsl_port_map_load(path) == HSL_OK, "load default map");
	CHECK(hsl_port_map_switch_mode() == HSL_SWITCH_MODE_LINUX,
	      "missing switch_mode defaults to linux");

	unlink(path);
	hsl_if_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
