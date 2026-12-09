/*
 * test_util.c - 纯逻辑单元测试（不依赖 VPP 运行时）。
 *
 * 覆盖：
 *   - switchport 参数校验（P2-2）；
 *   - 端口映射文件行解析（P2-5）。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_util.h"

static int failures;

#define CHECK(cond, msg)                                                       \
	do {                                                                    \
		if (cond) {                                                      \
			printf("PASS: %s\n", msg);                               \
		} else {                                                         \
			printf("FAIL: %s\n", msg);                               \
			failures++;                                              \
		}                                                                \
	} while (0)

static void test_switchport(void)
{
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES] = {0};

	CHECK(vpp_sdk_validate_switchport(true, false, 1, 0, NULL) ==
		      VPP_SDK_SWPORT_OK,
	      "access vlan 1 valid");
	CHECK(vpp_sdk_validate_switchport(true, false, 4094, 0, NULL) ==
		      VPP_SDK_SWPORT_OK,
	      "access vlan 4094 valid");
	CHECK(vpp_sdk_validate_switchport(true, false, 0, 0, NULL) ==
		      VPP_SDK_SWPORT_BAD_ACCESS,
	      "access vlan 0 rejected");
	CHECK(vpp_sdk_validate_switchport(true, false, 4095, 0, NULL) ==
		      VPP_SDK_SWPORT_BAD_ACCESS,
	      "access vlan 4095 rejected");
	CHECK(vpp_sdk_validate_switchport(true, true, 1, 0, NULL) ==
		      VPP_SDK_SWPORT_OK,
	      "trunk native 0 valid");
	CHECK(vpp_sdk_validate_switchport(true, true, 1, 10, NULL) ==
		      VPP_SDK_SWPORT_OK,
	      "trunk native 10 valid");
	CHECK(vpp_sdk_validate_switchport(true, true, 1, 4095, NULL) ==
		      VPP_SDK_SWPORT_BAD_NATIVE,
	      "trunk native 4095 rejected");

	/* 设置 allowed bit 10（byte 1, bit 2）。 */
	map[10 / 8] |= (uint8_t)(1u << (10 % 8));
	CHECK(vpp_sdk_validate_switchport(true, true, 1, 10, map) ==
		      VPP_SDK_SWPORT_NATIVE_CONFLICT,
	      "native vlan also in allowed list rejected");
	CHECK(vpp_sdk_validate_switchport(false, true, 0, 10, map) ==
		      VPP_SDK_SWPORT_OK,
	      "disabled port skips validation");
}

static void test_port_map(void)
{
	char lname[16];
	char vpp[64];
	int rv;

	rv = vpp_sdk_port_map_parse("to-h1 host-to-h1\n", lname, sizeof(lname),
				    vpp, sizeof(vpp));
	CHECK(rv == 1, "port map line parsed");
	CHECK(!strcmp(lname, "to-h1") && !strcmp(vpp, "host-to-h1"),
	      "port map names correct");

	rv = vpp_sdk_port_map_parse("  # comment\n", lname, sizeof(lname), vpp,
				    sizeof(vpp));
	CHECK(rv == 0, "comment line skipped");

	rv = vpp_sdk_port_map_parse("\n", lname, sizeof(lname), vpp, sizeof(vpp));
	CHECK(rv == 0, "empty line skipped");

	rv = vpp_sdk_port_map_parse("a b c\n", lname, sizeof(lname), vpp,
				    sizeof(vpp));
	CHECK(rv == -EINVAL, "three fields rejected");

	rv = vpp_sdk_port_map_parse("only-one\n", lname, sizeof(lname), vpp,
				    sizeof(vpp));
	CHECK(rv == -EINVAL, "single field rejected");

	rv = vpp_sdk_port_map_parse(
		"this-name-is-way-too-long host-x\n", lname, sizeof(lname),
		vpp, sizeof(vpp));
	CHECK(rv == -EINVAL, "long linux name rejected");
}

static void test_port_map_json(void)
{
	const char *json =
		"{\"ports\":["
		"{\"ifname\":\"to-h1\",\"vpp_name\":\"host-to-h1\"},"
		"{\"linux\":\"uplink1\",\"vpp\":\"GigabitEthernet0/8/0\"}"
		"]}";
	char lname[16];
	char vpp[64];
	int rv;

	rv = vpp_sdk_port_map_parse_json(json, 0, lname, sizeof(lname), vpp,
					 sizeof(vpp));
	CHECK(rv == 1 && !strcmp(lname, "to-h1") &&
		      !strcmp(vpp, "host-to-h1"),
	      "json port map entry 0");

	rv = vpp_sdk_port_map_parse_json(json, 1, lname, sizeof(lname), vpp,
					 sizeof(vpp));
	CHECK(rv == 1 && !strcmp(lname, "uplink1") &&
		      !strcmp(vpp, "GigabitEthernet0/8/0"),
	      "json port map entry 1");

	rv = vpp_sdk_port_map_parse_json(json, 2, lname, sizeof(lname), vpp,
					 sizeof(vpp));
	CHECK(rv == 0, "json port map end");

	rv = vpp_sdk_port_map_parse_json(
		"{\"ports\":[{\"ifname\":\"x\"}]}", 0, lname,
		sizeof(lname), vpp, sizeof(vpp));
	CHECK(rv == -EINVAL, "json missing vpp_name rejected");

	rv = vpp_sdk_port_map_parse_json("not-json", 0, lname, sizeof(lname),
					 vpp, sizeof(vpp));
	CHECK(rv == 0, "non-array json yields no entries");
}

int main(void)
{
	test_switchport();
	test_port_map();
	test_port_map_json();
	if (failures) {
		printf("RESULT: FAIL (%d)\n", failures);
		return 1;
	}
	printf("RESULT: PASS\n");
	return 0;
}
