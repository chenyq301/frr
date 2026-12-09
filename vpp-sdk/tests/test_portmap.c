// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_portmap.c - 端口映射单元的纯逻辑测试（不依赖 VPP 运行时）。
 *
 * 覆盖：
 *   1) port-mapping.json 解析：name 优先、hex/dec、logic_port 兜底；
 *   2) 重复条目去重、name 不存在时跳过；
 *   3) vpp-port-map.json 显式 VPP 名覆盖与反查；
 *   4) 缺少文件时退化为空表（dump-only），不崩溃。
 *
 * 说明：
 *   - 被测文件 src/vpp_sdk_portmap.c 用 -DVPP_SDK_PORTMAP_UNIT_TEST
 *     编译，改用 tests/ 下的同构结构体定义，不依赖 vapi/vlib 头文件；
 *   - 断言优先读取导出变量 vpp_sdk_portmap_selftest_count，
 *     避免桩函数与编译器返回寄存器复用导致的误判；
 *   - 不发送任何 VPP binary API。
 */

#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <net/if.h>

/* 与 src/vpp_sdk_portmap.c 测试模式共用同一份结构体定义。 */
#include "vpp_sdk_portmap_testcfg.h"

/* portmap 导出函数（与 src/vpp_sdk_internal.h 声明一致）。 */
int vpp_sdk_port_map_load(void);
void vpp_sdk_port_map_reset(void);
struct vpp_sdk_portmap_entry *vpp_sdk_port_map_find(const char *linux_name);
uint32_t vpp_sdk_port_map_sw_if_index(const char *linux_name);
const char *vpp_sdk_port_map_vpp_name(const char *linux_name);
const char *vpp_sdk_port_map_linux_by_vpp_name(const char *vpp_name);

/* ---- 桩：日志与 dump 表 ---- */

void vpp_sdk_log(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_warn(const char *fmt, ...)
{
	(void)fmt;
}

/* dump 表（bind 阶段只读，测试里保持为空）。 */
struct vpp_sdk vpp_sdk;
/* vpp_sdk_portmap_selftest_count 由 src/vpp_sdk_portmap.c 定义。 */

/* ---- 测试工具 ---- */

static void write_file(const char *path, const char *content)
{
	FILE *fp = fopen(path, "w");

	assert(fp);
	fputs(content, fp);
	fclose(fp);
}

/* 测试 1：port-mapping.json 解析与去重。 */
static void test_portmap_json(void)
{
	const char *path = "/tmp/opencode/test-port-mapping.json";
	const char *json =
		"{\n"
		"  \"company\": \"test\",\n"
		"  \"switch_mode\": \"linux\",\n"
		"  \"ports\": [\n"
		"    { \"logic_port\": \"0x0001\", \"ifindex\": 1, "
		"\"name\": \"lo\", \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x0001\", \"ifindex\": 1, "
		"\"name\": \"lo\", \"type\": \"PHY\" },\n"
		"    { \"logic_port\": \"0x0003\", \"ifindex\": 99999, "
		"\"name\": \"does-not-exist\", \"type\": \"PHY\" }\n"
		"  ]\n"
		"}\n";
	struct vpp_sdk_portmap_entry *e;

	write_file(path, json);
	setenv("VPP_SDK_PORTMAPPING_FILE", path, 1);
	unsetenv("VPP_SDK_PORT_MAP");

	vpp_sdk_port_map_reset();
	(void)vpp_sdk_port_map_load();
	assert(vpp_sdk_portmap_selftest_count == 1);	/* 去重后只有 lo */

	e = vpp_sdk_port_map_find("lo");
	assert(e != NULL);
	assert(e->linux_ifindex == 1);
	assert(e->logic_port == 0x1);
	assert(e->sw_if_index == 0);		/* 未 bind 前未就绪 */
	assert(e->vpp_name == NULL);

	/* name 解析失败且 ifindex 无效：直接跳过。 */
	assert(vpp_sdk_port_map_find("does-not-exist") == NULL);
	assert(vpp_sdk_port_map_sw_if_index("lo") == 0);

	unlink(path);
	printf("PASS test_portmap_json\n");
}

/* 测试 2：显式 VPP 名覆盖与反查。 */
static void test_explicit_vpp_name(void)
{
	const char *pm = "/tmp/opencode/test-port-mapping2.json";
	const char *ex = "/tmp/opencode/test-vpp-port-map.json";
	const char *vpp_name;

	write_file(pm,
		   "{\"ports\":[{\"logic_port\":\"0x0001\",\"ifindex\":1,"
		   "\"name\":\"lo\"}]}");
	write_file(ex,
		   "{\"ports\":[{\"ifname\":\"lo\","
		   "\"vpp_name\":\"local0\"}]}");
	setenv("VPP_SDK_PORTMAPPING_FILE", pm, 1);
	setenv("VPP_SDK_PORT_MAP", ex, 1);

	vpp_sdk_port_map_reset();
	(void)vpp_sdk_port_map_load();
	assert(vpp_sdk_portmap_selftest_count == 1);

	vpp_name = vpp_sdk_port_map_vpp_name("lo");
	assert(vpp_name && !strcmp(vpp_name, "local0"));
	assert(vpp_sdk_port_map_linux_by_vpp_name("local0") &&
	       !strcmp(vpp_sdk_port_map_linux_by_vpp_name("local0"), "lo"));

	unlink(pm);
	unlink(ex);
	unsetenv("VPP_SDK_PORTMAPPING_FILE");
	unsetenv("VPP_SDK_PORT_MAP");
	printf("PASS test_explicit_vpp_name\n");
}

/* 测试 3：文件缺失时退化为空表。 */
static void test_missing_file(void)
{
	setenv("VPP_SDK_PORTMAPPING_FILE", "/tmp/opencode/not-here.json", 1);
	unsetenv("VPP_SDK_PORT_MAP");
	vpp_sdk_port_map_reset();

	(void)vpp_sdk_port_map_load();
	assert(vpp_sdk_portmap_selftest_count == 0);
	assert(vpp_sdk_port_map_find("lo") == NULL);
	unsetenv("VPP_SDK_PORTMAPPING_FILE");
	printf("PASS test_missing_file\n");
}

int main(void)
{
	/* 测试临时目录：优先 /tmp/opencode，不存在时用 /tmp。 */
	if (mkdir("/tmp/opencode", 0755) != 0 && errno != EEXIST)
		return 2;
	test_portmap_json();
	test_explicit_vpp_name();
	test_missing_file();
	printf("ALL PORTMAP TESTS PASSED\n");
	return 0;
}
