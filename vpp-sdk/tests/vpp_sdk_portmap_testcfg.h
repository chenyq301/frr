// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vpp_sdk_portmap_testcfg.h - portmap 单元测试的编译开关。
 *
 * 目的：
 *   让 src/vpp_sdk_portmap.c 不依赖 vapi 头文件也能参与单元测试。
 *   vpp_sdk_portmap.c 只做“名字/索引映射”，不发送任何 binary API，
 *   因此可以脱离 VPP 的 vapi/vlib/vppinfra 头文件编译。
 *
 * 用法：
 *   编译测试时加 -DVPP_SDK_PORTMAP_UNIT_TEST，并在 vpp_sdk_portmap.c
 *   顶部通过下面的宏替换内部头文件；正常运行不定义该宏。
 */

#ifndef VPP_SDK_PORTMAP_TESTCFG_H
#define VPP_SDK_PORTMAP_TESTCFG_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

/* portmap.c 的单测分支不包含 vpp_sdk_internal.h，需在本地提供日志桩 */
void vpp_sdk_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define vpp_sdk_dbg vpp_sdk_log

/* 测试版结构体：与 src/vpp_sdk_internal.h 中定义保持字段一致。 */
struct vpp_sdk_portmap_entry {
	char linux_name[IFNAMSIZ];
	uint32_t linux_ifindex;
	uint32_t logic_port;
	char *vpp_name;
	uint32_t sw_if_index;
	bool bound;
	bool link_up;
};

struct vpp_sdk_portmap {
	struct vpp_sdk_portmap_entry entries[128];
	int count;
};

/* 最大端口数（与 VPP_SDK_MAX_PORTS 一致）。 */
#define VPP_SDK_MAX_PORTS 128

/* 测试版端口表：仅 bind 阶段读取 vpp_name/sw_if_index/parent_flags。 */
struct vpp_port {
	char name[IFNAMSIZ];
	char vpp_name[64];
	uint32_t sw_if_index;
	uint32_t parent_mtu;
	uint32_t parent_flags;
};

struct vpp_sdk {
	struct vpp_port ports[VPP_SDK_MAX_PORTS];
	int nports;
};

extern struct vpp_sdk vpp_sdk;

/*
 * 测试专用导出：返回映射表当前条目数。
 *
 * 说明：portmap 在每次 load 后把 map.count 写入该变量，
 * 测试直接读取它，避免依赖函数返回值寄存器。
 */
extern int vpp_sdk_portmap_selftest_count;

/* 测试桩：日志由 tests/test_portmap.c 提供。 */
void vpp_sdk_log(const char *fmt, ...);
void vpp_sdk_warn(const char *fmt, ...);

/*
 * 文本端口映射解析（实现见 src/vpp_sdk_util.c，纯逻辑不依赖 vapi）。
 * 行格式："<linux-ifname> <vpp-ifname>"，# 开头为注释。
 */
int vpp_sdk_port_map_parse(const char *line, char *linux_name,
			   size_t linux_len, char *vpp_name, size_t vpp_len);
int vpp_sdk_port_map_parse_json(const char *json, int index,
				char *linux_name, size_t linux_len,
				char *vpp_name, size_t vpp_len);

#endif /* VPP_SDK_PORTMAP_TESTCFG_H */
