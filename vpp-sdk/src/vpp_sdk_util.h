/*
 * vpp_sdk_util.h - VPP SDK 中不依赖 vapi 运行时的纯逻辑工具。
 *
 * 这些函数只做参数校验/文本解析，不访问 VPP，也不依赖 libvapiclient，
 * 因此可以被 `make test` 的单元测试直接链接。
 */
#ifndef VPP_SDK_UTIL_H
#define VPP_SDK_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk.h"

/*
 * trunk allow 位图测试。
 *
 * map 必须至少 VPP_SDK_ALLOW_MAP_BYTES（512）字节；bit v 对应 VLAN v。
 * map 为 NULL 表示没有 allow 列表，恒为 false。
 */
#define VPP_SDK_BITMAP_TEST(map, v)                                            \
	((map) && (((map)[(v) / 8] >> ((v) % 8)) & 1u))

/*
 * switchport 参数校验结果。
 *
 * 单独返回原因码，调用方可以据此打印具体错误；单元测试也可直接断言。
 */
enum vpp_sdk_swport_err {
	VPP_SDK_SWPORT_OK = 0,
	VPP_SDK_SWPORT_BAD_ACCESS,	/* access VLAN 越界（0/4095+） */
	VPP_SDK_SWPORT_BAD_NATIVE,	/* trunk native VLAN 越界 */
	VPP_SDK_SWPORT_NATIVE_CONFLICT,	/* native VLAN 同时在 allowed 列表 */
};

/*
 * 校验 switchport 参数。
 *
 * 参数：
 *   enabled     : false 表示清空端口，不校验 VLAN；
 *   trunk       : false=access，true=trunk；
 *   access_vlan : access VLAN（trunk 时忽略）；
 *   native_vlan : trunk native/PVID，0 表示无；
 *   allow_map   : trunk allowed 位图，可为 NULL。
 *
 * 返回：VPP_SDK_SWPORT_OK 或具体错误原因（负数由调用方映射为 -EINVAL）。
 */
enum vpp_sdk_swport_err vpp_sdk_validate_switchport(bool enabled, bool trunk,
						    uint16_t access_vlan,
						    uint16_t native_vlan,
						    const uint8_t *allow_map);

/*
 * 解析一行端口映射配置。
 *
 * 格式：<linux-ifname> <vpp-ifname>
 *   - 以 # 开头的行为注释；空行忽略；
 *   - 两个字段用空白分隔，行尾空白忽略。
 *
 * 返回：
 *   1  : 解析成功；
 *   0  : 空行/注释，跳过；
 *   -EINVAL : 字段数量不是 2，或输出缓冲区为空。
 */
int vpp_sdk_port_map_parse(const char *line, char *linux_name,
			   size_t linux_len, char *vpp_name, size_t vpp_len);

/*
 * 从 JSON 端口映射中解析第 index 个条目（P2-5）。
 *
 * 支持 schema（键名兼容 ifname/linux/linux_name、vpp_name/vpp）：
 *   {
 *     "ports": [
 *       {"ifname": "to-h1", "vpp_name": "host-to-h1"},
 *       {"linux": "uplink1", "vpp": "GigabitEthernet0/8/0"}
 *     ]
 *   }
 *
 * 返回：1 成功；0 没有更多条目；-EINVAL JSON/字段错误。
 */
int vpp_sdk_port_map_parse_json(const char *json, int index,
				char *linux_name, size_t linux_len,
				char *vpp_name, size_t vpp_len);

#endif /* VPP_SDK_UTIL_H */
