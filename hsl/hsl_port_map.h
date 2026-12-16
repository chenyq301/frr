// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL port mapping loader.
 *
 * The switch SDK describes physical ports in /etc/frr/port-mapping.json:
 *
 *   {
 *     "ports": [
 *       { "logic_port": "0x0001", "ifindex": 1, "name": "p1", "type": "PHY" },
 *       ...
 *     ]
 *   }
 *
 * "ifindex" is the fallback; if "name" is present and the interface exists,
 * the named interface is used.  This keeps the packaged mapping valid when
 * Linux ifindexes change in a container/netns lab.
 * "logic_port" is the forwarding-plane gport.  HSL uses the Linux ifindex as
 * the control-plane handle and the logic_port as the gport returned to the
 * HSL IF/LAG modules and ultimately to zebra.
 */

#ifndef HSL_PORT_MAP_H
#define HSL_PORT_MAP_H

#include "hsl_types.h"

/* Environment override used by tests and board integration. */
#define HSL_PORT_MAP_ENV "HSL_PORT_MAPPING_FILE"

/*
 * Global switch mode loaded from port-mapping.json:
 *
 *   "switch_mode": "linux"  -> Linux bond/keep original Linux RX/TX path
 *   "switch_mode": "asic"   -> real switch chip: HSL packet bridges LACP
 *                              frames between the chip and the kernel
 *
 * The default is "linux" so existing lab/regression behavior is unchanged.
 */
enum hsl_switch_mode {
	HSL_SWITCH_MODE_LINUX = 0,
	HSL_SWITCH_MODE_ASIC = 1,
};

enum hsl_switch_mode hsl_port_map_switch_mode(void);
const char *hsl_port_map_switch_mode_str(void);

int hsl_port_map_load(const char *path);
int hsl_port_map_load_default(void);
const char *hsl_port_map_default_path(void);
const char *hsl_port_map_loaded_path(void);

/*
 * 按接口名查 ifindex / gport（物理口优先，其次 SVI）。
 * @return HSL_OK 找到；HSL_ERR_NOENT 未找到；HSL_ERR_INVAL 参数错误。
 */
int hsl_port_map_lookup_by_name(const char *name, uint32_t *ifindex,
				uint32_t *gport);

/*
 * 编译期板型标识：由 HSL_PORT_MAP_TPL_VPP 宏决定。
 *   "vpp"    -> src/hsai/port-mapping.json（hardware_model=docker-vpp）
 *   "vendor" -> xnt_app/hsai/port-mapping.json（hardware_model=docker）
 * 供日志/诊断使用，不参与配置决策。
 */
const char *hsl_port_map_board(void);
unsigned int hsl_port_map_count(void);

/*
 * port-mapping.json 中解析出的端口清单视图。
 *
 * 用途：zebra 启动时遍历显式命名端口，将缺失的同名 netdev 同步创建到
 * Linux 内核；回调内只读，不要修改 HSL 映射表。
 */
struct hsl_port_map_entry_info {
	const char *name;
	uint32_t ifindex;
	uint32_t logic_port;
	bool explicit_name;
};

/*
 * 遍历 port-mapping.json 解析出的端口清单。
 *
 * @param cb  回调函数，不能为 NULL；
 * @param arg 透传给回调的用户参数。
 */
void hsl_port_map_walk(
	void (*cb)(const struct hsl_port_map_entry_info *info, void *arg),
	void *arg);

/*
 * 将 port-mapping 中显式命名端口重绑定到内核真实 ifindex。
 *
 * 功能：按接口名查询当前内核 ifindex，并通过 hsl_if/hsl_packet/hsl_lag
 *       的 rekey 接口同步更新 HSL 三处映射。
 * 方法：采用两阶段迁移，先把所有显式命名端口迁到临时合成 ifindex，再
 *       落到真实 ifindex，避免 JSON 旧 ifindex 与真实 ifindex 交叉冲突。
 * 注意：内核中尚无同名 netdev 的端口保持临时/原映射并告警，不阻断启动；
 *       重复调用幂等（所有端口已对齐时直接返回）。
 *
 * @return HSL_OK 成功（允许部分端口无内核映射），HSL_ERR_* 参数/迁移失败。
 */
int hsl_port_map_sync_kernel_ifindexes(void);

#endif /* HSL_PORT_MAP_H */
