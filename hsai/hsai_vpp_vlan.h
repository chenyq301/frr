// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI VPP VLAN backend.
 *
 * 这是 HSAI 的 VPP 后端实现：
 *
 *   hsl_sdk_ctc_vlan_*（HSAI 边界/分发）
 *     -> hsai_vpp_vlan_*（本文件，HSAI VPP 后端）
 *       -> vpp_sdk_*（VPP SDK）
 *
 * 本文件是 vpp-sdk API 的唯一调用点；HSL VLAN 层和 zebra hal 都不允许
 * 直接包含 vpp_sdk.h 或调用 vpp_sdk_*。
 *
 * ifindex -> VPP 接口名的映射：
 *   - 本阶段实验环境里 HSL/HSAI 的 gport 默认等于 Linux ifindex；
 *   - 因此这里用 if_indextoname(ifindex) 得到 to-h1 等 Linux 名；
 *   - vpp_sdk 内部再把 host-to-h1 映射到 host-to-h1（去掉 host- 前缀）。
 *   - 真实硬件部署应改为 port-mapping.json 驱动的 gport -> VPP 接口映射，
 *     不要把“ifindex == gport”当永久假设。
 */

#ifndef HSAI_VPP_VLAN_H
#define HSAI_VPP_VLAN_H

#include <stdbool.h>
#include <stdint.h>

/* 创建/删除 VLAN（VPP bridge domain）。返回 0 成功，负数失败。 */
int hsai_vpp_vlan_create(uint16_t vlan);
int hsai_vpp_vlan_delete(uint16_t vlan);

/*
 * 探测 VPP SDK 是否可用（懒连接）。
 * 返回 0 可用，-ENODEV 表示 VPP 未运行/未连接。
 */
int hsai_vpp_ready(void);

/*
 * 应用端口 switchport 状态。
 *
 * 返回值：
 *   0        成功；
 *   -ENODEV  VPP 未就绪或 ifindex 无法解析；
 *   其他负值 VPP SDK/VPP 返回的错误。
 *
 * 注意：allow_map 是 512 字节位图，调用方（HSL）保证长度。
 */
int hsai_vpp_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			     uint16_t access_vlan, uint16_t native_vlan,
			     const uint8_t *allow_map);
int hsai_vpp_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
				   uint16_t access_vlan, uint16_t native_vlan,
				   const uint8_t *allow_map);

/*
 * 查询 VLAN 的 BD 是否存在及归属。
 *
 * 返回值：0 成功；-ENODEV VPP 未就绪；其他负值为 SDK 错误。
 */
int hsai_vpp_vlan_probe(uint16_t vlan, bool *exists, bool *owned);

#endif /* HSAI_VPP_VLAN_H */
