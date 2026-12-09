// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL VLAN object layer.
 *
 * 调用层次（本次架构修正后）：
 *
 *   zebra_switch_hal.c
 *     -> hsl_vlan_*                （HSL API，zebra 只允许调用这一层）
 *       -> hsl_sdk_ctc_vlan_*      （HSL 的 HSAI 边界/分发）
 *         -> hsai_vpp_vlan_*       （HSAI VPP 后端）
 *           -> vpp_sdk_*           （VPP SDK）
 *
 * 或者 CTC 后端：
 *         -> hsai_vlan_* / hsai_if_*（真实 HSAI，调用 CTC SDK）
 *
 * 本文件不包含 vpp_sdk.h，也不直接调用任何 VPP API。
 */

#ifndef HSL_VLAN_H
#define HSL_VLAN_H

#include "hsl_types.h"

#define HSL_VLAN_MIN 1
#define HSL_VLAN_MAX 4094
/* trunk allow 位图：每个 bit 对应一个 VLAN，共 512 字节。 */
#define HSL_VLAN_ALLOW_BYTES ((HSL_VLAN_MAX + 8) / 8)

/*
 * 初始化 HSL VLAN 层。
 *
 * 当前实现是幂等的轻量初始化；真正的 backend 初始化由
 * hsl_sdk_ctc_vlan_* 在首次调用时懒加载（VPP 后端会调用
 * vpp_sdk_init_once）。
 */
int hsl_vlan_init(void);

/*
 * 创建/删除 VLAN。
 *
 * 返回值：
 *   HSL_OK         成功（VPP 或真实 HSAI 后端）；
 *   HSL_ERR_NOTSUP 当前环境没有可用的 VLAN 后端（例如 host 模拟），
 *                  zebra hal 会回退 Linux bridge；
 *   HSL_ERR_SDK    HSAI/VPP 后端返回失败；
 *   HSL_ERR_INVAL  参数非法。
 */
int hsl_vlan_create(uint16_t vlan);
int hsl_vlan_delete(uint16_t vlan);

/*
 * 查询 VLAN 的 BD 归属。
 *
 * @param exists 输出：BD 是否存在；
 * @param owned  输出：存在时是否为本 SDK 创建（bd_tag 匹配）。
 *
 * 返回 HSL_OK/HSL_ERR_NOTSUP/HSL_ERR_SDK/HSL_ERR_INVAL。
 */
int hsl_vlan_probe(uint16_t vlan, bool *exists, bool *owned);

/**
 * 应用一个端口的 switchport 状态（access/trunk/native）。
 *
 * @param ifindex     Linux ifindex（控制面句柄，HSL 用它找 HSAI gport）
 * @param enabled     switchport 是否使能
 * @param trunk       false=access，true=trunk
 * @param access_vlan access VLAN
 * @param native_vlan trunk native/PVID VLAN，0=无
 * @param allow_map   trunk allow 位图（HSL_VLAN_ALLOW_BYTES 字节），可为 NULL
 *
 * 注意：
 *   - zebra hal 只调用本函数，不直接调用 HSAI/VPP SDK；
 *   - HSL 不解析 allow_map 的语义，只负责转发给 HSAI 边界；
 *   - 具体 VPP 对象映射（父接口 vs 子接口）由 HSAI VPP 后端负责。
 */
int hsl_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			uint16_t access_vlan, uint16_t native_vlan,
			const uint8_t *allow_map);

#endif /* HSL_VLAN_H */
