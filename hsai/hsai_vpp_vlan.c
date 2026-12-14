// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI VPP VLAN backend implementation.
 *
 * 本文件是 vpp-sdk 的唯一调用点：
 *   HSL VLAN -> hsal_sdk_ctc_vlan_* -> hsai_vpp_vlan_* -> vpp_sdk_*
 *
 * 注意：
 *   - 这里使用 vpp_sdk 的公共头（include/vpp_sdk.h），不直接使用 vapi；
 *   - vpp_sdk 内部才包含 <vapi/...>；
 *   - 返回 -ENODEV 表示“VPP 不可用/端口不在映射”，上层会映射成
 *     HSL_ERR_NOTSUP，让 zebra hal 回退 Linux bridge。
 */

#include "hsai/hsai_vpp_vlan.h"
#include "hsai/hsai_log.h"

/*
 * 只有 VPP 构建（-DHSL_USE_VPP_SDK）才需要 vpp_sdk.h 和完整实现；
 * 普通 FRR 构建（build_frr.sh 默认没有 --with-vpp-sdk）也要提供
 * hsai_vpp_* 符号，统一返回 -ENODEV，让 hsai.c 的 NOTSUP 映射
 * 正常工作，否则 zebra 链接会报 undefined reference。
 */
#ifndef HSL_USE_VPP_SDK

#include <errno.h>

int hsai_vpp_ready(void)
{
	return -ENODEV;
}

int hsai_vpp_vlan_create(uint16_t vlan)
{
	(void)vlan;
	return -ENODEV;
}

int hsai_vpp_vlan_delete(uint16_t vlan)
{
	(void)vlan;
	return -ENODEV;
}

int hsai_vpp_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			     uint16_t access_vlan, uint16_t native_vlan,
			     const uint8_t *allow_map)
{
	(void)ifindex;
	(void)enabled;
	(void)trunk;
	(void)access_vlan;
	(void)native_vlan;
	(void)allow_map;
	return -ENODEV;
}

int hsai_vpp_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
				   uint16_t access_vlan, uint16_t native_vlan,
				   const uint8_t *allow_map)
{
	(void)gport;
	(void)enabled;
	(void)trunk;
	(void)access_vlan;
	(void)native_vlan;
	(void)allow_map;
	return -ENODEV;
}

int hsai_vpp_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	(void)vlan;
	if (exists)
		*exists = false;
	if (owned)
		*owned = false;
	return -ENODEV;
}

#else /* HSL_USE_VPP_SDK */
#include "vpp_sdk.h"

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

/*
 * 懒连接 VPP SDK。
 *
 * vpp_sdk_init_once() 的功能：
 *   - 探测 /run/vpp/api.sock 或 /run/vpp/vpp-api.sock；
 *   - vapi_ctx_alloc + vapi_connect；
 *   - 检查 VLAN 相关消息能力；
 *   - sw_interface_dump 建立端口映射。
 *
 * 注意事项：
 *   - 失败后 5 秒内不重试，避免每次配置事件都打日志；
 *   - VPP 未启动时返回 -ENODEV，由上层回退 Linux bridge；
 *   - 本函数不持有锁，要求上层串行调用。
 */
int hsai_vpp_ready(void)
{
	return vpp_sdk_init_once() == 0 ? 0 : -ENODEV;
}

/*
 * vpp_sdk_vlan_create：创建 VLAN 对应的 VPP bridge domain。
 *
 * 使用方法：
 *   - 内部发送 bridge_domain_add_del_v2(is_add=true)；
 *   - 打 bd_tag "hsai:bd:<vid>"；
 *   - BD 已存在（-119）按幂等成功处理。
 *
 * 注意事项：
 *   - VPP 没有跨消息事务，失败后由上层重新 apply/reconcile；
 *   - 本函数只创建 BD，端口成员由 port_apply 下发。
 */
int hsai_vpp_vlan_create(uint16_t vlan)
{
	int rv;

	if (hsai_vpp_ready() != 0)
		return -ENODEV;

	rv = vpp_sdk_vlan_create(vlan);
	if (rv) {
		HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
			     "vpp_sdk_vlan_create vlan=%u failed: %s", vlan,
			     vpp_sdk_last_error());
	}
	return rv;
}

/*
 * vpp_sdk_vlan_delete：删除 VLAN 对应的 VPP bridge domain。
 *
 * 注意事项：
 *   - SDK 会先移除本 SDK 记录的成员关系，再删除 BD；
 *   - 不会删除 VPP 中其它客户端创建的、没有 hsai: tag 的对象语义
 *     由 vpp-sdk 的 shadow 状态保证。
 */
int hsai_vpp_vlan_delete(uint16_t vlan)
{
	int rv;

	if (hsai_vpp_ready() != 0)
		return -ENODEV;

	rv = vpp_sdk_vlan_delete(vlan);
	if (rv) {
		HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
			     "vpp_sdk_vlan_delete vlan=%u failed: %s", vlan,
			     vpp_sdk_last_error());
	}
	return rv;
}

/*
 * vpp_sdk_port_apply：应用端口完整 switchport 状态。
 *
 * 使用方法：
 *   - ifname 是 Linux 接口名（如 to-h1），vpp_sdk 内部映射到 VPP 名
 *     host-to-h1；
 *   - access/native：创建 untagged 子接口，并把父接口加入 BD；
 *   - trunk tagged：创建 tagged 子接口，并把子接口加入对应 BD；
 *   - 函数是幂等的，根据 vpp_sdk 影子状态只发送必要消息。
 *
 * 注意事项：
 *   - allow_map 必须是 512 字节位图；
 *   - 端口必须已出现在 vpp_sdk 的端口映射中，否则返回 -ENODEV；
 *   - VPP 的 untagged 成员必须在父接口（vpp-sdk 内部已处理）。
 */
int hsai_vpp_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			     uint16_t access_vlan, uint16_t native_vlan,
			     const uint8_t *allow_map)
{
	char ifname[IFNAMSIZ];
	int rv;

	/* ifindex -> Linux 接口名；真实硬件应改用 port-mapping.json。 */
	if (!if_indextoname(ifindex, ifname))
		return -ENODEV;

	if (hsai_vpp_ready() != 0)
		return -ENODEV;

	rv = vpp_sdk_port_apply(ifname, enabled, trunk, access_vlan,
				native_vlan, allow_map);
	if (rv && rv != -ENODEV) {
		HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
			     "vpp_sdk_port_apply ifname=%s enabled=%d trunk=%d "
			     "access=%u native=%u failed: %s",
			     ifname, enabled, trunk, access_vlan, native_vlan,
			     vpp_sdk_last_error());
	}
	return rv;
}

/*
 * 按 gport 下发 switchport（LAG：gport = bond 的 sw_if_index）。
 *
 * 功能：
 *   - vpp_sdk_bond_get(gport) 取 bond 接口名（BondEthernetN）；
 *   - 若该接口尚未在 vpp_sdk 端口表（bond 是运行期新建的，init 时的
 *     sw_interface_dump 还没它），先 vpp_sdk_ports_resync() 刷新端口表；
 *   - 再 vpp_sdk_port_apply(BondEthernetN, ...) 把 bond 放进 BD/子接口。
 *
 * 注意事项：
 *   - VPP 的 BondEthernetN 没有 Linux ifindex，HSL 侧（PoN 的 ifindex）
 *     必须先换成聚合组 gport 再调用本接口；
 *   - vpp_sdk_port_apply 以接口名为键，故需要先刷新端口表。
 */
int hsai_vpp_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
				   uint16_t access_vlan, uint16_t native_vlan,
				   const uint8_t *allow_map)
{
	struct vpp_sdk_bond_info binfo;
	int rv;

	if (!gport)
		return -ENODEV;
	if (hsai_vpp_ready() != 0)
		return -ENODEV;

	memset(&binfo, 0, sizeof(binfo));
	if (vpp_sdk_bond_get(gport, &binfo) != 0 || !binfo.name[0]) {
		HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
			 "vpp_agg vlan: gport=%u is not a bond: %s", gport,
			 vpp_sdk_last_error());
		return -ENODEV;
	}

	/* LAG 接口（bond）后建，端口表需要刷新后才能按名字找到。 */
	if (!vpp_sdk_port_mapped(binfo.name))
		(void)vpp_sdk_ports_resync();

	rv = vpp_sdk_port_apply(binfo.name, enabled, trunk, access_vlan,
				native_vlan, allow_map);
	if (rv && rv != -ENODEV)
		HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
			 "vpp_sdk_port_apply(%s, LAG gport=%u) failed: %s",
			 binfo.name, gport, vpp_sdk_last_error());
	return rv;
}

/*
 * 查询 VLAN 的 BD 是否存在及是否属于本 SDK。
 *
 * 用于 NB validate 阶段预检外部 BD，避免配置被提交后才失败。
 * 注意：VPP 未就绪返回 -ENODEV，由 HSL 映射为 HSL_ERR_NOTSUP。
 */
int hsai_vpp_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	if (hsai_vpp_ready() != 0)
		return -ENODEV;
	return vpp_sdk_vlan_probe(vlan, exists, owned);
}

#endif /* HSL_USE_VPP_SDK */
