// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL VLAN object layer implementation.
 *
 * 本层是 zebra hal 唯一允许调用的 VLAN API。它不包含 vpp_sdk.h，
 * 只调用 HSAI 边界函数 hsl_sdk_ctc_vlan_*；具体后端（VPP/CTC）
 * 由 hsl_sdk_ctc.c 根据编译开关选择。
 */

#include <net/if.h>

#include "hsl_vlan.h"
#include "hsl_lag.h"
#include "hsl_sdk_ctc.h"
#include "hsl_if.h"
#include "hsl_packet.h"

/* 幂等初始化标志。 */
static bool vlan_inited;

int hsl_vlan_init(void)
{
	if (vlan_inited)
		return HSL_OK;

	vlan_inited = true;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF, "VLAN init");
	return HSL_OK;
}

int hsl_vlan_create(uint16_t vlan)
{
	int ret;

	if (hsl_vlan_init() != HSL_OK)
		return HSL_ERR_NOTSUP;
	if (vlan < HSL_VLAN_MIN || vlan > HSL_VLAN_MAX)
		return HSL_ERR_INVAL;

	HSL_ENTER(HSL_DBG_API | HSL_DBG_IF, "vlan=%u", vlan);

	/* 调用 HSAI 边界；VPP 后端内部会调用 vpp_sdk_vlan_create。 */
	ret = hsl_sdk_ctc_vlan_create(vlan);
	if (ret != HSL_OK) {
		HSL_LOG(HSL_DBG_ERROR, "VLAN create vlan=%u failed: %s", vlan,
			hsl_status_str(ret));
		return ret;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF, "VLAN create vlan=%u", vlan);
	return HSL_OK;
}

int hsl_vlan_delete(uint16_t vlan)
{
	int ret;

	if (hsl_vlan_init() != HSL_OK)
		return HSL_ERR_NOTSUP;
	if (vlan < HSL_VLAN_MIN || vlan > HSL_VLAN_MAX)
		return HSL_ERR_INVAL;

	HSL_ENTER(HSL_DBG_API | HSL_DBG_IF, "vlan=%u", vlan);

	ret = hsl_sdk_ctc_vlan_delete(vlan);
	if (ret != HSL_OK) {
		HSL_LOG(HSL_DBG_ERROR, "VLAN delete vlan=%u failed: %s", vlan,
			hsl_status_str(ret));
		return ret;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF, "VLAN delete vlan=%u", vlan);
	return HSL_OK;
}

/*
 * 查询 VLAN 归属（供 zebra NB validate 阶段预检）。
 *
 * 不使用 HSL_ENTER 宏，避免 validate 阶段日志过多。
 */
int hsl_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	int ret;

	if (!exists || !owned)
		return HSL_ERR_INVAL;
	if (hsl_vlan_init() != HSL_OK)
		return HSL_ERR_NOTSUP;
	if (vlan < HSL_VLAN_MIN || vlan > HSL_VLAN_MAX)
		return HSL_ERR_INVAL;

	ret = hsl_sdk_ctc_vlan_probe(vlan, exists, owned);
	if (ret != HSL_OK && ret != HSL_ERR_NOTSUP)
		HSL_LOG(HSL_DBG_ERROR, "VLAN probe vlan=%u failed: %s", vlan,
			hsl_status_str(ret));
	return ret;
}

/*
 * 按 master VLAN 位图判定端口角色：
 *   enabled=false -> L3；
 *   enabled=true 且任一 master VLAN（access/trunk native/trunk allow）
 *   存在 SVI -> SVI_MEMBER；否则纯 L2。
 * 聚合口（aggN）允许在 AGG 上配置 trunk 多 VLAN，因此需要按全部成员 VLAN
 * 判断是否存在 SVI，而不能只看 access_vlan。
 */
static uint8_t hsl_vlan_port_role(bool enabled, bool trunk,
				  uint16_t access_vlan, uint16_t native_vlan,
				  const uint8_t *allow_map)
{
	if (!enabled)
		return HSL_PACKET_PORT_ROLE_L3;

	if (!trunk) {
		return hsl_if_svi_lookup(access_vlan)
			       ? HSL_PACKET_PORT_ROLE_SVI_MEMBER
			       : HSL_PACKET_PORT_ROLE_L2;
	}
	if (native_vlan && hsl_if_svi_lookup(native_vlan))
		return HSL_PACKET_PORT_ROLE_SVI_MEMBER;
	if (allow_map) {
		for (uint16_t vid = HSL_VLAN_MIN; vid <= HSL_VLAN_MAX; vid++) {
			if ((allow_map[vid / 8] & (1u << (vid % 8))) &&
			    hsl_if_svi_lookup(vid))
				return HSL_PACKET_PORT_ROLE_SVI_MEMBER;
		}
	}
	return HSL_PACKET_PORT_ROLE_L2;
}

int hsl_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			uint16_t access_vlan, uint16_t native_vlan,
			const uint8_t *allow_map)
{
	/* 聚合口命中时记录 hsl_lag_group.ifindex（packet 端口用它做 port_index）。 */
	uint32_t agg_ifindex = 0;
	int ret;

	if (hsl_vlan_init() != HSL_OK)
		return HSL_ERR_NOTSUP;
	if (!ifindex)
		return HSL_ERR_INVAL;
	if (enabled) {
		if (access_vlan < HSL_VLAN_MIN || access_vlan > HSL_VLAN_MAX)
			return HSL_ERR_INVAL;
		if (native_vlan && (native_vlan < HSL_VLAN_MIN ||
				    native_vlan > HSL_VLAN_MAX))
			return HSL_ERR_INVAL;
	}

	HSL_ENTER(HSL_DBG_API | HSL_DBG_IF,
		  "ifindex=%u enabled=%d trunk=%d access=%u native=%u", ifindex,
		  enabled, trunk, access_vlan, native_vlan);

	/*
	 * 聚合口（aggN）的 switchport：
	 *   - agg 端口由 zebra 的 channel-group 创建，是 zebra 伪接口（没有
	 *     Linux ifindex），zebra 给它分配合成 ifindex 并登记在 hsl_lag
	 *     组里（hsl_lag_group_set_ifindex）——按 ifindex 查 hsl_lag 组；
	 *   - 兼容旧路径（lacpd TAP 名 == 组名）：按 if_indextoname 名字查。
	 * 两者都命中时用聚合组 gport（VPP = bond sw_if_index）下发 switchport。
	 */
	{
		struct hsl_lag_group *lag = NULL;
		char ifname[IFNAMSIZ];

		lag = hsl_lag_group_by_ifindex(ifindex);
		if (!lag && if_indextoname(ifindex, ifname))
			lag = hsl_lag_group_find(ifname);
		if (lag && lag->gport) {
			ret = hsl_sdk_ctc_vlan_port_apply_gport(
				lag->gport, enabled, trunk, access_vlan,
				native_vlan, allow_map);
			/* 聚合口的 packet 端口以 agg 的 ifindex 为 port_index
			 * （hsl_if_map_add(HSL_IF_TYPE_AGG) 注册）；角色更新
			 * 必须用同一个 ifindex，否则 hsl_packet_port_lookup()
			 * 查不到端口，ARP reason 规则下不到 BondEthernet。 */
			agg_ifindex = lag->ifindex;
			goto done;
		}
	}

	/* 交给 HSAI 边界；它负责把 ifindex 转成 gport，并选择 VPP/CTC 后端。 */
	ret = hsl_sdk_ctc_vlan_port_apply(ifindex, enabled, trunk, access_vlan,
					  native_vlan, allow_map);
done:
	if (ret != HSL_OK && ret != HSL_ERR_NOTSUP)
		HSL_LOG(HSL_DBG_ERROR,
			"VLAN port apply ifindex=%u failed: %s", ifindex,
			hsl_status_str(ret));

	/*
	 * 端口类型变化 -> 由 HSL 下发 per-port reason 规则（用户确认）：
	 *   - switchport（enabled=true）：若该端口成员 VLAN（access/trunk
	 *     native/trunk allow）中任一 VLAN 已有 SVI 则为 SVI 成员口，
	 *     否则为纯二层口；
	 *   - no switchport（enabled=false）：三层物理口 / 三层聚合口。
	 * 聚合口（aggN）允许在 AGG 上配置 trunk 多 VLAN / trunk native，
	 * 因此按全部成员 VLAN 判定 SVI_MEMBER，避免 vlan10 trunk 在 agg1 上
	 * 出现“有 SVI 但端口仍是纯 L2”导致 ARP 不上送。
	 * 规则内容见 hsl_packet_port_role_update()；下发失败不影响 VLAN 下发。
	 */
	if (ret == HSL_OK || ret == HSL_ERR_NOTSUP) {
		uint8_t role = hsl_vlan_port_role(enabled, trunk, access_vlan,
						  native_vlan, allow_map);
		uint32_t port_ifindex = agg_ifindex ? agg_ifindex : ifindex;

		(void)hsl_packet_port_role_update(port_ifindex, role,
						  enabled ? access_vlan : 0);
	}

	return ret;
}
