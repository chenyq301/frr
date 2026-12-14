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

int hsl_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			uint16_t access_vlan, uint16_t native_vlan,
			const uint8_t *allow_map)
{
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
	 * LAG 接口（PoN）的 switchport：PoN 是 lacpd 的 Linux TAP（有 Linux
	 * ifindex），但 VPP 数据面的聚合口是 bond（BondEthernetN，无 Linux
	 * ifindex）。这里按接口名找到 hsl_lag 聚合组，把 PoN 的 ifindex 换成
	 * 聚合组 gport（VPP = bond sw_if_index），按 gport 下发 switchport。
	 * 板卡后端没有该概念（gport 与 ifindex 一一对应），走 gport 路径也等价。
	 */
	{
		struct hsl_lag_group *lag = NULL;
		char ifname[IFNAMSIZ];

		if (if_indextoname(ifindex, ifname))
			lag = hsl_lag_group_find(ifname);
		if (lag && lag->gport) {
			ret = hsl_sdk_ctc_vlan_port_apply_gport(
				lag->gport, enabled, trunk, access_vlan,
				native_vlan, allow_map);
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

	return ret;
}
