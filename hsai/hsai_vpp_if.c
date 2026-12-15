// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_if.c - HSAI 接口模块的 VPP 后端实现。
 *
 * 调用链：
 *   HSL / zebra
 *     -> hsl_sdk_ctc_if_*（HSL 的 HSAI 边界）
 *       -> hsai_if_*（hsai/hsai.c，后端分发）
 *         -> hsai_vpp_if_*（本文件）
 *           -> vpp_sdk_port_* / vpp_sdk_svi_*（vpp-sdk 公共 API）
 *
 * 关键约束：
 *   1. 本文件是 HSAI 侧唯一调用 vpp_sdk_if 模块的地方，不直接使用 vapi；
 *   2. ifindex -> VPP 接口名仍然走 port-mapping.json 的映射
 *      （vpp_sdk 内部用 Linux 名做逻辑键），因此这里先用
 *      if_indextoname() 把 ifindex 转成接口名；
 *   3. SVI 的 gport 取 BVI 的 sw_if_index —— HSL 用它做
 *      gport <-> ifindex 双向映射，必须唯一且稳定；
 *   4. 所有函数都不加锁：vpp_sdk 内部已串行化。
 */

#include "hsai/hsai_vpp_if.h"

/*
 * 只有 VPP 构建（-DHSL_USE_VPP_SDK）才需要 vpp_sdk.h；
 * 普通 FRR 构建的桩函数在 hsai_vpp_if.h 里以内联方式提供，
 * 本文件编译成空翻译单元，不引入 vpp-sdk 依赖。
 */
#ifdef HSL_USE_VPP_SDK

#include "hsai/hsai_log.h"
#include "hsai/hsai_vpp_vlan.h"	/* hsai_vpp_ready()：懒连接 VPP SDK */
#include "vpp_sdk.h"

#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>

/* 一次调用前的统一准备：连接 VPP 并把返回值翻译成 errno。 */
#define HSAI_VPP_IF_ENTER()                                                  \
	do {                                                                 \
		if (hsai_vpp_ready() != 0) {                                 \
			HSAI_LOG(HSL_DBG_ERROR,                              \
				     "hsai_vpp_if: VPP SDK not ready (init "  \
				     "failed)");                              \
			return -ENODEV;                                      \
		}                                                            \
	} while (0)

/* 统一错误码：vpp_sdk 的 -1（传输失败）转成 -EIO，其余原样返回。 */
static int hsai_vpp_if_rc(int rv)
{
	if (rv == 0)
		return 0;
	if (rv == -1)
		return -EIO;
	return rv;
}

/*
 * ifindex -> Linux 接口名。
 *
 * 说明：
 *   - vpp_sdk 的 if 模块以 Linux 名为键（见 vpp_sdk_portmap.c），
 *     所以 HSAI 边界必须先把 ifindex 转成名字；
 *   - 转换失败（接口不存在）返回 -ENODEV，由上层映射成 NOTSUP。
 */
static int hsai_vpp_if_name(uint32_t ifindex, char *buf, size_t len)
{
	if (!ifindex || !buf || !len)
		return -EINVAL;
	if (!if_indextoname(ifindex, buf)) {
		HSAI_LOG(HSAI_DBG_IF,
			     "hsai_vpp_if: ifindex %u has no Linux name",
			     ifindex);
		return -ENODEV;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* 端口                                                               */
/* ------------------------------------------------------------------ */

/*
 * 设置端口管理态。
 *
 * 底层：hsai 边界 -> vpp_sdk_port_set_admin()
 *       -> sw_interface_set_flags(ADMIN_UP)。
 *
 * 注意：
 *   - 管理态由 zebra 的 interface shutdown/no shutdown 触发；
 *   - 端口必须已在 port-mapping 中绑定，否则返回 -ENODEV。
 */
int hsai_vpp_if_port_set_admin(uint32_t ifindex, bool up)
{
	char name[IFNAMSIZ];
	int rv;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_name(ifindex, name, sizeof(name));
	if (rv)
		return rv;

	rv = hsai_vpp_if_rc(vpp_sdk_port_set_admin(name, up));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: port %s(%u) admin %s -> %d", name, ifindex,
		     up ? "up" : "down", rv);
	return rv;
}

/*
 * 设置端口 MTU。
 *
 * 底层：vpp_sdk_port_set_mtu() -> sw_interface_set_mtu(mtu[4] 同值)。
 */
int hsai_vpp_if_port_set_mtu(uint32_t ifindex, uint32_t mtu)
{
	char name[IFNAMSIZ];
	int rv;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_name(ifindex, name, sizeof(name));
	if (rv)
		return rv;

	rv = hsai_vpp_if_rc(vpp_sdk_port_set_mtu(name, mtu));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: port %s(%u) mtu %u -> %d", name, ifindex,
		     mtu, rv);
	return rv;
}

/*
 * 查询端口信息。
 *
 * 底层：vpp_sdk_port_get() -> sw_interface_dump。
 *
 * 说明：
 *   - gport 取 HSL 的 logic_port（ifindex 映射），不是 VPP 索引；
 *   - is_l2/vlan 目前由 vpp_sdk 的 port 信息提供保守值
 *     （VPP 后端的 BD 归属由 VLAN 模块维护）。
 */
int hsai_vpp_if_port_get(uint32_t ifindex, struct hsai_if_port_info *info)
{
	struct vpp_sdk_port_info pi;
	char name[IFNAMSIZ];
	int rv;

	if (!info)
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	memset(info, 0, sizeof(*info));
	info->ifindex = ifindex;
	info->gport = ifindex;	/* 默认 ifindex -> gport 线性映射 */

	rv = hsai_vpp_if_name(ifindex, name, sizeof(name));
	if (rv)
		return rv;

	memset(&pi, 0, sizeof(pi));
	rv = hsai_vpp_if_rc(vpp_sdk_port_get(name, &pi));
	if (rv)
		return rv;

	info->link_up = pi.link_up;
	info->admin_up = pi.admin_up;
	info->mtu = pi.mtu;
	info->is_l2 = pi.is_l2;
	info->vlan = pi.bd_id;
	return 0;
}

/* ------------------------------------------------------------------ */
/* SVI                                                                */
/* ------------------------------------------------------------------ */

/*
 * 创建 SVI。
 *
 * 底层：vpp_sdk_svi_create()
 *   1) bridge_domain_add_del_v2(is_add=true, bd_id=vlan)（幂等）；
 *   2) bvi_create；
 *   3) sw_interface_set_l2_bridge(BVI 角色)。
 *
 * gport 约定：
 *   - 返回 BVI 的 sw_if_index，HSL 用它建立 gport <-> ifindex 双向映射；
 *   - l3if_id 沿用 HSL 参考实现的合成规则 0x100 + vlan，
 *     便于与板卡路径的日志/统计对齐。
 */
int hsai_vpp_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
			   uint32_t *gport, uint16_t *l3if_id)
{
	uint32_t bvi = 0;
	int rv;

	if (!gport || !l3if_id)
		return -EINVAL;
	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	HSAI_VPP_IF_ENTER();

	rv = hsai_vpp_if_rc(vpp_sdk_svi_create(vlan, &bvi));
	if (rv) {
		HSAI_LOG(HSL_DBG_ERROR,
			     "hsai_vpp_if: svi vlan %u create failed: %d", vlan,
			     rv);
		return rv;
	}

	*gport = bvi;
	*l3if_id = (uint16_t)(0x100 + vlan);
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: svi vlan %u if=%s(%u) -> bvi %u l3if %u",
		     vlan, ifname ? ifname : "-", ifindex, bvi, *l3if_id);
	return 0;
}

/*
 * 删除 SVI。
 *
 * 底层：vpp_sdk_svi_delete()
 *   -> 删地址 -> BVI 出 BD -> bvi_delete（BD 仍由 VLAN 模块管理）。
 */
int hsai_vpp_if_svi_delete(uint16_t vlan)
{
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_rc(vpp_sdk_svi_delete(vlan));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: svi vlan %u delete -> %d", vlan, rv);
	return rv;
}

/*
 * 查询 SVI 状态。
 *
 * 底层：vpp_sdk_svi_get() -> bridge_domain_dump + sw_interface_dump。
 */
int hsai_vpp_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info)
{
	struct vpp_sdk_svi_info si;
	int rv;

	if (!info)
		return -EINVAL;
	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	memset(info, 0, sizeof(*info));
	memset(&si, 0, sizeof(si));

	rv = hsai_vpp_if_rc(vpp_sdk_svi_get(vlan, &si));
	if (rv)
		return rv;

	info->vlan = vlan;
	info->gport = si.bvi_sw_if_index;
	info->l3if_id = (uint16_t)(0x100 + vlan);
	info->up = si.bvi_in_bd && si.admin_up;
	memcpy(info->mac, si.mac, 6);
	return 0;
}

/*
 * 给 SVI 加地址。
 *
 * 底层：vpp_sdk_svi_add_addr() -> sw_interface_add_del_address。
 * 注意：IPv6 会自动先 enable IPv6（vpp_sdk 内部完成）。
 */
int hsai_vpp_if_svi_add_addr(uint16_t vlan, const char *addr)
{
	int rv;

	if (!addr || !addr[0])
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_rc(vpp_sdk_svi_add_addr(vlan, addr));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: svi vlan %u add addr %s -> %d", vlan, addr,
		     rv);
	return rv;
}

/* 删除 SVI 上的地址。 */
int hsai_vpp_if_svi_del_addr(uint16_t vlan, const char *addr)
{
	int rv;

	if (!addr || !addr[0])
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_rc(vpp_sdk_svi_del_addr(vlan, addr));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: svi vlan %u del addr %s -> %d", vlan, addr,
		     rv);
	return rv;
}

/* 设置 SVI 管理态（BVI admin up/down）。 */
int hsai_vpp_if_svi_set_admin(uint16_t vlan, bool up)
{
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_rc(vpp_sdk_svi_set_admin(vlan, up));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		     "hsai_vpp_if: svi vlan %u admin %s -> %d", vlan,
		     up ? "up" : "down", rv);
	return rv;
}

/*
 * 任意接口（物理口 / SVI）的 IP 地址增删。
 *
 * gport 在 VPP 后端就是 sw_if_index，直接透传给
 * vpp_sdk_if_add_del_addr()（VPP 的 sw_interface_add_del_address）。
 */
int hsai_vpp_if_addr_add_del(uint32_t gport, const char *addr, bool is_add,
			     bool del_all)
{
	int rv;

	if (!gport)
		return -EINVAL;
	if (!del_all && (!addr || !addr[0]))
		return -EINVAL;

	HSAI_VPP_IF_ENTER();
	rv = hsai_vpp_if_rc(
		vpp_sdk_if_add_del_addr(gport, addr, is_add, del_all));
	HSAI_LOG(HSAI_DBG_IF | HSAI_DBG_COMMON,
		 "hsai_vpp_if: gport %u addr %s %s -> %d", gport,
		 del_all ? "(all)" : addr, is_add ? "add" : "del", rv);
	return rv;
}

#endif /* HSL_USE_VPP_SDK */
