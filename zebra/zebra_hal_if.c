// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra HAL interface/SVI adapter.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "vty.h"

#include "hsl/hsl_if.h"
#include "hsai/hsai.h"
#include "hsl/hsl_sdk_ctc.h"
#include "zebra/zebra_hal_if_clippy.c"
#include "hsl/hsl_route.h"
#include "zebra/interface.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_switch_debug.h"

static bool zebra_hal_if_inited;

bool zebra_hal_if_is_vpp_port(const struct interface *ifp)
{
	struct hsl_if_entry *e;

	if (!ifp || !ifp->name[0])
		return false;
	/* 物理口（port-mapping）与 SVI（vlan<N>）都在 hsl_if 表里。 */
	e = hsl_if_lookup_by_name(ifp->name);
	if (!e)
		e = hsl_if_lookup_ifindex((uint32_t)ifp->ifindex);
	return e != NULL;
}

int zebra_hal_if_svi_create(struct interface *ifp, uint16_t vlan)
{
	uint32_t gport = 0;
	uint16_t l3if_id = 0;
	int ret;

	if (!ifp)
		return -EINVAL;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "SVI create if=%s vlan=%u",
		      ifp->name, vlan);
	if (!zebra_hal_if_inited)
		zebra_hal_if_init();

	ret = hsl_if_svi_create(vlan, ifp->ifindex, ifp->name, &gport,
				&l3if_id);
	if (ret != HSL_OK) {
		zlog_warn("HAL-IF: SVI %s vlan %u create failed: %s",
			  ifp->name, vlan, hsl_status_str(ret));
		return -EIO;
	}

	/* Wake HOSTs that were waiting for this SVI/gport. */
	(void)hsl_route_svi_ready(vlan, gport, l3if_id);

	/*
	 * SVI 接口 hw_addr 对齐 VPP BVI 的 MAC：
	 *   - zebra 的 vlanN 是伪接口，无内核 netdev，无法 ioctl 取 MAC；
	 *   - zebra_arp 回复 SVI 地址的 ARP 时，用自己的接口 MAC 作为 sender
	 *     MAC；而 VPP BD 内只有目的 MAC == BVI MAC 的帧才会送往 BVI(L3)，
	 *     不一致会被 l2-fwd 反射丢弃；因此把 BVI 的 MAC 写回 ifp->hw_addr。
	 */
	{
		uint8_t mac[6];

		if (hsl_if_svi_mac(vlan, mac) == HSL_OK) {
			memcpy(ifp->hw_addr, mac, 6);
			ifp->hw_addr_len = 6;
			ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
				      "SVI %s hw_addr=%02x:%02x:%02x:%02x:%02x:%02x (BVI MAC)",
				      ifp->name, mac[0], mac[1], mac[2], mac[3],
				      mac[4], mac[5]);
		}
	}

	{
		uint32_t svi_ifindex = 0;

		(void)hsl_if_svi_ifindex(vlan, &svi_ifindex);
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
			      "SVI %s ifindex=%u (zebra %u) vlan=%u gport=%u l3if=%u",
			      ifp->name, svi_ifindex, ifp->ifindex, vlan,
			      gport, l3if_id);
	}
	return 0;
}

int zebra_hal_if_svi_ifindex(uint16_t vlan, ifindex_t *ifindex)
{
	uint32_t idx = 0;
	int ret;

	if (!ifindex)
		return -EINVAL;
	ret = hsl_if_svi_ifindex(vlan, &idx);
	if (ret != HSL_OK)
		return -ENOENT;
	*ifindex = (ifindex_t)idx;
	return 0;
}

int zebra_hal_if_svi_delete(struct interface *ifp, uint16_t vlan)
{
	int ret;

	if (!ifp)
		return -EINVAL;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "SVI delete if=%s vlan=%u",
		      ifp->name, vlan);
	/* Withdraw HOST/ROUTE before the SVI/L3IF disappears. */
	(void)hsl_route_svi_down(vlan);
	ret = hsl_if_svi_delete(vlan);
	if (ret != HSL_OK && ret != HSL_ERR_NOENT) {
		zlog_warn("HAL-IF: SVI %s vlan %u delete failed: %s",
			  ifp->name, vlan, hsl_status_str(ret));
		return -EIO;
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
		      "SVI %s ifindex=%u vlan=%u deleted", ifp->name,
		      ifp->ifindex, vlan);
	return 0;
}

void zebra_hal_if_svi_members_update(uint16_t vlan, const char *members)
{
	struct hsl_if_entry *e = hsl_if_svi_lookup(vlan);

	if (!e)
		return;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
		      "SVI vlan %u gport %u members %s", vlan, e->gport,
		      members && members[0] ? members : "-");
}

int zebra_hal_if_gport_by_ifindex(ifindex_t ifindex, uint32_t *gport)
{
	int ret;

	if (!gport)
		return -EINVAL;
	ret = hsl_if_gport_by_ifindex((uint32_t)ifindex, gport);
	return ret == HSL_OK ? 0 : -ENOENT;
}

int zebra_hal_if_ifindex_by_gport(uint32_t gport, ifindex_t *ifindex)
{
	uint32_t idx = 0;
	int ret;

	if (!ifindex)
		return -EINVAL;
	ret = hsl_if_ifindex_by_gport(gport, &idx);
	if (ret != HSL_OK)
		return -ENOENT;
	*ifindex = (ifindex_t)idx;
	return 0;
}

struct hal_if_show_ctx {
	struct vty *vty;
	unsigned int count;
};

static void zebra_hal_if_show_cb(const struct hsl_if_entry *e, void *arg)
{
	struct hal_if_show_ctx *ctx = arg;

	if (!ctx || !ctx->vty)
		return;
	if (!ctx->count)
		vty_out(ctx->vty,
			     "%-8s %-10s %-8s %-6s %-8s %s\n", "Type",
			     "Interface", "ifindex", "VLAN", "gport", "L3IF");
	ctx->count++;
	vty_out(ctx->vty, "%-8s %-10s %-8u %-6u %-8u %u\n",
		     hsl_if_type_str(e->type), e->name, e->ifindex, e->vlan,
		     e->gport, e->l3if_id);
}

void zebra_hal_if_show(struct vty *vty)
{
	struct hal_if_show_ctx ctx = {.vty = vty};

	hsl_if_walk(zebra_hal_if_show_cb, &ctx);
	if (!ctx.count)
		vty_out(vty, "%% No HAL interface objects\n");
}

DEFUN(show_hal_if, show_hal_if_cmd, "show hal if",
      SHOW_STR
      "HAL\n"
      "Interface\n")
{
	zebra_hal_if_show(vty);
	return CMD_SUCCESS;
}

/* 端口属性测试命令的注册函数（定义在文件末尾，避免前向引用）。 */
static void zebra_hal_if_cmd_init(void);

void zebra_hal_if_init(void)
{
	if (zebra_hal_if_inited)
		return;

	hsl_if_init();
	zebra_hal_if_inited = true;
	install_element(VIEW_NODE, &show_hal_if_cmd);
	zebra_hal_if_cmd_init();
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_IF, "HAL-IF initialized");
}

void zebra_hal_if_fini(void)
{
	if (!zebra_hal_if_inited)
		return;
	hsl_if_fini();
	zebra_hal_if_inited = false;
}

/*
 * HAL 端口属性测试命令（put 在 INTERFACE_NODE 之外，直接给 ifname）。
 *
 * 用途：
 *   - 验证 hsl_sdk_ctc_port_* -> HSAI -> vpp_sdk_port_* 下发链路；
 *   - 不依赖北向配置框架，便于在 CLI 层排查问题。
 */
DEFPY(hal_port_admin, hal_port_admin_cmd,
      "hal port admin IFNAME$ifname <up|down>$state",
      "HAL test commands\n"
      "Port\n"
      "Administrative state\n"
      "Interface name\n"
      "Enable\n"
      "Disable\n")
{
	uint32_t ifindex = if_nametoindex(ifname);
	bool up = !strcmp(state, "up");
	int ret;

	if (!ifindex) {
		vty_out(vty, "%% interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	ret = hsl_sdk_ctc_port_set_admin(ifindex, up);
	if (ret != HSL_OK) {
		vty_out(vty, "%% set admin %s failed (%d)\n", ifname, ret);
		return CMD_WARNING;
	}
	vty_out(vty, "%% %s admin %s ok\n", ifname, up ? "up" : "down");
	return CMD_SUCCESS;
}

DEFPY(hal_port_mtu, hal_port_mtu_cmd,
      "hal port mtu IFNAME$ifname (576-9000)$mtu",
      "HAL test commands\n"
      "Port\n"
      "MTU\n"
      "Interface name\n"
      "MTU value\n")
{
	uint32_t ifindex = if_nametoindex(ifname);
	int ret;

	if (!ifindex) {
		vty_out(vty, "%% interface %s not found\n", ifname);
		return CMD_WARNING;
	}
	ret = hsl_sdk_ctc_port_set_mtu(ifindex, (uint32_t)mtu);
	if (ret != HSL_OK) {
		vty_out(vty, "%% set mtu %s %u failed (%d)\n", ifname,
			(unsigned)mtu, ret);
		return CMD_WARNING;
	}
	vty_out(vty, "%% %s mtu %u ok\n", ifname, (unsigned)mtu);
	return CMD_SUCCESS;
}

/*
 * 注册 HAL 端口属性测试命令。
 *
 * 说明：
 *   - 命令定义在文件尾部，实例化后才能取地址，因此单独放在这里；
 *   - 由 zebra_hal_if_init() 调用一次（幂等）。
 */

/*
 * HAL SVI 测试命令：
 *   hal svi addr IFNAME$ifname A.B.C.D/len
 *
 * 说明：
 *   - 接口名必须是 vlan<id>；VLAN 号从名字解析；
 *   - 走 hsl_if_svi_lookup() 确认 SVI 存在后调用 hsai_if_svi_add_addr()。
 */
DEFPY(hal_svi_addr, hal_svi_addr_cmd,
      "hal svi addr IFNAME$ifname WORD$addr",
      "HAL test commands\n"
      "SVI\n"
      "Address\n"
      "SVI interface name (vlan<id>)\n"
      "Address in CIDR\n")
{
	struct hsl_if_entry *e;
	const char *p = ifname;
	int ret;

	while (*p && !(*p >= '0' && *p <= '9'))
		p++;
	if (!*p) {
		vty_out(vty, "%% %s is not an SVI (vlan<id>)\n", ifname);
		return CMD_WARNING;
	}
	e = hsl_if_svi_lookup((uint16_t)strtoul(p, NULL, 10));
	if (!e) {
		vty_out(vty, "%% SVI %s not created\n", ifname);
		return CMD_WARNING;
	}
	ret = hsai_if_svi_add_addr(e->vlan, addr);
	if (ret != HSAI_STATUS_OK) {
		vty_out(vty, "%% add address %s to %s failed (%d)\n", addr,
			ifname, ret);
		return CMD_WARNING;
	}
	vty_out(vty, "%% %s address %s ok\n", ifname, addr);
	return CMD_SUCCESS;
}

static void zebra_hal_if_cmd_init(void)
{
	install_element(CONFIG_NODE, &hal_port_admin_cmd);
	install_element(CONFIG_NODE, &hal_port_mtu_cmd);
	install_element(CONFIG_NODE, &hal_svi_addr_cmd);
}
