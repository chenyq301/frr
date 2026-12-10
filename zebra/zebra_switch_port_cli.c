// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * 端口属性 CLI（shutdown / port mtu）。
 *
 * 为什么单独成文件：
 *   - zebra_switch_cli.c 同时被 libmgmt_be_nb（mgmtd 命令表）编译，
 *     那边不链接 HSL，端口属性命令需要 HSL 依赖；
 *   - 本文件只编进 zebra，命令才会真正注册到 vtysh。
 *
 * 调用链：
 *   vtysh "interface to-h1 / shutdown" 或 "port mtu 1400"
 *     -> hsl_sdk_ctc_port_set_admin() / hsl_sdk_ctc_port_set_mtu()
 *       -> hsai_if_port_set_admin() / hsai_if_port_set_mtu()
 *         -> hsai_vpp_if_port_*() -> vpp_sdk_port_*()
 *           -> sw_interface_set_flags / sw_interface_set_mtu
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "vty.h"

#include "zebra/zebra_switch_port_cli_clippy.c"

#include "hsl/hsl_port_map.h"
#include "hsl/hsl_types.h"
#include "hsl/hsl_sdk_ctc.h"
#include "zebra/zebra_switch_debug.h"

/*
 * 从当前 INTERFACE_NODE 的 xpath 解析接口名。
 *
 * 说明：北向配置 CLI 拿不到 struct interface，只能从 VTY_CURR_XPATH
 * （/frr-interface:lib/interface[name='to-h1']）里取。
 */
static bool switch_port_ifname(struct vty *vty, char *buf, size_t len)
{
	const char *xp;
	const char *p;
	const char *end;

	if (!vty || !buf || len == 0)
		return false;
	xp = VTY_CURR_XPATH;
	if (!xp)
		return false;
	p = strstr(xp, "interface[name='");
	if (!p)
		return false;
	p += strlen("interface[name='");
	end = strchr(p, '\'');
	if (!end || end == p || (size_t)(end - p) >= len)
		return false;
	memcpy(buf, p, (size_t)(end - p));
	buf[end - p] = '\0';
	return true;
}

/*
 * 把接口名解析成 ifindex / gport。
 *
 * 只对物理端口（已在 port-mapping.json 中）生效；SVI 走
 * interface vlan <id> 的管理态。
 */
static int switch_port_resolve(struct vty *vty, char *ifname, size_t len,
			       uint32_t *ifindex, uint32_t *gport)
{
	if (!switch_port_ifname(vty, ifname, len)) {
		vty_out(vty, "%% Not in interface configuration mode\n");
		return -1;
	}
	if (hsl_port_map_lookup_by_name(ifname, ifindex, gport) != HSL_OK ||
	    !*ifindex) {
		vty_out(vty, "%% Interface %s is not a switch port\n", ifname);
		return -1;
	}
	return 0;
}

DEFPY(switch_port_mtu, switch_port_mtu_cmd,
      "mtu (576-9000)$mtu",
      "Set Interface Maximum Transmission Unit\n"
      "MTU (576-9000)\n")
{
	char ifname[IFNAMSIZ] = "";
	uint32_t ifindex = 0, gport = 0;
	int ret;

	if (switch_port_resolve(vty, ifname, sizeof(ifname), &ifindex, &gport))
		return CMD_WARNING;

	ret = hsl_sdk_ctc_port_set_mtu(ifindex, (uint32_t)mtu);
	if (ret == HSL_ERR_NOTSUP) {
		vty_out(vty, "%% %s: HAL backend unavailable, MTU unchanged\n",
			ifname);
		return CMD_SUCCESS;
	}
	if (ret != HSL_OK) {
		vty_out(vty, "%% %s: set mtu %u failed (%d)\n", ifname,
			(unsigned)mtu, ret);
		return CMD_WARNING;
	}

	vty_out(vty, "%% %s: mtu set to %u\n", ifname, (unsigned)mtu);
	return CMD_SUCCESS;
}

/* 注册端口属性命令（只在 zebra 里调用）。 */
void zebra_switch_port_cli_init(void)
{
	install_element(INTERFACE_NODE, &switch_port_mtu_cmd);
}
