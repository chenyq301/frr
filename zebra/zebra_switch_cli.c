// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport / VLAN configuration CLI.
 *
 * This file only manipulates the northbound configuration.  The actual
 * switch state lives in zebra and is updated through the NB callbacks.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "prefix.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_cli.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_cli_clippy.c"

static struct interface *switch_cli_if_lookup(const char *ifname)
{
	struct interface *ifp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		ifp = if_lookup_by_name_vrf(ifname, vrf);
		if (ifp)
			return ifp;
	}

	return NULL;
}

static const struct lyd_node *switch_cli_if_dnode(struct vty *vty)
{
	if (!vty || vty->xpath_index == 0 || !vty->candidate_config)
		return NULL;

	return yang_dnode_get(vty->candidate_config->dnode, VTY_CURR_XPATH);
}

/*
 * 从当前 INTERFACE_NODE 的 xpath 解析接口名。
 *
 * 说明：
 *   - 本文件是北向配置 CLI，命令里拿不到 interface 结构体；
 *   - VTY_CURR_XPATH 形如 /frr-interface:lib/interface[name='to-h1']；
 *   - 解析失败返回 false，由调用方给出告警；
 *   - mgmtd 前端（libmgmt_be_nb，INCLUDE_MGMTD_CMDDEFS_ONLY）也编译本文件
 *     的 CLI 命令，因此本函数不能放在 INCLUDE_MGMTD_CMDDEFS_ONLY 之外。
 */
static bool switch_cli_ifname(struct vty *vty, char *buf, size_t len)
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
 * 接口名是否为 AGG 聚合口（agg<N>，N=1..4096 无前导 0）。
 *
 * 说明：本文件同时被 zebra 与 mgmtd 前端（libmgmt_be_nb）编译，
 * mgmtd 前端不链接 hsl 库，因此这里用与 hsl_lag_name_valid() 相同的
 * 命名规则做纯字符串校验，不能在 CLI 层调用 hsl_lag_* 符号。
 * 作用：
 *   - AGG 自身禁止 switchport / no switchport 模式开关（CLI 层给出明确
 *     警告且不入队，避免一次 NB 往返后失败）；
 *   - AGG 上允许 VLAN 子命令（switchport mode/access vlan/trunk...）与
 *     IP 地址配置；AGG 的 L2/L3 属性由首个成员口继承（在 AGG 创建/注册
 *     HSL 时直接携带），不在 YANG 中保存继承得到的 switchport 状态。
 */
static bool switch_cli_is_agg_name(const char *ifname)
{
	unsigned long v = 0;

	if (!ifname || strncmp(ifname, "agg", 3) != 0)
		return false;
	ifname += 3;
	if (!*ifname || *ifname == '0')
		return false;
	for (; *ifname; ifname++) {
		if (*ifname < '0' || *ifname > '9')
			return false;
		v = v * 10 + (unsigned long)(*ifname - '0');
		if (v > 4096)
			return false;
	}
	return v >= 1 && v <= 4096;
}

/*
 * 当前接口是否配置了 channel-group（即 LAG 成员口，在 YANG 中
 * /frr-interface:lib/interface/frr-zebra:zebra/lag 容器存在）。
 *
 * 说明：本函数只看候选/运行配置里的 lag 容器，用于成员口 switchport/VLAN
 * 与 IP 命令的 CLI 前置拦截；运行期成员口（lacpd/内核 bond 状态）的一致性
 * 由 zebra 侧 NB VALIDATE/APPLY 再兜底。
 */
static bool switch_cli_is_lag_member(struct vty *vty)
{
	const struct lyd_node *dnode = switch_cli_if_dnode(vty);
	const struct lyd_node *rdnode = NULL;

	if (dnode &&
	    yang_dnode_exists(dnode, "frr-zebra:zebra/lag"))
		return true;

	if (vty && vty->xpath_index > 0 && running_config) {
		rdnode = yang_dnode_get(running_config->dnode,
					VTY_CURR_XPATH);
		if (rdnode &&
		    yang_dnode_exists(rdnode, "frr-zebra:zebra/lag"))
			return true;
	}
	return false;
}

static bool switch_cli_switchport_enabled(struct vty *vty)
{
	const struct lyd_node *dnode = switch_cli_if_dnode(vty);

	return dnode &&
	       yang_dnode_exists(dnode, "frr-zebra:zebra/switchport");
}

static bool switch_cli_switchport_trunk(struct vty *vty)
{
	const struct lyd_node *dnode = switch_cli_if_dnode(vty);

	if (!dnode ||
	    !yang_dnode_exists(dnode, "frr-zebra:zebra/switchport/mode"))
		return false;

	return yang_dnode_get_enum(dnode,
				   "frr-zebra:zebra/switchport/mode") ==
	       ZEBRA_SWITCHPORT_MODE_TRUNK;
}

static bool switch_cli_vlan_exists(struct vty *vty, uint16_t vlan_id)
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN)
		return true;

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);

	if (vty && vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;

	if (running_config &&
	    yang_dnode_exists(running_config->dnode, xpath))
		return true;

	return false;
}

static bool switch_cli_svi_exists(struct vty *vty, uint16_t vlan_id)
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='vlan%u']", (unsigned)vlan_id);

	if (vty && vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;

	if (running_config &&
	    yang_dnode_exists(running_config->dnode, xpath))
		return true;

	return false;
}

/*
 * 判断接口是否已允许配置 switchport 子命令：
 *   - 普通接口：YANG 中存在 switchport 容器；
 *   - AGG 接口：继承自首个成员口的运行时 L2 属性不在 YANG 中保存，
 *     因此不能只靠 YANG 存在性判断。AGG 的子命令能否执行由 zebra 侧
 *     NB VALIDATE/APPLY 的继承状态（zebra_if.switchport.enabled）决定；
 *     CLI 前端对 AGG 放行，让命令进入 NB，由 zebra 给出明确结果
 *     （L2 AGG 生效、L3 AGG 被拒绝）。
 */
static bool switch_cli_if_is_agg(struct vty *vty)
{
	char ifname[IFNAMSIZ];

	if (!switch_cli_ifname(vty, ifname, sizeof(ifname)))
		return false;
	return switch_cli_is_agg_name(ifname);
}

/*
 * 成员口（已配置 channel-group 的接口）禁止 switchport/no switchport 及
 * 所有 switchport 子命令（含 VLAN 配置）；VLAN 配置应在 AGG 上完成。
 * AGG 自身禁止 switchport/no switchport 开关，但允许 VLAN 子命令。
 */
static bool switch_cli_reject_member_switchport(struct vty *vty)
{
	char ifname[IFNAMSIZ];

	if (!switch_cli_ifname(vty, ifname, sizeof(ifname)))
		return false;
	if (switch_cli_is_agg_name(ifname))
		return false;
	if (!switch_cli_is_lag_member(vty))
		return false;

	vty_out(vty,
		"%% %s is a member of a LAG; switchport/VLAN configuration is not allowed, configure it on the agg port\n",
		ifname);
	return true;
}

static bool switch_cli_require_switchport(struct vty *vty)
{
	/* 成员口禁止所有 switchport 子命令（含 VLAN 配置），给出明确提示。 */
	if (switch_cli_reject_member_switchport(vty))
		return false;

	if (switch_cli_switchport_enabled(vty))
		return true;

	/*
	 * AGG 端口：继承的 switchport 状态不在 YANG 里，不能按“YANG 没有
	 * switchport 容器”拒绝（否则 AGG 上无法配置 VLAN 子命令）。交给
	 * zebra 侧按运行时继承属性判定（L2 AGG 生效，L3 AGG 拒绝）。
	 */
	if (switch_cli_if_is_agg(vty))
		return true;

	vty_out(vty, "%% Interface is not a switchport, use 'switchport' first\n");
	return false;
}

static bool switch_cli_reject_agg_switchport(struct vty *vty)
{
	char ifname[IFNAMSIZ];

	if (!switch_cli_ifname(vty, ifname, sizeof(ifname)))
		return false;
	if (!switch_cli_is_agg_name(ifname))
		return false;

	vty_out(vty,
		"%% %s: switchport/no switchport is not allowed on agg port; the agg port type is inherited from its first member\n",
		ifname);
	return true;
}

/*
 * AGG 端口上执行 VLAN 子命令时：AGG 继承得到的 switchport 状态不在
 * YANG 配置中，而 YANG 的 switchport 是 presence 容器，要给
 * mode/access-vlan/trunk 等叶子配置必须保证容器存在。这里对 AGG
 * 补一个 NB_OP_CREATE（幂等；不会输出 switchport 行，见
 * zebra_switch_cli_show_switchport 对 AGG 的抑制）。
 */
static void switch_cli_ensure_switchport_container(struct vty *vty)
{
	if (!switch_cli_if_is_agg(vty))
		return;
	if (switch_cli_switchport_enabled(vty))
		return;
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport",
			      NB_OP_CREATE, NULL);
}


static bool switch_cli_require_trunk(struct vty *vty)
{
	if (!switch_cli_require_switchport(vty))
		return false;

	if (switch_cli_switchport_trunk(vty))
		return true;

	vty_out(vty, "%% Trunk attributes require 'switchport mode trunk'\n");
	return false;
}

static bool switch_cli_require_vlan(struct vty *vty, uint16_t vlan_id)
{
	if (switch_cli_vlan_exists(vty, (unsigned)vlan_id))
		return true;

	vty_out(vty, "%% VLAN %u does not exist, use 'switch vlan add %u' first\n",
		(unsigned)vlan_id, (unsigned)vlan_id);
	return false;
}

struct switch_vlan_cleanup_ctx {
	struct vty *vty;
	uint16_t vlan_id;
};

static int switch_vlan_cleanup_leaf_cb(const struct lyd_node *dnode, void *arg)
{
	struct switch_vlan_cleanup_ctx *ctx = arg;
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_get_uint16(dnode, NULL) != ctx->vlan_id)
		return YANG_ITER_CONTINUE;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	nb_cli_enqueue_change(ctx->vty, xpath, NB_OP_DESTROY, NULL);

	return YANG_ITER_CONTINUE;
}

static int switch_vlan_cleanup_allow_cb(const struct lyd_node *dnode, void *arg)
{
	struct switch_vlan_cleanup_ctx *ctx = arg;
	char xpath[XPATH_MAXLEN];

	if (yang_dnode_get_uint16(dnode, "vlan-id") != ctx->vlan_id)
		return YANG_ITER_CONTINUE;

	yang_dnode_get_path(dnode, xpath, sizeof(xpath));
	nb_cli_enqueue_change(ctx->vty, xpath, NB_OP_DESTROY, NULL);

	return YANG_ITER_CONTINUE;
}

/*
 * When a VLAN is deleted, actively remove it from all switchport
 * configurations.  Access VLANs fall back to VLAN 1; trunk allow entries and
 * the trunk native VLAN are removed.
 */
static void switch_vlan_cleanup_l2(struct vty *vty, uint16_t vlan_id)
{
	struct switch_vlan_cleanup_ctx ctx = {
		.vty = vty,
		.vlan_id = vlan_id,
	};

	yang_dnode_iterate(
		switch_vlan_cleanup_leaf_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/access-vlan");

	yang_dnode_iterate(
		switch_vlan_cleanup_leaf_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/trunk/native-vlan");

	yang_dnode_iterate(
		switch_vlan_cleanup_allow_cb, &ctx,
		vty->candidate_config->dnode,
		"/frr-interface:lib/interface/frr-zebra:zebra/switchport/trunk/allow-vlan");
}

DEFPY_YANG(switch_vlan_add, switch_vlan_add_cmd,
	   "switch vlan add (1-4094)$vlan_id",
	   "Switch configuration\n"
	   "VLAN configuration\n"
	   "Add VLAN\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN) {
		vty_out(vty, "%% VLAN %u already exists (default VLAN)\n",
			(unsigned)vlan_id);
		return CMD_SUCCESS;
	}

	if (switch_cli_vlan_exists(vty, (unsigned)vlan_id)) {
		vty_out(vty, "%% VLAN %u already exists\n", (unsigned)vlan_id);
		return CMD_SUCCESS;
	}

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switch_vlan, no_switch_vlan_cmd,
	   "no switch vlan (1-4094)$vlan_id",
	   NO_STR
	   "Switch configuration\n"
	   "VLAN configuration\n"
	   "Delete VLAN\n")
{
	char xpath[XPATH_MAXLEN];

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN) {
		vty_out(vty, "%% VLAN %u is the default VLAN and cannot be deleted\n",
			(unsigned)vlan_id);
		return CMD_WARNING;
	}

	if (switch_cli_svi_exists(vty, (unsigned)vlan_id)) {
		vty_out(vty,
			"%% VLAN %u is used by interface vlan%u; delete the VLAN interface first\n",
			(unsigned)vlan_id, (unsigned)vlan_id);
		vty_out(vty, "%%   no interface vlan %u\n", (unsigned)vlan_id);
		return CMD_WARNING;
	}

	/* Actively remove the VLAN from all L2 ports first. */
	switch_vlan_cleanup_l2(vty, (unsigned)vlan_id);

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/vlan[vlan-id='%u']", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG_NOSH(interface_vlan, interface_vlan_cmd,
	   "interface vlan (1-4094)$vlan_id",
	   "Select an interface to configure\n"
	   "VLAN interface\n"
	   "VLAN ID\n")
{
	char ifname[IFNAMSIZ];
	char xpath[XPATH_MAXLEN];
	struct interface *ifp;
	int ret;

	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;

	snprintf(ifname, sizeof(ifname), "vlan%u", (unsigned)vlan_id);
	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='%s']", ifname);

	nb_cli_enqueue_change(vty, ".", NB_OP_CREATE, NULL);
	ret = nb_cli_apply_changes_clear_pending(vty, "%s", xpath);
	if (ret == CMD_SUCCESS) {
		VTY_PUSH_XPATH(INTERFACE_NODE, xpath);

		ifp = switch_cli_if_lookup(ifname);
		if (ifp)
			VTY_PUSH_CONTEXT(INTERFACE_NODE, ifp);
	}

	return ret;
}

DEFPY_YANG(no_interface_vlan, no_interface_vlan_cmd,
	   "no interface vlan (1-4094)$vlan_id",
	   NO_STR
	   "Delete VLAN interface\n"
	   "VLAN interface\n"
	   "VLAN ID\n")
{
	char ifname[IFNAMSIZ];
	char xpath[XPATH_MAXLEN];

	snprintf(ifname, sizeof(ifname), "vlan%u", (unsigned)vlan_id);
	snprintf(xpath, sizeof(xpath),
		 "/frr-interface:lib/interface[name='%s']", ifname);

	nb_cli_enqueue_change(vty, ".", NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, "%s", xpath);
}

DEFPY_YANG(switchport, switchport_cmd,
	   "[no] switchport",
	   NO_STR
	   "Configure Layer 2 switchport\n")
{
	/*
	 * AGG 自身禁止 switchport / no switchport 开关；LAG 成员口禁止
	 * switchport / no switchport 及所有 switchport 子命令。
	 */
	if (switch_cli_reject_member_switchport(vty))
		return CMD_WARNING;
	if (switch_cli_reject_agg_switchport(vty))
		return CMD_WARNING;

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport",
			      no ? NB_OP_DESTROY : NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_mode, switchport_mode_cmd,
	   "switchport mode <access$access|trunk$trunk>",
	   "Configure switchport\n"
	   "Switchport mode\n"
	   "Access mode\n"
	   "Trunk mode\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	if (access) {
		/* Leaving trunk mode clears all trunk attributes. */
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/trunk",
				      NB_OP_DESTROY, NULL);
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/mode",
				      NB_OP_MODIFY, "access");
	} else {
		nb_cli_enqueue_change(vty,
				      "./frr-zebra:zebra/switchport/mode",
				      NB_OP_MODIFY, "trunk");
	}

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_mode, no_switchport_mode_cmd,
	   "no switchport mode",
	   NO_STR
	   "Configure switchport\n"
	   "Reset switchport mode to access\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_DESTROY, NULL);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/mode",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_access_vlan, switchport_access_vlan_cmd,
	   "switchport access vlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Access mode\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char value[8];

	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	snprintf(value, sizeof(value), "%u", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/access-vlan",
			      NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_access_vlan, no_switchport_access_vlan_cmd,
	   "no switchport access vlan",
	   NO_STR
	   "Configure switchport\n"
	   "Access mode\n"
	   "Reset access VLAN to VLAN 1\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/access-vlan",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_trunk_allow_vlan, switchport_trunk_allow_vlan_cmd,
	   "switchport trunk allow vlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Allowed VLANs\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (!switch_cli_require_trunk(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_CREATE, NULL);
	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/switchport/trunk/allow-vlan[vlan-id='%u']",
		 (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_trunk_allow_vlan,
	   no_switchport_trunk_allow_vlan_cmd,
	   "no switchport trunk allow vlan (1-4094)$vlan_id",
	   NO_STR
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Allowed VLANs\n"
	   "VLAN configuration\n"
	   "VLAN ID\n")
{
	char xpath[XPATH_MAXLEN];

	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	snprintf(xpath, sizeof(xpath),
		 "./frr-zebra:zebra/switchport/trunk/allow-vlan[vlan-id='%u']",
		 (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(switchport_trunk_pvlan, switchport_trunk_pvlan_cmd,
	   "switchport trunk pvlan (1-4094)$vlan_id",
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Private VLAN (native VLAN)\n"
	   "VLAN ID\n")
{
	char value[8];

	if (!switch_cli_require_trunk(vty))
		return CMD_WARNING;
	if (!switch_cli_require_vlan(vty, (unsigned)vlan_id))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	snprintf(value, sizeof(value), "%u", (unsigned)vlan_id);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/switchport/trunk",
			      NB_OP_CREATE, NULL);
	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/switchport/trunk/native-vlan",
			      NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_switchport_trunk_pvlan, no_switchport_trunk_pvlan_cmd,
	   "no switchport trunk pvlan",
	   NO_STR
	   "Configure switchport\n"
	   "Trunk mode\n"
	   "Clear private VLAN (native VLAN)\n")
{
	if (!switch_cli_require_switchport(vty))
		return CMD_WARNING;
	switch_cli_ensure_switchport_container(vty);

	nb_cli_enqueue_change(vty,
			      "./frr-zebra:zebra/switchport/trunk/native-vlan",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

/* -------------------------------------------------------------------------
 * Configuration write callbacks
 * ------------------------------------------------------------------------- */

static int switch_cli_mac_parse(const char *str, struct ethaddr *mac)
{
	unsigned int a[6], b[3];
	int i;

	if (!str || !mac)
		return -1;

	if (sscanf(str, "%4x.%4x.%4x", &b[0], &b[1], &b[2]) == 3) {
		a[0] = (b[0] >> 8) & 0xff;
		a[1] = b[0] & 0xff;
		a[2] = (b[1] >> 8) & 0xff;
		a[3] = b[1] & 0xff;
		a[4] = (b[2] >> 8) & 0xff;
		a[5] = b[2] & 0xff;
	} else if (sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x", &a[0], &a[1],
			  &a[2], &a[3], &a[4], &a[5]) != 6 &&
		   sscanf(str, "%2x-%2x-%2x-%2x-%2x-%2x", &a[0], &a[1],
			  &a[2], &a[3], &a[4], &a[5]) != 6) {
		return -1;
	}

	for (i = 0; i < 6; i++)
		mac->octet[i] = a[i] & 0xff;

	if (is_zero_mac(mac) || is_mcast_mac(mac))
		return -1;

	return 0;
}

static void switch_cli_mac_cisco(const struct ethaddr *mac, char *buf,
				 size_t len)
{
	snprintf(buf, len, "%02x%02x.%02x%02x.%02x%02x", mac->octet[0],
		 mac->octet[1], mac->octet[2], mac->octet[3], mac->octet[4],
		 mac->octet[5]);
}

DEFPY_YANG(mac_address_table_aging_time, mac_address_table_aging_time_cmd,
	   "mac address-table aging-time (0-1000000)$seconds",
	   "MAC address table\n"
	   "MAC address table configuration\n"
	   "Aging time\n"
	   "Aging time in seconds (0 disables aging)\n")
{
	char value[16];

	if (seconds != 0 && seconds < 10) {
		vty_out(vty, "%% Aging time must be 0 or 10..1000000 seconds\n");
		return CMD_WARNING;
	}

	snprintf(value, sizeof(value), "%u", (unsigned)seconds);
	nb_cli_enqueue_change(vty,
			      "/frr-zebra:zebra/switch/mac-address-table/aging-time",
			      NB_OP_MODIFY, value);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_mac_address_table_aging_time,
	   no_mac_address_table_aging_time_cmd,
	   "no mac address-table aging-time",
	   NO_STR
	   "MAC address table\n"
	   "MAC address table configuration\n"
	   "Aging time\n")
{
	nb_cli_enqueue_change(vty,
			      "/frr-zebra:zebra/switch/mac-address-table/aging-time",
			      NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(mac_address_table_static, mac_address_table_static_cmd,
	   "mac address-table static WORD$mac vlan (1-4094)$vlan interface IFNAME$ifname",
	   "MAC address table\n"
	   "MAC address table configuration\n"
	   "Static MAC address entry\n"
	   "MAC address (xxxx.xxxx.xxxx or xx:xx:xx:xx:xx:xx)\n"
	   "VLAN configuration\n"
	   "VLAN identifier\n"
	   "Interface\n"
	   "Switchport interface name\n")
{
	char macbuf[ETHER_ADDR_STRLEN];
	char xpath[XPATH_MAXLEN];
	char ifpath[XPATH_MAXLEN + 16];
	struct ethaddr addr;

	if (switch_cli_mac_parse(mac, &addr) < 0) {
		vty_out(vty, "%% Invalid unicast MAC address: %s\n", mac);
		return CMD_WARNING;
	}

	if (!switch_cli_vlan_exists(vty, (unsigned)vlan)) {
		vty_out(vty,
			"%% VLAN %u does not exist, use 'switch vlan add %u' first\n",
			(unsigned)vlan, (unsigned)vlan);
		return CMD_WARNING;
	}

	prefix_mac2str(&addr, macbuf, sizeof(macbuf));
	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/mac-address-table/static[mac='%s'][vlan='%u']",
		 macbuf, (unsigned)vlan);
	snprintf(ifpath, sizeof(ifpath), "%s/interface", xpath);

	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	nb_cli_enqueue_change(vty, ifpath, NB_OP_MODIFY, ifname);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_mac_address_table_static, no_mac_address_table_static_cmd,
	   "no mac address-table static WORD$mac vlan (1-4094)$vlan",
	   NO_STR
	   "MAC address table\n"
	   "MAC address table configuration\n"
	   "Static MAC address entry\n"
	   "MAC address (xxxx.xxxx.xxxx or xx:xx:xx:xx:xx:xx)\n"
	   "VLAN configuration\n"
	   "VLAN identifier\n")
{
	char macbuf[ETHER_ADDR_STRLEN];
	char xpath[XPATH_MAXLEN];
	struct ethaddr addr;

	if (switch_cli_mac_parse(mac, &addr) < 0) {
		vty_out(vty, "%% Invalid unicast MAC address: %s\n", mac);
		return CMD_WARNING;
	}

	prefix_mac2str(&addr, macbuf, sizeof(macbuf));
	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/mac-address-table/static[mac='%s'][vlan='%u']",
		 macbuf, (unsigned)vlan);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

void zebra_switch_cli_show_aging_time(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, "mac address-table aging-time %u\n",
		yang_dnode_get_uint32(dnode, NULL));
}

void zebra_switch_cli_show_static(struct vty *vty,
				  const struct lyd_node *dnode,
				  bool show_defaults)
{
	struct ethaddr mac;
	char macbuf[ETHER_ADDR_STRLEN];

	yang_dnode_get_mac(&mac, dnode, "mac");
	switch_cli_mac_cisco(&mac, macbuf, sizeof(macbuf));
	vty_out(vty, "mac address-table static %s vlan %u interface %s\n",
		macbuf, yang_dnode_get_uint16(dnode, "vlan"),
		yang_dnode_get_string(dnode, "interface"));
}

void zebra_switch_cli_show_vlan(struct vty *vty, const struct lyd_node *dnode,
				bool show_defaults)
{
	vty_out(vty, "switch vlan add %u\n",
		yang_dnode_get_uint16(dnode, "vlan-id"));
}

/*
 * 判断 cli_show 回调的 dnode 所属接口名是否为 AGG（agg<N>）。
 *
 * 说明：cli_show 回调只拿到 dnode（无 vty 上下文），需要从 dnode 的
 * xpath 里解析出 /frr-interface:lib/interface[name='aggN'] 的接口名。
 * dnode 可能是 switchport 容器本身或其子叶子，沿 parent 链向上取路径。
 */
static bool switch_cli_dnode_is_agg(const struct lyd_node *dnode)
{
	char xpath[XPATH_MAXLEN];
	const char *p, *end;
	char ifname[IFNAMSIZ];
	const struct lyd_node *node;

	if (!dnode)
		return false;
	/*
	 * dnode 可能是 switchport 容器本身或其子叶子；lyd_path 对任意节点
	 * 都生成完整绝对路径，直接取 dnode 自身路径即可；为兼容不同回调用
	 * 法，沿 parent 链逐级尝试，找到包含 interface[name=' 的路径即止。
	 */
	for (node = dnode; node; node = lyd_parent(node)) {
		if (!yang_dnode_get_path(node, xpath, sizeof(xpath)))
			continue;
		if (strstr(xpath, "interface[name='"))
			break;
	}
	if (!node)
		return false;
	p = strstr(xpath, "interface[name='");
	if (!p)
		return false;
	p += strlen("interface[name='");
	end = strchr(p, '\'');
	if (!end || end == p || (size_t)(end - p) >= sizeof(ifname))
		return false;
	memcpy(ifname, p, (size_t)(end - p));
	ifname[end - p] = '\0';
	return switch_cli_is_agg_name(ifname);
}

void zebra_switch_cli_show_switchport(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	/*
	 * AGG 的 switchport 类型继承自首个成员口（运行时属性，不写 YANG），
	 * running-config 下 AGG 不输出 `switchport` 行；AGG 上的 VLAN 子配置
	 * （mode/access-vlan/trunk...）仍由各自的 cli_show 正常输出。
	 */
	if (switch_cli_dnode_is_agg(dnode))
		return;
	vty_out(vty, " switchport\n");
}

void zebra_switch_cli_show_mode(struct vty *vty, const struct lyd_node *dnode,
				bool show_defaults)
{
	int mode = yang_dnode_get_enum(dnode, NULL);

	vty_out(vty, " switchport mode %s\n",
		mode == ZEBRA_SWITCHPORT_MODE_TRUNK ? "trunk" : "access");
}

void zebra_switch_cli_show_access_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults)
{
	vty_out(vty, " switchport access vlan %u\n",
		yang_dnode_get_uint16(dnode, NULL));
}

void zebra_switch_cli_show_native_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults)
{
	vty_out(vty, " switchport trunk pvlan %u\n",
		yang_dnode_get_uint16(dnode, NULL));
}

void zebra_switch_cli_show_allow_vlan(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults)
{
	vty_out(vty, " switchport trunk allow vlan %u\n",
		yang_dnode_get_uint16(dnode, "vlan-id"));
}


/*
 * CLI：channel-group（zebra 层，走 NB；配置经 mgmtd 前端 -> NB -> zebra 后端
 * 的 lib_interface_zebra_lag_* 回调）。
 */

DEFPY_YANG(zebra_lag_channel_group, zebra_lag_channel_group_cmd,
      "channel-group (1-4096)$id mode <on|active|passive>$mode",
      "EtherChannel channel group\n"
      "Channel group number\n"
      "EtherChannel mode\n"
      "Static (no negotiation)\n"
      "LACP active\n"
      "LACP passive\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/lag", NB_OP_CREATE,
			      NULL);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/lag/group-id",
			      NB_OP_MODIFY, id_str);
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/lag/mode",
			      NB_OP_MODIFY, mode);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_zebra_lag_channel_group, no_zebra_lag_channel_group_cmd,
      "no channel-group",
      NO_STR
      "EtherChannel channel group\n")
{
	nb_cli_enqueue_change(vty, "./frr-zebra:zebra/lag", NB_OP_DESTROY,
			      NULL);
	return nb_cli_apply_changes(vty, NULL);
}


/*
 * channel-group CLI 配置输出（/frr-interface:lib/interface/frr-zebra:zebra/lag）。
 *
 * 本函数编译进 libmgmt_be_nb.so（mgmtd 前端）和 zebra 进程，
 * 必须放在此文件（mgmtd/subdir.am 的 libmgmt_be_nb 源码列表里），
 * 不能放在 zebra_lacp.c 中（否则 mgmtd 加载时找不到符号）。
 * group-id 叶子输出 " channel-group <id> mode <on|active|passive>"。
 */
/*
 * channel-group CLI 配置输出（/frr-interface:lib/interface/frr-zebra:zebra/lag）。
 *
 * 本函数编译进 libmgmt_be_nb.so（mgmtd 前端）和 zebra 进程，
 * 必须放在此文件（mgmtd/subdir.am 的 libmgmt_be_nb 源码列表里），
 * 不能放在 zebra_lacp.c 中（否则 mgmtd 加载时找不到符号）。
 * cli_show 挂在 group-id 叶子上（dnode 即 group-id），mode 从兄弟叶子
 * 取规范值（枚举叶子用 yang_dnode_get_enum），输出
 * " channel-group <id> mode <on|active|passive>"。
 */
void zebra_lag_cli_show(struct vty *vty, const struct lyd_node *dnode,
			bool hidden)
{
	uint16_t gid = yang_dnode_get_uint16(dnode, NULL);
	const char *mname = "active";
	const struct lyd_node *mdnode;

	(void)hidden;
	mdnode = yang_dnode_get(dnode, "../mode");
	if (mdnode)
		mname = yang_dnode_get_string(mdnode, NULL);
	vty_out(vty, " channel-group %u mode %s\n", (unsigned)gid, mname);
}

void zebra_switch_cli_init(void)
{
	install_element(CONFIG_NODE, &switch_vlan_add_cmd);
	install_element(CONFIG_NODE, &no_switch_vlan_cmd);
	install_element(CONFIG_NODE, &interface_vlan_cmd);
	install_element(CONFIG_NODE, &no_interface_vlan_cmd);

	install_element(INTERFACE_NODE, &switchport_cmd);
	install_element(INTERFACE_NODE, &switchport_mode_cmd);
	install_element(INTERFACE_NODE, &no_switchport_mode_cmd);
	install_element(INTERFACE_NODE, &switchport_access_vlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_access_vlan_cmd);
	install_element(INTERFACE_NODE, &switchport_trunk_allow_vlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_trunk_allow_vlan_cmd);
	install_element(INTERFACE_NODE, &switchport_trunk_pvlan_cmd);
	install_element(INTERFACE_NODE, &no_switchport_trunk_pvlan_cmd);

	install_element(CONFIG_NODE, &mac_address_table_aging_time_cmd);
	install_element(CONFIG_NODE, &no_mac_address_table_aging_time_cmd);
	install_element(CONFIG_NODE, &mac_address_table_static_cmd);
	install_element(CONFIG_NODE, &no_mac_address_table_static_cmd);

	install_element(INTERFACE_NODE, &zebra_lag_channel_group_cmd);
	install_element(INTERFACE_NODE, &no_zebra_lag_channel_group_cmd);



}
