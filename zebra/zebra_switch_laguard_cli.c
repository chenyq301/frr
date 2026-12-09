// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard_cli.c - 经典攻击防护 CLI
 *
 * CLI 采用"天融信风格"：
 *   firewall profile <name>         定义策略模板（malformed 检查集合）
 *   firewall zone <name>            定义区域（接口集合 + 优先级）
 *   zone bind profile <name>        区域绑定策略
 *   firewall laguard global ...     全局参数
 *   show firewall ...               查询
 *
 * 数据流：CLI -> zebra_laguard_*（zebra 适配）-> hsl_laguard_* -> HSAI -> VPP
 *
 * 说明：本期 CLI 采用 DEFPY 直接调用适配层（不走 mgmtd NB 写库），
 * 配置存于 HSL 对象；后续可平滑迁移到 YANG/NB。
 */
#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "libfrr.h"
#include "vrf.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_switch_laguard.h"
#include "zebra/zebra_switch_laguard_cli_clippy.c"

/*
 * 视图上下文：用 VTY_PUSH_XPATH 保存视图对象名。
 *
 * 说明：FRR 的 struct vty 没有 index 成员（已由 XPath 机制取代），
 * 这里把 profile/zone 名字压入 xpath 栈，视图内命令通过
 * laguard_ctx_name() 取回。名字以 "profile:" / "zone:" 前缀区分。
 */
#define LAGUARD_CTX_PROFILE_PREFIX "profile:"
#define LAGUARD_CTX_ZONE_PREFIX "zone:"

static const char *laguard_ctx_name(struct vty *vty, const char *prefix)
{
	const char *cur;

	if (vty->xpath_index == 0)
		return NULL;
	cur = VTY_CURR_XPATH;
	if (strncmp(cur, prefix, strlen(prefix)))
		return NULL;
	return cur + strlen(prefix);
}

/* CLI 节点：profile 视图与 zone 视图。 */
static struct cmd_node laguard_profile_node = {
	.name = "LAGUARD_PROFILE",
	.node = LAGUARD_PROFILE_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-profile)# ",
};

static struct cmd_node laguard_zone_node = {
	.name = "LAGUARD_ZONE",
	.node = LAGUARD_ZONE_NODE,
	.parent_node = CONFIG_NODE,
	.prompt = "%s(config-zone)# ",
};

/* ---------------- 进入 profile 视图 ---------------- */

/*
 * 视图入口命令。
 *
 * 用 DEFPY_NOSH：nosh 表示“不生成 vtysh shell 版本”——vtysh 侧由
 * vtysh.c 中手写的 DEFUNSH 负责本地切节点并转发，避免同名命令重复
 * （否则 vtysh 报 Ambiguous）。
 */
DEFPY_NOSH(firewall_profile_enter, firewall_profile_enter_cmd,
      "firewall profile WORD$name",
      FIREWALL_STR
      "Security profile\n"
      "Profile name\n")
{
	int rv = zebra_laguard_profile_set(name, NULL);

	if (rv) {
		vty_out(vty, "%% Create profile %s failed: %s\n", name,
			strerror(-rv));
		return CMD_WARNING;
	}

	{
		char ctx[48];

		snprintf(ctx, sizeof(ctx), LAGUARD_CTX_PROFILE_PREFIX "%s",
			 name);
		VTY_PUSH_XPATH(LAGUARD_PROFILE_NODE, ctx);
	}
	return CMD_SUCCESS;
}

/* 进入 zone 视图。 */
DEFPY_NOSH(firewall_zone_enter, firewall_zone_enter_cmd,
      "firewall zone WORD$name",
      FIREWALL_STR
      "Security zone\n"
      "Zone name\n")
{
	int rv = zebra_laguard_zone_set(name, 0, NULL);

	if (rv) {
		vty_out(vty, "%% Create zone %s failed: %s\n", name,
			strerror(-rv));
		return CMD_WARNING;
	}

	{
		char ctx[48];

		snprintf(ctx, sizeof(ctx), LAGUARD_CTX_ZONE_PREFIX "%s", name);
		VTY_PUSH_XPATH(LAGUARD_ZONE_NODE, ctx);
	}
	return CMD_SUCCESS;
}

/* ---------------- profile 视图内的命令 ---------------- */

DEFPY(laguard_profile_desc, laguard_profile_desc_cmd,
      "description LINE$desc",
      "Description\n"
      "Text\n")
{
	const char *pname = laguard_ctx_name(vty, LAGUARD_CTX_PROFILE_PREFIX);

	if (!pname)
		return CMD_WARNING;
	zebra_laguard_profile_set(pname, desc);
	return CMD_SUCCESS;
}

/*
 * malformed 检查定义。
 *
 *   malformed <type> enable action <act>
 *   malformed <type> disable
 *
 * <type> 为组名（land/teardrop/smurf/...），<act> 为动作名。
 * "log" 是 "alert" 的别名：action drop log 等价于 action drop+alert。
 */
DEFPY(laguard_malformed_set, laguard_malformed_set_cmd,
      "[no$no] malformed WORD$type [enable$en] [action WORD$act] [log$log]",
      NO_STR
      "Malformed packet check\n"
      "Check type (land|land-port|ping-of-death|jumbo|smurf|fraggle|"
      "teardrop|frag-anomaly|icmp)\n"
      "Enable\n"
      "Action\n"
      "Action name (none|drop|forward-to-cpu|copy-to-cpu|alert|drop+alert|"
      "copy+alert)\n"
      "Log matches (alias for alert)\n")
{
	const char *pname = laguard_ctx_name(vty, LAGUARD_CTX_PROFILE_PREFIX);
	int mal = zebra_laguard_mal_from_name(type);
	int action = ZEBRA_LAGUARD_ACT_DROP_ALERT;
	bool enabled = true;
	int rv;

	if (!pname)
		return CMD_WARNING;
	if (mal < 0) {
		vty_out(vty, "%% Unknown malformed type '%s'\n", type);
		return CMD_WARNING;
	}
	if (no) {
		rv = zebra_laguard_profile_del_malformed(pname, mal);
	} else {
		if (act) {
			if (!strcmp(act, "none"))
				action = ZEBRA_LAGUARD_ACT_NONE;
			else if (!strcmp(act, "drop"))
				action = ZEBRA_LAGUARD_ACT_DROP;
			else if (!strcmp(act, "forward-to-cpu"))
				action = ZEBRA_LAGUARD_ACT_FORWARD_TO_CPU;
			else if (!strcmp(act, "copy-to-cpu"))
				action = ZEBRA_LAGUARD_ACT_COPY_TO_CPU;
			else if (!strcmp(act, "alert"))
				action = ZEBRA_LAGUARD_ACT_ALERT;
			else if (!strcmp(act, "drop+alert")
				 || !strcmp(act, "drop+log"))
				action = ZEBRA_LAGUARD_ACT_DROP_ALERT;
			else if (!strcmp(act, "copy+alert")
				 || !strcmp(act, "copy+log"))
				action = ZEBRA_LAGUARD_ACT_COPY_ALERT;
			else {
				vty_out(vty, "%% Unknown action '%s'\n", act);
				return CMD_WARNING;
			}
		}
		/* "log" 关键字：把动作补上 ALERT（drop -> drop+alert） */
		if (log) {
			if (action == ZEBRA_LAGUARD_ACT_DROP)
				action = ZEBRA_LAGUARD_ACT_DROP_ALERT;
			else if (action == ZEBRA_LAGUARD_ACT_COPY_TO_CPU)
				action = ZEBRA_LAGUARD_ACT_COPY_ALERT;
			else if (action == ZEBRA_LAGUARD_ACT_NONE)
				action = ZEBRA_LAGUARD_ACT_ALERT;
		}
		if (en)
			enabled = true;
		rv = zebra_laguard_profile_set_malformed(pname, mal, enabled,
							 action);
	}

	if (rv) {
		vty_out(vty, "%% %s malformed %s failed: %s\n",
			no ? "Remove" : "Set", type, strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(no_firewall_profile, no_firewall_profile_cmd,
      "no firewall profile WORD$name",
      NO_STR FIREWALL_STR
      "Security profile\n"
      "Profile name\n")
{
	int rv = zebra_laguard_profile_del(name);

	if (rv) {
		vty_out(vty, "%% Delete profile %s failed: %s\n", name,
			strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

/* ---------------- zone 视图内的命令 ---------------- */

DEFPY(laguard_zone_priority, laguard_zone_priority_cmd,
      "priority (1-100)$prio",
      "Zone priority\n"
      "1-100, larger is more trusted\n")
{
	const char *zname = laguard_ctx_name(vty, LAGUARD_CTX_ZONE_PREFIX);
	struct zebra_laguard_zone_row row;
	int rv;

	if (!zname)
		return CMD_WARNING;
	zebra_laguard_zone_get(zname, &row);
	rv = zebra_laguard_zone_set(zname, (int)prio,
				    row.profile[0] ? row.profile : NULL);
	if (rv) {
		vty_out(vty, "%% Set priority failed: %s\n", strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(laguard_zone_add_if, laguard_zone_add_if_cmd,
      "[no$no] add interface IFNAME$ifname",
      NO_STR
      "Add interface to zone\n"
      "Interface\n"
      "Interface name\n")
{
	const char *zname = laguard_ctx_name(vty, LAGUARD_CTX_ZONE_PREFIX);
	int rv;

	if (!zname)
		return CMD_WARNING;
	rv = no ? zebra_laguard_zone_del_if(zname, ifname)
		    : zebra_laguard_zone_add_if(zname, ifname);

	if (rv) {
		vty_out(vty, "%% %s interface %s %s: %s\n",
			no ? "Remove" : "Add", ifname,
			no ? "from zone" : "to zone", strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(laguard_zone_bind_profile, laguard_zone_bind_profile_cmd,
      "bind profile WORD$pname",
      "Bind\n"
      "Security profile\n"
      "Profile name\n")
{
	const char *zname = laguard_ctx_name(vty, LAGUARD_CTX_ZONE_PREFIX);
	struct zebra_laguard_zone_row row;
	int rv;

	if (!zname)
		return CMD_WARNING;
	zebra_laguard_zone_get(zname, &row);
	rv = zebra_laguard_zone_set(zname, row.priority, pname);
	if (rv) {
		vty_out(vty, "%% Bind profile failed: %s\n", strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

/*
 * no bind profile：解绑当前 zone 的 profile。
 *
 * 说明：不写成 "[no$no] bind profile WORD"，因为 WORD 是必选的，
 * "no bind profile"（不带名字）无法匹配。
 */
DEFPY(laguard_zone_unbind_profile, laguard_zone_unbind_profile_cmd,
      "no bind profile",
      NO_STR
      "Bind\n"
      "Security profile\n")
{
	const char *zname = laguard_ctx_name(vty, LAGUARD_CTX_ZONE_PREFIX);
	struct zebra_laguard_zone_row row;
	int rv;

	if (!zname)
		return CMD_WARNING;
	(void)row;
	rv = zebra_laguard_zone_unbind_profile(zname);
	if (rv) {
		vty_out(vty, "%% Unbind profile failed: %s\n", strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

DEFPY(no_firewall_zone, no_firewall_zone_cmd,
      "no firewall zone WORD$name",
      NO_STR FIREWALL_STR
      "Security zone\n"
      "Zone name\n")
{
	int rv = zebra_laguard_zone_del(name);

	if (rv) {
		vty_out(vty, "%% Delete zone %s failed: %s\n", name,
			strerror(-rv));
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

/* ---------------- 全局参数 ---------------- */

/*
 * 全局参数：拆成独立命令，避免 clippy 对含空格替代项的限制，
 * 同时让 ? 提示更清晰。
 */
DEFPY(fwg_hold, fwg_hold_cmd,
      "firewall laguard global hold-time (10-60000)$hold",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Fragment group hold time\n" "Milliseconds (10-60000)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.hold_ms = (uint32_t)hold;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_tomb, fwg_tomb_cmd,
      "firewall laguard global tombstone-time (0-600000)$tomb",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Blocked group lifetime\n" "Milliseconds (0-600000)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.tombstone_ms = (uint32_t)tomb;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_groups, fwg_groups_cmd,
      "firewall laguard global max-groups (16-65536)$groups",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Maximum fragment groups\n" "Count (16-65536)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.max_groups = (uint32_t)groups;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_frag, fwg_frag_cmd,
      "firewall laguard global max-frag-per-group (2-1024)$frag",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Maximum fragments per group\n" "Count (2-1024)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.max_frag_per_group = (uint32_t)frag;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_mtu, fwg_mtu_cmd,
      "firewall laguard global mtu-limit (68-65535)$mtu",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Oversize threshold\n" "Bytes (68-65535)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.mtu_limit = (uint32_t)mtu;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_alert, fwg_alert_cmd,
      "firewall laguard global alert WORD$alert",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Alert generation\n" "enable or disable\n")
{
	struct zebra_laguard_global g;

	if (strcmp(alert, "enable") && strcmp(alert, "disable")) {
		vty_out(vty, "%% alert must be enable or disable\n");
		return CMD_WARNING;
	}
	zebra_laguard_global_get(&g);
	g.alert_enable = strcmp(alert, "enable") ? 0 : 1;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_thr, fwg_thr_cmd,
      "firewall laguard global alert-threshold (1-3600)$thr",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Alert suppression window\n" "Seconds (1-3600)\n")
{
	struct zebra_laguard_global g;

	zebra_laguard_global_get(&g);
	g.alert_threshold = (uint32_t)thr;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(fwg_punt, fwg_punt_cmd,
      "firewall laguard global punt WORD$punt",
      FIREWALL_STR "Laguard\n" "Global parameters\n"
      "Punt copy handling\n" "drop or socket (socket reserved)\n")
{
	struct zebra_laguard_global g;

	if (strcmp(punt, "drop") && strcmp(punt, "socket")) {
		vty_out(vty, "%% punt must be drop or socket\n");
		return CMD_WARNING;
	}
	zebra_laguard_global_get(&g);
	g.punt_mode = strcmp(punt, "socket") ? 0 : 1;
	return zebra_laguard_global_set(&g) ? CMD_WARNING : CMD_SUCCESS;
}

DEFPY(no_firewall_laguard_global, no_firewall_laguard_global_cmd,
      "no firewall laguard global",
      NO_STR FIREWALL_STR "Laguard\n" "Global parameters\n")
{
	struct zebra_laguard_global g;

	memset(&g, 0, sizeof(g));
	g.hold_ms = 200;
	g.tombstone_ms = 2000;
	g.max_groups = 2048;
	g.max_frag_per_group = 32;
	g.mtu_limit = 9000;
	g.alert_enable = 0;
	g.alert_threshold = 5;
	g.punt_mode = 0;
	zebra_laguard_global_set(&g);
	return CMD_SUCCESS;
}

/* ---------------- show ---------------- */

DEFPY(show_firewall_profile, show_firewall_profile_cmd,
      "show firewall profile [WORD$name]",
      SHOW_STR
      FIREWALL_STR "Security profile\n" "Profile name\n")
{
	struct zebra_laguard_profile_row rows[32];
	size_t n = 0, i;
	int mal;

	zebra_laguard_profile_dump(rows, &n);

	if (name) {
		int found = 0;

		for (i = 0; i < n; i++)
			if (!strcmp(rows[i].name, name))
				found = 1;
		if (!found) {
			vty_out(vty, "%% Profile %s not found\n", name);
			return CMD_WARNING;
		}
		vty_out(vty, "Profile: %s   Description: %s   Refcount: %u\n",
			name,
			rows[i - 1].desc[0] ? rows[i - 1].desc : "-",
			rows[i - 1].refcount);
		vty_out(vty, "  %-16s %-8s %s\n", "Malformed", "Enabled",
			"Action");
		for (mal = 0; mal < ZEBRA_LAGUARD_MAL_MAX; mal++) {
			uint8_t en = 0;
			uint32_t act = 0;
			char abuf[64] = "-";
			int b;

			if (zebra_laguard_profile_malformed_get(name, mal, &en,
								&act))
				continue;
			b = 0;
			if (act & 0x1)
				b += snprintf(abuf + b, sizeof(abuf) - b, "drop");
			if (act & 0x4)
				b += snprintf(abuf + b, sizeof(abuf) - b,
					      "%scopy-to-cpu", b ? "+" : "");
			if (act & 0x2)
				b += snprintf(abuf + b, sizeof(abuf) - b,
					      "%sforward-to-cpu", b ? "+" : "");
			if (act & 0x8)
				b += snprintf(abuf + b, sizeof(abuf) - b,
					      "%salert", b ? "+" : "");
			vty_out(vty, "  %-16s %-8s %s\n",
				zebra_laguard_mal_name(mal), en ? "yes" : "no",
				b ? abuf : "-");
		}
		return CMD_SUCCESS;
	}

	vty_out(vty, "%-20s %-10s %-16s %s\n", "Profile", "Malformed",
		"Refcount", "Description");
	for (i = 0; i < n; i++)
		vty_out(vty, "%-20s %-10u %-16u %s\n", rows[i].name,
			rows[i].enabled_count, rows[i].refcount,
			rows[i].desc[0] ? rows[i].desc : "-");
	if (!n)
		vty_out(vty, "No security profile configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_firewall_zone, show_firewall_zone_cmd,
      "show firewall zone [WORD$name]",
      SHOW_STR FIREWALL_STR "Security zone\n" "Zone name\n")
{
	struct zebra_laguard_zone_row rows[32];
	size_t n = 0, i;

	if (name) {
		struct zebra_laguard_zone_row r;
		int j;

		if (zebra_laguard_zone_get(name, &r)) {
			vty_out(vty, "%% Zone %s not found\n", name);
			return CMD_WARNING;
		}
		vty_out(vty, "Zone: %s   Priority: %u   Profile: %s\n",
			r.name, r.priority, r.profile[0] ? r.profile : "-");
		vty_out(vty, "Interfaces (%u):\n", r.if_count);
		for (j = 0; j < r.if_count && j < 64; j++)
			vty_out(vty, "  %s\n", r.interfaces[j]);
		return CMD_SUCCESS;
	}

	zebra_laguard_zone_dump(rows, &n);
	vty_out(vty, "%-16s %-10s %-20s %s\n", "Zone", "Priority", "Profile",
		"Interfaces");
	for (i = 0; i < n; i++) {
		int j;

		vty_out(vty, "%-16s %-10u %-20s ", rows[i].name,
			rows[i].priority,
			rows[i].profile[0] ? rows[i].profile : "-");
		for (j = 0; j < rows[i].if_count && j < 64; j++)
			vty_out(vty, "%s ", rows[i].interfaces[j]);
		vty_out(vty, "\n");
	}
	if (!n)
		vty_out(vty, "No security zone configured.\n");
	return CMD_SUCCESS;
}

DEFPY(show_firewall_interface, show_firewall_interface_cmd,
      "show firewall interface [IFNAME$ifname]",
      SHOW_STR FIREWALL_STR "Interface binding\n" "Interface name\n")
{
	if (ifname) {
		int mal_en = 0;
		uint32_t mask = 0;
		int a, first = 1;

		if (zebra_laguard_if_effective(ifname, &mal_en, &mask)) {
			vty_out(vty, "%% Interface %s not in any zone\n",
				ifname);
			return CMD_WARNING;
		}
		vty_out(vty, "Interface: %s   Effective malformed checks:\n",
			ifname);
		for (a = 0; a < ZEBRA_LAGUARD_ATTACK_MAX; a++)
			if (mask & (1u << a)) {
				uint16_t act = 0;

				zebra_laguard_if_rule_get(ifname, a, &act);
				vty_out(vty, "  %-20s 0x%x\n",
					zebra_laguard_attack_name(a), act);
				first = 0;
			}
		if (first)
			vty_out(vty, "  (none)\n");
		return CMD_SUCCESS;
	}
	vty_out(vty, "Use 'show firewall zone' for zone/interface binding.\n");
	return CMD_SUCCESS;
}

DEFPY(show_firewall_laguard, show_firewall_laguard_cmd,
      "show firewall laguard [status$status|statistics$stats|alert$alert]",
      SHOW_STR FIREWALL_STR "Laguard\n"
      "Status\n" "Statistics\n" "Recent alerts\n")
{
	struct zebra_laguard_global g;
	uint64_t ok, fail, seen, supp, drop, punt;

	zebra_laguard_global_get(&g);
	zebra_laguard_stats_get(&ok, &fail, &seen, &supp, &drop, &punt);

	if (alert) {
		struct zebra_laguard_alert_row rows[64];
		size_t n = 0, i;

		zebra_laguard_alert_drain(rows, &n);
		vty_out(vty, "%-10s %-14s %-16s %-10s %s\n", "Time",
			"Zone", "Attack", "Interface", "Source");
		for (i = 0; i < n; i++)
			vty_out(vty, "%-10.0f %-14s %-16s %-10s %u.%u.%u.%u\n",
				rows[i].ts, rows[i].zone,
				zebra_laguard_mal_name(rows[i].attack),
				rows[i].ifname, rows[i].src[0],
				rows[i].src[1], rows[i].src[2],
				rows[i].src[3]);
		if (!n)
			vty_out(vty, "No alerts.\n");
		return CMD_SUCCESS;
	}

	if (stats) {
		vty_out(vty, "Apply:  ok=%" PRIu64 " fail=%" PRIu64 "\n", ok,
			fail);
		vty_out(vty, "Alerts: seen=%" PRIu64 " suppressed=%" PRIu64
			    " dropped=%" PRIu64 "\n",
			seen, supp, drop);
		vty_out(vty, "Punt:   received=%" PRIu64 "\n", punt);
		return CMD_SUCCESS;
	}

	vty_out(vty, "Laguard global:\n");
	vty_out(vty, "  hold-time          %u ms\n", g.hold_ms);
	vty_out(vty, "  tombstone-time     %u ms\n", g.tombstone_ms);
	vty_out(vty, "  max-groups         %u\n", g.max_groups);
	vty_out(vty, "  max-frag-per-group %u\n", g.max_frag_per_group);
	vty_out(vty, "  mtu-limit          %u\n", g.mtu_limit);
	vty_out(vty, "  alert              %s\n",
		g.alert_enable ? "enabled" : "disabled");
	vty_out(vty, "  alert-threshold    %u s\n", g.alert_threshold);
	vty_out(vty, "  punt               %s\n",
		g.punt_mode ? "socket" : "drop");
	return CMD_SUCCESS;
}

/* ---------------- 注册 ---------------- */

int laguard_cli_config_write(struct vty *vty);

int laguard_cli_config_write(struct vty *vty)
{
	struct zebra_laguard_profile_row prows[32];
	struct zebra_laguard_zone_row zrows[32];
	struct zebra_laguard_global g;
	size_t pn = 0, zn = 0, i;
	int mal, written = 0;

	zebra_laguard_profile_dump(prows, &pn);
	for (i = 0; i < pn; i++) {
		vty_out(vty, "firewall profile %s\n", prows[i].name);
		if (prows[i].desc[0])
			vty_out(vty, " description %s\n", prows[i].desc);
		for (mal = 0; mal < ZEBRA_LAGUARD_MAL_MAX; mal++) {
			uint8_t en = 0;
			uint32_t act = 0;
			const char *an = NULL;

			if (zebra_laguard_profile_malformed_get(prows[i].name,
								mal, &en, &act))
				continue;
			if (!en)
				continue;
			switch (act) {
			case 0x1:
				an = "drop";
				break;
			case 0x9:
				an = "drop+alert";
				break;
			case 0x5:
				an = "copy-to-cpu";
				break;
			case 0xd:
				an = "copy+alert";
				break;
			case 0x8:
				an = "alert";
				break;
			case 0x2:
				an = "forward-to-cpu";
				break;
			default:
				an = "none";
				break;
			}
			vty_out(vty, " malformed %s enable action %s\n",
				zebra_laguard_mal_name(mal), an);
			written = 1;
		}
		vty_out(vty, " exit\n");
		written = 1;
	}

	zebra_laguard_zone_dump(zrows, &zn);
	for (i = 0; i < zn; i++) {
		int j;

		vty_out(vty, "firewall zone %s\n", zrows[i].name);
		vty_out(vty, " priority %u\n", zrows[i].priority);
		for (j = 0; j < zrows[i].if_count && j < 64; j++)
			vty_out(vty, " add interface %s\n",
				zrows[i].interfaces[j]);
		if (zrows[i].profile[0])
			vty_out(vty, " bind profile %s\n",
				zrows[i].profile);
		vty_out(vty, " exit\n");
		written = 1;
	}

	zebra_laguard_global_get(&g);
	vty_out(vty, "firewall laguard global hold-time %u\n", g.hold_ms);
	vty_out(vty, "firewall laguard global tombstone-time %u\n",
		g.tombstone_ms);
	vty_out(vty, "firewall laguard global max-groups %u\n", g.max_groups);
	vty_out(vty, "firewall laguard global max-frag-per-group %u\n",
		g.max_frag_per_group);
	vty_out(vty, "firewall laguard global mtu-limit %u\n", g.mtu_limit);
	if (g.alert_enable)
		vty_out(vty, "firewall laguard global alert enable\n");
	vty_out(vty, "firewall laguard global alert-threshold %u\n",
		g.alert_threshold);
	vty_out(vty, "firewall laguard global punt %s\n",
		g.punt_mode ? "socket" : "drop");
	written = 1;
	return written;
}

/*
 * 供 zebra 初始化时调用（在 zebra_init 或 debug_init 之后）。
 * 说明：不单独注册 daemon，CLI 挂在 zebra 进程里。
 */
void laguard_cli_init(void)
{
	install_node(&laguard_profile_node);
	install_node(&laguard_zone_node);

	/* 配置模式：进入 firewall */
	install_element(CONFIG_NODE, &firewall_profile_enter_cmd);
	install_element(CONFIG_NODE, &firewall_zone_enter_cmd);
	install_element(CONFIG_NODE, &no_firewall_profile_cmd);
	install_element(CONFIG_NODE, &no_firewall_zone_cmd);
	install_element(CONFIG_NODE, &fwg_hold_cmd);
	install_element(CONFIG_NODE, &fwg_tomb_cmd);
	install_element(CONFIG_NODE, &fwg_groups_cmd);
	install_element(CONFIG_NODE, &fwg_frag_cmd);
	install_element(CONFIG_NODE, &fwg_mtu_cmd);
	install_element(CONFIG_NODE, &fwg_alert_cmd);
	install_element(CONFIG_NODE, &fwg_thr_cmd);
	install_element(CONFIG_NODE, &fwg_punt_cmd);
	install_element(CONFIG_NODE, &no_firewall_laguard_global_cmd);

	/* profile 视图 */
	install_element(LAGUARD_PROFILE_NODE, &laguard_profile_desc_cmd);
	install_element(LAGUARD_PROFILE_NODE, &laguard_malformed_set_cmd);
	install_default(LAGUARD_PROFILE_NODE);

	/* zone 视图 */
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_priority_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_add_if_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_bind_profile_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_unbind_profile_cmd);
	install_default(LAGUARD_ZONE_NODE);

	/* show */
	install_element(VIEW_NODE, &show_firewall_profile_cmd);
	install_element(VIEW_NODE, &show_firewall_zone_cmd);
	install_element(VIEW_NODE, &show_firewall_interface_cmd);
	install_element(VIEW_NODE, &show_firewall_laguard_cmd);
	/* VIEW_NODE 的命令对 ENABLE_NODE 自动可见，无需重复安装。 */
}
