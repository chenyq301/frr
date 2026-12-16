// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard_cli.c - 经典攻击防护 CLI
 *
 * 命令树：
 *   firewall profile <name>
 *     description LINE
 *     malformed <type> action <drop|alert|drop-alert>
 *     no malformed <type>
 *   firewall zone <name>
 *     description LINE
 *     priority <1-100>
 *     add interface IFNAME
 *     bind profile <name>
 *     no bind profile
 *   firewall laguard global ...
 *   show firewall ...
 *
 * 配置路径：CLI 只把改动放进 mgmtd 候选配置，事务提交时由
 * zebra_switch_laguard_nb.c 的 apply_finish 从候选配置全量重建 HSL。
 * 这样 CLI 本身无业务状态，天然支持回滚/回放。
 */
#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "libfrr.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "hsl/hsl_laguard.h"

#include "zebra/interface.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_laguard.h"
#include "zebra/zebra_switch_laguard_nb.h"
#include "zebra/zebra_switch_scanguard.h"
#include "zebra/zebra_switch_laguard_cli_clippy.c"

#define LAG_XP_ROOT    "/frr-zebra:zebra/switch/laguard"
#define LAG_XP_GLOBAL  LAG_XP_ROOT "/global"
#define LAG_XP_PROFILE LAG_XP_ROOT "/profile[name='%s']"
#define LAG_XP_ZONE    LAG_XP_ROOT "/zone[name='%s']"

/* CLI 视图节点：profile 视图与 zone 视图。 */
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

/*
 * 视图上下文：VTY_PUSH_XPATH 保存的是**真正的 XPath**
 *   /frr-zebra:zebra/switch/laguard/profile[name='xxx']
 *   /frr-zebra:zebra/switch/laguard/zone[name='yyy']
 * nb_cli 会拿它做对象存在性校验，因此不能放自定义串。
 * 这里从 XPath 里解析出 name。
 */
static const char *laguard_ctx_name(struct vty *vty, const char *key)
{
	const char *cur;
	const char *p;
	static char name[64];
	char needle[32];

	if (vty->xpath_index == 0)
		return NULL;
	cur = VTY_CURR_XPATH;
	/* key 形如 "profile" / "zone" */
	snprintf(needle, sizeof(needle), "/%s[name='", key);
	p = strstr(cur, needle);
	if (!p)
		return NULL;
	p += strlen(needle);

	/* 防御：路径中必须能找到结束引号，否则说明当前 XPath 不是
	 * profile/zone 条目（例如刚进入视图、尚未 push）。 */
	{
		const char *end = strchr(p, '\'');

		if (!end || end <= p)
			return NULL;
		snprintf(name, sizeof(name), "%.*s",
			 (int)(end - p), p);
	}
	return name;
}

/*
 * 提交命令并把候选配置同步到 HSL。
 *
 * 为什么在 CLI 侧再做一次重建：
 *   NB 的 apply_finish 拿到的是"被修改的节点"，删除后该节点已脱离候选
 *   配置树，无法由此上溯到根；而 CLI 手里有 vty->candidate_config
 *   （整棵候选配置），可以稳定地全量重建，保证：
 *     - 新增/修改/删除都能收敛；
 *     - 回滚（候选配置回到旧值）后重建出的就是旧状态。
 * apply_finish 仍然保留，用于 mgmt/RPC 路径。
 */
static int laguard_commit(struct vty *vty, const char *base_fmt, ...)
{
	va_list ap;
	char base[XPATH_MAXLEN] = {};
	int rv;

	if (!base_fmt) {
		rv = nb_cli_apply_changes(vty, NULL);
	} else {
		va_start(ap, base_fmt);
		vsnprintf(base, sizeof(base), base_fmt, ap);
		va_end(ap);
		rv = nb_cli_apply_changes(vty, "%s", base);
	}
	if (rv == CMD_SUCCESS && vty->candidate_config)
		zebra_laguard_nb_rebuild(vty->candidate_config->dnode);
	return rv;
}

/*
 * 查询候选配置中是否存在某节点。
 *
 * 说明：本分支没有 nb_cli_dnode()，直接查 vty->candidate_config，
 * 与 zebra_mirror_cli.c 的做法一致。
 */
static bool laguard_dnode_exists(struct vty *vty, const char *xpath)
{
	return vty && vty->candidate_config
	       && yang_dnode_exists(vty->candidate_config->dnode, xpath);
}

/* 进入视图前确保对象存在（NB 语义：进入视图即创建 list 条目）。 */
static int laguard_enter_profile(struct vty *vty, const char *name)
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), LAG_XP_PROFILE, name);
	nb_cli_enqueue_change(vty, ".", NB_OP_CREATE, NULL);
	if (laguard_commit(vty, "%s", xpath) != CMD_SUCCESS)
		return CMD_WARNING;

	VTY_PUSH_XPATH(LAGUARD_PROFILE_NODE, xpath);
	return CMD_SUCCESS;
}

static int laguard_enter_zone(struct vty *vty, const char *name)
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), LAG_XP_ZONE, name);
	nb_cli_enqueue_change(vty, ".", NB_OP_CREATE, NULL);
	if (laguard_commit(vty, "%s", xpath) != CMD_SUCCESS)
		return CMD_WARNING;

	VTY_PUSH_XPATH(LAGUARD_ZONE_NODE, xpath);
	return CMD_SUCCESS;
}

/* ---------------- 进入视图 ---------------- */

/*
 * 视图入口命令用 DEFPY_NOSH（不生成 vtysh 侧命令）：
 * vtysh 侧由 vtysh.c 手写 DEFUNSH 负责本地切节点并转发，
 * 否则两边都注册会报 Ambiguous。
 */
DEFPY_NOSH(firewall_profile_enter, firewall_profile_enter_cmd,
      "firewall profile WORD$name",
      FIREWALL_STR "Security profile\n" "Profile name\n")
{
	return laguard_enter_profile(vty, name);
}

DEFPY_NOSH(firewall_zone_enter, firewall_zone_enter_cmd,
      "firewall zone WORD$name",
      FIREWALL_STR "Security zone\n" "Zone name\n")
{
	return laguard_enter_zone(vty, name);
}

/* ---------------- profile 视图 ---------------- */

DEFPY_YANG(laguard_profile_desc, laguard_profile_desc_cmd,
	   "description LINE$desc",
	   "Description\n" "Text\n")
{
	const char *pname = laguard_ctx_name(vty, "profile");
	char px[XPATH_MAXLEN];

	if (!pname)
		return CMD_WARNING;
	snprintf(px, sizeof(px), LAG_XP_PROFILE, pname);
	nb_cli_enqueue_change(vty, "./description", NB_OP_MODIFY, desc);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(no_laguard_profile_desc, no_laguard_profile_desc_cmd,
	   "no description",
	   NO_STR "Description\n")
{
	const char *pname = laguard_ctx_name(vty, "profile");
	char px[XPATH_MAXLEN];

	if (!pname)
		return CMD_WARNING;
	snprintf(px, sizeof(px), LAG_XP_PROFILE, pname);
	nb_cli_enqueue_change(vty, "./description", NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

/*
 * malformed 检查项（按"攻击类别"配置）。
 *
 * 类别定义在 zebra 层（zebra_switch_laguard.c），CLI 只负责把
 * 类别展开成若干 HSL 检测组后下发：
 *
 *   land          -> land(含 land-v6) + land-port
 *   ping-of-death -> ping-of-death
 *   fragmentation -> teardrop + frag-anomaly
 *   jumbo / smurf / fraggle / icmp -> 各自一组
 *
 * HSL 侧仍是 9 组 / 27 个原子检测点，不因归类而裁剪。
 *
 * 动作（三选一）：
 *   drop       仅丢弃
 *   alert      仅告警，不丢包
 *   drop-alert 丢弃并告警
 */
/*
 * 类别枚举必须与 zebra_laguard_cat_names[]（zebra_switch_laguard.c）
 * 及 enum zebra_laguard_category 的次序严格一致。
 *
 * 注意：clippy 在编译期解析命令串，不能使用宏拼接，
 *       因此命令串与帮助文本都写成字面量。
 */

#define LAGUARD_CAT_HELP_TYPE                                              \
	"Malformed packet check (attack category)\n"                      \
	"land: source address equals destination (self-loop);"             \
	" also covers land-port\n"                                         \
	"ping-of-death: ICMP total length over 65535 bytes\n"              \
	"teardrop: overlapping IP fragments with a bogus offset\n"         \
	"frag-anomaly: hole/duplicate/zero-len/too-long/unaligned/atomic"  \
	" fragments and reserved frag flags\n"                             \
	"jumbo: oversize payload, over-MTU, trailing ethernet bytes\n"     \
	"smurf: forged-source ICMP to broadcast (amplification)\n"         \
	"fraggle: UDP variant of smurf (ports 7/19, multicast)\n"          \
	"icmp: ICMP reflection/amplification/malformed error messages\n"

#define LAGUARD_ACT_HELP                                                   \
	"Action on hit\n"                                                 \
	"drop: discard the packet only\n"                                 \
	"alert: log only, keep forwarding\n"                              \
	"drop-alert: discard and log\n"

/*
 * 把类别展开成 HSL 检测组并逐个下发。
 *
 * 说明：CLI 只改候选配置中的 "malformed[type=<组名>]" 条目，
 *       由 NB 的 apply_finish 依据候选配置重建 HSL 状态，
 *       因此这里对每个组都建一次条目即可。
 */
static int laguard_set_category(struct vty *vty, const char *type,
				const char *act, bool destroy)
{
	const char *cur = laguard_ctx_name(vty, "profile");
	char pname[64];
	enum zebra_laguard_category cat;
	int groups[4];
	int n, i;
	char xpath[XPATH_MAXLEN];

	if (!cur)
		return CMD_WARNING;
	/* laguard_ctx_name 使用静态缓冲，后续调用会覆盖它；
	 * 这里立刻复制一份，避免 type/act 与 pname 互相踩踏。 */
	snprintf(pname, sizeof(pname), "%s", cur);

	cat = zebra_laguard_cat_from_name(type);
	if ((int)cat < 0) {
		vty_out(vty, "%% Unknown attack category '%s'\n", type);
		return CMD_WARNING;
	}

	n = zebra_laguard_cat_expand(cat, groups, 4);
	if (n <= 0)
		return CMD_WARNING;

	for (i = 0; i < n; i++) {
		const char *gname = zebra_laguard_hsl_group_name(groups[i]);


		snprintf(xpath, sizeof(xpath), "./malformed[type='%s']",
			 gname);
		if (destroy) {
			nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
			continue;
		}
		if (!laguard_dnode_exists(vty, xpath))
			nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
		snprintf(xpath, sizeof(xpath),
			 "./malformed[type='%s']/action", gname);
		nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, act);
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD,
		      "profile %s category %s -> %d group(s) %s", pname,
		      zebra_laguard_cat_name(cat), n,
		      destroy ? "destroy" : act);

	return laguard_commit(vty, NULL);
}

DEFPY_YANG(laguard_malformed_set, laguard_malformed_set_cmd,
	   "malformed <land|ping-of-death|teardrop|frag-anomaly|jumbo|smurf|fraggle|icmp>$type action <drop|alert|drop-alert>$act",
	   LAGUARD_CAT_HELP_TYPE LAGUARD_ACT_HELP)
{
	return laguard_set_category(vty, type, act, false);
}

DEFPY_YANG(no_laguard_malformed, no_laguard_malformed_cmd,
	   "no malformed <land|ping-of-death|teardrop|frag-anomaly|jumbo|smurf|fraggle|icmp>$type",
	   NO_STR LAGUARD_CAT_HELP_TYPE)
{
	return laguard_set_category(vty, type, NULL, true);
}

DEFPY_YANG(no_firewall_profile, no_firewall_profile_cmd,
	   "no firewall profile WORD$name",
	   NO_STR FIREWALL_STR "Security profile\n" "Profile name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), LAG_XP_PROFILE, name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

/* ---------------- zone 视图 ---------------- */

/* zone 描述（新增）：与 profile 的 description 对称。 */
DEFPY_YANG(laguard_zone_desc, laguard_zone_desc_cmd,
	   "description LINE$desc",
	   "Description\n" "Text\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	nb_cli_enqueue_change(vty, "./description", NB_OP_MODIFY, desc);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(no_laguard_zone_desc, no_laguard_zone_desc_cmd,
	   "no description",
	   NO_STR "Description\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	nb_cli_enqueue_change(vty, "./description", NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(laguard_zone_priority, laguard_zone_priority_cmd,
	   "priority (1-100)$prio",
	   "Zone priority\n" "1-100, larger is more trusted\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];
	char buf[8];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	snprintf(buf, sizeof(buf), "%u", prio);
	nb_cli_enqueue_change(vty, "./priority", NB_OP_MODIFY, buf);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(laguard_zone_add_if, laguard_zone_add_if_cmd,
	   "add interface IFNAME$ifname",
	   "Add interface to zone\n" "Interface\n" "Interface name\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];
	char xpath[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);

	/* 接口必须存在（校验放在 CLI，mgmtd 不一定有接口列表）。 */
	if (!if_lookup_by_name(ifname, VRF_DEFAULT)) {
		vty_out(vty, "%% Interface %s does not exist\n", ifname);
		return CMD_WARNING;
	}
	snprintf(xpath, sizeof(xpath), "./interface[.='%s']", ifname);
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(no_laguard_zone_add_if, no_laguard_zone_add_if_cmd,
	   "no add interface IFNAME$ifname",
	   NO_STR "Add interface to zone\n" "Interface\n"
	   "Interface name\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];
	char xpath[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	snprintf(xpath, sizeof(xpath), "./interface[.='%s']", ifname);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

/* scanguard CLI 设计 v3.5 的 zone 别名：remove interface IFNAME。 */
DEFPY_YANG(laguard_zone_remove_if, laguard_zone_remove_if_cmd,
	   "remove interface IFNAME$ifname",
	   "Remove interface from zone\n" "Interface\n"
	   "Interface name\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];
	char xpath[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	snprintf(xpath, sizeof(xpath), "./interface[.='%s']", ifname);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(laguard_zone_bind_profile, laguard_zone_bind_profile_cmd,
	   "bind profile WORD$pname",
	   "Bind\n" "Security profile\n" "Profile name\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);

	/* profile 必须存在，否则 HSL 侧会静默失败。 */
	{
		char px[XPATH_MAXLEN];

		snprintf(px, sizeof(px), LAG_XP_PROFILE, pname);
		if (!laguard_dnode_exists(vty, px)) {
			vty_out(vty, "%% Profile %s does not exist\n", pname);
			return CMD_WARNING;
		}
	}

	nb_cli_enqueue_change(vty, "./profile", NB_OP_MODIFY, pname);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(no_laguard_zone_bind_profile, no_laguard_zone_bind_profile_cmd,
	   "no bind profile",
	   NO_STR "Bind\n" "Security profile\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	nb_cli_enqueue_change(vty, "./profile", NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

/* scanguard CLI 设计 v3.5 的 zone 别名：unbind profile。 */
DEFPY_YANG(laguard_zone_unbind_profile_alias, laguard_zone_unbind_profile_alias_cmd,
	   "unbind profile",
	   "Unbind profile\n" "Security profile\n")
{
	const char *zname = laguard_ctx_name(vty, "zone");
	char zx[XPATH_MAXLEN];

	if (!zname)
		return CMD_WARNING;
	snprintf(zx, sizeof(zx), LAG_XP_ZONE, zname);
	nb_cli_enqueue_change(vty, "./profile", NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

DEFPY_YANG(no_firewall_zone, no_firewall_zone_cmd,
	   "no firewall zone WORD$name",
	   NO_STR FIREWALL_STR "Security zone\n" "Zone name\n")
{
	char xpath[XPATH_MAXLEN];

	snprintf(xpath, sizeof(xpath), LAG_XP_ZONE, name);
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
}

/* ---------------- global ---------------- */

/* 统一的 global 修改：在当前全局节点上改一个叶子。 */
static int laguard_global_set(struct vty *vty, const char *leaf,
			      const char *value)
{
	char path[64];

	snprintf(path, sizeof(path), "./%s", leaf);
	nb_cli_enqueue_change(vty, path, NB_OP_MODIFY, value);
	return laguard_commit(vty, LAG_XP_GLOBAL);
}

DEFPY_YANG(fwg_hold, fwg_hold_cmd,
	   "firewall laguard global hold-time (10-60000)$hold",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Fragment group hold time\n" "Milliseconds\n")
{
	char buf[16];

	snprintf(buf, sizeof(buf), "%u", hold);
	return laguard_global_set(vty, "hold-time", buf);
}

DEFPY_YANG(fwg_tomb, fwg_tomb_cmd,
	   "firewall laguard global tombstone-time (0-600000)$tomb",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Blocked group lifetime\n" "Milliseconds\n")
{
	char buf[16];

	snprintf(buf, sizeof(buf), "%u", tomb);
	return laguard_global_set(vty, "tombstone-time", buf);
}

DEFPY_YANG(fwg_groups, fwg_groups_cmd,
	   "firewall laguard global max-groups (16-65536)$groups",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Maximum fragment groups\n" "Count\n")
{
	char buf[16];

	snprintf(buf, sizeof(buf), "%u", groups);
	return laguard_global_set(vty, "max-groups", buf);
}

DEFPY_YANG(fwg_frag, fwg_frag_cmd,
	   "firewall laguard global max-frag-per-group (2-1024)$frag",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Maximum fragments per group\n" "Count\n")
{
	char buf[16];

	snprintf(buf, sizeof(buf), "%u", frag);
	return laguard_global_set(vty, "max-frag-per-group", buf);
}

DEFPY_YANG(fwg_mtu, fwg_mtu_cmd,
	   "firewall laguard global mtu-limit (68-65535)$mtu",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Oversize threshold\n" "Bytes\n")
{
	char buf[16];

	snprintf(buf, sizeof(buf), "%u", mtu);
	return laguard_global_set(vty, "mtu-limit", buf);
}

/* alert 是 presence 容器：enable 创建，disable 删除。 */
DEFPY_YANG(fwg_alert, fwg_alert_cmd,
	   "firewall laguard global alert <enable|disable>$state",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Alert generation\n" "Enable alerts\n" "Disable alerts\n")
{
	if (!strcmp(state, "enable")) {
		if (!laguard_dnode_exists(vty, LAG_XP_GLOBAL "/alert"))
			nb_cli_enqueue_change(vty, "./alert", NB_OP_CREATE,
					      NULL);
		return laguard_commit(vty, LAG_XP_GLOBAL);
	}
	nb_cli_enqueue_change(vty, "./alert", NB_OP_DESTROY, NULL);
	return laguard_commit(vty, LAG_XP_GLOBAL);
}

DEFPY_YANG(fwg_thr, fwg_thr_cmd,
	   "firewall laguard global alert-threshold (1-3600)$thr",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Alert suppression window\n" "Seconds\n")
{
	char buf[16];

	/* 阈值挂在 presence 容器下，未开启告警时先建立容器。 */
	if (!laguard_dnode_exists(vty, LAG_XP_GLOBAL "/alert"))
		nb_cli_enqueue_change(vty, "./alert", NB_OP_CREATE, NULL);
	snprintf(buf, sizeof(buf), "%u", thr);
	nb_cli_enqueue_change(vty, "./alert/threshold", NB_OP_MODIFY, buf);
	return laguard_commit(vty, LAG_XP_GLOBAL);
}

DEFPY_YANG(fwg_punt, fwg_punt_cmd,
	   "firewall laguard global punt <drop|socket>$mode",
	   FIREWALL_STR "Laguard\n" "Global parameters\n"
	   "Punt copy handling\n" "Drop copies\n"
	   "Send copies to socket (reserved)\n")
{
	if (!laguard_dnode_exists(vty, LAG_XP_GLOBAL "/punt"))
		nb_cli_enqueue_change(vty, "./punt", NB_OP_CREATE, NULL);
	nb_cli_enqueue_change(vty, "./punt/mode", NB_OP_MODIFY, mode);
	return laguard_commit(vty, LAG_XP_GLOBAL);
}

DEFPY_YANG(no_firewall_laguard_global, no_firewall_laguard_global_cmd,
	   "no firewall laguard global",
	   NO_STR FIREWALL_STR "Laguard\n" "Global parameters\n")
{
	nb_cli_enqueue_change(vty, LAG_XP_GLOBAL, NB_OP_DESTROY, NULL);
	return laguard_commit(vty, NULL);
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

			if (zebra_laguard_profile_malformed_get(name, mal, &en,
								&act))
				continue;
			vty_out(vty, "  %-16s %-8s %s\n",
				zebra_laguard_mal_name(mal), en ? "yes" : "no",
				en ? zebra_laguard_action_to_nb((uint16_t)act)
				   : "-");
		}
		scanguard_cli_show_profile(vty, name);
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
		vty_out(vty, "Description: %s\n", r.desc[0] ? r.desc : "-");
		vty_out(vty, "Interfaces (%u):\n", r.if_count);
		for (j = 0; j < r.if_count && j < 64; j++)
			vty_out(vty, "  %s\n", r.interfaces[j]);
		scanguard_cli_show_zone(vty, name);
		return CMD_SUCCESS;
	}

	zebra_laguard_zone_dump(rows, &n);
	vty_out(vty, "%-14s %-9s %-16s %-20s %s\n", "Zone", "Priority",
		"Profile", "Interfaces", "Description");
	for (i = 0; i < n; i++) {
		int j;

		vty_out(vty, "%-14s %-9u %-16s ", rows[i].name,
			rows[i].priority,
			rows[i].profile[0] ? rows[i].profile : "-");
		for (j = 0; j < rows[i].if_count && j < 64; j++)
			vty_out(vty, "%s ", rows[i].interfaces[j]);
		vty_out(vty, "   %s\n",
			rows[i].desc[0] ? rows[i].desc : "-");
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
      "show firewall laguard [status$status|statistics$stats|alert$alert|detail$detail]",
      SHOW_STR FIREWALL_STR "Laguard\n"
      "Status\n" "Statistics\n" "Recent alerts\n"
      "Per-detection detail (27 points)\n")
{
	struct zebra_laguard_global g;
	uint64_t ok, fail, seen, supp, drop, punt;

	zebra_laguard_global_get(&g);
	zebra_laguard_stats_get(&ok, &fail, &seen, &supp, &drop, &punt);

	if (alert) {
		struct zebra_laguard_alert_row rows[64];
		size_t n = 0, i;

		zebra_laguard_alert_drain(rows, &n);
		vty_out(vty, "%-10s %-10s %-16s %-18s %-10s %-22s %s\n",
			"Time", "Zone", "Category", "Detection", "Interface",
			"Source", "Destination");
		for (i = 0; i < n; i++) {
			char sbuf[INET6_ADDRSTRLEN] = "-";
			char dbuf[INET6_ADDRSTRLEN] = "-";

			/* af: 0=IPv4 1=IPv6（与插件 laguard_attack af 定义一致） */
			if (rows[i].af == 0) {
				inet_ntop(AF_INET, rows[i].src, sbuf,
					  sizeof(sbuf));
				inet_ntop(AF_INET, rows[i].dst, dbuf,
					  sizeof(dbuf));
			} else {
				inet_ntop(AF_INET6, rows[i].src, sbuf,
					  sizeof(sbuf));
				inet_ntop(AF_INET6, rows[i].dst, dbuf,
					  sizeof(dbuf));
			}
			vty_out(vty,
				"%-10.0f %-10s %-16s %-18s %-10s %-22s %s\n",
				rows[i].ts, rows[i].zone,
				zebra_laguard_attack_cat_name(rows[i].attack),
				zebra_laguard_attack_name(rows[i].attack),
				rows[i].ifname, sbuf, dbuf);
		}
		if (!n)
			vty_out(vty, "No alerts.\n");
		return CMD_SUCCESS;
	}

	if (stats) {
		int a, sync_rv;
		uint64_t tot_pkt = 0, tot_alert = 0;

		vty_out(vty, "Global counters:\n");
		vty_out(vty, "  Apply:   ok=%" PRIu64 "  fail=%" PRIu64 "\n",
			ok, fail);
		vty_out(vty, "  Alerts:  seen=%" PRIu64 " suppressed=%" PRIu64
			    " dropped=%" PRIu64 "\n",
			seen, supp, drop);
		vty_out(vty, "  Punt:    received=%" PRIu64 "\n", punt);

		/*
		 * 按需从 VPP 拉取命中计数（零常驻开销）。
		 * 失败时仍打印已有数据，并明确标注，避免误读为"全部为 0"。
		 */
		sync_rv = zebra_laguard_attack_stats_sync();
		if (sync_rv)
			vty_out(vty,
				"  Note: plugin statistics unavailable (%s);"
				" packet counters shown as last known values\n",
				strerror(-sync_rv));

		/* 先按 27 个检测点取数，再分别做类别汇总与明细。 */
		{
			struct zebra_laguard_attack_row all[ZEBRA_LAGUARD_ATTACK_MAX];
			uint64_t cat_pkt[ZLG_CAT_MAX] = {0};
			uint64_t cat_alert[ZLG_CAT_MAX] = {0};
			uint8_t cat_enabled[ZLG_CAT_MAX] = {0};

			memset(all, 0, sizeof(all));
			for (a = 0; a < ZEBRA_LAGUARD_ATTACK_MAX; a++) {
				int c;

				if (zebra_laguard_attack_stats_get((uint8_t)a,
								   &all[a]))
					continue;

				c = zebra_laguard_attack_cat_of_attack(a);
				if (c >= 0) {
					cat_pkt[c] += all[a].packets;
					cat_alert[c] += all[a].alerts;
					cat_enabled[c] |= all[a].enabled;
				}

				tot_pkt += all[a].packets;
				tot_alert += all[a].alerts;
			}

			if (!detail) {
				int c;

				vty_out(vty,
					"\nPer-category statistics (%d categories):\n",
					ZLG_CAT_MAX);
				vty_out(vty,
					"%-20s %-8s %-12s %s\n",
					"Category", "Enabled", "Packets",
					"Alerts");
				for (c = 0; c < ZLG_CAT_MAX; c++)
					vty_out(vty,
						"%-20s %-8s %-12" PRIu64
						" %" PRIu64 "\n",
						zebra_laguard_cat_name(c),
						cat_enabled[c] ? "yes" : "no",
						cat_pkt[c], cat_alert[c]);
			} else {
				vty_out(vty,
					"\nPer-detection statistics (%d points):\n",
					ZEBRA_LAGUARD_ATTACK_MAX);
				vty_out(vty,
					"%-20s %-16s %-8s %-12s %s\n",
					"Detection", "Category", "Enabled",
					"Packets", "Alerts");
				for (a = 0; a < ZEBRA_LAGUARD_ATTACK_MAX; a++) {
					const char *act = "-";

					if (all[a].enabled)
						act = zebra_laguard_action_mask_name(
							all[a].actions);
					(void)act;
					vty_out(vty,
						"%-20s %-16s %-8s %-12" PRIu64
						" %" PRIu64 "\n",
						zebra_laguard_attack_name(a),
						zebra_laguard_attack_cat_name(a),
						all[a].enabled ? "yes" : "no",
						all[a].packets, all[a].alerts);
				}
			}

			vty_out(vty,
				"\nTotals: packets=%" PRIu64 "  alerts=%" PRIu64
				"\n",
				tot_pkt, tot_alert);
		}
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
		/*
		 * 按"类别"写回，保证回放时 CLI 能识别：
		 * 一个类别展开成多个 HSL 组，取第一个已使能组的动作输出。
		 * 若同类内动作不一致（理论上不会发生，CLI 按类下发），
		 * 则逐个组写成各自的类别（退化为明细）。
		 */
		{
			int c;

			for (c = 0; c < ZLG_CAT_MAX; c++) {
				int groups[4];
				int n, k;
				uint8_t en = 0;
				uint32_t act = 0;

				n = zebra_laguard_cat_expand(
					(enum zebra_laguard_category)c, groups,
					4);
				for (k = 0; k < n; k++) {
					if (zebra_laguard_profile_malformed_get(
						    prows[i].name, groups[k],
						    &en, &act))
						continue;
					if (en)
						break;
				}
				if (k >= n || !en)
					continue;
				vty_out(vty, " malformed %s action %s\n",
					zebra_laguard_cat_name(
						(enum zebra_laguard_category)c),
					zebra_laguard_action_to_nb(
						(uint16_t)act));
				written = 1;
			}
		}
		written |= scanguard_cli_profile_config_write(vty,
							     prows[i].name);
		vty_out(vty, " exit\n");
		written = 1;
	}

	zebra_laguard_zone_dump(zrows, &zn);
	for (i = 0; i < zn; i++) {
		int j;

		vty_out(vty, "firewall zone %s\n", zrows[i].name);
		if (zrows[i].desc[0])
			vty_out(vty, " description %s\n", zrows[i].desc);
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

	/*
	 * 全局参数默认值已调整，且默认配置无需在 running-config 中回显；
	 * 按需求只保留 alert_enable 一条：默认关闭不输出，
	 * 显式打开后才回显，避免一屏无意义的默认命令行。
	 *
	 * 以下 global 行的回显代码按要求注释保留（不再输出）：
	 * vty_out(vty, "firewall laguard global hold-time %u\n", g.hold_ms);
	 * vty_out(vty, "firewall laguard global tombstone-time %u\n",
	 *         g.tombstone_ms);
	 * vty_out(vty, "firewall laguard global max-groups %u\n", g.max_groups);
	 * vty_out(vty, "firewall laguard global max-frag-per-group %u\n",
	 *         g.max_frag_per_group);
	 * vty_out(vty, "firewall laguard global mtu-limit %u\n", g.mtu_limit);
	 * vty_out(vty, "firewall laguard global alert-threshold %u\n",
	 *         g.alert_threshold);
	 * vty_out(vty, "firewall laguard global punt %s\n",
	 *         g.punt_mode ? "socket" : "drop");
	 */
	if (g.alert_enable != HSL_LAGUARD_DFLT_ALERT_ENABLE) {
		vty_out(vty, "firewall laguard global alert enable\n");
		written = 1;
	}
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
	install_element(LAGUARD_PROFILE_NODE, &no_laguard_profile_desc_cmd);
	install_element(LAGUARD_PROFILE_NODE, &laguard_malformed_set_cmd);
	install_element(LAGUARD_PROFILE_NODE, &no_laguard_malformed_cmd);
	install_default(LAGUARD_PROFILE_NODE);

	/* zone 视图 */
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_desc_cmd);
	install_element(LAGUARD_ZONE_NODE, &no_laguard_zone_desc_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_priority_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_add_if_cmd);
	install_element(LAGUARD_ZONE_NODE, &no_laguard_zone_add_if_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_remove_if_cmd);
	install_element(LAGUARD_ZONE_NODE, &laguard_zone_bind_profile_cmd);
	install_element(LAGUARD_ZONE_NODE, &no_laguard_zone_bind_profile_cmd);
	install_element(LAGUARD_ZONE_NODE,
			&laguard_zone_unbind_profile_alias_cmd);
	install_default(LAGUARD_ZONE_NODE);

	/* show */
	install_element(VIEW_NODE, &show_firewall_profile_cmd);
	install_element(VIEW_NODE, &show_firewall_zone_cmd);
	install_element(VIEW_NODE, &show_firewall_interface_cmd);
	install_element(VIEW_NODE, &show_firewall_laguard_cmd);
	/* VIEW_NODE 的命令对 ENABLE_NODE 自动可见，无需重复安装。 */
}
