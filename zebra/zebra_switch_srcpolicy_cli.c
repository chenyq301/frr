// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_srcpolicy_cli.c - src-policy 模块 FRR CLI
 *
 * 命令（依据 opencode/vpp-sdk/srcpolicy/14-src-policy-CLI设计.md v2.0）：
 *   firewall blacklist A.B.C.D [expire-time (1-1000)] [reason WORD]
 *   firewall whitelist A.B.C.D [expire-time (1-1000)] [reason WORD]
 *   no firewall blacklist A.B.C.D | all
 *   no firewall whitelist A.B.C.D | all
 *   clear firewall blacklist auto confirm
 *   clear firewall blacklist manual confirm
 *   show firewall blacklist [A.B.C.D]
 *   show firewall whitelist [A.B.C.D]
 *
 * 说明：
 *   - 保护前缀（protect）命令已按设计移除；
 *   - 黑名单总开关命令（firewall blacklist enable / no ... enable）
 *     按计划留在 P-2 开发，本文件暂不安装该命令（见 P-2 TODO）；
 *   - CLI 只调用 zebra 数据层（zebra_srcpolicy_*）；zebra 数据层调 HAL；
 *     CLI 不直接访问 HSL/HSAI/VPP。
 */
#include <zebra.h>

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "command.h"
#include "log.h"
#include "vty.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_srcpolicy.h"
#include "zebra/zebra_switch_srcpolicy_cli_clippy.c"

/* ---------------- 公共辅助 ---------------- */

/*
 * 校验可选 reason：未提供合法；提供时必须是 1..63 个允许字符。
 * 返回 CMD_SUCCESS 或 CMD_WARNING（已输出提示）。
 */
static int sp_cli_check_reason(struct vty *vty, const char *reason)
{
	if (zebra_srcpolicy_reason_check(reason) != 0) {
		vty_out(vty,
			"%% reason must be 1-63 characters: letters, digits, _ - . / :\n");
		return CMD_WARNING;
	}
	return CMD_SUCCESS;
}

/* 把负 errno 转为 CLI 提示并返回 CMD_WARNING。 */
static int sp_cli_error(struct vty *vty, int rv, const char *kind,
			const char *addr)
{
	int e = rv < 0 ? -rv : rv;
	const char *listname = kind ? kind : "entry";

	switch (e) {
	case EEXIST:
		if (addr && kind && !strcmp(kind, "blacklist"))
			vty_out(vty,
				"%% %s is in whitelist, remove it first\n",
				addr);
		else if (addr && kind && !strcmp(kind, "whitelist"))
			vty_out(vty,
				"%% %s is in blacklist, remove it first\n",
				addr);
		else
			vty_out(vty,
				"%% %s conflicts with existing entry, remove it first\n",
				addr ? addr : listname);
		break;
	case ENOENT:
		if (addr)
			vty_out(vty, "%% %s not in %s\n", addr, listname);
		else
			vty_out(vty, "%% entry not in %s\n", listname);
		break;
	case ENOSPC:
		vty_out(vty, "%% %s table full\n", listname);
		break;
	case ENODEV:
		vty_out(vty, "%% VPP not connected, config pending\n");
		break;
	case ETIMEDOUT:
		vty_out(vty,
			"%% VPP did not respond; result unknown; run 'show firewall ...'\n");
		break;
	case EOPNOTSUPP:
		vty_out(vty,
			"%% feature not supported by VPP: src-policy\n");
		break;
	case EINVAL:
		vty_out(vty, "%% invalid argument\n");
		break;
	default:
		vty_out(vty, "%% src-policy operation failed: %s\n",
			strerror(e));
		break;
	}
	return CMD_WARNING;
}

/* ---------------- 写命令 ---------------- */

DEFPY(firewall_blacklist_add, firewall_blacklist_add_cmd,
      "firewall blacklist A.B.C.D$addr [expire-time (1-1000)$expire] [reason WORD$reason]",
      "Firewall configuration\n"
      "Blacklist\n"
      "IPv4 host address\n"
      "Expire time\n"
      "Minutes (1-1000)\n"
      "Reason\n"
      "Reason text\n")
{
	uint32_t expire_min = expire_str ? (uint32_t)expire : 0;
	int rv;

	if (sp_cli_check_reason(vty, reason) != CMD_SUCCESS)
		return CMD_WARNING;

	rv = zebra_srcpolicy_blacklist_add(addr_str, expire_min, reason);
	if (rv)
		return sp_cli_error(vty, rv, "blacklist", addr_str);
	return CMD_SUCCESS;
}

DEFPY(firewall_whitelist_add, firewall_whitelist_add_cmd,
      "firewall whitelist A.B.C.D$addr [expire-time (1-1000)$expire] [reason WORD$reason]",
      "Firewall configuration\n"
      "Whitelist\n"
      "IPv4 host address\n"
      "Expire time\n"
      "Minutes (1-1000)\n"
      "Reason\n"
      "Reason text\n")
{
	uint32_t expire_min = expire_str ? (uint32_t)expire : 0;
	int rv;

	if (sp_cli_check_reason(vty, reason) != CMD_SUCCESS)
		return CMD_WARNING;

	rv = zebra_srcpolicy_whitelist_add(addr_str, expire_min, reason);
	if (rv)
		return sp_cli_error(vty, rv, "whitelist", addr_str);
	return CMD_SUCCESS;
}

DEFPY(no_firewall_blacklist_host, no_firewall_blacklist_host_cmd,
      "no firewall blacklist A.B.C.D$addr",
      NO_STR
      "Firewall configuration\n"
      "Blacklist\n"
      "IPv4 host address\n")
{
	int rv = zebra_srcpolicy_blacklist_del(addr_str);

	if (rv)
		return sp_cli_error(vty, rv, "blacklist", addr_str);
	return CMD_SUCCESS;
}

DEFPY(no_firewall_blacklist_all, no_firewall_blacklist_all_cmd,
      "no firewall blacklist all",
      NO_STR
      "Firewall configuration\n"
      "Blacklist\n"
      "All entries\n")
{
	int rv = zebra_srcpolicy_blacklist_clear_all();

	if (rv)
		return sp_cli_error(vty, rv, "blacklist", NULL);
	return CMD_SUCCESS;
}

DEFPY(no_firewall_whitelist_host, no_firewall_whitelist_host_cmd,
      "no firewall whitelist A.B.C.D$addr",
      NO_STR
      "Firewall configuration\n"
      "Whitelist\n"
      "IPv4 host address\n")
{
	int rv = zebra_srcpolicy_whitelist_del(addr_str);

	if (rv)
		return sp_cli_error(vty, rv, "whitelist", addr_str);
	return CMD_SUCCESS;
}

DEFPY(no_firewall_whitelist_all, no_firewall_whitelist_all_cmd,
      "no firewall whitelist all",
      NO_STR
      "Firewall configuration\n"
      "Whitelist\n"
      "All entries\n")
{
	int rv = zebra_srcpolicy_whitelist_clear();

	if (rv)
		return sp_cli_error(vty, rv, "whitelist", NULL);
	return CMD_SUCCESS;
}

DEFPY(clear_firewall_blacklist_auto, clear_firewall_blacklist_auto_cmd,
      "clear firewall blacklist auto confirm",
      CLEAR_STR
      "Firewall configuration\n"
      "Blacklist\n"
      "Automatic entries\n"
      "Confirm operation\n")
{
	int rv = zebra_srcpolicy_blacklist_clear_auto();

	if (rv)
		return sp_cli_error(vty, rv, "blacklist", NULL);
	return CMD_SUCCESS;
}

DEFPY(clear_firewall_blacklist_manual, clear_firewall_blacklist_manual_cmd,
      "clear firewall blacklist manual confirm",
      CLEAR_STR
      "Firewall configuration\n"
      "Blacklist\n"
      "Manual entries\n"
      "Confirm operation\n")
{
	int rv = zebra_srcpolicy_blacklist_clear_manual();

	if (rv)
		return sp_cli_error(vty, rv, "blacklist", NULL);
	return CMD_SUCCESS;
}

/* ---------------- show 命令 ---------------- */

struct sp_show_ctx {
	struct vty *vty;
	unsigned int count;
};

static void sp_show_black_cb(const struct zebra_srcpolicy_blacklist_row *r,
			     void *arg)
{
	struct sp_show_ctx *ctx = arg;
	char rem[32];

	zebra_srcpolicy_remaining_str(r->permanent, r->remaining_s, rem,
				      sizeof(rem));
	vty_out(ctx->vty,
		"%-16s %-7s %-10s %-10s %-9s %-5" PRIu64 " %s\n", r->addr,
		zebra_srcpolicy_origin_str(r->origin),
		zebra_srcpolicy_attack_str(r->attack), rem,
		r->permanent ? "yes" : "no", r->hits,
		zebra_srcpolicy_reason_display(r->reason));
	ctx->count++;
}

static void sp_show_white_cb(const struct zebra_srcpolicy_whitelist_row *r,
			     void *arg)
{
	struct sp_show_ctx *ctx = arg;
	char rem[32];
	char addr[64];

	if (r->prefix_len == 32)
		snprintf(addr, sizeof(addr), "%s", r->addr);
	else
		snprintf(addr, sizeof(addr), "%s/%u", r->addr, r->prefix_len);
	zebra_srcpolicy_remaining_str(r->permanent, r->remaining_s, rem,
				      sizeof(rem));
	vty_out(ctx->vty, "%-16s %-10s %-10s %-5" PRIu64 " %s\n", addr,
		r->permanent ? "yes" : "no", rem, r->hits,
		zebra_srcpolicy_reason_display(r->reason));
	ctx->count++;
}

DEFPY(show_firewall_blacklist, show_firewall_blacklist_cmd,
      "show firewall blacklist [A.B.C.D$addr]",
      SHOW_STR
      "Firewall configuration\n"
      "Blacklist\n"
      "IPv4 host address\n")
{
	struct sp_show_ctx ctx = {.vty = vty, .count = 0};
	int rv;

	(void)addr; /* 使用 addr_str 传给数据层过滤 */
	vty_out(vty, "%-16s %-7s %-10s %-10s %-9s %-5s %s\n", "Address",
		"Origin", "Attack", "Remaining", "Permanent", "Hits",
		"Reason");
	rv = zebra_srcpolicy_blacklist_walk(sp_show_black_cb, &ctx,
					    addr_str);
	if (rv)
		return sp_cli_error(vty, rv, "blacklist", NULL);
	vty_out(vty, "Total: %u blacklist entries\n", ctx.count);
	return CMD_SUCCESS;
}

DEFPY(show_firewall_whitelist, show_firewall_whitelist_cmd,
      "show firewall whitelist [A.B.C.D$addr]",
      SHOW_STR
      "Firewall configuration\n"
      "Whitelist\n"
      "IPv4 host address\n")
{
	struct sp_show_ctx ctx = {.vty = vty, .count = 0};
	int rv;

	(void)addr;
	vty_out(vty, "%-16s %-10s %-10s %-5s %s\n", "Address", "Permanent",
		"Remaining", "Hits", "Reason");
	rv = zebra_srcpolicy_whitelist_walk(sp_show_white_cb, &ctx,
					    addr_str);
	if (rv)
		return sp_cli_error(vty, rv, "whitelist", NULL);
	vty_out(vty, "Total: %u whitelist entries\n", ctx.count);
	return CMD_SUCCESS;
}

/* ---------------- running-config 输出 ---------------- */

struct sp_cfg_ctx {
	struct vty *vty;
	unsigned int count;
};

static void sp_cfg_black_cb(const struct zebra_srcpolicy_blacklist_row *r,
			    void *arg)
{
	struct sp_cfg_ctx *ctx = arg;
	const char *reason = zebra_srcpolicy_reason_display(r->reason);

	if (strcmp(reason, "-") != 0)
		vty_out(ctx->vty, "firewall blacklist %s reason %s\n",
			r->addr, reason);
	else
		vty_out(ctx->vty, "firewall blacklist %s\n", r->addr);
	ctx->count++;
}

static void sp_cfg_white_cb(const struct zebra_srcpolicy_whitelist_row *r,
			    void *arg)
{
	struct sp_cfg_ctx *ctx = arg;
	const char *reason = zebra_srcpolicy_reason_display(r->reason);
	char addr[64];

	if (r->prefix_len == 32)
		snprintf(addr, sizeof(addr), "%s", r->addr);
	else
		snprintf(addr, sizeof(addr), "%s/%u", r->addr, r->prefix_len);

	if (strcmp(reason, "-") != 0)
		vty_out(ctx->vty, "firewall whitelist %s reason %s\n", addr,
			reason);
	else
		vty_out(ctx->vty, "firewall whitelist %s\n", addr);
	ctx->count++;
}

int srcpolicy_cli_config_write(struct vty *vty)
{
	struct sp_cfg_ctx ctx = {.vty = vty, .count = 0};
	int rv;

	/*
	 * 黑名单总开关（firewall blacklist enable）按计划留在 P-2，
	 * 本版本不输出该行。
	 */
	rv = zebra_srcpolicy_blacklist_perm_walk(sp_cfg_black_cb, &ctx);
	if (rv)
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
			      "config write blacklist perm walk rc=%d", rv);
	rv = zebra_srcpolicy_whitelist_perm_walk(sp_cfg_white_cb, &ctx);
	if (rv)
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
			      "config write whitelist perm walk rc=%d", rv);
	return (int)ctx.count;
}

/* ---------------- 注册 ---------------- */

void srcpolicy_cli_init(void)
{
	/* CONFIG_NODE：名单配置/删除/清空 */
	install_element(CONFIG_NODE, &firewall_blacklist_add_cmd);
	install_element(CONFIG_NODE, &firewall_whitelist_add_cmd);
	install_element(CONFIG_NODE, &no_firewall_blacklist_host_cmd);
	install_element(CONFIG_NODE, &no_firewall_blacklist_all_cmd);
	install_element(CONFIG_NODE, &no_firewall_whitelist_host_cmd);
	install_element(CONFIG_NODE, &no_firewall_whitelist_all_cmd);

	/* VIEW_NODE：show（ENABLE 自动可见） */
	install_element(VIEW_NODE, &show_firewall_blacklist_cmd);
	install_element(VIEW_NODE, &show_firewall_whitelist_cmd);

	/* ENABLE_NODE：按来源清除黑名单（扩展命令） */
	install_element(ENABLE_NODE, &clear_firewall_blacklist_auto_cmd);
	install_element(ENABLE_NODE, &clear_firewall_blacklist_manual_cmd);
}
