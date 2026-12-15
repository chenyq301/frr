// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_scanguard_cli.c - scanguard 模块 FRR CLI
 *
 * 命令（依据 opencode/scanguard/08-CLI设计说明.md v3.5）：
 *   -- 共用 laguard 的 firewall profile/zone 容器 --
 *   (config-profile)# ip-sweep enable|disable
 *   (config-profile)# ip-sweep max-rate (1-10000)
 *   (config-profile)# ip-sweep blacklist-expire-time (1-1000)
 *   (config-profile)# ip-sweep action (alert|drop|block)
 *   (config-profile)# no ip-sweep action (alert|drop|block)
 *   (config-profile)# no ip-sweep enable
 *   (config-profile)# no ip-sweep
 *   (config-profile)# port-scan ...（同上）
 *   (config)# firewall block urpf-strict enable|disable
 *   (config-zone)# remove interface IFNAME / unbind profile（laguard_cli.c 中的共用别名）
 *   show firewall profile/zone（在 laguard 详情中追加 scanguard 信息）
 *   show firewall status [IFNAME [ip-sweep|port-scan]]
 *   show firewall statistics [IFNAME [ip-sweep|port-scan]]
 *   show firewall verdict [A.B.C.D]
 *   show firewall block
 *   show firewall audit [last <1-1000>]
 *   show firewall running-config
 *   show firewall sync status（隐藏命令，开发者调试）
 *
 * 说明：
 *   - CLI 只调用 zebra 数据层（zebra_scanguard_* / zebra_switch_srcpolicy_*）；
 *   - profile/zone 的进入/创建/删除/成员/绑定由 laguard CLI 的候选配置命令
 *     统一管理，本文件把 scanguard 子命令安装到共用节点；
 *   - show firewall sync status 使用 DEFPY_HIDDEN，不出现在帮助/命令列表。
 */
#include <zebra.h>

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "command.h"
#include "log.h"
#include "northbound_cli.h"
#include "vty.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_laguard.h"
#include "zebra/zebra_switch_scanguard.h"
#include "zebra/zebra_switch_scanguard_cli_clippy.c"
#include "zebra/zebra_switch_srcpolicy.h"

/* ---------------- 公共辅助 ---------------- */

/* 从当前 profile 视图的 XPath 中解析 profile 名（与 laguard 共用 XPath 格式）。 */
static const char *sc_ctx_profile(struct vty *vty)
{
	static char name[64];
	const char *cur, *p, *end;

	if (!vty || vty->xpath_index == 0)
		return NULL;
	cur = VTY_CURR_XPATH;
	p = strstr(cur, "/profile[name='");
	if (!p)
		return NULL;
	p += strlen("/profile[name='");
	end = strchr(p, '\'');
	if (!end || end <= p)
		return NULL;
	snprintf(name, sizeof(name), "%.*s", (int)(end - p), p);
	return name;
}

static uint8_t sc_action_from_name(const char *name)
{
	if (!name)
		return 0;
	if (strcmp(name, "alert") == 0)
		return ZEBRA_SCANGUARD_ACT_ALERT;
	if (strcmp(name, "drop") == 0)
		return ZEBRA_SCANGUARD_ACT_DROP;
	if (strcmp(name, "block") == 0)
		return ZEBRA_SCANGUARD_ACT_BLOCK;
	return 0;
}

static const char *sc_errno_reason(int rv)
{
	int e = rv < 0 ? -rv : rv;

	switch (e) {
	case ENODEV:
		return "VPP not connected or interface not found";
	case ETIMEDOUT:
		return "VPP did not respond";
	case EOPNOTSUPP:
		return "feature not supported by VPP";
	case EPERM:
		return "feature not permitted";
	case ENOSPC:
		return "capacity full";
	case EINVAL:
		return "invalid argument";
	case EREMOTEIO:
		return "partial failure";
	default:
		return "pending";
	}
}

/* 把负 errno 转为 CLI 提示并返回 CMD_WARNING。 */
static int sc_cli_error(struct vty *vty, int rv, const char *what)
{
	int e = rv < 0 ? -rv : rv;
	const char *obj = (what && what[0]) ? what : "object";

	if (rv == 0)
		return CMD_SUCCESS;
	switch (e) {
	case EINVAL:
		vty_out(vty, "%% invalid argument or out of range\n");
		break;
	case EBUSY:
		vty_out(vty, "%% %s is bound to a zone; unbind first\n", obj);
		break;
	case ENOENT:
		vty_out(vty, "%% %s not found\n", obj);
		break;
	case EEXIST:
		vty_out(vty, "%% %s already exists or conflicts\n", obj);
		break;
	case ENOSPC:
		vty_out(vty, "%% %s capacity full\n", obj);
		break;
	case ENODEV:
		vty_out(vty,
			"%% VPP not connected or interface not found, config pending\n");
		break;
	case ETIMEDOUT:
		vty_out(vty,
			"%% VPP did not respond; result unknown; retry or check logs\n");
		break;
	case EOPNOTSUPP:
		vty_out(vty,
			"%% feature not supported by VPP: scanguard\n");
		break;
	case EPERM:
		vty_out(vty, "%% feature not permitted\n");
		break;
	case EREMOTEIO:
		vty_out(vty,
			"%% partial failure: some interfaces pending; run 'show firewall zone'\n");
		break;
	default:
		vty_out(vty, "%% scanguard operation failed: %s\n",
			strerror(e));
		break;
	}
	return CMD_WARNING;
}

static void sc_fmt_time_ms(uint64_t ms, char *buf, size_t len)
{
	time_t t;
	struct tm tm;

	if (!buf || !len)
		return;
	if (!ms) {
		snprintf(buf, len, "-");
		return;
	}
	/* 插件审计/裁决时间戳为 VPP 启动后的单调毫秒（非 Unix epoch），
	 * 小于 2001 年量级时按相对时间显示，避免输出 1970 年。 */
	if (ms < 1000000000000ULL) {
		snprintf(buf, len, "+%llu.%03llus",
			 (unsigned long long)(ms / 1000),
			 (unsigned long long)(ms % 1000));
		return;
	}
	t = (time_t)(ms / 1000);
	if (!localtime_r(&t, &tm)) {
		snprintf(buf, len, "-");
		return;
	}
	if (!strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm))
		snprintf(buf, len, "-");
}

/* ---------------- profile 视图：ip-sweep / port-scan ---------------- */

DEFPY(sc_ip_sweep_enable, sc_ip_sweep_enable_cmd,
      "ip-sweep <enable|disable>$state",
      "IP sweep detection\n" "Enable detection\n" "Disable detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_enable(
		profile, ZEBRA_SCANGUARD_IP_SWEEP,
		strcmp(state, "enable") == 0);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_ip_sweep_max_rate, sc_ip_sweep_max_rate_cmd,
      "ip-sweep max-rate (1-10000)$rate",
      "IP sweep detection\n" "Rate threshold\n"
      "Different destination IPv4 count per second (1-10000)\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_set_max_rate(
		profile, ZEBRA_SCANGUARD_IP_SWEEP, (uint32_t)rate);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_ip_sweep_block_time, sc_ip_sweep_block_time_cmd,
      "ip-sweep blacklist-expire-time (1-1000)$minutes",
      "IP sweep detection\n" "Automatic blacklist expire time\n"
      "Minutes (1-1000)\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_set_block_time(
		profile, ZEBRA_SCANGUARD_IP_SWEEP, (uint32_t)minutes);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_ip_sweep_action_add, sc_ip_sweep_action_add_cmd,
      "ip-sweep action <alert|drop|block>$action",
      "IP sweep detection\n" "Action on hit\n"
      "Generate alert\n" "Drop matching packet\n"
      "Add source to automatic blacklist\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_action_add(
		profile, ZEBRA_SCANGUARD_IP_SWEEP,
		sc_action_from_name(action));
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_ip_sweep_action, sc_no_ip_sweep_action_cmd,
      "no ip-sweep action <alert|drop|block>$action",
      NO_STR "IP sweep detection\n" "Action on hit\n"
      "Alert action\n" "Drop action\n" "Block action\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_action_del(
		profile, ZEBRA_SCANGUARD_IP_SWEEP,
		sc_action_from_name(action));
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_ip_sweep_enable, sc_no_ip_sweep_enable_cmd,
      "no ip-sweep enable",
      NO_STR "IP sweep detection\n" "Disable detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_enable(profile,
					   ZEBRA_SCANGUARD_IP_SWEEP, false);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_ip_sweep, sc_no_ip_sweep_cmd,
      "no ip-sweep",
      NO_STR "IP sweep detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_clear(profile,
					  ZEBRA_SCANGUARD_IP_SWEEP);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_port_scan_enable, sc_port_scan_enable_cmd,
      "port-scan <enable|disable>$state",
      "Port scan detection\n" "Enable detection\n" "Disable detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_enable(
		profile, ZEBRA_SCANGUARD_PORT_SCAN,
		strcmp(state, "enable") == 0);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_port_scan_max_rate, sc_port_scan_max_rate_cmd,
      "port-scan max-rate (1-10000)$rate",
      "Port scan detection\n" "Rate threshold\n"
      "Different destination port count per second (1-10000)\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_set_max_rate(
		profile, ZEBRA_SCANGUARD_PORT_SCAN, (uint32_t)rate);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_port_scan_block_time, sc_port_scan_block_time_cmd,
      "port-scan blacklist-expire-time (1-1000)$minutes",
      "Port scan detection\n" "Automatic blacklist expire time\n"
      "Minutes (1-1000)\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_set_block_time(
		profile, ZEBRA_SCANGUARD_PORT_SCAN, (uint32_t)minutes);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_port_scan_action_add, sc_port_scan_action_add_cmd,
      "port-scan action <alert|drop|block>$action",
      "Port scan detection\n" "Action on hit\n"
      "Generate alert\n" "Drop matching packet\n"
      "Add source to automatic blacklist\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_action_add(
		profile, ZEBRA_SCANGUARD_PORT_SCAN,
		sc_action_from_name(action));
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_port_scan_action, sc_no_port_scan_action_cmd,
      "no port-scan action <alert|drop|block>$action",
      NO_STR "Port scan detection\n" "Action on hit\n"
      "Alert action\n" "Drop action\n" "Block action\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_action_del(
		profile, ZEBRA_SCANGUARD_PORT_SCAN,
		sc_action_from_name(action));
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_port_scan_enable, sc_no_port_scan_enable_cmd,
      "no port-scan enable",
      NO_STR "Port scan detection\n" "Disable detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_enable(profile,
					   ZEBRA_SCANGUARD_PORT_SCAN, false);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

DEFPY(sc_no_port_scan, sc_no_port_scan_cmd,
      "no port-scan",
      NO_STR "Port scan detection\n")
{
	const char *profile = sc_ctx_profile(vty);
	int rv;

	if (!profile)
		return CMD_WARNING;
	rv = zebra_scanguard_attack_clear(profile,
					  ZEBRA_SCANGUARD_PORT_SCAN);
	return rv ? sc_cli_error(vty, rv, profile) : CMD_SUCCESS;
}

/* ---------------- 全局：firewall block urpf-strict ---------------- */

DEFPY(sc_block_urpf_strict, sc_block_urpf_strict_cmd,
      "firewall block urpf-strict <enable|disable>$state",
      FIREWALL_STR "BLOCK policy\n" "uRPF strict gate\n"
      "Enable uRPF strict requirement\n"
      "Disable uRPF strict requirement\n")
{
	int rv = zebra_scanguard_block_urpf_strict_set(
		strcmp(state, "enable") == 0);

	return rv ? sc_cli_error(vty, rv, "block urpf-strict") : CMD_SUCCESS;
}

/* ---------------- show profile / zone 追加信息 ---------------- */

void scanguard_cli_show_profile(struct vty *vty, const char *profile)
{
	int a;

	if (!vty || !profile)
		return;
	for (a = 0; a < ZEBRA_SCANGUARD_ATTACK_MAX; a++) {
		struct zebra_scanguard_attack_cfg cfg;
		char acts[64];

		if (zebra_scanguard_attack_get(profile, a, &cfg) != 0)
			continue;
		zebra_scanguard_action_mask_str(cfg.actions, acts,
						sizeof(acts));
		vty_out(vty,
			"  %-10s %-7s max-rate %-5u blacklist-expire-time %umin  actions: %s\n",
			zebra_scanguard_attack_name(a),
			cfg.enabled ? "enable" : "disable", cfg.max_rate,
			cfg.block_time_min, acts);
	}
}

void scanguard_cli_show_zone(struct vty *vty, const char *zone)
{
	struct zebra_scanguard_zone_row zrow;
	int rc, i;

	if (!vty || !zone)
		return;
	rc = zebra_scanguard_zone_get(zone, &zrow);
	if (rc)
		return;
	vty_out(vty, "Scanguard interface state:\n");
	vty_out(vty, "  %-12s %-10s %-20s %s\n", "interface", "state",
		"realized-at", "pending-reason");
	for (i = 0; i < zrow.if_count && i < 64; i++) {
		struct zebra_scanguard_if_state st;
		char tbuf[32];
		const char *state = "unconfigured";
		const char *reason = "-";

		if (zebra_scanguard_if_state_get(zrow.interfaces[i], &st) !=
		    0) {
			vty_out(vty, "  %-12s %-10s %-20s %s\n",
				zrow.interfaces[i], "unknown", "-",
				"state unavailable");
			continue;
		}
		if (st.pending) {
			state = "pending";
			reason = sc_errno_reason(st.last_errno);
		} else if (st.realized) {
			state = "realized";
		}
		sc_fmt_time_ms(st.realized_ms, tbuf, sizeof(tbuf));
		vty_out(vty, "  %-12s %-10s %-20s %s\n",
			zrow.interfaces[i], state, tbuf, reason);
	}
}

/* ---------------- show firewall status ---------------- */

struct sc_show_status_ctx {
	struct vty *vty;
	unsigned int count;
};

static void sc_show_status_cb(const struct zebra_scanguard_status_row *r,
			      void *arg)
{
	struct sc_show_status_ctx *ctx = arg;
	char acts[64], eff[64], tbuf[32];

	zebra_scanguard_action_mask_str(r->actions, acts, sizeof(acts));
	zebra_scanguard_action_mask_str(r->effective_actions, eff,
					sizeof(eff));
	sc_fmt_time_ms(r->last_trigger_ms, tbuf, sizeof(tbuf));
	vty_out(ctx->vty, "interface %s  attack %s\n", r->ifname,
		zebra_scanguard_attack_name(r->attack));
	vty_out(ctx->vty, "  enabled             %s\n",
		r->enabled ? "yes" : "no");
	vty_out(ctx->vty,
		"  max-rate            %u/s (fixed %ums window)\n",
		r->max_rate, ZEBRA_SCANGUARD_WINDOW_MS_FIXED);
	vty_out(ctx->vty, "  configured actions  %s\n", acts);
	vty_out(ctx->vty, "  effective actions   %s\n", eff);
	vty_out(ctx->vty, "  block-suspended     %s\n",
		r->block_suspended ? "yes" : "no");
	vty_out(ctx->vty, "  suspend-reason      %s\n",
		zebra_scanguard_suspend_reason_str(r->suspend_reason));
	vty_out(ctx->vty, "  last-trigger        %s\n", tbuf);
	ctx->count++;
}

DEFPY(show_firewall_status, show_firewall_status_cmd,
      "show firewall status [IFNAME$ifname] [ip-sweep$ip|port-scan$port]",
      SHOW_STR FIREWALL_STR "Scanguard attack status\n"
      "Interface name\n" "IP sweep detection\n" "Port scan detection\n")
{
	struct sc_show_status_ctx ctx = {.vty = vty, .count = 0};
	int attack = -1;
	int rv;

	if (ip)
		attack = ZEBRA_SCANGUARD_IP_SWEEP;
	else if (port)
		attack = ZEBRA_SCANGUARD_PORT_SCAN;
	rv = zebra_scanguard_status_walk(sc_show_status_cb, &ctx, ifname,
					 attack);
	if (rv)
		return sc_cli_error(vty, rv, "status");
	if (!ctx.count)
		vty_out(vty, "No scanguard attack configuration.\n");
	return CMD_SUCCESS;
}

/* ---------------- show firewall statistics ---------------- */

struct sc_show_stats_ctx {
	struct vty *vty;
	unsigned int count;
};

static void sc_show_stats_cb(const struct zebra_scanguard_stats_row *r,
			     void *arg)
{
	struct sc_show_stats_ctx *ctx = arg;

	vty_out(ctx->vty, "interface %s  attack %s\n", r->ifname,
		zebra_scanguard_attack_name(r->attack));
	vty_out(ctx->vty, "  triggered              %" PRIu64 "\n",
		r->triggered);
	vty_out(ctx->vty, "  matched                %" PRIu64 "\n",
		r->matched);
	vty_out(ctx->vty, "  dropped                %" PRIu64 "\n",
		r->dropped);
	vty_out(ctx->vty, "  alerted                %" PRIu64 "\n",
		r->alerted);
	vty_out(ctx->vty, "  block-requested        %" PRIu64 "\n",
		r->block_requested);
	vty_out(ctx->vty, "  block-denied           %" PRIu64 "\n",
		r->block_denied);
	vty_out(ctx->vty, "  verdict-drop-rejected  %" PRIu64 "\n",
		r->verdict_drop_rejected);
	vty_out(ctx->vty, "  skipped-allow          %" PRIu64 "\n",
		r->skipped_allow);
	vty_out(ctx->vty, "  skipped-detected       %" PRIu64 "\n",
		r->skipped_detected);
	ctx->count++;
}

DEFPY(show_firewall_statistics, show_firewall_statistics_cmd,
      "show firewall statistics [IFNAME$ifname] [ip-sweep$ip|port-scan$port]",
      SHOW_STR FIREWALL_STR "Scanguard statistics\n"
      "Interface name\n" "IP sweep detection\n" "Port scan detection\n")
{
	struct sc_show_stats_ctx ctx = {.vty = vty, .count = 0};
	int attack = -1;
	int rv;

	if (ip)
		attack = ZEBRA_SCANGUARD_IP_SWEEP;
	else if (port)
		attack = ZEBRA_SCANGUARD_PORT_SCAN;
	rv = zebra_scanguard_stats_walk(sc_show_stats_cb, &ctx, ifname,
					attack);
	if (rv)
		return sc_cli_error(vty, rv, "statistics");
	if (!ctx.count)
		vty_out(vty, "No scanguard statistics available.\n");
	return CMD_SUCCESS;
}

/* ---------------- show firewall verdict ---------------- */

struct sc_show_verdict_ctx {
	struct vty *vty;
	unsigned int count;
};

static void sc_show_verdict_cb(const struct zebra_scanguard_verdict_row *r,
			       void *arg)
{
	struct sc_show_verdict_ctx *ctx = arg;
	char tbuf[32];

	sc_fmt_time_ms(r->since_ms, tbuf, sizeof(tbuf));
	vty_out(ctx->vty, "%-16s %-10s %-8s %-19s %-6" PRIu64 " %s\n",
		r->src, zebra_scanguard_attack_name(r->attack), r->action,
		tbuf, r->hits, r->reason);
	ctx->count++;
}

DEFPY(show_firewall_verdict, show_firewall_verdict_cmd,
      "show firewall verdict [A.B.C.D$addr]",
      SHOW_STR FIREWALL_STR "Persistent drop verdict\n"
      "Source IPv4 host address\n")
{
	struct zebra_scanguard_verdict_usage usage;
	struct sc_show_verdict_ctx ctx = {.vty = vty, .count = 0};
	int rv;

	memset(&usage, 0, sizeof(usage));
	rv = zebra_scanguard_verdict_usage_get(&usage);
	if (rv)
		return sc_cli_error(vty, rv, "verdict");
	if (usage.full) {
		vty_out(vty,
			"verdict usage   drop %u / %u   state FULL (recover at <= %u)\n",
			usage.live, usage.cap, usage.recover_at);
	} else {
		vty_out(vty,
			"verdict usage   drop %u / %u   state normal (full alarm at %u, recover at <= %u)\n",
			usage.live, usage.cap, usage.cap, usage.recover_at);
	}
	vty_out(vty, "%-16s %-10s %-8s %-19s %-6s %s\n", "Source",
		"Attack", "Action", "Since", "Hits", "Reason");
	rv = zebra_scanguard_verdict_walk(sc_show_verdict_cb, &ctx, addr_str);
	if (rv)
		return sc_cli_error(vty, rv, "verdict");
	vty_out(vty, "Total: %u verdict\n", ctx.count);
	if (usage.full)
		vty_out(vty,
			"Note: new drop verdicts are not persisted while FULL\n");
	return CMD_SUCCESS;
}

/* ---------------- show firewall block ---------------- */

DEFPY(show_firewall_block, show_firewall_block_cmd,
      "show firewall block",
      SHOW_STR FIREWALL_STR "BLOCK policy status\n")
{
	struct zebra_scanguard_block_row b;
	int rv;

	memset(&b, 0, sizeof(b));
	rv = zebra_scanguard_block_get(&b);
	if (rv)
		return sc_cli_error(vty, rv, "block policy");
	vty_out(vty, "block permission  %s (fixed)\n",
		b.auto_block ? "enabled" : "disabled");
	vty_out(vty, "gate              %s\n",
		b.urpf_strict ? "urpf-strict" : "none");
	vty_out(vty, "alert-rate        %u/s (fixed, non-configurable)\n",
		ZEBRA_SCANGUARD_ALERT_RATE_FIXED);
	vty_out(vty,
		"verdict-drop-cap  %u (fixed, non-configurable)\n",
		ZEBRA_SCANGUARD_VERDICT_CAP);
	return CMD_SUCCESS;
}

/* ---------------- show firewall audit ---------------- */

struct sc_audit_collect_ctx {
	struct zebra_scanguard_audit_row *rows;
	size_t cap;
	size_t n;
};

static void sc_audit_collect_cb(const struct zebra_scanguard_audit_row *r,
				void *arg)
{
	struct sc_audit_collect_ctx *ctx = arg;

	if (ctx->n >= ctx->cap)
		return;
	ctx->rows[ctx->n++] = *r;
}

static const char *sc_audit_reason_display(const char *reason)
{
	if (!reason || !reason[0] || strncmp(reason, "hsl_sg_", 7) == 0)
		return "-";
	return reason;
}

DEFPY(show_firewall_audit, show_firewall_audit_cmd,
      "show firewall audit [last (1-1000)$last]",
      SHOW_STR FIREWALL_STR "Scanguard operation audit\n"
      "Show last entries\n" "Entry count (1-1000)\n")
{
	struct sc_audit_collect_ctx ctx;
	size_t start, i;
	int rv;

	ctx.rows = calloc(ZEBRA_SCANGUARD_AUDIT_MAX, sizeof(*ctx.rows));
	if (!ctx.rows)
		return CMD_WARNING;
	ctx.cap = ZEBRA_SCANGUARD_AUDIT_MAX;
	ctx.n = 0;
	rv = zebra_scanguard_audit_walk(sc_audit_collect_cb, &ctx);
	if (rv) {
		free(ctx.rows);
		return sc_cli_error(vty, rv, "audit");
	}
	start = 0;
	if (last > 0 && (size_t)last < ctx.n)
		start = ctx.n - (size_t)last;
	for (i = start; i < ctx.n; i++) {
		char tbuf[32];
		char desc[128];

		sc_fmt_time_ms(ctx.rows[i].ts_ms, tbuf, sizeof(tbuf));
		switch (ctx.rows[i].op) {
		case 1:
			snprintf(desc, sizeof(desc), "attack-set %s %s",
				 ctx.rows[i].ifname[0] ? ctx.rows[i].ifname :
							 "-",
				 ctx.rows[i].attack >= 0
					 ? zebra_scanguard_attack_name(
						   ctx.rows[i].attack)
					 : "-");
			break;
		case 2:
			snprintf(desc, sizeof(desc), "if-clear %s",
				 ctx.rows[i].ifname[0] ? ctx.rows[i].ifname :
							 "-");
			break;
		case 3:
			snprintf(desc, sizeof(desc), "global-set");
			break;
		default:
			snprintf(desc, sizeof(desc), "event-%d",
				 ctx.rows[i].op);
			break;
		}
		vty_out(vty, "%s  admin  %-40s reason=%s\n", tbuf, desc,
			sc_audit_reason_display(ctx.rows[i].reason));
	}
	free(ctx.rows);
	return CMD_SUCCESS;
}

/* ---------------- show firewall running-config ---------------- */

DEFPY(show_firewall_running_config, show_firewall_running_config_cmd,
      "show firewall running-config",
      SHOW_STR FIREWALL_STR "Firewall running configuration\n")
{
	int w = 0;

	w += laguard_cli_config_write(vty);
	w += scanguard_cli_config_write(vty);
	w += srcpolicy_cli_config_write(vty);
	if (!w)
		vty_out(vty, "No firewall configuration.\n");
	return CMD_SUCCESS;
}

/* ---------------- 隐藏调试命令：show firewall sync status ---------------- */

/*
 * 隐藏调试命令：zebra 侧用 DEFPY_NOSH 避免生成到 vtysh 命令图，
 * 在 scanguard_cli_init 中再置 CMD_ATTR_HIDDEN（zebra 本地不显示）；
 * vtysh 侧由 vtysh.c 手工安装 DEFUNSH_HIDDEN（不出现在 ? 帮助/补全）。
 */
DEFPY_ATTR(show_firewall_sync_status, show_firewall_sync_status_cmd,
	   "show firewall sync status",
	   SHOW_STR FIREWALL_STR "Sync/worker status (developer debug)\n"
	   "Synchronization status\n",
	   CMD_ATTR_HIDDEN | CMD_ATTR_NOSH)
{
	struct zebra_scanguard_sync_status st;
	int rv;

	memset(&st, 0, sizeof(st));
	rv = zebra_scanguard_sync_status_get(&st);
	if (rv)
		return sc_cli_error(vty, rv, "sync status");
	vty_out(vty, "sgcore worker_sync  %s  stalled %s\n",
		st.proc_stalled ? "stalled" : "running",
		st.proc_stalled ? "yes" : "no");
	vty_out(vty, "  heartbeat-age     %" PRIu64 " ms\n",
		st.last_tick_age_ms);
	vty_out(vty, "  urpf-ok-age       %" PRIu64 " ms\n",
		st.urpf_ok_age_ms);
	vty_out(vty, "  sync-dropped      %" PRIu64 "\n", st.req_dropped);
	vty_out(vty, "  urpf-denied       %" PRIu64 "\n", st.urpf_denied);
	vty_out(vty, "  gate-denied       %" PRIu64 "\n", st.gate_denied);
	vty_out(vty, "  policy-skip       %" PRIu64 "\n", st.policy_skip);
	vty_out(vty, "  table-full        %" PRIu64 "\n", st.table_full);
	vty_out(vty, "  block-denied      %" PRIu64 "\n", st.block_denied);
	vty_out(vty, "  verdict-drop-rejected %" PRIu64 "\n",
		st.verdict_drop_rejected);
	vty_out(vty, "  pending           %s\n",
		st.pending ? "yes" : "no");
	return CMD_SUCCESS;
}

/* ---------------- running-config 写回 ---------------- */

int scanguard_cli_profile_config_write(struct vty *vty, const char *profile)
{
	int a, written = 0;

	if (!vty || !profile)
		return 0;
	for (a = 0; a < ZEBRA_SCANGUARD_ATTACK_MAX; a++) {
		struct zebra_scanguard_attack_cfg cfg;
		const char *aname = zebra_scanguard_attack_name(a);

		if (zebra_scanguard_attack_get(profile, a, &cfg) != 0)
			continue;
		if (!cfg.enabled && cfg.actions == 0 &&
		    cfg.max_rate == ZEBRA_SCANGUARD_MAX_RATE_DEFAULT &&
		    cfg.block_time_min ==
			    ZEBRA_SCANGUARD_BLOCK_TIME_DEFAULT)
			continue;
		if (cfg.enabled) {
			vty_out(vty, " %s enable\n", aname);
			written = 1;
		}
		if (cfg.max_rate != ZEBRA_SCANGUARD_MAX_RATE_DEFAULT) {
			vty_out(vty, " %s max-rate %u\n", aname,
				cfg.max_rate);
			written = 1;
		}
		if (cfg.block_time_min != ZEBRA_SCANGUARD_BLOCK_TIME_DEFAULT) {
			vty_out(vty, " %s blacklist-expire-time %u\n", aname,
				cfg.block_time_min);
			written = 1;
		}
		if (cfg.actions & ZEBRA_SCANGUARD_ACT_ALERT) {
			vty_out(vty, " %s action alert\n", aname);
			written = 1;
		}
		if (cfg.actions & ZEBRA_SCANGUARD_ACT_DROP) {
			vty_out(vty, " %s action drop\n", aname);
			written = 1;
		}
		if (cfg.actions & ZEBRA_SCANGUARD_ACT_BLOCK) {
			vty_out(vty, " %s action block\n", aname);
			written = 1;
		}
	}
	return written;
}

int scanguard_cli_config_write(struct vty *vty)
{
	struct zebra_scanguard_block_row b;
	int written = 0;

	if (!vty)
		return 0;
	memset(&b, 0, sizeof(b));
	if (zebra_scanguard_block_get(&b) == 0 && b.urpf_strict) {
		vty_out(vty, "firewall block urpf-strict enable\n");
		written = 1;
	}
	return written;
}

/* ---------------- 初始化注册 ---------------- */

void scanguard_cli_init(void)
{
	/* 共用 profile 视图（节点由 laguard_cli_init 安装）。 */
	install_element(LAGUARD_PROFILE_NODE, &sc_ip_sweep_enable_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_ip_sweep_max_rate_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_ip_sweep_block_time_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_ip_sweep_action_add_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_ip_sweep_action_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_ip_sweep_enable_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_ip_sweep_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_port_scan_enable_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_port_scan_max_rate_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_port_scan_block_time_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_port_scan_action_add_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_port_scan_action_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_port_scan_enable_cmd);
	install_element(LAGUARD_PROFILE_NODE, &sc_no_port_scan_cmd);

	/* 全局 BLOCK uRPF strict 选择。 */
	install_element(CONFIG_NODE, &sc_block_urpf_strict_cmd);

	/* show */
	install_element(VIEW_NODE, &show_firewall_status_cmd);
	install_element(VIEW_NODE, &show_firewall_statistics_cmd);
	install_element(VIEW_NODE, &show_firewall_verdict_cmd);
	install_element(VIEW_NODE, &show_firewall_block_cmd);
	install_element(VIEW_NODE, &show_firewall_audit_cmd);
	install_element(VIEW_NODE, &show_firewall_running_config_cmd);
	/* 隐藏调试命令：DEFPY_ATTR(HIDDEN|NOSH) 不进 xref，zebra 本地隐藏。 */
	install_element(VIEW_NODE, &show_firewall_sync_status_cmd);
}
