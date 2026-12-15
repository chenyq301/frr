/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_punt_policy.c - punt_policy 业务层
 *
 * 职责：影子状态、幂等、参数校验、reconcile、告警队列、名称工具。
 * 不直接调用 vapi_*，只调用 vpp_sdk.c 中的薄封装
 * （vpp_sdk_punt_policy_api_*，每个调用点带中文五要素注释）。
 *
 * 对应 VPP 插件：src/plugins/punt-policy（punt_policy_plugin.so）。
 * 设计文档：~/opencode/lldp/punt-policy/02-vpp-sdk-punt_policy-API设计.md
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"

#include <vapi/punt_policy.api.vapi.h>

struct vpp_sdk_punt_policy_caps vpp_sdk_punt_policy_caps;
struct vpp_sdk_punt_policy_shadow vpp_sdk_punt_policy_shadow;

/* ---------------- 名称工具（纯逻辑） ---------------- */

static const char *const pp_reason_names[9] = {
	[0] = "bpdu",
	[1] = "lacp",
	[2] = "eapol",
	[3] = "lldp",
	[4] = "ptp",
	[5] = "arp",
	[6] = "other",
	[7] = "FWD_CPU",
	[8] = "IP_EXCEPTION",
};

const char *
vpp_sdk_punt_policy_reason_name(int reason)
{
	if (reason < 0 || reason >= VPP_SDK_PUNT_POLICY_REASON_MAX)
		return "unknown";
	if (reason >= VPP_SDK_PUNT_POLICY_REASON_CUSTOM_BASE)
		return "custom";
	if (reason >= 9)
		return "custom";
	return pp_reason_names[reason];
}

const char *
vpp_sdk_punt_policy_color_name(int color)
{
	switch (color) {
	case VPP_SDK_PUNT_POLICY_COLOR_NONE:
		return "none";
	case VPP_SDK_PUNT_POLICY_COLOR_GREEN:
		return "green";
	case VPP_SDK_PUNT_POLICY_COLOR_YELLOW:
		return "yellow";
	case VPP_SDK_PUNT_POLICY_COLOR_RED:
		return "red";
	default:
		return "unknown";
	}
}

const char *
vpp_sdk_punt_policy_alert_reason_name(int alert_reason)
{
	switch (alert_reason) {
	case VPP_SDK_PUNT_POLICY_ALERT_RATE_EXCEEDED:
		return "rate-exceeded";
	case VPP_SDK_PUNT_POLICY_ALERT_BURST_EXCEEDED:
		return "burst-exceeded";
	case VPP_SDK_PUNT_POLICY_ALERT_COLOR_RED:
		return "color-red";
	default:
		return "unknown";
	}
}

int
vpp_sdk_punt_policy_reason_from_name(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < 9; i++)
		if (!strcmp(name, pp_reason_names[i]))
			return i;
	return -1;
}

int
vpp_sdk_punt_policy_color_from_name(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < VPP_SDK_PUNT_POLICY_COLOR_MAX; i++)
		if (!strcmp(name, vpp_sdk_punt_policy_color_name(i)))
			return i;
	return -1;
}

/* ---------------- 默认策略表（SDK 单一来源） ---------------- */

static void
pp_reason_default_fill(uint16_t reason,
		       struct vpp_sdk_punt_policy_reason *r)
{
	/* 0..8 知名 reason 的默认表（7=FWD_CPU、8=IP_EXCEPTION）；9..64 预留、
	 * 65..320 自定义：全 0（不限速、不告警、color none、prio 7、over DROP）。 */
	static const struct {
		uint32_t pps;
		uint32_t burst;
		uint8_t color;
		uint8_t prio;
		uint8_t alert;
	} tbl[9] = {
		/* per-reason 初始值（合计 850 > global 500，单协议风暴不能
		 * 吃光总配额；burst 约为 pps 的 ~2 秒量级，吸收小突发）。 */
		[VPP_SDK_PUNT_POLICY_REASON_BPDU] = { 150, 32,
			VPP_SDK_PUNT_POLICY_COLOR_GREEN, 0, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_LACP] = { 150, 32,
			VPP_SDK_PUNT_POLICY_COLOR_GREEN, 0, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_EAPOL] = { 100, 16,
			VPP_SDK_PUNT_POLICY_COLOR_GREEN, 1, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_LLDP] = { 100, 16,
			VPP_SDK_PUNT_POLICY_COLOR_GREEN, 1, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_PTP] = { 50, 8,
			VPP_SDK_PUNT_POLICY_COLOR_YELLOW, 2, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_ARP] = { 200, 32,
			VPP_SDK_PUNT_POLICY_COLOR_YELLOW, 3, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_OTHER] = { 100, 16,
			VPP_SDK_PUNT_POLICY_COLOR_YELLOW, 4, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_FWD_CPU] = { 2000, 256,
			VPP_SDK_PUNT_POLICY_COLOR_YELLOW, 5, 1 },
		[VPP_SDK_PUNT_POLICY_REASON_IP_EXCEPTION] = { 2000, 256,
			VPP_SDK_PUNT_POLICY_COLOR_YELLOW, 5, 1 },
	};

	memset(r, 0, sizeof(*r));
	r->reason = reason;
	if (reason < 9) {
		r->pps = tbl[reason].pps;
		r->burst = tbl[reason].burst;
		r->color = tbl[reason].color;
		r->priority = tbl[reason].prio;
		r->over_limit = VPP_SDK_PUNT_POLICY_OVER_DROP;
		r->alert_enable = tbl[reason].alert;
		r->color_enable = 0;
		r->alert_pps = VPP_SDK_PUNT_POLICY_DEF_ALERT_PPS;
		r->drop_pps = 0;
	} else {
		r->pps = 0;
		r->burst = 0;
		r->color = VPP_SDK_PUNT_POLICY_COLOR_NONE;
		r->priority = VPP_SDK_PUNT_POLICY_PRIO_MAX;
		r->over_limit = VPP_SDK_PUNT_POLICY_OVER_DROP;
		r->alert_enable = 0;
		r->color_enable = 0;
		r->alert_pps = VPP_SDK_PUNT_POLICY_DEF_ALERT_PPS;
		r->drop_pps = 0;
	}
}

void
vpp_sdk_punt_policy_reason_default(uint16_t reason,
				   struct vpp_sdk_punt_policy_reason *out)
{
	if (!out)
		return;
	if (reason >= VPP_SDK_PUNT_POLICY_REASON_MAX) {
		memset(out, 0, sizeof(*out));
		return;
	}
	pp_reason_default_fill(reason, out);
}

/* ---------------- 影子初始化与能力检查 ---------------- */

static void
pp_shadow_init(void)
{
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;
	int i;

	if (sh->inited)
		return;
	memset(sh, 0, sizeof(*sh));
	sh->global.enabled = 1;
	sh->global.alert_enable = 1;
	sh->global.global_pps = VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS;
	sh->global.global_burst = VPP_SDK_PUNT_POLICY_DEF_GLOBAL_BURST;
	for (i = 0; i < VPP_SDK_PUNT_POLICY_REASON_MAX; i++)
		pp_reason_default_fill((uint16_t) i, &sh->reason[i]);
	sh->alert_head = sh->alert_tail = 0;
	sh->inited = true;
}

static int
pp_ok(void)
{
	pp_shadow_init();
	return vpp_sdk_punt_policy_caps.all_ok ? 0 : -ENOSYS;
}

bool
vpp_sdk_punt_policy_available(void)
{
	pp_shadow_init();
	return vpp_sdk_punt_policy_caps.all_ok;
}

/* ---------------- 参数校验 ---------------- */

static int
pp_reason_valid(uint16_t reason)
{
	return reason < VPP_SDK_PUNT_POLICY_REASON_MAX;
}

static int
pp_reason_cfg_valid(const struct vpp_sdk_punt_policy_reason *r)
{
	if (r->color >= VPP_SDK_PUNT_POLICY_COLOR_MAX)
		return -EINVAL;
	if (r->priority > VPP_SDK_PUNT_POLICY_PRIO_MAX)
		return -EINVAL;
	if (r->over_limit > VPP_SDK_PUNT_POLICY_OVER_FWD)
		return -EINVAL;
	if (r->pps > 0x7fffffffu)
		return -EINVAL;
	if (r->alert_enable > 1 || r->color_enable > 1)
		return -EINVAL;
	return 0;
}

/* ---------------- 全局配置 ---------------- */

int
vpp_sdk_punt_policy_global_set(const struct vpp_sdk_punt_policy_global *g)
{
	struct vpp_sdk_punt_policy_global cur;
	int rv;

	if (!g)
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;
	cur = *g;	/* 归一化 */
	cur.enabled = g->enabled ? 1 : 0;
	cur.alert_enable = g->alert_enable ? 1 : 0;
	if (cur.global_pps > 0 && cur.global_burst == 0)
		cur.global_burst = cur.global_pps;
	if (cur.global_pps > 0x7fffffffu)
		return -EINVAL;
	{
		struct vpp_sdk_punt_policy_global *sh =
			&vpp_sdk_punt_policy_shadow.global;
		if (sh->enabled == cur.enabled &&
		    sh->alert_enable == cur.alert_enable &&
		    sh->global_pps == cur.global_pps &&
		    sh->global_burst == cur.global_burst)
			return 0;
	}
	rv = vpp_sdk_punt_policy_api_global_set(&cur);
	if (rv == 0) {
		vpp_sdk_punt_policy_shadow.global = cur;
		vpp_sdk_clear_error();
	}
	return rv;
}

int
vpp_sdk_punt_policy_global_get(struct vpp_sdk_punt_policy_global *g)
{
	int rv;

	if (!g)
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;
	rv = vpp_sdk_punt_policy_api_global_get(g);
	if (rv == 0) {
		g->enabled = g->enabled ? 1 : 0;
		g->alert_enable = g->alert_enable ? 1 : 0;
		vpp_sdk_punt_policy_shadow.global = *g;
		vpp_sdk_clear_error();
	}
	return rv;
}

/* ---------------- 每 reason 策略 ---------------- */

int
vpp_sdk_punt_policy_reason_set(uint16_t reason,
			       const struct vpp_sdk_punt_policy_reason *cfg,
			       uint32_t mask)
{
	struct vpp_sdk_punt_policy_reason merged;
	uint32_t eff_mask;
	int rv;

	if (!cfg || !pp_reason_valid(reason))
		return -EINVAL;
	if (mask & ~VPP_SDK_PUNT_POLICY_F_ALL)
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;

	eff_mask = mask ? mask : VPP_SDK_PUNT_POLICY_F_ALL;
	merged = vpp_sdk_punt_policy_shadow.reason[reason];
	merged.reason = reason;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_PPS)
		merged.pps = cfg->pps;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_BURST)
		merged.burst = cfg->burst;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_COLOR)
		merged.color = cfg->color;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_PRIORITY)
		merged.priority = cfg->priority;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_OVER_LIMIT)
		merged.over_limit = cfg->over_limit;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_ALERT)
		merged.alert_enable = cfg->alert_enable ? 1 : 0;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_ALERT_PPS)
		merged.alert_pps = cfg->alert_pps;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_DROP_PPS)
		merged.drop_pps = cfg->drop_pps;
	if (eff_mask & VPP_SDK_PUNT_POLICY_F_COLOR_EN)
		merged.color_enable = cfg->color_enable ? 1 : 0;

	if (merged.pps > 0 && merged.burst == 0)
		merged.burst = merged.pps;
	if (merged.pps > 0x7fffffffu)
		return -EINVAL;
	rv = pp_reason_cfg_valid(&merged);
	if (rv)
		return rv;

	{
		struct vpp_sdk_punt_policy_reason *sh =
			&vpp_sdk_punt_policy_shadow.reason[reason];
		if (sh->pps == merged.pps && sh->burst == merged.burst &&
		    sh->color == merged.color &&
		    sh->priority == merged.priority &&
		    sh->over_limit == merged.over_limit &&
		    sh->alert_enable == merged.alert_enable &&
		    sh->alert_pps == merged.alert_pps &&
		    sh->drop_pps == merged.drop_pps &&
		    sh->color_enable == merged.color_enable)
			return 0;	/* 幂等：无差异不发 */
	}

	rv = vpp_sdk_punt_policy_api_reason_set(reason, eff_mask, &merged);
	if (rv == 0) {
		vpp_sdk_punt_policy_shadow.reason[reason] = merged;
		vpp_sdk_clear_error();
	}
	return rv;
}

int
vpp_sdk_punt_policy_reason_get(uint16_t reason,
			       struct vpp_sdk_punt_policy_reason *out)
{
	int rv;

	if (!out || !pp_reason_valid(reason))
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;
	rv = vpp_sdk_punt_policy_api_reason_get(reason, out);
	if (rv == 0) {
		out->reason = reason;
		vpp_sdk_punt_policy_shadow.reason[reason] = *out;
		vpp_sdk_clear_error();
	}
	return rv;
}

int
vpp_sdk_punt_policy_reason_reset(uint16_t reason)
{
	struct vpp_sdk_punt_policy_reason def;
	int rv;

	if (!pp_reason_valid(reason))
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;
	pp_reason_default_fill(reason, &def);
	return vpp_sdk_punt_policy_reason_set(reason, &def,
					      VPP_SDK_PUNT_POLICY_F_ALL);
}

int
vpp_sdk_punt_policy_defaults_apply(void)
{
	struct vpp_sdk_punt_policy_global g;
	int rv;

	rv = pp_ok();
	if (rv)
		return rv;
	memset(&g, 0, sizeof(g));
	g.enabled = 1;
	g.alert_enable = 1;
	g.global_pps = VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS;
	g.global_burst = VPP_SDK_PUNT_POLICY_DEF_GLOBAL_BURST;
	rv = vpp_sdk_punt_policy_api_global_set(&g);
	if (rv)
		return rv;
	vpp_sdk_punt_policy_shadow.global = g;
	/* 0..8 恢复默认（7=FWD_CPU、8=IP_EXCEPTION）；9..64 预留/65..320 自定义全部复位为全 0。 */
	{
		int i;
		for (i = 0; i < VPP_SDK_PUNT_POLICY_REASON_MAX; i++) {
			struct vpp_sdk_punt_policy_reason def;
			pp_reason_default_fill((uint16_t) i, &def);
			rv = vpp_sdk_punt_policy_reason_set(
				(uint16_t) i, &def,
				VPP_SDK_PUNT_POLICY_F_ALL);
			if (rv)
				return rv;
		}
	}
	vpp_sdk_clear_error();
	return 0;
}

/* ---------------- 统计 ---------------- */

int
vpp_sdk_punt_policy_stat_dump(uint16_t reason, uint32_t sw_if_index,
			      struct vpp_sdk_punt_policy_stat *out,
			      size_t max, size_t *n_out)
{
	int rv;

	if (n_out)
		*n_out = 0;
	if (!out && max > 0)
		return -EINVAL;
	if (reason != 0xffff && !pp_reason_valid(reason))
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;
	rv = vpp_sdk_punt_policy_api_stat_dump(reason, sw_if_index, out, max,
					       n_out);
	if (rv == 0)
		vpp_sdk_clear_error();
	return rv;
}

/* ---------------- 告警 ---------------- */

int
vpp_sdk_punt_policy_alert_register(vpp_sdk_punt_policy_alert_cb_t cb,
				   void *arg)
{
	int rv;

	rv = pp_ok();
	if (rv)
		return rv;
	vpp_sdk_punt_policy_shadow.alert_cb = cb;
	vpp_sdk_punt_policy_shadow.alert_arg = arg;
	if (cb) {
		rv = vpp_sdk_punt_policy_alert_subscribe(true);
		if (rv)
			return rv;
	}
	return 0;
}

int
vpp_sdk_punt_policy_alert_subscribe(bool enable)
{
	int rv;

	rv = pp_ok();
	if (rv)
		return rv;
	rv = vpp_sdk_punt_policy_api_want_alert(enable);
	if (rv == 0) {
		vpp_sdk_punt_policy_shadow.alert_wanted = enable;
		/* 注意：vapi 无公共 clear 接口（vapi_clear_event_cb 存在但
		 * 这里保守保留回调注册，仅停止 VPP 推送；重新订阅时 VPP
		 * 继续推送事件）。 */
		vpp_sdk_clear_error();
	}
	return rv;
}

int
vpp_sdk_punt_policy_alert_poll(struct vpp_sdk_punt_policy_alert *out,
			       size_t max, size_t *n_out, uint32_t timeout_ms)
{
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;
	size_t n = 0;
	int rv;

	if (n_out)
		*n_out = 0;
	if (!out && max > 0)
		return -EINVAL;
	rv = pp_ok();
	if (rv)
		return rv;

	/* timeout_ms>0：先做一次 dispatch 等待；注意单位秒（向上取整）。 */
	if (timeout_ms > 0)
		(void) vpp_sdk_punt_policy_api_dispatch(
			(timeout_ms + 999) / 1000);

	while (n < max && sh->alert_head != sh->alert_tail) {
		struct vpp_sdk_punt_policy_alert *e =
			&sh->alert_q[sh->alert_head];
		struct vpp_sdk_punt_policy_alert copy = *e;
		sh->alert_head =
			(sh->alert_head + 1) %
			VPP_SDK_PUNT_POLICY_ALERT_QUEUE;
		out[n++] = copy;
		if (sh->alert_cb)
			sh->alert_cb(&out[n - 1], sh->alert_arg);
	}
	if (n_out)
		*n_out = n;
	vpp_sdk_clear_error();
	return 0;
}

void
vpp_sdk_punt_policy_alert_stats(uint64_t *rx, uint64_t *dropped)
{
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;

	if (rx)
		*rx = sh->alert_rx;
	if (dropped)
		*dropped = sh->alert_dropped;
}

/* ---------------- reconcile ---------------- */

int
vpp_sdk_punt_policy_reconcile(void)
{
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;
	struct vpp_sdk_punt_policy_global g;
	int i, rv;

	rv = pp_ok();
	if (rv)
		return rv;

	/* 全局：读 VPP 当前值，与影子比较，有差异才重放。 */
	rv = vpp_sdk_punt_policy_api_global_get(&g);
	if (rv)
		return rv;
	if (g.enabled != sh->global.enabled ||
	    g.alert_enable != sh->global.alert_enable ||
	    g.global_pps != sh->global.global_pps ||
	    g.global_burst != sh->global.global_burst) {
		rv = vpp_sdk_punt_policy_api_global_set(&sh->global);
		if (rv)
			return rv;
	}

	/* 0..320 逐 reason 比较并重放有差异者。 */
	for (i = 0; i < VPP_SDK_PUNT_POLICY_REASON_MAX; i++) {
		struct vpp_sdk_punt_policy_reason cur;
		struct vpp_sdk_punt_policy_reason *want = &sh->reason[i];

		rv = vpp_sdk_punt_policy_api_reason_get((uint16_t) i, &cur);
		if (rv)
			return rv;
		if (cur.pps == want->pps && cur.burst == want->burst &&
		    cur.color == want->color &&
		    cur.priority == want->priority &&
		    cur.over_limit == want->over_limit &&
		    cur.alert_enable == want->alert_enable &&
		    cur.alert_pps == want->alert_pps &&
		    cur.drop_pps == want->drop_pps &&
		    cur.color_enable == want->color_enable)
			continue;
		rv = vpp_sdk_punt_policy_api_reason_set((uint16_t) i,
							VPP_SDK_PUNT_POLICY_F_ALL,
							want);
		if (rv)
			return rv;
	}
	vpp_sdk_clear_error();
	return 0;
}

/* ---------------- SDK 初始化默认策略下发 ---------------- */

/*
 * vpp_sdk_init() 连接成功、caps 探测通过后调用：vpp_sdk_init() 连接成功、caps 探测通过后调用：
 * 下发 SDK 默认策略（global 500/1000 + per-reason 初始值），用于协议风暴
 * 场景保护协议软件本身；随后下发的用户配置可覆盖（global_set/reason_set）。
 *
 * 幂等：若 VPP 当前值与影子默认一致则不发（避免重复消息）；
 * 若上层在 init 前已改过影子（global_set/reason_set），则按影子重放，
 * 不覆盖用户配置。
 * 返回 0 成功；<0 失败（不阻断 init，仅记录错误）。
 */
int
vpp_sdk_punt_policy_init_apply(void)
{
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;
	struct vpp_sdk_punt_policy_global gcur, *want;
	int i, rv;

	if (!vpp_sdk_punt_policy_caps.all_ok)
		return -ENOSYS;
	pp_shadow_init();
	want = &sh->global;

	/* 1) global：与 VPP 当前值比较，不同则按影子下发。 */
	rv = vpp_sdk_punt_policy_api_global_get(&gcur);
	if (rv == 0) {
		if (gcur.enabled != want->enabled ||
		    gcur.alert_enable != want->alert_enable ||
		    gcur.global_pps != want->global_pps ||
		    gcur.global_burst != want->global_burst) {
			rv = vpp_sdk_punt_policy_api_global_set(want);
			if (rv)
				return rv;
		}
	} else {
		return rv;
	}

	/* 2) per-reason 0..8：VPP 默认表（旧值/0）与 SDK 默认不同则下发。 */
	for (i = 0; i < 9; i++) {
		struct vpp_sdk_punt_policy_reason cur, *w = &sh->reason[i];

		rv = vpp_sdk_punt_policy_api_reason_get((uint16_t) i, &cur);
		if (rv)
			return rv;
		if (cur.pps == w->pps && cur.burst == w->burst &&
		    cur.color == w->color &&
		    cur.priority == w->priority &&
		    cur.over_limit == w->over_limit &&
		    cur.alert_enable == w->alert_enable &&
		    cur.alert_pps == w->alert_pps &&
		    cur.drop_pps == w->drop_pps &&
		    cur.color_enable == w->color_enable)
			continue;
		rv = vpp_sdk_punt_policy_api_reason_set((uint16_t) i,
							VPP_SDK_PUNT_POLICY_F_ALL,
							w);
		if (rv)
			return rv;
	}
	vpp_sdk_clear_error();
	return 0;
}

/* ---------------- 能力探测 / 清理 / 事件 ---------------- */

void
vpp_sdk_punt_policy_caps_probe(vapi_ctx_t ctx)
{
	struct vpp_sdk_punt_policy_caps *c = &vpp_sdk_punt_policy_caps;

	memset(c, 0, sizeof(*c));
	c->global_set = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_global_set);
	c->global_get = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_global_get);
	c->reason_set = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_reason_set);
	c->reason_get = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_reason_get);
	c->stat_dump = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_stat_dump);
	c->want_alert = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_want_alert);
	c->alert_event = vapi_is_msg_available(
		ctx, vapi_msg_id_punt_policy_alert);
	c->all_ok = c->global_set && c->global_get && c->reason_set &&
		c->reason_get && c->stat_dump && c->want_alert &&
		c->alert_event;
	if (c->all_ok)
		vapi_set_event_cb(ctx, vapi_msg_id_punt_policy_alert,
				  vpp_sdk_punt_policy_alert_event_cb, NULL);
	vpp_sdk_log("punt_policy caps: %s", c->all_ok ? "ok" : "unavailable");
}

void
vpp_sdk_punt_policy_fini(void)
{
	vpp_sdk_punt_policy_caps.all_ok = false;
	vpp_sdk_punt_policy_shadow.alert_wanted = false;
}

/* 事件回调：只拷贝入队，不调用任何受 vpp_sdk_lock 保护的 API。
 * vapi dispatch 已做 swap_to_host，这里不得再 ntohs/htobe。 */
vapi_error_e
vpp_sdk_punt_policy_alert_event_cb(vapi_ctx_t ctx, void *arg, void *msg)
{
	vapi_payload_punt_policy_alert *p = msg;
	struct vpp_sdk_punt_policy_shadow *sh = &vpp_sdk_punt_policy_shadow;

	(void) ctx;
	(void) arg;
	if (!p)
		return VAPI_OK;
	sh->alert_rx++;
	if (((sh->alert_tail + 1) % VPP_SDK_PUNT_POLICY_ALERT_QUEUE) ==
	    sh->alert_head) {
		sh->alert_dropped++;
		return VAPI_OK;
	}
	{
		struct vpp_sdk_punt_policy_alert *e =
			&sh->alert_q[sh->alert_tail];
		sh->alert_tail = (sh->alert_tail + 1) %
			VPP_SDK_PUNT_POLICY_ALERT_QUEUE;
		memset(e, 0, sizeof(*e));
		e->reason = p->reason;
		e->alert_reason = p->alert_reason;
		e->color = p->color;
		e->priority = p->priority;
		memcpy(e->reason_name, p->reason_name,
		       sizeof(e->reason_name));
		e->reason_name[sizeof(e->reason_name) - 1] = '\0';
		e->sw_if_index = p->sw_if_index;
		e->cfg_pps = p->cfg_pps;
		e->observed_pps = p->observed_pps;
		e->dropped = p->dropped;
		e->duration_ms = p->duration_ms;
		e->ts_ms = p->ts_ms;
	}
	return VAPI_OK;
}
