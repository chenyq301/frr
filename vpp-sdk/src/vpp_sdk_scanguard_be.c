/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_scanguard_be.c - scanguard vapi 后端（v3.5，对接 scanguard.api v3.4）。
 *
 * 职责：实现 vpp_sdk_scanguard_ops（见 vpp_sdk_scanguard_internal.h），把业务层的
 *       中性结构转换为 scanguard 消息，并把应答回填。业务规则不在本文件。
 *
 * 约定：
 *   - 调用方（业务层）已持有 vpp_sdk_lock()；事件回调在 vapi 分发中触发，同样持锁；
 *   - 插件返回的 retval 为 errno 形式（插件侧 -EINVAL、-EPERM 等），原样透传；
 *   - 插件缺失（消息不可用）返回 -ENOTSUP，业务层映射为 -ENOSYS；
 *   - 能力位由插件 caps 的 features 字段给出（SG_FEAT_*）。
 *
 * 设计依据：scanguard/02-VPP-SDK接口设计.md（v3.5）§6、§8。
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vapi/scanguard.api.vapi.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_srcpolicy.h"
#include "vpp_sdk_scanguard_internal.h"

DEFINE_VAPI_MSG_IDS_SCANGUARD_API_JSON;

#define SG_REASON_LEN 64

/* ------------------------------------------------------------------ */
/* 内部工具                                                            */
/* ------------------------------------------------------------------ */

static void
sg_copy_reason(uint8_t dst[SG_REASON_LEN], const char *reason)
{
	memset(dst, 0, SG_REASON_LEN);
	strncpy((char *)dst, reason, SG_REASON_LEN - 1);
}

/* 按 SDK 端口表（名称或 VPP 名）查找 sw_if_index（只读，调用方持锁）。 */
static struct vpp_port *
sg_find_port(const char *ifname)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

/* 单次应答的上下文：第一个成员必须是 vpp_call_ctx（供 vpp_sdk_wait 使用）。 */
struct sg_caps_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_caps *out;
	uint32_t *feat;
};

struct sg_stats_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_stats *out;
};

/* 流式 dump：行写入 rows，超过 cap 记 overflow（返回 -ENOSPC）。 */
struct sg_rows_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_row *rows;
	size_t cap;
	size_t n;
	bool overflow;
};

/*
 * 只返回 retval 的应答（autoreply）回调。每种 reply 类型各一份，
 * 因为 vapi 回调的参数类型随消息变化。
 */
#define SG_RV_CALLBACK(fn, reply_t)                                           \
	static vapi_error_e fn(struct vapi_ctx_s *ctx, void *cb_ctx,          \
			       vapi_error_e rv, bool is_last, reply_t *r)     \
	{                                                                     \
		struct vpp_call_ctx *c = cb_ctx;                              \
		(void)ctx;                                                    \
		(void)is_last;                                                \
		if (rv != VAPI_OK)                                            \
			c->retval = VPP_SDK_ERR;                              \
		else if (r)                                                   \
			c->retval = r->retval;                                \
		c->done = true;                                               \
		return VAPI_OK;                                               \
	}

SG_RV_CALLBACK(sg_cb_global_set, vapi_payload_scanguard_global_set_reply)
SG_RV_CALLBACK(sg_cb_attack_set, vapi_payload_scanguard_attack_set_reply)
SG_RV_CALLBACK(sg_cb_if_clear, vapi_payload_scanguard_if_clear_reply)
SG_RV_CALLBACK(sg_cb_want_alerts, vapi_payload_scanguard_want_alerts_reply)

/* ------------------------------------------------------------------ */
/* 应答回调（非 autoreply）                                            */
/* ------------------------------------------------------------------ */

/*
 * caps_get 应答。
 *   功能：读取插件版本、检测类掩码、worker 数、sgcore 可用性、告警限速；
 *   方向：VPP -> client（单次应答）；
 *   注意：retval 非 0 时不回填 out。
 */
static vapi_error_e
sg_cb_caps_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
	       vapi_payload_scanguard_caps_get_reply *r)
{
	struct sg_caps_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->version = r->version;
			c->out->attack_mask = r->attack_mask;
			c->out->workers = r->workers;
			c->out->sgcore_available = r->sgcore_available;
			c->out->alert_rate_per_s = r->alert_rate_per_s;
			c->out->max_ifs = r->max_ifs;
			c->out->alert_ring = r->alert_ring;
			c->out->audit_retain = r->audit_retain;
			*c->feat = r->features;	/* SG_FEAT_*（插件能力位） */
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

/*
 * stats_get 应答。
 *   功能：读取某接口某检测类的计数（快照）；
 *   注意：插件无 dist_dropped 字段（P 项），本 SDK 结构也不包含该字段。
 */
static vapi_error_e
sg_cb_stats_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		vapi_payload_scanguard_stats_get_reply *r)
{
	struct sg_stats_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->triggered = r->triggered;
			c->out->matched = r->matched;
			c->out->dropped = r->dropped;
			c->out->copied = r->copied;
			c->out->alerted = r->alerted;
			c->out->alert_dropped = r->alert_dropped;
			c->out->block_requested = r->block_requested;
			c->out->block_denied = r->block_denied;
			c->out->table_full = r->table_full;
			c->out->skipped_allow = r->skipped_allow;
			c->out->skipped_detected = r->skipped_detected;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

/*
 * attack_dump 应答（多条）。
 *   功能：列出 sw_if_index 上的攻击配置与状态（~0 为全部接口）；
 *   注意：is_last 为真时结束；插件未分页（P-2），由业务层分页。
 */
static vapi_error_e
sg_cb_attack_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		  vapi_payload_scanguard_attack_details *d)
{
	struct sg_rows_call *c = cb_ctx;
	struct vpp_sdk_scanguard_row *row;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (is_last) {
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d)
		return VAPI_OK;
	if (c->n >= c->cap) {
		c->overflow = true;
		return VAPI_OK;
	}
	row = &c->rows[c->n++];
	row->sw_if_index = d->sw_if_index;
	row->attack = d->attack;
	row->cfg.enabled = d->enabled;
	row->cfg.actions = d->actions;
	row->cfg.max_rate = d->max_rate;
	row->cfg.window_ms = d->window_ms;
	row->cfg.block_time_min = d->block_time_min;
	row->status.effective_actions = d->effective_actions;
	row->status.block_suspended = d->block_suspended;
	row->status.suspend_reason = d->block_suspend_reason;
	row->status.degraded_since_ms = d->degraded_since_ms;
	row->status.last_trigger_ms = d->last_trigger_ms;
	return VAPI_OK;
}

/* ------------------------------------------------------------------ */
/* 后端函数（vpp_sdk_scanguard_ops）                                    */
/* ------------------------------------------------------------------ */

static bool
sg_be_connected(void)
{
	return vpp_sdk_is_ready();
}

static int
sg_be_resolve_if(const char *ifname, uint32_t *sw_if_index)
{
	struct vpp_port *p;

	p = sg_find_port(ifname);
	if (!p)
		return -ENODEV;
	*sw_if_index = p->sw_if_index;
	return 0;
}

static int
sg_be_ifname_of(uint32_t sw_if_index, char *buf, size_t len)
{
	struct vpp_port *p = vpp_sdk_port_find_by_index_locked(sw_if_index);

	if (!buf || !len)
		return -EINVAL;
	buf[0] = '\0';
	if (!p)
		return -ENODEV;
	snprintf(buf, len, "%s", p->name);
	return 0;
}

/*
 * caps_get。
 *   功能：读取插件能力（握手与版本协商）；
 *   方向：client -> VPP 请求，VPP -> client 单次应答；
 *   注意：消息不可用（插件未加载）返回 -ENOTSUP，不发送请求。
 */
static int
sg_be_caps_get(struct vpp_sdk_scanguard_caps *out, uint32_t *feat)
{
	struct sg_caps_call c;
	vapi_msg_scanguard_caps_get *msg;
	vapi_error_e rv;

	if (!vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_scanguard_caps_get))
		return -ENOTSUP;
	memset(&c, 0, sizeof(c));
	c.out = out;
	c.feat = feat;
	msg = vapi_alloc_scanguard_caps_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_scanguard_caps_get(vpp_sdk.ctx, msg, sg_cb_caps_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/* global_get 应答：读取告警限速的插件当前值。 */
struct sg_global_get_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_global *out;
};

static vapi_error_e
sg_cb_global_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		 vapi_payload_scanguard_global_get_reply *r)
{
	struct sg_global_get_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0)
			c->out->alert_rate_per_s = r->alert_rate_per_s;
	}
	c->call.done = true;
	return VAPI_OK;
}

/*
 * global_get（P-1）。
 *   功能：读取告警限速当前值；
 *   方向：client -> VPP 请求，VPP -> client 单次应答；
 *   注意：业务层只在 feat 含 SG_FEAT_GLOBAL_GET 时调用。
 */
static int
sg_be_global_get(struct vpp_sdk_scanguard_global *out)
{
	struct sg_global_get_call c;
	vapi_msg_scanguard_global_get *msg;
	vapi_error_e rv;

	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_scanguard_global_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_scanguard_global_get(vpp_sdk.ctx, msg, sg_cb_global_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * global_set（autoreply）。
 *   功能：设置告警限速（每秒告警数，全局）；
 *   请求字段：alert_rate_per_s、reason（NUL 结尾，最多 63 字节）；
 *   应答：retval；
 *   注意：retval 为插件返回的 errno（如 -EINVAL）。
 */
static int
sg_be_global_set(uint32_t alert_rate_per_s, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_global_set *msg;
	vapi_error_e rv;

	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_global_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.alert_rate_per_s = alert_rate_per_s;
	sg_copy_reason(msg->payload.reason, reason);
	rv = vapi_scanguard_global_set(vpp_sdk.ctx, msg, sg_cb_global_set, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * attack_set（autoreply）。
 *   功能：整组替换某接口某检测类的配置；
 *   请求字段：sw_if_index、attack、enabled、actions、max_rate、window_ms、
 *             block_time_min、reason；
 *   应答：retval；
 *   注意：幂等。插件终判 V-1..V-5（EINVAL、EPERM）。
 */
static int
sg_be_attack_set(uint32_t sw_if_index, int attack, const struct vpp_sdk_scanguard_attack_cfg *cfg,
		 const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_attack_set *msg;
	vapi_error_e rv;

	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_attack_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	msg->payload.enabled = cfg->enabled;
	msg->payload.actions = cfg->actions;
	msg->payload.max_rate = cfg->max_rate;
	msg->payload.window_ms = cfg->window_ms;
	msg->payload.block_time_min = cfg->block_time_min;
	sg_copy_reason(msg->payload.reason, reason);
	rv = vapi_scanguard_attack_set(vpp_sdk.ctx, msg, sg_cb_attack_set, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * if_clear（autoreply）。
 *   功能：清除接口两类攻击配置（zone 解绑）；
 *   请求字段：sw_if_index、reason；应答：retval。
 */
static int
sg_be_if_clear(uint32_t sw_if_index, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_if_clear *msg;
	vapi_error_e rv;

	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_if_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	sg_copy_reason(msg->payload.reason, reason);
	rv = vapi_scanguard_if_clear(vpp_sdk.ctx, msg, sg_cb_if_clear, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * attack_page（P-2，多条应答）。
 *   功能：读取 sw_if_index 上 [start, start+max) 的攻击行（~0 为全部接口，序号为已配置行的顺序）；
 *   请求字段：sw_if_index、start、max；
 *   应答：每行一条 attack_details，控制消息结束；行数少于 max 表示已到末尾。
 */
static int
sg_be_attack_page(uint32_t sw_if_index, uint32_t start, uint32_t max,
		  struct vpp_sdk_scanguard_row *rows, size_t *n)
{
	struct sg_rows_call c;
	vapi_msg_scanguard_attack_dump *msg;
	vapi_error_e rv;
	int ret;

	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = max;
	msg = vapi_alloc_scanguard_attack_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.start = start;
	msg->payload.max = max;
	rv = vapi_scanguard_attack_dump(vpp_sdk.ctx, msg, sg_cb_attack_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

/*
 * attack_rows（全量）：按页循环调用 attack_page，直到末页。
 *   rows 容量为 cap；超出返回 -ENOSPC。
 */
static int
sg_be_attack_rows(uint32_t sw_if_index, struct vpp_sdk_scanguard_row *rows, size_t cap, size_t *n)
{
	const uint32_t page = 256;
	size_t total = 0, got = 0;
	uint32_t start = 0;
	int rv;

	*n = 0;
	for (;;) {
		size_t room = cap - total;
		uint32_t want = room < page ? (uint32_t)room : page;

		if (want == 0)
			return -ENOSPC;
		rv = sg_be_attack_page(sw_if_index, start, want, rows + total, &got);
		if (rv)
			return rv;
		total += got;
		start += (uint32_t)got;
		if (got < want)
			break;
	}
	*n = total;
	return 0;
}

/* 审计行（应答）：ts、操作、接口、检测类、原因；接口名由端口表解析。 */
struct sg_audit_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_audit *rows;
	size_t cap;
	size_t n;
	bool overflow;
};

static void
sg_fill_audit(struct vpp_sdk_scanguard_audit *a, uint64_t ts_ms, uint8_t op, uint32_t sw_if_index,
	      uint8_t attack, const uint8_t *reason)
{
	memset(a, 0, sizeof(*a));
	a->op = (enum vpp_sdk_scanguard_audit_op)op;
	a->ts_ms = ts_ms;
	(void)sg_be_ifname_of(sw_if_index, a->ifname, sizeof(a->ifname));
	a->attack = attack == 0xff ? -1 : (int)attack;
	memcpy(a->reason, reason, VPP_SDK_SG_REASON_MAX);
	a->reason[VPP_SDK_SG_REASON_MAX] = '\0';
}

static vapi_error_e
sg_cb_audit_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		 vapi_payload_scanguard_audit_details *d)
{
	struct sg_audit_call *c = cb_ctx;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (is_last) {
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d)
		return VAPI_OK;
	if (c->n >= c->cap) {
		c->overflow = true;
		return VAPI_OK;
	}
	sg_fill_audit(&c->rows[c->n++], d->ts_ms, d->op, d->sw_if_index, d->attack, d->reason);
	return VAPI_OK;
}

/*
 * audit_dump（P-8，多条应答）。
 *   功能：读取审计记录 [start, start+max)，最旧在前；
 *   请求字段：start、max；应答：每条 audit_details，控制消息结束。
 */
static int
sg_be_audit_page(uint32_t start, uint32_t max, struct vpp_sdk_scanguard_audit *rows, size_t *n)
{
	struct sg_audit_call c;
	vapi_msg_scanguard_audit_dump *msg;
	vapi_error_e rv;
	int ret;

	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = max;
	msg = vapi_alloc_scanguard_audit_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.start = start;
	msg->payload.max = max;
	rv = vapi_scanguard_audit_dump(vpp_sdk.ctx, msg, sg_cb_audit_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

/*
 * stats_get。
 *   功能：读取某接口某检测类的计数快照；
 *   请求字段：sw_if_index、attack；应答：计数字段与 retval。
 */
static int
sg_be_stats_get(uint32_t sw_if_index, int attack, struct vpp_sdk_scanguard_stats *out)
{
	struct sg_stats_call c;
	vapi_msg_scanguard_stats_get *msg;
	vapi_error_e rv;

	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_scanguard_stats_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	rv = vapi_scanguard_stats_get(vpp_sdk.ctx, msg, sg_cb_stats_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * 告警事件回调（vapi_set_event_cb 注册，分发时持锁）。
 *   功能：把 scanguard_alert 转为业务层告警并入队；
 *   字段：kind（0 DETECT）、sw_if_index、attack、action（SG_ACT_* 位图）、
 *         src/dst（网络序）、dst_port、count、ts_ms。
 *   注意：接口名由端口表解析，未知接口名为空串。
 */
static vapi_error_e
sg_alert_event_cb(vapi_ctx_t ctx, void *arg, void *msg)
{
	vapi_payload_scanguard_alert *p = msg;
	struct vpp_sdk_scanguard_alert a;

	(void)ctx;
	(void)arg;
	if (!p)
		return VAPI_OK;
	memset(&a, 0, sizeof(a));
	a.kind = (enum vpp_sdk_scanguard_alert_kind)p->kind;
	(void)sg_be_ifname_of(p->sw_if_index, a.ifname, sizeof(a.ifname));
	a.attack = (enum vpp_sdk_scanguard_attack)p->attack;
	a.action = p->action;
	memcpy(a.src.addr, p->src, sizeof(a.src.addr));
	memcpy(a.dst.addr, p->dst, sizeof(a.dst.addr));
	a.dport = p->dst_port;
	a.count = p->count;
	a.cap = p->cap;
	a.hyst_pct = p->hyst_pct;
	a.ts_ms = p->ts_ms;
	vpp_sdk_scanguard_alert_ingest(&a);
	return VAPI_OK;
}

static void
sg_clear_events(void)
{
	vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert);
	vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_audit);
}

/*
 * 审计事件回调（scanguard_audit，分发时持锁）：转为业务层审计记录并入队。
 */
static vapi_error_e
sg_audit_event_cb(vapi_ctx_t ctx, void *arg, void *msg)
{
	vapi_payload_scanguard_audit *p = msg;
	struct vpp_sdk_scanguard_audit a;

	(void)ctx;
	(void)arg;
	if (!p)
		return VAPI_OK;
	sg_fill_audit(&a, p->ts_ms, p->op, p->sw_if_index, p->attack, p->reason);
	vpp_sdk_scanguard_audit_ingest(&a);
	return VAPI_OK;
}

/*
 * want_alerts（autoreply）。
 *   功能：订阅或取消 scanguard_alert 事件；
 *   注意：订阅前先注册本地事件回调，失败时撤销；取消时总是撤销本地回调。
 */
static int
sg_be_want_alerts(bool enable)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_want_alerts *msg;
	vapi_error_e rv;
	int ret;

	if (enable) {
		vapi_set_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert, sg_alert_event_cb, NULL);
		vapi_set_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_audit, sg_audit_event_cb, NULL);
	}
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_want_alerts(vpp_sdk.ctx);
	if (!msg) {
		if (enable)
			sg_clear_events();
		return VPP_SDK_ERR;
	}
	msg->payload.enable = enable;
	rv = vapi_scanguard_want_alerts(vpp_sdk.ctx, msg, sg_cb_want_alerts, &call);
	if (rv != VAPI_OK) {
		if (enable)
			sg_clear_events();
		return VPP_SDK_ERR;
	}
	ret = vpp_sdk_wait(&call);
	if (!enable || ret != 0)
		sg_clear_events();
	return ret;
}

/*
 * 事件泵（分发已到达的事件）。
 *   timeout_ms == 0：非阻塞；> 0：最多等待（向上取整到秒，vapi 单位为秒）。
 *   无事件（VAPI_EAGAIN）视为成功。
 */
static int
sg_be_dispatch(uint32_t timeout_ms)
{
	uint32_t wait_sec = timeout_ms ? (timeout_ms + 999) / 1000 : 0;
	vapi_error_e rv;

	rv = wait_sec ? vapi_dispatch_one_timedwait(vpp_sdk.ctx, wait_sec)
		      : vapi_dispatch_one(vpp_sdk.ctx);
	if (rv != VAPI_OK && rv != VAPI_EAGAIN)
		return VPP_SDK_ERR;
	return 0;
}

/*
 * BLOCK 许可（读 srcpolicy）。
 *   功能：查询 sgcore 的 auto_block 是否许可，供 V-5 预检；
 *   注意：srcpolicy 不可用时返回其错误，业务层跳过预检，由插件终判。
 */
static int
sg_be_block_allowed(bool *allowed)
{
	struct vpp_sdk_srcpolicy_block_policy bp;
	int rv;

	rv = vpp_sdk_srcpolicy_block_policy_get(&bp);
	if (rv)
		return rv;
	*allowed = bp.auto_block;
	return 0;
}

const struct vpp_sdk_scanguard_ops vpp_sdk_scanguard_be_ops = {
	.connected = sg_be_connected,
	.resolve_if = sg_be_resolve_if,
	.ifname_of = sg_be_ifname_of,
	.caps_get = sg_be_caps_get,
	.global_set = sg_be_global_set,
	.global_get = sg_be_global_get,
	.attack_set = sg_be_attack_set,
	.if_clear = sg_be_if_clear,
	.attack_rows = sg_be_attack_rows,
	.attack_page = sg_be_attack_page,
	.audit_page = sg_be_audit_page,
	.stats_get = sg_be_stats_get,
	.want_alerts = sg_be_want_alerts,
	.dispatch = sg_be_dispatch,
	.block_allowed = sg_be_block_allowed,
};
