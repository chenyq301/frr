/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_srcpolicy_vapi.c - srcpolicy vapi 后端（对接 sgcore.api，v1.1 设计）。
 *
 * 仅在 VPP_SDK_ENABLE_SRCPOLICY=1 时编入 libvppsdk（替代 vpp_sdk_srcpolicy_be.c 桩）。
 * 职责：把业务层的中性结构转换为 sgcore 消息，并把应答回填。业务规则不在本文件。
 *
 * 约定：
 *   - 调用方（业务层）已持有 vpp_sdk_lock()；dump 回调在 vpp_sdk_wait 中持锁；
 *   - 插件返回的 retval 为 errno 形式（-EINVAL、-EEXIST、-ENOSPC、-ENOENT 等），原样透传；
 *   - 消息不可用（插件未加载）返回 -ENOTSUP，业务层视为 sgcore 不可用。
 *
 * 设计依据：srcpolicy/06-SDK-API设计.md v1.1 §7。
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vapi/sgcore.api.vapi.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_srcpolicy_internal.h"

DEFINE_VAPI_MSG_IDS_SGCORE_API_JSON;

#define SR_REASON_LEN 64
#define SR_RETVAL_OK_CHECK(rv) ((rv) == VAPI_OK)

static void
sr_copy_reason(uint8_t dst[SR_REASON_LEN], const char *reason)
{
	memset(dst, 0, SR_REASON_LEN);
	strncpy((char *)dst, reason, SR_REASON_LEN - 1);
}

static void
sr_copy_addr(uint8_t dst[4], const uint8_t src[4])
{
	memcpy(dst, src, 4);
}

/*
 * 只返回 retval 的应答（autoreply）回调。每种 reply 类型各一份（vapi 回调参数随消息变化）。
 * 传输错误（rv != VAPI_OK）记为 VPP_SDK_ERR。
 */
#define SR_RV_CALLBACK(fn, reply_t)                                          \
	static vapi_error_e fn(struct vapi_ctx_s *ctx, void *cb_ctx,         \
			       vapi_error_e rv, bool is_last, reply_t *r)    \
	{                                                                    \
		struct vpp_call_ctx *c = cb_ctx;                             \
		(void)ctx;                                                   \
		(void)is_last;                                               \
		if (rv != VAPI_OK)                                           \
			c->retval = VPP_SDK_ERR;                             \
		else if (r)                                                  \
			c->retval = r->retval;                               \
		c->done = true;                                              \
		return VAPI_OK;                                              \
	}

SR_RV_CALLBACK(sr_cb_auto_mitigation_set, vapi_payload_sgcore_auto_mitigation_set_reply)
SR_RV_CALLBACK(sr_cb_block_policy_set, vapi_payload_sgcore_block_policy_set_reply)
SR_RV_CALLBACK(sr_cb_global_set, vapi_payload_sgcore_global_set_reply)
SR_RV_CALLBACK(sr_cb_retention_set, vapi_payload_sgcore_retention_set_reply)
SR_RV_CALLBACK(sr_cb_allow_add_del, vapi_payload_sgcore_allow_add_del_reply)
SR_RV_CALLBACK(sr_cb_allow_clear, vapi_payload_sgcore_allow_clear_reply)
SR_RV_CALLBACK(sr_cb_protect_add_del, vapi_payload_sgcore_protect_add_del_reply)
SR_RV_CALLBACK(sr_cb_protect_clear, vapi_payload_sgcore_protect_clear_reply)
SR_RV_CALLBACK(sr_cb_block_add_del, vapi_payload_sgcore_block_add_del_reply)
SR_RV_CALLBACK(sr_cb_block_clear, vapi_payload_sgcore_block_clear_reply)
SR_RV_CALLBACK(sr_cb_verdict_clear, vapi_payload_sgcore_verdict_clear_reply)

/* 单次 get 的上下文：retval 与输出结构。 */
struct sr_caps_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_caps *out;
};

struct sr_stats_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_stats *out;
};

struct sr_sync_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_sync_status *out;
};

struct sr_am_get_call {
	struct vpp_call_ctx call;
	bool *on;
};

struct sr_bp_get_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_block_policy *out;
};

struct sr_global_get_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_global *out;
	bool got_cap;
};

struct sr_usage_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_verdict_usage *out;
};

/* 流式 dump：行写入 rows（容量 cap），超过记 overflow。 */
struct sr_pfx_dump_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_pfx_entry *rows;
	size_t cap;
	size_t n;
	bool overflow;
};

struct sr_blk_dump_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_entry *rows;
	size_t cap;
	size_t n;
	bool overflow;
};

struct sr_verdict_dump_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_srcpolicy_verdict_entry *rows;
	size_t cap;
	size_t n;
	bool overflow;
};

/* ------------------------------------------------------------------ */
/* 应答回调（非 autoreply）                                            */
/* ------------------------------------------------------------------ */

static vapi_error_e
sr_cb_caps_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
	       vapi_payload_sgcore_caps_get_reply *r)
{
	struct sr_caps_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			struct vpp_sdk_srcpolicy_caps *o = c->out;

			o->version = r->version;
			o->workers = r->workers;
			o->allow_max = r->allow_max;
			o->protect_max = r->protect_max;
			o->block_slots = r->block_slots;
			o->verdict_slots = r->verdict_slots;
			o->verdict_cap_max = r->verdict_drop_cap_max;
			o->sgcore_available = true;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_stats_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		vapi_payload_sgcore_stats_get_reply *r)
{
	struct sr_stats_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			struct vpp_sdk_srcpolicy_stats *o = c->out;

			o->allow_hits = r->allow_hits;
			o->block_hits = r->block_hits;
			o->block_denied = r->block_denied;
			o->urpf_denied = r->urpf_denied;
			o->gate_denied = r->gate_denied;
			o->policy_skip = r->policy_skip;
			o->table_full = r->table_full;
			o->verdict_drop_rejected = r->verdict_drop_rejected;
			o->req_pushed = r->req_pushed;
			o->req_dropped = r->req_dropped;
			o->txn_reentry = r->txn_reentry;
			o->allow_count = r->allow_count;
			o->protect_count = r->protect_count;
			o->block_live = r->block_live;
			o->verdict_live = r->verdict_live;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_sync_status_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		      vapi_payload_sgcore_sync_status_get_reply *r)
{
	struct sr_sync_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->proc_stalled = r->proc_stalled;
			c->out->last_tick_age_ms = r->last_tick_age_ms;
			c->out->urpf_ok_age_ms = r->urpf_ok_age_ms;
			c->out->req_dropped = r->req_dropped;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_am_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
	     vapi_payload_sgcore_auto_mitigation_get_reply *r)
{
	struct sr_am_get_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0)
			*c->on = r->enable;
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_bp_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
	     vapi_payload_sgcore_block_policy_get_reply *r)
{
	struct sr_bp_get_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->auto_block = r->auto_block;
			c->out->gate_mask = r->gate_mask;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_global_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		 vapi_payload_sgcore_global_get_reply *r)
{
	struct sr_global_get_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->verdict_drop_cap = r->verdict_drop_cap;
			c->got_cap = true;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_retention_get(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		    vapi_payload_sgcore_retention_get_reply *r)
{
	struct sr_global_get_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			c->out->audit_retain = r->audit_retain;
			c->out->verdict_hyst_pct = r->verdict_hyst_pct;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sr_cb_usage(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
	    vapi_payload_sgcore_verdict_usage_get_reply *r)
{
	struct sr_usage_call *c = cb_ctx;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
	} else if (r) {
		c->call.retval = r->retval;
		if (r->retval == 0) {
			struct vpp_sdk_srcpolicy_verdict_usage *o = c->out;

			o->live = r->live;
			o->cap = r->cap;
			o->full = r->full;
			o->hyst_pct = r->hyst_pct;
			o->recover_at = r->cap * (100 - r->hyst_pct) / 100;
			o->rejected = r->rejected;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

/* dump 行回调：超过容量记 overflow（返回 -ENOSPC）。 */
static vapi_error_e
sr_cb_allow_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		 vapi_payload_sgcore_allow_details *d)
{
	struct sr_pfx_dump_call *c = cb_ctx;
	struct vpp_sdk_srcpolicy_pfx_entry *e;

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
	e = &c->rows[c->n++];
	memset(e, 0, sizeof(*e));
	sr_copy_addr(e->prefix.addr, d->address);
	e->prefix.len = d->len;
	e->permanent = d->permanent;
	e->remaining_s = d->remaining_s;
	memcpy(e->reason, d->reason, sizeof(e->reason) - 1);
	return VAPI_OK;
}

static vapi_error_e
sr_cb_protect_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		   vapi_payload_sgcore_protect_details *d)
{
	struct sr_pfx_dump_call *c = cb_ctx;
	struct vpp_sdk_srcpolicy_pfx_entry *e;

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
	e = &c->rows[c->n++];
	memset(e, 0, sizeof(*e));
	sr_copy_addr(e->prefix.addr, d->address);
	e->prefix.len = d->len;
	e->permanent = true;	/* protect 永久（06 §3.3） */
	memcpy(e->reason, d->reason, sizeof(e->reason) - 1);
	return VAPI_OK;
}

static vapi_error_e
sr_cb_block_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		 vapi_payload_sgcore_block_details *d)
{
	struct sr_blk_dump_call *c = cb_ctx;
	struct vpp_sdk_srcpolicy_entry *e;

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
	e = &c->rows[c->n++];
	memset(e, 0, sizeof(*e));
	sr_copy_addr(e->addr.addr, d->address);
	e->permanent = d->permanent;
	e->remaining_s = d->remaining_s;
	e->origin = (enum vpp_sdk_srcpolicy_origin)d->origin;
	e->owner = (enum vpp_sdk_srcpolicy_owner)d->owner;
	e->attack = d->attack == 0xff ? -1 : (int)d->attack;
	e->reason_count = d->reason_count;
	e->hits = 0;	/* 块命中计数未按条目保存（SDK-3 为全局计数） */
	memcpy(e->reason, d->reason, sizeof(e->reason) - 1);
	return VAPI_OK;
}

static vapi_error_e
sr_cb_verdict_dump(struct vapi_ctx_s *ctx, void *cb_ctx, vapi_error_e rv, bool is_last,
		   vapi_payload_sgcore_verdict_details *d)
{
	struct sr_verdict_dump_call *c = cb_ctx;
	struct vpp_sdk_srcpolicy_verdict_entry *e;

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
	e = &c->rows[c->n++];
	memset(e, 0, sizeof(*e));
	e->sw_if_index = d->sw_if_index;
	e->attack = (int)d->attack;
	sr_copy_addr(e->src.addr, d->src);
	sr_copy_addr(e->dst.addr, d->dst);
	e->since_ms = d->since_ms;
	e->hits = d->hits;
	return VAPI_OK;
}

/* ------------------------------------------------------------------ */
/* 后端函数（vpp_sdk_srcpolicy_ops）                                    */
/* ------------------------------------------------------------------ */

/* 消息不可用（插件未加载）返回 -ENOTSUP，不发送请求。 */
#define SR_NEED_MSG(id)                                                     \
	do {                                                                \
		if (!vpp_sdk.ctx)                                           \
			return -ENODEV;                                    \
		if (!vapi_is_msg_available(vpp_sdk.ctx, id))                \
			return -ENOTSUP;                                    \
	} while (0)

static int
sr_be_caps_get(struct vpp_sdk_srcpolicy_caps *out)
{
	struct sr_caps_call c;
	vapi_msg_sgcore_caps_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_caps_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_sgcore_caps_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_caps_get(vpp_sdk.ctx, msg, sr_cb_caps_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

static int
sr_be_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out)
{
	struct sr_sync_call c;
	vapi_msg_sgcore_sync_status_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_sync_status_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_sgcore_sync_status_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_sync_status_get(vpp_sdk.ctx, msg, sr_cb_sync_status_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

static int
sr_be_stats_get(struct vpp_sdk_srcpolicy_stats *out)
{
	struct sr_stats_call c;
	vapi_msg_sgcore_stats_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_stats_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_sgcore_stats_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_stats_get(vpp_sdk.ctx, msg, sr_cb_stats_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * 紧急停用（autoreply）。
 *   功能：开关 auto_mitigation（关闭后停止所有源级丢弃，含裁决与黑名单，Q-1）；
 *   请求字段：enable、reason；应答：retval。
 */
static int
sr_be_auto_mitigation_set(bool on, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_auto_mitigation_set *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_auto_mitigation_set);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_auto_mitigation_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.enable = on;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_auto_mitigation_set(vpp_sdk.ctx, msg, sr_cb_auto_mitigation_set, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_auto_mitigation_get(bool *on)
{
	struct sr_am_get_call c;
	vapi_msg_sgcore_auto_mitigation_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_auto_mitigation_get);
	memset(&c, 0, sizeof(c));
	c.on = on;
	msg = vapi_alloc_sgcore_auto_mitigation_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_auto_mitigation_get(vpp_sdk.ctx, msg, sr_cb_am_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * BLOCK 策略（autoreply）。gate_mask 只使用 URPF_STRICT 位（SYN_COMPLETE 由业务层拒绝）。
 */
static int
sr_be_block_policy_set(const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_block_policy_set *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_policy_set);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_block_policy_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.auto_block = p->auto_block;
	msg->payload.gate_mask = (uint8_t)p->gate_mask;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_block_policy_set(vpp_sdk.ctx, msg, sr_cb_block_policy_set, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_block_policy_get(struct vpp_sdk_srcpolicy_block_policy *out)
{
	struct sr_bp_get_call c;
	vapi_msg_sgcore_block_policy_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_policy_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_sgcore_block_policy_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_block_policy_get(vpp_sdk.ctx, msg, sr_cb_bp_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * 全局参数（SDK-6）：裁决上限走 sgcore_global_set，审计保留与迟滞走 sgcore_retention_set。
 * 两条消息依次发送；第一条失败则不发送第二条。
 */
static int
sr_be_global_set(const struct vpp_sdk_srcpolicy_global *g, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_global_set *gm;
	vapi_msg_sgcore_retention_set *rm;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_global_set);
	memset(&call, 0, sizeof(call));
	gm = vapi_alloc_sgcore_global_set(vpp_sdk.ctx);
	if (!gm)
		return VPP_SDK_ERR;
	gm->payload.verdict_drop_cap = g->verdict_drop_cap;
	sr_copy_reason(gm->payload.reason, reason);
	rv = vapi_sgcore_global_set(vpp_sdk.ctx, gm, sr_cb_global_set, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&call);
	if (ret)
		return ret;

	memset(&call, 0, sizeof(call));
	rm = vapi_alloc_sgcore_retention_set(vpp_sdk.ctx);
	if (!rm)
		return VPP_SDK_ERR;
	rm->payload.audit_retain = g->audit_retain;
	rm->payload.verdict_hyst_pct = g->verdict_hyst_pct;
	sr_copy_reason(rm->payload.reason, reason);
	rv = vapi_sgcore_retention_set(vpp_sdk.ctx, rm, sr_cb_retention_set, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_global_get(struct vpp_sdk_srcpolicy_global *out)
{
	struct sr_global_get_call c;
	vapi_msg_sgcore_global_get *gm;
	vapi_msg_sgcore_retention_get *rm;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_global_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	gm = vapi_alloc_sgcore_global_get(vpp_sdk.ctx);
	if (!gm)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_global_get(vpp_sdk.ctx, gm, sr_cb_global_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	if (ret)
		return ret;

	memset(&c.call, 0, sizeof(c.call));
	rm = vapi_alloc_sgcore_retention_get(vpp_sdk.ctx);
	if (!rm)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_retention_get(vpp_sdk.ctx, rm, sr_cb_retention_get, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/* ---- allow ---- */

static int
sr_be_allow_add(const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_allow_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_allow_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_allow_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = true;
	sr_copy_addr(msg->payload.address, p->addr);
	msg->payload.len = p->len;
	msg->payload.expire_min = expire_min;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_allow_add_del(vpp_sdk.ctx, msg, sr_cb_allow_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_allow_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_allow_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_allow_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_allow_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = false;
	sr_copy_addr(msg->payload.address, p->addr);
	msg->payload.len = p->len;
	msg->payload.expire_min = 0;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_allow_add_del(vpp_sdk.ctx, msg, sr_cb_allow_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_allow_clear(const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_allow_clear *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_allow_clear);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_allow_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_allow_clear(vpp_sdk.ctx, msg, sr_cb_allow_clear, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_allow_dump(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n)
{
	struct sr_pfx_dump_call c;
	vapi_msg_sgcore_allow_dump *msg;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_allow_dump);
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = cap;
	msg = vapi_alloc_sgcore_allow_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_allow_dump(vpp_sdk.ctx, msg, sr_cb_allow_dump, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

/* ---- protect ---- */

static int
sr_be_protect_add(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_protect_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_protect_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_protect_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = true;
	sr_copy_addr(msg->payload.address, p->addr);
	msg->payload.len = p->len;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_protect_add_del(vpp_sdk.ctx, msg, sr_cb_protect_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_protect_del(const struct vpp_sdk_srcpolicy_prefix *p, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_protect_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_protect_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_protect_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = false;
	sr_copy_addr(msg->payload.address, p->addr);
	msg->payload.len = p->len;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_protect_add_del(vpp_sdk.ctx, msg, sr_cb_protect_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_protect_clear(const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_protect_clear *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_protect_clear);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_protect_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_protect_clear(vpp_sdk.ctx, msg, sr_cb_protect_clear, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_protect_dump(struct vpp_sdk_srcpolicy_pfx_entry *rows, size_t cap, size_t *n)
{
	struct sr_pfx_dump_call c;
	vapi_msg_sgcore_protect_dump *msg;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_protect_dump);
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = cap;
	msg = vapi_alloc_sgcore_protect_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_protect_dump(vpp_sdk.ctx, msg, sr_cb_protect_dump, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

/* ---- block ---- */

static int
sr_be_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_block_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_block_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = true;
	sr_copy_addr(msg->payload.address, addr->addr);
	msg->payload.expire_min = expire_min;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_block_add_del(vpp_sdk.ctx, msg, sr_cb_block_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_block_add_del *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_add_del);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_block_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = false;
	sr_copy_addr(msg->payload.address, addr->addr);
	msg->payload.expire_min = 0;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_block_add_del(vpp_sdk.ctx, msg, sr_cb_block_add_del, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_block_clear *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_clear);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_block_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.scope = (uint8_t)scope;
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_block_clear(vpp_sdk.ctx, msg, sr_cb_block_clear, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

static int
sr_be_block_dump(struct vpp_sdk_srcpolicy_entry *rows, size_t cap, size_t *n)
{
	struct sr_blk_dump_call c;
	vapi_msg_sgcore_block_dump *msg;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_block_dump);
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = cap;
	msg = vapi_alloc_sgcore_block_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_block_dump(vpp_sdk.ctx, msg, sr_cb_block_dump, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

/* ---- 持久裁决 ---- */

static int
sr_be_verdict_dump(struct vpp_sdk_srcpolicy_verdict_entry *rows, size_t cap, size_t *n)
{
	struct sr_verdict_dump_call c;
	vapi_msg_sgcore_verdict_dump *msg;
	vapi_error_e rv;
	int ret;

	SR_NEED_MSG(vapi_msg_id_sgcore_verdict_dump);
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.cap = cap;
	msg = vapi_alloc_sgcore_verdict_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_verdict_dump(vpp_sdk.ctx, msg, sr_cb_verdict_dump, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	*n = c.n;
	if (ret)
		return ret;
	return c.overflow ? -ENOSPC : 0;
}

static int
sr_be_verdict_usage_get(struct vpp_sdk_srcpolicy_verdict_usage *out)
{
	struct sr_usage_call c;
	vapi_msg_sgcore_verdict_usage_get *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_verdict_usage_get);
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_sgcore_verdict_usage_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	rv = vapi_sgcore_verdict_usage_get(vpp_sdk.ctx, msg, sr_cb_usage, &c);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/*
 * 裁决清除（autoreply）。过滤条件映射：all 为清除全部；sw_if_index 的 ANY 与插件的 ~0 一致；
 * attack 的 -1 映射为 0xff；src 未指定时为 0（插件视为任意源）。
 */
static int
sr_be_verdict_clear(const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *reason)
{
	struct vpp_call_ctx call;
	vapi_msg_sgcore_verdict_clear *msg;
	vapi_error_e rv;

	SR_NEED_MSG(vapi_msg_id_sgcore_verdict_clear);
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_sgcore_verdict_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.clear_all = f->all;
	msg->payload.sw_if_index = f->sw_if_index;
	msg->payload.attack = f->attack < 0 ? 0xff : (uint8_t)f->attack;
	if (f->has_src)
		sr_copy_addr(msg->payload.src, f->src.addr);
	else
		memset(msg->payload.src, 0, 4);
	sr_copy_reason(msg->payload.reason, reason);
	rv = vapi_sgcore_verdict_clear(vpp_sdk.ctx, msg, sr_cb_verdict_clear, &call);
	if (!SR_RETVAL_OK_CHECK(rv))
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* ------------------------------------------------------------------ */

const struct vpp_sdk_srcpolicy_ops vpp_sdk_srcpolicy_be_ops = {
	.caps_get = sr_be_caps_get,
	.sync_status_get = sr_be_sync_status_get,
	.stats_get = sr_be_stats_get,
	.auto_mitigation_set = sr_be_auto_mitigation_set,
	.auto_mitigation_get = sr_be_auto_mitigation_get,
	.block_policy_set = sr_be_block_policy_set,
	.block_policy_get = sr_be_block_policy_get,
	.global_set = sr_be_global_set,
	.global_get = sr_be_global_get,
	.allow_add = sr_be_allow_add,
	.allow_del = sr_be_allow_del,
	.allow_clear = sr_be_allow_clear,
	.allow_dump = sr_be_allow_dump,
	.protect_add = sr_be_protect_add,
	.protect_del = sr_be_protect_del,
	.protect_clear = sr_be_protect_clear,
	.protect_dump = sr_be_protect_dump,
	.block_add = sr_be_block_add,
	.block_del = sr_be_block_del,
	.block_clear = sr_be_block_clear,
	.block_dump = sr_be_block_dump,
	.verdict_dump = sr_be_verdict_dump,
	.verdict_usage_get = sr_be_verdict_usage_get,
	.verdict_clear = sr_be_verdict_clear,
};
