/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_scanguard_be.c - scanguard 真实 vapi 后端（M2b）
 *
 * 职责：实现 vpp_sdk_internal.h 中声明的 vpp_sdk_scanguard_api_* 函数，
 *       把业务层的中性结构转换为 scanguard.api 消息，并回填应答。
 *
 * 约定：
 *   - 本文件不加锁：调用方（vpp_sdk_scanguard.c 的公共 API、vpp_sdk_reconcile）
 *     已持有 vpp_sdk_lock()；事件回调在 vapi_wait 中触发，同样不加锁。
 *   - 每个 vapi 调用点都有五要素注释（功能、消息方向、请求字段、应答、注意事项）。
 *   - 返回值：0 成功；VPP retval（负数）原样返回；VPP_SDK_ERR 表示未连接或传输失败；
 *     -ENOTSUP 表示插件未加载（caps 消息不可用）。
 *
 * 设计依据：~/opencode/vpp-sdk/scanguard/07-VPP-SDK接口设计.md §4、§5、§6。
 */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include <vapi/scanguard.api.vapi.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"

DEFINE_VAPI_MSG_IDS_SCANGUARD_API_JSON;

/* ------------------------------------------------------------------ */
/* 内部转换工具                                                        */
/* ------------------------------------------------------------------ */

/* 业务层地址 -> vapi 地址（host 序，vapi 发送前自动转网络序）。 */
static void
sg_addr_to_vapi(const struct vpp_sdk_scanguard_addr *a, vapi_type_address *out)
{
	memset(out, 0, sizeof(*out));
	if (a->af == 6) {
		out->af = ADDRESS_IP6;
		memcpy(out->un.ip6, a->addr, 16);
	} else {
		out->af = ADDRESS_IP4;
		memcpy(out->un.ip4, a->addr, 4);
	}
}

/* vapi 地址 -> 业务层地址；前缀长度按主机长度填写（封禁与告警均为主机地址）。 */
static void
sg_addr_from_vapi(const vapi_type_address *v, struct vpp_sdk_scanguard_addr *a)
{
	memset(a, 0, sizeof(*a));
	if (v->af == ADDRESS_IP6) {
		a->af = 6;
		a->len = 128;
		memcpy(a->addr, v->un.ip6, 16);
	} else {
		a->af = 4;
		a->len = 32;
		memcpy(a->addr, v->un.ip4, 4);
	}
}

/* 业务层前缀 -> vapi 前缀（len 来自业务层，address 按地址族编码）。 */
static void
sg_prefix_to_vapi(const struct vpp_sdk_scanguard_addr *p, vapi_type_prefix *out)
{
	sg_addr_to_vapi(p, &out->address);
	out->len = p->len;
}

/*
 * 告警 action_taken（API：0 alert 1 drop 2 block 3 limit 4 copy）
 * -> 业务层动作位（VPP_SDK_SG_ACTION_*）。
 */
static uint8_t
sg_api_action_to_bit(uint8_t api)
{
	switch (api) {
	case 0: return VPP_SDK_SG_ACTION_ALERT;
	case 1: return VPP_SDK_SG_ACTION_DROP;
	case 2: return VPP_SDK_SG_ACTION_BLOCK;
	case 3: return VPP_SDK_SG_ACTION_LIMIT;
	case 4: return VPP_SDK_SG_ACTION_COPY;
	default: return VPP_SDK_SG_ACTION_NONE;
	}
}

/*
 * 按 ifname 在 SDK 端口表中查找 sw_if_index。
 * 只读 vpp_sdk.ports，不调用公共查找函数（那些函数会再次加锁）。
 */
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

/*
 * 各调用上下文的第一个成员必须是 vpp_call_ctx，便于 vpp_sdk_wait()。
 * 获取类调用：应答写入 out（由各自的回调类型决定）。
 */
struct sg_caps_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_caps *out;
};

struct sg_attack_get_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_attack_cfg *out;
};

struct sg_iface_get_call {
	struct vpp_call_ctx call;
	bool *block_allowed;
};

struct sg_global_get_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_global *out;
};

/* 流式 dump 调用：行写入 rows，超过 max 时记 overflow 并返回 -ENOSPC。 */
struct sg_attack_dump_call {
	struct vpp_call_ctx call;
	struct sg_attack_row *rows;
	unsigned max, n;
	bool overflow;
};

struct sg_prefix_dump_call {
	struct vpp_call_ctx call;
	struct sg_prefix_row *rows;
	unsigned max, n;
	bool overflow;
};

struct sg_block_dump_call {
	struct vpp_call_ctx call;
	struct vpp_sdk_scanguard_block *rows;
	unsigned max, n;
	bool overflow;
};

struct sg_stats_dump_call {
	struct vpp_call_ctx call;
	struct sg_stats_row *rows;
	unsigned max, n;
	bool overflow;
};

/* ------------------------------------------------------------------ */
/* 应答回调                                                            */
/* ------------------------------------------------------------------ */

/*
 * 自动应答（autoreply）的通用回调模板。
 * rv != VAPI_OK 或 reply 为空视为传输失败，retval 置 VPP_SDK_ERR。
 */
#define SG_AUTOREPLY_CB(fn, ptype)                                           \
	static vapi_error_e fn(struct vapi_ctx_s *ctx, void *arg,            \
			       vapi_error_e rv, bool is_last, ptype *reply)  \
	{                                                                     \
		struct vpp_call_ctx *c = arg;                                 \
		(void)ctx;                                                    \
		(void)is_last;                                                \
		c->retval = (rv == VAPI_OK && reply) ? reply->retval          \
						     : VPP_SDK_ERR;           \
		c->done = true;                                               \
		return VAPI_OK;                                               \
	}

SG_AUTOREPLY_CB(sg_cb_attack_set, vapi_payload_scanguard_attack_set_reply)
SG_AUTOREPLY_CB(sg_cb_interface_set, vapi_payload_scanguard_interface_set_reply)
SG_AUTOREPLY_CB(sg_cb_global_set, vapi_payload_scanguard_global_set_reply)
SG_AUTOREPLY_CB(sg_cb_prefix_add_del, vapi_payload_scanguard_prefix_add_del_reply)
SG_AUTOREPLY_CB(sg_cb_block_add_del, vapi_payload_scanguard_block_add_del_reply)
SG_AUTOREPLY_CB(sg_cb_block_clear, vapi_payload_scanguard_block_clear_reply)
SG_AUTOREPLY_CB(sg_cb_want_alerts, vapi_payload_scanguard_want_alerts_reply)

static vapi_error_e
sg_cb_caps_get(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	       vapi_payload_scanguard_caps_get_reply *reply)
{
	struct sg_caps_call *c = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		c->call.retval = VPP_SDK_ERR;
	} else {
		c->call.retval = reply->retval;
		if (reply->retval == 0) {
			c->out->ok = true;
			c->out->api_version = reply->api_version;
			c->out->implemented_mask = reply->implemented_mask;
			c->out->features = reply->features;
			c->out->max_blocks = reply->max_blocks;
			c->out->n_attacks = reply->n_attacks;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_attack_get(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		 bool is_last, vapi_payload_scanguard_attack_get_reply *reply)
{
	struct sg_attack_get_call *c = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		c->call.retval = VPP_SDK_ERR;
	} else {
		c->call.retval = reply->retval;
		if (reply->retval == 0) {
			c->out->enabled = reply->enabled;
			c->out->actions = reply->actions;
			c->out->threshold = reply->threshold;
			c->out->window_ms = reply->window_ms;
			c->out->block_time_s = reply->block_time_s;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_interface_get(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		    bool is_last, vapi_payload_scanguard_interface_get_reply *reply)
{
	struct sg_iface_get_call *c = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		c->call.retval = VPP_SDK_ERR;
	} else {
		c->call.retval = reply->retval;
		if (reply->retval == 0)
			*c->block_allowed = reply->block_allowed;
	}
	c->call.done = true;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_global_get(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		 bool is_last, vapi_payload_scanguard_global_get_reply *reply)
{
	struct sg_global_get_call *c = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		c->call.retval = VPP_SDK_ERR;
	} else {
		c->call.retval = reply->retval;
		if (reply->retval == 0) {
			c->out->enforce = reply->enforce;
			c->out->limit_pps = reply->limit_pps;
			c->out->alert_rate_per_s = reply->alert_rate_per_s;
			c->out->max_blocks = reply->max_blocks;
		}
	}
	c->call.done = true;
	return VAPI_OK;
}

/* 流式 dump 的通用结束判定：reply 为空且 is_last 时结束。 */
static vapi_error_e
sg_cb_attack_dump(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		  bool is_last, vapi_payload_scanguard_attack_details *d)
{
	struct sg_attack_dump_call *c = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d) {
		if (is_last) {
			c->call.retval = c->overflow ? -ENOSPC : 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}
	if (c->n >= c->max) {
		c->overflow = true;
		return VAPI_OK;
	}
	c->rows[c->n].sw_if_index = d->sw_if_index;
	c->rows[c->n].attack = d->attack;
	c->rows[c->n].cfg.enabled = d->enabled;
	c->rows[c->n].cfg.actions = d->actions;
	c->rows[c->n].cfg.threshold = d->threshold;
	c->rows[c->n].cfg.window_ms = d->window_ms;
	c->rows[c->n].cfg.block_time_s = d->block_time_s;
	c->n++;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_prefix_dump(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		  bool is_last, vapi_payload_scanguard_prefix_details *d)
{
	struct sg_prefix_dump_call *c = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d) {
		if (is_last) {
			c->call.retval = c->overflow ? -ENOSPC : 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}
	if (c->n >= c->max) {
		c->overflow = true;
		return VAPI_OK;
	}
	c->rows[c->n].kind = (enum vpp_sdk_scanguard_kind)d->kind;
	sg_addr_from_vapi(&d->prefix.address, &c->rows[c->n].p);
	c->rows[c->n].p.len = d->prefix.len;
	c->rows[c->n].p.table_id = d->table_id;
	c->n++;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_block_dump(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		 bool is_last, vapi_payload_scanguard_block_details *d)
{
	struct sg_block_dump_call *c = arg;
	struct vpp_sdk_scanguard_block *b;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d) {
		if (is_last) {
			c->call.retval = c->overflow ? -ENOSPC : 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}
	if (c->n >= c->max) {
		c->overflow = true;
		return VAPI_OK;
	}
	b = &c->rows[c->n];
	memset(b, 0, sizeof(*b));
	sg_addr_from_vapi(&d->addr, &b->addr);
	b->addr.table_id = d->table_id;
	b->attack = (d->attack == 0xff) ? VPP_SDK_SG_ATTACK_MAX : d->attack;
	b->sw_if_index = d->sw_if_index;
	b->manual = d->manual;
	b->permanent = d->permanent;
	b->remaining_s = d->remaining_s;
	b->blocked = d->blocked;
	c->n++;
	return VAPI_OK;
}

static vapi_error_e
sg_cb_stats_dump(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		 bool is_last, vapi_payload_scanguard_stats_details *d)
{
	struct sg_stats_dump_call *c = arg;
	struct sg_stats_row *r;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!d) {
		if (is_last) {
			c->call.retval = c->overflow ? -ENOSPC : 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}
	if (c->n >= c->max) {
		c->overflow = true;
		return VAPI_OK;
	}
	r = &c->rows[c->n++];
	memset(r, 0, sizeof(*r));
	r->sw_if_index = d->sw_if_index;
	r->attack = d->attack;
	r->s.enabled = d->enabled;
	r->s.hits = d->hits;
	r->s.blocked = d->blocked;
	r->s.dropped = d->dropped;
	r->s.limited = d->limited;
	r->s.copied = d->copied;
	r->s.alerted = d->alerted;
	r->s.alert_dropped = d->alert_dropped;
	return VAPI_OK;
}

/*
 * 告警事件回调（vapi_set_event_cb 注册）。
 * 只做格式转换并入队（vpp_sdk_scanguard_alert_ingest），不加锁、不做 IO。
 * 字段已是主机序（vapi 已 swap_to_host）。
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
	a.sw_if_index = p->sw_if_index;
	a.attack = p->attack;
	a.action = sg_api_action_to_bit(p->action_taken);
	a.table_id = p->table_id;
	sg_addr_from_vapi(&p->src, &a.src);
	sg_addr_from_vapi(&p->dst, &a.dst);
	a.src.table_id = p->table_id;
	a.dst.table_id = p->table_id;
	a.proto = p->proto;
	a.dport = p->dport;
	a.count = p->count;
	a.ts_ms = p->ts_ms;
	vpp_sdk_scanguard_alert_ingest(&a);
	return VAPI_OK;
}

/* ------------------------------------------------------------------ */
/* 能力与生命周期                                                      */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_caps_get(struct vpp_sdk_scanguard_caps *out)
{
	struct sg_caps_call c;
	vapi_msg_scanguard_caps_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_scanguard_caps_get))
		return -ENOTSUP;

	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_scanguard_caps_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：查询插件版本与能力位（implemented_mask / features / max_blocks）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（单次应答）；
	 *   请求字段：无；
	 *   应答：retval、api_version、implemented_mask、features、max_blocks、n_attacks；
	 *   注意：插件未加载时 vapi_is_msg_available 为假，返回 -ENOTSUP；
	 *         业务层据此把 caps.ok 置为假，所有 API 返回 -ENOTSUP。
	 */
	rv = vapi_scanguard_caps_get(vpp_sdk.ctx, msg, sg_cb_caps_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

int
vpp_sdk_scanguard_api_resolve_if(const char *ifname, uint32_t *sw_if_index)
{
	struct vpp_port *p;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	p = sg_find_port(ifname);
	if (!p)
		return -ENODEV;
	*sw_if_index = p->sw_if_index;
	return 0;
}

int
vpp_sdk_scanguard_api_ifname(uint32_t sw_if_index, char *buf, size_t len)
{
	struct vpp_port *p = vpp_sdk_port_find_by_index_locked(sw_if_index);

	if (!buf || !len)
		return -EINVAL;
	buf[0] = '\0';
	if (!p)
		return -ENODEV;
	snprintf(buf, len, "%s", p->name[0] ? p->name : p->vpp_name);
	return 0;
}

uint64_t
vpp_sdk_scanguard_api_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/* ------------------------------------------------------------------ */
/* 单个（接口, 检测点）                                                 */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_attack_set(uint32_t sw_if_index, int attack,
				 const struct vpp_sdk_scanguard_attack_cfg *cfg)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_attack_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_attack_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：全量替换某接口某检测点的配置（enabled/actions/threshold/window/block_time）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：sw_if_index、attack(0..18)、enabled、actions 位图、threshold、
	 *            window_ms、block_time_s；
	 *   应答：retval（0 成功；-7 参数非法；-9 检测点未实现）；
	 *   注意：字段为网络序由 vapi 转换；业务层已先做语义校验，
	 *         BLOCK 与 block_allowed 的关系由插件权威判定。
	 */
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	msg->payload.enabled = cfg->enabled;
	msg->payload.actions = cfg->actions;
	msg->payload.threshold = cfg->threshold;
	msg->payload.window_ms = cfg->window_ms;
	msg->payload.block_time_s = cfg->block_time_s;
	rv = vapi_scanguard_attack_set(vpp_sdk.ctx, msg, sg_cb_attack_set, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_attack_get(uint32_t sw_if_index, int attack,
				 struct vpp_sdk_scanguard_attack_cfg *out)
{
	struct sg_attack_get_call c;
	vapi_msg_scanguard_attack_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.out = out;
	msg = vapi_alloc_scanguard_attack_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：读取某接口某检测点的当前配置（VPP 侧权威值，不读影子）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（单次应答）；
	 *   请求字段：sw_if_index、attack；
	 *   应答：retval 与 enabled/actions/threshold/window_ms/block_time_s；
	 *   注意：retval 非 0 时不回填 out。
	 */
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	rv = vapi_scanguard_attack_get(vpp_sdk.ctx, msg, sg_cb_attack_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

int
vpp_sdk_scanguard_api_attack_dump(uint32_t sw_if_index, int attack,
				  struct sg_attack_row *rows, unsigned max,
				  unsigned *n)
{
	struct sg_attack_dump_call c;
	vapi_msg_scanguard_attack_dump *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.max = max;
	msg = vapi_alloc_scanguard_attack_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：流式导出接口 × 检测点配置（~0 / 0xff 表示全部）；
	 *   方向：client -> VPP 请求，VPP -> client 多条 details + 结束标记；
	 *   请求字段：sw_if_index、attack；
	 *   应答：多条 scanguard_attack_details，reply 为空且 is_last 表示结束；
	 *   注意：超过 max 的行被丢弃，结束时返回 -ENOSPC（调用方容量不足）。
	 */
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	rv = vapi_scanguard_attack_dump(vpp_sdk.ctx, msg, sg_cb_attack_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	if (n)
		*n = c.n;
	return ret;
}

/* ------------------------------------------------------------------ */
/* 接口属性（block_allowed）                                            */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_interface_set(uint32_t sw_if_index, bool block_allowed)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_interface_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_interface_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：设置接口的 block_allowed（运维声明入向已做源验证）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：sw_if_index、block_allowed；
	 *   应答：retval；uRPF 非 STRICT 时插件返回 -1100（VPP_SDK_SG_RV_NOT_PERMITTED）；
	 *   注意：BLOCK 动作依赖该位，整接口下发时须先于 attack_set。
	 */
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.block_allowed = block_allowed;
	rv = vapi_scanguard_interface_set(vpp_sdk.ctx, msg, sg_cb_interface_set, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_interface_get(uint32_t sw_if_index, bool *block_allowed)
{
	struct sg_iface_get_call c;
	vapi_msg_scanguard_interface_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.block_allowed = block_allowed;
	msg = vapi_alloc_scanguard_interface_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：读取接口的 block_allowed；
	 *   方向：client -> VPP 请求，VPP -> client 应答（单次应答）；
	 *   请求字段：sw_if_index；
	 *   应答：retval、block_allowed；
	 *   注意：retval 非 0 时不修改输出参数。
	 */
	msg->payload.sw_if_index = sw_if_index;
	rv = vapi_scanguard_interface_get(vpp_sdk.ctx, msg, sg_cb_interface_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/* ------------------------------------------------------------------ */
/* 全局参数                                                            */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_global_set(const struct vpp_sdk_scanguard_global *g)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_global_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_global_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：设置全局 enforce 三态与限速、告警速率、封禁表容量；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：enforce(0 off/1 manual/2 full)、limit_pps、alert_rate_per_s、max_blocks；
	 *   应答：retval；
	 *   注意：max_blocks 变更可能需要 VPP 侧重建表，插件返回 -EAGAIN 时由调用方重试；
	 *         enforce 切换为 full 的审计在业务层完成。
	 */
	msg->payload.enforce = (uint8_t)g->enforce;
	msg->payload.limit_pps = g->limit_pps;
	msg->payload.alert_rate_per_s = g->alert_rate_per_s;
	msg->payload.max_blocks = g->max_blocks;
	rv = vapi_scanguard_global_set(vpp_sdk.ctx, msg, sg_cb_global_set, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_global_get(struct vpp_sdk_scanguard_global *g)
{
	struct sg_global_get_call c;
	vapi_msg_scanguard_global_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.out = g;
	msg = vapi_alloc_scanguard_global_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：读取全局参数（VPP 侧权威值）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（单次应答）；
	 *   请求字段：无；
	 *   应答：retval 与 enforce、limit_pps、alert_rate_per_s、max_blocks；
	 *   注意：retval 非 0 时不修改输出参数。
	 */
	rv = vapi_scanguard_global_get(vpp_sdk.ctx, msg, sg_cb_global_get, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&c.call);
}

/* ------------------------------------------------------------------ */
/* 前缀类                                                              */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_prefix_add_del(bool add, enum vpp_sdk_scanguard_kind kind,
				     const struct vpp_sdk_scanguard_addr *p)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_prefix_add_del *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_prefix_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：增加或删除白名单 / 保护网段 / 排除目的 / 服务源前缀；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：is_add、kind(0..3)、table_id（M1 忽略）、prefix；
	 *   应答：retval；
	 *   注意：前缀长度须与地址族匹配（v4 <= 32，v6 <= 128），业务层已校验。
	 */
	msg->payload.is_add = add;
	msg->payload.kind = (uint8_t)kind;
	msg->payload.table_id = p->table_id;
	sg_prefix_to_vapi(p, &msg->payload.prefix);
	rv = vapi_scanguard_prefix_add_del(vpp_sdk.ctx, msg, sg_cb_prefix_add_del, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_prefix_dump(int kind, struct sg_prefix_row *rows,
				  unsigned max, unsigned *n)
{
	struct sg_prefix_dump_call c;
	vapi_msg_scanguard_prefix_dump *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.max = max;
	msg = vapi_alloc_scanguard_prefix_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：流式导出某类前缀；
	 *   方向：client -> VPP 请求，VPP -> client 多条 prefix_details + 结束标记；
	 *   请求字段：kind；
	 *   应答：多条 scanguard_prefix_details，reply 为空且 is_last 表示结束；
	 *   注意：超过 max 的行被丢弃，结束时返回 -ENOSPC。
	 */
	msg->payload.kind = (uint8_t)kind;
	rv = vapi_scanguard_prefix_dump(vpp_sdk.ctx, msg, sg_cb_prefix_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	if (n)
		*n = c.n;
	return ret;
}

/* ------------------------------------------------------------------ */
/* 人工封禁                                                            */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_block_add_del(bool add,
				    const struct vpp_sdk_scanguard_addr *addr,
				    uint32_t timeout_s, bool permanent)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_block_add_del *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_block_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：增加或删除人工封禁主机（源全局作用域，D-4）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：is_add、table_id（M1 忽略）、addr（主机地址）、timeout_s、permanent；
	 *   应答：retval；封禁表满返回插件错误码；
	 *   注意：自动封禁不经此接口写入；permanent 时 timeout_s 必须为 0（业务层保证）。
	 */
	msg->payload.is_add = add;
	msg->payload.table_id = addr->table_id;
	sg_addr_to_vapi(addr, &msg->payload.addr);
	msg->payload.timeout_s = timeout_s;
	msg->payload.permanent = permanent;
	rv = vapi_scanguard_block_add_del(vpp_sdk.ctx, msg, sg_cb_block_add_del, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_block_clear(void)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_block_clear *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));
	msg = vapi_alloc_scanguard_block_clear(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：清空全部封禁项（人工与自动）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：无；
	 *   应答：retval；
	 *   注意：清空后业务层影子同步清空；审计 BLOCK_CLEAR 在业务层记录。
	 */
	rv = vapi_scanguard_block_clear(vpp_sdk.ctx, msg, sg_cb_block_clear, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int
vpp_sdk_scanguard_api_block_dump(struct vpp_sdk_scanguard_block *rows,
				 unsigned max, unsigned *n)
{
	struct sg_block_dump_call c;
	vapi_msg_scanguard_block_dump *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.max = max;
	msg = vapi_alloc_scanguard_block_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：流式导出封禁表（人工项与未过期的自动项）；
	 *   方向：client -> VPP 请求，VPP -> client 多条 block_details + 结束标记；
	 *   请求字段：无；
	 *   应答：多条 scanguard_block_details，reply 为空且 is_last 表示结束；
	 *   注意：attack == 0xff 表示人工项，转换为 VPP_SDK_SG_ATTACK_MAX；超过 max 返回 -ENOSPC。
	 */
	rv = vapi_scanguard_block_dump(vpp_sdk.ctx, msg, sg_cb_block_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	if (n)
		*n = c.n;
	return ret;
}

/* ------------------------------------------------------------------ */
/* 统计与告警                                                          */
/* ------------------------------------------------------------------ */

int
vpp_sdk_scanguard_api_stats_dump(uint32_t sw_if_index, int attack,
				 struct sg_stats_row *rows, unsigned max,
				 unsigned *n)
{
	struct sg_stats_dump_call c;
	vapi_msg_scanguard_stats_dump *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&c, 0, sizeof(c));
	c.rows = rows;
	c.max = max;
	msg = vapi_alloc_scanguard_stats_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	/*
	 * 五要素：
	 *   功能：流式导出计数器（hits/blocked/dropped/limited/copied/alerted/alert_dropped）；
	 *   方向：client -> VPP 请求，VPP -> client 多条 stats_details + 结束标记；
	 *   请求字段：sw_if_index、attack（~0 / 0xff 表示全部）；
	 *   应答：多条 scanguard_stats_details，reply 为空且 is_last 表示结束；
	 *   注意：计数只读，不清零；超过 max 返回 -ENOSPC。
	 */
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.attack = (uint8_t)attack;
	rv = vapi_scanguard_stats_dump(vpp_sdk.ctx, msg, sg_cb_stats_dump, &c);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	ret = vpp_sdk_wait(&c.call);
	if (n)
		*n = c.n;
	return ret;
}

int
vpp_sdk_scanguard_api_want_alerts(bool enable)
{
	struct vpp_call_ctx call;
	vapi_msg_scanguard_want_alerts *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	memset(&call, 0, sizeof(call));

	/*
	 * 先注册本地事件回调，再让 VPP 开始推送（与 laguard 一致），
	 * 避免应答与首个事件之间的推送被丢弃。
	 */
	if (enable)
		vapi_set_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert,
				  sg_alert_event_cb, NULL);

	msg = vapi_alloc_scanguard_want_alerts(vpp_sdk.ctx);
	if (!msg) {
		if (enable)
			vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert);
		return VPP_SDK_ERR;
	}
	/*
	 * 五要素：
	 *   功能：订阅或取消订阅 scanguard_alert 事件（按注册客户端投递）；
	 *   方向：client -> VPP 请求，VPP -> client 应答（autoreply）；
	 *   请求字段：enable；
	 *   应答：retval；之后 VPP 异步推送 scanguard_alert 事件；
	 *   注意：事件 client_index 由服务端按 registration 填写（M1b 修复）；
	 *         取消订阅后清除本地回调。
	 */
	msg->payload.enable = enable ? 1 : 0;
	rv = vapi_scanguard_want_alerts(vpp_sdk.ctx, msg, sg_cb_want_alerts, &call);
	if (rv != VAPI_OK) {
		if (enable)
			vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert);
		return VPP_SDK_ERR;
	}
	ret = vpp_sdk_wait(&call);
	if (ret != 0 && enable)
		vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert);
	if (!enable)
		vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_scanguard_alert);
	return ret;
}

/*
 * 事件泵。
 *
 * wait_sec == 0：非阻塞，只处理已到达的事件（vapi_dispatch_one_timedwait(ctx, 0)
 *   在无事件时返回 VAPI_EAGAIN，不阻塞）；
 * wait_sec > 0：最多等待 wait_sec 秒，等到第一个事件后继续排空队列。
 */
int
vpp_sdk_scanguard_api_dispatch(uint32_t wait_sec)
{
	vapi_error_e rv;
	bool got_any = false;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	rv = vapi_dispatch_one_timedwait(vpp_sdk.ctx, wait_sec);
	if (rv == VAPI_OK)
		got_any = true;
	else if (rv != VAPI_EAGAIN)
		return VPP_SDK_ERR;

	/* 排空已到达的事件，直到没有更多消息。 */
	while (vapi_dispatch_one_timedwait(vpp_sdk.ctx, 0) == VAPI_OK)
		got_any = true;
	(void)got_any;
	return 0;
}
