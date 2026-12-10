/*
 * vpp_sdk_stats_acl.c - ACL/policer 计数开关、快照与差值
 *
 * 设计依据：~/opencode/vpp-sdk/stats/01-方案设计.md v1.6
 *
 * 关键点：
 *   P0-B  快照用一次 dump 读整个向量，计数读取位于两次指纹之间。
 *   P0-C  快照只携带 sdk_revision；可检测性由 delta() 逐对判定
 *         （before/after 的 revision 均非 0 且相等）。
 *   P1-3  ACL 指纹按 acl_types.api 真实字段计算（无 is_ipv6）。
 *   P1-4  policer 指纹改用 policer_dump_v2 按 index 查询。
 *   P1-6  note_write 返回 int，表满返回 -ENOSPC。
 *   P2-1  指纹宽度 64 位；P2-2 逐字段哈希；P2-3 容量不足 -ENOSPC 不写入。
 */

#include "vpp_sdk_stats_internal.h"
#include "vpp_sdk_stats_delta.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vapi/acl.api.vapi.h>
#include <vapi/policer.api.vapi.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"

/* ------------------------------------------------------------------ */
/* 指纹基础：FNV-1a 64 位（P2-1）                                      */
/* ------------------------------------------------------------------ */

/*
 * P2-2：标准 FNV-1a 64 常量。
 * offset basis = 14695981039346656037（20 位）；此前少一位。
 *
 * 注意：这是"配置内容变化指纹"，不是安全哈希；
 * 用于判断配置是否变化，不用于防篡改。
 */
#define FNV64_OFFSET 14695981039346656037ull
#define FNV64_PRIME  1099511628211ull

static uint64_t
fp_update(uint64_t h, const void *data, size_t len)
{
	const uint8_t *p = data;

	for (size_t i = 0; i < len; i++) {
		h ^= p[i];
		h *= FNV64_PRIME;
	}
	return h;
}

/*
 * P2-2：canonical 小端编码器。
 *
 * 主机字节序可能是大端，直接哈希多字节字段的内存表示会因平台而异。
 * 统一按小端逐字节喂入，保证同一配置在不同平台产生同一指纹。
 */
static uint64_t
fp_u16(uint64_t h, uint16_t v)
{
	uint8_t b[2] = { (uint8_t) (v & 0xff), (uint8_t) ((v >> 8) & 0xff) };

	return fp_update(h, b, sizeof(b));
}

static uint64_t
fp_u32(uint64_t h, uint32_t v)
{
	uint8_t b[4] = {
		(uint8_t) (v & 0xff), (uint8_t) ((v >> 8) & 0xff),
		(uint8_t) ((v >> 16) & 0xff), (uint8_t) ((v >> 24) & 0xff),
	};

	return fp_update(h, b, sizeof(b));
}

static uint64_t
fp_u64(uint64_t h, uint64_t v)
{
	return fp_u32(fp_u32(h, (uint32_t) (v & 0xffffffffull)),
		      (uint32_t) (v >> 32));
}

/* ------------------------------------------------------------------ */
/* §4.2 计数开关                                                       */
/* ------------------------------------------------------------------ */

/*
 * VPP binary API：acl_stats_intf_counters_enable（acl.api:493）
 *
 * 功能：开启/关闭 ACL 每规则命中计数。
 * 方向：client -> VPP（autoreply）。
 * 请求：enable（bool）。
 * 注意：全局开关；关闭不清零已有计数；默认关闭。
 */
static vapi_error_e
acl_counters_enable_cb(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		       bool is_last,
		       vapi_payload_acl_stats_intf_counters_enable_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void) ctx;
	(void) is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：acl_stats_intf_counters_enable（acl.api）
 *
 * 功能：全局开启/关闭 ACL 每规则命中计数。
 * 方向：client -> VPP（autoreply）。
 * 请求字段：
 *   enable（bool）true=开启，false=关闭。
 * 应答字段：
 *   retval（i32）0 成功，非 0 为 VPP 侧错误原因；**必须检查**。
 *
 * 使用方法（推荐顺序）：
 *   1. 调用本函数 enable=true；
 *   2. 之后 ACL 规则命中才会在 /acl/<idx>/matches 累加；
 *   3. 关闭后已有计数不清零，只是不再增长。
 *
 * 注意事项：
 *   - 全局开关，影响所有 ACL/OFA 上下文；
 *   - 默认关闭，未开启时快照读到的恒为 0；
 *   - ACL 插件未加载时 vapi_is_msg_available 返回 false，
 *     本函数返回 -ENOTSUP，而不是把 EIO 误报为连接问题；
 *   - vapi_* 返回 VAPI_OK 仅表示传输成功，是否真正生效要看 reply.retval。
 */
int
vpp_sdk_stats_enable_acl_counters(bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_acl_stats_intf_counters_enable *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready() && vpp_sdk_init_once() != 0)
		return -ENODEV;

	/* P1-6：ACL 插件不可用时明确返回 -ENOTSUP */
	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_acl_stats_intf_counters_enable))
		return -ENOTSUP;

	msg = vapi_alloc_acl_stats_intf_counters_enable(vpp_sdk.ctx);
	if (!msg)
		return -ENOMEM;
	msg->payload.enable = enable;

	rv = vapi_acl_stats_intf_counters_enable(vpp_sdk.ctx, msg,
						 acl_counters_enable_cb,
						 &call);
	if (rv != VAPI_OK)
		return -EIO;
	return vpp_sdk_wait(&call);
}

/* ------------------------------------------------------------------ */
/* §4.1.3 ACL 指纹（P1-3 修正字段）                                     */
/* ------------------------------------------------------------------ */

struct acl_probe_ctx {
	struct vpp_call_ctx call;
	uint32_t acl_index;
	bool found;
	uint32_t count;
	uint8_t tag[64];
	uint64_t fingerprint;
};

/*
 * 把单条 acl_rule 规范化写入指纹（P1-3）。
 *
 * 参与字段（以 acl_types.api 为准）：
 *   is_permit, src_prefix, dst_prefix, proto,
 *   srcport_or_icmptype_first/last, dstport_or_icmpcode_first/last,
 *   tcp_flags_mask, tcp_flags_value
 *
 * 注意：
 *   - binary API 没有 is_ipv6 字段；地址族由 prefix.address.af 表达；
 *   - VPP 自身校验 src/dst 的 af 相同（acl.c:329），此处重复校验后只编码一次；
 *   - 逐字段小端展开，禁止 memcpy 结构体。
 */
static uint64_t
fp_acl_rule(uint64_t h, const vapi_payload_acl_details *d, uint32_t idx)
{
	const vapi_type_acl_rule *r = &d->r[idx];
	uint8_t af;
	uint8_t u8v;

	/* 动作 */
	u8v = (uint8_t) r->is_permit;
	h = fp_update(h, &u8v, sizeof(u8v));

	/* 地址族：取 src，校验与 dst 一致后只编码一次 */
	af = (uint8_t) r->src_prefix.address.af;
	u8v = (uint8_t) r->dst_prefix.address.af;
	if (af != u8v)
		af = 0xff;	/* 不一致标记，指纹必然不同 */
	h = fp_update(h, &af, sizeof(af));

	/* src prefix */
	u8v = (uint8_t) r->src_prefix.len;
	h = fp_update(h, &u8v, sizeof(u8v));
	if (r->src_prefix.address.af == ADDRESS_IP4)
		h = fp_update(h, &r->src_prefix.address.un.ip4, 4);
	else if (r->src_prefix.address.af == ADDRESS_IP6)
		h = fp_update(h, &r->src_prefix.address.un.ip6, 16);

	/* dst prefix */
	u8v = (uint8_t) r->dst_prefix.len;
	h = fp_update(h, &u8v, sizeof(u8v));
	if (r->dst_prefix.address.af == ADDRESS_IP4)
		h = fp_update(h, &r->dst_prefix.address.un.ip4, 4);
	else if (r->dst_prefix.address.af == ADDRESS_IP6)
		h = fp_update(h, &r->dst_prefix.address.un.ip6, 16);

	/* L4 */
	u8v = (uint8_t) r->proto;
	h = fp_update(h, &u8v, sizeof(u8v));

	h = fp_u16(h, r->srcport_or_icmptype_first);
	h = fp_u16(h, r->srcport_or_icmptype_last);
	h = fp_u16(h, r->dstport_or_icmpcode_first);
	h = fp_u16(h, r->dstport_or_icmpcode_last);

	h = fp_update(h, &r->tcp_flags_mask, 1);
	h = fp_update(h, &r->tcp_flags_value, 1);
	return h;
}

/*
 * VPP binary API：acl_dump（acl.api:200）的 details 回调。
 * 最后一条以 reply == NULL, is_last == true 回调，必须判空。
 */
static vapi_error_e
acl_probe_cb(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	     vapi_payload_acl_details *reply)
{
	struct acl_probe_ctx *c = arg;

	(void) ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!reply) {
		if (is_last) {
			c->call.retval = 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}
	if (reply->acl_index != c->acl_index)
		return VAPI_OK;

	c->found = true;
	c->count = reply->count;

	/* 标签 */
	memset(c->tag, 0, sizeof(c->tag));
	{
		uint32_t n = sizeof(reply->tag);

		while (n && reply->tag[n - 1] == 0)
			n--;
		memcpy(c->tag, reply->tag, n);
	}

	/* 逐规则规范化（P1-3） */
	{
		uint64_t h = FNV64_OFFSET;

		h = fp_update(h, c->tag, sizeof(c->tag));
		h = fp_u32(h, reply->count);
		for (uint32_t i = 0; i < reply->count; i++)
			h = fp_acl_rule(h, reply, i);
		c->fingerprint = h;
	}
	return VAPI_OK;
}

/* 读取 ACL 配置指纹；返回 0 / -ENOENT / -ENODEV / -EIO。 */
static int
acl_fingerprint(uint32_t acl_index, uint64_t *out)
{
	struct acl_probe_ctx pc = { .acl_index = acl_index };
	vapi_msg_acl_dump *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready() && vpp_sdk_init_once() != 0)
		return -ENODEV;

	/* P1-6：ACL 插件不可用 → -ENOTSUP */
	if (!vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_acl_dump))
		return -ENOTSUP;

	msg = vapi_alloc_acl_dump(vpp_sdk.ctx);
	if (!msg)
		return -ENOMEM;
	msg->payload.acl_index = acl_index;

	rv = vapi_acl_dump(vpp_sdk.ctx, msg, acl_probe_cb, &pc);
	if (rv != VAPI_OK)
		return -EIO;

	ret = vpp_sdk_wait(&pc.call);
	if (ret)
		return ret;
	if (!pc.found)
		return -ENOENT;

	*out = pc.fingerprint;
	return 0;
}

/* ------------------------------------------------------------------ */
/* §4.1.4 policer 指纹（P1-4：policer_dump_v2 按 index）                */
/* ------------------------------------------------------------------ */

struct pol_probe_ctx {
	struct vpp_call_ctx call;
	uint32_t policer_index;
	bool found;
	uint64_t fingerprint;
};

/*
 * VPP binary API：policer_dump_v2（policer.api:212，rpc stream）。
 *
 * 功能：按 policer_index 精确查询配置，返回 policer_details 流。
 * 注意：
 *   - 必须用 v2；v1 只能按 match_name 过滤，无法按 index 定位；
 *   - policer_details 不含 policer_index 字段，故必须由 v2 定址；
 *   - 最后一条 reply == NULL 且 is_last。
 */
static vapi_error_e
policer_probe_cb(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
		 bool is_last, vapi_payload_policer_details *reply)
{
	struct pol_probe_ctx *c = arg;
	uint64_t h = FNV64_OFFSET;

	(void) ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (!reply) {
		if (is_last) {
			c->call.retval = 0;
			c->call.done = true;
		}
		return VAPI_OK;
	}

	/*
	 * 指纹只覆盖【配置字段】。
	 * 排除运行时字段：current_bucket / extended_bucket / current_limit /
	 * extended_limit / last_update_time / scale / *_tokens_per_period
	 * （这些每读一次都会变，见 send_policer_details）。
	 */
	h = fp_update(h, reply->name, sizeof(reply->name));
	h = fp_u64(h, reply->cir);
	h = fp_u64(h, reply->eir);
	h = fp_u64(h, reply->cb);
	h = fp_u64(h, reply->eb);
	h = fp_u32(h, reply->rate_type);
	h = fp_u32(h, reply->round_type);
	h = fp_u32(h, reply->type);
	/* P2-2：逐字段哈希，不整体 memcpy 结构体（避免 padding/布局依赖） */
	h = fp_update(h, &reply->conform_action.type, 1);
	h = fp_update(h, &reply->conform_action.dscp, 1);
	h = fp_update(h, &reply->exceed_action.type, 1);
	h = fp_update(h, &reply->exceed_action.dscp, 1);
	h = fp_update(h, &reply->violate_action.type, 1);
	h = fp_update(h, &reply->violate_action.dscp, 1);
	h = fp_u32(h, reply->color_aware);

	c->found = true;
	c->fingerprint = h;
	return VAPI_OK;
}

static int
policer_fingerprint(uint32_t policer_index, uint64_t *out)
{
	struct pol_probe_ctx pc = { .policer_index = policer_index };
	vapi_msg_policer_dump_v2 *msg;
	vapi_error_e rv;
	int ret;

	if (!vpp_sdk_is_ready() && vpp_sdk_init_once() != 0)
		return -ENODEV;

	/* 能力检查：policer_dump_v2 必须存在 */
	if (!vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_policer_dump_v2))
		return -ENOTSUP;

	msg = vapi_alloc_policer_dump_v2(vpp_sdk.ctx);
	if (!msg)
		return -ENOMEM;
	msg->payload.policer_index = policer_index;

	rv = vapi_policer_dump_v2(vpp_sdk.ctx, msg, policer_probe_cb, &pc);
	if (rv != VAPI_OK)
		return -EIO;

	ret = vpp_sdk_wait(&pc.call);
	if (ret)
		return ret;
	if (!pc.found)
		return -ENOENT;

	*out = pc.fingerprint;
	return 0;
}

/* ------------------------------------------------------------------ */
/* §4.1.2 sdk_revision：经 SDK 的写入计数                              */
/* ------------------------------------------------------------------ */

/*
 * 记录"这个对象最近被本 SDK 写过多少次"。
 *
 * 用途：P1-1 指出配置指纹无法识别"相同配置重建"（VPP 会清零计数）。
 *       只要写入经过本 SDK，就能在这里留下痕迹。
 *
 * 局限（必须文档化）：VPP CLI / 其他客户端的直改不可见。
 */
struct sdk_rev_entry {
	bool used;
	bool is_policer;
	/* v1.6：该对象的唯一写入方是否为本 SDK 进程。只有 true 才可能判"无外部重置" */
	bool sdk_exclusive;
	uint32_t index;
	uint32_t revision;
};

#define VPP_SDK_STATS_MAX_REV 256
static struct sdk_rev_entry g_rev[VPP_SDK_STATS_MAX_REV];
static pthread_mutex_t g_rev_lock = PTHREAD_MUTEX_INITIALIZER;

/*
 * v1.6（P0-1）：只有 sdk_exclusive 的对象才可能在 delta 中被判"无外部重置"。
 * 但注意：即使 sdk_exclusive 为真，ACL 的"相同配置重建"仍会清零计数
 * 而 revision 不变（VPP 不区分"重建"与"更新"）。因此本模块最终仍以
 * 调用方显式 allow_unsafe 为安全闸门——见 delta() 中的说明。
 */
static struct sdk_rev_entry *
rev_find_locked(bool is_policer, uint32_t index)
{
	for (int i = 0; i < VPP_SDK_STATS_MAX_REV; i++)
		if (g_rev[i].used && g_rev[i].is_policer == is_policer &&
		    g_rev[i].index == index)
			return &g_rev[i];
	return NULL;
}

/*
 * 取对象的 (revision, 是否 SDK 独占写入)。
 *
 * v1.6（P0-1）：revision 非 0 仅说明"SDK 写过"，不足以证明
 * "期间无外部重置"。调用方还必须看到 sdk_exclusive == true。
 */
static uint32_t
sdk_revision_of(bool is_policer, uint32_t index, bool *known, bool *exclusive)
{
	struct sdk_rev_entry *e;
	uint32_t rev = 0;
	bool excl = false;

	pthread_mutex_lock(&g_rev_lock);
	e = rev_find_locked(is_policer, index);
	if (e) {
		rev = e->revision;
		excl = e->sdk_exclusive;
	}
	pthread_mutex_unlock(&g_rev_lock);

	if (known)
		*known = (rev != 0);
	if (exclusive)
		*exclusive = excl;
	return rev;
}

/*
 * v1.6（P0-1）：声明对象由本 SDK 独占写入。
 *
 * 语义：调用方能保证除本进程外没有 CLI/其他客户端修改该对象。
 * 只有在这种前提下，"revision 未变 ⇒ 无重置"才成立。
 */
/*
 * P1-3：清空 revision / 独占白名单表。
 *
 * 在新 VPP 会话建立时调用：VPP 重启会清零全部计数器，而 SDK 侧
 * 的 revision 与 exclusive 标记是进程静态表，若不清理，重启后
 * "revision 未变 + 指纹相同"会误判为"可安全求差"。
 *
 * 清空后所有对象 revision=0、不在白名单，delta 一律 -EPERM，
 * 直到调用方重新 claim/write。
 */
void
vpp_sdk_stats_reset_revisions(void)
{
	pthread_mutex_lock(&g_rev_lock);
	memset(g_rev, 0, sizeof(g_rev));
	pthread_mutex_unlock(&g_rev_lock);
}

/*
 * 通知：对象已被本 SDK 写入（P1-1 / P1-6）。
 *
 * v1.6（P0-1）：note_write 只递增 revision，【不】自动把对象加入白名单。
 * 白名单必须由 vpp_sdk_stats_claim_exclusive_write() 显式声明——
 * 因为"SDK 写过"不能推出"没有其他写入方"。
 *
 * 返回：0 成功；-EINVAL 参数非法；-ENOSPC 记录表已满。
 */
int
vpp_sdk_stats_note_write(bool is_policer, uint32_t index)
{
	int rv = 0;

	pthread_mutex_lock(&g_rev_lock);
	{
		struct sdk_rev_entry *e = rev_find_locked(is_policer, index);

		if (e) {
			e->revision++;
			goto out;
		}
	}
	{
		int i;

		for (i = 0; i < VPP_SDK_STATS_MAX_REV; i++)
			if (!g_rev[i].used)
				break;
		if (i == VPP_SDK_STATS_MAX_REV) {
			rv = -ENOSPC;	/* 表满：显式告知 */
			goto out;
		}
		g_rev[i].used = true;
		g_rev[i].is_policer = is_policer;
		g_rev[i].index = index;
		g_rev[i].revision = 1;
		g_rev[i].sdk_exclusive = false;
	}
out:
	pthread_mutex_unlock(&g_rev_lock);
	return rv;
}

int
vpp_sdk_stats_claim_exclusive_write(bool is_policer, uint32_t index)
{
	int rv = 0;

	pthread_mutex_lock(&g_rev_lock);
	{
		struct sdk_rev_entry *e = rev_find_locked(is_policer, index);

		if (e) {
			e->sdk_exclusive = true;
		} else {
			int i;

			for (i = 0; i < VPP_SDK_STATS_MAX_REV; i++)
				if (!g_rev[i].used)
					break;
			if (i == VPP_SDK_STATS_MAX_REV) {
				rv = -ENOSPC;
				goto out;
			}
			g_rev[i].used = true;
			g_rev[i].is_policer = is_policer;
			g_rev[i].index = index;
			g_rev[i].revision = 0;	/* 尚未写入 */
			g_rev[i].sdk_exclusive = true;
		}
	}
out:
	pthread_mutex_unlock(&g_rev_lock);
	return rv;
}

/* ------------------------------------------------------------------ */
/* §4.4 快照                                                            */
/* ------------------------------------------------------------------ */

/*
 * ACL 快照（P0-B：单次 dump 读全向量，计数位于两次指纹之间）。
 *
 * 流程：
 *   ① acl_fingerprint → g1
 *   ② 一次 dump 读 /acl/<idx>/matches 整个向量（全部规则）
 *   ③ acl_fingerprint → g2
 *   ④ g1 == g2 才采用；否则重试
 *   ⑤ 全部成功后才写 out（失败不污染调用方缓冲区）
 */
int
vpp_sdk_stats_acl_snapshot(uint32_t acl_index, vpp_sdk_counter_t *out,
			   uint32_t max_out, uint32_t *n_out)
{
	vpp_sdk_counter_t *tmp = NULL;
	char name[64];
	uint32_t n_elem = 0;
	bool known = false;
	uint32_t rev;
	int attempt;
	int rv = -EAGAIN;

	if (!n_out)
		return -EINVAL;
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	snprintf(name, sizeof(name), "/acl/%u/matches", acl_index);

	for (attempt = 0; attempt < VPP_SDK_STATS_EPOCH_RETRY; attempt++) {
		uint64_t g1 = 0, g2 = 0;
		uint32_t rev_before, rev_after;

		/* ① 读配置指纹 */
		rv = acl_fingerprint(acl_index, &g1);
		if (rv)
			return (rv == -ENOENT) ? -ENOENT : -ENOTSUP;

		/*
		 * P1-4：revision 前后各读一次。
		 * 只读一次会把「窗口内 SDK 写入」后的新 revision 与旧计数配对，
		 * 下一次快照 revision 相同 → delta 少算。前后不一致即重试。
		 */
		rev_before = sdk_revision_of(false, acl_index, &known, NULL);

		/* ② 一次读整向量（含全部规则） */
		rv = vpp_stats_read_vector(vpp_stats_global(), name, &tmp, &n_elem);
		if (rv) {
			free(tmp);
			tmp = NULL;
			if (rv == -EAGAIN)
				continue;
			return rv;
		}

		/* ③ 再读配置指纹 */
		rv = acl_fingerprint(acl_index, &g2);
		if (rv) {
			free(tmp);
			tmp = NULL;
			return (rv == -ENOENT) ? -ENOENT : -ENOTSUP;
		}

		/* ④ 窗口内配置内容或 revision 变化 → 重试 */
		rev_after = sdk_revision_of(false, acl_index, &known, NULL);
		if (g1 != g2 || rev_before != rev_after) {
			free(tmp);
			tmp = NULL;
			rv = -EAGAIN;
			continue;
		}

		/* ⑤ 填充临时结果 */
		{
			uint32_t n = n_elem < max_out ? n_elem : max_out;

			*n_out = n_elem;
			if (out && max_out < n_elem) {
				free(tmp);
				return -ENOSPC;	/* P2-3：不写任何条目 */
			}
			if (!out) {
				free(tmp);
				return 0;
			}
			rev = rev_after;
			for (uint32_t i = 0; i < n; i++) {
				out[i].object_index = acl_index;
				out[i].rule_idx = i;
				out[i].is_policer = 0;
				out[i].generation = g1;
				out[i].sdk_revision = rev;
				out[i].packets = tmp[i].packets;
				out[i].bytes = tmp[i].bytes;
			}
			free(tmp);
			return 0;
		}
	}

	free(tmp);
	return rv;
}

/*
 * policer 快照（P1-3 / P1-5 修复）。
 *
 * 与 ACL 快照同一契约：
 *   - 三色在【同一把 stats 锁】内一次读完（同一目录 epoch 窗口）；
 *   - 指纹前后各读一次，不一致则有限重试；
 *   - 结果先写本地数组，全部成功后一次性复制到 out；
 *   - 任何失败路径 out 不变，n_out 不被修改。
 */
int
vpp_sdk_stats_policer_snapshot(uint32_t policer_idx, vpp_sdk_counter_t out[3],
			       uint32_t *n_out)
{
	static const char *const names[3] = {
		"/net/policer/conform",
		"/net/policer/exceed",
		"/net/policer/violate",
	};
	vpp_sdk_counter_t tmp[3];
	uint32_t rev;
	bool known = false;
	int attempt;
	int rv = -EAGAIN;

	if (!out || !n_out)
		return -EINVAL;
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	for (attempt = 0; attempt < VPP_SDK_STATS_EPOCH_RETRY; attempt++) {
		uint64_t g1 = 0, g2 = 0;
		uint32_t rev_before, rev_after;

		/* ① 配置指纹 */
		rv = policer_fingerprint(policer_idx, &g1);
		if (rv)
			return (rv == -ENOENT) ? -ENOENT : -ENOTSUP;

		/* P1-4：revision 前后各读一次 */
		rev_before = sdk_revision_of(true, policer_idx, &known, NULL);

		/*
		 * ② 三色读取。
		 * get_index 内部自持 g_stats.lock，因此本函数不再包外层锁；
		 * 三次调用各自成锁窗口（P1-5 的"同一锁窗口"改为
		 * "同一 revision+指纹窗口"保证，而非共享一把锁）。
		 */
		for (int i = 0; i < 3; i++) {
			vpp_sdk_stat_value_t v;

			rv = vpp_sdk_stats_get_index(names[i], policer_idx, &v);
			if (rv)
				break;
			tmp[i].object_index = policer_idx;
			tmp[i].rule_idx = (uint32_t) i;
			tmp[i].is_policer = 1;
			tmp[i].generation = g1;
			tmp[i].sdk_revision = rev_before;
			tmp[i].packets = v.packets;
			tmp[i].bytes = v.bytes;
		}
		if (rv)
			return rv;

		/* ③ 再读指纹与 revision */
		rv = policer_fingerprint(policer_idx, &g2);
		if (rv)
			return (rv == -ENOENT) ? -ENOENT : -ENOTSUP;
		rev_after = sdk_revision_of(true, policer_idx, &known, NULL);

		if (g1 != g2 || rev_before != rev_after) {
			rv = -EAGAIN;
			continue;	/* 配置/revision 在窗口内变化：重试 */
		}

		/* ④ 全部成功后才提交 */
		rev = rev_after;
		for (int i = 0; i < 3; i++)
			tmp[i].sdk_revision = rev;
		memcpy(out, tmp, sizeof(tmp));
		*n_out = 3;
		return 0;
	}

	return rv;
}

/* ------------------------------------------------------------------ */
/* §4.4 差值（P1-1：不可靠时拒绝）                                       */
/* ------------------------------------------------------------------ */

/*
 * delta 的公共实现已移至 vpp_sdk_stats_delta.c（P2-1：产品与单测共用）。
 * 这里只提供白名单查询回调。
 */
static bool
sdk_exclusive_cb(bool is_policer, uint32_t index)
{
	bool excl = false, known = false;

	(void) sdk_revision_of(is_policer, index, &known, &excl);
	return excl;
}

int
vpp_sdk_stats_delta(const vpp_sdk_counter_t *before, uint32_t n_before,
		    const vpp_sdk_counter_t *after, uint32_t n_after,
		    vpp_sdk_counter_t *delta, uint32_t capacity,
		    uint32_t *n_delta, bool allow_unsafe)
{
	return vpp_stats_delta_impl(before, n_before, after, n_after, delta,
				    capacity, n_delta, allow_unsafe,
				    sdk_exclusive_cb);
}

/*
 * 读取单个 ACL 规则的计数。
 *
 * 实现说明（P0-B）：
 *   为避免逐规则 ls+dump 造成 N 次全量读，本函数内部用一次
 *   vpp_stats_read_vector() 读取整个 /acl/<idx>/matches 向量，
 *   再取第 rule_idx 项。因此多次调用同一 ACL 的不同规则时，
 *   每次都会读全向量——调用方若需全部规则，请直接用
 *   vpp_sdk_stats_acl_snapshot()。
 */
int
vpp_sdk_stats_acl_rule(uint32_t acl_index, uint32_t rule_idx,
		       uint64_t *packets, uint64_t *bytes)
{
	vpp_sdk_counter_t *arr = NULL;
	uint32_t n = 0;
	char name[64];
	int rv;

	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	snprintf(name, sizeof(name), "/acl/%u/matches", acl_index);
	rv = vpp_stats_read_vector(vpp_stats_global(), name, &arr, &n);
	if (rv)
		return rv == -EAGAIN ? -EAGAIN :
		       rv == -ENOENT ? -ENOENT : rv;

	if (rule_idx >= n) {
		free(arr);
		return -ERANGE;
	}
	if (packets)
		*packets = arr[rule_idx].packets;
	if (bytes)
		*bytes = arr[rule_idx].bytes;
	free(arr);
	return 0;
}
