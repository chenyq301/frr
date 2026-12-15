/*
 * vpp_sdk_route.c - route / nbr 模块（VRF / FIB / 邻居）业务实现。
 *
 * 分层位置：
 *   hsl / hsai
 *     -> vpp_sdk_table_* / route_* / nbr_*（本文件，公共 API）
 *       -> vapi_xxx()（libvapiclient 生成函数）
 *
 * 本文件包含 <vapi/...>，只在 libvppsdk 内部编译；公共头
 * include/vpp_sdk.h 只暴露中性类型。
 *
 * 对象与键：
 *   table : (table_id, ipv6)
 *   route : (table_id, ipv6, prefix)   路径集整体替换
 *   nbr   : (ipv6, ip, sw_if_index)    VPP 邻居键含接口
 *
 * 并发与错误约定（与 if 模块一致）：
 *   - 公共函数先加锁、检查 ready，再调用内部实现；
 *   - 内部实现不加锁，返回 VPP retval、VPP_SDK_ERR 或 -EINVAL/-ENOENT；
 *   - 所有 VPP 负值原样返回，便于上层按 vnet 错误码处理。
 */
#include "vpp_sdk_route.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_if.h"
#include "vpp_sdk_if_vapi.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * 生成 vapi 头文件（必须与目标 VPP 二进制同版本，生产基线 v26.10）。
 *
 * ip.api          : ip_table_add_del_v2 / ip_table_dump /
 *                   ip_route_add_del / ip_route_v2_dump
 * ip_neighbor.api : ip_neighbor_add_del / ip_neighbor_dump
 * fib_types.api   : fib_path 等纯类型（无消息 ID）
 */
#include <vapi/ip_types.api.vapi.h>
#include <vapi/fib_types.api.vapi.h>
#include <vapi/ip.api.vapi.h>
#include <vapi/ip_neighbor.api.vapi.h>

/*
 * 本文件用到的 vapi 消息 ID 定义。
 *
 * 注意：
 *   - DEFINE_VAPI_MSG_IDS_IP_API_JSON 已在 vpp_sdk_if.c 定义，
 *     **这里绝不能重复定义**（重复会导致链接失败或消息 ID 错乱）；
 *   - ip_neighbor.api 只有本文件使用，因此在这里定义一次。
 */
DEFINE_VAPI_MSG_IDS_IP_NEIGHBOR_API_JSON;

/*
 * 影子表实现见 vpp_sdk_route_shadow.c：
 *   - 单独成文件是为了让单测（tests/test_route.c）不依赖 vapi；
 *   - 本文件只做调用，不直接操作影子表内部结构。
 */

/* ================================================================== *
 * 内部工具
 * ================================================================== */

/*
 * 填充 vapi 地址结构。
 *
 * vapi_type_address = { af, un[discriminator=af] }：
 *   IPv4 写 un.ip4，IPv6 写 un.ip6。
 */
static void fill_address(vapi_type_address *out, bool ipv6,
			 const uint8_t addr[16])
{
	memset(out, 0, sizeof(*out));
	if (ipv6) {
		out->af = ADDRESS_IP6;
		memcpy(out->un.ip6, addr, 16);
	} else {
		out->af = ADDRESS_IP4;
		memcpy(out->un.ip4, addr, 4);
	}
}

/* 从 vapi 地址取出 16 字节地址；返回 true 表示 IPv6。 */
static bool take_address(const vapi_type_address *in, uint8_t addr[16])
{
	memset(addr, 0, 16);
	if (in->af == ADDRESS_IP6) {
		memcpy(addr, in->un.ip6, 16);
		return true;
	}
	memcpy(addr, in->un.ip4, 4);
	return false;
}

/* 路径类型映射：SDK -> VPP。 */
static vapi_enum_fib_path_type map_path_type(enum vpp_sdk_path_type type)
{
	switch (type) {
	case VPP_SDK_PATH_DROP:
		return FIB_API_PATH_TYPE_DROP;
	case VPP_SDK_PATH_LOCAL:
		return FIB_API_PATH_TYPE_LOCAL;
	case VPP_SDK_PATH_ICMP_UNREACH:
		return FIB_API_PATH_TYPE_ICMP_UNREACH;
	case VPP_SDK_PATH_ICMP_PROHIBIT:
		return FIB_API_PATH_TYPE_ICMP_PROHIBIT;
	case VPP_SDK_PATH_NORMAL:
	default:
		return FIB_API_PATH_TYPE_NORMAL;
	}
}

/* 路径类型映射：VPP -> SDK（dump 用）。 */
static enum vpp_sdk_path_type unmap_path_type(vapi_enum_fib_path_type type)
{
	switch (type) {
	case FIB_API_PATH_TYPE_DROP:
		return VPP_SDK_PATH_DROP;
	case FIB_API_PATH_TYPE_LOCAL:
		return VPP_SDK_PATH_LOCAL;
	case FIB_API_PATH_TYPE_ICMP_UNREACH:
		return VPP_SDK_PATH_ICMP_UNREACH;
	case FIB_API_PATH_TYPE_ICMP_PROHIBIT:
		return VPP_SDK_PATH_ICMP_PROHIBIT;
	default:
		return VPP_SDK_PATH_NORMAL;
	}
}

/* ================================================================== *
 * table（VRF）
 * ================================================================== */

/* ip_table_add_del_v2 的应答回调。 */
static vapi_error_e table_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				     vapi_error_e rv, bool is_last,
				     vapi_payload_ip_table_add_del_v2_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * 内部实现：增删 IP 表。调用方已持锁并确认 ready。
 *
 * 注意：
 *   - create_mfib=false：不建组播 FIB，减少内存；
 *   - VPP 允许同一个表多次 add（幂等）；
 *   - 表非空时 delete 返回 VPP 错误（通常 -EBUSY），原样返回。
 */
static int table_add_del(uint32_t table_id, bool ipv6, const char *name,
			 bool is_add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_ip_table_add_del_v2 *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_table_add_del_v2
	 *
	 * 功能：
	 *   创建或删除一个 IP 表（VRF）。同一个 table_id 可重复创建（幂等）。
	 *
	 * 消息方向：
	 *   client -> VPP（request），VPP -> client（autoreply）。
	 *
	 * 请求字段：
	 *   table.table_id : 表 ID；0 是默认表，本函数不处理；
	 *   table.is_ip6   : 是否 IPv6 表（同一 ID 的 v4/v6 是两个对象）；
	 *   table.name     : 表名（可为空，VPP 自动命名）；
	 *   create_mfib    : 是否同时建组播 FIB；本项目固定 false；
	 *   is_add         : true=创建，false=删除。
	 *
	 * 应答：
	 *   retval：0 成功；非 0 为 vnet 错误码（表非空删除等）。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_table_add_del_v2(ctx) -> 填 payload ->
	 *   vapi_ip_table_add_del_v2(ctx, msg, cb, &call) -> vpp_sdk_wait()。
	 *
	 * 注意事项：
	 *   - table_id=0 不可删除（外部已拦），也不建议重复添加；
	 *   - 删除非空表时 VPP 会连带删除表内路由（不是错误）；
	 *   - 必须已连接 VPP（调用方保证 vpp_sdk_is_ready）。
	 */
	msg = vapi_alloc_ip_table_add_del_v2(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("ip_table_add_del_v2: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.table.table_id = table_id;
	msg->payload.table.is_ip6 = ipv6;
	if (name && name[0])
		snprintf((char *)msg->payload.table.name,
			 sizeof(msg->payload.table.name), "%s", name);
	msg->payload.create_mfib = false;
	msg->payload.is_add = is_add;

	rv = vapi_ip_table_add_del_v2(vpp_sdk.ctx, msg, table_add_del_cb,
				      &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_table_add_del_v2: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* ip_table_dump 回调上下文。 */
struct table_dump_ctx {
	struct vpp_call_ctx call;
	uint32_t want_id;
	bool want_ipv6;
	bool found;
};

/* ip_table_details 回调：只关心目标表是否存在。 */
static vapi_error_e table_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_ip_table_details *reply)
{
	struct table_dump_ctx *d = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		d->call.retval = VPP_SDK_ERR;
		d->call.done = true;
		return VAPI_OK;
	}
	/* 最后一条为 control_ping_reply，reply == NULL。 */
	if (reply && reply->table.table_id == d->want_id &&
	    reply->table.is_ip6 == d->want_ipv6)
		d->found = true;
	if (is_last)
		d->call.done = true;
	return VAPI_OK;
}

/* 内部实现：查询表是否存在。 */
static int table_exists(uint32_t table_id, bool ipv6, bool *exists)
{
	struct table_dump_ctx d = {0};
	vapi_msg_ip_table_dump *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_table_dump / ip_table_details
	 *
	 * 功能：
	 *   遍历 VPP 中所有 IP 表，用于判断指定表是否存在。
	 *
	 * 消息方向：
	 *   client -> VPP（dump），VPP -> client（ip_table_details 多条 +
	 *   control_ping_reply 结束）。
	 *
	 * 请求字段：
	 *   client_index / context：vapi 自动填。
	 *
	 * 应答（ip_table_details）：
	 *   table.table_id / table.is_ip6 / table.name。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_table_dump(ctx) -> vapi_ip_table_dump(ctx, msg, cb, &d)
	 *   -> vpp_sdk_wait()。
	 *
	 * 注意事项：
	 *   - 最后一条是 control_ping_reply，回调里 reply == NULL、is_last=1，
	 *     必须判空后再把 done 置 true；
	 *   - 本 SDK 只用它做"存在性"判断，不缓存全表。
	 */
	msg = vapi_alloc_ip_table_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("ip_table_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	d.want_id = table_id;
	d.want_ipv6 = ipv6;

	rv = vapi_ip_table_dump(vpp_sdk.ctx, msg, table_dump_cb, &d);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_table_dump: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&d.call);
	if (rv)
		return rv;
	*exists = d.found;
	return 0;
}

int vpp_sdk_table_add(uint32_t table_id, bool ipv6, const char *name)
{
	int rv;

	/* table_id=0 是默认表，恒存在，无需下发。 */
	if (table_id == 0)
		return 0;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = table_add_del(table_id, ipv6, name, true);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_table_del(uint32_t table_id, bool ipv6)
{
	int rv;

	if (table_id == 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = table_add_del(table_id, ipv6, NULL, false);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_table_exists(uint32_t table_id, bool ipv6, bool *exists)
{
	int rv;

	if (!exists)
		return -EINVAL;
	/* 默认表恒存在，不询问 VPP。 */
	if (table_id == 0) {
		*exists = true;
		return 0;
	}

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = table_exists(table_id, ipv6, exists);
	vpp_sdk_unlock();
	return rv;
}

/* ================================================================== *
 * route（FIB）
 * ================================================================== */

/* ip_route_add_del 应答回调。 */
static vapi_error_e route_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				     vapi_error_e rv, bool is_last,
				     vapi_payload_ip_route_add_del_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * 内部实现：下发或删除一条路由。调用方已持锁。
 *
 * 参数：
 *   table_id : 目标表；
 *   pfx      : 已解析前缀；
 *   paths    : 路径数组（is_add=false 时可为 NULL）；
 *   n_paths  : 路径数量（is_add=false 时传 0）。
 *
 * 实现要点：
 *   - is_add=true, is_multipath=false = "整体替换该前缀的路径集"，
 *     天然是 upsert；
 *   - is_add=false 且 n_paths=0 = 删除该前缀全部路径；
 *   - rpf_id 填 ~0 表示"未指定"；
 *   - vapi_alloc_ip_route_add_del(ctx, n) 会自动把 n_paths 置为 n，
 *     路径数组按需分配，无需手工设置。
 */
static int route_add_del(uint32_t table_id, bool ipv6,
			 const struct vpp_route_addr *pfx,
			 const struct vpp_sdk_route_path *paths,
			 uint8_t n_paths, bool is_add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_ip_route_add_del *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_route_add_del
	 *
	 * 功能：
	 *   添加/删除一条前缀路由；is_multipath=false 时表示"整体替换
	 *   该前缀的路径集"（先删旧路径再装新路径），因此天然是 upsert。
	 *
	 * 消息方向：
	 *   client -> VPP（request），VPP -> client（ip_route_add_del_reply）。
	 *
	 * 请求字段：
	 *   is_add       : true=添加，false=删除；
	 *   is_multipath : false=替换整个路径集；true=只增删部分路径
	 *                  （本项目固定 false）；
	 *   route.table_id   : 目标 VRF 表；
	 *   route.prefix     : {address, len}，主机位必须为 0（外部已校验）；
	 *   route.n_paths    : 路径数量；删除时置 0 表示删全部；
	 *   route.paths[i]   : 路径：
	 *       type       : NORMAL/DROP/LOCAL/ICMP_*；
	 *       flags      : 保留标志，通常 NONE；
	 *       proto      : 下一跳地址族（IP4/IP6），DROP 时忽略；
	 *       nh.address : 下一跳地址（union，按 ipv6 写 ip6/ip4）；
	 *       sw_if_index: 出接口；0 表示由 VPP 递归解析；
	 *       weight     : ECMP 权重，0 视为 1；
	 *       preference : 优先级；
	 *       rpf_id     : 填 ~0 表示未指定；
	 *       n_labels   : 0（不支持 MPLS）。
	 *
	 * 应答：
	 *   retval：0 成功；非 0 为 vnet 错误码（接口不可达、消息不匹配等）。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_route_add_del(ctx, n)（会自动设置 n_paths）-> 填路径
	 *   -> vapi_ip_route_add_del(ctx, msg, cb, &call) -> vpp_sdk_wait()。
	 *
	 * 注意事项：
	 *   - 下一跳不可达不会报错，VPP 会保持 recursive 状态待解析；
	 *   - sw_if_index 非 0 时 VPP 会校验可达性，不可达则报错；
	 *   - DROP 类型只填 type，不填 proto/nh；
	 *   - 删除某前缀时不要带路径（n_paths=0）。
	 */
	msg = vapi_alloc_ip_route_add_del(vpp_sdk.ctx, is_add ? n_paths : 0);
	if (!msg) {
		vpp_sdk_set_error("ip_route_add_del: alloc failed");
		return VPP_SDK_ERR;
	}

	msg->payload.is_add = is_add;
	msg->payload.is_multipath = false;
	msg->payload.route.table_id = table_id;
	fill_address(&msg->payload.route.prefix.address, ipv6, pfx->addr);
	msg->payload.route.prefix.len = pfx->len;

	for (uint32_t i = 0; is_add && i < n_paths; i++) {
		const struct vpp_sdk_route_path *p = &paths[i];
		vapi_type_fib_path *vp = &msg->payload.route.paths[i];
		struct vpp_route_addr nh;

		memset(vp, 0, sizeof(*vp));
		vp->type = map_path_type(p->type);
		vp->flags = FIB_API_PATH_FLAG_NONE;
		vp->sw_if_index = p->sw_if_index;
		vp->weight = p->weight ? p->weight : 1;
		vp->preference = p->preference;
		vp->rpf_id = ~0u;
		vp->n_labels = 0;

		/* DROP/LOCAL 等类型不需要下一跳。 */
		if (p->type != VPP_SDK_PATH_NORMAL)
			continue;

		if (vpp_route_parse_addr(p->nh, ipv6, &nh) != 0) {
			vpp_sdk_set_error("route: invalid nexthop '%s'",
					  p->nh);
			return -EINVAL;
		}
		vp->proto = ipv6 ? FIB_API_PATH_NH_PROTO_IP6
				 : FIB_API_PATH_NH_PROTO_IP4;
		/*
		 * 注意：fib_path_nh.address 是 union（不是 address 结构），
		 * 所以这里不能复用 fill_address()，直接写成员。
		 */
		if (ipv6)
			memcpy(vp->nh.address.ip6, nh.addr, 16);
		else
			memcpy(vp->nh.address.ip4, nh.addr, 4);
	}

	rv = vapi_ip_route_add_del(vpp_sdk.ctx, msg, route_add_del_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_route_add_del: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* 公共入口的前置校验：前缀文本 + 路径数组。返回解析后的前缀。 */
static int route_precheck(const char *prefix, bool ipv6,
			  const struct vpp_sdk_route_path *paths,
			  uint8_t n_paths, bool is_add,
			  struct vpp_route_addr *pfx)
{
	if (!prefix)
		return -EINVAL;
	if (vpp_route_parse_prefix(prefix, pfx) != 0)
		return -EINVAL;
	/* 前缀地址族必须与调用方声明一致。 */
	if (pfx->af != (ipv6 ? VPP_ROUTE_AF6 : VPP_ROUTE_AF4))
		return -EINVAL;

	if (!is_add)
		return 0;

	if (!paths || n_paths < 1 || n_paths > VPP_SDK_ROUTE_MAX_PATHS)
		return -EINVAL;
	for (uint8_t i = 0; i < n_paths; i++) {
		/* NORMAL 路径必须给出下一跳文本。 */
		if (paths[i].type == VPP_SDK_PATH_NORMAL && !paths[i].nh[0])
			return -EINVAL;
	}
	return 0;
}

int vpp_sdk_route_set(uint32_t table_id, bool ipv6, const char *prefix,
		      const struct vpp_sdk_route_path *paths, uint8_t n_paths)
{
	struct vpp_route_addr pfx;
	int rv;

	rv = route_precheck(prefix, ipv6, paths, n_paths, true, &pfx);
	if (rv)
		return rv;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = route_add_del(table_id, ipv6, &pfx, paths, n_paths, true);
	if (rv == 0) {
		vpp_route_shadow_record(table_id, ipv6, pfx.addr, pfx.len,
					n_paths);
		vpp_sdk_clear_error();
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_route_del(uint32_t table_id, bool ipv6, const char *prefix)
{
	struct vpp_route_addr pfx;
	int rv;

	rv = route_precheck(prefix, ipv6, NULL, 0, false, &pfx);
	if (rv)
		return rv;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = route_add_del(table_id, ipv6, &pfx, NULL, 0, false);
	if (rv == 0) {
		vpp_route_shadow_forget(table_id, ipv6, pfx.addr, pfx.len);
		vpp_sdk_clear_error();
	}
	vpp_sdk_unlock();
	return rv;
}

/* ip_route_v2_dump 回调上下文（单条查询与遍历共用）。 */
struct route_dump_ctx {
	struct vpp_call_ctx call;
	bool ipv6;
	vpp_sdk_route_cb_t cb;
	void *cb_arg;
	/* 单条查询模式。 */
	bool want_one;
	uint8_t want[16];
	uint8_t want_len;
	bool found;
	struct vpp_sdk_route_info *one_out;
	/* 遍历模式。 */
	uint32_t count;
	bool stop;
};

/* 把一条 vapi 路由转换成 SDK 结构。 */
static void route_from_vapi(const vapi_type_ip_route_v2 *r,
			    struct vpp_sdk_route_info *out)
{
	struct vpp_route_addr pfx;
	bool ipv6;
	uint32_t n;

	memset(out, 0, sizeof(*out));
	memset(&pfx, 0, sizeof(pfx));
	ipv6 = take_address(&r->prefix.address, pfx.addr);
	pfx.af = ipv6 ? VPP_ROUTE_AF6 : VPP_ROUTE_AF4;
	pfx.len = r->prefix.len;

	out->table_id = r->table_id;
	out->ipv6 = ipv6;
	out->stats_index = r->stats_index;
	vpp_route_format_prefix(&pfx, out->prefix, sizeof(out->prefix));

	n = r->n_paths;
	if (n > VPP_SDK_ROUTE_MAX_PATHS)
		n = VPP_SDK_ROUTE_MAX_PATHS;
	out->n_paths = (uint8_t)n;
	for (uint32_t i = 0; i < n; i++) {
		const vapi_type_fib_path *vp = &r->paths[i];
		struct vpp_sdk_route_path *p = &out->paths[i];

		p->type = unmap_path_type(vp->type);
		p->sw_if_index = vp->sw_if_index;
		p->weight = vp->weight;
		p->preference = vp->preference;
		/* 同上：fib_path_nh.address 是 union，直接取成员。 */
		if (vp->type == FIB_API_PATH_TYPE_NORMAL)
			vpp_route_format_addr(ipv6, vp->nh.address.ip6, p->nh,
					      sizeof(p->nh));
	}
}

/* ip_route_v2_details 回调。 */
static vapi_error_e route_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_ip_route_v2_details *reply)
{
	struct route_dump_ctx *d = arg;
	struct vpp_sdk_route_info info;
	struct vpp_route_addr pfx;

	(void)ctx;
	if (rv != VAPI_OK) {
		d->call.retval = VPP_SDK_ERR;
		d->call.done = true;
		return VAPI_OK;
	}
	/* 最后一条为 control_ping_reply（reply == NULL），必须判空。 */
	if (reply && !d->stop) {
		memset(&pfx, 0, sizeof(pfx));
		pfx.af = take_address(&reply->route.prefix.address, pfx.addr)
				 ? VPP_ROUTE_AF6
				 : VPP_ROUTE_AF4;
		pfx.len = reply->route.prefix.len;

		if (d->want_one) {
			if (pfx.af == (d->ipv6 ? VPP_ROUTE_AF6
					       : VPP_ROUTE_AF4) &&
			    pfx.len == d->want_len &&
			    memcmp(pfx.addr, d->want, d->ipv6 ? 16 : 4) == 0) {
				route_from_vapi(&reply->route, &info);
				if (d->one_out)
					*d->one_out = info;
				d->found = true;
				d->stop = true;
			}
		} else {
			route_from_vapi(&reply->route, &info);
			d->count++;
			if (d->cb && !d->cb(&info, d->cb_arg))
				d->stop = true;
		}
	}
	/*
	 * 只有 is_last 才能置 done：dump 是流式的，提前返回会让
	 * vpp_sdk_wait 释放栈上的 d，后续 details 回调就会访问已失效
	 * 的内存（实测会 segfault）。stop 只表示"不再处理"，不表示结束。
	 */
	if (is_last)
		d->call.done = true;
	return VAPI_OK;
}

/* 内部实现：启动一次 ip_route_v2_dump 并等待完成。 */
static int route_dump_start(struct route_dump_ctx *d, uint32_t table_id,
			    bool ipv6)
{
	vapi_msg_ip_route_v2_dump *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_route_v2_dump / ip_route_v2_details
	 *
	 * 功能：
	 *   遍历指定表的全部路由。用 v2（而非 v1）是为了拿到 src 字段，
	 *   且字段顺序更稳定。
	 *
	 * 消息方向：
	 *   client -> VPP（dump），VPP -> client（ip_route_v2_details 多条 +
	 *   control_ping_reply 结束）。
	 *
	 * 请求字段：
	 *   src              : fib_source_t；0（FIB_SOURCE_CLI）表示不按来源
	 *                      过滤，返回全部，与 vppctl "show ip fib" 一致；
	 *   table.table_id   : 目标表；
	 *   table.is_ip6     : 地址族。
	 *
	 * 应答（ip_route_v2_details）：
	 *   route.table_id / prefix / n_paths / stats_index / paths[]。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_route_v2_dump(ctx) -> 填 payload ->
	 *   vapi_ip_route_v2_dump(ctx, msg, cb, d) -> vpp_sdk_wait()。
	 *
	 * 注意事项（重要）：
	 *   - 结果包含 VPP 内建项（0.0.0.0/0 drop、接口地址的 /32 local）；
	 *   - 最后一条 control_ping_reply 的 reply 为 NULL，必须判空；
	 *   - dump 是流式的：回调里只有 is_last 才能置 done，否则等待方
	 *     释放上下文后仍会有 details 回调，访问已失效内存（会崩溃）；
	 *   - stop 只表示"不再处理"，不表示结束。
	 */
	msg = vapi_alloc_ip_route_v2_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("ip_route_v2_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.src = 0;
	msg->payload.table.table_id = table_id;
	msg->payload.table.is_ip6 = ipv6;

	rv = vapi_ip_route_v2_dump(vpp_sdk.ctx, msg, route_dump_cb, d);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_route_v2_dump: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&d->call);
}

int vpp_sdk_route_get(uint32_t table_id, bool ipv6, const char *prefix,
		      struct vpp_sdk_route_info *out)
{
	struct vpp_route_addr pfx;
	struct route_dump_ctx d = {0};
	int rv;

	rv = route_precheck(prefix, ipv6, NULL, 0, false, &pfx);
	if (rv)
		return rv;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	d.ipv6 = ipv6;
	d.want_one = true;
	memcpy(d.want, pfx.addr, 16);
	d.want_len = pfx.len;
	d.one_out = out;
	rv = route_dump_start(&d, table_id, ipv6);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	return d.found ? 0 : -ENOENT;
}

int vpp_sdk_route_dump(uint32_t table_id, bool ipv6,
		       vpp_sdk_route_cb_t cb, void *arg)
{
	struct route_dump_ctx d = {0};
	int rv;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	d.ipv6 = ipv6;
	d.cb = cb;
	d.cb_arg = arg;
	rv = route_dump_start(&d, table_id, ipv6);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	return (int)d.count;
}

/*
 * flush：先 dump 收集，再逐条删除。
 *
 * 不能边 dump 边删：VPP 的 dump 是在同一请求里流式返回的，
 * 中途修改 FIB 可能导致遍历指针失效。
 */
struct route_flush_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_route_info *items;
	uint32_t max;
	uint32_t n;
	bool overflow;
};

/* 判断某条路由是否应当被 flush 保留。 */
static bool flush_keep(const struct vpp_sdk_route_info *r)
{
	/* 默认路由由 VPP 内建维护，删了会破坏 drop 行为。 */
	if (strcmp(r->prefix, "0.0.0.0/0") == 0 ||
	    strcmp(r->prefix, "::/0") == 0)
		return true;

	/* 接口地址对应的 local 路由（/32 或 /128），删了会丢接口地址。 */
	for (uint8_t i = 0; i < r->n_paths; i++)
		if (r->paths[i].type == VPP_SDK_PATH_LOCAL)
			return true;

	return false;
}

/* ip_route_v2_details 回调（flush 收集阶段）。 */
static vapi_error_e route_flush_cb(struct vapi_ctx_s *ctx, void *arg,
				   vapi_error_e rv, bool is_last,
				   vapi_payload_ip_route_v2_details *reply)
{
	struct route_flush_ctx *f = arg;
	struct vpp_sdk_route_info info;

	(void)ctx;
	if (rv != VAPI_OK) {
		f->call.retval = VPP_SDK_ERR;
		f->call.done = true;
		return VAPI_OK;
	}
	if (reply) {
		route_from_vapi(&reply->route, &info);
		if (!flush_keep(&info)) {
			if (f->n < f->max)
				f->items[f->n++] = info;
			else
				f->overflow = true;
		}
	}
	if (is_last)
		f->call.done = true;
	return VAPI_OK;
}

int vpp_sdk_route_flush(uint32_t table_id, bool ipv6)
{
	struct route_flush_ctx f = {0};
	vapi_msg_ip_route_v2_dump *msg;
	vapi_error_e vrv;
	int rv, deleted = 0;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}

	f.max = 4096;
	f.items = calloc(f.max, sizeof(*f.items));
	if (!f.items) {
		vpp_sdk_unlock();
		return -ENOMEM;
	}

	/*
	 * VPP binary API：ip_route_v2_dump（flush 收集阶段）
	 *
	 * 功能：
	 *   遍历表的全部路由，收集"可删除"的项，稍后再逐条删除。
	 *
	 * 消息方向 / 请求字段 / 应答：
	 *   与 route_dump_start 里的同一 API 相同（src=0 表示不按来源过滤，
	 *   table 指定目标表）。
	 *
	 * 注意事项：
	 *   - 不能在 dump 回调里直接删除，否则 FIB 遍历指针可能失效；
	 *   - 收集阶段保留 0.0.0.0/0、::/0 与 LOCAL 路径（接口地址）；
	 *   - 容器容量 4096，超出部分只告警不删除。
	 */
	msg = vapi_alloc_ip_route_v2_dump(vpp_sdk.ctx);
	if (!msg) {
		free(f.items);
		vpp_sdk_set_error("ip_route_v2_dump: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	/* 同 route_dump_start：ip_route_v2_dump，src=0 表示不按来源过滤。
	 * 这里用独立的收集回调 route_flush_cb，先收集再删除 —— 不能边
	 * dump 边删，否则 FIB 遍历指针可能失效。 */
	msg->payload.src = 0;
	msg->payload.table.table_id = table_id;
	msg->payload.table.is_ip6 = ipv6;
	vrv = vapi_ip_route_v2_dump(vpp_sdk.ctx, msg, route_flush_cb, &f);
	if (vrv != VAPI_OK) {
		free(f.items);
		vpp_sdk_set_error("ip_route_v2_dump: send failed: %d",
				  (int)vrv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&f.call);
	if (rv) {
		free(f.items);
		vpp_sdk_unlock();
		return rv;
	}

	for (uint32_t i = 0; i < f.n; i++) {
		struct vpp_route_addr pfx;

		if (vpp_route_parse_prefix(f.items[i].prefix, &pfx) != 0)
			continue;
		if (route_add_del(table_id, ipv6, &pfx, NULL, 0, false) == 0) {
			vpp_route_shadow_forget(table_id, ipv6, pfx.addr,
						pfx.len);
			deleted++;
		}
	}

	if (f.overflow)
		vpp_sdk_warn("route_flush: 表 %u 超过 %u 条，剩余未删除",
			     table_id, f.max);

	free(f.items);
	vpp_sdk_unlock();
	vpp_sdk_clear_error();
	return deleted;
}

/* ================================================================== *
 * nbr（ARP / ND）
 * ================================================================== */

/* ip_neighbor_add_del 应答回调。 */
static vapi_error_e nbr_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				   vapi_error_e rv, bool is_last,
				   vapi_payload_ip_neighbor_add_del_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * 内部实现：增删邻居。调用方已持锁。
 *
 * 注意：
 *   - VPP 的邻居键是 (sw_if_index, af, ip)，删除必须带同一接口；
 *   - mac 可为 NULL（删除时无需 MAC）；
 *   - flags 映射到 ip_neighbor_flags（STATIC / NO_FIB_ENTRY）。
 */
static int nbr_add_del(bool ipv6, const struct vpp_route_addr *ip,
		       const uint8_t mac[6], uint32_t sw_if_index,
		       uint8_t flags, bool is_add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_ip_neighbor_add_del *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_neighbor_add_del
	 *
	 * 功能：
	 *   添加/删除一条静态邻居（IPv4=ARP，IPv6=ND）。
	 *
	 * 消息方向：
	 *   client -> VPP（request），VPP -> client（autoreply）。
	 *
	 * 请求字段：
	 *   is_add            : true=添加，false=删除；
	 *   neighbor.sw_if_index : 出接口索引（**在键里**，删除时必须一致）；
	 *   neighbor.flags    : STATIC / NO_FIB_ENTRY（映射自 VPP_SDK_NBR_F_*）；
	 *   neighbor.mac_address : 邻居 MAC，删除时可全 0；
	 *   neighbor.ip_address  : {af, un}。
	 *
	 * 应答：
	 *   retval：0 成功；-ENXIO 表示邻居不存在（删除时按幂等处理）。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_neighbor_add_del(ctx) -> 填 payload ->
	 *   vapi_ip_neighbor_add_del(ctx, msg, cb, &call) -> vpp_sdk_wait()。
	 *
	 * 注意事项：
	 *   - sw_if_index 必须是有效接口，0 会被拒绝（外部已拦）；
	 *   - 未置 NO_FIB_ENTRY 时 VPP 会同时生成 /32（或 /128）主机路由；
	 *   - 接口未使能 IPv6 时，ND 会失败（返回 vnet 错误码）；
	 *   - 全 0 MAC 视为非法（外部已拦）。
	 */
	msg = vapi_alloc_ip_neighbor_add_del(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("ip_neighbor_add_del: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.is_add = is_add;
	msg->payload.neighbor.sw_if_index = sw_if_index;
	msg->payload.neighbor.flags = 0;
	if (flags & VPP_SDK_NBR_F_STATIC)
		msg->payload.neighbor.flags |= IP_API_NEIGHBOR_FLAG_STATIC;
	if (flags & VPP_SDK_NBR_F_NO_FIB)
		msg->payload.neighbor.flags |= IP_API_NEIGHBOR_FLAG_NO_FIB_ENTRY;
	if (mac)
		memcpy(msg->payload.neighbor.mac_address, mac, 6);
	fill_address(&msg->payload.neighbor.ip_address, ipv6, ip->addr);

	rv = vapi_ip_neighbor_add_del(vpp_sdk.ctx, msg, nbr_add_del_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_neighbor_add_del: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

int vpp_sdk_nbr_set(uint32_t table_id, bool ipv6, const char *ip,
		    const uint8_t mac[6], uint32_t sw_if_index, uint8_t flags)
{
	struct vpp_route_addr na;
	static const uint8_t zero_mac[6];
	int rv;

	(void)table_id; /* 仅作语义标注：VPP 通过 sw_if_index 反查 VRF */

	if (!ip || !mac)
		return -EINVAL;
	/* sw_if_index=0 时 VPP 无法定位接口，必须拒绝。 */
	if (sw_if_index == 0)
		return -EINVAL;
	/* 全 0 MAC 视为非法（多半是调用方漏填）。 */
	if (memcmp(mac, zero_mac, 6) == 0)
		return -EINVAL;
	if (vpp_route_parse_addr(ip, ipv6, &na) != 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = nbr_add_del(ipv6, &na, mac, sw_if_index, flags, true);
	if (rv == 0) {
		vpp_nbr_shadow_record(ipv6, na.addr, sw_if_index, mac);
		vpp_sdk_clear_error();
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_nbr_del(bool ipv6, const char *ip, uint32_t sw_if_index)
{
	struct vpp_route_addr na;
	int rv;

	if (!ip || sw_if_index == 0)
		return -EINVAL;
	if (vpp_route_parse_addr(ip, ipv6, &na) != 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = nbr_add_del(ipv6, &na, NULL, sw_if_index, 0, false);
	/*
	 * 幂等语义：重复删除应视为成功。
	 * VPP 对"删不存在的邻居"返回 -ENXIO（-6，邻居不存在），
	 * 这里统一吞掉，与 HSAI/HSL 的幂等约定一致。
	 */
	if (rv == 0 || rv == -ENXIO) {
		vpp_nbr_shadow_forget(ipv6, na.addr, sw_if_index);
		vpp_sdk_clear_error();
		rv = 0;
	}
	vpp_sdk_unlock();
	return rv;
}

/* ip_neighbor_dump 回调上下文（单条查询与遍历共用）。 */
struct nbr_dump_ctx {
	struct vpp_call_ctx call;
	bool ipv6;
	uint32_t scope;
	/* 单条查询模式。 */
	bool want_one;
	uint8_t want[16];
	uint32_t want_idx;
	bool found;
	struct vpp_sdk_nbr_info *one_out;
	/* 遍历模式。 */
	vpp_sdk_nbr_cb_t cb;
	void *cb_arg;
	uint32_t count;
	bool stop;
};

/* 把一条 vapi 邻居转换成 SDK 结构。 */
static void nbr_from_vapi(const vapi_type_ip_neighbor *n, bool ipv6,
			  double age, struct vpp_sdk_nbr_info *out)
{
	uint8_t addr[16];

	memset(out, 0, sizeof(*out));
	take_address(&n->ip_address, addr);
	out->ipv6 = ipv6;
	out->sw_if_index = n->sw_if_index;
	out->age = age;
	vpp_route_format_addr(ipv6, addr, out->ip, sizeof(out->ip));
	memcpy(out->mac, n->mac_address, 6);
	if (n->flags & IP_API_NEIGHBOR_FLAG_STATIC)
		out->flags |= VPP_SDK_NBR_F_STATIC;
	if (n->flags & IP_API_NEIGHBOR_FLAG_NO_FIB_ENTRY)
		out->flags |= VPP_SDK_NBR_F_NO_FIB;
}

/* ip_neighbor_details 回调。 */
static vapi_error_e nbr_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				vapi_error_e rv, bool is_last,
				vapi_payload_ip_neighbor_details *reply)
{
	struct nbr_dump_ctx *d = arg;
	struct vpp_sdk_nbr_info info;
	uint8_t addr[16];

	(void)ctx;
	if (rv != VAPI_OK) {
		d->call.retval = VPP_SDK_ERR;
		d->call.done = true;
		return VAPI_OK;
	}
	if (reply && !d->stop) {
		bool a6 = take_address(&reply->neighbor.ip_address, addr);

		/* dump 已按 AF 过滤，这里再确认一次，防御异常应答。 */
		if (a6 != d->ipv6)
			goto done;

		if (d->want_one) {
			if (reply->neighbor.sw_if_index == d->want_idx &&
			    memcmp(addr, d->want, d->ipv6 ? 16 : 4) == 0) {
				nbr_from_vapi(&reply->neighbor, a6, reply->age,
					      &info);
				if (d->one_out)
					*d->one_out = info;
				d->found = true;
				d->stop = true;
			}
		} else {
			nbr_from_vapi(&reply->neighbor, a6, reply->age, &info);
			d->count++;
			if (d->cb && !d->cb(&info, d->cb_arg))
				d->stop = true;
		}
	}
done:
	/* 同 route_dump_cb：必须等 is_last，否则回调上下文可能已失效。 */
	if (is_last)
		d->call.done = true;
	return VAPI_OK;
}

/* 内部实现：启动一次 ip_neighbor_dump 并等待完成。 */
static int nbr_dump_start(struct nbr_dump_ctx *d)
{
	vapi_msg_ip_neighbor_dump *msg;
	vapi_error_e rv;

	/*
	 * VPP binary API：ip_neighbor_dump / ip_neighbor_details
	 *
	 * 功能：
	 *   遍历邻居表，可按接口和地址族过滤。
	 *
	 * 消息方向：
	 *   client -> VPP（dump），VPP -> client（ip_neighbor_details 多条 +
	 *   control_ping_reply 结束）。
	 *
	 * 请求字段：
	 *   sw_if_index : 接口索引；0xffffffff = 全部接口；
	 *   af          : ADDRESS_IP4 / ADDRESS_IP6。
	 *
	 * 应答（ip_neighbor_details）：
	 *   age、neighbor{sw_if_index, flags, mac_address, ip_address}。
	 *
	 * 使用方法：
	 *   vapi_alloc_ip_neighbor_dump(ctx) -> 填 payload ->
	 *   vapi_ip_neighbor_dump(ctx, msg, cb, d) -> vpp_sdk_wait()。
	 *
	 * 注意事项：
	 *   - 最后一条 control_ping_reply 的 reply 为 NULL，必须判空；
	 *   - 流式 dump：只有 is_last 才能置 done（同 route dump）；
	 *   - 单条查询也是走 dump + 过滤（VPP 没有按 key 查邻居的消息）。
	 */
	msg = vapi_alloc_ip_neighbor_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("ip_neighbor_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = d->scope;
	msg->payload.af = d->ipv6 ? ADDRESS_IP6 : ADDRESS_IP4;

	rv = vapi_ip_neighbor_dump(vpp_sdk.ctx, msg, nbr_dump_cb, d);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip_neighbor_dump: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&d->call);
}

int vpp_sdk_nbr_get(bool ipv6, const char *ip, uint32_t sw_if_index,
		    struct vpp_sdk_nbr_info *out)
{
	struct vpp_route_addr na;
	struct nbr_dump_ctx d = {0};
	int rv;

	if (!ip || sw_if_index == 0)
		return -EINVAL;
	if (vpp_route_parse_addr(ip, ipv6, &na) != 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	/* 指定接口 dump 更高效：VPP 支持按 sw_if_index 过滤。 */
	d.ipv6 = ipv6;
	d.scope = sw_if_index;
	d.want_one = true;
	memcpy(d.want, na.addr, 16);
	d.want_idx = sw_if_index;
	d.one_out = out;
	rv = nbr_dump_start(&d);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	return d.found ? 0 : -ENOENT;
}

int vpp_sdk_nbr_dump(bool ipv6, uint32_t sw_if_index_scope,
		     vpp_sdk_nbr_cb_t cb, void *arg)
{
	struct nbr_dump_ctx d = {0};
	int rv;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	d.ipv6 = ipv6;
	d.scope = sw_if_index_scope;
	d.cb = cb;
	d.cb_arg = arg;
	rv = nbr_dump_start(&d);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	return (int)d.count;
}

/* ================================================================== *
 * 接口属性（if 模块补充）
 *
 * 复用 if 模块已有的 vapi 薄封装（vpp_if_*），以 sw_if_index 为键，
 * 不与 if 模块"Linux 名 / VLAN 为键"的公共 API 冲突。
 * ================================================================== */

int vpp_sdk_if_set_ip_enable(uint32_t sw_if_index, bool ipv6, bool up)
{
	int rv;

	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_ip_enable(sw_if_index, ipv6, up);
	vpp_sdk_unlock();
	/*
	 * -81 = VNET_API_ERROR_VALUE_EXIST：接口已经使能了该协议。
	 * VPP 的 ip6_link_enable() 对已使能接口返回它（见
	 * src/vnet/ip/ip6_link.c），但这对调用方是幂等成功。
	 */
	if (rv == VPP_ERR_VALUE_EXIST) {
		vpp_sdk_clear_error();
		return 0;
	}
	if (rv) {
		vpp_sdk_set_error("if_set_ip_enable(%u, %s, %d) failed: %d",
				  sw_if_index, ipv6 ? "v6" : "v4", up, rv);
		return rv;
	}
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_if_set_table(uint32_t sw_if_index, bool ipv6, uint32_t table_id)
{
	int rv;

	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_set_table(sw_if_index, ipv6, table_id);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_if_get_table(uint32_t sw_if_index, bool ipv6, uint32_t *table_id)
{
	int rv;

	if (!sw_if_index || !table_id)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_get_table(sw_if_index, ipv6, table_id);
	vpp_sdk_unlock();
	return rv;
}

/*
 * 任意接口的 IP 地址增删。
 *
 * 为什么要这个入口：
 *   已有的 vpp_sdk_svi_add_addr() 以 VLAN 为键（内部先解析 BVI），
 *   而物理口 / 子接口的地址配置需要直接以 sw_if_index 为键。
 *   两者最终都调用同一个内部封装 vpp_if_add_del_addr()。
 *
 * 幂等性：
 *   - 重复添加会返回 VPP 的 ADDRESS_IN_USE(-105)，这里按成功处理
 *     （与 svi_add_addr 的行为一致）；
 *   - 删除不存在的地址返回 ADDRESS_NOT_FOUND(-60)，同样按成功处理。
 */
int vpp_sdk_if_add_del_addr(uint32_t sw_if_index, const char *addr,
			    bool is_add, bool del_all)
{
	struct vpp_sdk_if_prefix pfx;
	int rv;

	if (!sw_if_index)
		return -EINVAL;
	if (!del_all) {
		if (!addr || !addr[0])
			return -EINVAL;
		if (vpp_sdk_if_parse_prefix(addr, &pfx) != 0)
			return -EINVAL;
	}

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}

	/*
	 * 添加地址前使能对应地址族的 L3 处理。
	 *
	 * 注意（IPv4 与 IPv6 不同，VPP 26.10 实测踩坑后修正）：
	 *   - IPv4：不要在这里调用 vpp_if_ip_enable(..., false, true)！
	 *     VPP 26.10 的 sw_interface_ip4_enable_disable API handler 把
	 *     enable 直接传给 vnet_feature_enable_disable("ip4-unicast",
	 *     "ip4-not-enabled", sw, enable)：enable=1 反而"加"上了
	 *     ip4-not-enabled 丢弃特性（与 API 文档语义相反），再叠加
	 *     sw_interface_add_del_address 内部 ip4_sw_interface_enable_disable
	 *     只去掉一份特性，最终接口 ip4-unicast 仍剩 ip4-not-enabled，
	 *     IP 报文全被丢（端口 IP 数据面不通）。
	 *     添加地址时 VPP 自身（ip4_add_del_interface_address_internal）
	 *     会调用 ip4_sw_interface_enable_disable(sw, 1) 完成 IPv4 使能，
	 *     这里不再预调用。
	 *   - IPv6：sw_interface_ip6_enable_disable 的 handler 调
	 *     ip6_link_enable()，语义正确，添加 IPv6 地址前必须先使能。
	 */
	if (!del_all && is_add && pfx.af == 1)
		(void)vpp_if_ip_enable(sw_if_index, true, true);

	rv = vpp_if_add_del_addr(sw_if_index, is_add, del_all,
				 del_all ? NULL : &pfx);
	vpp_sdk_unlock();

	if (is_add && rv == VPP_ERR_ADDR_IN_USE)
		rv = 0;
	if (!is_add && rv == VPP_ERR_ADDR_NOT_FOUND)
		rv = 0;

	if (rv == 0)
		vpp_sdk_clear_error();
	return rv;
}
