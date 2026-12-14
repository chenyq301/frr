/*
 * vpp_sdk_bond.c - bond（linkagg）模块实现。
 *
 * 分层：
 *   hsl / hsai（hsai_agg_*）
 *     -> vpp_sdk_bond_*（本文件）
 *       -> vapi bond_* / sw_bond_interface_dump / sw_member_interface_dump
 *          等（VPP vnet/bonding + plugins/lacp）
 *
 * 设计文档：~/opencode/vpp-sdk/linkagg/01、02
 *
 * 锁与 ready 约定（与其他模块一致）：
 *   - 公共 API 内部加 vpp_sdk_lock，完成后 unlock；
 *   - 未连接返回 -ENODEV；bond 能力不可用返回 -ENOSYS；
 *   - vapi 调用点均写明功能/字段/用法/注意事项。
 */
#include "vpp_sdk_bond.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_if_vapi.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vapi/bond.api.vapi.h>
#include <vapi/lacp.api.vapi.h>
#include <vapi/interface.api.vapi.h>

/*
 * 消息 ID 定义：bond.api / lacp.api 的消息 ID 变量需在某个 TU 内定义一次。
 * 注意：BOND_API / LACP_API 仅本文件使用，其他 TU 不重复定义。
 */
DEFINE_VAPI_MSG_IDS_BOND_API_JSON;
DEFINE_VAPI_MSG_IDS_LACP_API_JSON;

/* 能力探测缓存：init 时由 vpp_sdk_bond_probe_locked() 填充。 */
static bool bond_supported_cached;
static bool lacp_supported_cached;

/* 内部：按 sw_if_index 查询单个 bond（定义在下方）。 */
static int bond_get_info_locked(uint32_t sw_if_index,
				struct vpp_sdk_bond_info *info);

/* ---------------------------------------------------------------- 回调 */

/*
 * 统一应答上下文（只有 retval 的 reply 共用）。
 *
 * 说明：vapi 的回调签名里 payload 类型是具体的
 * vapi_payload_xxx_reply *，不同消息不能直接共用一个函数指针类型；
 * 这里用宏为每种 reply 生成一个 "只取 reply->retval" 的回调。
 */
#define BOND_DEF_RETVAL_CB(fn, payload_type)                                \
	static vapi_error_e fn(struct vapi_ctx_s *ctx, void *arg,           \
			       vapi_error_e rv, bool is_last,               \
			       payload_type *reply)                         \
	{                                                                   \
		struct vpp_call_ctx *call = arg;                            \
		(void)ctx;                                                  \
		(void)is_last;                                              \
		if (rv != VAPI_OK || !reply) {                              \
			call->retval = VPP_SDK_ERR;                         \
		} else {                                                    \
			call->retval = reply->retval;                       \
		}                                                           \
		call->done = true;                                          \
		return VAPI_OK;                                             \
	}

BOND_DEF_RETVAL_CB(bond_delete_cb, vapi_payload_bond_delete_reply)
BOND_DEF_RETVAL_CB(bond_add_member_cb, vapi_payload_bond_add_member_reply)
BOND_DEF_RETVAL_CB(bond_detach_member_cb,
		   vapi_payload_bond_detach_member_reply)
BOND_DEF_RETVAL_CB(bond_set_weight_cb,
		   vapi_payload_sw_interface_set_bond_weight_reply)
BOND_DEF_RETVAL_CB(bond_set_mac_cb,
		   vapi_payload_sw_interface_set_mac_address_reply)

/*
 * bond_create2 应答回调：除 retval 外还要取 sw_if_index。
 * 上下文：
 *   call : struct vpp_call_ctx *，sw_if_index 写回 call->sw_if_index。
 */
static vapi_error_e bond_create2_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_bond_create2_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK) {
		call->retval = VPP_SDK_ERR;
	} else if (reply) {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

/* 把 vapi_enum_bond_mode 转成公共枚举值（数值一致，仅防御性转换）。 */
static uint8_t bond_mode_from_vapi(vapi_enum_bond_mode m)
{
	return (uint8_t)m;
}

/* 把 vapi_enum_bond_lb_algo 转成公共枚举值。 */
static uint8_t bond_lb_from_vapi(vapi_enum_bond_lb_algo lb)
{
	return (uint8_t)lb;
}

/* ---------------------------------------------------------------- 能力探测 */

/*
 * 能力探测：逐条 vapi_is_msg_available。
 *
 * 功能：
 *   - bond_supported_cached：bond 核心 6 条消息（create2/delete/
 *     add_member/detach_member/dump x2）全部可用；
 *   - lacp_supported_cached：sw_interface_lacp_dump 可用（lacp 插件加载）。
 *
 * 注意：
 *   - 必须在 vpp_sdk_init 连接成功后调用（内部使用 vpp_sdk.ctx）；
 *   - bond 缺失不阻断 SDK 初始化（与 laguard/ddosguard 一致）；
 *   - 调用方已持锁（init 路径）。
 */
void vpp_sdk_bond_probe_locked(void)
{
	vapi_ctx_t ctx = vpp_sdk.ctx;

	bond_supported_cached =
		ctx &&
		vapi_is_msg_available(ctx, vapi_msg_id_bond_create2) &&
		vapi_is_msg_available(ctx, vapi_msg_id_bond_delete) &&
		vapi_is_msg_available(ctx, vapi_msg_id_bond_add_member) &&
		vapi_is_msg_available(ctx, vapi_msg_id_bond_detach_member) &&
		vapi_is_msg_available(ctx, vapi_msg_id_sw_bond_interface_dump) &&
		vapi_is_msg_available(ctx,
				      vapi_msg_id_sw_member_interface_dump);
	lacp_supported_cached =
		ctx && vapi_is_msg_available(
			       ctx, vapi_msg_id_sw_interface_lacp_dump);
	vpp_sdk_log("bond caps: bond=%s lacp=%s",
		    bond_supported_cached ? "ok" : "unavailable",
		    lacp_supported_cached ? "ok" : "unavailable");
}

bool vpp_sdk_bond_supported(void)
{
	bool ok;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return false;
	}
	ok = bond_supported_cached;
	vpp_sdk_unlock();
	return ok;
}

bool vpp_sdk_bond_lacp_supported(void)
{
	bool ok;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return false;
	}
	ok = lacp_supported_cached;
	vpp_sdk_unlock();
	return ok;
}

/* ---------------------------------------------------------------- 内部工具 */

/*
 * 内部：查找 id 对应的已存在 bond（用于 create 幂等）。
 *
 * @param id        目标 id；
 * @param out_idx   输出：sw_if_index；
 * @return 1 找到；0 未找到；<0 错误。
 */
static int bond_find_by_id_locked(uint32_t id, uint32_t *out_idx)
{
	struct vpp_sdk_bond_shadow *g;

	g = vpp_bond_shadow_find_id(id);
	if (!g)
		return 0;
	if (out_idx)
		*out_idx = g->sw_if_index;
	return 1;
}

/*
 * 内部：按 id 从 VPP 反查已存在的 bond，找到后补全影子表。
 *
 * 用途：VPP 侧 bond id 已被占用（例如 VPP 里有上次客户端创建的 bond
 * 而本进程影子表为空/被重置）时，create 返回 INSTANCE_IN_USE(-147)；
 * 这里用 sw_bond_interface_dump 找到同 id 的 bond，补影子表后按幂等
 * 返回其 sw_if_index，而不是让上层失败。
 *
 * 调用方已持锁；找到返回 1 并写 *out_idx，找不到返回 0。
 */
static int bond_lookup_id_from_vpp_locked(uint32_t id, uint32_t *out_idx)
{
	struct bond_dump_ctx c;
	vapi_msg_sw_bond_interface_dump *msg;
	vapi_error_e rv;
	int rc;

	memset(&c, 0, sizeof(c));
	c.match_id = id;

	msg = vapi_alloc_sw_bond_interface_dump(vpp_sdk.ctx);
	if (!msg)
		return 0;
	msg->payload.sw_if_index = 0xffffffffu;
	rv = vapi_sw_bond_interface_dump(vpp_sdk.ctx, msg, bond_details_cb, &c);
	if (rv != VAPI_OK)
		return 0;
	rc = vpp_sdk_wait(&c.call);
	if (rc != 0 || !c.found_id)
		return 0;

	if (out_idx)
		*out_idx = c.found_sw_if_index;
	return 1;
}

/* ---------------------------------------------------------------- 公共 API */

/*
 * 创建 bond。
 *
 * VPP binary API：
 *   功能：bond_create2 创建一个 bond 接口（BondEthernetN）；
 *   方向：client → VPP（请求）；VPP → client（bond_create2_reply）；
 *   请求字段：mode（1..5）、lb（0..2）、numa_only、enable_gso（固定 false）、
 *             use_custom_mac + mac_address（mac 非空时）、id（~0 自动）；
 *   应答字段：retval、sw_if_index；
 *   用法：vapi_alloc_bond_create2 → 填字段 → vapi_bond_create2 →
 *         vpp_sdk_wait；
 *   注意事项：
 *     - mode=LACP 需 lacp 插件（未加载返回 FEATURE_DISABLED）；
 *     - 重复 id 返回 INSTANCE_IN_USE；
 *     - 幂等：本 SDK 在影子表里按 id 查到已创建的直接返回其 sw_if_index。
 */
int vpp_sdk_bond_create(const char *name, uint8_t mode, uint8_t lb,
			uint32_t id, const uint8_t *mac, bool numa_only,
			uint32_t *sw_if_index)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_bond_create2 *msg;
	struct vpp_sdk_bond_shadow *g;
	vapi_error_e rv;
	int rc;
	int found;

	if (vpp_bond_validate_mode_lb(mode, lb) != 0)
		return -EINVAL;
	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	/* 幂等：同 id 已存在（影子表）直接返回已有 sw_if_index。 */
	if (id != VPP_SDK_BOND_ID_AUTO) {
		found = bond_find_by_id_locked(id, sw_if_index);
		if (found > 0) {
			vpp_sdk_unlock();
			vpp_sdk_clear_error();
			return 0;
		}
	}

	msg = vapi_alloc_bond_create2(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bond_create2: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.mode = (vapi_enum_bond_mode)mode;
	msg->payload.lb = (vapi_enum_bond_lb_algo)lb;
	msg->payload.numa_only = numa_only;
	msg->payload.enable_gso = false;
	msg->payload.id = id;
	if (mac) {
		memcpy(msg->payload.mac_address, mac, 6);
		msg->payload.use_custom_mac = true;
	} else {
		memset(msg->payload.mac_address, 0, 6);
		msg->payload.use_custom_mac = false;
	}

	rv = vapi_bond_create2(vpp_sdk.ctx, msg, bond_create2_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bond_create2: send failed: %d", (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	if (rc == VPP_ERR_INSTANCE_IN_USE && id != VPP_SDK_BOND_ID_AUTO) {
		/*
		 * VPP 里同 id 的 bond 已存在（如进程重启/影子表丢失，
		 * 或上次客户端遗留）：从 VPP 反查该 id 的 bond 并补影子表，
		 * 按幂等成功返回其 sw_if_index。
		 */
		uint32_t exist_idx = 0;

		if (bond_lookup_id_from_vpp_locked(id, &exist_idx) &&
		    exist_idx) {
			struct vpp_sdk_bond_info real;
			struct vpp_sdk_bond_shadow *ge;

			ge = vpp_bond_shadow_find_idx(exist_idx);
			if (!ge)
				ge = vpp_bond_shadow_alloc();
			if (ge) {
				memset(&real, 0, sizeof(real));
				if (bond_get_info_locked(exist_idx, &real) == 0) {
					ge->id = real.id;
					snprintf(ge->name, sizeof(ge->name),
						 "%s", real.name);
					ge->mode = real.mode;
					ge->lb = real.lb;
				} else {
					ge->id = id;
					ge->mode = mode;
					ge->lb = lb;
				}
				ge->sw_if_index = exist_idx;
			}
			if (sw_if_index)
				*sw_if_index = exist_idx;
			vpp_sdk_clear_error();
			vpp_sdk_unlock();
			return 0;
		}
	}
	if (rc != 0) {
		if (rc != VPP_SDK_ERR)
			vpp_sdk_set_error("bond_create2: retval %d", rc);
		vpp_sdk_unlock();
		return rc;
	}

	*sw_if_index = call.sw_if_index;

	/* 更新影子表：id 以 VPP 实际分配为准（id=~0 时由 VPP 分配）。 */
	g = vpp_bond_shadow_find_idx(call.sw_if_index);
	if (!g)
		g = vpp_bond_shadow_alloc();
	if (g) {
		struct vpp_sdk_bond_info real;

		memset(&real, 0, sizeof(real));
		if (bond_get_info_locked(call.sw_if_index, &real) == 0) {
			g->id = real.id;
			snprintf(g->name, sizeof(g->name), "%s", real.name);
		} else {
			g->id = id;
			snprintf(g->name, sizeof(g->name), "%s",
				 name && name[0] ? name : "");
		}
		g->sw_if_index = call.sw_if_index;
		g->mode = mode;
		g->lb = lb;
	}
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/*
 * 删除 bond。
 *
 * VPP binary API：bond_delete { sw_if_index } → bond_delete_reply { retval }。
 * 幂等：影子表找不到且 VPP 返回 INVALID_SW_IF_INDEX 时按成功处理。
 * 注意：删除后影子表移除；成员的成员关系由 VPP 内部 detach。
 */
int vpp_sdk_bond_delete(uint32_t sw_if_index)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_bond_delete *msg;
	vapi_error_e rv;
	int rc;

	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	/* 影子表里没有：可能已删，幂等返回成功。 */
	if (!vpp_bond_shadow_find_idx(sw_if_index)) {
		vpp_sdk_unlock();
		vpp_sdk_clear_error();
		return 0;
	}

	msg = vapi_alloc_bond_delete(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bond_delete: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	rv = vapi_bond_delete(vpp_sdk.ctx, msg, bond_delete_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bond_delete: send failed: %d", (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	if (rc != 0 && rc != VPP_ERR_INVALID_SW_IF) {
		vpp_sdk_unlock();
		return rc;
	}
	vpp_bond_shadow_remove(sw_if_index);
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/* sw_bond_interface_dump 的 details 上下文。 */
struct bond_dump_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_bond_info *one;	/* 非空：只取匹配 match_sw_if_index 的一个 */
	vpp_sdk_bond_cb_t cb;
	void *cb_arg;
	uint32_t match_sw_if_index;
	bool found;			/* one 模式下是否找到 */
	bool stop;
	/* 按 bond id 查找（bond_lookup_id_from_vpp_locked 用）。 */
	uint32_t match_id;
	bool found_id;
	uint32_t found_sw_if_index;
};

/*
 * VPP binary API：sw_bond_interface_dump 的 details 回调。
 *
 * 请求：sw_bond_interface_dump { sw_if_index }（~0 为全部）；
 * 应答：sw_bond_interface_details { sw_if_index, id, mode, lb, numa_only,
 *                                  active_members, members,
 *                                  interface_name[64] }；
 * 注意：
 *   - 最后一条 control_ping 以 reply==NULL & is_last 结束，置 done；
 *   - 回调里遍历用户 cb，cb 返回 false 时停止后续匹配。
 */
static vapi_error_e bond_details_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_sw_bond_interface_details *reply)
{
	struct bond_dump_ctx *c = arg;

	(void)ctx;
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
	if (c->stop)
		return VAPI_OK;

	{
		struct vpp_sdk_bond_info info;

		memset(&info, 0, sizeof(info));
		info.sw_if_index = reply->sw_if_index;
		info.id = reply->id;
		info.mode = bond_mode_from_vapi(reply->mode);
		info.lb = bond_lb_from_vapi(reply->lb);
		info.numa_only = reply->numa_only;
		info.member_count = reply->members;
		info.active_members = reply->active_members;
		memcpy(info.name, reply->interface_name,
		       sizeof(info.name) - 1);

		if (c->match_id) {
			/* 按 bond id 查找：命中即记录 sw_if_index 并停止遍历。 */
			if (info.id == c->match_id) {
				c->found_id = true;
				c->found_sw_if_index = info.sw_if_index;
				c->stop = true;
			}
			return VAPI_OK;
		}
		if (c->one) {
			/*
			 * 单对象查询：只取 sw_if_index 匹配的一条；
			 * 找到后置 found（供调用方判 -ENOENT）。
			 */
			if (c->match_sw_if_index == 0 ||
			    c->match_sw_if_index == info.sw_if_index) {
				*c->one = info;
				c->found = true;
				c->stop = true;
			}
			return VAPI_OK;
		}
		if (c->cb) {
			if (!c->cb(&info, c->cb_arg))
				c->stop = true;
		}
	}
	return VAPI_OK;
}

/*
 * 内部：按 sw_if_index 查询单个 bond（调用方已持锁）。
 * 找到返回 0 并填 info；不是 bond 返回 -ENOENT；其它错误返回负值。
 */
static int bond_get_info_locked(uint32_t sw_if_index,
				struct vpp_sdk_bond_info *info)
{
	struct bond_dump_ctx c;
	vapi_msg_sw_bond_interface_dump *msg;
	vapi_error_e rv;
	int rc;

	memset(&c, 0, sizeof(c));
	memset(info, 0, sizeof(*info));
	c.one = info;
	c.match_sw_if_index = sw_if_index;

	msg = vapi_alloc_sw_bond_interface_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_bond_interface_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	rv = vapi_sw_bond_interface_dump(vpp_sdk.ctx, msg, bond_details_cb, &c);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_bond_interface_dump: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&c.call);
	if (rc != 0)
		return rc;
	if (!c.found)
		return -ENOENT;
	return 0;
}

/*
 * 查询单个 bond。
 *
 * 注意：找不到对应 sw_if_index 返回 -ENOENT（不是 bond）。
 */
int vpp_sdk_bond_get(uint32_t sw_if_index, struct vpp_sdk_bond_info *out)
{
	struct vpp_sdk_bond_info info;
	int rc;

	if (!sw_if_index || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	rc = bond_get_info_locked(sw_if_index, &info);
	if (rc != 0) {
		if (rc == -ENOENT)
			vpp_sdk_set_error(
				"bond_get: sw_if_index %u is not a bond",
				sw_if_index);
		vpp_sdk_unlock();
		return rc;
	}
	*out = info;
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/* 遍历所有 bond。 */
int vpp_sdk_bond_dump(vpp_sdk_bond_cb_t cb, void *arg)
{
	struct bond_dump_ctx c;
	vapi_msg_sw_bond_interface_dump *msg;
	vapi_error_e rv;
	int rc;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	memset(&c, 0, sizeof(c));
	c.cb = cb;
	c.cb_arg = arg;

	msg = vapi_alloc_sw_bond_interface_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_bond_interface_dump: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = 0xffffffffu;
	rv = vapi_sw_bond_interface_dump(vpp_sdk.ctx, msg, bond_details_cb, &c);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_bond_interface_dump: send failed: %d",
				  (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&c.call);
	vpp_sdk_unlock();
	return rc;
}

/*
 * 成员加入 bond。
 *
 * VPP binary API：bond_add_member { sw_if_index（成员）, bond_sw_if_index,
 *                is_passive, is_long_timeout } → *_reply { retval }。
 * 幂等：VPP 返回 VALUE_EXIST 时视为成功（已在本组）。
 * 注意：成员不能是另一个 bond（INVALID_INTERFACE）。
 */
int vpp_sdk_bond_member_add(uint32_t bond_sw_if_index,
			    uint32_t member_sw_if_index, bool passive,
			    bool long_timeout)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_bond_add_member *msg;
	struct vpp_sdk_bond_shadow *g;
	vapi_error_e rv;
	int rc;

	if (!bond_sw_if_index || !member_sw_if_index)
		return -EINVAL;
	if (bond_sw_if_index == member_sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	msg = vapi_alloc_bond_add_member(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bond_add_member: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = member_sw_if_index;
	msg->payload.bond_sw_if_index = bond_sw_if_index;
	msg->payload.is_passive = passive;
	msg->payload.is_long_timeout = long_timeout;

	rv = vapi_bond_add_member(vpp_sdk.ctx, msg, bond_add_member_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bond_add_member: send failed: %d", (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	if (rc != 0 && rc != VPP_ERR_VALUE_EXIST) {
		vpp_sdk_unlock();
		return rc;
	}

	/* 更新影子成员集合。 */
	g = vpp_bond_shadow_find_idx(bond_sw_if_index);
	if (g) {
		bool have = false;

		for (int i = 0; i < g->nmembers; i++)
			if (g->members[i] == member_sw_if_index)
				have = true;
		if (!have && g->nmembers < VPP_SDK_BOND_MAX_MEMBERS)
			g->members[g->nmembers++] = member_sw_if_index;
	}
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/*
 * 成员移出 bond。
 *
 * VPP binary API：bond_detach_member { sw_if_index（成员） }。
 * 幂等：VPP 返回 INVALID_INTERFACE（不在组内）时视为成功。
 */
int vpp_sdk_bond_member_del(uint32_t member_sw_if_index)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_bond_detach_member *msg;
	vapi_error_e rv;
	int rc;

	if (!member_sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	msg = vapi_alloc_bond_detach_member(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bond_detach_member: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = member_sw_if_index;
	rv = vapi_bond_detach_member(vpp_sdk.ctx, msg, bond_detach_member_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bond_detach_member: send failed: %d",
				  (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	/*
	 * 幂等：成员不在任何 bond 时 VPP 返回 INVALID_INTERFACE（-71），
	 * 也按成功处理（对齐“重复删除成功”的约定）。
	 */
	if (rc != 0 && rc != VPP_ERR_INVALID_SW_IF &&
	    rc != VPP_ERR_INVALID_INTERFACE) {
		vpp_sdk_unlock();
		return rc;
	}

	/* 从影子成员集合里移除。 */
	for (int gi = 0; gi < VPP_SDK_BOND_MAX_GROUPS; gi++) {
		struct vpp_sdk_bond_shadow *g = &vpp_sdk_bond_table.groups[gi];

		if (!g->used)
			continue;
		for (uint16_t i = 0; i < g->nmembers; i++) {
			if (g->members[i] == member_sw_if_index) {
				g->members[i] =
					g->members[--g->nmembers];
				break;
			}
		}
	}
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/* sw_member_interface_dump 的 details 上下文。 */
struct bond_member_dump_ctx {
	struct vpp_call_ctx call;
	vpp_sdk_bond_member_cb_t cb;
	void *cb_arg;
	bool stop;
	uint32_t n;
	uint32_t out[VPP_SDK_BOND_MAX_MEMBERS];
};

/*
 * VPP binary API：sw_member_interface_dump 的 details 回调。
 *
 * 请求：sw_member_interface_dump { sw_if_index（bond） }；
 * 应答：sw_member_interface_details { sw_if_index, interface_name[64],
 *                                  is_passive, is_long_timeout,
 *                                  is_local_numa, weight }；
 * 注意：最后一条 control_ping reply==NULL & is_last 结束 dump。
 */
static vapi_error_e bond_member_details_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_sw_member_interface_details *reply)
{
	struct bond_member_dump_ctx *c = arg;

	(void)ctx;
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
	if (c->stop)
		return VAPI_OK;

	if (c->n < VPP_SDK_BOND_MAX_MEMBERS)
		c->out[c->n] = reply->sw_if_index;
	c->n++;

	if (c->cb) {
		struct vpp_sdk_bond_member m;

		memset(&m, 0, sizeof(m));
		m.sw_if_index = reply->sw_if_index;
		memcpy(m.name, reply->interface_name, sizeof(m.name) - 1);
		m.is_passive = reply->is_passive;
		m.is_long_timeout = reply->is_long_timeout;
		m.is_local_numa = reply->is_local_numa;
		m.weight = reply->weight;
		if (!c->cb(&m, c->cb_arg))
			c->stop = true;
	}
	return VAPI_OK;
}

/*
 * 内部：执行成员 dump；结果写入 ctx->out，返回成员数到 *n。
 * 调用方已持锁。
 */
static int bond_member_dump_locked(uint32_t bond_sw_if_index,
				   struct bond_member_dump_ctx *c)
{
	vapi_msg_sw_member_interface_dump *msg;
	vapi_error_e rv;
	int rc;

	msg = vapi_alloc_sw_member_interface_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_member_interface_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = bond_sw_if_index;
	rv = vapi_sw_member_interface_dump(vpp_sdk.ctx, msg,
					   bond_member_details_cb, c);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_member_interface_dump: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&c->call);
	return rc;
}

/*
 * 遍历某 bond 的成员。
 */
int vpp_sdk_bond_member_dump(uint32_t bond_sw_if_index,
			     vpp_sdk_bond_member_cb_t cb, void *arg)
{
	struct bond_member_dump_ctx c;
	int rc;

	if (!bond_sw_if_index || !cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	memset(&c, 0, sizeof(c));
	c.cb = cb;
	c.cb_arg = arg;
	rc = bond_member_dump_locked(bond_sw_if_index, &c);
	vpp_sdk_unlock();
	return rc;
}

/*
 * 设置成员权重。
 *
 * VPP binary API：sw_interface_set_bond_weight { sw_if_index, weight }
 *                → *_reply { retval }。
 * 注意：仅 active-backup 模式有效（VPP 侧忽略其它模式）。
 */
int vpp_sdk_bond_set_weight(uint32_t member_sw_if_index, uint32_t weight)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_sw_interface_set_bond_weight *msg;
	vapi_error_e rv;
	int rc;

	if (!member_sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	msg = vapi_alloc_sw_interface_set_bond_weight(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_bond_weight: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = member_sw_if_index;
	msg->payload.weight = weight;
	rv = vapi_sw_interface_set_bond_weight(vpp_sdk.ctx, msg, bond_set_weight_cb,
					       &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error(
			"sw_interface_set_bond_weight: send failed: %d",
			(int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	vpp_sdk_unlock();
	if (rc == 0)
		vpp_sdk_clear_error();
	return rc;
}

/*
 * 设置 bond MTU。
 *
 * 复用 if 模块 vpp_if_set_mtu(sw_if_index, mtu)（sw_interface_set_mtu）。
 * 注意：mtu 范围 576..65535（与 vpp_sdk_subif_set_mtu 一致）。
 */
int vpp_sdk_bond_set_mtu(uint32_t bond_sw_if_index, uint32_t mtu)
{
	int rc;

	if (!bond_sw_if_index || mtu < 576 || mtu > 65535)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	rc = vpp_if_set_mtu(bond_sw_if_index, mtu);
	vpp_sdk_unlock();
	if (rc == 0)
		vpp_sdk_clear_error();
	return rc;
}

/*
 * 设置 bond MAC。
 *
 * VPP binary API：sw_interface_set_mac_address { sw_if_index, mac_address }
 *                → *_reply { retval }（autoreply）。
 * 注意：改的是接口 MAC；成员 MAC 是否跟随由 VPP bond 逻辑决定。
 */
int vpp_sdk_bond_set_mac(uint32_t bond_sw_if_index, const uint8_t mac[6])
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_sw_interface_set_mac_address *msg;
	vapi_error_e rv;
	int rc;

	if (!bond_sw_if_index || !mac)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	msg = vapi_alloc_sw_interface_set_mac_address(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_mac_address: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = bond_sw_if_index;
	memcpy(msg->payload.mac_address, mac, 6);
	rv = vapi_sw_interface_set_mac_address(vpp_sdk.ctx, msg,
					       bond_set_mac_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error(
			"sw_interface_set_mac_address: send failed: %d",
			(int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&call);
	vpp_sdk_unlock();
	if (rc == 0)
		vpp_sdk_clear_error();
	return rc;
}

/*
 * 原子替换成员集合。
 *
 * 实现：
 *   1) dump 当前成员（sw_member_interface_dump）；
 *   2) vpp_bond_diff_members 求 to_add / to_del；
 *   3) 先 add 后 del（避免瞬时无成员）；任一失败回滚已做的操作。
 *
 * 注意：
 *   - count=0 等价清空成员（group down 语义）；
 *   - count > VPP_SDK_BOND_MAX_MEMBERS 返回 -EINVAL；
 *   - 回滚失败只记日志，返回首次错误。
 */
int vpp_sdk_bond_replace_members(uint32_t bond_sw_if_index,
				 const uint32_t *members, uint32_t count)
{
	struct bond_member_dump_ctx cur;
	uint32_t to_add[VPP_SDK_BOND_MAX_MEMBERS];
	uint32_t to_del[VPP_SDK_BOND_MAX_MEMBERS];
	uint32_t nadd = VPP_SDK_BOND_MAX_MEMBERS;
	uint32_t ndel = VPP_SDK_BOND_MAX_MEMBERS;
	int rc;

	if (!bond_sw_if_index)
		return -EINVAL;
	if (count > VPP_SDK_BOND_MAX_MEMBERS)
		return -EINVAL;
	if (count && !members)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!bond_supported_cached) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	/* 1) 当前成员集合。 */
	memset(&cur, 0, sizeof(cur));
	rc = bond_member_dump_locked(bond_sw_if_index, &cur);
	if (rc != 0) {
		vpp_sdk_unlock();
		return rc;
	}
	{
		uint32_t ncur = cur.n > VPP_SDK_BOND_MAX_MEMBERS
					? VPP_SDK_BOND_MAX_MEMBERS
					: cur.n;

		/* 2) 差集。 */
		rc = vpp_bond_diff_members(cur.out, ncur, members, count,
					   to_add, &nadd, to_del, &ndel);
		if (rc != 0) {
			vpp_sdk_unlock();
			return rc;
		}
	}

	/*
	 * 3) 先 add 后 del。
	 *    这里直接调用内部 vapi 封装（仍持锁），不递归进公共 API。
	 */
	{
		uint32_t done_add = 0, done_del = 0;
		int first_err = 0;

		for (uint32_t i = 0; i < nadd; i++) {
			struct vpp_call_ctx call = { 0 };
			vapi_msg_bond_add_member *msg;
			vapi_error_e rv;

			msg = vapi_alloc_bond_add_member(vpp_sdk.ctx);
			if (!msg) {
				first_err = VPP_SDK_ERR;
				break;
			}
			msg->payload.sw_if_index = to_add[i];
			msg->payload.bond_sw_if_index = bond_sw_if_index;
			msg->payload.is_passive = false;
			msg->payload.is_long_timeout = false;
			rv = vapi_bond_add_member(vpp_sdk.ctx, msg,
						  bond_add_member_cb, &call);
			if (rv != VAPI_OK) {
				first_err = VPP_SDK_ERR;
				break;
			}
			rc = vpp_sdk_wait(&call);
			if (rc != 0 && rc != VPP_ERR_VALUE_EXIST) {
				first_err = rc;
				break;
			}
			done_add++;
		}
		if (!first_err) {
			for (uint32_t i = 0; i < ndel; i++) {
				struct vpp_call_ctx call = { 0 };
				vapi_msg_bond_detach_member *msg;
				vapi_error_e rv;

				msg = vapi_alloc_bond_detach_member(
					vpp_sdk.ctx);
				if (!msg) {
					first_err = VPP_SDK_ERR;
					break;
				}
				msg->payload.sw_if_index = to_del[i];
				rv = vapi_bond_detach_member(
					vpp_sdk.ctx, msg,
					bond_detach_member_cb, &call);
				if (rv != VAPI_OK) {
					first_err = VPP_SDK_ERR;
					break;
				}
				rc = vpp_sdk_wait(&call);
				if (rc != 0 &&
				    rc != VPP_ERR_INVALID_SW_IF) {
					first_err = rc;
					break;
				}
				done_del++;
			}
		}

		/* 回滚（尽力）。 */
		if (first_err) {
			for (uint32_t i = 0; i < done_del; i++) {
				vapi_msg_bond_add_member *msg =
					vapi_alloc_bond_add_member(
						vpp_sdk.ctx);
				struct vpp_call_ctx call = { 0 };

				if (!msg)
					break;
				msg->payload.sw_if_index = to_del[i];
				msg->payload.bond_sw_if_index =
					bond_sw_if_index;
				if (vapi_bond_add_member(
					    vpp_sdk.ctx, msg,
					    bond_add_member_cb,
					    &call) == VAPI_OK)
					(void)vpp_sdk_wait(&call);
			}
			for (uint32_t i = 0; i < done_add; i++) {
				vapi_msg_bond_detach_member *msg =
					vapi_alloc_bond_detach_member(
						vpp_sdk.ctx);
				struct vpp_call_ctx call = { 0 };

				if (!msg)
					break;
				msg->payload.sw_if_index = to_add[i];
				if (vapi_bond_detach_member(
					    vpp_sdk.ctx, msg,
					    bond_detach_member_cb,
					    &call) == VAPI_OK)
					(void)vpp_sdk_wait(&call);
			}
			vpp_sdk_set_error("bond_replace_members: failed: %d",
					  first_err);
			vpp_sdk_unlock();
			return first_err;
		}

		/* 影子表更新。 */
		{
			struct vpp_sdk_bond_shadow *g =
				vpp_bond_shadow_find_idx(bond_sw_if_index);

			if (g) {
				g->nmembers = 0;
				for (uint32_t i = 0;
				     i < count &&
				     g->nmembers < VPP_SDK_BOND_MAX_MEMBERS;
				     i++)
					if (members[i])
						g->members[g->nmembers++] =
							members[i];
			}
		}
	}
	vpp_sdk_clear_error();
	vpp_sdk_unlock();
	return 0;
}

/* sw_interface_lacp_dump 的 details 上下文。 */
struct bond_lacp_dump_ctx {
	struct vpp_call_ctx call;
	vpp_sdk_lacp_cb_t cb;
	void *cb_arg;
	bool stop;
};

/*
 * VPP binary API：sw_interface_lacp_dump（lacp 插件）的 details 回调。
 *
 * 请求：sw_interface_lacp_dump {}（无参数，dump 全部 LACP 成员）；
 * 应答：sw_interface_lacp_details { sw_if_index, interface_name[64],
 *        rx_state, tx_state, mux_state, ptx_state, bond_interface_name[64],
 *        actor_*, partner_* }；
 * 注意：插件未加载时该消息不可用，调用前由 lacp_supported_cached 拦截。
 */
static vapi_error_e bond_lacp_details_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_sw_interface_lacp_details *reply)
{
	struct bond_lacp_dump_ctx *c = arg;

	(void)ctx;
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
	if (c->stop)
		return VAPI_OK;
	if (c->cb) {
		struct vpp_sdk_lacp_info info;

		memset(&info, 0, sizeof(info));
		info.sw_if_index = reply->sw_if_index;
		memcpy(info.name, reply->interface_name,
		       sizeof(info.name) - 1);
		memcpy(info.bond, reply->bond_interface_name,
		       sizeof(info.bond) - 1);
		info.rx_state = reply->rx_state;
		info.tx_state = reply->tx_state;
		info.mux_state = reply->mux_state;
		info.ptx_state = reply->ptx_state;
		info.actor_system_priority = reply->actor_system_priority;
		memcpy(info.actor_system, reply->actor_system, 6);
		info.actor_key = reply->actor_key;
		info.actor_port_priority = reply->actor_port_priority;
		info.actor_port_number = reply->actor_port_number;
		info.actor_state = reply->actor_state;
		info.partner_system_priority =
			reply->partner_system_priority;
		memcpy(info.partner_system, reply->partner_system, 6);
		info.partner_key = reply->partner_key;
		info.partner_port_priority = reply->partner_port_priority;
		info.partner_port_number = reply->partner_port_number;
		info.partner_state = reply->partner_state;
		if (!c->cb(&info, c->cb_arg))
			c->stop = true;
	}
	return VAPI_OK;
}

/*
 * 遍历 LACP 成员状态。
 * 注意：lacp 插件未加载返回 -ENOTSUP。
 */
int vpp_sdk_bond_lacp_dump(vpp_sdk_lacp_cb_t cb, void *arg)
{
	struct bond_lacp_dump_ctx c = { 0 };
	vapi_msg_sw_interface_lacp_dump *msg;
	vapi_error_e rv;
	int rc;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!lacp_supported_cached) {
		vpp_sdk_unlock();
		return -ENOTSUP;
	}

	c.cb = cb;
	c.cb_arg = arg;
	msg = vapi_alloc_sw_interface_lacp_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_lacp_dump: alloc failed");
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = vapi_sw_interface_lacp_dump(vpp_sdk.ctx, msg, bond_lacp_details_cb,
					 &c);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_lacp_dump: send failed: %d",
				  (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&c.call);
	vpp_sdk_unlock();
	return rc;
}
