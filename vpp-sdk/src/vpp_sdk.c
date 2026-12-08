/*
 * vpp_sdk.c - VPP SDK 的连接管理、端口映射和 binary API 封装。
 *
 * 本文件负责：
 *   1. 通过 libvapiclient 连接 VPP binary API handler；
 *   2. 用 sw_interface_dump 建立 Linux/VPP 端口映射；
 *   3. 把 bridge domain、subinterface、L2 bridge、MTU、flags 等
 *      VPP binary API 封装成内部函数，供 vpp_sdk_vlan.c 调用。
 *
 * 重要概念：
 *   - 本 SDK 是 out-of-process 客户端，不链接 libvlib/libvnet，
 *     不初始化 VPP 核心；VPP 必须由外部进程启动。
 *   - vapi_ctx_t 是 libvapiclient 的客户端上下文，不是 vlib_main_t。
 *   - socket 只负责建链/拿共享内存 fd/client_index；真正的消息
 *     通过共享内存队列传递，最终由 VPP 主线程的 API handler 处理。
 *
 * 回调模型：
 *   所有生成的 vapi_xxx() 请求函数都使用回调 + vapi_wait() 的同步模型。
 *   回调参数含义：
 *     ctx     : vapi 上下文；
 *     arg     : 调用方传入的私有指针（本文件用 struct vpp_call_ctx）；
 *     rv      : vapi 传输层结果（VAPI_OK 表示消息收发成功，
 *               不代表 VPP 业务成功）；
 *     is_last : 仅 dump/stream 有意义，表示最后一条；
 *     reply   : VPP 应答 payload；dump 的最后一条 control_ping_reply
 *               会以 reply == NULL, is_last == true 调用，必须判空。
 *
 * 错误模型：
 *   - rv != VAPI_OK：传输/协议错误，统一返回 VPP_SDK_ERR；
 *   - rv == VAPI_OK：业务结果看 reply->retval（0 成功，负数是 VPP
 *     vnet/binary API 错误码，例如 -119=BD 已存在）。
 */
#include "vpp_sdk_internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * 生成 vapi 头文件按 API 文件划分：
 *   - vpe.api.vapi.h       : show_version 等基础消息；
 *   - interface.api.vapi.h : create_subif / set_flags / set_mtu /
 *                            sw_interface_dump / sw_interface_details；
 *   - l2.api.vapi.h        : bridge_domain_add_del_v2 /
 *                            sw_interface_set_l2_bridge。
 *
 * 这些头文件由 VPP 的 vapi_c_gen.py 生成，必须与目标 VPP 二进制同版本。
 */
#include <vapi/interface.api.vapi.h>
#include <vapi/l2.api.vapi.h>
#include <vapi/vpe.api.vapi.h>

/*
 * VPP binary API 消息 ID 定义。
 *
 * 生成的 vapi 头文件里，每个 API 消息都有一个全局变量：
 *     extern vapi_msg_id_t vapi_msg_id_xxx;
 * 这些变量必须在某个 .c 文件里用 DEFINE_VAPI_MSG_IDS_<API>_JSON 宏定义，
 * 否则链接会报 undefined reference。
 *
 * 注意事项：
 *   - 整个进程只能有一个翻译单元定义它们，否则会重复定义；
 *   - libvapiclient 自己已经定义了 MEMCLNT/VLIB 的消息 ID，
 *     所以这里不要再 DEFINE 这两个 API；
 *   - 本文件只定义用到的 VPE/INTERFACE/L2 三个 API。
 */
DEFINE_VAPI_MSG_IDS_VPE_API_JSON;
DEFINE_VAPI_MSG_IDS_INTERFACE_API_JSON;
DEFINE_VAPI_MSG_IDS_L2_API_JSON;

/* SDK 单例：保存 vapi 上下文、端口影子状态和最近错误。 */
struct vpp_sdk vpp_sdk;

/* 懒初始化状态：0=未尝试，1=成功，-1=失败。 */
static int vpp_sdk_init_state;
/* 最近一次尝试连接的时间，用于失败后 5 秒退避。 */
static time_t vpp_sdk_last_try;

/*
 * 输出 SDK 日志。
 *
 * 当前直接写 stderr 并 flush，方便：
 *   - docker logs <container> 看到；
 *   - 测试脚本把 zebra 的 stderr 重定向到 zebra.out。
 * 后续如果需要统一日志，可在这里替换成 FRR zlog，不影响调用点。
 */
void vpp_sdk_log(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "[vpp-sdk] ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	fflush(stderr);
}

/*
 * 记录并输出错误。
 *
 * last_error 是一个固定大小的静态缓冲区，供 vpp_sdk_last_error() 返回；
 * 不用动态分配，避免错误路径再引入内存分配失败。
 */
void vpp_sdk_set_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(vpp_sdk.last_error, sizeof(vpp_sdk.last_error), fmt, ap);
	va_end(ap);
	vpp_sdk_log("%s", vpp_sdk.last_error);
}

/* 返回最近错误；没有错误时返回 "no error"。 */
const char *vpp_sdk_last_error(void)
{
	return vpp_sdk.last_error[0] ? vpp_sdk.last_error : "no error";
}

/* 是否已经完成 connect + 端口 dump。 */
bool vpp_sdk_is_ready(void)
{
	return vpp_sdk.ready && vpp_sdk.ctx;
}

/* ------------------------------------------------------------------ */
/* vapi helpers                                                       */
/* ------------------------------------------------------------------ */

/*
 * VPP binary API：vapi_wait()
 *
 * 功能：
 *   等待并分发一条来自 VPP 的消息。它是 libvapiclient 的传输层函数，
 *   不针对某个具体 API；收到应答后由 vapi 内部按 context 找到对应
 *   回调并调用。
 *
 * 使用方法：
 *   - 在 blocking 模式下，vapi_wait() 会阻塞到有消息可处理；
 *   - 本函数循环调用，直到回调把 call->done 置 true；
 *   - 回调里保存的 reply->retval 才是 VPP 业务返回值。
 *
 * 注意事项：
 *   - vapi 不是线程安全的，必须由唯一 I/O 线程/调用上下文串行调用；
 *   - 当前没有超时；如果 VPP 卡死，这里会一直阻塞。生产版本应增加
 *     超时/取消机制；
 *   - dump 请求的最后一条 control_ping_reply 会以 reply==NULL 回调，
 *     回调必须判空（本文件的 dump 回调都做了判断）。
 */
int vpp_sdk_wait(struct vpp_call_ctx *call)
{
	while (!call->done) {
		vapi_error_e rv = vapi_wait(vpp_sdk.ctx);

		if (rv != VAPI_OK) {
			vpp_sdk_set_error("vapi_wait failed: %d", (int)rv);
			return VPP_SDK_ERR;
		}
	}
	return call->retval;
}

/*
 * VPP binary API：bridge_domain_add_del_v2 的应答回调
 *
 * 请求：bridge_domain_add_del_v2
 * 应答：bridge_domain_add_del_v2_reply { u32 retval; u32 bd_id; }
 *
 * 回调参数：
 *   rv      : vapi 传输结果；
 *   is_last : 该 API 是普通 request/reply，不是 dump，忽略；
 *   reply   : VPP 应答 payload，包含 retval 和 bd_id。
 *
 * 注意：rv==VAPI_OK 只说明消息成功收发；业务失败要看 reply->retval。
 */
static vapi_error_e bd_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_bridge_domain_add_del_v2_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：create_subif 的应答回调
 *
 * 请求：create_subif { sw_if_index, sub_id, sub_if_flags,
 *                      outer_vlan_id, inner_vlan_id }
 * 应答：create_subif_reply { i32 retval; u32 sw_if_index; }
 *
 * reply->sw_if_index 是新建子接口的 VPP 索引；后续
 * sw_interface_set_l2_bridge / set_flags / set_mtu 都要用它。
 *
 * 注意：子接口创建失败时 retval 可能是：
 *   -56  VNET_API_ERROR_VLAN_ALREADY_EXISTS（同 parent+sub_id 已存在）
 *   -EINVAL 等参数错误。
 */
static vapi_error_e create_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_create_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv == VAPI_OK) {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_l2_bridge 的应答回调
 *
 * 请求：sw_interface_set_l2_bridge { rx_sw_if_index, bd_id, port_type,
 *                                    shg, enable }
 * 应答：sw_interface_set_l2_bridge_reply { i32 retval; }
 *
 * 注意：该 API 只返回 retval；如果 bd_id 不存在、接口不是以太网、
 * 或 BVI 冲突，会返回相应的 vnet 错误码。
 */
static vapi_error_e l2_bridge_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_l2_bridge_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_flags 的应答回调
 *
 * 请求：sw_interface_set_flags { sw_if_index, flags }
 * 应答：sw_interface_set_flags_reply { i32 retval; }
 *
 * flags 目前只设置 IF_STATUS_API_FLAG_ADMIN_UP；LINK_UP 是只读状态，
 * 由 VPP/驱动维护，不应由客户端设置。
 */
static vapi_error_e set_flags_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_flags_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_mtu 的应答回调
 *
 * 请求：sw_interface_set_mtu { sw_if_index, u32 mtu[4] }
 * 应答：sw_interface_set_mtu_reply { i32 retval; }
 *
 * mtu[4] 分别对应 L3/IP4/IP6/MPLS 四种 MTU；本 SDK 四个都设成同一个值。
 */
static vapi_error_e set_mtu_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_sw_interface_set_mtu_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：bridge_domain_add_del_v2
 *
 * 功能：
 *   创建/删除一个 bridge domain（BD）。VPP 的 BD 是 L2 广播域，
 *   对应本项目里的 VLAN（bd_id == vid）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）。
 *
 * 请求 payload 字段：
 *   bd_id    : BD 编号，本项目用 VLAN ID；
 *   flood    : 是否允许广播/未知单播泛洪；
 *   uu_flood : 是否允许未知单播泛洪；
 *   forward  : 是否允许转发；
 *   learn    : 是否学习源 MAC；
 *   arp_term : 是否启用 ARP termination（本项目纯 L2 转发，设为 false，
 *              否则 ARP 可能被送到 ARP 节点而丢弃）；
 *   arp_ufwd : 是否允许 ARP 未知单播转发（同样设为 false）；
 *   mac_age  : MAC 老化时间，0 表示使用 VPP 默认；
 *   bd_tag   : 64 字节标签，用于标识对象所有权（本项目写
 *              "hsai:bd:<vid>"）；
 *   is_add   : true 创建，false 删除。
 *
 * 应答：
 *   bridge_domain_add_del_v2_reply { retval, bd_id }。
 *
 * 使用方法：
 *   vapi_alloc_bridge_domain_add_del_v2(ctx) 分配消息；
 *   填 payload 后调用 vapi_bridge_domain_add_del_v2(ctx, msg, cb, arg)；
 *   用 vpp_sdk_wait() 等回调完成。
 *
 * 注意事项：
 *   - BD 已存在时返回 VNET_API_ERROR_BD_ALREADY_EXISTS(-119)，
 *     本 SDK 在 ensure_bd() 中把它当作成功（幂等）；
 *   - VPP 不支持跨消息事务，创建失败后需要调用方回滚/对账；
 *   - `_v2` 比老 `bridge_domain_add_del` 多了 bd_tag，便于识别
 *     本 SDK 创建的对象；旧 VPP 没有该消息时要降级处理；
 *   - 删除 BD 前应先移除成员，否则可能因引用而失败。
 */
int vpp_sdk_bd_add_del(uint16_t vid, bool add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_bridge_domain_add_del_v2 *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/* vapi_alloc_* 是生成代码提供的按消息大小分配函数；
	 * 它同时填好 header 的 _vl_msg_id/client_index/context 等字段。 */
	msg = vapi_alloc_bridge_domain_add_del_v2(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc bridge_domain_add_del_v2 failed");
		return VPP_SDK_ERR;
	}

	msg->payload.bd_id = vid;
	msg->payload.flood = true;
	msg->payload.uu_flood = true;
	msg->payload.forward = true;
	msg->payload.learn = true;
	/* 纯 L2 桥接：关闭 ARP termination，避免 ARP 被送到 ARP 节点。 */
	msg->payload.arp_term = false;
	msg->payload.arp_ufwd = false;
	msg->payload.mac_age = 0;
	/* 打标签，reconcile/多客户端时只“收养”带 hsai: 前缀的对象。 */
	snprintf((char *)msg->payload.bd_tag, sizeof(msg->payload.bd_tag),
		 "hsai:bd:%u", vid);
	msg->payload.is_add = add;

	/* 生成函数内部会做 hton、vapi_send、注册应答回调；
	 * 在 blocking 模式下它可能已经 dispatch 了一部分消息。 */
	rv = vapi_bridge_domain_add_del_v2(vpp_sdk.ctx, msg, bd_add_del_cb,
					   &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send bridge_domain_add_del_v2 failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	/* 等待 reply 回调把 done 置 true。 */
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：create_subif
 *
 * 功能：
 *   在父接口下创建一个子接口（VLAN 子接口/untagged 子接口）。
 *
 * 消息方向：client -> VPP request，VPP -> client reply。
 *
 * 请求 payload：
 *   sw_if_index   : 父接口的 VPP 索引；
 *   sub_id        : 子接口编号；本项目：
 *                   - access/native: 0
 *                   - trunk tagged : vid
 *   sub_if_flags  : 子接口标志（vapi_enum_sub_if_flags 位掩码）：
 *                   - NO_TAGS(1)       : 不匹配任何 VLAN tag；
 *                   - ONE_TAG(2)       : 匹配一层 802.1Q tag；
 *                   - TWO_TAGS(4)      : QinQ；
 *                   - DOT1AD(8)        : 802.1ad；
 *                   - EXACT_MATCH(16)  : 精确匹配（本项目都带）；
 *                   - DEFAULT(32)      : 默认子接口；
 *                   - OUTER/INNER_VLAN_ID_ANY 等。
 *   outer_vlan_id : 外层 VLAN ID；untagged 填 0，tagged 填 vid；
 *   inner_vlan_id : 内层 VLAN ID（QinQ 用，本项目填 0）。
 *
 * 应答：
 *   create_subif_reply { retval, sw_if_index }；
 *   sw_if_index 是新子接口索引。
 *
 * 使用方法：
 *   vapi_alloc_create_subif(ctx) -> 填 payload ->
 *   vapi_create_subif(ctx, msg, cb, arg) -> vpp_sdk_wait()。
 *
 * 注意事项：
 *   - 同一父接口只能有一个 untagged 子接口（sub_id=0）；
 *   - 同一 (parent, sub_id) 已存在时返回
 *     VNET_API_ERROR_VLAN_ALREADY_EXISTS(-56)；
 *   - 父接口必须存在且 admin up；
 *   - VPP 新建子接口的 MTU 可能显示为 0，需要单独
 *     sw_interface_set_mtu()；
 *   - 子接口创建后默认可能是 down，需要 sw_interface_set_flags()
 *     设置 ADMIN_UP；
 *   - `sub_if_flags` 字段在较老 VPP 上可能不存在，需要版本检查。
 */
int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_create_subif *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_create_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc create_subif failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = parent_sw_if_index;
	msg->payload.sub_id = sub_id;
	/* flags 是调用方传进来的 SUB_IF_API_FLAG_* 位掩码。 */
	msg->payload.sub_if_flags = (vapi_enum_sub_if_flags)flags;
	msg->payload.outer_vlan_id = outer_vlan_id;
	msg->payload.inner_vlan_id = 0;

	rv = vapi_create_subif(vpp_sdk.ctx, msg, create_subif_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send create_subif failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&call);
	if (rv == 0 && subif_sw_if_index)
		*subif_sw_if_index = call.sw_if_index;
	return rv;
}

/* 用于 sw_interface_dump 回调的查找上下文。 */
struct subif_lookup_ctx {
	struct vpp_call_ctx call;
	uint32_t parent;	/* 父接口 sw_if_index */
	uint32_t sub_id;	/* 子接口 sub_id */
	uint16_t outer_vlan_id;	/* 外层 VLAN ID */
	uint32_t found;		/* 找到的子接口 sw_if_index，0=未找到 */
};

/*
 * VPP binary API：sw_interface_dump 的应答回调（用于反查子接口）
 *
 * 功能：
 *   sw_interface_dump 会连续返回多条 sw_interface_details，
 *   最后以 control_ping_reply 结束；vapi 把最后一条以
 *   reply==NULL, is_last==true 回调。
 *
 * 使用方法：
 *   在回调里按 sup_sw_if_index/sub_id/sub_outer_vlan_id 匹配目标子接口，
 *   记录 reply->sw_if_index；is_last 时置 done。
 *
 * 注意事项：
 *   - 必须判 reply 是否为空（最后一条为 NULL）；
 *   - 顶层接口的 sup_sw_if_index == sw_if_index；
 *     子接口的 sup_sw_if_index 指向父接口；
 *   - dump 可能包含很多接口，回调里不要做阻塞操作。
 */
static vapi_error_e subif_lookup_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_sw_interface_details *reply)
{
	struct subif_lookup_ctx *lookup = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		lookup->call.retval = VPP_SDK_ERR;
		lookup->call.done = true;
		return VAPI_OK;
	}

	if (reply && reply->sup_sw_if_index == lookup->parent &&
	    reply->sub_id == lookup->sub_id &&
	    reply->sub_outer_vlan_id == lookup->outer_vlan_id)
		lookup->found = reply->sw_if_index;

	if (is_last)
		lookup->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_dump + sw_interface_details
 *
 * 功能：
 *   枚举 VPP 接口，按 parent/sub_id/outer_vlan_id 反查一个已存在的
 *   子接口索引。
 *
 * 使用场景：
 *   子接口创建请求的应答丢失，或 VPP/客户端重启后影子状态丢失，
 *   但 VPP 中对象已经存在；此时通过 dump 恢复 sw_if_index。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) 分配无 name_filter 的 dump；
 *   payload.name_filter_valid=false；
 *   vapi_sw_interface_dump(ctx, msg, cb, arg)；
 *   在 blocking 模式下该函数内部会 dispatch 到结束，回调处理
 *   sw_interface_details，最后 control_ping_reply 触发 is_last。
 *
 * 注意事项：
 *   - dump 的最后一条 reply 为 NULL，回调必须判空；
 *   - 顶层接口判断是 sup_sw_if_index == sw_if_index，不是 0；
 *   - 该函数会遍历所有接口，规模大时注意性能；
 *   - 返回 -ENOENT 表示未找到。
 */
int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index)
{
	struct subif_lookup_ctx lookup = {
		.parent = parent_sw_if_index,
		.sub_id = sub_id,
		.outer_vlan_id = outer_vlan_id,
	};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/* 第二个参数是 name_filter 缓冲区大小；0 表示不做名字过滤。 */
	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, subif_lookup_cb,
				    &lookup);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_dump failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	/* blocking 模式下 vapi_sw_interface_dump 通常已经 dispatch 完；
	 * 这里再兜底等待一次。 */
	if (!lookup.call.done)
		(void)vpp_sdk_wait(&lookup.call);

	if (lookup.found) {
		if (subif_sw_if_index)
			*subif_sw_if_index = lookup.found;
		return 0;
	}
	return -ENOENT;
}

/*
 * VPP binary API：sw_interface_set_l2_bridge
 *
 * 功能：
 *   把接口加入/移出 bridge domain，或设置 BVI/UU_FWD 等端口角色。
 *
 * 消息方向：client -> VPP request，VPP -> client reply。
 *
 * 请求 payload：
 *   rx_sw_if_index : 要操作的接口索引；
 *   bd_id          : bridge domain ID；
 *   port_type      : 端口类型：
 *                    - L2_API_PORT_TYPE_NORMAL: 普通 L2 成员；
 *                    - L2_API_PORT_TYPE_BVI   : BVI（SVI 用）；
 *                    - L2_API_PORT_TYPE_UU_FWD: 未知单播转发口；
 *   shg            : split-horizon group，0 表示不隔离；
 *   enable         : true 加入，false 移出（移出后接口回到 L3 模式）。
 *
 * 应答：sw_interface_set_l2_bridge_reply { retval }。
 *
 * 使用方法：
 *   本 SDK 在 membership_add()/membership_del() 中调用：
 *     enable=true 加入 BD，enable=false 移出。
 *
 * 注意事项：
 *   - access/native（untagged）必须对 **父接口** 调用，因为 VPP
 *     ethernet-input 快路径保留父接口 sw_if_index；
 *   - trunk tagged 对 tagged 子接口调用；
 *   - BVI 必须用 L2_API_PORT_TYPE_BVI，不能当普通成员；
 *   - 移出时 bd_id 参数会被忽略，但为了日志/兼容仍然传入；
 *   - 目标 BD 必须已存在，否则返回错误。
 */
int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_l2_bridge *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_l2_bridge(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_l2_bridge failed");
		return VPP_SDK_ERR;
	}

	msg->payload.rx_sw_if_index = sw_if_index;
	msg->payload.bd_id = bd_id;
	msg->payload.port_type = L2_API_PORT_TYPE_NORMAL;
	msg->payload.shg = 0;
	msg->payload.enable = enable;

	rv = vapi_sw_interface_set_l2_bridge(vpp_sdk.ctx, msg, l2_bridge_cb,
					     &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_l2_bridge failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_flags
 *
 * 功能：
 *   设置接口的 admin up/down 等标志。
 *
 * 请求 payload：
 *   sw_if_index : 接口索引；
 *   flags       : 位掩码，本 SDK 只设置
 *                 IF_STATUS_API_FLAG_ADMIN_UP(1)。
 *
 * 应答：sw_interface_set_flags_reply { retval }。
 *
 * 使用方法：
 *   create_subif 之后调用，确保子接口处于 up 状态；否则子接口
 *   不参与转发。
 *
 * 注意事项：
 *   - LINK_UP 是只读状态，不能由客户端设置；
 *   - 对父接口设置 ADMIN_UP 可能会影响所有子接口，调用前确认；
 *   - 该 API 不会改变 MTU。
 */
int vpp_sdk_if_set_up(uint32_t sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_flags *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_flags(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_flags failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.flags = IF_STATUS_API_FLAG_ADMIN_UP;

	rv = vapi_sw_interface_set_flags(vpp_sdk.ctx, msg, set_flags_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_flags failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_mtu
 *
 * 功能：
 *   设置接口的 MTU。
 *
 * 请求 payload：
 *   sw_if_index : 接口索引；
 *   mtu[4]      : 分别对应 L3/IP4/IP6/MPLS MTU。
 *
 * 应答：sw_interface_set_mtu_reply { retval }。
 *
 * 使用方法：
 *   create_subif 创建出的子接口 MTU 可能为 0，必须显式设置为 1500
 *   （或与父接口/网络规划一致的值），否则转发会异常。
 *
 * 注意事项：
 *   - 四个 mtu 元素都要填，避免未初始化值；
 *   - 子接口 MTU 不会自动继承父接口，至少在本测试版本中是 0；
 *   - 修改 MTU 可能影响已建立的会话/分片，生产环境要谨慎。
 */
int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_mtu *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_mtu(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_mtu failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.mtu[0] = mtu;	/* L3 */
	msg->payload.mtu[1] = mtu;	/* IPv4 */
	msg->payload.mtu[2] = mtu;	/* IPv6 */
	msg->payload.mtu[3] = mtu;	/* MPLS */

	rv = vapi_sw_interface_set_mtu(vpp_sdk.ctx, msg, set_mtu_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_mtu failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* ------------------------------------------------------------------ */
/* port map                                                           */
/* ------------------------------------------------------------------ */

/* 释放单个端口的影子数组。 */
static void port_free(struct vpp_port *p)
{
	free(p->tagged_subif);
	free(p->tagged_bd);
	memset(p, 0, sizeof(*p));
}

/*
 * 把一个 VPP 顶层接口加入端口映射。
 *
 * 命名规则：
 *   - af_packet host-interface 在 VPP 中叫 "host-<linux-ifname>"，
 *     例如 Linux "to-h1" -> VPP "host-to-h1"；
 *   - 其它接口（GigabitEthernet 等）VPP 名与 Linux 名一致。
 *
 * 注意：
 *   - local0 是 VPP 本地接口，不参与交换，直接跳过；
 *   - 每个端口分配两个按 VLAN 索引的数组，记录 tagged 子接口和 BD；
 *   - 如果同名端口已存在，只更新 sw_if_index（VPP 重启后可能变化）。
 */
static struct vpp_port *port_add(const char *vpp_name, uint32_t sw_if_index)
{
	struct vpp_port *p;
	const char *name = vpp_name;

	if (vpp_sdk.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	if (!strcmp(vpp_name, "local0"))
		return NULL;

	/* af_packet host interfaces are exposed by VPP as "host-<linux>". */
	if (!strncmp(vpp_name, "host-", 5))
		name = vpp_name + 5;

	for (int i = 0; i < vpp_sdk.nports; i++) {
		p = &vpp_sdk.ports[i];
		if (!strcmp(p->vpp_name, vpp_name) ||
		    !strcmp(p->name, name)) {
			p->sw_if_index = sw_if_index;
			return p;
		}
	}

	p = &vpp_sdk.ports[vpp_sdk.nports++];
	memset(p, 0, sizeof(*p));
	snprintf(p->vpp_name, sizeof(p->vpp_name), "%.63s", vpp_name);
	snprintf(p->name, sizeof(p->name), "%.15s", name);
	p->sw_if_index = sw_if_index;
	/* 按 VLAN 最大值分配，简化按 vid 的直接索引；4095 个元素/端口。 */
	p->tagged_subif = calloc(VPP_SDK_VLAN_MAX + 1,
				 sizeof(*p->tagged_subif));
	p->tagged_bd = calloc(VPP_SDK_VLAN_MAX + 1, sizeof(*p->tagged_bd));
	if (!p->tagged_subif || !p->tagged_bd) {
		port_free(p);
		vpp_sdk.nports--;
		return NULL;
	}
	return p;
}

/* sw_interface_dump 的私有上下文。 */
struct dump_ctx {
	struct vpp_call_ctx call;
	int count;	/* 本次 dump 收集到的顶层接口数 */
};

/*
 * VPP binary API：sw_interface_dump 的应答回调（建立端口映射）
 *
 * 功能：
 *   处理 sw_interface_details，把顶层接口加入端口映射。
 *
 * 关键字段（vapi_payload_sw_interface_details）：
 *   sw_if_index       : 接口索引；
 *   sup_sw_if_index   : 父接口索引；顶层接口满足
 *                       sup_sw_if_index == sw_if_index；
 *                       ！不能再用 ==0 判断顶层（本项目踩过坑）；
 *   interface_name[64]: 接口名（不一定 NUL 结尾，需要复制后补 0）；
 *   sub_id / sub_outer_vlan_id 等：子接口信息。
 *
 * 注意事项：
 *   - 最后一条 control_ping_reply 以 reply==NULL, is_last==true 回调，
 *     必须判空；
 *   - 只处理顶层接口，子接口由 create_subif 的返回值/反查维护；
 *   - 名字按 64 字节复制并强制 NUL 结尾。
 */
static vapi_error_e sw_if_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_details *reply)
{
	struct dump_ctx *dump = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		dump->call.retval = VPP_SDK_ERR;
		dump->call.done = true;
		return VAPI_OK;
	}

	/* 顶层接口：sup_sw_if_index == sw_if_index；子接口指向父接口。 */
	if (reply && reply->sw_if_index &&
	    reply->sup_sw_if_index == reply->sw_if_index) {
		char name[65];

		memcpy(name, reply->interface_name, 64);
		name[64] = '\0';
		if (port_add(name, reply->sw_if_index))
			dump->count++;
	}

	if (is_last)
		dump->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_dump（建立端口映射）
 *
 * 功能：
 *   枚举所有顶层接口，建立 Linux 名/VPP 名到 sw_if_index 的映射。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) 分配无过滤 dump；
 *   设置 name_filter_valid=false；
 *   vapi_sw_interface_dump(ctx, msg, cb, arg)；
 *   blocking 模式下函数内部会 dispatch，直到 control_ping_reply。
 *
 * 注意事项：
 *   - 每次 reload 都会清空旧映射；如果调用时已有配置，影子状态会丢失，
 *     所以当前只在 init 阶段调用；
 *   - VPP 重启后 sw_if_index 可能变化，必须重新 dump；
 *   - 子接口不在映射中，按需通过 lookup_subif 反查。
 */
int vpp_sdk_reload_ports(void)
{
	struct dump_ctx dump = {0};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, sw_if_dump_cb, &dump);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_dump failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&dump.call);
}

/* 按 Linux 名或 VPP 名查找端口；找不到返回 NULL。 */
struct vpp_port *vpp_sdk_find_port(const char *ifname)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */
/* ------------------------------------------------------------------ */

/*
 * 初始化 SDK 并连接 VPP。
 *
 * 关键 VPP binary API：
 *
 * 1) vapi_ctx_alloc(vapi_ctx_t *ctx)
 *    功能：分配客户端上下文（不是 VPP 的 vlib_main_t）。
 *    使用：必须先分配，再 connect；失败返回非 VAPI_OK。
 *    注意：ctx 需要 vapi_ctx_free() 释放。
 *
 * 2) vapi_connect(ctx, name, socket_path, max_outstanding_requests,
 *                 response_queue_size, mode, handle_keepalives)
 *    功能：通过 AF_UNIX socket 连接 VPP API handler，拿共享内存 fd，
 *          分配 client_index，建立请求/应答队列。
 *    参数：
 *      name                  : 客户端名，VPP 侧可见；
 *      socket_path           : /run/vpp/api.sock 或 vpp-api.sock；
 *      max_outstanding_requests : 未完成请求上限（本实现 64）；
 *      response_queue_size   : 应答队列大小（本实现 64）；
 *      mode                  : VAPI_MODE_BLOCKING；
 *      handle_keepalives     : true 自动回 memclnt_keepalive，避免被 VPP
 *                              踢掉。
 *    注意：
 *      - socket 只用于建链/控制，消息走共享内存队列；
 *      - 不要在 vapi_connect 失败后继续使用 ctx；
 *      - 版本不匹配时 connect 可能成功，但后续消息会缺失，需要
 *        vapi_is_msg_available 检查。
 *
 * 3) vapi_is_msg_available(ctx, vapi_msg_id_t)
 *    功能：检查 VPP 是否认识某个消息（按消息名+CRC 注册）。
 *    使用：connect 后检查本模块依赖的 4 个消息。
 *    注意：这比只看 VPP 版本号更可靠，能发现插件/版本导致的缺消息。
 *
 * 4) vapi_disconnect() / vapi_ctx_free()
 *    功能：断开连接、释放上下文。
 *    注意：只释放客户端资源，不删除 VPP 中已创建的对象。
 */
int vpp_sdk_init(const char *api_socket)
{
	/*
	 * VPP 的 API socket 路径随启动配置变化：
	 *   - 默认 /run/vpp/api.sock；
	 *   - api-segment { prefix vpp } 在新版本会生成
	 *     /run/vpp/vpp-api.sock（本测试镜像即如此）。
	 * 这里按常见路径依次探测，避免写死。
	 */
	static const char *const candidates[] = {
		"/run/vpp/api.sock",
		"/run/vpp/vpp-api.sock",
		"/var/run/vpp/api.sock",
		"/var/run/vpp/vpp-api.sock",
	};
	const char *path = NULL;
	const char *env;
	vapi_error_e rv;

	if (vpp_sdk.ready)
		return 0;

	/* 显式禁用：非 VPP 回归环境继续走 Linux bridge。 */
	if (getenv("VPP_SDK_DISABLE"))
		return VPP_SDK_ERR;

	env = getenv("VPP_SDK_API_SOCKET");
	if (api_socket)
		path = api_socket;
	else if (env)
		path = env;
	else {
		for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]);
		     i++) {
			if (access(candidates[i], F_OK) == 0) {
				path = candidates[i];
				break;
			}
		}
		/* 没有 VPP 的环境（普通 FRR 回归）静默失败，由调用方回退。 */
		if (!path)
			return VPP_SDK_ERR;
	}

	memset(&vpp_sdk, 0, sizeof(vpp_sdk));
	snprintf(vpp_sdk.socket, sizeof(vpp_sdk.socket), "%s", path);

	/* 功能：vapi_ctx_alloc 分配客户端上下文。
	 * 注意：它不是 vlib_main_t；需要 vapi_ctx_free() 释放。 */
	if (vapi_ctx_alloc(&vpp_sdk.ctx) != VAPI_OK) {
		vpp_sdk_set_error("vapi_ctx_alloc failed");
		return VPP_SDK_ERR;
	}

	/* 功能：vapi_connect 通过 AF_UNIX socket 建链、拿共享内存 fd、
	 * 分配 client_index，并建立请求/应答队列。
	 * 注意：handle_keepalives=true，否则空闲客户端可能被 VPP 断开。 */
	rv = vapi_connect(vpp_sdk.ctx, "zebra-vpp-sdk", path, 64, 64,
			  VAPI_MODE_BLOCKING, true);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("connect %s failed: %d", path, (int)rv);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	/*
	 * 能力检查：确保 VPP 端存在本模块依赖的消息。
	 * 功能：vapi_is_msg_available 按消息名+CRC 检查 VPP 是否认识该消息。
	 * 注意：必须在 connect 之后、使用消息之前调用；版本不匹配时
	 * 这里会失败，避免后续发消息才报错。
	 */
	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_bridge_domain_add_del_v2) ||
	    !vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_create_subif) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_set_l2_bridge) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_dump)) {
		vpp_sdk_set_error("VPP API messages missing (version mismatch?)");
		/* 能力检查失败：断开连接并释放上下文。 */
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	/* 建立端口映射；失败则清理连接。
	 * 注意：vapi_disconnect/vapi_ctx_free 只释放客户端资源。 */
	if (vpp_sdk_reload_ports() != 0) {
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	vpp_sdk.ready = true;
	vpp_sdk_log("connected to VPP at %s, %d top-level interface(s)",
		    path, vpp_sdk.nports);
	vpp_sdk_dump();
	return 0;
}

/*
 * 懒初始化：失败后 5 秒内不重试，避免每个接口事件都尝试连接。
 *
 * 使用场景：zebra 比 VPP 先启动，或 VPP 正在重启；等 VPP API socket
 * 出现后，下一次配置事件会自动连上。
 */
int vpp_sdk_init_once(void)
{
	time_t now;

	if (vpp_sdk.ready)
		return 0;

	now = time(NULL);
	if (vpp_sdk_init_state < 0 && now - vpp_sdk_last_try < 5)
		return VPP_SDK_ERR;

	vpp_sdk_last_try = now;
	if (vpp_sdk_init(NULL) == 0) {
		vpp_sdk_init_state = 1;
		return 0;
	}
	vpp_sdk_init_state = -1;
	return VPP_SDK_ERR;
}

/*
 * 释放 vapi 上下文和端口影子状态。
 *
 * 注意：不删除 VPP 中已经创建的 BD/子接口；这些对象由 VPP 生命周期
 * 管理，SDK 退出不应破坏数据面。
 */
void vpp_sdk_fini(void)
{
	if (!vpp_sdk.ctx)
		return;

	/* vapi_disconnect/vapi_ctx_free：释放客户端连接和上下文。
	 * 注意：不会删除 VPP 中已创建的 BD/子接口。 */
	if (vpp_sdk.ready)
		vapi_disconnect(vpp_sdk.ctx);
	vapi_ctx_free(vpp_sdk.ctx);
	vpp_sdk.ctx = NULL;
	vpp_sdk.ready = false;

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;
}

/* ------------------------------------------------------------------ */
/* debug                                                              */
/* ------------------------------------------------------------------ */

/* 打印端口影子状态：端口名、sw_if_index、untagged/tagged 成员。 */
void vpp_sdk_dump(void)
{
	vpp_sdk_log("ports: %d", vpp_sdk.nports);
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];
		int ntagged = 0;

		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				ntagged++;

		vpp_sdk_log("  %s -> %s sw_if_index=%u untagged_subif=%u "
			    "untagged_bd=%u tagged_members=%d",
			    p->name, p->vpp_name, p->sw_if_index,
			    p->untagged_subif, p->untagged_bd, ntagged);
		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				vpp_sdk_log("    tagged vid=%u subif=%u bd=%u",
					    v, p->tagged_subif[v],
					    p->tagged_bd[v]);
	}
}
