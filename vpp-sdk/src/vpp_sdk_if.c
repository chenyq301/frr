/*
 * vpp_sdk_if.c - if 模块（port / subif / svi）业务实现。
 *
 * 分层位置：
 *   hsl / zebra
 *     -> hsai（后端分发）
 *       -> vpp_sdk_<模块>_*（本文件，公共 API 实现）
 *         -> vpp_if_*（vapi 薄封装，本文件下半部分）
 *             -> libvapiclient（vapi_xx() 生成函数）
 *
 * 本文件包含 <vapi/...>，只在 libvppsdk 内部编译；公共头
 * include/vpp_sdk.h 只暴露中性类型。
 *
 * 对象模型：
 *   port  : 物理口，逻辑键 = Linux 名；
 *   subif : VLAN 子接口，逻辑键 = (父口 Linux 名, sub_id)；
 *   svi   : VLAN 三层口，逻辑键 = VLAN。
 *
 * 并发与错误约定：
 *   - 公共函数（vpp_sdk_<mod>_*）先加锁再调用内部 vpp_if_*；
 *   - vpp_if_* 不加锁、不检查 ready，返回 VPP retval 或 VPP_SDK_ERR；
 *   - 所有 VPP 负值原样返回，便于上层按 vnet 错误码处理。
 */
#include "vpp_sdk_if.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_if_vapi.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

/*
 * 生成 vapi 头文件（必须与目标 VPP 二进制同版本，生产基线 v26.10）：
 *   interface.api : create_subif/delete_subif/set_flags/set_mtu/
 *                   add_del_address/set_table/get_table/unnumbered/dump
 *   l2.api        : bvi_create/bvi_delete/sw_interface_set_l2_bridge/
 *                   bridge_domain_dump
 *   af_packet.api : af_packet_create_v3/af_packet_delete
 *   ip.api        : sw_interface_ip4/6_enable_disable/ip_address_dump
 */
#include <vapi/af_packet.api.vapi.h>
#include <vapi/interface.api.vapi.h>
#include <vapi/ip.api.vapi.h>
#include <vapi/l2.api.vapi.h>

/*
 * 本文件用到的 vapi 消息 ID 定义。
 *
 * 说明：
 *   - 生成头里每个消息的 vapi_msg_id_xxx 都是全局变量，必须在**包含
 *     该生成头的 TU** 里用 DEFINE_VAPI_MSG_IDS_<API>_JSON 定义一次，
 *     否则库内会留下未定义符号（表现为加载时 symbol lookup error）；
 *   - l2.api 由 vpp_sdk.c 定义（它已包含 l2.api.vapi.h），这里不能重复；
 *   - ip.api 与 af_packet.api 只有本文件包含，因此在这里定义。
 *
 * 注意：宏只产生变量定义，真正的 vapi_register_msg 赋值发生在
 * __vapi_constructor_* 构造函数里，进程启动后自动执行。
 */
DEFINE_VAPI_MSG_IDS_IP_API_JSON;
DEFINE_VAPI_MSG_IDS_AF_PACKET_API_JSON;

/*
 * ------------------------------------------------------------------ *
 * 内部工具
 * ------------------------------------------------------------------ *
 */

/*
 * Linux 名 -> 当前 VPP 顶层接口索引。
 *
 * 说明：
 *   - 先查 port-mapping 绑定表（port-mapping.json + dump）；
 *   - 未绑定时回退到 dump 表（dump-only 模式）；
 *   - 返回 0 表示未就绪，调用方转换成 -ENODEV。
 * 调用方必须已持锁。
 */
static uint32_t if_resolve_port(const char *ifname)
{
	struct vpp_port *p;
	uint32_t idx;

	if (!ifname || !ifname[0])
		return 0;

	idx = vpp_sdk_port_map_sw_if_index(ifname);
	if (idx)
		return idx;

	p = vpp_sdk_find_port(ifname);
	if (p && p->sw_if_index)
		return p->sw_if_index;

	vpp_sdk_dbg("if: resolve(%s) failed: map_count=%d nports=%d",
		    ifname, vpp_sdk_port_map_count(), vpp_sdk.nports);
	return 0;
}

/*
 * 计算 create_subif 的 sub_if_flags。
 *
 * 取值来自 VPP interface_types.api：
 *   ONE_TAG(2) / TWO_TAG(4) + EXACT_MATCH(16)
 *
 * 注意：不能用 NO_TAGS 建 untagged 子接口（主接口已占用匹配槽）。
 */
static uint32_t if_subif_flags(uint8_t tag_mode)
{
	if (tag_mode == VPP_SDK_SUBIF_TWO_TAG)
		return SUB_IF_API_FLAG_TWO_TAGS | SUB_IF_API_FLAG_EXACT_MATCH;
	return SUB_IF_API_FLAG_ONE_TAG | SUB_IF_API_FLAG_EXACT_MATCH;
}

/*
 * ------------------------------------------------------------------ *
 * 影子表管理（纯逻辑，无 vapi 依赖）
 * ------------------------------------------------------------------ *
 */

/* 懒分配影子表。调用方必须持锁。 */
struct vpp_sdk_if_shadow *vpp_sdk_if_shadow_get(void)
{
	if (!vpp_sdk.if_shadow) {
		vpp_sdk.if_shadow = calloc(1, sizeof(*vpp_sdk.if_shadow));
		if (!vpp_sdk.if_shadow)
			vpp_sdk_set_error("if: alloc shadow failed");
	}
	return vpp_sdk.if_shadow;
}

/* 清空影子表（VPP 重启/重连）。调用方必须持锁。 */
void vpp_sdk_if_shadow_reset(void)
{
	if (vpp_sdk.if_shadow)
		memset(vpp_sdk.if_shadow, 0, sizeof(*vpp_sdk.if_shadow));
}

struct vpp_sdk_if_port_shadow *vpp_sdk_if_port_shadow_find(const char *name)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!sh || !name)
		return NULL;
	for (int i = 0; i < VPP_SDK_IF_MAX_PORTS; i++)
		if (sh->port[i].used &&
		    !strncmp(sh->port[i].linux_name, name, IFNAMSIZ))
			return &sh->port[i];
	return NULL;
}

struct vpp_sdk_if_port_shadow *vpp_sdk_if_port_shadow_alloc(const char *name)
{
	struct vpp_sdk_if_shadow *sh;
	struct vpp_sdk_if_port_shadow *p;

	if (!name)
		return NULL;
	sh = vpp_sdk_if_shadow_get();
	if (!sh)
		return NULL;

	p = vpp_sdk_if_port_shadow_find(name);
	if (p)
		return p;

	for (int i = 0; i < VPP_SDK_IF_MAX_PORTS; i++) {
		p = &sh->port[i];
		if (p->used)
			continue;
		memset(p, 0, sizeof(*p));
		p->used = true;
		snprintf(p->linux_name, sizeof(p->linux_name), "%s", name);
		sh->nport++;
		return p;
	}
	return NULL;
}

void vpp_sdk_if_port_shadow_free(struct vpp_sdk_if_port_shadow *p)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!p || !sh || !p->used)
		return;
	p->used = false;
	if (sh->nport > 0)
		sh->nport--;
}

struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_find(const char *parent_name, uint32_t sub_id)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!sh || !parent_name)
		return NULL;
	for (int i = 0; i < VPP_SDK_IF_MAX_SUBIF; i++) {
		struct vpp_sdk_if_subif_shadow *s = &sh->subif[i];

		if (s->used && s->sub_id == sub_id &&
		    !strncmp(s->parent_name, parent_name, IFNAMSIZ))
			return s;
	}
	return NULL;
}

struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_alloc(const char *parent_name, uint32_t sub_id)
{
	struct vpp_sdk_if_shadow *sh;
	struct vpp_sdk_if_subif_shadow *s;

	if (!parent_name)
		return NULL;
	sh = vpp_sdk_if_shadow_get();
	if (!sh)
		return NULL;

	s = vpp_sdk_if_subif_shadow_find(parent_name, sub_id);
	if (s)
		return s;

	for (int i = 0; i < VPP_SDK_IF_MAX_SUBIF; i++) {
		s = &sh->subif[i];
		if (s->used)
			continue;
		memset(s, 0, sizeof(*s));
		s->used = true;
		snprintf(s->parent_name, sizeof(s->parent_name), "%s",
			 parent_name);
		s->sub_id = sub_id;
		sh->nsubif++;
		return s;
	}

	vpp_sdk_set_error("if: subif shadow table full (%d)",
			  VPP_SDK_IF_MAX_SUBIF);
	return NULL;
}

struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_by_index(uint32_t sw_if_index)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!sh || !sw_if_index)
		return NULL;
	for (int i = 0; i < VPP_SDK_IF_MAX_SUBIF; i++)
		if (sh->subif[i].used &&
		    sh->subif[i].sw_if_index == sw_if_index)
			return &sh->subif[i];
	return NULL;
}

void vpp_sdk_if_subif_shadow_free(struct vpp_sdk_if_subif_shadow *s)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!s || !sh || !s->used)
		return;
	s->used = false;
	if (sh->nsubif > 0)
		sh->nsubif--;
}

void vpp_sdk_if_subif_shadow_free_parent(const char *parent_name)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!sh || !parent_name)
		return;
	for (int i = 0; i < VPP_SDK_IF_MAX_SUBIF; i++) {
		struct vpp_sdk_if_subif_shadow *s = &sh->subif[i];

		if (s->used && !strncmp(s->parent_name, parent_name, IFNAMSIZ))
			vpp_sdk_if_subif_shadow_free(s);
	}
}

struct vpp_sdk_if_svi_shadow *vpp_sdk_if_svi_shadow_find(uint16_t vlan)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!sh || !vlan)
		return NULL;
	for (int i = 0; i < VPP_SDK_IF_MAX_SVI; i++)
		if (sh->svi[i].used && sh->svi[i].vlan == vlan)
			return &sh->svi[i];
	return NULL;
}

struct vpp_sdk_if_svi_shadow *vpp_sdk_if_svi_shadow_alloc(uint16_t vlan)
{
	struct vpp_sdk_if_shadow *sh;
	struct vpp_sdk_if_svi_shadow *s;

	if (!vlan)
		return NULL;
	sh = vpp_sdk_if_shadow_get();
	if (!sh)
		return NULL;

	s = vpp_sdk_if_svi_shadow_find(vlan);
	if (s)
		return s;

	for (int i = 0; i < VPP_SDK_IF_MAX_SVI; i++) {
		s = &sh->svi[i];
		if (s->used)
			continue;
		memset(s, 0, sizeof(*s));
		s->used = true;
		s->vlan = vlan;
		sh->nsvi++;
		return s;
	}

	vpp_sdk_set_error("if: svi shadow table full (%d)", VPP_SDK_IF_MAX_SVI);
	return NULL;
}

void vpp_sdk_if_svi_shadow_free(struct vpp_sdk_if_svi_shadow *s)
{
	struct vpp_sdk_if_shadow *sh = vpp_sdk.if_shadow;

	if (!s || !sh || !s->used)
		return;
	s->used = false;
	if (sh->nsvi > 0)
		sh->nsvi--;
}

/*
 * 等待一次 vpp_if_* 请求完成。
 *
 * 实现说明：
 *   - 复用 vpp_sdk.c 的 vpp_sdk_wait()，它内部使用
 *     vapi_dispatch_one_timedwait（非阻塞轮询 + 5 秒超时）；
 *   - vpp_if_call 与 vpp_call_ctx 结构兼容（done/retval/sw_if_index
 *     字段相同），因此可以直接传指针；
 *   - 返回值：0 成功；负数 = VPP retval 或 VPP_SDK_ERR/-ETIMEDOUT。
 *
 * 注意：调用前必须已经 vapi_xxx() 发送成功，否则会一直等不到回调。
 */
int vpp_if_wait(struct vpp_if_call *call)
{
	if (!call)
		return -EINVAL;
	/* vpp_if_call 与 vpp_call_ctx 的 done/retval/sw_if_index 字段布局
	 * 完全一致，直接按指针传递即可；vpp_sdk_wait 内部负责超时。 */
	return vpp_sdk_wait((struct vpp_call_ctx *)call);
}

/*
 * ------------------------------------------------------------------ *
 * vapi 薄封装：port
 * ------------------------------------------------------------------ *
 */

/*
 * VPP binary API：af_packet_create_v3
 *
 * 功能：
 *   创建 af_packet host-interface，把 Linux 接口挂进 VPP 转发面；
 *   VPP 侧命名为 "host-<host_if_name>"。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（af_packet_create_v3_reply）。
 *
 * 请求字段：
 *   mode                  : AF_PACKET_API_MODE_ETHERNET；
 *   hw_addr/use_random    : 随机 MAC；
 *   host_if_name[64]      : Linux 接口名（定长，需 memcpy + 补 0）；
 *   rx/tx_frame_size      : 0 表示 VPP 默认；
 *   num_rx/tx_queues      : 单队列（1）；
 *   flags                 : QDISC_BYPASS。
 *
 * 应答：
 *   af_packet_create_v3_reply { retval, sw_if_index }。
 *
 * 使用方法：
 *   vapi_alloc_af_packet_create_v3 -> 填 payload ->
 *   vapi_af_packet_create_v3(ctx, msg, cb, arg) -> vpp_if_wait()。
 *
 * 注意事项：
 *   - 创建后默认 admin down，需再 set_flags；
 *   - 同名接口已存在时返回错误，调用方应 dump 反查复用；
 *   - v1/v2 已 deprecated，统一用 v3。
 */
static vapi_error_e af_packet_create_cb(struct vapi_ctx_s *ctx, void *arg,
					vapi_error_e rv, bool is_last,
					vapi_payload_af_packet_create_v3_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		call->retval = VPP_SDK_ERR;
	} else {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	}
	call->done = true;
	return VAPI_OK;
}

int vpp_if_af_packet_create(const char *linux_name, struct vpp_if_call *call)
{
	vapi_msg_af_packet_create_v3 *msg;
	vapi_error_e rv;
	size_t n;

	if (!linux_name || !linux_name[0] || !call)
		return -EINVAL;

	msg = vapi_alloc_af_packet_create_v3(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("af_packet_create_v3: alloc failed");
		return VPP_SDK_ERR;
	}

	memset(&msg->payload, 0, sizeof(msg->payload));
	msg->payload.mode = AF_PACKET_API_MODE_ETHERNET;
	msg->payload.use_random_hw_addr = true;
	n = strlen(linux_name);
	if (n >= sizeof(msg->payload.host_if_name))
		n = sizeof(msg->payload.host_if_name) - 1;
	memcpy(msg->payload.host_if_name, linux_name, n);
	msg->payload.num_rx_queues = 1;
	msg->payload.num_tx_queues = 1;
	msg->payload.flags = AF_PACKET_API_FLAG_QDISC_BYPASS;

	rv = vapi_af_packet_create_v3(vpp_sdk.ctx, msg, af_packet_create_cb,
				      call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("af_packet_create_v3: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return 0;	/* 最终结果由调用方 vpp_if_wait() 取得 */
}

/*
 * VPP binary API：af_packet_delete
 *
 * 功能：
 *   按 Linux 接口名删除 af_packet host-interface。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（autoreply { retval }）。
 *
 * 请求字段：
 *   host_if_name[64] : Linux 接口名（不带 "host-" 前缀）。
 *
 * 注意：
 *   - 删除前必须先清 L2 成员与子接口，否则 VPP 拒绝；
 *   - 不存在时 VPP 返回 -1，调用方按幂等处理。
 */
static vapi_error_e af_packet_delete_cb(struct vapi_ctx_s *ctx, void *arg,
					vapi_error_e rv, bool is_last,
					vapi_payload_af_packet_delete_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_af_packet_delete(const char *linux_name)
{
	struct vpp_if_call call = {0};
	vapi_msg_af_packet_delete *msg;
	vapi_error_e rv;
	size_t n;

	if (!linux_name || !linux_name[0])
		return -EINVAL;

	msg = vapi_alloc_af_packet_delete(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("af_packet_delete: alloc failed");
		return VPP_SDK_ERR;
	}

	memset(msg->payload.host_if_name, 0,
	       sizeof(msg->payload.host_if_name));
	n = strlen(linux_name);
	if (n >= sizeof(msg->payload.host_if_name))
		n = sizeof(msg->payload.host_if_name) - 1;
	memcpy(msg->payload.host_if_name, linux_name, n);

	rv = vapi_af_packet_delete(vpp_sdk.ctx, msg, af_packet_delete_cb,
				   &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("af_packet_delete: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_flags
 *
 * 功能：设置接口管理态（ADMIN_UP）。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   flags       : IF_STATUS_API_FLAG_ADMIN_UP(1) 或 0。
 *
 * 注意：
 *   - LINK_UP(2) 是只读状态，不能写；
 *   - 父接口与子接口都适用。
 */
static vapi_error_e set_flags_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_flags_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_set_admin(uint32_t sw_if_index, bool up)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_set_flags *msg;
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_set_flags(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_flags: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.flags = up ? IF_STATUS_API_FLAG_ADMIN_UP : 0;

	rv = vapi_sw_interface_set_flags(vpp_sdk.ctx, msg, set_flags_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_set_flags: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_mtu
 *
 * 功能：设置接口 L3/IP4/IP6/MPLS 四种 MTU。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   mtu[4]      : L3/IP4/IP6/MPLS。
 *
 * 注意：
 *   - 本项目四个值相同；
 *   - 子接口默认 MTU 为 0，创建后必须显式设置；
 *   - BVI 默认 9000。
 */
static vapi_error_e set_mtu_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_sw_interface_set_mtu_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_set_mtu *msg;
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;
	if (mtu < 576 || mtu > 65535)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_set_mtu(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_mtu: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.mtu[0] = mtu;
	msg->payload.mtu[1] = mtu;
	msg->payload.mtu[2] = mtu;
	msg->payload.mtu[3] = mtu;

	rv = vapi_sw_interface_set_mtu(vpp_sdk.ctx, msg, set_mtu_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_set_mtu: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_ip4_enable_disable /
 *                sw_interface_ip6_enable_disable
 *
 * 功能：使能/关闭接口上的 IPv4 或 IPv6 转发。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   enable      : true 使能、false 关闭。
 *
 * 注意：
 *   - 关闭 IPv4 会清掉该接口上的 IP 地址；
 *   - IPv6 地址/ND 必须先 enable IPv6。
 */
static vapi_error_e ip4_enable_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_ip4_enable_disable_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e ip6_enable_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_ip6_enable_disable_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_ip_enable(uint32_t sw_if_index, bool ipv6, bool enable)
{
	struct vpp_if_call call = {0};
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;

	if (ipv6) {
		vapi_msg_sw_interface_ip6_enable_disable *msg =
			vapi_alloc_sw_interface_ip6_enable_disable(vpp_sdk.ctx);

		if (!msg) {
			vpp_sdk_set_error("ip6_enable_disable: alloc failed");
			return VPP_SDK_ERR;
		}
		msg->payload.sw_if_index = sw_if_index;
		msg->payload.enable = enable;
		rv = vapi_sw_interface_ip6_enable_disable(
			vpp_sdk.ctx, msg, ip6_enable_cb, &call);
	} else {
		vapi_msg_sw_interface_ip4_enable_disable *msg =
			vapi_alloc_sw_interface_ip4_enable_disable(vpp_sdk.ctx);

		if (!msg) {
			vpp_sdk_set_error("ip4_enable_disable: alloc failed");
			return VPP_SDK_ERR;
		}
		msg->payload.sw_if_index = sw_if_index;
		msg->payload.enable = enable;
		rv = vapi_sw_interface_ip4_enable_disable(
			vpp_sdk.ctx, msg, ip4_enable_cb, &call);
	}

	if (rv != VAPI_OK) {
		vpp_sdk_set_error("ip%d_enable_disable: send failed: %d",
				  ipv6 ? 6 : 4, (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * ------------------------------------------------------------------ *
 * vapi 薄封装：subif
 * ------------------------------------------------------------------ *
 */

/*
 * VPP binary API：create_subif
 *
 * 功能：
 *   在父接口上创建 VLAN 子接口（802.1Q 单标签或 QinQ 双标签）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（create_subif_reply）。
 *
 * 请求字段：
 *   sw_if_index    : 父接口索引；
 *   sub_id         : 子接口编号（本项目等于 VLAN）；
 *   sub_if_flags   : ONE_TAG(2)|EXACT_MATCH(16) 或
 *                    TWO_TAG(4)|EXACT_MATCH(16)；
 *   outer_vlan_id  : 外层 VLAN；
 *   inner_vlan_id  : 内层 VLAN（QinQ 时有效）。
 *
 * 应答：
 *   create_subif_reply { retval, sw_if_index }。
 *
 * 使用方法：
 *   vapi_alloc_create_subif -> 填 payload ->
 *   vapi_create_subif(ctx, msg, cb, arg) -> vpp_if_wait()。
 *
 * 注意事项：
 *   - 子接口已存在时返回 -56（VLAN_ALREADY_EXISTS），调用方应反查复用；
 *   - 不能用 NO_TAGS 建 untagged 子接口；
 *   - 新建子接口 MTU 为 0、默认 down，需要再 set_mtu/set_flags。
 */
static vapi_error_e create_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_create_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		call->retval = VPP_SDK_ERR;
	} else {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	}
	call->done = true;
	return VAPI_OK;
}

int vpp_if_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			uint32_t flags, uint16_t outer_vid, uint16_t inner_vid,
			struct vpp_if_call *call)
{
	vapi_msg_create_subif *msg;
	vapi_error_e rv;

	if (!parent_sw_if_index || !call)
		return -EINVAL;

	msg = vapi_alloc_create_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("create_subif: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = parent_sw_if_index;
	msg->payload.sub_id = sub_id;
	msg->payload.sub_if_flags = (vapi_enum_sub_if_flags)flags;
	msg->payload.outer_vlan_id = outer_vid;
	msg->payload.inner_vlan_id = inner_vid;

	rv = vapi_create_subif(vpp_sdk.ctx, msg, create_subif_cb, call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("create_subif: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return 0;
}

/*
 * VPP binary API：delete_subif
 *
 * 功能：删除指定子接口。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 子接口索引（不是父接口）。
 *
 * 注意：
 *   - 删除前先 set_l2_bridge(disable)，避免 BD 成员引用；
 *   - 已回收返回 -2，不是子接口返回 -98，调用方按幂等处理。
 */
static vapi_error_e delete_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_delete_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_delete_subif(uint32_t subif_sw_if_index)
{
	struct vpp_if_call call = {0};
	vapi_msg_delete_subif *msg;
	vapi_error_e rv;

	if (!subif_sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_delete_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("delete_subif: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = subif_sw_if_index;

	rv = vapi_delete_subif(vpp_sdk.ctx, msg, delete_subif_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("delete_subif: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * ------------------------------------------------------------------ *
 * vapi 薄封装：svi
 * ------------------------------------------------------------------ *
 */

/*
 * VPP binary API：bvi_create
 *
 * 功能：
 *   创建一个 BVI（Bridge Virtual Interface），用作 VLAN 三层口。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（bvi_create_reply）。
 *
 * 请求字段：
 *   mac[6]         : MAC，全 0 表示由 VPP 随机生成；
 *   user_instance  : 实例号，~0 表示动态分配。
 *
 * 应答：
 *   bvi_create_reply { retval, sw_if_index }。
 *
 * 使用方法：
 *   vapi_alloc_bvi_create -> 填 payload ->
 *   vapi_bvi_create(ctx, msg, cb, arg) -> vpp_if_wait()。
 *
 * 注意事项：
 *   - BVI 创建后默认 admin down，需要 set_flags；
 *   - BVI 必须再用 sw_interface_set_l2_bridge(port_type=BVI) 加入 BD，
 *     不能当普通成员；
 *   - 实例号由调用方决定，本项目用 VLAN 作为 user_instance 便于排查。
 */
static vapi_error_e bvi_create_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_bvi_create_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		call->retval = VPP_SDK_ERR;
	} else {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	}
	call->done = true;
	return VAPI_OK;
}

int vpp_if_bvi_create(struct vpp_if_call *call)
{
	vapi_msg_bvi_create *msg;
	vapi_error_e rv;

	if (!call)
		return -EINVAL;

	msg = vapi_alloc_bvi_create(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bvi_create: alloc failed");
		return VPP_SDK_ERR;
	}
	memset(&msg->payload, 0, sizeof(msg->payload));
	msg->payload.user_instance = ~0;	/* 动态分配实例号 */

	rv = vapi_bvi_create(vpp_sdk.ctx, msg, bvi_create_cb, call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bvi_create: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return 0;
}

/*
 * VPP binary API：bvi_delete
 *
 * 功能：删除 BVI 接口。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : BVI 接口索引。
 *
 * 注意：
 *   - 删除前必须先移出 BD（BVI 角色）并清空地址；
 *   - 已删除时返回 -2，调用方按幂等处理。
 */
static vapi_error_e bvi_delete_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_bvi_delete_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_bvi_delete(uint32_t bvi_sw_if_index)
{
	struct vpp_if_call call = {0};
	vapi_msg_bvi_delete *msg;
	vapi_error_e rv;

	if (!bvi_sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_bvi_delete(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bvi_delete: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = bvi_sw_if_index;

	rv = vapi_bvi_delete(vpp_sdk.ctx, msg, bvi_delete_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bvi_delete: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_l2_bridge
 *
 * 功能：
 *   设置接口的 L2 桥接状态与角色（NORMAL / BVI / UU_FWD）。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   rx_sw_if_index : 接口索引；
 *   bd_id          : bridge domain；
 *   port_type      : L2_API_PORT_TYPE_NORMAL(0) / BVI(1) / UU_FWD(2)；
 *   shg            : split horizon group，0 表示不隔离；
 *   enable         : true 加入，false 移出（回到 L3）。
 *
 * 注意：
 *   - access/native 必须对父接口调用（untagged 快路径保留父索引）；
 *   - BVI 必须用 BVI 角色；
 *   - 移出时 bd_id 被忽略，但为了日志仍传入。
 */
/*
 * sw_interface_set_l2_bridge 的应答回调：只有 { retval }。
 * retval 非 0 表示 BD 不存在、接口不是以太网或 BVI 冲突。
 */
static vapi_error_e set_l2_bridge_cb(struct vapi_ctx_s *ctx, void *arg,
				     vapi_error_e rv, bool is_last,
				     vapi_payload_sw_interface_set_l2_bridge_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_set_l2_bridge(uint32_t sw_if_index, uint32_t bd_id, int port_type,
			 bool enable)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_set_l2_bridge *msg;
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_set_l2_bridge(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_l2_bridge: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.rx_sw_if_index = sw_if_index;
	msg->payload.bd_id = bd_id;
	msg->payload.port_type = (vapi_enum_l2_port_type)port_type;
	msg->payload.shg = 0;
	msg->payload.enable = enable;

	rv = vapi_sw_interface_set_l2_bridge(vpp_sdk.ctx, msg,
					     set_l2_bridge_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_set_l2_bridge: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * ------------------------------------------------------------------ *
 * vapi 薄封装：SVI 地址 / VRF / unnumbered
 * ------------------------------------------------------------------ *
 */

/*
 * VPP binary API：sw_interface_add_del_address
 *
 * 功能：
 *   给接口添加/删除一个 IP 地址（IPv4/IPv6 由 prefix.af 区分），
 *   同时 VPP 会自动生成该前缀的 connected 路由与 /32 local 路由。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引（SVI 时为 BVI 索引）；
 *   is_add      : true 添加、false 删除；
 *   del_all     : true 时删除该接口全部地址（prefix 忽略）；
 *   prefix      : address_with_prefix（address + 长度）。
 *
 * 注意：
 *   - 重复添加同一地址返回 -105（ADDRESS_IN_USE），调用方按幂等处理；
 *   - connected/local 路由由 VPP 自动生成，路由模块不要重复添加；
 *   - del_all=true 时 is_add 可为 false，prefix 置零即可。
 */
static vapi_error_e add_del_addr_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_sw_interface_add_del_address_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_add_del_addr(uint32_t sw_if_index, bool is_add, bool del_all,
			const struct vpp_sdk_if_prefix *pfx)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_add_del_address *msg;
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;
	if (!del_all && !pfx)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_add_del_address(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_add_del_address: alloc failed");
		return VPP_SDK_ERR;
	}
	memset(&msg->payload, 0, sizeof(msg->payload));
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.is_add = is_add;
	msg->payload.del_all = del_all;

	if (!del_all && pfx) {
		msg->payload.prefix.address.af =
			(pfx->af == 0) ? ADDRESS_IP4 : ADDRESS_IP6;
		if (pfx->af == 0)
			memcpy(msg->payload.prefix.address.un.ip4,
			       pfx->addr, 4);
		else
			memcpy(msg->payload.prefix.address.un.ip6,
			       pfx->addr, 16);
		msg->payload.prefix.len = pfx->len;
	}

	rv = vapi_sw_interface_add_del_address(vpp_sdk.ctx, msg,
					       add_del_addr_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_add_del_address: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_table
 *
 * 功能：把接口绑定到指定 VRF（FIB table）。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   is_ipv6     : false=IPv4，true=IPv6；
 *   vrf_id      : FIB table ID。
 *
 * 注意：
 *   - 修改 table 后已有地址不会自动迁移，需要重新添加；
 *   - 与 unnumbered 互斥。
 */
static vapi_error_e set_table_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_table_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_set_table(uint32_t sw_if_index, bool ipv6, uint32_t vrf_id)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_set_table *msg;
	vapi_error_e rv;

	if (!sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_set_table(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_table: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.is_ipv6 = ipv6;
	msg->payload.vrf_id = vrf_id;

	rv = vapi_sw_interface_set_table(vpp_sdk.ctx, msg, set_table_cb,
					 &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_set_table: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * VPP binary API：sw_interface_get_table
 *
 * 功能：查询接口当前绑定的 VRF 表。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client
 *   （sw_interface_get_table_reply { retval, vrf_id }）。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   is_ipv6     : false=IPv4，true=IPv6。
 *
 * 注意：这是普通请求/应答（非 autoreply），reply 只有一条。
 */
static vapi_error_e get_table_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_get_table_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv != VAPI_OK || !reply) {
		call->retval = VPP_SDK_ERR;
	} else {
		call->retval = reply->retval;
		call->vrf_id = reply->vrf_id;
	}
	call->done = true;
	return VAPI_OK;
}

int vpp_if_get_table(uint32_t sw_if_index, bool ipv6, uint32_t *vrf_id)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_get_table *msg;
	vapi_error_e rv;
	int rc;

	if (!sw_if_index || !vrf_id)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_get_table(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_get_table: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.is_ipv6 = ipv6;

	rv = vapi_sw_interface_get_table(vpp_sdk.ctx, msg, get_table_cb,
					 &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_get_table: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_if_wait(&call);
	if (rc == 0)
		*vrf_id = call.vrf_id;
	return rc;
}

/*
 * VPP binary API：sw_interface_set_unnumbered
 *
 * 功能：把某接口设为“去编号”，借用另一个接口的 IP 地址。
 *
 * 消息方向：client -> VPP（request），VPP -> client（autoreply）。
 *
 * 请求字段：
 *   sw_if_index            : 提供地址的接口；
 *   unnumbered_sw_if_index : 借用地址的接口；
 *   is_add                 : true 建立、false 取消。
 *
 * 注意：
 *   - 与 set_table 互斥；
 *   - 借用方不能自己再加地址。
 */
static vapi_error_e set_unnumbered_cb(struct vapi_ctx_s *ctx, void *arg,
				      vapi_error_e rv, bool is_last,
				      vapi_payload_sw_interface_set_unnumbered_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_if_set_unnumbered(uint32_t peer_sw_if_index,
			  uint32_t unnumbered_sw_if_index, bool add)
{
	struct vpp_if_call call = {0};
	vapi_msg_sw_interface_set_unnumbered *msg;
	vapi_error_e rv;

	if (!peer_sw_if_index || !unnumbered_sw_if_index)
		return -EINVAL;

	msg = vapi_alloc_sw_interface_set_unnumbered(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_set_unnumbered: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = peer_sw_if_index;
	msg->payload.unnumbered_sw_if_index = unnumbered_sw_if_index;
	msg->payload.is_add = add;

	rv = vapi_sw_interface_set_unnumbered(vpp_sdk.ctx, msg,
					      set_unnumbered_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_set_unnumbered: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_if_wait(&call);
}

/*
 * ------------------------------------------------------------------ *
 * vapi 薄封装：dump 类（接口详情、BD 详情、地址列表）
 * ------------------------------------------------------------------ *
 */

/*
 * 收集上下文：sw_interface_dump 结果。
 *
 * 用途：
 *   - 端口查询（vpp_sdk_port_get/dump）；
 *   - 子接口查询（vpp_sdk_subif_get/dump）。
 * 不能在回调里做耗时操作；只做拷贝。
 */
#define IF_DUMP_MAX_ENTRIES 128

struct if_dump_entry {
	uint32_t sw_if_index;
	uint32_t sup_sw_if_index;
	uint32_t flags;
	uint32_t mtu;
	uint32_t sub_id;
	uint8_t sub_number_of_tags;
	uint16_t sub_outer_vlan_id;
	uint16_t sub_inner_vlan_id;
	uint32_t sub_if_flags;
	uint8_t mac[6];
	char name[65];
};

struct if_dump_ctx {
	struct vpp_if_call call;
	struct if_dump_entry *entries;	/* 输出缓冲（调用方提供） */
	int max;			/* 缓冲容量 */
	int count;			/* 已收集数量 */
};

/*
 * VPP binary API：sw_interface_dump 的应答回调。
 *
 * 参数：
 *   reply   : sw_interface_details；dump 结束的 control_ping_reply
 *             以 reply==NULL、is_last==true 调用，必须判空；
 *   is_last : 最后一条标志；
 *   arg     : struct if_dump_ctx。
 *
 * 注意：
 *   - 顶层与子接口都会返回：顶层 sup_sw_if_index==sw_if_index；
 *   - interface_name 是定长 64 字节，必须复制后补 0。
 */
static vapi_error_e if_dump_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_sw_interface_details *reply)
{
	struct if_dump_ctx *d = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		d->call.retval = VPP_SDK_ERR;
		d->call.done = true;
		return VAPI_OK;
	}

	if (reply && d->count < d->max) {
		struct if_dump_entry *e = &d->entries[d->count];

		memset(e, 0, sizeof(*e));
		e->sw_if_index = reply->sw_if_index;
		e->sup_sw_if_index = reply->sup_sw_if_index;
		e->flags = reply->flags;
		e->mtu = reply->mtu[0];
		e->sub_id = reply->sub_id;
		e->sub_number_of_tags = reply->sub_number_of_tags;
		e->sub_outer_vlan_id = reply->sub_outer_vlan_id;
		e->sub_inner_vlan_id = reply->sub_inner_vlan_id;
		e->sub_if_flags = reply->sub_if_flags;
		memcpy(e->mac, reply->l2_address, 6);
		memcpy(e->name, reply->interface_name, 64);
		e->name[64] = '\0';
		d->count++;
	}

	if (is_last)
		d->call.done = true;
	return VAPI_OK;
}

/*
 * 执行一次 sw_interface_dump，把结果收集到 entries。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) -> name_filter_valid=false ->
 *   vapi_sw_interface_dump(ctx, msg, cb, arg) -> vpp_if_wait()。
 *
 * 返回收集数量；负数为错误。
 */
int vpp_if_dump_interfaces(struct if_dump_entry *entries, int max)
{
	struct if_dump_ctx d = {0};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;
	int rc;

	if (!entries || max <= 0)
		return -EINVAL;

	d.entries = entries;
	d.max = max;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("sw_interface_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, if_dump_cb, &d);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("sw_interface_dump: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_if_wait(&d.call);
	if (rc)
		return rc;
	return d.count;
}

/*
 * VPP binary API：bridge_domain_dump / bridge_domain_details
 *
 * 功能：
 *   查询某个 BD 的详情，取出 bvi_sw_if_index 与 bd_tag。
 *
 * 消息方向：
 *   client -> VPP（bridge_domain_dump{bd_id=vlan}），
 *   VPP -> client 多条 bridge_domain_details，以 control_ping_reply 结束。
 *
 * 请求字段：
 *   bd_id      : 要查询的 BD（本项目 == VLAN）；
 *   sw_if_index: ~0 表示不限接口。
 *
 * 应答字段：
 *   bridge_domain_details.bvi_sw_if_index : BVI 索引（无则 ~0）；
 *   bridge_domain_details.bd_tag[64]      : BD 标签。
 *
 * 注意：
 *   - dump 最后一条 reply 为 NULL，必须判空；
 *   - 找不到 BD 时 count 为 0，返回 -ENOENT。
 */
struct if_bd_ctx {
	struct vpp_if_call call;
	uint32_t bd_id;
	bool found;
	uint32_t bvi_sw_if_index;
};

static vapi_error_e if_bd_cb(struct vapi_ctx_s *ctx, void *arg,
			     vapi_error_e rv, bool is_last,
			     vapi_payload_bridge_domain_details *reply)
{
	struct if_bd_ctx *b = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		b->call.retval = VPP_SDK_ERR;
		b->call.done = true;
		return VAPI_OK;
	}
	if (reply && reply->bd_id == b->bd_id) {
		b->found = true;
		b->bvi_sw_if_index = reply->bvi_sw_if_index;
	}
	if (is_last)
		b->call.done = true;
	return VAPI_OK;
}

int vpp_if_bd_get_bvi(uint32_t bd_id, uint32_t *bvi_sw_if_index, bool *found)
{
	struct if_bd_ctx b = {0};
	vapi_msg_bridge_domain_dump *msg;
	vapi_error_e rv;
	int rc;

	if (!bd_id || !bvi_sw_if_index || !found)
		return -EINVAL;

	b.bd_id = bd_id;
	msg = vapi_alloc_bridge_domain_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("bridge_domain_dump: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.bd_id = bd_id;
	msg->payload.sw_if_index = ~0u;

	rv = vapi_bridge_domain_dump(vpp_sdk.ctx, msg, if_bd_cb, &b);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("bridge_domain_dump: send failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_if_wait(&b.call);
	if (rc)
		return rc;
	*found = b.found;
	*bvi_sw_if_index = b.found ? b.bvi_sw_if_index : 0;
	return b.found ? 0 : -ENOENT;
}

/*
 * VPP binary API：ip_address_dump / ip_address_details
 *
 * 功能：枚举某接口上的 IPv4 或 IPv6 地址。
 *
 * 消息方向：
 *   client -> VPP（ip_address_dump{sw_if_index, is_ipv6}），
 *   VPP -> client 多条 ip_address_details，以 control_ping_reply 结束。
 *
 * 请求字段：
 *   sw_if_index : 接口索引；
 *   is_ipv6     : false=IPv4，true=IPv6。
 *
 * 应答字段：
 *   ip_address_details.prefix : 地址 + 长度。
 *
 * 注意：最后一条 reply 为 NULL；同一个接口的 IPv4/IPv6 需要分两次 dump。
 */
struct if_addr_ctx {
	struct vpp_if_call call;
	uint32_t sw_if_index;
	uint16_t vlan;
	vpp_sdk_addr_cb_t cb;
	void *cb_arg;
	int count;
};

/* vapi 前缀 -> 内部前缀（纯数据拷贝，不涉及字节序转换）。 */
static void if_prefix_from_vapi(const vapi_type_prefix *src,
				struct vpp_sdk_if_prefix *out)
{
	out->af = (src->address.af == ADDRESS_IP6) ? 1 : 0;
	if (out->af == 0)
		memcpy(out->addr, src->address.un.ip4, 4);
	else
		memcpy(out->addr, src->address.un.ip6, 16);
	out->len = src->len;
}

static vapi_error_e if_addr_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_ip_address_details *reply)
{
	struct if_addr_ctx *a = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		a->call.retval = VPP_SDK_ERR;
		a->call.done = true;
		return VAPI_OK;
	}
	if (reply && reply->sw_if_index == a->sw_if_index) {
		vpp_if_prefix pfx;
		char buf[64];

		if_prefix_from_vapi(&reply->prefix, &pfx);
		if (vpp_sdk_if_format_prefix(&pfx, buf, sizeof(buf)) > 0) {
			a->count++;
			if (a->cb)
				a->cb(a->vlan, buf, a->cb_arg);
		}
	}
	if (is_last)
		a->call.done = true;
	return VAPI_OK;
}

int vpp_if_dump_addr(uint32_t sw_if_index, uint16_t vlan,
		     vpp_sdk_addr_cb_t cb, void *cb_arg)
{
	struct if_addr_ctx a = {0};
	int total = 0;
	int rc;

	if (!sw_if_index)
		return -EINVAL;

	a.sw_if_index = sw_if_index;
	a.vlan = vlan;
	a.cb = cb;
	a.cb_arg = cb_arg;

	for (int v6 = 0; v6 <= 1; v6++) {
		vapi_msg_ip_address_dump *msg;
		vapi_error_e rv;

		msg = vapi_alloc_ip_address_dump(vpp_sdk.ctx);
		if (!msg) {
			vpp_sdk_set_error("ip_address_dump: alloc failed");
			return VPP_SDK_ERR;
		}
		msg->payload.sw_if_index = sw_if_index;
		msg->payload.is_ipv6 = v6;

		a.call.done = false;
		a.call.retval = 0;
		rv = vapi_ip_address_dump(vpp_sdk.ctx, msg, if_addr_cb, &a);
		if (rv != VAPI_OK) {
			vpp_sdk_set_error("ip_address_dump: send failed: %d",
					  (int)rv);
			return VPP_SDK_ERR;
		}
		rc = vpp_if_wait(&a.call);
		if (rc)
			return rc;
	}
	total = a.count;
	return total;
}

/*
 * ------------------------------------------------------------------ *
 * 二、port：公共 API
 * ------------------------------------------------------------------ *
 */

/*
 * 在 dump 结果里按名字找接口。
 *
 * 匹配规则（与 portmap 一致）：
 *   - VPP 名 == 目标名，或；
 *   - VPP 名去掉 "host-" 前缀后 == 目标 Linux 名。
 */
static const struct if_dump_entry *if_dump_find_name(
	const struct if_dump_entry *entries, int count, const char *name)
{
	const char *base = name;

	if (!entries || !name)
		return NULL;
	if (!strncmp(base, "host-", 5))
		base += 5;

	for (int i = 0; i < count; i++) {
		const char *v = entries[i].name;

		if (!strcmp(v, name))
			return &entries[i];
		if (!strncmp(v, "host-", 5) && !strcmp(v + 5, base))
			return &entries[i];
	}
	return NULL;
}

/* 端口是否已存在于 VPP（通过 dump 判断）。调用方持锁。 */
static const struct if_dump_entry *if_port_find_existing(const char *linux_name)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	int n;

	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0)
		return NULL;
	return if_dump_find_name(entries, n, linux_name);
}

int vpp_sdk_port_create(const char *linux_name, uint32_t *sw_if_index)
{
	struct vpp_if_call call = {0};
	const struct if_dump_entry *existing;
	int rv;

	if (!linux_name || !linux_name[0])
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	/* 幂等：已存在直接返回索引。 */
	existing = if_port_find_existing(linux_name);
	if (existing) {
		if (sw_if_index)
			*sw_if_index = existing->sw_if_index;
		vpp_sdk_unlock();
		return 0;
	}

	/*
	 * af_packet_create_v3 的应答要在回调里读 sw_if_index，
	 * 因此这里不能用 vpp_if_wait（它只回传 retval）。直接同步等待。
	 */
	{
		struct vpp_call_ctx c2 = {.done = false, .retval = 0, .sw_if_index = 0, .vrf_id = 0, .arg = NULL, .cb = NULL, .cb_arg = NULL};

		rv = vpp_if_af_packet_create(linux_name,
					     (struct vpp_if_call *)&c2);
		if (rv == 0)
			rv = vpp_sdk_wait(&c2);
		vpp_sdk_dbg("if: port_create(%s) rv=%d done=%d retval=%d "
			    "sw_if_index=%u", linux_name, rv, c2.done,
			    c2.retval, c2.sw_if_index);
		if (rv == 0 && c2.retval != 0)
			rv = c2.retval;
		call.sw_if_index = c2.sw_if_index;
		call.retval = c2.retval;
	}

	if (rv == 0) {
		/* 创建后立刻纳入端口映射，后续 subif/svi 能按名字解析。 */
		(void)vpp_sdk_reload_ports();
		{
			struct vpp_sdk_if_port_shadow *ps =
				vpp_sdk_if_port_shadow_alloc(linux_name);

			if (ps) {
				ps->sw_if_index = call.sw_if_index;
				ps->admin_up = false;
			}
		}
		if (sw_if_index)
			*sw_if_index = call.sw_if_index;
		vpp_sdk_log("port %s: created sw_if_index=%u", linux_name,
			    call.sw_if_index);
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_port_delete(const char *linux_name)
{
	int rv;

	if (!linux_name || !linux_name[0])
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	/*
	 * 不存在的接口：先清影子再返回成功（幂等）。
	 * 注意：VPP 侧 af_packet_delete 对不存在的接口返回 -1。
	 */
	if (!if_port_find_existing(linux_name)) {
		vpp_sdk_if_subif_shadow_free_parent(linux_name);
		vpp_sdk_unlock();
		return 0;
	}

	rv = vpp_if_af_packet_delete(linux_name);
	if (rv == 0) {
		vpp_sdk_if_subif_shadow_free_parent(linux_name);
		(void)vpp_sdk_reload_ports();
		vpp_sdk_log("port %s: deleted", linux_name);
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_port_set_admin(const char *linux_name, bool up)
{
	uint32_t idx;
	int rv;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	idx = if_resolve_port(linux_name);
	if (!idx) {
		vpp_sdk_set_error("port %s: not mapped", linux_name);
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_set_admin(idx, up);
	if (rv == 0) {
		struct vpp_sdk_if_port_shadow *ps =
			vpp_sdk_if_port_shadow_find(linux_name);

		if (ps) {
			ps->sw_if_index = idx;
			ps->admin_up = up;
		}
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_port_set_mtu(const char *linux_name, uint32_t mtu)
{
	uint32_t idx;
	int rv;

	if (mtu < 576 || mtu > 65535)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	idx = if_resolve_port(linux_name);
	if (!idx) {
		vpp_sdk_set_error("port %s: not mapped", linux_name);
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_set_mtu(idx, mtu);
	if (rv == 0) {
		struct vpp_sdk_if_port_shadow *ps =
			vpp_sdk_if_port_shadow_find(linux_name);

		if (!ps)
			ps = vpp_sdk_if_port_shadow_alloc(linux_name);
		if (ps) {
			ps->sw_if_index = idx;
			ps->mtu = mtu;
		}
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_port_enable_ip(const char *linux_name, bool ipv6, bool enable)
{
	uint32_t idx;
	int rv;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	idx = if_resolve_port(linux_name);
	if (!idx) {
		vpp_sdk_set_error("port %s: not mapped", linux_name);
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_if_ip_enable(idx, ipv6, enable);
	vpp_sdk_unlock();
	return rv;
}

/*
 * 用一条 dump 结果填充 port_info。
 *
 * L2 状态通过“该口是否在某个 BD 中”判断：
 *   - 这里只做一次 sw_interface_dump，BD 归属由调用方（或
 *     vpp_sdk_port_get 的第二次 dump）补充；
 *   - 为简化实现，port_get 直接用 sw_interface_details 的
 *     sup_sw_if_index/flags/mtu，is_l2/bd_id 由 unioned BD 信息补充。
 */
static void if_fill_port_info(const struct if_dump_entry *e,
			      struct vpp_sdk_port_info *out)
{
	const char *vpp_name = e->name;
	const char *linux_name = vpp_name;

	/* af_packet 接口 VPP 名为 host-<linux>，还原成 Linux 名。 */
	if (!strncmp(vpp_name, "host-", 5))
		linux_name = vpp_name + 5;

	/* 名字可能超过目标缓冲（IFNAMSIZ=16 / vpp_name=64），显式截断。 */
	{
		size_t n = strlen(linux_name);

		if (n >= sizeof(out->linux_name))
			n = sizeof(out->linux_name) - 1;
		memcpy(out->linux_name, linux_name, n);
		out->linux_name[n] = '\0';
	}
	{
		size_t n = strlen(vpp_name);

		if (n >= sizeof(out->vpp_name))
			n = sizeof(out->vpp_name) - 1;
		memcpy(out->vpp_name, vpp_name, n);
		out->vpp_name[n] = '\0';
	}
	out->sw_if_index = e->sw_if_index;
	out->parent_sw_if_index = e->sup_sw_if_index;
	out->admin_up = !!(e->flags & IF_STATUS_API_FLAG_ADMIN_UP);
	out->link_up = !!(e->flags & IF_STATUS_API_FLAG_LINK_UP);
	out->mtu = e->mtu;
	out->is_l2 = false;
	out->bd_id = 0;
}

int vpp_sdk_port_get(const char *ifname, struct vpp_sdk_port_info *out)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	const struct if_dump_entry *e;
	int n;

	if (!ifname || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0) {
		vpp_sdk_unlock();
		return n;
	}
	e = if_dump_find_name(entries, n, ifname);
	if (!e) {
		vpp_sdk_unlock();
		return -ENOENT;
	}
	memset(out, 0, sizeof(*out));
	if_fill_port_info(e, out);
	{
		/*
		 * is_l2/bd_id 的精确值需要查询 BD 成员关系；这里用影子
		 * 中的端口记录给出保守值：被本 SDK 创建或设置过属性的
		 * 端口标记为“已纳管”，BD 归属由 VLAN 模块维护。
		 */
		struct vpp_sdk_if_port_shadow *ps =
			vpp_sdk_if_port_shadow_find(out->linux_name);

		if (ps) {
			ps->sw_if_index = out->sw_if_index;
			ps->admin_up = out->admin_up;
			if (ps->mtu)
				out->mtu = ps->mtu;
		}
	}
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_port_dump(vpp_sdk_port_cb_t cb, void *arg)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	int n, count = 0;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0) {
		vpp_sdk_unlock();
		return n;
	}

	for (int i = 0; i < n; i++) {
		struct vpp_sdk_port_info info;

		/* 只回调顶层接口（子接口由 subif 模块负责）。 */
		if (entries[i].sup_sw_if_index != entries[i].sw_if_index)
			continue;
		memset(&info, 0, sizeof(info));
		if_fill_port_info(&entries[i], &info);
		count++;
		if (!cb(&info, arg))
			break;
	}
	vpp_sdk_unlock();
	return count;
}

uint32_t vpp_sdk_port_sw_if_index(const char *ifname)
{
	uint32_t idx;

	if (!ifname || !ifname[0])
		return 0;
	vpp_sdk_lock();
	idx = if_resolve_port(ifname);
	vpp_sdk_unlock();
	return idx;
}

/*
 * ------------------------------------------------------------------ *
 * 三、subif：公共 API
 * ------------------------------------------------------------------ *
 */

/* 把 dump 条目填充为 subif_info。 */
static void if_fill_subif_info(const struct if_dump_entry *e,
			       struct vpp_sdk_subif_info *out)
{
	out->parent_sw_if_index = e->sup_sw_if_index;
	out->sw_if_index = e->sw_if_index;
	out->sub_id = e->sub_id;
	out->tag_mode = (e->sub_number_of_tags >= 2)
				? VPP_SDK_SUBIF_TWO_TAG
				: VPP_SDK_SUBIF_ONE_TAG;
	out->outer_vid = e->sub_outer_vlan_id;
	out->inner_vid = e->sub_inner_vlan_id;
	out->mtu = e->mtu;
	out->admin_up = !!(e->flags & IF_STATUS_API_FLAG_ADMIN_UP);
}

int vpp_sdk_subif_create(const char *parent_name, uint32_t sub_id,
			 uint8_t tag_mode, uint16_t outer_vid,
			 uint16_t inner_vid, uint32_t *sw_if_index)
{
	struct vpp_sdk_if_subif_shadow *s;
	struct vpp_if_call call = {0};
	uint32_t parent_idx;
	uint32_t flags;
	int rv;

	if (!parent_name || !parent_name[0])
		return -EINVAL;
	if (tag_mode != VPP_SDK_SUBIF_ONE_TAG &&
	    tag_mode != VPP_SDK_SUBIF_TWO_TAG)
		return -EINVAL;
	if (sub_id == 0)
		return -EINVAL;
	if (outer_vid < 1 || outer_vid > 4094)
		return -EINVAL;
	if (tag_mode == VPP_SDK_SUBIF_TWO_TAG &&
	    (inner_vid < 1 || inner_vid > 4094))
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	parent_idx = if_resolve_port(parent_name);
	if (!parent_idx) {
		vpp_sdk_set_error("subif: parent %s not mapped", parent_name);
		vpp_sdk_unlock();
		return -ENODEV;
	}

	/* 影子命中：直接把缓存索引返回（幂等）。 */
	s = vpp_sdk_if_subif_shadow_find(parent_name, sub_id);
	if (s && s->sw_if_index) {
		if (sw_if_index)
			*sw_if_index = s->sw_if_index;
		vpp_sdk_unlock();
		return 0;
	}

	flags = if_subif_flags(tag_mode);
	rv = vpp_if_create_subif(parent_idx, sub_id, flags, outer_vid,
				 inner_vid, &call);
	if (rv == 0)
		rv = vpp_if_wait(&call);
	if (rv == 0 && call.retval != 0)
		rv = call.retval;

	/*
	 * 子接口已存在（-56）：VPP 认为重复创建成功，
	 * 但我们要拿回真实索引，走一次反查。
	 */
	if (rv == VPP_ERR_SUBIF_EXISTS) {
		struct vpp_sdk_subif_info info;

		if (vpp_sdk_subif_get(parent_name, sub_id, &info) == 0) {
			call.sw_if_index = info.sw_if_index;
			rv = 0;
		}
	}

	if (rv == 0) {
		s = vpp_sdk_if_subif_shadow_alloc(parent_name, sub_id);
		if (s) {
			s->parent_sw_if_index = parent_idx;
			s->tag_mode = tag_mode;
			s->outer_vid = outer_vid;
			s->inner_vid = inner_vid;
			s->sw_if_index = call.sw_if_index;
		}

		/*
		 * 子接口 MTU 默认是 0、状态默认 down：
		 * 必须显式设置 MTU（继承父口）并拉起，否则转发异常。
		 */
		{
			uint32_t mtu = 1500;

			(void)vpp_sdk_get_if_mtu(parent_idx, &mtu);
			if (mtu < 576)
				mtu = 1500;
			(void)vpp_if_set_mtu(call.sw_if_index, mtu);
			(void)vpp_if_set_admin(call.sw_if_index, true);
		}

		if (sw_if_index)
			*sw_if_index = call.sw_if_index;
		vpp_sdk_log("subif %s.%u: created sw_if_index=%u mode=%u "
			    "outer=%u inner=%u",
			    parent_name, sub_id, call.sw_if_index, tag_mode,
			    outer_vid, inner_vid);
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_subif_delete(const char *parent_name, uint32_t sub_id)
{
	struct vpp_sdk_if_subif_shadow *s;
	uint32_t idx = 0;
	int rv;

	if (!parent_name || !parent_name[0] || sub_id == 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	s = vpp_sdk_if_subif_shadow_find(parent_name, sub_id);
	if (s && s->sw_if_index) {
		idx = s->sw_if_index;
	} else {
		/* 影子未命中：按 (父口, sub_id) 反查一次。 */
		uint32_t parent_idx = if_resolve_port(parent_name);

		if (!parent_idx) {
			vpp_sdk_unlock();
			return 0;	/* 父口都不在，子接口自然不存在 */
		}
		idx = 0;
		{
			struct vpp_sdk_subif_info info;

			if (vpp_sdk_subif_get(parent_name, sub_id, &info) == 0)
				idx = info.sw_if_index;
		}
	}

	if (!idx) {
		/* 幂等：不存在视为成功。 */
		if (s)
			vpp_sdk_if_subif_shadow_free(s);
		vpp_sdk_unlock();
		return 0;
	}

	rv = vpp_if_delete_subif(idx);
	/* -2 已回收 / -98 不是子接口：都按幂等处理。 */
	if (rv == VPP_ERR_INVALID_SW_IF || rv == VPP_ERR_INVALID_SUBIF)
		rv = 0;

	if (rv == 0) {
		if (!s)
			s = vpp_sdk_if_subif_shadow_find(parent_name, sub_id);
		if (s)
			vpp_sdk_if_subif_shadow_free(s);
		vpp_sdk_log("subif %s.%u: deleted sw_if_index=%u",
			    parent_name, sub_id, idx);
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_subif_get(const char *parent_name, uint32_t sub_id,
		      struct vpp_sdk_subif_info *out)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	int n;
	uint32_t parent_idx = 0;

	if (!parent_name || !out || sub_id == 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	if (parent_name[0])
		parent_idx = if_resolve_port(parent_name);

	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0) {
		vpp_sdk_unlock();
		return n;
	}

	for (int i = 0; i < n; i++) {
		const struct if_dump_entry *e = &entries[i];

		if (e->sup_sw_if_index == e->sw_if_index)
			continue;	/* 跳过顶层口 */
		if (e->sub_id != sub_id)
			continue;
		if (parent_idx && e->sup_sw_if_index != parent_idx)
			continue;
		memset(out, 0, sizeof(*out));
		if_fill_subif_info(e, out);
		vpp_sdk_unlock();
		return 0;
	}

	vpp_sdk_unlock();
	return -ENOENT;
}

int vpp_sdk_subif_lookup(const char *parent_name, uint32_t sub_id,
			 uint16_t outer_vid, uint16_t inner_vid,
			 uint32_t *sw_if_index)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	uint32_t parent_idx = 0;
	int n;

	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	if (parent_name && parent_name[0])
		parent_idx = if_resolve_port(parent_name);

	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0) {
		vpp_sdk_unlock();
		return n;
	}

	for (int i = 0; i < n; i++) {
		const struct if_dump_entry *e = &entries[i];

		if (e->sup_sw_if_index == e->sw_if_index)
			continue;
		if (sub_id && e->sub_id != sub_id)
			continue;
		if (parent_idx && e->sup_sw_if_index != parent_idx)
			continue;
		if (outer_vid && e->sub_outer_vlan_id != outer_vid)
			continue;
		if (inner_vid && e->sub_inner_vlan_id != inner_vid)
			continue;
		*sw_if_index = e->sw_if_index;
		vpp_sdk_unlock();
		return 0;
	}

	vpp_sdk_unlock();
	return -ENOENT;
}

int vpp_sdk_subif_dump(const char *parent_name, vpp_sdk_subif_cb_t cb,
		       void *arg)
{
	static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
	uint32_t parent_idx = 0;
	int n, count = 0;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	if (parent_name && parent_name[0])
		parent_idx = if_resolve_port(parent_name);

	n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);
	if (n < 0) {
		vpp_sdk_unlock();
		return n;
	}

	for (int i = 0; i < n; i++) {
		struct vpp_sdk_subif_info info;
		const struct if_dump_entry *e = &entries[i];

		if (e->sup_sw_if_index == e->sw_if_index)
			continue;
		if (parent_idx && e->sup_sw_if_index != parent_idx)
			continue;
		memset(&info, 0, sizeof(info));
		if_fill_subif_info(e, &info);
		count++;
		if (!cb(&info, arg))
			break;
	}
	vpp_sdk_unlock();
	return count;
}

int vpp_sdk_subif_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	int rv;

	if (!sw_if_index)
		return -EINVAL;
	if (mtu < 576 || mtu > 65535)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = vpp_if_set_mtu(sw_if_index, mtu);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_subif_set_admin(uint32_t sw_if_index, bool up)
{
	int rv;

	if (!sw_if_index)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = vpp_if_set_admin(sw_if_index, up);
	vpp_sdk_unlock();
	return rv;
}

/*
 * ------------------------------------------------------------------ *
 * 四、svi：公共 API
 * ------------------------------------------------------------------ *
 *
 * SVI 的完整链路（顺序不能乱）：
 *   1) bridge_domain_add_del_v2(is_add=true, bd_id=vlan)
 *        —— 复用 VLAN 模块的 vpp_sdk_vlan_create，保证 bd_tag 归属一致；
 *   2) bvi_create
 *        —— 生成 BVI 接口；
 *   3) sw_interface_set_l2_bridge(bvi, bd_id=vlan, port_type=BVI)
 *        —— 把 BVI 挂到同号 BD 的 BVI 角色上。
 * 删除顺序相反：清地址 -> BVI 出 BD -> bvi_delete（BD 保留给 VLAN 模块）。
 */

/* 取 SVI 的 BVI 索引：先查影子，再查 bridge_domain_dump。调用方持锁。 */
static int if_svi_resolve_bvi(uint16_t vlan, uint32_t *bvi_idx, bool *in_bd)
{
	struct vpp_sdk_if_svi_shadow *s = vpp_sdk_if_svi_shadow_find(vlan);
	uint32_t idx = 0;
	bool found = false;
	int rv;

	if (s && s->bvi_sw_if_index) {
		if (bvi_idx)
			*bvi_idx = s->bvi_sw_if_index;
		if (in_bd)
			*in_bd = s->bvi_in_bd;
		return 0;
	}

	rv = vpp_if_bd_get_bvi(vlan, &idx, &found);
	if (rv != 0 || !found || idx == ~0u)
		return -ENOENT;

	s = vpp_sdk_if_svi_shadow_alloc(vlan);
	if (s) {
		s->bvi_sw_if_index = idx;
		s->bvi_in_bd = true;
	}
	if (bvi_idx)
		*bvi_idx = idx;
	if (in_bd)
		*in_bd = true;
	return 0;
}

int vpp_sdk_svi_create(uint16_t vlan, uint32_t *bvi_sw_if_index)
{
	struct vpp_sdk_if_svi_shadow *s;
	struct vpp_if_call call = {0};
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	/* 幂等：影子已有 BVI 且已入 BD，直接返回。 */
	s = vpp_sdk_if_svi_shadow_find(vlan);
	if (s && s->bvi_sw_if_index && s->bvi_in_bd) {
		if (bvi_sw_if_index)
			*bvi_sw_if_index = s->bvi_sw_if_index;
		vpp_sdk_unlock();
		return 0;
	}

	/* 1) 确保 BD 存在（内部会打 hsai:bd:<vlan> 标签）。 */
	rv = vpp_sdk_vlan_create(vlan);
	if (rv) {
		vpp_sdk_set_error("svi %u: ensure bd failed: %d", vlan, rv);
		vpp_sdk_unlock();
		return rv;
	}

	/* 2) 已有 BVI（影子/BD dump 能查到）则复用，否则创建。 */
	if (if_svi_resolve_bvi(vlan, &bvi_idx, NULL) != 0) {
		rv = vpp_if_bvi_create(&call);
		if (rv == 0)
			rv = vpp_if_wait(&call);
		if (rv == 0 && call.retval != 0)
			rv = call.retval;
		if (rv) {
			vpp_sdk_set_error("svi %u: bvi_create failed: %d", vlan,
					  rv);
			vpp_sdk_unlock();
			return rv;
		}
		bvi_idx = call.sw_if_index;
	}

	s = vpp_sdk_if_svi_shadow_alloc(vlan);
	if (!s) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	s->bvi_sw_if_index = bvi_idx;

	/* 3) BVI 以 BVI 角色加入 BD（幂等：已入则跳过）。 */
	if (!s->bvi_in_bd) {
		rv = vpp_if_set_l2_bridge(bvi_idx, vlan,
					  L2_API_PORT_TYPE_BVI, true);
		if (rv) {
			vpp_sdk_set_error("svi %u: bvi join bd failed: %d",
					  vlan, rv);
			vpp_sdk_unlock();
			return rv;
		}
		s->bvi_in_bd = true;
	}

	/* BVI 默认 down：先拉起，后续加地址才能参与转发。 */
	(void)vpp_if_set_admin(bvi_idx, true);

	if (bvi_sw_if_index)
		*bvi_sw_if_index = bvi_idx;
	vpp_sdk_log("svi %u: created bvi sw_if_index=%u", vlan, bvi_idx);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_svi_delete(uint16_t vlan)
{
	struct vpp_sdk_if_svi_shadow *s;
	uint32_t bvi_idx = 0;
	bool in_bd = false;
	int rv = 0;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	if (if_svi_resolve_bvi(vlan, &bvi_idx, &in_bd) != 0) {
		/* 影子与 BD 都查不到：视为不存在，幂等返回。 */
		s = vpp_sdk_if_svi_shadow_find(vlan);
		if (s)
			vpp_sdk_if_svi_shadow_free(s);
		vpp_sdk_unlock();
		return 0;
	}

	/* 1) 清空该 BVI 的全部地址。 */
	rv = vpp_if_add_del_addr(bvi_idx, false, true, NULL);
	if (rv && rv != -ENOENT && rv != VPP_ERR_INVALID_SW_IF)
		vpp_sdk_warn("svi %u: del_all_addr failed: %d", vlan, rv);

	/* 2) BVI 移出 BD。 */
	if (in_bd) {
		rv = vpp_if_set_l2_bridge(bvi_idx, vlan,
					  L2_API_PORT_TYPE_BVI, false);
		if (rv && rv != VPP_ERR_INVALID_SW_IF)
			vpp_sdk_warn("svi %u: bvi leave bd failed: %d", vlan,
				     rv);
	}

	/* 3) 删除 BVI。 */
	rv = vpp_if_bvi_delete(bvi_idx);
	/* -2 已回收：幂等。 */
	if (rv == VPP_ERR_INVALID_SW_IF)
		rv = 0;

	if (rv == 0) {
		s = vpp_sdk_if_svi_shadow_find(vlan);
		if (s)
			vpp_sdk_if_svi_shadow_free(s);
		vpp_sdk_log("svi %u: deleted bvi sw_if_index=%u", vlan,
			    bvi_idx);
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_get(uint16_t vlan, struct vpp_sdk_svi_info *out)
{
	struct vpp_sdk_if_svi_shadow *s;
	uint32_t bvi_idx = 0;
	uint32_t mtu = 0;
	bool in_bd = false;
	int rv;

	if (vlan < 1 || vlan > 4094 || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	rv = if_svi_resolve_bvi(vlan, &bvi_idx, &in_bd);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	memset(out, 0, sizeof(*out));
	out->vlan = vlan;
	out->bvi_sw_if_index = bvi_idx;
	out->bd_id = vlan;
	out->bvi_in_bd = in_bd;

	/* MTU 与状态来自 sw_interface_dump。 */
	{
		static struct if_dump_entry entries[IF_DUMP_MAX_ENTRIES];
		int n = vpp_if_dump_interfaces(entries, IF_DUMP_MAX_ENTRIES);

		for (int i = 0; n > 0 && i < n; i++) {
			if (entries[i].sw_if_index != bvi_idx)
				continue;
			mtu = entries[i].mtu;
			memcpy(out->mac, entries[i].mac, 6);
			out->admin_up = !!(entries[i].flags &
					   IF_STATUS_API_FLAG_ADMIN_UP);
			out->link_up = !!(entries[i].flags &
					  IF_STATUS_API_FLAG_LINK_UP);
			break;
		}
	}
	out->mtu = mtu;

	/* VRF 表：查询失败不阻断（BVI 可能尚未 enable 该协议）。 */
	(void)vpp_if_get_table(bvi_idx, false, &out->ip4_table);
	(void)vpp_if_get_table(bvi_idx, true, &out->ip6_table);

	(void)s;
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_svi_add_addr(uint16_t vlan, const char *addr)
{
	struct vpp_sdk_if_prefix pfx;
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094 || !addr)
		return -EINVAL;
	if (vpp_sdk_if_parse_prefix(addr, &pfx) != 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_set_error("svi %u: not created", vlan);
		vpp_sdk_unlock();
		return rv;
	}

	/*
	 * 加地址前先使能对应地址族的 L3 处理：
	 *   - IPv4 不在此处调 vpp_if_ip_enable：VPP 26.10 的
	 *     sw_interface_ip4_enable_disable API handler 语义反相
	 *     （enable=1 实为加 ip4-not-enabled 丢弃特性），会导致
	 *     bvi 的 ip4-unicast 残留 ip4-not-enabled、IPv4 报文被丢；
	 *     添加地址时 VPP 内部 ip4_sw_interface_enable_disable(sw,1)
	 *     已使能 IPv4（详见 vpp_sdk_if_add_del_addr 注释）；
	 *   - IPv6 需要（ip6_link_enable 语义正确），否则 ND 不生效。
	 */
	if (pfx.af == 1)
		(void)vpp_if_ip_enable(bvi_idx, true, true);

	rv = vpp_if_add_del_addr(bvi_idx, true, false, &pfx);
	/* -105 ADDRESS_IN_USE：重复添加，按幂等处理。 */
	if (rv == VPP_ERR_ADDR_IN_USE)
		rv = 0;
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_del_addr(uint16_t vlan, const char *addr)
{
	struct vpp_sdk_if_prefix pfx;
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094 || !addr)
		return -EINVAL;
	if (vpp_sdk_if_parse_prefix(addr, &pfx) != 0)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	rv = vpp_if_add_del_addr(bvi_idx, false, false, &pfx);
	if (rv == VPP_ERR_ADDR_NOT_FOUND)
		rv = 0;	/* 幂等：地址本来就不存在 */
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_del_all_addr(uint16_t vlan)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_add_del_addr(bvi_idx, false, true, NULL);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_set_table(uint16_t vlan, bool ipv6, uint32_t vrf_id)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_set_table(bvi_idx, ipv6, vrf_id);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_get_table(uint16_t vlan, bool ipv6, uint32_t *vrf_id)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094 || !vrf_id)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_get_table(bvi_idx, ipv6, vrf_id);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_set_mtu(uint16_t vlan, uint32_t mtu)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094 || mtu < 576 || mtu > 65535)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_set_mtu(bvi_idx, mtu);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_set_admin(uint16_t vlan, bool up)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_set_admin(bvi_idx, up);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_set_unnumbered(uint16_t vlan, uint16_t peer_vlan, bool enable)
{
	uint32_t bvi_idx = 0, peer_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094 || peer_vlan < 1 || peer_vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = if_svi_resolve_bvi(peer_vlan, &peer_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_set_unnumbered(peer_idx, bvi_idx, enable);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_svi_dump_addr(uint16_t vlan, vpp_sdk_addr_cb_t cb, void *arg)
{
	uint32_t bvi_idx = 0;
	int rv;

	if (vlan < 1 || vlan > 4094)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = if_svi_resolve_bvi(vlan, &bvi_idx, NULL);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	rv = vpp_if_dump_addr(bvi_idx, vlan, cb, arg);
	vpp_sdk_unlock();
	return rv;
}
