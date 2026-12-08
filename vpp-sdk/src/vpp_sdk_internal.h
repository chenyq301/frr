/*
 * vpp_sdk_internal.h - VPP SDK 内部数据结构与 vapi 辅助函数声明。
 *
 * 这个头文件只在 libvppsdk 内部使用，会包含 <vapi/vapi.h>，
 * 因此不能暴露给 zebra 的公共头；zebra 只包含 include/vpp_sdk.h。
 *
 * 重要：vapi_ctx_t 是 libvapiclient 的客户端上下文，不是 VPP 的 vlib_main_t。
 * 一个 ctx 对应一个 binary API 客户端（VPP 侧会分配 client_index）。
 */
#ifndef VPP_SDK_INTERNAL_H
#define VPP_SDK_INTERNAL_H

#include "vpp_sdk.h"

#include <net/if.h>
#include <time.h>

/*
 * vapi/vapi.h：
 *   - 定义 vapi_ctx_t / vapi_error_e / VAPI_OK / VAPI_MODE_BLOCKING；
 *   - 声明 vapi_ctx_alloc/free、vapi_connect/disconnect、vapi_send/recv、
 *     vapi_wait、vapi_is_msg_available 等传输层函数；
 *   - 具体消息（bridge_domain_add_del_v2 等）由各 *.api.vapi.h 生成。
 */
#include <vapi/vapi.h>

/*
 * 一个 Linux/VPP 端口的影子状态。
 *
 * 影子状态的作用：
 *   - 让重复的 vtysh 配置幂等；
 *   - 记录本 SDK 创建了哪些子接口，删除/改 VLAN 时可以精确回滚；
 *   - 避免每次 apply 都重新 dump VPP。
 */
struct vpp_port {
	char name[IFNAMSIZ];	/* zebra/Linux 名，例如 "to-h1" */
	char vpp_name[64];	/* VPP 名，例如 "host-to-h1" */
	uint32_t sw_if_index;	/* VPP 顶层接口索引（父接口） */

	/* access/native 使用的 untagged 子接口（sub_id=0），0 表示未创建。 */
	uint32_t untagged_subif;
	/* 父接口当前所在的 BD；0 表示不在任何 BD。 */
	uint16_t untagged_bd;

	/* tagged 子接口索引数组，按 vid 索引；0 表示该 VLAN 未创建子接口。 */
	uint32_t *tagged_subif;
	/* tagged 子接口当前所在的 BD，按 vid 索引；0 表示未加入。 */
	uint16_t *tagged_bd;
};

/*
 * SDK 全局状态（单例）。
 *
 * 当前实现假定单线程调用；如果未来要在多线程使用，需要在这里加锁，
 * 并保证 vapi_send/vapi_wait 不被并发调用（vapi 本身不是线程安全的）。
 */
struct vpp_sdk {
	vapi_ctx_t ctx;		/* libvapiclient 上下文，NULL 表示未分配 */
	bool ready;		/* 是否已完成 connect + 端口 dump */
	char socket[128];	/* 实际使用的 API socket 路径 */
	char last_error[256];	/* 最近一次错误文本 */

	struct vpp_port ports[VPP_SDK_MAX_PORTS];
	int nports;
};

extern struct vpp_sdk vpp_sdk;

/* 日志：当前直接写 stderr，方便在 docker logs/zebra.out 中查看。
 * 后续可替换为 FRR zlog；接口保持不变。 */
void vpp_sdk_log(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
void vpp_sdk_set_error(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

/* 重新执行 sw_interface_dump，重建端口映射。 */
int vpp_sdk_reload_ports(void);
/* 按 Linux 名或 VPP 名查找端口影子对象。 */
struct vpp_port *vpp_sdk_find_port(const char *ifname);

/*
 * 一次 binary API 请求/应答的完成上下文。
 *
 * done   : 回调是否已经收到应答（或错误）；
 * retval : VPP 返回的 retval（0 成功，负数失败）；
 * sw_if_index : create_subif 等需要返回索引的 API 使用。
 */
struct vpp_call_ctx {
	bool done;
	int retval;
	uint32_t sw_if_index;
};

/*
 * 等待 call->done 变为 true。
 *
 * 使用方法：先调用生成的 vapi_xxx() 发送请求，再调用本函数；
 * 本函数内部循环 vapi_wait()，直到回调设置 done。
 *
 * 注意：当前没有超时参数；如果 VPP 无响应，会一直阻塞。
 * 生产版本应增加超时/取消机制。
 */
int vpp_sdk_wait(struct vpp_call_ctx *call);

/*
 * 以下函数是对 VPP binary API 的薄封装，具体 API 语义见 vpp_sdk.c 中的注释。
 */
int vpp_sdk_bd_add_del(uint16_t vid, bool add);
int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index);
int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index);
int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable);
int vpp_sdk_if_set_up(uint32_t sw_if_index);
int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu);

#endif /* VPP_SDK_INTERNAL_H */
