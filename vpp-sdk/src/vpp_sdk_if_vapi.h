/*
 * vpp_sdk_if_vapi.h - if 模块的 vapi 薄封装声明（仅 libvppsdk 内部）。
 *
 * 说明：
 *   - 这些函数一一对应 VPP binary API，实现在 vpp_sdk_if.c；
 *   - 每个函数都不加锁、不检查 ready（由公共 API 层保证），
 *     返回 VPP retval 或 VPP_SDK_ERR/-EINVAL；
 *   - 拆分出这个头是为了让 vpp_sdk_if_shadow.c 等纯逻辑文件可以在
 *     不包含 <vapi/...> 的情况下参与单元测试。
 */
#ifndef VPP_SDK_IF_VAPI_H
#define VPP_SDK_IF_VAPI_H

#include <stdbool.h>
#include <stdint.h>

#include "vpp_sdk.h"
#include "vpp_sdk_if.h"

/*
 * 一次请求/应答的上下文。
 *
 * 与 vpp_sdk_internal.h 中的 struct vpp_call_ctx 字段兼容；
 * 这里单独定义是为了避免纯逻辑文件包含 internal.h（会引入 vapi）。
 */
struct vpp_if_call {
	bool done;		/* 回调是否已完成 */
	int retval;		/* VPP retval 或 VPP_SDK_ERR */
	uint32_t sw_if_index;	/* create 类 API 返回的索引 */
	uint32_t vrf_id;	/* get_table 返回的 VRF 表 */
};



/* 等待一次请求完成；超时返回 -ETIMEDOUT。 */
int vpp_if_wait(struct vpp_if_call *call);

/* ---- port ---- */
int vpp_if_af_packet_create(const char *linux_name, struct vpp_if_call *call);
int vpp_if_af_packet_delete(const char *linux_name);
int vpp_if_set_admin(uint32_t sw_if_index, bool up);
int vpp_if_set_mtu(uint32_t sw_if_index, uint32_t mtu);
int vpp_if_ip_enable(uint32_t sw_if_index, bool ipv6, bool enable);

/* ---- subif ---- */
int vpp_if_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			uint32_t flags, uint16_t outer_vid, uint16_t inner_vid,
			struct vpp_if_call *call);
int vpp_if_delete_subif(uint32_t subif_sw_if_index);

/* ---- svi ---- */
int vpp_if_bvi_create(struct vpp_if_call *call);
int vpp_if_bvi_delete(uint32_t bvi_sw_if_index);
int vpp_if_set_l2_bridge(uint32_t sw_if_index, uint32_t bd_id, int port_type,
			 bool enable);
int vpp_if_add_del_addr(uint32_t sw_if_index, bool is_add, bool del_all,
			const struct vpp_sdk_if_prefix *pfx);
int vpp_if_set_table(uint32_t sw_if_index, bool ipv6, uint32_t vrf_id);
int vpp_if_get_table(uint32_t sw_if_index, bool ipv6, uint32_t *vrf_id);
int vpp_if_set_unnumbered(uint32_t peer_sw_if_index,
			  uint32_t unnumbered_sw_if_index, bool add);

#endif /* VPP_SDK_IF_VAPI_H */
