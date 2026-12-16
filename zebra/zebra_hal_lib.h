// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra HAL interface layer (zebra_hal_*).
 *
 * This is the interface zebra directly calls.  The implementation lives in
 * src/hsl/ (HSL_LIB mode): hsl_acl / hsl_qos / hsl_sdk_ctc.  Keeping the
 * zebra_hal_* names here separates the zebra-facing contract from the HSL
 * library, so the HSL backend can be replaced without touching zebra policy
 * code.
 *
 * The Linux tc backend is still the dataplane backend for this stage; the
 * HSL object layer is kept in lock-step with zebra's compiled ACL/QoS model
 * so that switching to the HSAI/CTC backend is a backend change, not a zebra
 * rewrite.
 */

#ifndef ZEBRA_HAL_LIB_H
#define ZEBRA_HAL_LIB_H

#include <stdint.h>

#include "if.h"

struct zebra_acl_hal_group;
struct zebra_acl_group_dp;
struct zebra_policy_acl;
struct zebra_policy_map;
struct zebra_policy_if;

void zebra_hal_lib_init(void);
void zebra_hal_lib_fini(void);
void zebra_hal_lib_sync(void);

/*
 * port-mapping 端口同步创建到 Linux 内核（zebra 启动 dplane 就绪后调用）。
 * 功能：遍历显式命名端口；已存在同名 netdev 时复用，否则排队
 *       DPLANE_OP_PORT_CREATE 创建 dummy netdev。
 * 注意：全部端口结果返回后触发 HSL ifindex 重绑定；单个端口失败只告警。
 */
void zebra_hal_ports_kernel_sync(void);
/*
 * 端口内核创建结果回写（zebra_if_dplane_result 调用）。
 * @param ifname  端口名
 * @param ifindex 内核真实 ifindex；0 表示创建失败且内核无同名接口
 */
void zebra_hal_port_kernel_done(const char *ifname, ifindex_t ifindex);

/* ACL lifecycle hooks from zebra_switch_policy.c */
void zebra_hal_acl_group_create(const struct zebra_acl_hal_group *g);
void zebra_hal_acl_group_install(uint32_t group_id);
void zebra_hal_acl_group_destroy(uint32_t group_id);
void zebra_hal_acl_entry_sync(const struct zebra_acl_group_dp *g,
			      struct zebra_policy_acl *acl,
			      const struct zebra_policy_map *pm);
void zebra_hal_acl_bind(const char *ifname, uint8_t direction,
			const struct zebra_acl_hal_group *g);
void zebra_hal_acl_unbind(const char *ifname, uint8_t direction,
			  uint32_t group_id);

#endif /* ZEBRA_HAL_LIB_H */
