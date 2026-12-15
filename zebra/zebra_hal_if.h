// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra HAL interface/SVI adapter.
 *
 * zebra keeps Linux ifindex handles.  HSL keeps the SDK gport and the
 * SVI VLAN -> (ifindex, gport, l3if) object.  This file is the thin adapter
 * between them and owns the public forward/reverse lookup helpers.
 */

#ifndef _ZEBRA_HAL_IF_H
#define _ZEBRA_HAL_IF_H

#include <stdbool.h>
#include <stdint.h>

#include "if.h"

#ifdef __cplusplus
extern "C" {
#endif

struct interface;
struct vty;

void zebra_hal_if_init(void);
void zebra_hal_if_fini(void);

/* SVI lifecycle.  Called from zebra_switch_if_init/fini. */
int zebra_hal_if_svi_create(struct interface *ifp, uint16_t vlan);
int zebra_hal_if_svi_delete(struct interface *ifp, uint16_t vlan);
int zebra_hal_if_svi_ifindex(uint16_t vlan, ifindex_t *ifindex);
void zebra_hal_if_svi_members_update(uint16_t vlan, const char *members);

/* Forward/reverse gport lookup.  Returns 0 on success, negative on error. */
int zebra_hal_if_gport_by_ifindex(ifindex_t ifindex, uint32_t *gport);
int zebra_hal_if_ifindex_by_gport(uint32_t gport, ifindex_t *ifindex);

/*
 * 该接口是否由 VPP/HSL 管理的数据面端口（port-mapping 物理口，或 SVI vlanN）。
 * VPP 模式下此类端口的 IP 地址只下发 VPP（HSL -> HSAI -> vpp-sdk），
 * 不下发 Linux 内核（避免 host-interface 的 Linux 协议栈用该地址回 ARP/ICMP、
 * 与 VPP 数据面形成两套栈；见 ZEBRA_ARP_VPP_ONLY）。
 */
bool zebra_hal_if_is_vpp_port(const struct interface *ifp);

void zebra_hal_if_show(struct vty *vty);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_HAL_IF_H */
