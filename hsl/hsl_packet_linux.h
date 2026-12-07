// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet Linux backend.
 *
 * One AF_PACKET/SOCK_RAW socket receives all switch protocol frames.  The
 * ingress ifindex is taken from sockaddr_ll; TX uses sendto() on the target
 * ifindex.  The HSL packet object layer does classification/dispatch.
 *
 * This backend is for the Linux/bridge regression environment and for host
 * bring-up.  On a real ASIC the HSAI backend is used instead.
 */

#ifndef HSL_PACKET_LINUX_H
#define HSL_PACKET_LINUX_H

#include <stddef.h>
#include <stdint.h>

int hsl_packet_linux_init(void);
void hsl_packet_linux_fini(void);
int hsl_packet_linux_fd(void);
int hsl_packet_linux_kernel_fd(void);
void hsl_packet_linux_read(void);
void hsl_packet_linux_kernel_read(void);
void hsl_packet_linux_set_kernel_tx_ifindex(uint32_t ifindex);
int hsl_packet_linux_send(uint32_t ifindex, uint16_t vlan, const void *data,
			  size_t len);

/* Inject a trapped frame into the kernel through the pkt-kernel TAP. */
int hsl_packet_linux_inject_kernel(const void *data, size_t len);
const char *hsl_packet_linux_kernel_ifname(void);

#endif /* HSL_PACKET_LINUX_H */
