// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_packet_lldpd.h - HSL 与 lldpd 的 LLDP 协议报文直连通道。
 *
 * 设计（参考 LACPDU 的 HSL 直连通道 hsl_packet_lacpd.h，用户确认）：
 *   LLDP 协议报文路径不经过 zebra（不走 ZAPI packet broker），
 *   而是 HSL 与 lldpd 之间用 Unix 数据报 socket 直接交互：
 *
 *   收（VPP -> lldpd）：
 *     vpp l2-punt(EXCEPTION) -> vpp-sdk -> hsai -> hsl_packet_rx
 *       -> hsl_packet_lldp_deliver(port_index, data, len)  [本模块]
 *       -> AF_UNIX SOCK_DGRAM 发送到 lldpd 的接收 socket（lldpd-lldp.sock）
 *       -> lldpd_lldp_rx_read -> lldpd_recv -> 邻居状态机
 *
 *   发（lldpd -> VPP）：
 *     lldp_send -> interfaces_send_helper
 *       -> AF_UNIX SOCK_DGRAM 发送到 HSL 的接收 socket（hsl-lldp.sock）
 *       -> hsl_packet_lldpd_tx_recv（zebra 事件循环驱动）
 *       -> hsl_packet_send(port_index, 0, frame) -> hsai_pkt_tx(BYPASS)
 *       -> vpp_sdk_packet_tx -> PUNT_L2 直出成员口。
 *
 * socket 路径（/run/frr，与 FRR 运行目录一致）：
 *   HSL 侧（zebra 进程）：  /run/frr/hsl-lldp.sock  （绑定，收 lldpd 发的 LLDPDU）
 *   lldpd 侧（lldpd 进程）：/run/frr/lldpd-lldp.sock（绑定，收 HSL 送来的 LLDPDU）
 *   环境变量 FRR_LACP_SOCK_DIR 可覆盖目录（默认 /run/frr；与 LACP 共用）。
 *
 * 报文格式（单条 AF_UNIX 数据报，主机字节序，与 LACP 通道相同）：
 *   struct hsl_packet_lldp_wire_hdr（8 字节）+ 以太帧（从目的 MAC 开始，>=14 字节）：
 *     u32 port_index：成员口 Linux ifindex（HSL port_index）；
 *     u32 len       ：后续以太帧长度。
 */
#ifndef HSL_PACKET_LLDPD_H
#define HSL_PACKET_LLDPD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* HSL -> lldpd 的 LLDPDU 数据报最大长度（单帧最大 + 头）。 */
#define HSL_LLDP_WIRE_MAX (2048 + 16)

/* 默认 socket 目录（与 FRR /run/frr 一致；可用环境变量覆盖）。 */
#define HSL_PACKET_LLDP_SOCK_DIR_DEFAULT "/run/frr"
#define HSL_PACKET_LLDP_SOCK_DIR_ENV "FRR_LACP_SOCK_DIR"
/* HSL（zebra 进程）绑定/接收 lldpd 发来的 LLDPDU 的 socket。 */
#define HSL_PACKET_LLDP_HSL_SOCK_NAME "hsl-lldp.sock"
/* lldpd 绑定/接收 HSL 送来的 LLDPDU 的 socket。 */
#define HSL_PACKET_LLDP_LLDPD_SOCK_NAME "lldpd-lldp.sock"

struct hsl_packet_lldp_wire_hdr {
	uint32_t port_index;
	uint32_t len;
};

/* 拼出 socket 目录（默认 /run/frr；FRR_LACP_SOCK_DIR 覆盖）。 */
const char *hsl_packet_lldp_sock_dir(void);
/* 拼出完整 socket 路径（name 为 HSL_PACKET_LLDP_*_SOCK_NAME）。 */
int hsl_packet_lldp_sock_path(const char *name, char *buf, size_t buflen);

/*
 * 初始化 HSL 侧 LLDP 通道（zebra 进程内，由 hsl_packet_init() 调用）：
 *   - 绑定 hsl-lldp.sock（收 lldpd 发来的 LLDPDU）；
 *   - 返回 fd 供事件循环监听（event_add_read 后调用
 *     hsl_packet_lldpd_tx_fd()/hsl_packet_lldpd_tx_recv()）。
 * 失败（目录不存在等）只返回负值并记录日志，不影响其它协议。
 */
int hsl_packet_lldpd_init(void);
void hsl_packet_lldpd_fini(void);
/* HSL 侧接收 socket 的 fd（-1=未初始化）。 */
int hsl_packet_lldpd_tx_fd(void);
/*
 * 读取 HSL 侧 socket 上 lldpd 发来的一帧并 hsl_packet_send 发出
 * （非阻塞，循环读到 EAGAIN）。返回处理的帧数。
 */
int hsl_packet_lldpd_tx_recv(void);

/*
 * 把一帧 LLDPDU 从 HSL 直接送给 lldpd（AF_UNIX 发送到 lldpd-lldp.sock）。
 * @param port_index 成员口 ifindex；
 * @param data       完整以太帧（含 14 字节以太头）；
 * @return HSL_OK 发送成功；HSL_ERR_NOENT lldpd socket 不存在（lldpd 未起）等。
 */
int hsl_packet_lldp_deliver(uint32_t port_index, const uint8_t *data,
			    size_t len);

/* 统计（show 用）：送出到 lldpd 的帧数/失败、从 lldpd 收到并转发的帧数。 */
struct hsl_packet_lldp_stats {
	uint64_t rx_from_vpp;
	uint64_t rx_deliver_ok;
	uint64_t rx_deliver_fail;
	uint64_t tx_from_lldpd;
	uint64_t tx_send_ok;
	uint64_t tx_send_fail;
};
const struct hsl_packet_lldp_stats *hsl_packet_lldp_stats_get(void);

#endif /* HSL_PACKET_LLDPD_H */
