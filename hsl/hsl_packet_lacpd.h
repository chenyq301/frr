// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_packet_lacpd.h - HSL 与 lacpd 的 LACP 协议报文直连通道。
 *
 * 设计（用户确认）：
 *   LACP 协议报文路径不经过 zebra（不走 ZAPI packet broker），
 *   而是 HSL 与 lacpd 之间用 Unix 数据报 socket 直接交互：
 *
 *   收（VPP -> lacpd）：
 *     vpp l2-punt(EXCEPTION) -> vpp-sdk -> hsai -> hsl_packet_rx
 *       -> hsl_packet_lacp_deliver(port_index, data, len)  [本模块]
 *       -> AF_UNIX SOCK_DGRAM 发送到 lacpd 的接收 socket（{lacpd-ctl}）
 *       -> lacpd_lacp_rx_recv -> lacpd_port_rx_frame -> 状态机
 *
 *   发（lacpd -> VPP）：
 *     lacpd_send_pdu -> AF_UNIX SOCK_DGRAM 发送到 HSL 的接收 socket
 *       （{lacpd-ctl}）
 *       -> hsl_packet_lacpd_tx_recv -> hsl_packet_send(port_index, 0, frame)
 *       -> hsai_pkt_tx(BYPASS) -> vpp_sdk_packet_tx -> PUNT_L2 直出。
 *
 * socket 路径（/run/frr，与 FRR 运行目录一致）：
 *   HSL  侧（zebra 进程）：/run/frr/hsl-lacp.sock（绑定，收 lacpd 发的 LACPDU）
 *   lacpd 侧（lacpd 进程）：/run/frr/lacpd-lacp.sock（绑定，收 HSL 送来的 LACPDU）
 *   环境变量 FRR_LACP_SOCK_DIR 可覆盖目录（默认 /run/frr）。
 *
 * 报文格式（单条 AF_UNIX 数据报，主机字节序）：
 *   struct hsl_lacp_wire_hdr（8 字节）+ 以太帧（从目的 MAC 开始，>=14 字节）：
 *     u32 port_index：成员口 Linux ifindex（Linux 后端）；
 *     u32 len       ：后续以太帧长度。
 */
#ifndef HSL_PACKET_LACPD_H
#define HSL_PACKET_LACPD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* HSL -> lacpd 的 LACPDU 数据报最大长度（单帧最大 + 头）。 */
#define HSL_LACP_WIRE_MAX (2048 + 16)

/* 默认 socket 目录（与 FRR /run/frr 一致；可用环境变量覆盖）。 */
#define HSL_PACKET_LACP_SOCK_DIR_DEFAULT "/run/frr"
#define HSL_PACKET_LACP_SOCK_DIR_ENV "FRR_LACP_SOCK_DIR"
/* HSL（zebra 进程）绑定/接收 lacpd 发来的 LACPDU 的 socket。 */
#define HSL_PACKET_LACP_HSL_SOCK_NAME "hsl-lacp.sock"
/* lacpd 绑定/接收 HSL 送来的 LACPDU 的 socket。 */
#define HSL_PACKET_LACP_LACPD_SOCK_NAME "lacpd-lacp.sock"

struct hsl_packet_lacp_wire_hdr {
	uint32_t port_index;
	uint32_t len;
};

/* 拼出 socket 目录（默认 /run/frr；FRR_LACP_SOCK_DIR 覆盖）。 */
const char *hsl_packet_lacp_sock_dir(void);
/* 拼出完整 socket 路径（name 为 HSL_PACKET_LACP_*_SOCK_NAME）。 */
int hsl_packet_lacp_sock_path(const char *name, char *buf, size_t buflen);

/*
 * 初始化 HSL 侧 LACP 通道（zebra 进程内，由 hsl_packet_init() 调用）：
 *   - 绑定 hsl-lacp.sock（收 lacpd 发来的 LACPDU）；
 *   - 返回 fd 供事件循环监听（event_add_read 后调用
 *     hsl_packet_lacpd_rx_fd()/hsl_packet_lacpd_tx_recv()）。
 * 失败（目录不存在等）只返回负值并记录日志，不影响其它协议。
 */
int hsl_packet_lacpd_init(void);
void hsl_packet_lacpd_fini(void);
/* HSL 侧接收 socket 的 fd（-1=未初始化）。 */
int hsl_packet_lacpd_tx_fd(void);
/*
 * 读取 HSL 侧 socket 上 lacpd 发来的一帧并 hsl_packet_send 发出
 * （非阻塞，循环读到 EAGAIN）。返回处理的帧数。
 */
int hsl_packet_lacpd_tx_recv(void);

/*
 * 把一帧 LACPDU 从 HSL 直接送给 lacpd（UDP 无连接发送到 lacpd-lacp.sock）。
 * @param port_index 成员口 ifindex；
 * @param data       完整以太帧（含 14 字节以太头）；
 * @return HSL_OK 发送成功；HSL_ERR_NOENT lacpd socket 不存在（lacpd 未起）等。
 */
int hsl_packet_lacp_deliver(uint32_t port_index, const uint8_t *data,
			    size_t len);

/* 统计（show 用）：送出到 lacpd 的帧数/失败、从 lacpd 收到并转发的帧数。 */
struct hsl_packet_lacp_stats {
	uint64_t rx_from_vpp;
	uint64_t rx_deliver_ok;
	uint64_t rx_deliver_fail;
	uint64_t tx_from_lacpd;
	uint64_t tx_send_ok;
	uint64_t tx_send_fail;
};
const struct hsl_packet_lacp_stats *hsl_packet_lacp_stats_get(void);

#endif /* HSL_PACKET_LACPD_H */
