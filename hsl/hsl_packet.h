// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet object layer.
 *
 * This module is platform independent: it owns the packet class table,
 * per-port exception actions, consumer registration, L2 header parsing and
 * statistics.  The SDK/HSAI boundary is hsl_sdk_ctc.c; the Linux AF_PACKET
 * backend is hsl_packet_linux.c.
 *
 * Protocol daemons are not referenced here.  zebra_packet.c registers a
 * consumer for each class and forwards frames to mstpd/lacpd/dot1xd through
 * ZAPI.
 */

#ifndef HSL_PACKET_H
#define HSL_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsl_if.h"
#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_PACKET_MAX_PORTS 256
#define HSL_PACKET_MAX_CONSUMERS 16
#define HSL_PACKET_MAX_FRAME 2048

enum hsl_pkt_class {
	HSL_PKT_CLASS_UNKNOWN = 0,
	HSL_PKT_CLASS_BPDU,
	HSL_PKT_CLASS_LACP,
	HSL_PKT_CLASS_EAPOL,
	HSL_PKT_CLASS_LLDP,
	HSL_PKT_CLASS_PTP,
	HSL_PKT_CLASS_ARP,
	HSL_PKT_CLASS_OTHER,
	HSL_PKT_CLASS_MAX
};

/*
 * 报文处理动作（与 VPP l2_punt_action / vpp-sdk / hsai 数值一致）：
 *   FWD=0、DISCARD=1（= VPP DROP）、COPY=2（COPY_TO_CPU）、REDIRECT=3、
 *   EXCEPTION=4（协议/异常报文上 CPU，最高优先级，受限速）、
 *   FORWARD_TO_CPU=5（普通上送 CPU，受限速）。
 */
enum hsl_pkt_action {
	HSL_PKT_ACTION_FWD = 0,
	HSL_PKT_ACTION_DISCARD = 1,
	HSL_PKT_ACTION_COPY = 2,
	HSL_PKT_ACTION_REDIRECT = 3,
	HSL_PKT_ACTION_EXCEPTION = 4,
	HSL_PKT_ACTION_FORWARD_TO_CPU = 5,
	/*
	 * IP 路由 CPU nexthop 上送（HSL_PKT_ACTION_MAX 亦作为"未指定动作"
	 * 传入 hsl_packet_rx_action，表示走原有端口/class 策略流程）。
	 *   FWD_CPU      6：/32 本机路由命中 -> 报文交内核
	 *   IP_EXCEPTION 7：网段路由命中 -> 触发 IP_EXCEPTION 回调（zebra_arp 发 ARP）
	 */
	HSL_PKT_ACTION_FWD_CPU = 6,
	HSL_PKT_ACTION_IP_EXCEPTION = 7,
	HSL_PKT_ACTION_SPECIFIED_MAX = 8,
	HSL_PKT_ACTION_UNSPECIFIED = 0xFF,
	HSL_PKT_ACTION_MAX = HSL_PKT_ACTION_SPECIFIED_MAX,
};

/* per-port × reason 表："未配置"标记（回退接口 class 规则/全局默认）。 */
#define HSL_PACKET_REASON_UNSET 0xFF
/* 合法 reason 最大值（0..320）：0..5 协议、6 other、65..320 自定义。 */
#define HSL_PACKET_REASON_MAX 321
#define HSL_PACKET_REASON_CUSTOM_BASE 65
/*
 * reason 编号（与 VPP l2_punt / vpp-sdk / hsai 一致，0 基）：
 *   BPDU=0、LACP=1、EAPOL=2、LLDP=3、PTP=4、ARP=5、OTHER=6。
 * 注意：HSL 的 hsl_pkt_class 是 1 基（UNKNOWN=0、BPDU=1..ARP=6），
 * 两者相差 1；用 HSL_PKT_REASON_* 引用 reason，避免混淆。
 */
#define HSL_PKT_REASON_BPDU 0
#define HSL_PKT_REASON_LACP 1
#define HSL_PKT_REASON_EAPOL 2
#define HSL_PKT_REASON_LLDP 3
#define HSL_PKT_REASON_PTP 4
#define HSL_PKT_REASON_ARP 5
#define HSL_PKT_REASON_OTHER 6
/* IP 路由 CPU nexthop 上送的 punt-policy reason（与 VPP punt-policy 一致）。 */
#define HSL_PKT_REASON_FWD_CPU 7
#define HSL_PKT_REASON_IP_EXCEPTION 8

/* 端口类型（由 HSL 按端口角色变化下发 per-port reason 规则）。 */
enum hsl_packet_port_role {
	HSL_PACKET_PORT_ROLE_UNKNOWN = 0,
	HSL_PACKET_PORT_ROLE_L2 = 1,		/* 纯二层口 */
	HSL_PACKET_PORT_ROLE_L3 = 2,		/* 三层物理口 */
	HSL_PACKET_PORT_ROLE_SVI = 3,		/* SVI（BVI） */
	HSL_PACKET_PORT_ROLE_SVI_MEMBER = 4,	/* SVI 下的二层成员口 */
};

enum hsl_pkt_flags {
	HSL_PKT_FLAG_TAGGED = (1U << 0),
	HSL_PKT_FLAG_TRUNCATED = (1U << 1),
};

struct hsl_pkt_meta {
	uint32_t port_index;
	uint32_t gport;
	uint16_t vlan;
	uint16_t outer_vlan;
	uint16_t ethertype;
	uint8_t reason;
	uint8_t cls;
	uint8_t flags;
	uint8_t action;		/* 上送动作（hsl_pkt_action；0xFF=未指定） */
	uint16_t len;
	uint64_t timestamp_ns;
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
};

typedef void (*hsl_pkt_rx_cb)(const struct hsl_pkt_meta *meta,
			      const uint8_t *data, size_t len, void *cookie);

typedef int (*hsl_pkt_tx_fn)(uint32_t port_index, uint16_t vlan,
			     const void *data, size_t len);

struct hsl_packet_stats {
	uint64_t rx_packets[HSL_PKT_CLASS_MAX];
	uint64_t rx_bytes[HSL_PKT_CLASS_MAX];
	uint64_t tx_packets;
	uint64_t tx_bytes;
	uint64_t drop_disabled;
	uint64_t drop_no_consumer;
	uint64_t drop_invalid;
	uint64_t drop_send;
};

struct hsl_packet_port {
	bool used;
	uint32_t port_index;
	uint32_t gport;
	char name[HSL_IFNAME_LEN];
	bool enabled;
	uint8_t action[HSL_PKT_CLASS_MAX];
	/* per-port × reason 动作表（HSL_PACKET_REASON_UNSET=未配置/继承）。 */
	uint8_t reason_action[HSL_PACKET_REASON_MAX];
	/* 端口角色（由 hsl_packet_port_role_update 维护）。 */
	uint8_t role;
	uint16_t svi_vlan;	/* 角色为 SVI 时的 VLAN（0=未知） */
};

struct hsl_packet_class_cfg {
	bool enabled;
	uint8_t action;
};

void hsl_packet_init(void);
void hsl_packet_fini(void);

/* Port registration.  port_index is the Linux ifindex on the host backend
 * and the HSAI port_index on a board. */
int hsl_packet_port_add(uint32_t port_index, uint32_t gport, const char *name);
int hsl_packet_port_del(uint32_t port_index);
struct hsl_packet_port *hsl_packet_port_lookup(uint32_t port_index);

/*
 * 端口重键：将 packet 端口从 old_index 迁移到 new_index。
 *
 * 功能：保留 enabled/action[]/reason_action[]/role/svi_vlan 等既有状态，
 *       更新 port_index/gport/name，并按新 port_index 重新下发端口规则。
 * 注意：new_index 已被其它端口占用时返回 HSL_ERR_EXIST；调用前应保证
 *       hsl_if 映射已更新到 new_index（SDK 通过 ifindex 解析 gport）。
 */
int hsl_packet_port_rekey(uint32_t old_index, uint32_t new_index,
			  uint32_t gport, const char *name);

/* Class / port policy. */
int hsl_packet_class_set(uint8_t cls, bool enable, uint8_t action);
int hsl_packet_class_get(uint8_t cls, struct hsl_packet_class_cfg *cfg);
int hsl_packet_port_action_set(uint32_t port_index, uint8_t cls,
			       uint8_t action);
int hsl_packet_port_action_get(uint32_t port_index, uint8_t cls,
			       uint8_t *action);

/*
 * per-port × reason 动作（与 VPP l2-punt 的 l2_punt_itf_reason_set 对应）。
 *
 * @param port_index 端口（Linux ifindex / HSL port_index）；
 * @param reason     reason 0..320（0..5 协议、6 other、65..320 自定义）；
 * @param action     HSL_PKT_ACTION_*；HSL_PKT_ACTION_FWD 表示清除该规则
 *                   （回退端口 class 规则/全局默认）。
 *
 * 查找优先级（上层 hsl_packet_rx 与 VPP 侧一致）：
 *   端口 reason 规则 > 端口 class 规则 > 全局 class 默认。
 */
int hsl_packet_port_reason_set(uint32_t port_index, uint16_t reason,
			       uint8_t action);
int hsl_packet_port_reason_del(uint32_t port_index, uint16_t reason);
/* 查询端口 reason 的显式动作；返回 HSL_ERR_NOENT 表示未配置（继承）。 */
int hsl_packet_port_reason_get(uint32_t port_index, uint16_t reason,
			       uint8_t *action);

/*
 * 端口类型变化 -> 由 HSL 下发 per-port reason 规则（用户确认：per-port
 * 规则由 HSL 根据端口类型变化下发，zebra 不直接写规则）。
 *
 * 规则（用户确认）：
 *   L2（纯二层口）      ：BPDU/LACP/EAPOL/LLDP/PTP = EXCEPTION（继承全局），
 *                         ARP = FWD（不上送）；
 *   L3（三层物理口）    ：ARP = EXCEPTION，L2 协议 = FWD；
 *   SVI（BVI）          ：ARP = EXCEPTION；
 *   SVI_MEMBER（成员口）：ARP = EXCEPTION，L2 协议 = EXCEPTION。
 *
 * 幂等：重复设置覆盖；端口不存在时返回 HSL_ERR_NOENT。
 */
int hsl_packet_port_role_update(uint32_t port_index, uint8_t role,
				uint16_t svi_vlan);

/* Consumer registration.  One consumer per class is the expected use. */
int hsl_packet_consumer_register(uint8_t cls, hsl_pkt_rx_cb cb, void *cookie);
int hsl_packet_consumer_unregister(uint8_t cls, hsl_pkt_rx_cb cb,
				   void *cookie);

/* Transmit.  The Linux backend installs its own TX function; otherwise the
 * HSAI/SDK boundary is used. */
void hsl_packet_set_tx_fn(hsl_pkt_tx_fn fn);
int hsl_packet_send(uint32_t port_index, uint16_t vlan, const void *data,
		    size_t len);

/*
 * Switch mode / kernel bridge.
 *
 * linux mode keeps the original Linux AF_PACKET + userspace TAP path.
 * asic mode bridges LACP frames between the switch chip (HSL packet) and the
 * Linux kernel through a kernel TAP; ZAPI packet-broker delivery is disabled.
 */
enum hsl_packet_switch_mode {
	HSL_PACKET_MODE_LINUX = 0,
	HSL_PACKET_MODE_ASIC = 1,
};

typedef int (*hsl_pkt_kernel_send_fn)(const void *data, size_t len);

void hsl_packet_set_switch_mode(uint8_t mode);
uint8_t hsl_packet_switch_mode(void);
void hsl_packet_set_kernel_send_fn(hsl_pkt_kernel_send_fn fn);
int hsl_packet_kernel_send(const void *data, size_t len);
int hsl_packet_send_class(uint8_t cls, uint32_t port_index, uint16_t vlan,
			  const void *data, size_t len);

/* RX entry used by the Linux/HSAI backend.  It classifies the frame and
 * invokes the registered consumer. */
void hsl_packet_rx(uint32_t port_index, const uint8_t *data, size_t len,
		   uint16_t vlan, uint16_t outer_vlan, uint8_t reason);

/*
 * RX entry（带 VPP/HSAI 上送动作）：
 *   action == HSL_PKT_ACTION_FWD_CPU      -> 报文交内核（经 hsl_packet_send
 *                                            发回入口，VPP host-interface 出 →
 *                                            内核接口收）
 *   action == HSL_PKT_ACTION_IP_EXCEPTION -> 调用 IP_EXCEPTION 回调（zebra_arp
 *                                            发 ARP request）
 *   其他（含 HSL_PKT_ACTION_UNSPECIFIED） -> 原有端口/class 策略流程。
 */
void hsl_packet_rx_action(uint32_t port_index, const uint8_t *data,
			  size_t len, uint16_t vlan, uint16_t outer_vlan,
			  uint8_t reason, uint8_t action);

/*
 * IP_EXCEPTION 上送回调（IP 路由 CPU nexthop 2 命中）：
 * 由 zebra_packet 注册，内部调用 zebra_arp 向目的 IP 发 ARP request。
 * @param port_index 入口 port_index（Linux ifindex）
 * @param vlan       报文 VLAN（0=untagged）
 * @param frame      完整以太帧（含 L3 IP 头）
 */
typedef void (*hsl_pkt_ip_exception_cb)(uint32_t port_index, uint16_t vlan,
					const uint8_t *frame, size_t len,
					void *cookie);
void hsl_packet_set_ip_exception_cb(hsl_pkt_ip_exception_cb cb, void *cookie);

const struct hsl_packet_stats *hsl_packet_stats_get(void);
void hsl_packet_stats_clear(void);

/* Debug/show helpers. */
const char *hsl_packet_class_str(uint8_t cls);
const char *hsl_packet_action_str(uint8_t action);
void hsl_packet_dump(void);

#endif /* HSL_PACKET_H */
