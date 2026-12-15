// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_pkt.h - HSAI 协议报文（L2 控制面上送/下发）边界（后端无关）。
 *
 * 分层：
 *   zebra / HSL
 *     -> hsl_sdk_ctc_pkt_*（HSL 的 HSAI 边界，hsl/hsl_sdk_ctc.c）
 *       -> hsai_pkt_*（本文件，后端分发）
 *         -> hsai_vpp_pkt_*（VPP 后端，hsai/hsai_vpp_pkt.c -> vpp_sdk_packet_*）
 *
 * 设计原则（与 hsai_if / hsai_route / hsai_nbr 一致）：
 *   - 参数只用中性类型（gport、VLAN、分类、动作、帧数据）；
 *   - 接口幂等：重复设置=覆盖，重复删除=成功；
 *   - 返回值统一 HSAI_STATUS_*；
 *   - 后端不可用返回 HSAI_STATUS_NOTSUP。
 *
 * 与 HSL 对象层的关系：
 *   HSL 的 hsl_packet.c 管策略表与 consumer 分发；
 *   本模块只负责把"分类动作"发给后端、并接收后端上送的报文。
 *
 * 设计文档：~/opencode/vpp-sdk/packet/07、09、11
 */

#ifndef HSAI_PKT_H
#define HSAI_PKT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsai/hsai.h"

/* 单条报文最大长度（与 HSL_PACKET_MAX_FRAME / VPP_SDK_PKT_MAX_FRAME 一致）。 */
#define HSAI_PKT_MAX_FRAME 2048

/* 报文分类（与 HSL hsl_pkt_class / 插件 l2_punt_class 数值一致）。 */
enum hsai_pkt_class {
	HSAI_PKT_CLASS_BPDU = 0,	/* STP/RSTP/MSTP：802.3 + LLC DSAP 0x42 */
	HSAI_PKT_CLASS_LACP = 1,	/* 0x8809 */
	HSAI_PKT_CLASS_EAPOL = 2,	/* 0x888E */
	HSAI_PKT_CLASS_LLDP = 3,	/* 0x88CC */
	HSAI_PKT_CLASS_PTP = 4,		/* 0x88F7 */
	HSAI_PKT_CLASS_ARP = 5,		/* 0x0806（预留） */
	HSAI_PKT_CLASS_OTHER = 6,	/* 自定义 */
	HSAI_PKT_CLASS_MAX = 7,
};

/*
 * 处理动作（与 HSL hsl_pkt_action / VPP l2_punt_action 一致）。
 *
 * 数值与 VPP l2_punt.api 的 l2_punt_action 统一：
 *   FWD=0、DROP=1、COPY=2（COPY_TO_CPU）、REDIRECT=3（旧语义保留）、
 *   EXCEPTION=4（协议/异常报文上 CPU，最高优先级，受限速）、
 *   FORWARD_TO_CPU=5（普通上送 CPU，如路由到本机，受限速）。
 */
enum hsai_pkt_action {
	HSAI_PKT_ACTION_FWD = 0,	/* 直通，不上送 */
	HSAI_PKT_ACTION_DISCARD = 1,	/* 丢弃，不上送（= VPP DROP） */
	HSAI_PKT_ACTION_COPY = 2,	/* 复制送 CPU，原帧继续转发（COPY_TO_CPU） */
	HSAI_PKT_ACTION_REDIRECT = 3,	/* 只送 CPU，原帧不转发（旧语义保留） */
	HSAI_PKT_ACTION_EXCEPTION = 4,	/* 协议/异常报文上 CPU（最高优先级，受限速） */
	HSAI_PKT_ACTION_FORWARD_TO_CPU = 5, /* 普通上送 CPU（受限速） */
	/*
	 * IP 路由 CPU nexthop 上送（VPP FIB_API_PATH_TYPE_CPU，数值与
	 * vpp-sdk VPP_SDK_PKT_FWD_CPU / IP_EXCEPTION 及 VPP l2_punt.api 一致）：
	 *   FWD_CPU      6：/32 本机路由命中 -> 报文交内核
	 *   IP_EXCEPTION 7：网段路由命中（ARP miss）-> 触发 zebra_arp 发 ARP
	 * 仅作为上送报文 meta.action 的取值，不能用于配置下发。
	 */
	HSAI_PKT_ACTION_FWD_CPU = 6,
	HSAI_PKT_ACTION_IP_EXCEPTION = 7,
	HSAI_PKT_ACTION_MAX = 8,
};

/* IP 路由 CPU nexthop 上送的 punt-policy reason（与 VPP punt-policy 一致）。 */
#define HSAI_PKT_REASON_FWD_CPU 7
#define HSAI_PKT_REASON_IP_EXCEPTION 8

/*
 * 发送标志（与 HSL_SDK_PKT_TX_F_* 对应）。
 *
 * HSAI_PKT_TX_F_BYPASS：模式 A 直发（PUNT_L2 直接到 interface-output，
 * 跳过 L2/L3 转发决策与接口 rewrite）。
 * 不带该标志：模式 B，VPP 按数据报文处理（L3 走 RIB，L2 走专用注入口）。
 */
enum hsai_pkt_tx_flags {
	HSAI_PKT_TX_F_BYPASS = (1u << 0),
};

/* 上送报文的元数据（与 HSL hsl_pkt_meta 的关键字段对齐）。 */
struct hsai_pkt_meta {
	uint32_t gport;		/* 逻辑端口（VPP 后端 = sw_if_index） */
	uint16_t outer_vlan;	/* 外层 VLAN，0=untagged（VPP 后端暂不填） */
	uint16_t ethertype;	/* 实际 ethertype 或 LLC DSAP */
	uint8_t reason;		/* CPU reason（VPP 后端填 class） */
	uint8_t cls;		/* enum hsai_pkt_class */
	uint8_t action;		/* 实际触发的动作 */
	uint16_t len;		/* 帧长 */
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
};

/*
 * 上送回调。
 *
 * 注意：运行在 **vpp-sdk 的收包线程**，不是调用者线程；
 *       data 只在回调期间有效；回调内不得调用受锁保护的 SDK API。
 */
typedef void (*hsai_pkt_rx_cb)(const struct hsai_pkt_meta *meta,
			       const uint8_t *data, size_t len, void *cookie);

/* ---- 初始化与能力 ---- */

/** 探测后端是否支持 L2 报文上送（VPP：l2-punt 插件是否加载）。 */
bool hsai_pkt_supported(void);

/**
 * 初始化 packet 模块并注册上送回调。
 *
 * 后端行为（VPP）：
 *   - 调用 vpp_sdk_packet_rx_start() 起收包线程；
 *   - 回调里把 vpp_sdk_pkt_rx 转换成 hsai_pkt_meta 再调上层 cb。
 *
 * @return HSAI_STATUS_OK / HSAI_STATUS_NOTSUP（后端不支持）/
 *         HSAI_STATUS_SDK（失败）。
 */
int hsai_pkt_init(hsai_pkt_rx_cb cb, void *cookie);

/* ---- 配置 ---- */

/*
 * 设置某分类的全局默认动作。
 *
 * @param cls    报文分类；
 * @param enable false=关闭（等价 FWD）；
 * @param action enable 时生效的动作。
 */
int hsai_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action);

/*
 * 设置某接口上某分类的动作（覆盖全局）。
 *
 * @param gport  逻辑端口（VPP 后端 = sw_if_index）；
 * @param action HSAI_PKT_ACTION_FWD 表示清除该接口规则。
 */
int hsai_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action);

/*
 * 设置某接口上某 reason 的报文动作（per-port × reason）。
 *
 * @param gport   逻辑端口（VPP 后端 = sw_if_index）；
 * @param reason  reason 编号（0..320）：0..5 协议（bpdu/lacp/eapol/lldp/
 *                ptp/arp）、6 other、65..320 自定义；
 * @param action  enum hsai_pkt_action；HSAI_PKT_ACTION_FWD 表示清除该
 *                (port, reason) 规则（回退接口 class 规则/全局默认）。
 *
 * 查找优先级（VPP l2-punt 插件）：接口 reason 规则 > 接口 class 规则
 * （hsai_pkt_port_action_set）> 全局 class 默认（hsai_pkt_global_class_set）。
 *
 * @return HSAI_STATUS_OK / INVALID / NOTSUP（后端不可用或插件不支持）/
 *         SDK（下发失败）。
 */
int hsai_pkt_port_reason_set(uint32_t gport, uint16_t reason, uint8_t action);

/* 删除某接口上某 reason 的规则（等价 port_reason_set(..., FWD)）。 */
int hsai_pkt_port_reason_del(uint32_t gport, uint16_t reason);

/*
 * 添加/删除自定义分类的匹配规则（dst MAC + ethertype）。
 * 仅对 HSAI_PKT_CLASS_OTHER 有意义。
 */
int hsai_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype);
int hsai_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype);

/* ---- 发送 ---- */

/*
 * 发送一个完整的以太帧。
 *
 * @param gport 逻辑端口：
 *                - 带 BYPASS：出接口；
 *                - 不带 BYPASS 且是 IP 报文：视为入接口（按 RIB 路由）；
 * @param vlan  仅作日志（VPP 后端的 VLAN 处理由帧本身/口配置决定）；
 * @param flags enum hsai_pkt_tx_flags；
 * @param data  完整以太帧（从 dst MAC 开始）；
 * @param len   长度 <= HSAI_PKT_MAX_FRAME。
 */
int hsai_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		const void *data, size_t len);

/*
 * 设置模式 B 的专用 L2 注入接口（veth 的 VPP 侧）。
 * @param gport 逻辑端口；0 表示清除。
 */
int hsai_pkt_set_l2_inject_if(uint32_t gport);

#endif /* HSAI_PKT_H */
