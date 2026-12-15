/*
 * vpp_sdk_packet.h - packet 模块私有数据结构（仅 libvppsdk 内部）。
 *
 * 设计要点（对应 ~/opencode/vpp-sdk/packet/07、09、11）：
 *   1. 上送是异步事件流，用独立 pthread 收 socket；
 *   2. 配置类 API 与既有模块一致（加锁 + vpp_sdk_wait）；
 *   3. 本头不包含 <vapi/...>，纯逻辑部分可被单元测试包含。
 */
#ifndef VPP_SDK_PACKET_H
#define VPP_SDK_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk.h"

/* 客户端 socket 路径模板（%d 为 pid）。 */
#define VPP_PKT_CLIENT_PATH "/run/vpp/vpp-sdk-punt-%d.sock"

/* l2-punt 插件的服务端路径（插件初始化时创建，仅用于诊断打印）。 */
#define VPP_PKT_SERVER_PATH "/run/vpp/l2-punt.sock"

/* core punt 服务端路径（下行 PUNT_L2 用；需 startup.conf 配置）。 */
#ifndef VPP_PKT_PUNT_SOCKET_DEFAULT
#define VPP_PKT_PUNT_SOCKET_DEFAULT "/run/vpp/punt.sock"
#endif

/*
 * punt 报文描述符（8 字节，packed）。
 *
 * 与 core punt 的 punt_packetdesc_t 布局一致；
 * 上送方向 action 复用为"为什么上送"（2=COPY、3=REDIRECT、4=EXCEPTION、
 * 5=FORWARD_TO_CPU、6=FWD_CPU、7=IP_EXCEPTION）。
 */
struct vpp_pkt_desc {
	uint32_t sw_if_index;
	uint32_t action;
} __attribute__((packed));

/*
 * 收包线程上下文。
 *
 * 注意：线程内**不持有** vpp_sdk_lock；回调里也不得调用受锁保护的 API。
 */
struct vpp_pkt_rx_ctx {
	int fd;			/* 客户端 datagram socket */
	volatile bool running;	/* 线程运行标志 */
	volatile bool stop;	/* 退出请求 */
	void *thread;		/* pthread_t（用 void* 避免头文件暴露 pthread） */
	vpp_sdk_pkt_rx_cb_t cb;
	void *cb_arg;
	char path[108];		/* 客户端 socket 路径 */
	/* 统计（供 stats 模块读取，不对外暴露 API）。 */
	uint64_t rx_pkts;
	uint64_t rx_bytes;
	uint64_t rx_drop;
};

/* 全局上下文（单例）。 */
struct vpp_pkt_state {
	bool started;		/* rx_start 是否已调用 */
	bool registered;	/* 是否已向插件注册 */
	uint32_t inject_if;	/* 模式 B 的 L2 注入口（0=未设置） */
	struct vpp_pkt_rx_ctx rx;
	uint64_t tx_pkts;
	uint64_t tx_bytes;
};

extern struct vpp_pkt_state vpp_pkt;

/* ---- 纯逻辑（vpp_sdk_packet_util.c，可单测） ---- */

/*
 * 解析一条 punt 报文（desc + 以太帧）。
 *
 * @param buf     收到的原始数据；
 * @param len     长度；
 * @param out     输出的 rx 元数据；
 * @param frame   输出：帧指针（指向 buf 内部）；
 * @param flen    输出：帧长度。
 *
 * @return 0 成功；-EINVAL 长度不足。
 */
int vpp_pkt_parse(const uint8_t *buf, size_t len, struct vpp_sdk_pkt_rx *out,
		  const uint8_t **frame, size_t *flen);

/*
 * 从以太帧里解析目的 MAC 与 ethertype/LLC DSAP。
 *
 * 802.3 帧（长度 < 0x600）返回 LLC DSAP。
 * @return 0 成功；-EINVAL 帧太短。
 */
int vpp_pkt_parse_ethertype(const uint8_t *frame, size_t flen,
			    uint8_t dst_mac[6], uint16_t *ethertype);

/* l2-punt 插件动作值 -> SDK 动作枚举。 */
enum vpp_sdk_pkt_action vpp_pkt_action_from_vpp(uint32_t vpp_action);

#endif /* VPP_SDK_PACKET_H */
