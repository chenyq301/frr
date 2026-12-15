/*
 * vpp_sdk_packet.c - packet 模块（L2 控制报文上送 / 下发）实现。
 *
 * 分层：
 *   hsl / hsai
 *     -> vpp_sdk_packet_*（本文件）
 *       -> vapi l2_punt_*（配置）
 *       -> Unix datagram（上行收包、下行 PUNT_L2）
 *
 * 线程模型（与其它模块不同，务必注意）：
 *   - 配置类 API：加 vpp_sdk_lock + vpp_sdk_wait，与其他模块一致；
 *   - **收包在独立 pthread**，不持有 vpp_sdk_lock；
 *   - 回调运行在该线程，禁止调用受锁保护的 SDK API（会死锁）。
 */
#include "vpp_sdk_packet.h"
#include "vpp_sdk_internal.h"

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <vapi/ip.api.vapi.h>
#include <vapi/ip_types.api.vapi.h>
#include <vapi/l2_punt.api.vapi.h>
#include <vapi/punt.api.vapi.h>
#include <vapi/vpe.api.vapi.h>
#include <vapi/interface.api.vapi.h>

/*
 * 消息 ID 定义。
 *
 * 注意：
 *   - IP_API 已在 vpp_sdk_if.c 定义，不能重复；
 *   - L2_PUNT_API 只有本文件用，在这里定义一次；
 *   - PUNT_API / VPE / INTERFACE 由其他 TU 定义，这里只 include 头。
 */
DEFINE_VAPI_MSG_IDS_L2_PUNT_API_JSON;
/* core punt 的消息 ID：本文件 include 了 punt.api.vapi.h，需在此定义。 */
DEFINE_VAPI_MSG_IDS_PUNT_API_JSON;

/* 全局状态。 */
struct vpp_pkt_state vpp_pkt;

/* ---------------------------------------------------------------- 收包线程 */

/*
 * 收包线程主循环。
 *
 * 退出条件：vpp_pkt.rx.stop 置位（由 vpp_sdk_fini 设置）。
 */
static void *vpp_pkt_rx_loop(void *arg)
{
	struct vpp_pkt_rx_ctx *rx = arg;
	uint8_t buf[VPP_SDK_PKT_MAX_FRAME + sizeof(struct vpp_pkt_desc) + 64];

	rx->running = true;
	while (!rx->stop) {
		struct timeval tv = { 0, 200000 };
		fd_set fds;
		int rc;
		ssize_t n;
		struct vpp_sdk_pkt_rx meta;
		const uint8_t *frame;
		size_t flen;

		FD_ZERO(&fds);
		FD_SET(rx->fd, &fds);
		rc = select(rx->fd + 1, &fds, NULL, NULL, &tv);
		if (rc <= 0)
			continue;

		n = recv(rx->fd, buf, sizeof(buf), 0);
		if (n <= 0) {
			if (errno == EINTR || errno == EAGAIN)
				continue;
			break;
		}

		if (vpp_pkt_parse(buf, (size_t)n, &meta, &frame, &flen) != 0) {
			rx->rx_drop++;
			continue;
		}

		/*
		 * 把 VPP 上送 desc.action 映射为 SDK 动作枚举（enum
		 * vpp_sdk_pkt_action）：数值 2..5 与 VPP 一致；6=FWD_CPU、
		 * 7=IP_EXCEPTION 为 IP 路由 CPU nexthop 上送；未知值按 COPY
		 * 兜底。上层（hsai/hsl）据此区分报文来源。
		 */
		meta.action =
			(uint8_t)vpp_pkt_action_from_vpp(meta.action);

		rx->rx_pkts++;
		rx->rx_bytes += flen;

		if (rx->cb) {
			/*
			 * 回调在本线程执行。约定：
			 *   - data 只在回调期间有效；
			 *   - 不得调用受 vpp_sdk_lock 保护的 API。
			 */
			rx->cb(&meta, frame, rx->cb_arg);
		}
	}
	rx->running = false;
	return NULL;
}

/* ---------------------------------------------------------------- 内部工具 */

/* 把 SDK 动作转成插件 API 的动作值（枚举数值已统一，显式映射便于维护）。 */
static vapi_enum_l2_punt_action map_action(enum vpp_sdk_pkt_action a)
{
	switch (a) {
	case VPP_SDK_PKT_DROP:
		return L2_PUNT_API_ACTION_DROP;
	case VPP_SDK_PKT_COPY:
		return L2_PUNT_API_ACTION_COPY;
	case VPP_SDK_PKT_REDIRECT:
		return L2_PUNT_API_ACTION_REDIRECT;
	case VPP_SDK_PKT_EXCEPTION:
		return L2_PUNT_API_ACTION_EXCEPTION;
	case VPP_SDK_PKT_FORWARD_TO_CPU:
		return L2_PUNT_API_ACTION_FORWARD_TO_CPU;
	/*
	 * VPP_SDK_PKT_FWD_CPU / IP_EXCEPTION 是上送描述符专用的动作码，
	 * l2_punt 没有对应的可配动作，配置路径不应下发；这里落到 default
	 * 按 FWD 处理（防御）。
	 */
	case VPP_SDK_PKT_FWD:
	default:
		return L2_PUNT_API_ACTION_FWD;
	}
}

/* l2_punt_itf_class_set 的应答回调。 */
static vapi_error_e itf_class_set_cb(struct vapi_ctx_s *ctx, void *arg,
				     vapi_error_e rv, bool is_last,
				     vapi_payload_l2_punt_itf_class_set_reply
				     *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/* class_dst_add_del 的应答回调（回填 reason_id）。 */
struct class_dst_call_ctx {
	struct vpp_call_ctx call;
	uint16_t reason_id;
};

static vapi_error_e class_dst_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_l2_punt_class_dst_add_del_reply
				 *reply)
{
	struct class_dst_call_ctx *cc = arg;

	(void)ctx;
	(void)is_last;
	cc->call.retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	cc->reason_id = (rv == VAPI_OK && reply) ? reply->reason_id : 0;
	cc->call.done = true;
	return VAPI_OK;
}

/* 内部：下发接口/全局动作。调用方已持锁。 */
static int do_itf_class_set(uint32_t sw_if_index, uint8_t cls,
			    enum vpp_sdk_pkt_action action, bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_l2_punt_itf_class_set *msg;
	vapi_error_e rv;

	/* FWD_CPU / IP_EXCEPTION 仅为上送描述符动作码，不可配置为策略动作。 */
	if (action >= VPP_SDK_PKT_ACTION_MAX || action == VPP_SDK_PKT_FWD_CPU ||
	    action == VPP_SDK_PKT_IP_EXCEPTION) {
		vpp_sdk_set_error("l2_punt_itf_class_set: invalid action %d",
				  (int)action);
		return -EINVAL;
	}
	msg = vapi_alloc_l2_punt_itf_class_set(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("l2_punt_itf_class_set: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.cls = cls;
	msg->payload.action = map_action(action);
	msg->payload.enable = enable;

	rv = vapi_l2_punt_itf_class_set(vpp_sdk.ctx, msg, itf_class_set_cb,
					&call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("l2_punt_itf_class_set: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* l2_punt_itf_reason_set 的应答回调（与 itf_class_set 同构）。 */
static vapi_error_e itf_reason_set_cb(struct vapi_ctx_s *ctx, void *arg,
				      vapi_error_e rv, bool is_last,
				      vapi_payload_l2_punt_itf_reason_set_reply
				      *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/* 内部：下发某接口上某 reason 的动作（per-port × reason）。调用方已持锁。 */
static int do_itf_reason_set(uint32_t sw_if_index, uint16_t reason,
			     enum vpp_sdk_pkt_action action, bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_l2_punt_itf_reason_set *msg;
	vapi_error_e rv;

	msg = vapi_alloc_l2_punt_itf_reason_set(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("l2_punt_itf_reason_set: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.reason_id = reason;
	msg->payload.action = map_action(action);
	msg->payload.enable = enable;

	rv = vapi_l2_punt_itf_reason_set(vpp_sdk.ctx, msg, itf_reason_set_cb,
					 &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("l2_punt_itf_reason_set: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* l2_punt_socket_register 的应答回调。 */
struct reg_ctx {
	struct vpp_call_ctx call;
	int retval;
};

static vapi_error_e reg_cb(struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv,
			   bool is_last,
			   vapi_payload_l2_punt_socket_register_reply *reply)
{
	struct reg_ctx *r = arg;

	(void)ctx;
	(void)is_last;
	r->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	r->call.done = true;
	return VAPI_OK;
}

/* ---------------------------------------------------------------- 公共 API */

bool vpp_sdk_packet_supported(void)
{
	bool ok;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return false;
	}
	ok = vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_l2_punt_socket_register);
	vpp_sdk_unlock();
	return ok;
}

int vpp_sdk_packet_rx_start(vpp_sdk_pkt_rx_cb_t cb, void *arg)
{
	struct sockaddr_un addr;
	struct reg_ctx reg = { 0 };
	struct vpp_pkt_rx_ctx *rx = &vpp_pkt.rx;
	vapi_msg_l2_punt_socket_register *msg;
	pthread_t th;
	vapi_error_e rv;
	int fd;
	int rc;

	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (vpp_pkt.started) {
		vpp_sdk_unlock();
		return -EALREADY;
	}
	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_l2_punt_socket_register)) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}

	/* 1) 创建并 bind 客户端 socket。 */
	snprintf(rx->path, sizeof(rx->path), VPP_PKT_CLIENT_PATH, getpid());
	unlink(rx->path);
	fd = socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0) {
		vpp_sdk_set_error("packet: socket failed: %d", errno);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(addr.sun_path, rx->path,
	       strlen(rx->path) < sizeof(addr.sun_path) ?
		       strlen(rx->path) + 1 : sizeof(addr.sun_path) - 1);
	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		vpp_sdk_set_error("packet: bind %s failed: %d", rx->path,
				  errno);
		close(fd);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	/* 2) 向插件注册。 */
	msg = vapi_alloc_l2_punt_socket_register(vpp_sdk.ctx);
	if (!msg) {
		close(fd);
		unlink(rx->path);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	msg->payload.header_version = 1;
	memset(msg->payload.pathname, 0, sizeof(msg->payload.pathname));
	memcpy(msg->payload.pathname, rx->path,
	       strlen(rx->path) < sizeof(msg->payload.pathname) ?
		       strlen(rx->path) + 1 : sizeof(msg->payload.pathname) - 1);

	rv = vapi_l2_punt_socket_register(vpp_sdk.ctx, msg, reg_cb, &reg);
	if (rv != VAPI_OK) {
		close(fd);
		unlink(rx->path);
		vpp_sdk_set_error("l2_punt_socket_register: send failed: %d",
				  (int)rv);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&reg.call);
	if (rc != 0) {
		close(fd);
		unlink(rx->path);
		/* 插件返回 -79（已存在）映射为 -EBUSY，便于上层识别。 */
		if (rc == -79)
			return -EBUSY;
		return rc;
	}

	/* 3) 起收包线程。 */
	rx->fd = fd;
	rx->cb = cb;
	rx->cb_arg = arg;
	rx->stop = false;
	rx->running = false;
	if (pthread_create(&th, NULL, vpp_pkt_rx_loop, rx) != 0) {
		close(fd);
		unlink(rx->path);
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rx->thread = (void *)(uintptr_t)th;
	vpp_pkt.started = true;
	vpp_pkt.registered = true;
	vpp_sdk_unlock();

	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_packet_global_class_set(enum vpp_sdk_pkt_class cls, bool enable,
				    enum vpp_sdk_pkt_action action)
{
	int rv;

	if (cls >= VPP_SDK_PKT_CLASS_MAX || action >= VPP_SDK_PKT_ACTION_MAX ||
	    action == VPP_SDK_PKT_FWD_CPU ||
	    action == VPP_SDK_PKT_IP_EXCEPTION)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	/* sw_if_index = ~0 表示全局默认策略。 */
	rv = do_itf_class_set(0xffffffffu, (uint8_t)cls, action, enable);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_packet_port_action_set(uint32_t sw_if_index,
				   enum vpp_sdk_pkt_class cls,
				   enum vpp_sdk_pkt_action action)
{
	int rv;

	if (!sw_if_index || cls >= VPP_SDK_PKT_CLASS_MAX ||
	    action >= VPP_SDK_PKT_ACTION_MAX ||
	    action == VPP_SDK_PKT_FWD_CPU ||
	    action == VPP_SDK_PKT_IP_EXCEPTION)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = do_itf_class_set(sw_if_index, (uint8_t)cls, action,
			      action != VPP_SDK_PKT_FWD);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

/*
 * 设置某接口上某 reason 的报文动作（per-port × reason）。
 *
 * 语义：
 *   - reason 0..5 为协议 reason（bpdu/lacp/eapol/lldp/ptp/arp），6 为 other，
 *     65..320 为自定义 reason；7..64 保留（插件接受 0..320 全部范围）；
 *   - action 取值见 enum vpp_sdk_pkt_action（FWD/DROP/COPY/REDIRECT/
 *     EXCEPTION/FORWARD_TO_CPU）；
 *   - VPP_SDK_PKT_FWD 表示清除该 (port, reason) 规则（enable=false，回退
 *     到接口 class 规则/全局默认）。
 *   - 查找优先级（插件侧）：接口 reason 规则 > 接口 class 规则 > 全局默认。
 *
 * @return 0 成功；-EINVAL 参数非法；-ENODEV VPP 未连接；-ENOSYS 插件不支持
 *         l2_punt_itf_reason_set；其它为 VPP retval。
 */
int vpp_sdk_packet_port_reason_set(uint32_t sw_if_index, uint16_t reason,
				   enum vpp_sdk_pkt_action action)
{
	int rv;

	if (!sw_if_index || reason >= VPP_SDK_PKT_REASON_CUSTOM_MAX ||
	    action >= VPP_SDK_PKT_ACTION_MAX ||
	    action == VPP_SDK_PKT_FWD_CPU ||
	    action == VPP_SDK_PKT_IP_EXCEPTION)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_l2_punt_itf_reason_set)) {
		vpp_sdk_unlock();
		return -ENOSYS;
	}
	rv = do_itf_reason_set(sw_if_index, reason, action,
			       action != VPP_SDK_PKT_FWD);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

/*
 * 删除某接口上某 reason 的规则（等价 port_reason_set(..., VPP_SDK_PKT_FWD)）。
 * 清除后该 (port, reason) 回退到接口 class 规则/全局默认。
 */
int vpp_sdk_packet_port_reason_del(uint32_t sw_if_index, uint16_t reason)
{
	return vpp_sdk_packet_port_reason_set(sw_if_index, reason,
					      VPP_SDK_PKT_FWD);
}

/* 内部：增删自定义匹配规则（带 reason 绑定；reason_out 可 NULL）。 */
static int do_class_dst(enum vpp_sdk_pkt_class cls, bool is_add,
			const uint8_t dst_mac[6], uint16_t ethertype,
			uint16_t req_reason, uint16_t *reason_out)
{
	struct class_dst_call_ctx cc = { 0 };
	vapi_msg_l2_punt_class_dst_add_del *msg;
	vapi_error_e rv;
	int rc;

	msg = vapi_alloc_l2_punt_class_dst_add_del(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("l2_punt_class_dst_add_del: alloc failed");
		return VPP_SDK_ERR;
	}
	msg->payload.is_add = is_add;
	msg->payload.cls = (uint8_t)cls;
	memcpy(msg->payload.dst_mac, dst_mac, 6);
	memset(msg->payload.mac_mask, 0xff, 6);	/* 默认精确匹配 */
	msg->payload.mac_mask_valid = false;
	msg->payload.ethertype = ethertype;
	msg->payload.vlan = 0xffff;	/* 不限制 VLAN */
	msg->payload.reason_id = req_reason;

	rv = vapi_l2_punt_class_dst_add_del(vpp_sdk.ctx, msg, class_dst_cb,
					    &cc);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("l2_punt_class_dst_add_del: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	rc = vpp_sdk_wait(&cc.call);
	if (reason_out && rc == 0)
		*reason_out = cc.reason_id;
	return rc;
}

int vpp_sdk_packet_class_dst_add(enum vpp_sdk_pkt_class cls,
				 const uint8_t dst_mac[6], uint16_t ethertype)
{
	return vpp_sdk_packet_class_dst_add_reason(cls, dst_mac, ethertype,
						   NULL);
}

int vpp_sdk_packet_class_dst_add_reason(enum vpp_sdk_pkt_class cls,
					const uint8_t dst_mac[6],
					uint16_t ethertype,
					uint16_t *reason_id)
{
	int rv;

	if (cls >= VPP_SDK_PKT_CLASS_MAX || !dst_mac)
		return -EINVAL;
	if (cls != VPP_SDK_PKT_OTHER)
		return -EINVAL;	/* 只有 OTHER 自定义规则可绑定 reason */

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = do_class_dst(cls, true, dst_mac, ethertype, 0, reason_id);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

int vpp_sdk_packet_class_dst_del(enum vpp_sdk_pkt_class cls,
				 const uint8_t dst_mac[6], uint16_t ethertype)
{
	return vpp_sdk_packet_class_dst_del_reason(cls, dst_mac, ethertype, 0);
}

int vpp_sdk_packet_class_dst_del_reason(enum vpp_sdk_pkt_class cls,
					const uint8_t dst_mac[6],
					uint16_t ethertype,
					uint16_t reason_id)
{
	int rv;

	if (cls >= VPP_SDK_PKT_CLASS_MAX || !dst_mac)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = do_class_dst(cls, false, dst_mac, ethertype, reason_id, NULL);
	vpp_sdk_unlock();
	if (rv)
		return rv;
	vpp_sdk_clear_error();
	return 0;
}

/*
 * 内部：向 core punt 服务端发送一帧（下行）。
 *
 * 格式：desc（8 字节，action=PUNT_L2 或 PUNT_IP4_ROUTED）+ 以太帧。
 * 调用方已持锁。
 */
static int punt_send(uint32_t sw_if_index, uint32_t action,
		     const void *data, size_t len)
{
	static const char *candidates[] = {
		"/run/vpp/punt.sock",
		"/run/vpp/punt-socket",
	};
	struct sockaddr_un addr;
	struct iovec iov[2];
	struct msghdr mh;
	struct vpp_pkt_desc desc;
	int fd;
	int rc = -1;
	size_t i;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	memcpy(&desc.sw_if_index, &sw_if_index, 4);
	memcpy(&desc.action, &action, 4);

	iov[0].iov_base = &desc;
	iov[0].iov_len = sizeof(desc);
	iov[1].iov_base = (void *)data;
	iov[1].iov_len = len;

	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = iov;
	mh.msg_iovlen = 2;

	for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
		/* 每次新建 socket：core punt 是 datagram，无连接状态。 */
		fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0);
		if (fd < 0) {
			vpp_sdk_set_error("punt: socket failed: %d", errno);
			return VPP_SDK_ERR;
		}
		memcpy(addr.sun_path, candidates[i],
		       strlen(candidates[i]) < sizeof(addr.sun_path) ?
			       strlen(candidates[i]) + 1 :
			       sizeof(addr.sun_path) - 1);
		mh.msg_name = &addr;
		mh.msg_namelen = sizeof(addr);
		rc = (int)sendmsg(fd, &mh, MSG_DONTWAIT);
		close(fd);
		if (rc >= 0)
			break;
	}

	if (rc < 0) {
		vpp_sdk_set_error(
			"punt: sendmsg failed (check 'punt { socket ... }' "
			"in startup.conf): %d",
			errno);
		return VPP_SDK_ERR;
	}
	return 0;
}

/* 判断帧是否为 IPv4/IPv6（决定模式 B 走哪个 PUNT）。 */
static int frame_is_ip(const uint8_t *frame, size_t len, bool *is_ip6)
{
	uint16_t et;

	if (len < 14)
		return -EINVAL;
	et = ((uint16_t)frame[12] << 8) | frame[13];
	*is_ip6 = (et == 0x86dd);
	return (et == 0x0800 || et == 0x86dd) ? 1 : 0;
}

int vpp_sdk_packet_tx(uint32_t sw_if_index, uint32_t flags,
		      const void *data, size_t len)
{
	const uint8_t *frame = data;
	bool is_ip6 = false;
	int is_ip;
	int rv;

	if (!data || len < 14 || len > VPP_SDK_PKT_MAX_FRAME)
		return -EINVAL;

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}

	if (flags & VPP_SDK_PKT_TX_F_BYPASS) {
		/* 模式 A：PUNT_L2 (0) 直接到 interface-output。 */
		rv = punt_send(sw_if_index, 0 /* PUNT_L2 */, frame, len);
	} else {
		is_ip = frame_is_ip(frame, len, &is_ip6);
		if (is_ip == 1) {
			/* 模式 B-L3：PUNT_IP4_ROUTED=1 / PUNT_IP6_ROUTED=2。 */
			rv = punt_send(sw_if_index, is_ip6 ? 2u : 1u, frame,
				       len);
		} else if (vpp_pkt.inject_if) {
			/*
			 * 模式 B-L2：注入专用 L2 设备口。
			 *
			 * 这里仍用 PUNT_L2 投递到该"注入口"——注入口本身
			 * 是 L2 模式，报文会比照"从该口收到"处理。
			 */
			rv = punt_send(vpp_pkt.inject_if, 0, frame, len);
		} else {
			vpp_sdk_set_error(
				"packet_tx: L2 mode B requires "
				"vpp_sdk_packet_set_l2_inject_if()");
			vpp_sdk_unlock();
			return -EINVAL;
		}
	}

	if (rv == 0) {
		vpp_pkt.tx_pkts++;
		vpp_pkt.tx_bytes += len;
		vpp_sdk_clear_error();
	}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_packet_set_l2_inject_if(uint32_t sw_if_index)
{
	if (!sw_if_index) {
		vpp_pkt.inject_if = 0;
		return 0;
	}

	vpp_sdk_lock();
	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	/*
	 * 不做接口存在性校验：往下发时若接口无效，VPP 会在 punt 环节
	 * 丢弃并计数，成本比每次 dump 全表低。
	 */
	vpp_pkt.inject_if = sw_if_index;
	vpp_sdk_unlock();
	vpp_sdk_clear_error();
	return 0;
}

/*
 * 由 vpp_sdk_fini() 调用：停止收包线程并清理客户端 socket。
 *
 * 注意：不向插件发 deregister 请求（VPP 可能已经关闭），
 * 插件会在检测到 client 断连时自行清理。
 */
void vpp_sdk_packet_shutdown(void)
{
	struct vpp_pkt_rx_ctx *rx = &vpp_pkt.rx;

	if (!vpp_pkt.started)
		return;

	rx->stop = true;
	if (rx->thread) {
		pthread_join((pthread_t)(uintptr_t)rx->thread, NULL);
		rx->thread = NULL;
	}
	if (rx->fd > 0) {
		close(rx->fd);
		rx->fd = -1;
	}
	if (rx->path[0])
		unlink(rx->path);
	vpp_pkt.started = false;
	vpp_pkt.registered = false;
}
