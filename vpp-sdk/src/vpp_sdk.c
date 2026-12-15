/*
 * vpp_sdk.c - VPP SDK 的连接管理、端口映射和 binary API 封装。
 *
 * 本文件负责：
 *   1. 通过 libvapiclient 连接 VPP binary API handler；
 *   2. 用 sw_interface_dump 建立 Linux/VPP 端口映射；
 *   3. 把 bridge domain、subinterface、L2 bridge、MTU、flags 等
 *      VPP binary API 封装成内部函数，供 vpp_sdk_vlan.c 调用。
 *
 * 重要概念：
 *   - 本 SDK 是 out-of-process 客户端，不链接 libvlib/libvnet，
 *     不初始化 VPP 核心；VPP 必须由外部进程启动。
 *   - vapi_ctx_t 是 libvapiclient 的客户端上下文，不是 vlib_main_t。
 *   - socket 只负责建链/拿共享内存 fd/client_index；真正的消息
 *     通过共享内存队列传递，最终由 VPP 主线程的 API handler 处理。
 *
 * 回调模型：
 *   所有生成的 vapi_xxx() 请求函数都使用回调 + vapi_wait() 的同步模型。
 *   回调参数含义：
 *     ctx     : vapi 上下文；
 *     arg     : 调用方传入的私有指针（本文件用 struct vpp_call_ctx）；
 *     rv      : vapi 传输层结果（VAPI_OK 表示消息收发成功，
 *               不代表 VPP 业务成功）；
 *     is_last : 仅 dump/stream 有意义，表示最后一条；
 *     reply   : VPP 应答 payload；dump 的最后一条 control_ping_reply
 *               会以 reply == NULL, is_last == true 调用，必须判空。
 *
 * 错误模型：
 *   - rv != VAPI_OK：传输/协议错误，统一返回 VPP_SDK_ERR；
 *   - rv == VAPI_OK：业务结果看 reply->retval（0 成功，负数是 VPP
 *     vnet/binary API 错误码，例如 -119=BD 已存在）。
 */
#include "vpp_sdk_internal.h"
#include "vpp_sdk_srcpolicy.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/*
 * 生成 vapi 头文件按 API 文件划分：
 *   - vpe.api.vapi.h       : show_version 等基础消息；
 *   - interface.api.vapi.h : create_subif / set_flags / set_mtu /
 *                            sw_interface_dump / sw_interface_details；
 *   - l2.api.vapi.h        : bridge_domain_add_del_v2 /
 *                            sw_interface_set_l2_bridge。
 *
 * 这些头文件由 VPP 的 vapi_c_gen.py 生成，必须与目标 VPP 二进制同版本。
 */
#include <vapi/interface.api.vapi.h>
#include <vapi/l2.api.vapi.h>
#include <vapi/vpe.api.vapi.h>
#include <vapi/laguard.api.vapi.h>
#include <vapi/ddosguard.api.vapi.h>
#include <vapi/punt_policy.api.vapi.h>
#include <vapi/acl.api.vapi.h>
#include <vapi/policer.api.vapi.h>

/*
 * VPP binary API 消息 ID 定义。
 *
 * 生成的 vapi 头文件里，每个 API 消息都有一个全局变量：
 *     extern vapi_msg_id_t vapi_msg_id_xxx;
 * 这些变量必须在某个 .c 文件里用 DEFINE_VAPI_MSG_IDS_<API>_JSON 宏定义，
 * 否则链接会报 undefined reference。
 *
 * 注意事项：
 *   - 每个 API 只在一个 TU 里定义一次，否则会重复定义；
 *   - 生成头里的消息既可能是 `extern` 声明，也可能是定义（宏展开），
 *     必须在**包含该生成头的 TU** 里用 DEFINE 宏补全定义，否则库内
 *     会留下未定义符号，加载时报
 *     "symbol lookup error: undefined symbol: vapi_msg_id_xxx"；
 *   - interface/l2/vpe/laguard/ddosguard 这些 .api.vapi.h 都会
 *     #include <vapi/vlib.api.vapi.h>，而 vlib.api.vapi.h 只声明
 *     control_ping/cli/api_versions 等消息（v24.10 起不再自动定义），
 *     必须在某个 TU 里定义 VLIB 与 MEMCLNT，否则运行到
 *     control_ping_reply（所有 dump 的结束标志）时会符号查找失败；
 *   - 本文件定义 VPE/INTERFACE/L2/LAGUARD/DDOSGUARD/VLIB/MEMCLNT；
 *     if 模块新增的 AF_PACKET/IP 在 vpp_sdk_if.c 里定义。
 */
DEFINE_VAPI_MSG_IDS_VPE_API_JSON;
DEFINE_VAPI_MSG_IDS_INTERFACE_API_JSON;
DEFINE_VAPI_MSG_IDS_L2_API_JSON;
DEFINE_VAPI_MSG_IDS_LAGUARD_API_JSON;
DEFINE_VAPI_MSG_IDS_DDOSGUARD_API_JSON;
DEFINE_VAPI_MSG_IDS_PUNT_POLICY_API_JSON;
/* ACL 插件：stats 模块的计数开关与指纹依赖 acl_stats_intf_counters_enable、acl_dump */
DEFINE_VAPI_MSG_IDS_ACL_API_JSON;
/* policer：stats 模块的 policer 指纹依赖 policer_dump_v2 */
DEFINE_VAPI_MSG_IDS_POLICER_API_JSON;
DEFINE_VAPI_MSG_IDS_VLIB_API_JSON;
DEFINE_VAPI_MSG_IDS_MEMCLNT_API_JSON;

/* SDK 单例：保存 vapi 上下文、端口影子状态和最近错误。 */
struct vpp_sdk vpp_sdk;

/* 期望配置：重连对账使用，不随 vpp_sdk_init 清零。 */
struct vpp_sdk_desired vpp_sdk_desired;

/* 重连退避：下次允许尝试的时间与当前退避秒数。 */
static time_t vpp_sdk_next_try;
static unsigned vpp_sdk_backoff = 1;

/*
 * 粗粒度递归锁。
 *
 * 使用 pthread_once 初始化递归互斥锁，避免依赖 GNU 静态初始化宏。
 * 公共 API 都通过 vpp_sdk_lock()/vpp_sdk_unlock() 串行化；
 * 内部函数重复加锁是安全的。
 */
static pthread_mutex_t vpp_sdk_mutex;
static pthread_once_t vpp_sdk_mutex_once = PTHREAD_ONCE_INIT;

static void vpp_sdk_mutex_init(void)
{
	pthread_mutexattr_t attr;

	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&vpp_sdk_mutex, &attr);
	pthread_mutexattr_destroy(&attr);
}

void vpp_sdk_lock(void)
{
	pthread_once(&vpp_sdk_mutex_once, vpp_sdk_mutex_init);
	pthread_mutex_lock(&vpp_sdk_mutex);
}

void vpp_sdk_unlock(void)
{
	pthread_mutex_unlock(&vpp_sdk_mutex);
}

/* 清空期望配置。 */
void vpp_sdk_desired_clear(void)
{
	memset(&vpp_sdk_desired, 0, sizeof(vpp_sdk_desired));
}

/* 是否已有需要 reconcile 的期望状态。 */
bool vpp_sdk_desired_has_state(void)
{
	for (int i = 0; i < vpp_sdk_desired.nports; i++)
		if (vpp_sdk_desired.ports[i].used)
			return true;
	for (size_t i = 0; i < sizeof(vpp_sdk_desired.vlans); i++)
		if (vpp_sdk_desired.vlans[i])
			return true;
	return false;
}

/* 按 Linux 名查找期望端口配置；不存在返回 NULL。 */
struct vpp_sdk_port_cfg *vpp_sdk_desired_find(const char *name)
{
	for (int i = 0; i < vpp_sdk_desired.nports; i++)
		if (vpp_sdk_desired.ports[i].used &&
		    !strcmp(vpp_sdk_desired.ports[i].name, name))
			return &vpp_sdk_desired.ports[i];
	return NULL;
}

/* 分配（或复用）一个期望端口配置表项；表满返回 NULL。 */
struct vpp_sdk_port_cfg *vpp_sdk_desired_alloc(const char *name)
{
	struct vpp_sdk_port_cfg *cfg = vpp_sdk_desired_find(name);

	if (cfg)
		return cfg;
	/* 优先复用已标记未使用的表项，避免表项只增不减。 */
	for (int i = 0; i < vpp_sdk_desired.nports; i++) {
		if (!vpp_sdk_desired.ports[i].used) {
			cfg = &vpp_sdk_desired.ports[i];
			memset(cfg, 0, sizeof(*cfg));
			cfg->used = true;
			snprintf(cfg->name, sizeof(cfg->name), "%s", name);
			return cfg;
		}
	}
	if (vpp_sdk_desired.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	cfg = &vpp_sdk_desired.ports[vpp_sdk_desired.nports++];
	memset(cfg, 0, sizeof(*cfg));
	cfg->used = true;
	snprintf(cfg->name, sizeof(cfg->name), "%s", name);
	return cfg;
}

/*
 * 日志级别：默认 INFO。
 *
 * VPP_SDK_LOG_LEVEL 取值：error / warn / info / debug（大小写不敏感）。
 * 日志直接写 stderr 并 flush，保持 docker logs / zebra.out 可采集。
 */
static enum vpp_sdk_log_level vpp_sdk_level = VPP_SDK_LOG_INFO;
static bool vpp_sdk_level_ready;

/* 错误文本用线程局部缓冲区：避免多线程共享 last_error。 */
static __thread char vpp_sdk_tls_error[256];

/* 日志级别名称，与 enum vpp_sdk_log_level 一一对应。 */
static const char *const vpp_sdk_level_names[] = {
	"ERROR", "WARN", "INFO", "DEBUG",
};

/* 解析 VPP_SDK_LOG_LEVEL；只解析一次。 */
static void vpp_sdk_log_init(void)
{
	const char *v;

	if (vpp_sdk_level_ready)
		return;
	vpp_sdk_level_ready = true;

	v = getenv("VPP_SDK_LOG_LEVEL");
	if (!v || !v[0])
		return;
	if (!strcasecmp(v, "error"))
		vpp_sdk_level = VPP_SDK_LOG_ERROR;
	else if (!strcasecmp(v, "warn") || !strcasecmp(v, "warning"))
		vpp_sdk_level = VPP_SDK_LOG_WARN;
	else if (!strcasecmp(v, "info"))
		vpp_sdk_level = VPP_SDK_LOG_INFO;
	else if (!strcasecmp(v, "debug"))
		vpp_sdk_level = VPP_SDK_LOG_DEBUG;
}

/*
 * 环境变量是否为“真”。
 *
 * 支持 1/true/yes/on（大小写不敏感）；空、0、false、no、off 都视为假。
 * 用于 VPP_SDK_DISABLE 等布尔开关，避免“只要设置就生效”的歧义。
 */
bool vpp_sdk_env_truthy(const char *name)
{
	const char *v = getenv(name);

	if (!v || !v[0])
		return false;
	return !strcmp(v, "1") || !strcasecmp(v, "true") ||
	       !strcasecmp(v, "yes") || !strcasecmp(v, "on");
}

/* 输出一条已经格式化好的日志：级别 + 时间戳 + 消息。 */
static void vpp_sdk_print(enum vpp_sdk_log_level level, const char *msg)
{
	struct timespec ts;
	struct tm tm;
	char stamp[32];

	clock_gettime(CLOCK_REALTIME, &ts);
	localtime_r(&ts.tv_sec, &tm);
	snprintf(stamp, sizeof(stamp), "%02d:%02d:%02d.%03ld",
		 tm.tm_hour, tm.tm_min, tm.tm_sec, ts.tv_nsec / 1000000);
	fprintf(stderr, "[vpp-sdk][%s %s] %s\n", vpp_sdk_level_names[level],
		stamp, msg);
	fflush(stderr);
}

/* 统一日志输出：低于当前级别的直接丢弃。 */
static void vpp_sdk_vlog(enum vpp_sdk_log_level level, const char *fmt,
			 va_list ap)
{
	char msg[512];

	vpp_sdk_log_init();
	if (level > vpp_sdk_level)
		return;
	vsnprintf(msg, sizeof(msg), fmt, ap);
	vpp_sdk_print(level, msg);
}

/* info 级日志。 */
void vpp_sdk_log(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vpp_sdk_vlog(VPP_SDK_LOG_INFO, fmt, ap);
	va_end(ap);
}

/* 非致命告警。 */
void vpp_sdk_warn(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	/* WARN 级别值（1）小于 INFO（2），按原逻辑会被滤掉；
	 * 非致命告警改用 INFO 槽位输出，保证默认级别可见。 */
	vpp_sdk_vlog(VPP_SDK_LOG_INFO, fmt, ap);
	va_end(ap);
}

/* debug 级日志；默认 INFO 级别下不输出。 */
void vpp_sdk_dbg(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vpp_sdk_vlog(VPP_SDK_LOG_DEBUG, fmt, ap);
	va_end(ap);
}

/*
 * 记录并输出错误。
 *
 * 错误文本保存在线程局部缓冲区，供 vpp_sdk_last_error() 返回；
 * 不用动态分配，避免错误路径再引入内存分配失败。
 */
void vpp_sdk_set_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(vpp_sdk_tls_error, sizeof(vpp_sdk_tls_error), fmt, ap);
	va_end(ap);
	vpp_sdk_log_init();
	/* 错误不受 VPP_SDK_LOG_LEVEL 抑制，始终输出。 */
	vpp_sdk_print(VPP_SDK_LOG_ERROR, vpp_sdk_tls_error);
}

/* 返回当前线程最近错误；没有错误时返回 "no error"。 */
/* 清空本线程错误文本（内部使用：成功路径避免残留旧错误）。 */
void vpp_sdk_clear_error(void)
{
	vpp_sdk_tls_error[0] = '\0';
}

const char *vpp_sdk_last_error(void)
{
	return vpp_sdk_tls_error[0] ? vpp_sdk_tls_error : "no error";
}

/* 是否已经完成 connect + 端口 dump。 */
bool vpp_sdk_is_ready(void)
{
	bool ready;

	vpp_sdk_lock();
	ready = vpp_sdk.ready && vpp_sdk.ctx && !vpp_sdk.need_reconnect;
	vpp_sdk_unlock();
	return ready;
}

/* 标记连接丢失：后续 init_once 会重连并对账。 */
static void vpp_sdk_mark_lost(void)
{
	if (!vpp_sdk.ready && vpp_sdk.need_reconnect)
		return;
	vpp_sdk_warn("VPP connection lost; will reconnect and reconcile");
	vpp_sdk.ready = false;
	vpp_sdk.need_reconnect = true;
}

/*
 * 发送请求失败的处理。
 *
 * VAPI_EAGAIN 表示请求表暂时满，不是断线；其它错误（ECONNRESET、
 * ENOTSOCK 等）按连接丢失处理，由 init_once 重连并 reconcile。
 */
static void vpp_sdk_send_failed(int rv, const char *what)
{
	vpp_sdk_set_error("send %s failed: %d", what, rv);
	if (rv != VAPI_EAGAIN)
		vpp_sdk_mark_lost();
}

/* ------------------------------------------------------------------ */
/* vapi helpers                                                       */
/* ------------------------------------------------------------------ */

/* 单调时钟毫秒，用于请求超时；不依赖系统时间回拨。 */
static uint64_t vpp_sdk_now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/*
 * 请求等待上限：5 秒。
 *
 * 说明：zebra 主线程不能被 VPP 卡死；5 秒足够覆盖正常请求，
 * 超时后返回 -ETIMEDOUT，由上层决定重试或标记对象 STALE。
 */
#define VPP_SDK_WAIT_TIMEOUT_MS 5000u

/*
 * 非阻塞轮询间隔：5 毫秒。
 *
 * 说明：不用 vapi 自带的 timedwait 做长等待，原因见 vpp_sdk_wait()。
 */
#define VPP_SDK_POLL_INTERVAL_NS (5u * 1000u * 1000u)

/*
 * VPP binary API：vapi_dispatch_one_timedwait()
 *
 * 功能：
 *   等待并分发一条来自 VPP 的消息。
 *   它是 libvapiclient 的传输层函数，不针对某个具体 API；
 *   收到应答后由 vapi 内部按 context 找到对应回调并调用。
 *
 * 使用方法：
 *   - 本 SDK 使用 VAPI_MODE_NONBLOCKING 连接；
 *   - vpp_sdk_wait() 循环调用本函数，直到回调把 call->done 置 true；
 *   - 回调里保存的 reply->retval 才是 VPP 业务返回值。
 *
 * 注意事项：
 *   - wait_time 的单位是 **秒**（内部按 double 秒计算），不是毫秒；
 *     传 100 会等 100 秒，这是必须避免的坑；
 *   - 传 0 表示立即返回 VAPI_EAGAIN（无消息时），本 SDK 用 0 +
 *     自己纳秒睡眠实现 5 秒总超时，既不忙等也不误解释单位；
 *   - 只有 nonblocking 模式下 wait_time 才生效；blocking 模式会忽略它
 *     并无限等待（这是本次 P0 改为 nonblocking 的原因）；
 *   - vapi 不是线程安全的，必须由唯一 I/O 线程/调用上下文串行调用；
 *   - dump 请求的最后一条 control_ping_reply 会以 reply==NULL 回调，
 *     回调必须判空（本文件的 dump 回调都做了判断）。
 */
int vpp_sdk_wait(struct vpp_call_ctx *call)
{
	uint64_t deadline = vpp_sdk_now_ms() + VPP_SDK_WAIT_TIMEOUT_MS;

	while (!call->done) {
		vapi_error_e rv =
			vapi_dispatch_one_timedwait(vpp_sdk.ctx, 0);

		if (rv == VAPI_EAGAIN) {
			if (vpp_sdk_now_ms() >= deadline) {
				vpp_sdk_set_error(
					"VPP request timeout after %u ms",
					VPP_SDK_WAIT_TIMEOUT_MS);
				return -ETIMEDOUT;
			}
			/* 短暂睡眠，避免非阻塞轮询占满 CPU。 */
			struct timespec ts = {0, VPP_SDK_POLL_INTERVAL_NS};

			nanosleep(&ts, NULL);
			continue;
		}
		if (rv != VAPI_OK) {
			vpp_sdk_set_error(
				"vapi_dispatch_one_timedwait failed: %d",
				(int)rv);
			/* 传输层错误通常意味着 socket 断开。 */
			vpp_sdk_mark_lost();
			return VPP_SDK_ERR;
		}
	}
	return call->retval;
}

/*
 * VPP binary API：bridge_domain_add_del_v2 的应答回调
 *
 * 请求：bridge_domain_add_del_v2
 * 应答：bridge_domain_add_del_v2_reply { u32 retval; u32 bd_id; }
 *
 * 回调参数：
 *   rv      : vapi 传输结果；
 *   is_last : 该 API 是普通 request/reply，不是 dump，忽略；
 *   reply   : VPP 应答 payload，包含 retval 和 bd_id。
 *
 * 注意：rv==VAPI_OK 只说明消息成功收发；业务失败要看 reply->retval。
 */
static vapi_error_e bd_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_bridge_domain_add_del_v2_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：create_subif 的应答回调
 *
 * 请求：create_subif { sw_if_index, sub_id, sub_if_flags,
 *                      outer_vlan_id, inner_vlan_id }
 * 应答：create_subif_reply { i32 retval; u32 sw_if_index; }
 *
 * reply->sw_if_index 是新建子接口的 VPP 索引；后续
 * sw_interface_set_l2_bridge / set_flags / set_mtu 都要用它。
 *
 * 注意：子接口创建失败时 retval 可能是：
 *   -56  VNET_API_ERROR_VLAN_ALREADY_EXISTS（同 parent+sub_id 已存在）
 *   -EINVAL 等参数错误。
 */
static vapi_error_e create_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_create_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv == VAPI_OK) {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	vpp_sdk_log("create_subif reply: retval=%d sw_if_index=%u",
		    call->retval, call->sw_if_index);
	return VAPI_OK;
}

/*
 * VPP binary API：delete_subif 的应答回调
 *
 * 请求：delete_subif { sw_if_index }
 * 应答：delete_subif_reply { i32 retval; }
 *
 * 注意：删除子接口前应先把它移出 bridge domain（set_l2_bridge disable）；
 * 否则 VPP 可能因为仍有 BD 引用而拒绝。
 */
static vapi_error_e delete_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_delete_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：delete_subif
 *
 * 功能：
 *   删除一个子接口（VLAN/tagged 子接口），释放 VPP 接口资源。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）。
 *
 * 请求字段：
 *   sw_if_index : 要删除的子接口索引（不是父接口）。
 *
 * 应答：
 *   delete_subif_reply { retval }。
 *
 * 使用方法：
 *   vapi_alloc_delete_subif(ctx) -> payload.sw_if_index ->
 *   vapi_delete_subif(ctx, msg, cb, arg) -> vpp_sdk_wait()。
 *
 * 注意事项：
 *   - 删除前先 set_l2_bridge(disable)，避免 BD 成员引用；
 *   - 索引已被回收时返回 -2，索引存在但不是子接口时返回 -98；
 *     调用方（delete_subif_safe）按幂等处理并清零影子；
 *   - 删除后必须清零影子状态，避免后续误用旧索引。
 */
int vpp_sdk_delete_subif(uint32_t sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_delete_subif *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_delete_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc delete_subif failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;

	rv = vapi_delete_subif(vpp_sdk.ctx, msg, delete_subif_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "delete_subif");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_pvid 的应答回调
 *
 * 请求：sw_interface_set_pvid { sw_if_index, pvid_sw_if_index, pvid_vid }
 * 应答：sw_interface_set_pvid_reply { i32 retval; }
 *
 * 注意：只有 retval；非 0 表示配置失败（非法接口/非以太网/vid 越界）。
 */
static vapi_error_e set_pvid_cb(struct vapi_ctx_s *ctx, void *arg,
				vapi_error_e rv, bool is_last,
				vapi_payload_sw_interface_set_pvid_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_l2_bridge 的应答回调
 *
 * 请求：sw_interface_set_l2_bridge { rx_sw_if_index, bd_id, port_type,
 *                                    shg, enable }
 * 应答：sw_interface_set_l2_bridge_reply { i32 retval; }
 *
 * 注意：该 API 只返回 retval；如果 bd_id 不存在、接口不是以太网、
 * 或 BVI 冲突，会返回相应的 vnet 错误码。
 */
static vapi_error_e l2_bridge_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_l2_bridge_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_flags 的应答回调
 *
 * 请求：sw_interface_set_flags { sw_if_index, flags }
 * 应答：sw_interface_set_flags_reply { i32 retval; }
 *
 * flags 目前只设置 IF_STATUS_API_FLAG_ADMIN_UP；LINK_UP 是只读状态，
 * 由 VPP/驱动维护，不应由客户端设置。
 */
static vapi_error_e set_flags_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_flags_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_set_mtu 的应答回调
 *
 * 请求：sw_interface_set_mtu { sw_if_index, u32 mtu[4] }
 * 应答：sw_interface_set_mtu_reply { i32 retval; }
 *
 * mtu[4] 分别对应 L3/IP4/IP6/MPLS 四种 MTU；本 SDK 四个都设成同一个值。
 */
static vapi_error_e set_mtu_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_sw_interface_set_mtu_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

/* BD 归属查询的私有上下文。 */
struct bd_lookup_ctx {
	struct vpp_call_ctx call;
	uint16_t vid;		/* 要查找的 BD/VLAN */
	bool found;		/* 是否找到该 BD */
	bool owned;		/* bd_tag 是否等于本 SDK 的 "hsai:bd:<vid>" */
	char tag[65];		/* 实际 bd_tag，调试用 */
};

/*
 * VPP binary API：bridge_domain_dump 的应答回调（查询 BD 归属）
 *
 * 请求：bridge_domain_dump { bd_id=vid, sw_if_index=~0 }
 * 应答：bridge_domain_details { bd_id, ..., bd_tag[64], ... }，
 *       最后以 control_ping_reply 结束（reply==NULL, is_last=true）。
 *
 * 注意事项：
 *   - bd_tag 是 64 字节定长数组，不保证 NUL 结尾，必须复制后补 0；
 *   - 只比较完整标签 "hsai:bd:<vid>"，前缀相同但编号不同也算外部 BD。
 */
static vapi_error_e bd_lookup_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_bridge_domain_details *reply)
{
	struct bd_lookup_ctx *lookup = arg;
	char expect[32];

	(void)ctx;
	if (rv != VAPI_OK) {
		lookup->call.retval = VPP_SDK_ERR;
		lookup->call.done = true;
		return VAPI_OK;
	}

	if (reply && reply->bd_id == lookup->vid) {
		lookup->found = true;
		memcpy(lookup->tag, reply->bd_tag, 64);
		lookup->tag[64] = '\0';
		snprintf(expect, sizeof(expect), "hsai:bd:%u", lookup->vid);
		lookup->owned = (strncmp(lookup->tag, expect, 64) == 0);
		vpp_sdk_dbg("bd dump: id=%u tag=\"%s\" owned=%d",
			    reply->bd_id, lookup->tag, lookup->owned);
	}

	if (is_last)
		lookup->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：bridge_domain_dump（查询单个 BD 是否由本 SDK 创建）
 *
 * 功能：
 *   遍历 VPP 的 bridge domain，找到 bd_id == vid 的条目，并检查
 *   bd_tag 是否等于 "hsai:bd:<vid>"。
 *
 * 使用方法：
 *   vapi_alloc_bridge_domain_dump(ctx) -> payload.bd_id = vid ->
 *   payload.sw_if_index = ~0 ->
 *   vapi_bridge_domain_dump(ctx, msg, cb, arg) -> vpp_sdk_wait()。
 *
 * 注意事项：
 *   - VPP handler 里 bd_id==0 直接 return；bd_id==vid 查单个，
 *     bd_id==~0 才 dump 所有 BD；
 *   - sw_if_index 过滤当前未实现，必须填 ~0，否则 handler 直接 return；
 *   - 由回调按 vid 过滤；
 *   - 找不到时 *found=false，不算错误；
 *   - 该函数用于“BD 已存在（-119）”和“删除 BD 之前”的归属判断；
 *   - dump 依赖 control_ping 结束，回调必须处理 is_last。
 */
static int vpp_sdk_bd_lookup(uint16_t vid, bool *found, bool *owned,
			     char *tag, size_t tag_len)
{
	struct bd_lookup_ctx lookup = { .vid = vid };
	vapi_msg_bridge_domain_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_bridge_domain_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc bridge_domain_dump failed");
		return VPP_SDK_ERR;
	}
	/* bd_id==vid 查询单个 BD；0 会被 VPP handler 直接忽略，
	 * ~0 表示 dump 所有。sw_if_index 过滤未实现，必须填 ~0。 */
	msg->payload.bd_id = vid;
	msg->payload.sw_if_index = ~0U;

	rv = vapi_bridge_domain_dump(vpp_sdk.ctx, msg, bd_lookup_cb, &lookup);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "bridge_domain_dump");
		return VPP_SDK_ERR;
	}
	vpp_sdk_dbg("bd dump send ok (vlan %u)", vid);
	if (!lookup.call.done) {
		int wrv = vpp_sdk_wait(&lookup.call);

		vpp_sdk_dbg("bd dump wait rv=%d found=%d owned=%d", wrv,
			    lookup.found, lookup.owned);
		if (wrv < 0)
			return wrv;
	}

	if (found)
		*found = lookup.found;
	if (owned)
		*owned = lookup.owned;
	if (tag && tag_len)
		snprintf(tag, tag_len, "%s", lookup.tag);
	return 0;
}

/*
 * 查询 VLAN 对应 BD 是否存在及归属（公共入口）。
 *
 * 使用方法：上层在 NB validate 阶段调用，提前发现外部 BD；
 * 与 vpp_sdk_bd_add_del 的 -119 分支使用同一份 bd_tag 校验逻辑。
 *
 * 注意：
 *   - 未连接 VPP 返回 VPP_SDK_ERR（上层可据此跳过校验）；
 *   - exists=false 时 owned 无意义。
 */
int vpp_sdk_vlan_probe(uint16_t vid, bool *exists, bool *owned)
{
	bool found = false, is_owned = false;
	char tag[65] = "";
	int rv;

	if (!exists || !owned)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_bd_lookup(vid, &found, &is_owned, tag, sizeof(tag));
	if (rv == 0) {
		*exists = found;
		*owned = is_owned;
	}
	vpp_sdk_unlock();
	return rv;
}

/*
 * VPP binary API：bridge_domain_add_del_v2
 *
 * 功能：
 *   创建/删除一个 bridge domain（BD）。VPP 的 BD 是 L2 广播域，
 *   对应本项目里的 VLAN（bd_id == vid）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）。
 *
 * 请求 payload 字段：
 *   bd_id    : BD 编号，本项目用 VLAN ID；
 *   flood    : 是否允许广播/未知单播泛洪；
 *   uu_flood : 是否允许未知单播泛洪；
 *   forward  : 是否允许转发；
 *   learn    : 是否学习源 MAC；
 *   arp_term : 是否启用 ARP termination（本项目纯 L2 转发，设为 false，
 *              否则 ARP 可能被送到 ARP 节点而丢弃）；
 *   arp_ufwd : 是否允许 ARP 未知单播转发（同样设为 false）；
 *   mac_age  : MAC 老化时间，0 表示使用 VPP 默认；
 *   bd_tag   : 64 字节标签，用于标识对象所有权（本项目写
 *              "hsai:bd:<vid>"）；
 *   is_add   : true 创建，false 删除。
 *
 * 应答：
 *   bridge_domain_add_del_v2_reply { retval, bd_id }。
 *
 * 使用方法：
 *   vapi_alloc_bridge_domain_add_del_v2(ctx) 分配消息；
 *   填 payload 后调用 vapi_bridge_domain_add_del_v2(ctx, msg, cb, arg)；
 *   用 vpp_sdk_wait() 等回调完成。
 *
 * 注意事项：
 *   - BD 已存在时返回 VNET_API_ERROR_BD_ALREADY_EXISTS(-119)；
 *     本函数会 dump 校验 bd_tag：
 *       * 标签等于 "hsai:bd:<vid>"：本 SDK 的对象，返回 0（幂等）；
 *       * 标签不匹配：外部/其他客户端对象，返回 -EEXIST，拒绝接管；
 *   - 删除前同样校验 bd_tag，不匹配返回 -EACCES，避免误删外部 BD；
 *   - VPP 不支持跨消息事务，创建失败后需要调用方回滚/对账；
 *   - `_v2` 比老 `bridge_domain_add_del` 多了 bd_tag，便于识别
 *     本 SDK 创建的对象；旧 VPP 没有该消息时要降级处理；
 *   - 删除 BD 前应先移除成员，否则可能因引用而失败。
 */
int vpp_sdk_bd_add_del(uint16_t vid, bool add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_bridge_domain_add_del_v2 *msg;
	int rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/*
	 * 删除前先确认 BD 属于本 SDK：
	 *   - 不存在：直接返回 0（幂等）；
	 *   - 存在但 bd_tag 不是 "hsai:bd:<vid>"：拒绝删除。
	 */
	if (!add) {
		bool found = false, owned = false;
		char tag[65] = "";

		if (vpp_sdk_bd_lookup(vid, &found, &owned, tag, sizeof(tag)))
			return VPP_SDK_ERR;
		if (!found)
			return 0;
		if (!owned) {
			vpp_sdk_set_error(
				"vlan %u: refuse to delete bridge domain "
				"owned by others (bd_tag=\"%s\")",
				vid, tag);
			return VPP_ERR_NOT_OWNER;
		}
	}

	/* vapi_alloc_* 是生成代码提供的按消息大小分配函数；
	 * 它同时填好 header 的 _vl_msg_id/client_index/context 等字段。 */
	msg = vapi_alloc_bridge_domain_add_del_v2(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc bridge_domain_add_del_v2 failed");
		return VPP_SDK_ERR;
	}

	msg->payload.bd_id = vid;
	msg->payload.flood = true;
	msg->payload.uu_flood = true;
	msg->payload.forward = true;
	msg->payload.learn = true;
	/* 纯 L2 桥接：关闭 ARP termination，避免 ARP 被送到 ARP 节点。 */
	msg->payload.arp_term = false;
	msg->payload.arp_ufwd = false;
	msg->payload.mac_age = 0;
	/* 打标签，reconcile/多客户端时只“收养”带 hsai: 前缀的对象。 */
	snprintf((char *)msg->payload.bd_tag, sizeof(msg->payload.bd_tag),
		 "hsai:bd:%u", vid);
	msg->payload.is_add = add;

	/* 生成函数内部会做 hton、vapi_send、注册应答回调；
	 * 在 blocking 模式下它可能已经 dispatch 了一部分消息。 */
	/*
	 * 功能：发送 BD 创建/删除请求，回调保存 reply->retval。
	 * 注意：VAPI_OK 只代表传输成功；-119 等业务码要结合 bd_tag
	 *       归属校验处理。
	 */
	rv = vapi_bridge_domain_add_del_v2(vpp_sdk.ctx, msg, bd_add_del_cb,
					   &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "bridge_domain_add_del_v2");
		return VPP_SDK_ERR;
	}
	/* 等待 reply 回调把 done 置 true。 */
	rv = vpp_sdk_wait(&call);

	/*
	 * BD 已存在：确认是本 SDK 的对象才按幂等成功处理。
	 * 不能无条件把 -119 当成功，否则会接管外部 BD。
	 */
	if (add && rv == VPP_ERR_BD_EXISTS) {
		bool found = false, owned = false;
		char tag[65] = "";

		if (vpp_sdk_bd_lookup(vid, &found, &owned, tag, sizeof(tag)))
			return VPP_SDK_ERR;
		if (found && !owned) {
			vpp_sdk_set_error(
				"vlan %u: bridge domain exists but bd_tag "
				"is not ours (bd_tag=\"%s\")",
				vid, tag);
			return VPP_ERR_EXISTS;
		}
		vpp_sdk_dbg("vlan %u: bridge domain already owned", vid);
		return 0;
	}
	return rv;
}

/*
 * VPP binary API：create_subif
 *
 * 功能：
 *   在父接口下创建一个子接口（VLAN 子接口/untagged 子接口）。
 *
 * 消息方向：client -> VPP request，VPP -> client reply。
 *
 * 请求 payload：
 *   sw_if_index   : 父接口的 VPP 索引；
 *   sub_id        : 子接口编号；本项目：
 *                   - access/native: 0
 *                   - trunk tagged : vid
 *   sub_if_flags  : 子接口标志（vapi_enum_sub_if_flags 位掩码）：
 *                   - NO_TAGS(1)       : 不匹配任何 VLAN tag；
 *                   - ONE_TAG(2)       : 匹配一层 802.1Q tag；
 *                   - TWO_TAGS(4)      : QinQ；
 *                   - DOT1AD(8)        : 802.1ad；
 *                   - EXACT_MATCH(16)  : 精确匹配（本项目都带）；
 *                   - DEFAULT(32)      : 默认子接口；
 *                   - OUTER/INNER_VLAN_ID_ANY 等。
 *   outer_vlan_id : 外层 VLAN ID；untagged 填 0，tagged 填 vid；
 *   inner_vlan_id : 内层 VLAN ID（QinQ 用，本项目填 0）。
 *
 * 应答：
 *   create_subif_reply { retval, sw_if_index }；
 *   sw_if_index 是新子接口索引。
 *
 * 使用方法：
 *   vapi_alloc_create_subif(ctx) -> 填 payload ->
 *   vapi_create_subif(ctx, msg, cb, arg) -> vpp_sdk_wait()。
 *
 * 注意事项：
 *   - 同一父接口只能有一个 untagged 子接口（sub_id=0）；
 *   - 同一 (parent, sub_id) 已存在时返回
 *     VNET_API_ERROR_VLAN_ALREADY_EXISTS(-56)；
 *   - 父接口必须存在且 admin up；
 *   - VPP 新建子接口的 MTU 可能显示为 0，需要单独
 *     sw_interface_set_mtu()；
 *   - 子接口创建后默认可能是 down，需要 sw_interface_set_flags()
 *     设置 ADMIN_UP；
 *   - `sub_if_flags` 字段在较老 VPP 上可能不存在，需要版本检查。
 */
int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_create_subif *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_create_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc create_subif failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = parent_sw_if_index;
	msg->payload.sub_id = sub_id;
	/* flags 是调用方传进来的 SUB_IF_API_FLAG_* 位掩码。 */
	msg->payload.sub_if_flags = (vapi_enum_sub_if_flags)flags;
	msg->payload.outer_vlan_id = outer_vlan_id;
	msg->payload.inner_vlan_id = 0;

	rv = vapi_create_subif(vpp_sdk.ctx, msg, create_subif_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "create_subif");
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&call);
	if (rv == 0 && subif_sw_if_index)
		*subif_sw_if_index = call.sw_if_index;
	return rv;
}

/* 用于 sw_interface_dump 回调的查找上下文。 */
struct subif_lookup_ctx {
	struct vpp_call_ctx call;
	uint32_t parent;	/* 父接口 sw_if_index */
	uint32_t sub_id;	/* 子接口 sub_id */
	uint16_t outer_vlan_id;	/* 外层 VLAN ID */
	uint32_t found;		/* 找到的子接口 sw_if_index，0=未找到 */
};

/*
 * VPP binary API：sw_interface_dump 的应答回调（用于反查子接口）
 *
 * 功能：
 *   sw_interface_dump 会连续返回多条 sw_interface_details，
 *   最后以 control_ping_reply 结束；vapi 把最后一条以
 *   reply==NULL, is_last==true 回调。
 *
 * 使用方法：
 *   在回调里按 sup_sw_if_index/sub_id/sub_outer_vlan_id 匹配目标子接口，
 *   记录 reply->sw_if_index；is_last 时置 done。
 *
 * 注意事项：
 *   - 必须判 reply 是否为空（最后一条为 NULL）；
 *   - 顶层接口的 sup_sw_if_index == sw_if_index；
 *     子接口的 sup_sw_if_index 指向父接口；
 *   - dump 可能包含很多接口，回调里不要做阻塞操作。
 */
static vapi_error_e subif_lookup_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_sw_interface_details *reply)
{
	struct subif_lookup_ctx *lookup = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		lookup->call.retval = VPP_SDK_ERR;
		lookup->call.done = true;
		return VAPI_OK;
	}

	/*
	 * 只匹配真正的子接口：
	 *   - type 必须是 IF_API_TYPE_SUB，避免把父接口误认为子接口；
	 *   - sw_if_index 不能等于父接口。
	 *
	 * 反例：父接口的 sup_sw_if_index == 自身，sub_id/outer 都为 0，
	 * 在查找 sub_id=0 时会误命中父接口，进而把父接口索引写入影子
	 * 状态，后续 delete_subif 收到 -98（INVALID_SUB_SW_IF_INDEX）。
	 */
	if (reply && reply->type == IF_API_TYPE_SUB &&
	    reply->sw_if_index != lookup->parent &&
	    reply->sup_sw_if_index == lookup->parent &&
	    reply->sub_id == lookup->sub_id &&
	    reply->sub_outer_vlan_id == lookup->outer_vlan_id)
		lookup->found = reply->sw_if_index;

	if (is_last)
		lookup->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_dump + sw_interface_details
 *
 * 功能：
 *   枚举 VPP 接口，按 parent/sub_id/outer_vlan_id 反查一个已存在的
 *   子接口索引。
 *
 * 使用场景：
 *   子接口创建请求的应答丢失，或 VPP/客户端重启后影子状态丢失，
 *   但 VPP 中对象已经存在；此时通过 dump 恢复 sw_if_index。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) 分配无 name_filter 的 dump；
 *   payload.name_filter_valid=false；
 *   vapi_sw_interface_dump(ctx, msg, cb, arg)；
 *   在 blocking 模式下该函数内部会 dispatch 到结束，回调处理
 *   sw_interface_details，最后 control_ping_reply 触发 is_last。
 *
 * 注意事项：
 *   - dump 的最后一条 reply 为 NULL，回调必须判空；
 *   - 顶层接口判断是 sup_sw_if_index == sw_if_index，不是 0；
 *   - 该函数会遍历所有接口，规模大时注意性能；
 *   - 返回 -ENOENT 表示未找到。
 */
int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index)
{
	struct subif_lookup_ctx lookup = {
		.parent = parent_sw_if_index,
		.sub_id = sub_id,
		.outer_vlan_id = outer_vlan_id,
	};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/* 第二个参数是 name_filter 缓冲区大小；0 表示不做名字过滤。 */
	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, subif_lookup_cb,
				    &lookup);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_dump");
		return VPP_SDK_ERR;
	}
	/* nonblocking 模式下 dump 只是把请求发出去；
	 * 用 vpp_sdk_wait（5 秒超时）循环 dispatch，直到 control_ping
	 * 结束 dump。超时/传输错误必须上抛，不能当成“未找到”。 */
	if (!lookup.call.done) {
		int wrv = vpp_sdk_wait(&lookup.call);

		if (wrv < 0)
			return wrv;
	}

	if (lookup.found) {
		if (subif_sw_if_index)
			*subif_sw_if_index = lookup.found;
		return 0;
	}
	return -ENOENT;
}

/* 按索引查询 MTU 的私有上下文。 */
struct mtu_lookup_ctx {
	struct vpp_call_ctx call;
	uint32_t sw_if_index;
	uint32_t mtu;
	bool found;
};

/*
 * VPP binary API：sw_interface_dump 的应答回调（查询单个接口 MTU）
 *
 * 请求：sw_interface_dump { name_filter_valid=false }
 * 应答：sw_interface_details { sw_if_index, mtu[4], ... }，
 *       以 control_ping_reply 结束（reply==NULL, is_last=true）。
 *
 * 注意：mtu[0] 是 L3 MTU；同样要处理最后一条空 reply。
 */
static vapi_error_e mtu_lookup_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_details *reply)
{
	struct mtu_lookup_ctx *lookup = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		lookup->call.retval = VPP_SDK_ERR;
		lookup->call.done = true;
		return VAPI_OK;
	}
	if (reply && reply->sw_if_index == lookup->sw_if_index) {
		lookup->found = true;
		lookup->mtu = reply->mtu[0];
	}
	if (is_last)
		lookup->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_dump（查询接口 L3 MTU）
 *
 * 功能：
 *   枚举 VPP 接口，按 sw_if_index 找到目标接口并返回 mtu[0]。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) ->
 *   payload.name_filter_valid=false ->
 *   vapi_sw_interface_dump(ctx, msg, cb, arg) -> vpp_sdk_wait()。
 *
 * 注意事项：
 *   - 用于验证子接口 MTU 是否继承父接口（P2-3），也便于后续
 *     reconcile 对账；
 *   - 找不到返回 -ENOENT；dump 失败返回 VPP_SDK_ERR。
 */
int vpp_sdk_get_if_mtu(uint32_t sw_if_index, uint32_t *mtu)
{
	struct mtu_lookup_ctx lookup = { .sw_if_index = sw_if_index };
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, mtu_lookup_cb, &lookup);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_dump");
		return VPP_SDK_ERR;
	}
	if (!lookup.call.done) {
		int wrv = vpp_sdk_wait(&lookup.call);

		if (wrv < 0)
			return wrv;
	}

	if (!lookup.found)
		return -ENOENT;
	if (mtu)
		*mtu = lookup.mtu;
	return 0;
}

/*
 * VPP binary API：sw_interface_set_l2_bridge
 *
 * 功能：
 *   把接口加入/移出 bridge domain，或设置 BVI/UU_FWD 等端口角色。
 *
 * 消息方向：client -> VPP request，VPP -> client reply。
 *
 * 请求 payload：
 *   rx_sw_if_index : 要操作的接口索引；
 *   bd_id          : bridge domain ID；
 *   port_type      : 端口类型：
 *                    - L2_API_PORT_TYPE_NORMAL: 普通 L2 成员；
 *                    - L2_API_PORT_TYPE_BVI   : BVI（SVI 用）；
 *                    - L2_API_PORT_TYPE_UU_FWD: 未知单播转发口；
 *   shg            : split-horizon group，0 表示不隔离；
 *   enable         : true 加入，false 移出（移出后接口回到 L3 模式）。
 *
 * 应答：sw_interface_set_l2_bridge_reply { retval }。
 *
 * 使用方法：
 *   本 SDK 在 membership_add()/membership_del() 中调用：
 *     enable=true 加入 BD，enable=false 移出。
 *
 * 注意事项：
 *   - access/native（untagged）必须对 **父接口** 调用，因为 VPP
 *     ethernet-input 快路径保留父接口 sw_if_index；
 *   - trunk tagged 对 tagged 子接口调用；
 *   - BVI 必须用 L2_API_PORT_TYPE_BVI，不能当普通成员；
 *   - 移出时 bd_id 参数会被忽略，但为了日志/兼容仍然传入；
 *   - 目标 BD 必须已存在，否则返回错误。
 */
int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_l2_bridge *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_l2_bridge(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_l2_bridge failed");
		return VPP_SDK_ERR;
	}

	msg->payload.rx_sw_if_index = sw_if_index;
	msg->payload.bd_id = bd_id;
	msg->payload.port_type = L2_API_PORT_TYPE_NORMAL;
	msg->payload.shg = 0;
	msg->payload.enable = enable;

	rv = vapi_sw_interface_set_l2_bridge(vpp_sdk.ctx, msg, l2_bridge_cb,
					     &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_set_l2_bridge");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_pvid
 *
 * 功能：
 *   设置/清除端口的 PVID（Port VLAN ID），实现标准交换机
 *   access / native VLAN 语义：
 *     - 入向：无标签帧归类到 pvid_sw_if_index（通常是该端口的
 *       untagged 子接口或父接口），进入 PVID 对应 VLAN 的 BD；
 *     - 出向：目的接口物理口的 PVID 等于该 BD 对应 VLAN 时，
 *       输出无标签帧。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）；
 *   autoreply，没有 payload 应答，只看 retval。
 *
 * 请求 payload：
 *   sw_if_index      : 物理（父）接口索引；
 *   pvid_sw_if_index : 接收无标签帧的接口索引，~0 表示清除；
 *   pvid_vid         : PVID 值，1..4094；0 表示清除。
 *
 * 应答：
 *   retval : 0 成功；
 *            -2  INVALID_SW_IF_INDEX；
 *            -151 NON_ETHERNET；
 *            -7  INVALID_VALUE（vid 越界）。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_set_pvid(ctx) -> 填 payload
 *   -> vapi_sw_interface_set_pvid(ctx, msg, cb, &call)
 *   -> vpp_sdk_wait(&call)。
 *
 * 注意事项：
 *   - 这是本项目为补齐 VPP 原生缺失的 native VLAN 语义新增的 API，
 *     需要 VPP 26.10-pvid 及以上（用 vapi_is_msg_available 检查）；
 *   - 清除时同时传 pvid_sw_if_index=~0、pvid_vid=0；
 *   - 端口删除时 VPP 会自动清理 PVID，SDK 侧也要同步清零影子。
 */
int vpp_sdk_set_pvid(uint32_t sw_if_index, uint32_t pvid_sw_if_index,
		     uint16_t pvid_vid)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_pvid *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_pvid(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_pvid failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.pvid_sw_if_index = pvid_sw_if_index;
	msg->payload.pvid_vid = pvid_vid;

	rv = vapi_sw_interface_set_pvid(vpp_sdk.ctx, msg,
					set_pvid_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_set_pvid");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_flags
 *
 * 功能：
 *   设置接口的 admin up/down 等标志。
 *
 * 请求 payload：
 *   sw_if_index : 接口索引；
 *   flags       : 位掩码，本 SDK 只设置
 *                 IF_STATUS_API_FLAG_ADMIN_UP(1)。
 *
 * 应答：sw_interface_set_flags_reply { retval }。
 *
 * 使用方法：
 *   create_subif 之后调用，确保子接口处于 up 状态；否则子接口
 *   不参与转发。
 *
 * 注意事项：
 *   - LINK_UP 是只读状态，不能由客户端设置；
 *   - 对父接口设置 ADMIN_UP 可能会影响所有子接口，调用前确认；
 *   - 该 API 不会改变 MTU。
 */
int vpp_sdk_if_set_up(uint32_t sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_flags *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_flags(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_flags failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.flags = IF_STATUS_API_FLAG_ADMIN_UP;

	rv = vapi_sw_interface_set_flags(vpp_sdk.ctx, msg, set_flags_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_set_flags");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：sw_interface_set_mtu
 *
 * 功能：
 *   设置接口的 MTU。
 *
 * 请求 payload：
 *   sw_if_index : 接口索引；
 *   mtu[4]      : 分别对应 L3/IP4/IP6/MPLS MTU。
 *
 * 应答：sw_interface_set_mtu_reply { retval }。
 *
 * 使用方法：
 *   create_subif 创建出的子接口 MTU 可能为 0，必须显式设置为 1500
 *   （或与父接口/网络规划一致的值），否则转发会异常。
 *
 * 注意事项：
 *   - 四个 mtu 元素都要填，避免未初始化值；
 *   - 子接口 MTU 不会自动继承父接口，至少在本测试版本中是 0；
 *   - 修改 MTU 可能影响已建立的会话/分片，生产环境要谨慎。
 */
int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_mtu *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_mtu(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_mtu failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.mtu[0] = mtu;	/* L3 */
	msg->payload.mtu[1] = mtu;	/* IPv4 */
	msg->payload.mtu[2] = mtu;	/* IPv6 */
	msg->payload.mtu[3] = mtu;	/* MPLS */

	rv = vapi_sw_interface_set_mtu(vpp_sdk.ctx, msg, set_mtu_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_set_mtu");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* ------------------------------------------------------------------ */
/* port map                                                           */
/* ------------------------------------------------------------------ */

/* 释放单个端口的影子数组。 */
static void port_free(struct vpp_port *p)
{
	free(p->tagged_subif);
	free(p->tagged_bd);
	memset(p, 0, sizeof(*p));
}

/*
 * 端口映射已整体迁到 vpp_sdk_portmap.c：
 *   - 静态端口清单来自 /etc/frr/port-mapping.json（与 HSL 共用）；
 *   - 可选的 /etc/frr/vpp-port-map.json 只用来指定 VPP 侧名字；
 *   - sw_interface_dump 之后由 vpp_sdk_port_map_bind() 完成配对。
 *
 * 这里保留一个薄包装，保持原有调用点不变。
 */
static const char *vpp_sdk_port_map_linux(const char *vpp_name)
{
	return vpp_sdk_port_map_linux_by_vpp_name(vpp_name);
}

/*
 * 把一个 VPP 顶层接口加入端口映射。
 *
 * 命名规则：
 *   - af_packet host-interface 在 VPP 中叫 "host-<linux-ifname>"，
 *     例如 Linux "to-h1" -> VPP "host-to-h1"；
 *   - 其它接口（GigabitEthernet 等）VPP 名与 Linux 名一致。
 *
 * 注意：
 *   - local0 是 VPP 本地接口，不参与交换，直接跳过；
 *   - 每个端口分配两个按 VLAN 索引的数组，记录 tagged 子接口和 BD；
 *   - 同时保存父接口 MTU/状态，供子接口 MTU 继承和 down 告警；
 *   - 如果同名端口已存在，更新 sw_if_index/MTU/状态（VPP 重启后可能变化）。
 */
static struct vpp_port *port_add(const char *vpp_name, uint32_t sw_if_index,
				 uint32_t mtu, uint32_t flags)
{
	struct vpp_port *p;
	/* 优先使用显式映射；没有映射再回退 "host-" 前缀规则。 */
	const char *name = vpp_sdk_port_map_linux(vpp_name);

	if (vpp_sdk.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	if (!strcmp(vpp_name, "local0"))
		return NULL;

	if (name) {
		vpp_sdk_dbg("port map: %s -> %s", vpp_name, name);
	} else {
		name = vpp_name;
		/* af_packet host 接口在 VPP 中叫 "host-<linux>"。 */
		if (!strncmp(vpp_name, "host-", 5))
			name = vpp_name + 5;
	}

	for (int i = 0; i < vpp_sdk.nports; i++) {
		p = &vpp_sdk.ports[i];
		if (!strcmp(p->vpp_name, vpp_name) ||
		    !strcmp(p->name, name)) {
			p->sw_if_index = sw_if_index;
			p->parent_mtu = mtu;
			p->parent_flags = flags;
			return p;
		}
	}

	p = &vpp_sdk.ports[vpp_sdk.nports++];
	memset(p, 0, sizeof(*p));
	snprintf(p->vpp_name, sizeof(p->vpp_name), "%.63s", vpp_name);
	snprintf(p->name, sizeof(p->name), "%.15s", name);
	p->sw_if_index = sw_if_index;
	p->parent_mtu = mtu;
	p->parent_flags = flags;
	/*
	 * 端口已纳入 vpp_sdk.ports；如果它来自静态映射，把 Linux 名
	 * 同步回映射表，避免两套名字（p1 / host-p1）不一致。
	 */
	{
		struct vpp_sdk_portmap_entry *e = vpp_sdk_port_map_find(name);

		if (e && e->sw_if_index != sw_if_index) {
			e->sw_if_index = sw_if_index;
			if (!e->vpp_name)
				e->vpp_name = strdup(vpp_name);
			e->bound = true;
		}
	}

	/* 按 VLAN 最大值分配，简化按 vid 的直接索引；4095 个元素/端口。 */
	p->tagged_subif = calloc(VPP_SDK_VLAN_MAX + 1,
				 sizeof(*p->tagged_subif));
	p->tagged_bd = calloc(VPP_SDK_VLAN_MAX + 1, sizeof(*p->tagged_bd));
	if (!p->tagged_subif || !p->tagged_bd) {
		port_free(p);
		vpp_sdk.nports--;
		return NULL;
	}
	return p;
}

/* sw_interface_dump 的私有上下文。 */
struct dump_ctx {
	struct vpp_call_ctx call;
	int count;	/* 本次 dump 收集到的顶层接口数 */
};

/*
 * VPP binary API：sw_interface_dump 的应答回调（建立端口映射）
 *
 * 功能：
 *   处理 sw_interface_details，把顶层接口加入端口映射。
 *
 * 关键字段（vapi_payload_sw_interface_details）：
 *   sw_if_index       : 接口索引；
 *   sup_sw_if_index   : 父接口索引；顶层接口满足
 *                       sup_sw_if_index == sw_if_index；
 *                       ！不能再用 ==0 判断顶层（本项目踩过坑）；
 *   interface_name[64]: 接口名（不一定 NUL 结尾，需要复制后补 0）；
 *   sub_id / sub_outer_vlan_id 等：子接口信息。
 *
 * 注意事项：
 *   - 最后一条 control_ping_reply 以 reply==NULL, is_last==true 回调，
 *     必须判空；
 *   - 只处理顶层接口，子接口由 create_subif 的返回值/反查维护；
 *   - 名字按 64 字节复制并强制 NUL 结尾。
 */
static vapi_error_e sw_if_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_details *reply)
{
	struct dump_ctx *dump = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		dump->call.retval = VPP_SDK_ERR;
		dump->call.done = true;
		return VAPI_OK;
	}

	/* 顶层接口：sup_sw_if_index == sw_if_index；子接口指向父接口。 */
	if (reply && reply->sw_if_index &&
	    reply->sup_sw_if_index == reply->sw_if_index) {
		char name[65];

		memcpy(name, reply->interface_name, 64);
		name[64] = '\0';
		/* mtu[0] 是 L3 MTU，flags 含 ADMIN_UP/LINK_UP 状态。 */
		if (port_add(name, reply->sw_if_index, reply->mtu[0],
			     reply->flags)) {
			dump->count++;
			/*
			 * af_packet / linux-cp 动态创建的接口（host-*、
			 * tun*、tap*）不来自静态 port-mapping.json，
			 * 记录一次“需要重新 dump”，让下一次事件回调
			 * 把它们纳入端口映射（见 vpp_sdk_init_once）。
			 */
			if (!strncmp(name, "host-", 5) ||
			    !strncmp(name, "tun", 3) ||
			    !strncmp(name, "tap", 3))
				vpp_sdk.need_reload_ports = true;
		}
	}

	if (is_last)
		dump->call.done = true;
	return VAPI_OK;
}

/*
 * VPP binary API：sw_interface_dump（建立端口映射）
 *
 * 功能：
 *   枚举所有顶层接口，建立 Linux 名/VPP 名到 sw_if_index 的映射。
 *
 * 使用方法：
 *   vapi_alloc_sw_interface_dump(ctx, 0) 分配无过滤 dump；
 *   设置 name_filter_valid=false；
 *   vapi_sw_interface_dump(ctx, msg, cb, arg)；
 *   blocking 模式下函数内部会 dispatch，直到 control_ping_reply。
 *
 * 注意事项：
 *   - 每次 reload 都会清空旧映射；如果调用时已有配置，影子状态会丢失，
 *     所以当前只在 init 阶段调用；
 *   - VPP 重启后 sw_if_index 可能变化，必须重新 dump；
 *   - 子接口不在映射中，按需通过 lookup_subif 反查。
 */
static int vpp_sdk_reload_ports_locked(void)
{
	struct dump_ctx dump = {0};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	/* 每次 reload 前确保映射文件已读取（只读一次）。 */
	vpp_sdk_port_map_load();

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, sw_if_dump_cb, &dump);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "sw_interface_dump");
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&dump.call);
	if (rv != 0)
		return rv;

	/*
	 * dump 只说明“VPP 里有什么”；静态端口清单（port-mapping.json）
	 * 才说明“应该有哪些”。这里把两者配对，把 VPP 名/sw_if_index
	 * 写回映射表，未就绪的条目保持 sw_if_index=0 并告警。
	 */
	(void)vpp_sdk_port_map_bind();
	vpp_sdk.need_reload_ports = false;
	return 0;
}

/* 公共入口：加锁后重新 dump 端口。 */
int vpp_sdk_reload_ports(void)
{
	int rv;

	vpp_sdk_lock();
	rv = vpp_sdk_reload_ports_locked();
	vpp_sdk_unlock();
	return rv;
}

/* 按 sw_if_index 在 dump 表中反查端口（不加锁，调用方持锁）。 */
struct vpp_port *vpp_sdk_port_find_by_index_locked(uint32_t sw_if_index)
{
	for (int i = 0; i < vpp_sdk.nports; i++)
		if (vpp_sdk.ports[i].sw_if_index == sw_if_index)
			return &vpp_sdk.ports[i];
	return NULL;
}

/*
 * 按 Linux 名或 VPP 名查找端口；找不到返回 NULL。
 *
 * 查找顺序：
 *   1) 若 ifname 是静态映射里的 Linux 名（port-mapping.json），
 *      先用绑定得到的 sw_if_index 反查 dump 表，避免 VPP 侧改名
 *      导致名字对不上；
 *   2) 再按 dump 表里的 Linux 名/VPP 名精确匹配。
 */
static struct vpp_port *vpp_sdk_find_port_locked(const char *ifname)
{
	uint32_t idx = vpp_sdk_port_map_sw_if_index(ifname);
	struct vpp_port *p;

	if (idx) {
		p = vpp_sdk_port_find_by_index_locked(idx);
		if (p)
			return p;
	}
	for (int i = 0; i < vpp_sdk.nports; i++) {
		p = &vpp_sdk.ports[i];
		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

/*
 * 公共入口：按 sw_if_index 反查 Linux 侧接口名。
 *
 * 说明：端口表由 sw_interface_dump 建立，name 是 zebra 使用的名字
 * （af_packet 接口去掉 "host-" 前缀后的名字）。laguard 告警事件只带
 * sw_if_index，HSL 需要 ifname 才能把告警归属到 zone。
 */
int vpp_sdk_if_name_by_index(uint32_t sw_if_index, char *buf, size_t len)
{
	int rv = -ENODEV;

	if (!buf || len == 0)
		return -EINVAL;
	vpp_sdk_lock();
	for (int i = 0; i < vpp_sdk.nports; i++) {
		if (vpp_sdk.ports[i].sw_if_index == sw_if_index) {
			snprintf(buf, len, "%s", vpp_sdk.ports[i].name);
			rv = 0;
			break;
		}
	}
	vpp_sdk_unlock();
	return rv;
}

/*
 * 公共入口：接口是否已映射到 VPP。
 *
 * 判定顺序：
 *   1) 端口映射表（port-mapping.json）里绑定成功；
 *   2) 或 dump 表里已有同名端口（dump-only 模式）。
 */
bool vpp_sdk_port_mapped(const char *ifname)
{
	bool ok;

	if (!ifname || !ifname[0])
		return false;
	vpp_sdk_lock();
	ok = vpp_sdk_port_map_sw_if_index(ifname) != 0 ||
	     vpp_sdk_find_port_locked(ifname) != NULL;
	vpp_sdk_unlock();
	return ok;
}

/*
 * 公共入口：强制重新 dump 端口映射。
 *
 * 使用场景：VPP 新增 af_packet / linux-cp tap / bond 接口后，
 * 上层无法感知 VPP 的接口变化，需要显式触发重建。
 * 注意：重建会清空 vpp_sdk.ports 上的影子成员关系（BD 归属），
 * 期望配置（vpp_sdk_desired）不受影响，之后的 apply/reconcile 会重建。
 */
int vpp_sdk_ports_resync(void)
{
	int rv;

	vpp_sdk_lock();
	if (!vpp_sdk.ready) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_reload_ports_locked();
	vpp_sdk_unlock();
	return rv;
}

/* 静态声明，避免使用处与定义顺序耦合。 */
static int vpp_sdk_reload_ports_locked(void);

/* 公共入口：加锁查找端口。 */
struct vpp_port *vpp_sdk_find_port(const char *ifname)
{
	struct vpp_port *p;

	vpp_sdk_lock();
	p = vpp_sdk_find_port_locked(ifname);
	vpp_sdk_unlock();
	return p;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */
/* ------------------------------------------------------------------ */

/*
 * 初始化 SDK 并连接 VPP。
 *
 * 关键 VPP binary API：
 *
 * 1) vapi_ctx_alloc(vapi_ctx_t *ctx)
 *    功能：分配客户端上下文（不是 VPP 的 vlib_main_t）。
 *    使用：必须先分配，再 connect；失败返回非 VAPI_OK。
 *    注意：ctx 需要 vapi_ctx_free() 释放。
 *
 * 2) vapi_connect_ex(ctx, name, path, max_outstanding_requests,
 *                    response_queue_size, mode, handle_keepalives,
 *                    use_uds)
 *    功能：通过 AF_UNIX socket 连接 VPP API handler，协商消息 ID/CRC，
 *          分配 client_index，并建立客户端请求表。
 *    参数：
 *      name                  : 客户端名，VPP 侧可见；
 *      path                  : /run/vpp/api.sock 或 vpp-api.sock；
 *      max_outstanding_requests : 未完成请求上限（本实现 64）；
 *      response_queue_size   : 应答队列大小（本实现 64）；
 *      mode                  : VAPI_MODE_NONBLOCKING（配合超时等待）；
 *      handle_keepalives     : true 自动回 memclnt_keepalive，避免被 VPP
 *                              踢掉；
 *      use_uds               : true 表示 socket-only：消息也走 socket，
 *                              不映射共享内存。
 *    注意：
 *      - 26.10 的 vapi_connect 第三参是 chroot_prefix，27.02 安装头
 *        第三参是 socket_path；vapi_connect_ex 是两版本都支持的写法；
 *      - use_uds=true 时 vapi_wait() 返回 VAPI_ENOTSUP，必须改用
 *        vapi_dispatch_one_timedwait()（本次 P0 已改）；
 *      - 不要在 connect 失败后继续使用 ctx；
 *      - 版本不匹配时 connect 可能成功，但后续消息会缺失，需要
 *        vapi_is_msg_available 检查。
 *
 * 3) vapi_is_msg_available(ctx, vapi_msg_id_t)
 *    功能：检查 VPP 是否认识某个消息（按消息名+CRC 注册）。
 *    使用：connect 后检查本模块依赖的 8 个消息：BD add/del、BD dump、
 *          create/delete_subif、set_l2_bridge、set_flags、set_mtu、
 *          sw_interface_dump。
 *    注意：这比只看 VPP 版本号更可靠，能发现插件/版本导致的缺消息。
 *
 * 4) vapi_disconnect() / vapi_ctx_free()
 *    功能：断开连接、释放上下文。
 *    注意：只释放客户端资源，不删除 VPP 中已创建的对象。
 */
static int vpp_sdk_init_locked(const char *api_socket)
{
	/*
	 * VPP 的 API socket 路径随启动配置变化：
	 *   - 默认 /run/vpp/api.sock；
	 *   - api-segment { prefix vpp } 在新版本会生成
	 *     /run/vpp/vpp-api.sock（本测试镜像即如此）。
	 * 这里按常见路径依次探测，避免写死。
	 */
	static const char *const candidates[] = {
		"/run/vpp/api.sock",
		"/run/vpp/vpp-api.sock",
		"/var/run/vpp/api.sock",
		"/var/run/vpp/vpp-api.sock",
	};
	const char *path = NULL;
	const char *env;
	char saved_socket[128] = "";
	vapi_error_e rv;

	if (vpp_sdk.ready)
		return 0;

	/* 保存上一次连接路径，供断线重连使用（memset 会清掉 vpp_sdk）。 */
	if (vpp_sdk.socket[0])
		snprintf(saved_socket, sizeof(saved_socket), "%s",
			 vpp_sdk.socket);

	/*
	 * 断线重连：旧 ctx 可能还持有已失效的 socket/请求表，
	 * 先释放再重新分配。
	 */
	if (vpp_sdk.ctx) {
		(void)vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
	}

	/*
	 * VPP 断线后，vapi 写 socket 可能触发 SIGPIPE。默认动作会
	 * 直接杀死 zebra，因此客户端必须忽略 SIGPIPE，让 send 返回
	 * EPIPE，由重连逻辑处理。
	 *
	 * 注意：这是进程级设置；FRR 本身通常也已忽略 SIGPIPE。
	 */
	static bool sigpipe_ignored;

	if (!sigpipe_ignored) {
		signal(SIGPIPE, SIG_IGN);
		sigpipe_ignored = true;
	}

	/* 初始化日志级别；后续日志按 VPP_SDK_LOG_LEVEL 过滤。 */
	vpp_sdk_log_init();
	/* 新一轮初始化清空上一轮错误文本（线程局部）。 */
	vpp_sdk_tls_error[0] = '\0';

	/* 显式禁用：只有真值（1/true/yes/on）才禁用；
	 * 设置为 0/false 时按正常流程连接。 */
	if (vpp_sdk_env_truthy("VPP_SDK_DISABLE"))
		return VPP_SDK_ERR;

	env = getenv("VPP_SDK_API_SOCKET");
	if (api_socket)
		path = api_socket;
	else if (env)
		path = env;
	else if (saved_socket[0] && access(saved_socket, F_OK) == 0)
		path = saved_socket;
	else {
		for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]);
		     i++) {
			if (access(candidates[i], F_OK) == 0) {
				path = candidates[i];
				break;
			}
		}
		/* 没有 VPP 的环境（普通 FRR 回归）静默失败，由调用方回退。 */
		if (!path)
			return VPP_SDK_ERR;
	}

	memset(&vpp_sdk, 0, sizeof(vpp_sdk));
	snprintf(vpp_sdk.socket, sizeof(vpp_sdk.socket), "%s", path);

	/* 功能：vapi_ctx_alloc 分配客户端上下文。
	 * 注意：它不是 vlib_main_t；需要 vapi_ctx_free() 释放。 */
	if (vapi_ctx_alloc(&vpp_sdk.ctx) != VAPI_OK) {
		vpp_sdk_set_error("vapi_ctx_alloc failed");
		return VPP_SDK_ERR;
	}

	/* 功能：vapi_connect_ex 通过 AF_UNIX socket 建链、协商消息
	 * ID/CRC、分配 client_index，并建立客户端请求表。
	 *
	 * 为什么不用 vapi_connect：
	 *   - 26.10 的 vapi_connect 第三参是 chroot_prefix，内部固定
	 *     use_uds=false；
	 *   - 27.02 安装头的 vapi_connect 第三参是 socket_path；
	 *   - vapi_connect_ex(..., use_uds/use_socket_only=true) 在两个版本
	 *     都表示“用 UDS 连接”，是本次 P0 的版本兼容做法。
	 *
	 * 注意：
	 *   - 使用 VAPI_MODE_NONBLOCKING，配合 vapi_dispatch_one_timedwait
	 *     实现 5 秒超时；
	 *   - handle_keepalives=true，否则空闲客户端可能被 VPP 断开。 */
	rv = vapi_connect_ex(vpp_sdk.ctx, "zebra-vpp-sdk", path, 64, 64,
			     VAPI_MODE_NONBLOCKING, true, true);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("connect %s failed: %d", path, (int)rv);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	/*
	 * 能力检查：确保 VPP 端存在本模块依赖的消息。
	 * 功能：vapi_is_msg_available 按消息名+CRC 检查 VPP 是否认识该消息。
	 * 注意：必须在 connect 之后、使用消息之前调用；版本不匹配时
	 * 这里会失败，避免后续发消息才报错。
	 */
	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_bridge_domain_add_del_v2) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_bridge_domain_dump) ||
	    !vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_create_subif) ||
	    !vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_delete_subif) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_set_l2_bridge) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_set_flags) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_set_mtu) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_dump)) {
		vpp_sdk_set_error("VPP API messages missing (version mismatch?)");
		/* 能力检查失败：断开连接并释放上下文。 */
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	/*
	 * 可选能力：PVID（sw_interface_set_pvid）。
	 * 这是本项目为补齐 native VLAN 语义新增的 API，旧版 VPP 没有。
	 * 缺失时不阻断初始化，只是 native VLAN 场景不可用；
	 * vpp_sdk_set_pvid() 会返回 VPP_SDK_ERR 并给出明确错误。
	 */
	vpp_sdk.has_pvid =
		vapi_is_msg_available(vpp_sdk.ctx,
				      vapi_msg_id_sw_interface_set_pvid);
	if (!vpp_sdk.has_pvid)
		vpp_sdk_log("VPP lacks sw_interface_set_pvid; "
			    "native-vlan (PVID) support disabled");

	/*
	 * 可选能力：laguard 插件（经典攻击防护）。
	 *
	 * 功能：逐条 vapi_is_msg_available 探测 14 条请求 + 1 个事件；
	 * 注意：插件缺失是常见部署形态，不能阻断初始化；缺失时
	 *       vpp_sdk_laguard_* 一律返回 -ENOSYS，VLAN 功能不受影响。
	 */
	vpp_sdk_laguard_caps_probe(vpp_sdk.ctx);

	/* 可选能力：ddosguard（抗 DoS/DDoS）。插件缺失不阻断 VLAN。 */
	vpp_sdk_ddosguard_caps_probe(vpp_sdk.ctx);

	/* 可选能力：punt_policy（CPU 协议栈保护）。插件缺失不阻断其它模块。 */
	vpp_sdk_punt_policy_caps_probe(vpp_sdk.ctx);

	/* 可选能力：bond（linkagg）与 lacp 插件。缺失不阻断初始化。 */
	vpp_sdk_bond_probe_locked();

	/* 建立端口映射；失败则清理连接。
	 * 注意：vapi_disconnect/vapi_ctx_free 只释放客户端资源。 */
	if (vpp_sdk_reload_ports() != 0) {
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	vpp_sdk.ready = true;

	/*
	 * 插件可用时，init 即下发 SDK 默认策略（global 500pps/1000突发 +
	 * per-reason 初始值），协议风暴场景保护协议软件本身；失败不阻断
	 * init（仅记录，稍后上层可再 global_set/reason_set/reconcile）。
	 * 注意：必须在 ready=true 之后调用（否则 vpp_sdk_is_ready() 为假，
	 * 薄封装直接返回 VPP_SDK_ERR；此次 live 测试曾因此失败）。
	 */
	if (vpp_sdk_punt_policy_caps.all_ok) {
		int prc = vpp_sdk_punt_policy_init_apply();

		if (prc != 0)
			vpp_sdk_log("punt_policy init apply failed: %d", prc);
	}

	vpp_sdk_log("connected to VPP at %s, %d top-level interface(s)",
		    path, vpp_sdk.nports);
	vpp_sdk_dump();
	return 0;
}

/* 公共入口：加锁后执行实际连接逻辑。 */
int vpp_sdk_init(const char *api_socket)
{
	int rv;

	vpp_sdk_lock();
	rv = vpp_sdk_init_locked(api_socket);
	vpp_sdk_unlock();
	return rv;
}

/*
 * 懒初始化：失败后按指数退避重试，避免每个接口事件都尝试连接。
 *
 * 使用场景：zebra 比 VPP 先启动，或 VPP 正在重启；等 VPP API socket
 * 出现后，下一次配置事件会自动连上。
 */
/* 失败后指数退避：1/2/4/8/16/30 秒。 */
static void vpp_sdk_schedule_retry(void)
{
	vpp_sdk_next_try = time(NULL) + (time_t)vpp_sdk_backoff;
	if (vpp_sdk_backoff < 16)
		vpp_sdk_backoff *= 2;
	else
		vpp_sdk_backoff = 30;
}

/* 成功后重置退避。 */
static void vpp_sdk_reset_retry(void)
{
	vpp_sdk_next_try = 0;
	vpp_sdk_backoff = 1;
}

static int vpp_sdk_init_once_locked(void)
{
	time_t now;
	int rv;

	/*
	 * 已连接但端口集合变化（af_packet / linux-cp tap 新增）：
	 * 先重新 dump 再对账，保证 HSL 后续能查到新接口的 sw_if_index。
	 */
	if (vpp_sdk.ready && vpp_sdk.need_reload_ports &&
	    !vpp_sdk.need_reconcile) {
		if (vpp_sdk_reload_ports_locked() != 0)
			vpp_sdk_set_error("reload ports failed: %s",
					  vpp_sdk_last_error());
	}

	if (vpp_sdk.ready && !vpp_sdk.need_reconcile)
		return 0;

	now = time(NULL);
	if (now < vpp_sdk_next_try)
		return VPP_SDK_ERR;

	/* 已连接但需要对账：重连后/上次对账失败。 */
	if (vpp_sdk.ready) {
		rv = vpp_sdk_reconcile();
		if (rv == 0) {
			vpp_sdk.need_reconcile = false;
			vpp_sdk_reset_retry();
			return 0;
		}
		vpp_sdk_set_error("reconcile failed: %d", rv);
		vpp_sdk.need_reconcile = true;
		vpp_sdk_schedule_retry();
		return VPP_SDK_ERR;
	}

	/* 未连接：重新 connect + reload ports。 */
	rv = vpp_sdk_init(NULL);
	if (rv != 0) {
		vpp_sdk_schedule_retry();
		return VPP_SDK_ERR;
	}

	/*
	 * VPP 重启后所有 sw_if_index 都会重新分配：if 模块（port/subif/svi）
	 * 的影子表里缓存的是旧索引，必须清空，后续按名字重新解析。
	 */
	vpp_sdk_if_shadow_reset();

	/*
	 * 重连成功：如果存在期望配置，立即按期望重建 BD/子接口/成员。
	 * 失败时保留 need_reconcile，下次 init_once 继续重试。
	 */
	if (vpp_sdk_desired_has_state()
#ifdef VPP_SDK_ENABLE_SCANGUARD
	    || vpp_sdk_scanguard_has_state()
#endif
	    || vpp_sdk_srcpolicy_has_state()) {
		rv = vpp_sdk_reconcile();
		if (rv != 0) {
			vpp_sdk_set_error("reconcile after reconnect failed: %d",
					  rv);
			vpp_sdk.need_reconcile = true;
			vpp_sdk_schedule_retry();
			return VPP_SDK_ERR;
		}
	}

	vpp_sdk.need_reconnect = false;
	vpp_sdk.need_reconcile = false;
	vpp_sdk_reset_retry();
	return 0;
}

/* 公共入口：加锁后执行懒初始化/重连。 */
int vpp_sdk_init_once(void)
{
	int rv;

	vpp_sdk_lock();
	rv = vpp_sdk_init_once_locked();
	vpp_sdk_unlock();
	return rv;
}

/*
 * 释放 vapi 上下文和端口影子状态。
 *
 * 注意：不删除 VPP 中已经创建的 BD/子接口；这些对象由 VPP 生命周期
 * 管理，SDK 退出不应破坏数据面。
 */
static void vpp_sdk_fini_locked(void)
{
	if (!vpp_sdk.ctx)
		return;

	/*
	 * VPP binary API：vapi_disconnect() / vapi_ctx_free()
	 *
	 * 功能：
	 *   断开与 VPP API handler 的 socket 连接，释放客户端上下文、
	 *   请求表和消息缓冲区。
	 *
	 * 消息方向：
	 *   本地客户端清理，不向 VPP 发送业务消息。
	 *
	 * 使用方法：
	 *   进程退出或需要重连时调用；先 disconnect 再 ctx_free。
	 *
	 * 注意事项：
	 *   - 只释放客户端资源，不会删除 VPP 中已创建的 BD/子接口；
	 *   - 调用后 vpp_sdk.ctx 立即置 NULL，不能再发送请求。
	 */
	if (vpp_sdk.ready)
		vapi_disconnect(vpp_sdk.ctx);
	vapi_ctx_free(vpp_sdk.ctx);
	vpp_sdk.ctx = NULL;
	vpp_sdk.ready = false;
	vpp_sdk.need_reconnect = false;
	vpp_sdk.need_reconcile = false;
	vpp_sdk_next_try = 0;
	vpp_sdk_backoff = 1;
	vpp_sdk_tls_error[0] = '\0';

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;

	/* 清理 laguard 连接级状态（caps/订阅），保留影子配置。 */
	vpp_sdk_laguard_fini();
	/* 清理 ddosguard 连接级状态（caps/订阅），保留影子配置。 */
	vpp_sdk_ddosguard_fini();
	/* 清理 punt_policy 连接级状态（caps/订阅），保留影子配置。 */
	vpp_sdk_punt_policy_fini();
	/* bond 影子表的 sw_if_index 连接失效后不再有效，清空。 */
	vpp_bond_shadow_reset();

	/* 显式 fini 表示进程退出：清空期望配置，避免下次 init 误 reconcile。 */
	vpp_sdk_desired_clear();

	/*
	 * 允许下一次 init 重新读取端口映射文件。
	 *
	 * 注意：这里不释放 vpp_sdk_portmap 的堆内存（vpp_name 是 strdup），
	 * 避免进程退出时顺序不确定导致析构器访问已释放的全局表；
	 * 下一次 vpp_sdk_port_map_load() 会先 reset 再重新分配。
	 */
	vpp_sdk_port_map_reset();
}

/* 公共入口：加锁后释放连接与影子状态。 */
/*
 * packet 模块的收包线程必须在断开 VPP 之前停掉：
 * 它独立于 vpp_sdk_lock，不能放在 fini_locked 里（那里已持锁）。
 */
void vpp_sdk_packet_shutdown(void);

void vpp_sdk_fini(void)
{
	/* 先停收包线程（不持锁），再走常规清理。 */
	vpp_sdk_packet_shutdown();

	vpp_sdk_lock();
	vpp_sdk_fini_locked();
	vpp_sdk_unlock();
}

/* ------------------------------------------------------------------ */
/* debug                                                              */
/* ------------------------------------------------------------------ */

/* 打印端口影子状态：端口名、sw_if_index、untagged/tagged 成员。 */
void vpp_sdk_dump(void)
{
	/* 先打印静态映射（port-mapping.json）与 VPP 接口的绑定关系。 */
	vpp_sdk_port_map_dump();
	vpp_sdk_log("ports: %d", vpp_sdk.nports);
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];
		int ntagged = 0;

		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				ntagged++;

		vpp_sdk_log("  %s -> %s sw_if_index=%u "
			    "untagged_bd=%u tagged_members=%d",
			    p->name, p->vpp_name, p->sw_if_index,
			    p->untagged_bd, ntagged);
		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				vpp_sdk_log("    tagged vid=%u subif=%u bd=%u",
					    v, p->tagged_subif[v],
					    p->tagged_bd[v]);
	}
}

/* ------------------------------------------------------------------ */
/* laguard：vapi 回调与上下文                                          */
/* ------------------------------------------------------------------ */

/* attack_enable_disable / set_action / interface_set / set_global /
 * enable_all / set_action_all / group_flush / want_alert 共用：
 * 只需 retval。 */
#define LAG_SDK_RETVAL_CB(fn, payload_t)                                     \
	static vapi_error_e fn(struct vapi_ctx_s *ctx, void *arg,             \
			       vapi_error_e rv, bool is_last,                 \
			       payload_t *reply)                              \
	{                                                                     \
		struct vpp_call_ctx *call = arg;                              \
		(void)ctx;                                                    \
		(void)is_last;                                                \
		call->retval =                                                \
			(rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR; \
		call->done = true;                                            \
		return VAPI_OK;                                               \
	}

LAG_SDK_RETVAL_CB(laguard_enable_disable_cb,
		  vapi_payload_laguard_attack_enable_disable_reply)
LAG_SDK_RETVAL_CB(laguard_set_action_cb,
		  vapi_payload_laguard_attack_set_action_reply)
LAG_SDK_RETVAL_CB(laguard_interface_set_cb,
		  vapi_payload_laguard_interface_set_reply)
LAG_SDK_RETVAL_CB(laguard_enable_all_cb,
		  vapi_payload_laguard_attack_enable_all_reply)
LAG_SDK_RETVAL_CB(laguard_set_action_all_cb,
		  vapi_payload_laguard_attack_set_action_all_reply)
LAG_SDK_RETVAL_CB(laguard_set_global_cb,
		  vapi_payload_laguard_set_global_reply)
LAG_SDK_RETVAL_CB(laguard_group_flush_cb,
		  vapi_payload_laguard_group_flush_reply)
LAG_SDK_RETVAL_CB(laguard_want_alert_cb,
		  vapi_payload_laguard_want_alert_reply)

/*
 * laguard_attack_get 应答回调。
 *
 * 参数：
 *   ctx     : vapi 上下文（未使用）；
 *   arg     : struct lag_sdk_get_ctx *；
 *   rv      : 传输结果；
 *   is_last : autoreply 恒 true；
 *   reply   : 应答 payload（字段已是主机序）。
 *
 * 注意：rv != VAPI_OK 或 reply->retval != 0 时不写 out。
 */
static vapi_error_e laguard_attack_get_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_laguard_attack_get_reply *reply)
{
	struct lag_sdk_get_ctx *c = arg;

	(void)ctx;
	(void)is_last;
	c->call.retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	if (rv == VAPI_OK && reply && reply->retval == 0 && c->out) {
		c->out->attack = reply->attack;
		c->out->enabled = reply->enabled;
		c->out->actions = reply->actions;
	}
	c->call.done = true;
	return VAPI_OK;
}

/*
 * laguard_attack_dump 的 details 回调。
 *
 * 参数：
 *   reply : 单条 details；最后一条 control_ping 会以 NULL 回调；
 *   arg   : struct lag_sdk_dump_ctx *。
 *
 * 注意（C4）：attack >= 27 时忽略并记日志，不按索引写用户数组。
 */
static vapi_error_e laguard_attack_dump_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_laguard_attack_details *reply)
{
	struct lag_sdk_dump_ctx *c = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (reply) {
		if (reply->attack >= VPP_SDK_LAGUARD_ATTACK_MAX) {
			vpp_sdk_warn("laguard: unexpected attack id %u in dump",
				     reply->attack);
			return VAPI_OK;
		}
		c->rules[reply->attack].attack = reply->attack;
		c->rules[reply->attack].enabled = reply->enabled;
		c->rules[reply->attack].actions = reply->actions;
		c->n++;
	} else if (is_last) {
		/* control_ping 结束：置 done */
		c->call.retval = 0;
		c->call.done = true;
	}
	return VAPI_OK;
}

/* laguard_stats_dump 的 details 回调。 */
static vapi_error_e laguard_stats_dump_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_laguard_stats_details *reply)
{
	struct lag_sdk_stats_ctx *c = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (reply) {
		struct vpp_sdk_laguard_stat *s = &c->stats[c->n];

		s->sw_if_index = reply->sw_if_index;
		s->attack = reply->attack;
		s->enabled = reply->enabled;
		s->actions = reply->actions;
		s->packets = reply->packets;
		c->n++;
	} else if (is_last) {
		c->call.retval = 0;
		c->call.done = true;
	}
	return VAPI_OK;
}

/* laguard_group_stats_dump 的回调（只有一条）。 */
static vapi_error_e laguard_group_stats_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_laguard_group_stats_details *reply)
{
	struct lag_sdk_gstats_ctx *c = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		c->call.retval = VPP_SDK_ERR;
		c->call.done = true;
		return VAPI_OK;
	}
	if (reply) {
		c->out->groups_active = reply->groups_active;
		c->out->groups_blocked = reply->groups_blocked;
		c->out->groups_tombstone = reply->groups_tombstone;
		c->out->groups_evicted = reply->groups_evicted;
		c->out->total_fragments = reply->total_fragments;
		c->out->max_groups = reply->max_groups;
		c->out->max_frag_per_group = reply->max_frag_per_group;
	} else if (is_last) {
		c->call.retval = 0;
		c->call.done = true;
	}
	return VAPI_OK;
}

/* laguard_get_global 的回调（只有一条）。 */
static vapi_error_e laguard_get_global_cb(
	struct vapi_ctx_s *ctx, void *arg, vapi_error_e rv, bool is_last,
	vapi_payload_laguard_get_global_reply *reply)
{
	struct lag_sdk_global_ctx *c = arg;
	uint32_t i;

	(void)ctx;
	(void)is_last;
	c->call.retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	if (rv == VAPI_OK && reply && reply->retval == 0) {
		struct vpp_sdk_laguard_global *g = c->out;

		g->group_timeout_ms = reply->group_timeout_ms;
		g->tombstone_ttl_ms = reply->tombstone_ttl_ms;
		g->expire_interval_ms = reply->expire_interval_ms;
		g->max_groups = reply->max_groups;
		g->max_frag_per_group = reply->max_frag_per_group;
		g->mtu_limit = reply->mtu_limit;
		g->n_fraggle_ports = reply->n_fraggle_ports;
		for (i = 0; i < VPP_SDK_LAGUARD_MAX_FRAGGLE_PORTS; i++)
			g->fraggle_ports[i] = reply->fraggle_ports[i];
		g->icmp_amp_window_ms = reply->icmp_amp_window_ms;
		g->icmp_amp_limit = reply->icmp_amp_limit;
		g->log_level = reply->log_level;
		for (i = 0; i < 4; i++)
			g->punt_reason[i] = reply->punt_reason[i];
	}
	c->call.done = true;
	return VAPI_OK;
}


/* ------------------------------------------------------------------ */
/* laguard：vapi 薄封装                                                */
/*                                                                     */
/* 本段只做四件事：装配消息、发送、等待应答、把 retval 原样返回。      */
/* 业务语义（影子状态、幂等、reconcile、动作合法性）都在             */
/* vpp_sdk_laguard.c 中实现，不在这里。                                */
/*                                                                     */
/* 设计依据：02-接口设计-v4.3.md §2.5。                                */
/* 统一约定：                                                          */
/*   - 每个调用点前都有中文块注释（功能/方向/字段/用法/注意）；       */
/*   - rv == VAPI_OK 只代表传输成功，业务结果看 reply->retval；        */
/*   - 未连接或被禁用时返回 VPP_SDK_ERR，不发送消息。                  */
/* ------------------------------------------------------------------ */

/*
 * VPP binary API：laguard_attack_enable_disable
 *
 * 功能：
 *   使能/去使能某接口上的某个攻击检测（只改 enabled，不改 actions）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   sw_if_index : 目标接口索引；
 *   attack      : 攻击枚举（见 vpp_sdk_laguard_attack_t）；
 *   enable      : 1 使能 / 0 去使能。
 *
 * 应答：
 *   retval 0 成功；-2 接口无效；-6 插件未加载；-7 参数非法。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_enable_disable(ctx) -> 填 payload ->
 *   vapi_laguard_attack_enable_disable(ctx, msg, cb, &call) ->
 *   vpp_sdk_wait(&call)。
 *
 * 注意事项：
 *   - 字段为网络序：sw_if_index 用 htonl；u8 字段不转换；
 *   - 幂等：VPP 侧重复使能同一攻击不报错；
 *   - 该接口"第一个攻击使能"时 VPP 才把节点插入特征弧。
 */
int vpp_sdk_laguard_api_attack_enable_disable(uint32_t sw_if_index, int attack,
					      int enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_attack_enable_disable *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_attack_enable_disable(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_enable_disable failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	msg->payload.attack = (uint8_t)attack;
	msg->payload.enable = enable ? 1 : 0;

	rv = vapi_laguard_attack_enable_disable(vpp_sdk.ctx, msg,
					       laguard_enable_disable_cb,
					       &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_enable_disable");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_attack_set_action
 *
 * 功能：
 *   设定某接口某攻击命中后的动作位图（只改 actions，不改 enabled）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   sw_if_index : 目标接口；
 *   attack      : 攻击枚举；
 *   actions     : VPP_SDK_LAGUARD_ACTION_* 位图（网络序 u16）。
 *
 * 应答：
 *   retval 0；-2 接口无效；-6 未加载；-7 attack 非法或动作位非法/互斥。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_set_action -> 填 payload ->
 *   vapi_laguard_attack_set_action -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - actions 中 DROP / FORWARD_TO_CPU / COPY_TO_CPU 至多一个，
 *     否则 VPP 返回 -7；SDK 业务层会提前用 -EINVAL 拦掉；
 *   - 未使能时也可以先设动作，使能后生效。
 */
int vpp_sdk_laguard_api_attack_set_action(uint32_t sw_if_index, int attack,
					  uint16_t actions)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_attack_set_action *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_attack_set_action(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_set_action failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	msg->payload.attack = (uint8_t)attack;
	msg->payload.actions = (actions);

	rv = vapi_laguard_attack_set_action(vpp_sdk.ctx, msg,
					    laguard_set_action_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_set_action");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_interface_set
 *
 * 功能：
 *   一次性覆盖某接口全部 27 个攻击的 enabled + actions（快照恢复/批量下发）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   sw_if_index : 目标接口；
 *   enabled[27] : enabled[i] = 1/0，i 为攻击枚举值；
 *   actions[27] : actions[i] 为动作位图。
 *
 * 应答：
 *   retval 0；-2 接口无效；-6 未加载；-7 任意动作位非法。
 *
 * 使用方法：
 *   vapi_alloc_laguard_interface_set -> 逐字节填 enabled/actions ->
 *   vapi_laguard_interface_set -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - 覆盖写：未显式开启的攻击会被关闭；
 *   - enabled 是 u8 数组，无需字节序转换；actions 是 u16 数组，需 htons；
 *   - 接口 27 项全部关闭时 VPP 会移除该接口的特征弧。
 */
int vpp_sdk_laguard_api_interface_set(uint32_t sw_if_index,
				      const uint8_t *enabled,
				      const uint16_t *actions)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_interface_set *msg;
	vapi_error_e rv;
	int i;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!enabled || !actions)
		return -EINVAL;

	msg = vapi_alloc_laguard_interface_set(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_interface_set failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
		msg->payload.enabled[i] = enabled[i] ? 1 : 0;
		msg->payload.actions[i] = (actions[i]);
	}

	rv = vapi_laguard_interface_set(vpp_sdk.ctx, msg,
					laguard_interface_set_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_interface_set");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_attack_get
 *
 * 功能：
 *   读取某接口某攻击的 enabled 与 actions。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）。
 *
 * 请求字段：
 *   sw_if_index / attack。
 *
 * 应答：
 *   enabled / actions / sw_if_index；retval 见错误码。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_get -> 填 payload ->
 *   vapi_laguard_attack_get(ctx, msg, cb, &call) -> vpp_sdk_wait；
 *   回调里把 enabled/actions 写入 out。
 *
 * 注意事项：
 *   - 回调里 reply 的字段已是主机序（vapi 在 dispatch 时已 swap_to_host），
 *     **不要**再 ntohs；
 *   - 业务失败时不写 out。
 */
int vpp_sdk_laguard_api_attack_get(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_rule *out)
{
	struct lag_sdk_get_ctx ctx = { 0 };
	vapi_msg_laguard_attack_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_attack_get(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_get failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	msg->payload.attack = (uint8_t)attack;
	ctx.out = out;

	rv = vapi_laguard_attack_get(vpp_sdk.ctx, msg, laguard_attack_get_cb,
				     &ctx);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_get");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&ctx.call);
}

/*
 * VPP binary API：laguard_attack_dump
 *
 * 功能：
 *   列出某接口全部 27 个攻击的配置（固定 27 条，不分页）。
 *
 * 消息方向：
 *   client -> VPP（dump 请求），VPP -> client（多条 laguard_attack_details），
 *   最后以 control_ping_reply 结束。
 *
 * 请求字段：
 *   sw_if_index。
 *
 * 应答（每条 details）：
 *   attack / enabled / actions / sw_if_index。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_dump -> 发送 -> vpp_sdk_wait；
 *   details 回调按 attack 索引写入调用方数组。
 *
 * 注意事项：
 *   - 最后一条 control_ping_reply 会以 reply == NULL, is_last == true
 *     回调，**必须判空**；
 *   - 回调里 attack >= 27 时忽略并记日志（版本不一致防御，C4）；
 *   - 数组按 attack 索引，容量必须是 27，天然不会越界。
 */
int vpp_sdk_laguard_api_attack_dump(uint32_t sw_if_index,
				    struct vpp_sdk_laguard_rule *rules,
				    size_t *n)
{
	struct lag_sdk_dump_ctx ctx = { 0 };
	vapi_msg_laguard_attack_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!rules || !n)
		return -EINVAL;

	msg = vapi_alloc_laguard_attack_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	ctx.rules = rules;
	ctx.n = 0;

	rv = vapi_laguard_attack_dump(vpp_sdk.ctx, msg, laguard_attack_dump_cb,
				      &ctx);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_dump");
		return VPP_SDK_ERR;
	}
	if (vpp_sdk_wait(&ctx.call) < 0)
		return VPP_SDK_ERR;
	*n = ctx.n;
	return 0;
}

/*
 * VPP binary API：laguard_attack_enable_all
 *
 * 功能：
 *   对所有已存在的顶层接口使能/去使能某攻击（不改 actions）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   attack / enable；
 *   flags : bit0 = ALL_IFS（作用于全部接口）。
 *
 * 应答：
 *   retval 0；-7 attack/flags 非法；部分接口失败时返回第一个错误。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_enable_all -> 填 payload ->
 *   vapi_laguard_attack_enable_all -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - 只作用于调用时已存在的接口；之后新建的接口需再次调用；
 *   - 部分失败不回滚已成功的接口。
 */
int vpp_sdk_laguard_api_attack_enable_all(int attack, int enable,
					  uint32_t flags)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_attack_enable_all *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_attack_enable_all(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_enable_all failed");
		return VPP_SDK_ERR;
	}
	msg->payload.attack = (uint8_t)attack;
	msg->payload.enable = enable ? 1 : 0;
	msg->payload.flags = (flags);

	rv = vapi_laguard_attack_enable_all(vpp_sdk.ctx, msg,
					    laguard_enable_all_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_enable_all");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_attack_set_action_all
 *
 * 功能：
 *   对所有已存在的顶层接口设定某攻击的动作（不改 enabled）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   attack / actions / flags。
 *
 * 应答：
 *   retval 0；-7 参数非法。
 *
 * 使用方法：
 *   vapi_alloc_laguard_attack_set_action_all -> 填 payload ->
 *   vapi_laguard_attack_set_action_all -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - actions 的互斥规则同 attack_set_action；
 *   - 只作用于调用时已存在的接口。
 */
int vpp_sdk_laguard_api_attack_set_action_all(int attack, uint16_t actions,
					      uint32_t flags)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_attack_set_action_all *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_attack_set_action_all(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_attack_set_action_all failed");
		return VPP_SDK_ERR;
	}
	msg->payload.attack = (uint8_t)attack;
	msg->payload.actions = (actions);
	msg->payload.flags = (flags);

	rv = vapi_laguard_attack_set_action_all(vpp_sdk.ctx, msg,
						laguard_set_action_all_cb,
						&call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_attack_set_action_all");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_set_global
 *
 * 功能：
 *   修改全局参数（组超时、墓碑、Fraggle 端口表、日志级别等）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   flags            : 要修改的字段位（VPP_SDK_LAGUARD_GF_*）；
 *   group_timeout_ms / tombstone_ttl_ms / expire_interval_ms /
 *   max_groups / max_frag_per_group / mtu_limit；
 *   fraggle_port_op  : 0=add 1=del 2=clear 3=replace；
 *   fraggle_port     : add/del 时有效；
 *   n_fraggle_ports + fraggle_ports[32] : replace 时有效；
 *   icmp_amp_* / log_level。
 *
 * 应答：
 *   retval 0；-7 flags 非法或端口表越界。
 *
 * 使用方法：
 *   vapi_alloc_laguard_set_global -> 按 flags 只填需要改的字段 ->
 *   vapi_laguard_set_global -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - 只改 flags 中置位的字段；
 *   - icmp_amp_* 一期只读：传非 0 也会被忽略并记 warning（不报错）；
 *   - 端口表 replace 是原子替换，clear+add 非原子。
 */
int vpp_sdk_laguard_api_set_global(const struct vpp_sdk_laguard_global *cfg,
				   uint32_t which_mask, int port_op,
				   uint32_t port)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_set_global *msg;
	vapi_error_e rv;
	uint32_t i;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!cfg)
		return -EINVAL;

	msg = vapi_alloc_laguard_set_global(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_set_global failed");
		return VPP_SDK_ERR;
	}
	msg->payload.flags = (which_mask);
	msg->payload.group_timeout_ms = (cfg->group_timeout_ms);
	msg->payload.tombstone_ttl_ms = (cfg->tombstone_ttl_ms);
	msg->payload.expire_interval_ms = (cfg->expire_interval_ms);
	msg->payload.max_groups = (cfg->max_groups);
	msg->payload.max_frag_per_group = (cfg->max_frag_per_group);
	msg->payload.mtu_limit = (cfg->mtu_limit);
	msg->payload.fraggle_port_op = (uint8_t)port_op;
	msg->payload.fraggle_port = (port);
	msg->payload.n_fraggle_ports = (cfg->n_fraggle_ports);
	for (i = 0; i < VPP_SDK_LAGUARD_MAX_FRAGGLE_PORTS; i++)
		msg->payload.fraggle_ports[i] = (cfg->fraggle_ports[i]);
	msg->payload.icmp_amp_window_ms = (cfg->icmp_amp_window_ms);
	msg->payload.icmp_amp_limit = (cfg->icmp_amp_limit);
	msg->payload.log_level = cfg->log_level;

	rv = vapi_laguard_set_global(vpp_sdk.ctx, msg, laguard_set_global_cb,
				     &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_set_global");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_get_global
 *
 * 功能：
 *   读取全局参数（含只读的 punt reason 编号）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply）。
 *
 * 请求字段：无。
 *
 * 应答：
 *   全部全局参数 + punt_reason[4]；retval 见错误码。
 *
 * 使用方法：
 *   vapi_alloc_laguard_get_global -> 发送 -> 回调写 out。
 *
 * 注意事项：
 *   - 回调字段已是主机序，不要再 ntoh；
 *   - punt_reason[4] 顺序：ip4-drop/ip4-copy/ip6-drop/ip6-copy。
 */
int vpp_sdk_laguard_api_get_global(struct vpp_sdk_laguard_global *cfg)
{
	struct lag_sdk_global_ctx ctx = { 0 };
	vapi_msg_laguard_get_global *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!cfg)
		return -EINVAL;

	msg = vapi_alloc_laguard_get_global(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_get_global failed");
		return VPP_SDK_ERR;
	}
	ctx.out = cfg;

	rv = vapi_laguard_get_global(vpp_sdk.ctx, msg, laguard_get_global_cb,
				     &ctx);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_get_global");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&ctx.call);
}

/*
 * VPP binary API：laguard_stats_dump
 *
 * 功能：
 *   按 (接口, 攻击) 返回命中计数。
 *
 * 消息方向：
 *   client -> VPP（dump），VPP -> client（多条 laguard_stats_details），
 *   control_ping 结束。
 *
 * 请求字段：
 *   sw_if_index : ~0 表示全部接口；
 *   attack      : NONE(27) 表示全部攻击。
 *
 * 应答（每条 details）：
 *   sw_if_index / attack / enabled / actions / packets（u64）。
 *
 * 使用方法：
 *   vapi_alloc_laguard_stats_dump -> 发送 -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - 最后一条 reply == NULL，必须判空；
 *   - packets 是 u64，回调里已是主机序；
 *   - 一期计数按攻击全局汇总，sw_if_index 仅回显。
 */
int vpp_sdk_laguard_api_stats_dump(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_stat *stats,
				   size_t *n)
{
	struct lag_sdk_stats_ctx ctx = { 0 };
	vapi_msg_laguard_stats_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!stats || !n)
		return -EINVAL;

	msg = vapi_alloc_laguard_stats_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_stats_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	msg->payload.attack = (uint8_t)attack;
	ctx.stats = stats;
	ctx.n = 0;

	rv = vapi_laguard_stats_dump(vpp_sdk.ctx, msg, laguard_stats_dump_cb,
				     &ctx);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_stats_dump");
		return VPP_SDK_ERR;
	}
	if (vpp_sdk_wait(&ctx.call) < 0)
		return VPP_SDK_ERR;
	*n = ctx.n;
	return 0;
}

/*
 * VPP binary API：laguard_group_stats_dump
 *
 * 功能：
 *   读取分片组表使用量（活跃/blocked/墓碑/逐出/总分片数）。
 *
 * 消息方向：
 *   client -> VPP（dump），VPP -> client（一条 group_stats_details）。
 *
 * 请求字段：无。
 *
 * 应答：
 *   groups_active / groups_blocked / groups_tombstone / groups_evicted /
 *   total_fragments / max_groups / max_frag_per_group。
 *
 * 使用方法：
 *   vapi_alloc_laguard_group_stats_dump -> 发送 -> vpp_sdk_wait。
 *
 * 注意事项：最后一条 reply == NULL，必须判空。
 */
int vpp_sdk_laguard_api_group_stats(struct vpp_sdk_laguard_group_stats *out)
{
	struct lag_sdk_gstats_ctx ctx = { 0 };
	vapi_msg_laguard_group_stats_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!out)
		return -EINVAL;

	msg = vapi_alloc_laguard_group_stats_dump(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_group_stats_dump failed");
		return VPP_SDK_ERR;
	}
	ctx.out = out;

	rv = vapi_laguard_group_stats_dump(vpp_sdk.ctx, msg,
					   laguard_group_stats_cb, &ctx);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_group_stats_dump");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&ctx.call);
}

/*
 * VPP binary API：laguard_group_flush
 *
 * 功能：
 *   清空分片组表（运维/调试）。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   sw_if_index : ~0 表示全部；
 *   af          : 0=v4 1=v6 0xff=全部。
 *
 * 应答：retval 0；-7 af 非法。
 *
 * 使用方法：
 *   vapi_alloc_laguard_group_flush -> 发送 -> vpp_sdk_wait。
 *
 * 注意事项：
 *   - 组表是 per-thread 的，flush 只清当前线程那一份，
 *     其余线程靠 expire 自然超时；
 *   - 会清掉 blocked 状态，慎用。
 */
int vpp_sdk_laguard_api_group_flush(uint32_t sw_if_index, uint8_t af)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_group_flush *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_group_flush(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_group_flush failed");
		return VPP_SDK_ERR;
	}
	msg->payload.sw_if_index = (sw_if_index);
	msg->payload.af = af;

	rv = vapi_laguard_group_flush(vpp_sdk.ctx, msg, laguard_group_flush_cb,
				      &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_group_flush");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：laguard_want_alert
 *
 * 功能：
 *   订阅/取消订阅 laguard_alert 事件。
 *
 * 消息方向：
 *   client -> VPP（request），VPP -> client（reply），autoreply。
 *
 * 请求字段：
 *   enable : 1 订阅 / 0 取消。
 *
 * 应答：retval 0；-7 enable 非法。
 *
 * 使用方法：
 *   - 订阅前先 vapi_set_event_cb(ctx, vapi_msg_id_laguard_alert, cb, NULL)；
 *   - 再发 want_alert(1)；
 *   - 取消时反过来：want_alert(0) -> vapi_clear_event_cb。
 *
 * 注意事项：
 *   - VPP 断线重连后订阅关系丢失，reconcile 时必须重新订阅；
 *   - 事件回调在 vapi dispatch 中被调用，只能拷贝、不能阻塞。
 */
int vpp_sdk_laguard_api_want_alert(bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_laguard_want_alert *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_laguard_want_alert(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc laguard_want_alert failed");
		return VPP_SDK_ERR;
	}
	msg->payload.enable = enable ? 1 : 0;

	rv = vapi_laguard_want_alert(vpp_sdk.ctx, msg, laguard_want_alert_cb,
				     &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int)rv, "laguard_want_alert");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* ==================================================================
 * ddosguard：vapi 回调、薄封装与能力探测
 *
 * 每个 vapi 调用点均带中文五要素注释（功能/方向/字段/用法/注意）。
 * 业务层见 src/vpp_sdk_ddosguard.c。
 * ================================================================== */

#define DD_SDK_RETVAL_CB(fn, payload_t)					 \
static vapi_error_e fn(vapi_ctx_t ctx, void *arg, vapi_error_e rv,	 \
		       bool is_last, payload_t *reply)			 \
{									 \
	struct vpp_call_ctx *call = arg;				 \
	(void) ctx; (void) is_last;					 \
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR; \
	call->done = true;						 \
	return VAPI_OK;							 \
}

DD_SDK_RETVAL_CB(dd_if_set_cb, vapi_payload_ddosguard_if_set_reply)
DD_SDK_RETVAL_CB(dd_attack_set_cb, vapi_payload_ddosguard_attack_set_reply)
DD_SDK_RETVAL_CB(dd_victim_cb, vapi_payload_ddosguard_victim_add_del_reply)
DD_SDK_RETVAL_CB(dd_prefix_cb, vapi_payload_ddosguard_prefix_add_del_reply)
DD_SDK_RETVAL_CB(dd_block_cb, vapi_payload_ddosguard_block_add_del_reply)
DD_SDK_RETVAL_CB(dd_global_set_cb, vapi_payload_ddosguard_global_set_reply)
DD_SDK_RETVAL_CB(dd_want_alert_cb, vapi_payload_ddosguard_want_alert_reply)

static vapi_error_e
dd_if_get_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
	     vapi_payload_ddosguard_if_get_reply *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx; (void) is_last;
	if (rv == VAPI_OK && reply) {
		call->retval = reply->retval;
		if (call->retval == 0 && call->arg)
			((struct vpp_sdk_ddosguard_if *) call->arg)->enabled =
				reply->enabled;
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
dd_attack_get_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_ddosguard_attack_get_reply *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx; (void) is_last;
	if (rv == VAPI_OK && reply) {
		call->retval = reply->retval;
		if (call->retval == 0 && call->arg) {
			struct vpp_sdk_ddosguard_attack *c = call->arg;
			c->attack = reply->attack;
			c->enabled = reply->enabled;
			c->actions = reply->actions;
			c->threshold_pps = reply->threshold_pps;
			c->window_ms = reply->window_ms;
			c->block_time_s = reply->block_time_s;
		}
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
dd_global_get_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_ddosguard_global_get_reply *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx; (void) is_last;
	if (rv == VAPI_OK && reply) {
		call->retval = reply->retval;
		if (call->retval == 0 && call->arg) {
			struct vpp_sdk_ddosguard_global *g = call->arg;
			g->enforce = reply->enforce;
			g->alert_rate_per_s = reply->alert_rate_per_s;
			g->max_blocks = reply->max_blocks;
			g->limit_pps_src = reply->limit_pps_src;
			g->limit_pps_victim = reply->limit_pps_victim;
			g->rule_ttl_s = reply->rule_ttl_s;
			g->copy_pps = reply->copy_pps;
		}
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

/* dump details 回调：最后一个 control_ping_reply 以 reply==NULL/is_last 到达 */
static vapi_error_e
dd_attack_dump_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		  vapi_payload_ddosguard_attack_details *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx;
	if (rv != VAPI_OK)
		return VAPI_OK;
	if (!reply) {
		if (is_last)
			call->done = true;
		return VAPI_OK;
	}
	if (call->arg) {
		struct vpp_sdk_ddosguard_attack c;
		memset(&c, 0, sizeof(c));
		c.attack = reply->attack;
		c.enabled = reply->enabled;
		c.actions = reply->actions;
		c.threshold_pps = reply->threshold_pps;
		c.window_ms = reply->window_ms;
		c.block_time_s = reply->block_time_s;
		((vpp_sdk_ddosguard_attack_cb_t) call->cb)(&c, call->cb_arg);
	}
	return VAPI_OK;
}

static vapi_error_e
dd_block_dump_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_ddosguard_block_details *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx;
	if (rv != VAPI_OK)
		return VAPI_OK;
	if (!reply) {
		if (is_last)
			call->done = true;
		return VAPI_OK;
	}
	if (call->arg) {
		struct vpp_sdk_ddosguard_block b;
		memset(&b, 0, sizeof(b));
		b.af = reply->af;
		b.plen = reply->plen;
		b.manual = reply->manual;
		b.fib_index = reply->fib_index;
		b.attack_id = reply->attack_id;
		b.expire_s = reply->expire_s;
		b.blocked = reply->blocked;
		memcpy(b.addr, reply->addr, sizeof(b.addr));
		((vpp_sdk_ddosguard_block_cb_t) call->cb)(&b, call->cb_arg);
	}
	return VAPI_OK;
}

static vapi_error_e
dd_stats_dump_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_ddosguard_stats_details *reply)
{
	struct vpp_call_ctx *call = arg;
	(void) ctx;
	if (rv != VAPI_OK)
		return VAPI_OK;
	if (!reply) {
		if (is_last)
			call->done = true;
		return VAPI_OK;
	}
	if (call->arg) {
		struct vpp_sdk_ddosguard_stats *s = call->arg;
		size_t n = *(size_t *) call->cb_arg;
		if (n < 11) {
			s[n].attack = reply->attack;
			s[n].hits = reply->hits;
			s[n].dropped = reply->dropped;
			s[n].limited = reply->limited;
			s[n].blocked = reply->blocked;
			s[n].alerted = reply->alerted;
			s[n].alert_dropped = reply->alert_dropped;
			*(size_t *) call->cb_arg = n + 1;
		}
	}
	return VAPI_OK;
}

/*
 * VPP binary API：ddosguard_if_set
 *
 * 功能：设置接口的检测使能与封禁权限。
 * 方向：request/reply（autoreply）。
 * 字段：sw_if_index、enabled、block_allowed。
 * 用法：alloc -> 填 payload -> vapi_ 调用 -> vpp_sdk_wait。
 * 注意：block_allowed 要求 VPP 侧接口已启用 uRPF strict，否则 VPP 拒绝。
 */
int vpp_sdk_ddosguard_api_if_set(uint32_t sw_if_index, int enabled,
				 int block_allowed)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_if_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_if_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	msg->payload.enabled = enabled ? 1 : 0;
	msg->payload.block_allowed = block_allowed ? 1 : 0;
	rv = vapi_ddosguard_if_set(vpp_sdk.ctx, msg, dd_if_set_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_send_failed((int) rv, "ddosguard_if_set");
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_if_get(uint32_t sw_if_index,
				 struct vpp_sdk_ddosguard_if *out)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_if_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_if_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	call.arg = out;
	rv = vapi_ddosguard_if_get(vpp_sdk.ctx, msg, dd_if_get_cb, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_attack_set(
	const struct vpp_sdk_ddosguard_attack *cfg)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_attack_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_attack_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.attack = cfg->attack;
	msg->payload.enabled = cfg->enabled;
	msg->payload.actions = cfg->actions;
	msg->payload.threshold_pps = cfg->threshold_pps;
	msg->payload.window_ms = cfg->window_ms;
	msg->payload.block_time_s = cfg->block_time_s;
	rv = vapi_ddosguard_attack_set(vpp_sdk.ctx, msg, dd_attack_set_cb, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：ddosguard 查询与前缀类配置（attack_get/attack_dump/
 * victim_add_del/prefix_add_del/block_add_del/block_dump/global_set/global_get）
 *
 * 功能：读回检测点配置、导出列表、增删保护对象与前缀、增删人工封禁、读写全局参数。
 * 方向：request/reply 与 dump/details；dump 最后一条为 control_ping_reply(reply==NULL)。
 * 字段：attack/af/plen/fib_index/addr[16]/threshold_pps/actions 等。
 * 用法：vapi_alloc_* -> 填 payload -> vapi_* -> vpp_sdk_wait；details 回调写用户结构。
 * 注意：事件无 context；vapi 已 swap_to_host，回调内不得二次 ntohl；地址一律 u8[16]。
 */
int vpp_sdk_ddosguard_api_attack_get(int attack,
				     struct vpp_sdk_ddosguard_attack *out)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_attack_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_attack_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.attack = (uint8_t) attack;
	call.arg = out;
	rv = vapi_ddosguard_attack_get(vpp_sdk.ctx, msg, dd_attack_get_cb, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_attack_dump(vpp_sdk_ddosguard_attack_cb_t cb,
				      void *arg)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_attack_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_attack_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	call.cb = cb;
	call.cb_arg = arg;
	call.arg = (void *) 1;
	rv = vapi_ddosguard_attack_dump(vpp_sdk.ctx, msg, dd_attack_dump_cb,
					&call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_victim_add_del(int is_add, uint8_t af, uint8_t plen,
					 uint32_t fib, const uint8_t addr[16])
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_victim_add_del *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_victim_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = is_add ? 1 : 0;
	msg->payload.af = af;
	msg->payload.plen = plen;
	msg->payload.fib_index = fib;
	memcpy(msg->payload.addr, addr, 16);
	rv = vapi_ddosguard_victim_add_del(vpp_sdk.ctx, msg, dd_victim_cb,
					   &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：ddosguard 前缀与封禁配置（prefix/block/global）
 *
 * 功能：增删白名单/保护/排除/服务源前缀与人工封禁，读写全局参数。
 * 方向：autoreply request/reply；block_dump 为 dump/details。
 * 字段：kind/af/plen/fib_index/addr[16]/timeout_s/manual/enforce/limit_pps。
 * 用法：alloc -> 填 payload -> vapi_* -> vpp_sdk_wait。
 * 注意：地址用 u8[16]；manual=1 且 timeout=0 为永久人工封禁；enforce=off 时不生效。
 */
int vpp_sdk_ddosguard_api_prefix_add_del(int is_add, int kind, uint8_t af,
					 uint8_t plen, uint32_t fib,
					 const uint8_t addr[16])
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_prefix_add_del *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_prefix_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = is_add ? 1 : 0;
	msg->payload.kind = (uint8_t) kind;
	msg->payload.af = af;
	msg->payload.plen = plen;
	msg->payload.fib_index = fib;
	memcpy(msg->payload.addr, addr, 16);
	rv = vapi_ddosguard_prefix_add_del(vpp_sdk.ctx, msg, dd_prefix_cb,
					   &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_block_add_del(int is_add, uint8_t af, uint8_t plen,
					uint32_t fib, uint32_t timeout_s,
					int manual, const uint8_t addr[16])
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_block_add_del *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_block_add_del(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.is_add = is_add ? 1 : 0;
	msg->payload.af = af;
	msg->payload.plen = plen;
	msg->payload.manual = manual ? 1 : 0;
	msg->payload.fib_index = fib;
	msg->payload.timeout_s = timeout_s;
	memcpy(msg->payload.addr, addr, 16);
	rv = vapi_ddosguard_block_add_del(vpp_sdk.ctx, msg, dd_block_cb, &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_block_dump(vpp_sdk_ddosguard_block_cb_t cb,
				     void *arg)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_block_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_block_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	call.cb = cb;
	call.cb_arg = arg;
	call.arg = (void *) 1;
	rv = vapi_ddosguard_block_dump(vpp_sdk.ctx, msg, dd_block_dump_cb,
				       &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：ddosguard_global_set / ddosguard_global_get
 *
 * 功能：设置并读回全局参数（enforce 三态、告警限速、令牌桶速率等）。
 * 方向：autoreply request/reply 与 request/reply。
 * 字段：enforce、alert_rate_per_s、max_blocks、limit_pps_src/victim、rule_ttl_s、copy_pps。
 * 用法：alloc -> 填 payload -> vapi_* -> vpp_sdk_wait。
 * 注意：reconcile 时 enforce 必须最后设置，避免配置未完成时开始阻断。
 */
int vpp_sdk_ddosguard_api_global_set(
	const struct vpp_sdk_ddosguard_global *g)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_global_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_global_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.enforce = g->enforce;
	msg->payload.alert_rate_per_s = g->alert_rate_per_s;
	msg->payload.max_blocks = g->max_blocks;
	msg->payload.limit_pps_src = g->limit_pps_src;
	msg->payload.limit_pps_victim = g->limit_pps_victim;
	msg->payload.rule_ttl_s = g->rule_ttl_s;
	msg->payload.copy_pps = g->copy_pps;
	rv = vapi_ddosguard_global_set(vpp_sdk.ctx, msg, dd_global_set_cb,
				       &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_global_get(struct vpp_sdk_ddosguard_global *g)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_global_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_global_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	call.arg = g;
	rv = vapi_ddosguard_global_get(vpp_sdk.ctx, msg, dd_global_get_cb,
				       &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/*
 * VPP binary API：ddosguard_stats_dump / ddosguard_want_alert
 *
 * 功能：导出各检测点命中计数；订阅/取消订阅 ddosguard_alert 事件。
 * 方向：dump/details 与 autoreply request/reply。
 * 字段：attack、hits/dropped/limited/blocked/alerted；want_alert.enable。
 * 用法：alloc -> 发送 -> wait；事件回调只入队，用户 poll 取走。
 * 注意：取消订阅后 VPP 不再推送；重连后必须重新订阅；事件无 context 字段。
 */
int vpp_sdk_ddosguard_api_stats_dump(struct vpp_sdk_ddosguard_stats *stats,
				     size_t *n)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_stats_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_stats_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	call.arg = stats;
	call.cb_arg = n;
	call.arg = stats;
	rv = vapi_ddosguard_stats_dump(vpp_sdk.ctx, msg, dd_stats_dump_cb,
				       &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

int vpp_sdk_ddosguard_api_want_alert(bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_ddosguard_want_alert *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_ddosguard_want_alert(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.enable = enable ? 1 : 0;
	rv = vapi_ddosguard_want_alert(vpp_sdk.ctx, msg, dd_want_alert_cb,
				       &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 事件回调：只拷贝入队，不调用任何 vpp_sdk_*（递归锁会死锁）。
 * vapi dispatch 已做 swap_to_host，这里不得再 ntohl/ntohs。 */
vapi_error_e
vpp_sdk_ddosguard_alert_event_cb(vapi_ctx_t ctx, void *arg, void *msg)
{
	vapi_payload_ddosguard_alert *p = msg;
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;
	(void) ctx; (void) arg;

	if (!p)
		return VAPI_OK;
	if (((sh->alert_tail + 1) % VPP_SDK_DDOSGUARD_ALERT_QUEUE) ==
	    sh->alert_head) {
		sh->alert_dropped++;
		return VAPI_OK;
	}
	{
		struct vpp_sdk_ddosguard_alert *e = &sh->alert_q[sh->alert_tail];
		sh->alert_tail = (sh->alert_tail + 1) %
			VPP_SDK_DDOSGUARD_ALERT_QUEUE;
		e->sw_if_index = p->sw_if_index;
		e->attack = p->attack;
		e->actions = p->actions;
		e->proto = p->proto;
		e->fib_index = p->fib_index;
		memcpy(e->victim, p->victim, 16);
		memcpy(e->src, p->src, 16);
		e->rate_pps = p->rate_pps;
		e->ts_ms = p->ts_ms;
	}
	return VAPI_OK;
}

/* 能力探测：逐条 vapi_is_msg_available；插件缺失不阻断 SDK 初始化。 */
/*
 * VPP binary API：ddosguard 能力探测（vapi_is_msg_available）
 *
 * 功能：逐条检查 ddosguard_* 消息与事件是否可用，缺失时禁用 SDK 接口。
 * 方向：本地 vapi 元数据查询，不发包。
 * 字段：vapi_msg_id_ddosguard_*；caps.all_ok 决定是否注册事件回调。
 * 用法：连接成功后调用一次；重连后重新探测。
 * 注意：插件缺失是正常部署形态，必须返回 -ENOSYS 而非阻断 SDK 初始化。
 */
void
vpp_sdk_ddosguard_caps_probe(vapi_ctx_t ctx)
{
	struct vpp_sdk_ddosguard_caps *c = &vpp_sdk_ddosguard_caps;

	memset(c, 0, sizeof(*c));
	c->if_set = vapi_is_msg_available(ctx, vapi_msg_id_ddosguard_if_set);
	c->attack_get = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_attack_get);
	c->victim_add = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_victim_add_del);
	c->prefix_add = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_prefix_add_del);
	c->block_add = vapi_is_msg_available(ctx,
					    vapi_msg_id_ddosguard_block_add_del);
	c->global_get = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_global_get);
	c->stats_dump = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_stats_dump);
	c->want_alert = vapi_is_msg_available(ctx,
					     vapi_msg_id_ddosguard_want_alert);
	c->alert_event = vapi_is_msg_available(ctx,
					      vapi_msg_id_ddosguard_alert);
	c->all_ok = c->if_set && c->attack_get && c->victim_add &&
		c->prefix_add && c->block_add && c->global_get &&
		c->stats_dump && c->want_alert && c->alert_event;
	if (c->all_ok)
		vapi_set_event_cb(ctx, vapi_msg_id_ddosguard_alert,
				  vpp_sdk_ddosguard_alert_event_cb, NULL);
	vpp_sdk_log("ddosguard caps: %s", c->all_ok ? "ok" : "unavailable");
}

void
vpp_sdk_ddosguard_fini(void)
{
	vpp_sdk_ddosguard_caps.all_ok = false;
	vpp_sdk_ddosguard_shadow.alert_wanted = false;
}

/*
 * ddosguard 事件泵：timeout_ms==0 走非阻塞 dispatch，>0 向上取整为秒。
 *
 * 注意：vapi_dispatch_one_timedwait 的第二参数是 u32 秒，不是毫秒；
 * 传 0 表示 SVM_Q_NOWAIT。EAGAIN 视为"无消息"，返回 0。
 */
int
vpp_sdk_ddosguard_dispatch(uint32_t timeout_ms)
{
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (timeout_ms == 0)
		rv = vapi_dispatch_one(vpp_sdk.ctx);
	else
		rv = vapi_dispatch_one_timedwait(vpp_sdk.ctx,
						(timeout_ms + 999) / 1000);
	if (rv == VAPI_OK || rv == VAPI_EAGAIN)
		return 0;
	vpp_sdk_set_error("ddosguard dispatch failed: %d", (int) rv);
	return VPP_SDK_ERR;
}


/* ==================================================================
 * punt_policy：vapi 回调、薄封装
 *
 * 每个 vapi 调用点均带中文五要素注释（功能/方向/字段/用法/注意）。
 * 业务层见 src/vpp_sdk_punt_policy.c。
 * ================================================================== */


static vapi_error_e
pp_global_set_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_punt_policy_global_set_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx; (void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
pp_reason_set_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_punt_policy_reason_set_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx; (void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
pp_want_alert_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_punt_policy_want_alert_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx; (void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
pp_global_get_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_punt_policy_global_get_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx; (void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	if (rv == VAPI_OK && reply && reply->retval == 0 && call->arg) {
		struct vpp_sdk_punt_policy_global *g = call->arg;
		g->enabled = reply->enabled;
		g->alert_enable = reply->alert_enable;
		g->global_pps = reply->global_pps;
		g->global_burst = reply->global_burst;
	}
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e
pp_reason_get_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		 vapi_payload_punt_policy_reason_get_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx; (void)is_last;
	call->retval = (rv == VAPI_OK && reply) ? reply->retval : VPP_SDK_ERR;
	if (rv == VAPI_OK && reply && reply->retval == 0 && call->arg) {
		struct vpp_sdk_punt_policy_reason *r = call->arg;
		r->reason = reply->reason;
		r->color = reply->color;
		r->priority = reply->priority;
		r->over_limit = reply->over_limit;
		r->alert_enable = reply->alert_enable;
		r->color_enable = reply->color_enable;
		r->pps = reply->pps;
		r->burst = reply->burst;
		r->alert_pps = reply->alert_pps;
		r->drop_pps = reply->drop_pps;
	}
	call->done = true;
	return VAPI_OK;
}

/* stat_dump：DUMP 模式回调（每条 details 一次；reply==NULL && is_last 结束）。 */
struct pp_stat_call_ctx {
	struct vpp_sdk_punt_policy_stat *out;
	size_t max;
	size_t n;
	bool done;
	int retval;
	uint16_t want_reason;	/* 0xffff=不过滤；否则只收该 reason */
};

static vapi_error_e
pp_stat_dump_cb(vapi_ctx_t ctx, void *arg, vapi_error_e rv, bool is_last,
		vapi_payload_punt_policy_stat_details *d)
{
	struct pp_stat_call_ctx *cc = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		if (cc) {
			cc->retval = VPP_SDK_ERR;
			cc->done = true;
		}
		return VAPI_OK;
	}
	if (!d) {
		if (is_last && cc)
			cc->done = true;
		return VAPI_OK;
	}
	if (cc && cc->out && cc->n < cc->max &&
	    (cc->want_reason == 0xffff || cc->want_reason == d->reason)) {
		struct vpp_sdk_punt_policy_stat *s = &cc->out[cc->n];
		memset(s, 0, sizeof(*s));
		s->reason = d->reason;
		s->color = d->color;
		s->priority = d->priority;
		s->sw_if_index = d->sw_if_index;
		s->pps = d->pps;
		s->burst = d->burst;
		s->passed = d->passed;
		s->limited = d->limited;
		s->dropped = d->dropped;
		s->alerted = d->alerted;
		s->tokens_x1000 = d->tokens_x1000;
		cc->n++;
	}
	return VAPI_OK;
}

/* 功能：下发 punt_policy 全局配置（总出口限速/告警总开关）。
 * 方向：SDK -> VPP（autoreply request/reply）。
 * 字段：enabled/alert_enable/global_pps/global_burst。
 * 用法：alloc -> 填字段 -> vapi_* -> vpp_sdk_wait；retval 由回调写入。
 * 注意：调用方已持 vpp_sdk_lock。 */
int
vpp_sdk_punt_policy_api_global_set(const struct vpp_sdk_punt_policy_global *g)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_punt_policy_global_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_global_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.enabled = g->enabled;
	msg->payload.alert_enable = g->alert_enable;
	msg->payload.global_pps = g->global_pps;
	msg->payload.global_burst = g->global_burst;
	rv = vapi_punt_policy_global_set(vpp_sdk.ctx, msg, pp_global_set_cb,
					 &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 功能：读取 punt_policy 全局配置。
 * 方向：SDK -> VPP（define + define_reply，service 声明）。
 * 字段：enabled/alert_enable/global_pps/global_burst。
 * 用法：alloc -> vapi_punt_policy_global_get -> wait；回调填 out。
 * 注意：调用方已持锁；reply 结构与 request 不同（见 reply 回调）。 */
int
vpp_sdk_punt_policy_api_global_get(struct vpp_sdk_punt_policy_global *g)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_punt_policy_global_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_global_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	call.arg = g;
	rv = vapi_punt_policy_global_get(vpp_sdk.ctx, msg, pp_global_get_cb,
					 &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 功能：配置某 reason 的策略（mask 指定/全量）。
 * 方向：SDK -> VPP（autoreply request/reply）。
 * 字段：mask/reason/color/priority/over_limit/alert_enable/color_enable/
 *       pps/burst/alert_pps/drop_pps。
 * 用法：alloc -> 填字段 -> vapi_punt_policy_reason_set -> wait。
 * 注意：调用方已持锁。 */
int
vpp_sdk_punt_policy_api_reason_set(uint16_t reason, uint32_t mask,
				   const struct vpp_sdk_punt_policy_reason *cfg)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_punt_policy_reason_set *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_reason_set(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.mask = mask;
	msg->payload.reason = reason;
	msg->payload.color = cfg->color;
	msg->payload.priority = cfg->priority;
	msg->payload.over_limit = cfg->over_limit;
	msg->payload.alert_enable = cfg->alert_enable;
	msg->payload.color_enable = cfg->color_enable;
	msg->payload.pps = cfg->pps;
	msg->payload.burst = cfg->burst;
	msg->payload.alert_pps = cfg->alert_pps;
	msg->payload.drop_pps = cfg->drop_pps;
	rv = vapi_punt_policy_reason_set(vpp_sdk.ctx, msg, pp_reason_set_cb,
					 &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 功能：读取某 reason 策略。
 * 方向：SDK -> VPP（define + define_reply，service 声明）。
 * 字段：reason 入参；回填全字段。
 * 用法：alloc -> vapi_punt_policy_reason_get -> wait。
 * 注意：调用方已持锁。 */
int
vpp_sdk_punt_policy_api_reason_get(uint16_t reason,
				   struct vpp_sdk_punt_policy_reason *out)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_punt_policy_reason_get *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_reason_get(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.reason = reason;
	call.arg = out;
	rv = vapi_punt_policy_reason_get(vpp_sdk.ctx, msg, pp_reason_get_cb,
					 &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 功能：订阅/取消订阅 punt_policy_alert 事件。
 * 方向：SDK -> VPP（autoreply）。
 * 字段：enable（1 订阅 / 0 取消）。
 * 用法：alloc -> vapi_punt_policy_want_alert -> wait。
 * 注意：订阅前已由 caps_probe 注册事件回调（vapi_set_event_cb）；
 *       重连后需重新 caps_probe + 订阅。 */
int
vpp_sdk_punt_policy_api_want_alert(bool enable)
{
	struct vpp_call_ctx call = { 0 };
	vapi_msg_punt_policy_want_alert *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_want_alert(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.enable = enable ? 1 : 0;
	rv = vapi_punt_policy_want_alert(vpp_sdk.ctx, msg, pp_want_alert_cb,
					 &call);
	if (rv != VAPI_OK)
		return VPP_SDK_ERR;
	return vpp_sdk_wait(&call);
}

/* 功能：在调用者轮询告警时驱动一次 vapi dispatch（等待 timeout 秒）。
 * 方向：本地 dispatch。
 * 字段：timeout_sec（秒）。
 * 用法：alert_poll(timeout_ms>0) 内部调用；注意单位是秒。
 * 注意：非阻塞轮询；EAGAIN 视为无消息返回 0。 */
int
vpp_sdk_punt_policy_api_dispatch(uint32_t timeout_sec)
{
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	rv = vapi_dispatch_one_timedwait(vpp_sdk.ctx, timeout_sec);
	if (rv == VAPI_OK || rv == VAPI_EAGAIN)
		return 0;
	vpp_sdk_set_error("punt_policy dispatch failed: %d", (int) rv);
	return VPP_SDK_ERR;
}
/* 功能：统计 dump（VAPI DUMP：punt_policy_stat_dump -> stat_details）。
 * 方向：VPP -> SDK（DUMP 流，结束时 control_ping_reply 回调 reply==NULL）。
 * 字段：reason/sw_if_index 入参（reason 0xffff=全部；接口 0=全部）；
 *       回填 passed/limited/dropped/alerted/tokens_x1000 等。
 * 用法：alloc -> vapi_punt_policy_stat_dump(ctx,msg,cb,&cc) -> 轮询
 *       dispatch 直到回调 reply==NULL && is_last。
 * 注意：vapi 对 *_dump 消息自动追加 control_ping（vapi_send_with_control_ping），
 *       所以只需一个回调；reason 过滤在 SDK 侧做（VPP 固定返回全部 reason）。 */
int
vpp_sdk_punt_policy_api_stat_dump(uint16_t reason, uint32_t sw_if_index,
				  struct vpp_sdk_punt_policy_stat *out,
				  size_t max, size_t *n_out)
{
	struct pp_stat_call_ctx cc = { 0 };
	vapi_msg_punt_policy_stat_dump *msg;
	vapi_error_e rv;
	uint64_t deadline;

	if (n_out)
		*n_out = 0;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	msg = vapi_alloc_punt_policy_stat_dump(vpp_sdk.ctx);
	if (!msg)
		return VPP_SDK_ERR;
	msg->payload.sw_if_index = sw_if_index;
	cc.out = out;
	cc.max = max;
	cc.want_reason = reason;
	rv = vapi_punt_policy_stat_dump(vpp_sdk.ctx, msg, pp_stat_dump_cb, &cc);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("punt_policy stat_dump: send failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	deadline = vpp_sdk_now_ms() + VPP_SDK_WAIT_TIMEOUT_MS;
	while (!cc.done) {
		vapi_error_e drv = vapi_dispatch_one_timedwait(vpp_sdk.ctx, 0);
		if (drv == VAPI_EAGAIN) {
			struct timespec ts = { 0, VPP_SDK_POLL_INTERVAL_NS };
			if (vpp_sdk_now_ms() >= deadline) {
				vpp_sdk_set_error("punt_policy stat_dump timeout");
				return -ETIMEDOUT;
			}
			nanosleep(&ts, NULL);
			continue;
		}
		if (drv != VAPI_OK) {
			vpp_sdk_set_error("punt_policy stat_dump dispatch: %d",
					  (int)drv);
			return VPP_SDK_ERR;
		}
	}
	if (n_out)
		*n_out = cc.n;
	return cc.retval ? cc.retval : 0;
}


