/*
 * vpp_sdk_internal.h - VPP SDK 内部数据结构与 vapi 辅助函数声明。
 *
 * 这个头文件只在 libvppsdk 内部使用，会包含 <vapi/vapi.h>，
 * 因此不能暴露给 zebra 的公共头；zebra 只包含 include/vpp_sdk.h。
 *
 * 重要：vapi_ctx_t 是 libvapiclient 的客户端上下文，不是 VPP 的 vlib_main_t。
 * 一个 ctx 对应一个 binary API 客户端（VPP 侧会分配 client_index）。
 */
#ifndef VPP_SDK_INTERNAL_H
#define VPP_SDK_INTERNAL_H

#include "vpp_sdk.h"
#include "vpp_sdk_util.h"

#include <net/if.h>
#include <time.h>

/*
 * 端口映射文件默认路径。
 *
 * 格式：每行 "<linux-ifname> <vpp-ifname>"，# 开头为注释。
 * 用于 Linux 名与 VPP 名不是简单 "host-" 前缀关系的部署；
 * 也可通过环境变量 VPP_SDK_PORT_MAP 覆盖路径。
 */
#define VPP_SDK_PORT_MAP_DEFAULT "/etc/frr/vpp-port-map.json"
#define VPP_SDK_PORT_MAP_TEXT_DEFAULT "/etc/frr/vpp-port-map.conf"

/*
 * vapi/vapi.h：
 *   - 定义 vapi_ctx_t / vapi_error_e / VAPI_OK / VAPI_MODE_BLOCKING；
 *   - 声明 vapi_ctx_alloc/free、vapi_connect/disconnect、vapi_send/recv、
 *     vapi_wait、vapi_is_msg_available 等传输层函数；
 *   - 具体消息（bridge_domain_add_del_v2 等）由各 *.api.vapi.h 生成。
 */
#include <vapi/vapi.h>

/*
 * VPP vnet 业务错误码（src/vnet/error.h）。
 *
 * 这些值是 VPP binary API 的 retval，不是 vapi 传输错误；在回调的
 * reply->retval 中返回。v26.10 与 v27.02 的数值一致，升级 VPP 时
 * 必须重新核对 error.h。
 */
#define VPP_ERR_INVALID_SW_IF (-2)   /* INVALID_SW_IF_INDEX：索引越界/已回收 */
#define VPP_ERR_EXISTS (-17)         /* EEXIST：本 SDK 用来表示“对象被他人占用” */
#define VPP_ERR_NOT_OWNER (-13)      /* EACCES：对象不属于本 SDK，拒绝操作 */
#define VPP_ERR_SUBIF_EXISTS (-56)   /* VLAN_ALREADY_EXISTS：子接口已存在 */
#define VPP_ERR_INVALID_SUBIF (-98)  /* INVALID_SUB_SW_IF_INDEX：不是子接口 */
#define VPP_ERR_BD_EXISTS (-119)     /* BD_ALREADY_EXISTS：BD 已存在 */

/*
 * 一个 Linux/VPP 端口的影子状态。
 *
 * 影子状态的作用：
 *   - 让重复的 vtysh 配置幂等；
 *   - 记录本 SDK 创建了哪些子接口，删除/改 VLAN 时可以精确回滚；
 *   - 避免每次 apply 都重新 dump VPP。
 */
struct vpp_port {
	char name[IFNAMSIZ];	/* zebra/Linux 名，例如 "to-h1" */
	char vpp_name[64];	/* VPP 名，例如 "host-to-h1" */
	uint32_t sw_if_index;	/* VPP 顶层接口索引（父接口） */

	/*
	 * 父接口的 MTU 与状态（来自 sw_interface_dump）。
	 *
	 * 子接口默认 MTU 为 0 且不会自动继承父接口；创建 tagged 子接口
	 * 时要用 parent_mtu 下发，避免父口 9000 时子接口 1500 成为
	 * 截断点。parent_flags 用于发现“父接口 down 仍挂 BD”的配置。
	 */
	uint32_t parent_mtu;	/* L3 MTU；0 表示未知，回退 1500 */
	uint32_t parent_flags;	/* IF_STATUS_API_FLAG_* 位掩码 */

	/*
	 * access/native 直接使用父接口承载 untagged 报文。
	 *
	 * 注意：VPP 主接口自身占用 untagged 匹配槽，不能再创建
	 * sub_id=0 的 untagged 子接口（VPP 返回 "vlan is already in
	 * use"，表现为 retval=-1）。因此这里只记录父接口所在 BD，
	 * 不再保存 untagged 子接口索引。
	 */
	uint16_t untagged_bd;
	/* 本端口 PVID（access/native VLAN）；0 表示未配置。
	 * 由 vpp_sdk_set_pvid 下发到 VPP，供无标签帧归类与出向去标签。 */
	uint16_t pvid_vid;

	/* tagged 子接口索引数组，按 vid 索引；0 表示该 VLAN 未创建子接口。 */
	uint32_t *tagged_subif;
	/* tagged 子接口当前所在的 BD，按 vid 索引；0 表示未加入。 */
	uint16_t *tagged_bd;
};

/*
 * SDK 全局状态（单例）。
 *
 * 当前实现假定单线程调用；如果未来要在多线程使用，需要在这里加锁，
 * 并保证 vapi_send/vapi_wait 不被并发调用（vapi 本身不是线程安全的）。
 */
struct vpp_sdk {
	vapi_ctx_t ctx;		/* libvapiclient 上下文，NULL 表示未分配 */
	bool ready;		/* 是否已完成 connect + 端口 dump */
	bool need_reconnect;	/* 传输层断开，等待重连 */
	bool need_reconcile;	/* 重连后需要按期望状态对账 */
	bool has_pvid;		/* VPP 支持 sw_interface_set_pvid（native vlan） */
	char socket[128];	/* 实际使用的 API socket 路径 */

	struct vpp_port ports[VPP_SDK_MAX_PORTS];
	int nports;
};

/*
 * 期望配置（desired state）。
 *
 * 与 struct vpp_sdk 分开保存：vpp_sdk_init() 会清零连接状态，
 * 但重连时必须保留期望配置，用于 reconcile 重建 VPP 对象。
 *
 * 说明：
 *   - VLAN 位图记录需要存在的 bridge domain；
 *   - 每个端口保存最后一次成功下发的 switchport 配置；
 *   - 端口以 Linux 名（zebra 视角）为键，VPP 重启后按名字重新映射。
 */
struct vpp_sdk_port_cfg {
	bool used;			/* 表项是否有效 */
	char name[IFNAMSIZ];		/* Linux 接口名 */
	bool enabled;			/* switchport 是否使能 */
	bool trunk;			/* false=access，true=trunk */
	uint16_t access_vlan;		/* access VLAN */
	uint16_t native_vlan;		/* trunk native/PVID，0=无 */
	uint8_t allow_map[VPP_SDK_ALLOW_MAP_BYTES];	/* trunk allowed */
};

struct vpp_sdk_desired {
	uint8_t vlans[VPP_SDK_ALLOW_MAP_BYTES];	/* 需要存在的 VLAN */
	struct vpp_sdk_port_cfg ports[VPP_SDK_MAX_PORTS];
	int nports;
};

extern struct vpp_sdk_desired vpp_sdk_desired;

/* 清空期望配置（fini 时调用；重连时保留）。 */
void vpp_sdk_desired_clear(void);
/* 是否存在需要 reconcile 的期望配置。 */
bool vpp_sdk_desired_has_state(void);
/* 按 Linux 名查找/分配期望端口配置。 */
struct vpp_sdk_port_cfg *vpp_sdk_desired_find(const char *name);
struct vpp_sdk_port_cfg *vpp_sdk_desired_alloc(const char *name);

/*
 * 粗粒度递归锁：所有公共 API 串行化。
 *
 * vapi 不是线程安全的；P1-5 先用一把递归锁保证同一时刻只有一个
 * 线程在收发/等待。内部函数可以重复加锁（递归）。
 */
void vpp_sdk_lock(void);
void vpp_sdk_unlock(void);

/* 环境变量真值解析（1/true/yes/on），供 VPP_SDK_* 开关使用。 */
bool vpp_sdk_env_truthy(const char *name);

extern struct vpp_sdk vpp_sdk;

/*
 * 日志级别。
 *
 * 默认 INFO；环境变量 VPP_SDK_LOG_LEVEL 可设为
 * error/warn/info/debug（大小写不敏感）。日志仍然写 stderr，
 * 方便 docker logs 和测试脚本采集。
 */
enum vpp_sdk_log_level {
	VPP_SDK_LOG_ERROR = 0,
	VPP_SDK_LOG_WARN,
	VPP_SDK_LOG_INFO,
	VPP_SDK_LOG_DEBUG,
};

/* info 级日志（保留原函数名，兼容现有调用点）。 */
void vpp_sdk_log(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
/* 非致命告警：清理失败、父接口 down 等。 */
void vpp_sdk_warn(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
/* debug 级：请求/应答细节，默认不输出。 */
void vpp_sdk_dbg(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
/* 记录错误并输出；错误文本保存在线程局部缓冲区。 */
void vpp_sdk_set_error(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

/* 重新执行 sw_interface_dump，重建端口映射。 */
int vpp_sdk_reload_ports(void);
/* 按 Linux 名或 VPP 名查找端口影子对象。 */
struct vpp_port *vpp_sdk_find_port(const char *ifname);

/*
 * 一次 binary API 请求/应答的完成上下文。
 *
 * done   : 回调是否已经收到应答（或错误）；
 * retval : VPP 返回的 retval（0 成功，负数失败）；
 * sw_if_index : create_subif 等需要返回索引的 API 使用。
 */
struct vpp_call_ctx {
	bool done;
	int retval;
	uint32_t sw_if_index;
};

/*
 * 等待 call->done 变为 true。
 *
 * 使用方法：先调用生成的 vapi_xxx() 发送请求，再调用本函数；
 * 本函数使用 nonblocking + vapi_dispatch_one_timedwait 循环，
 * 总超时 5 秒，超时返回 -ETIMEDOUT。
 */
int vpp_sdk_wait(struct vpp_call_ctx *call);

/*
 * 以下函数是对 VPP binary API 的薄封装，具体 API 语义见 vpp_sdk.c 中的注释。
 */
int vpp_sdk_bd_add_del(uint16_t vid, bool add);
int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index);
int vpp_sdk_delete_subif(uint32_t sw_if_index);
int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index);
int vpp_sdk_get_if_mtu(uint32_t sw_if_index, uint32_t *mtu);
/* 重连后按期望配置重建 VPP 对象（vlan.c 实现）。 */
int vpp_sdk_reconcile(void);
int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable);
/*
 * 设置端口 PVID（access/native VLAN）。
 *   sw_if_index      : 物理（父）接口；
 *   pvid_sw_if_index : 接收无标签帧的接口，~0 表示清除；
 *   pvid_vid         : PVID（1..4094），0 表示清除。
 * 依赖 VPP 26.10-pvid 补丁新增的 sw_interface_set_pvid。
 */
int vpp_sdk_set_pvid(uint32_t sw_if_index, uint32_t pvid_sw_if_index,
		     uint16_t pvid_vid);
int vpp_sdk_if_set_up(uint32_t sw_if_index);
int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu);

#endif /* VPP_SDK_INTERNAL_H */
