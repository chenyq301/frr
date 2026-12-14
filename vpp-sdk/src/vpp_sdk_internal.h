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
#include "vpp_sdk_if.h"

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
 * note: 静态端口清单来自 /etc/frr/port-mapping.json（与 HSL 共用），
 * 上面的 vpp-port-map.* 只用于指定 VPP 侧名字（可选的第二层映射）。
 */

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
#define VPP_ERR_ADDR_IN_USE (-105)   /* ADDRESS_IN_USE：接口地址重复 */
#define VPP_ERR_ADDR_NOT_FOUND (-60) /* ADDRESS_NOT_FOUND_FOR_INTERFACE */
#define VPP_ERR_NO_SUCH_BD (-3)      /* NO_SUCH_FIB：BD/表不存在 */
#define VPP_ERR_VALUE_EXIST (-81)    /* VALUE_EXIST：IP 协议已在该接口使能 */
#define VPP_ERR_INVALID_INTERFACE (-71) /* INVALID_INTERFACE：不是成员/无效接口 */
#define VPP_ERR_FEATURE_DISABLED (-30) /* FEATURE_DISABLED：插件未加载（如 LACP） */
#define VPP_ERR_INSTANCE_IN_USE (-147) /* INSTANCE_IN_USE：bond id 已被占用 */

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

	/*
	 * if 模块（port/subif/svi）的影子表 —— 见 vpp_sdk_if.h。
	 *
	 * 说明：
	 *   - 只缓存"索引"，用于删除/查询时避免重复 dump；
	 *   - VPP 重启后 sw_if_index 会变，重连时调用
	 *     vpp_sdk_if_shadow_reset() 清空；
	 *   - 期望配置（重建用）由 vpp_sdk_desired 单独保存。
	 */
	struct vpp_sdk_if_shadow *if_shadow;

	struct vpp_port ports[VPP_SDK_MAX_PORTS];
	int nports;

	/*
	 * 下一次 tun / TAP 事件回调时重新 dump 端口。
	 *
	 * 只有 VPP 新出现/消失 tun、TAP 时才使用；linux-cp 插件会为
	 * 每个 tap（tun0 等）触发产生事件，此时需要把新的 sw_if_index
	 * 补进端口映射，否则 HSL 拿不到 linux-cp 接口的 VPP 索引。
	 */
	bool need_reload_ports;
};

/*
 * 端口映射表项（见 vpp_sdk_portmap.c）。
 *
 * 数据来源：/etc/frr/port-mapping.json（与 HSL 共用同一份文件）。
 *   linux_name    : Linux 接口名，zebra/HSL 视角；
 *   linux_ifindex : Linux ifindex（name 存在时以 name 解析结果为准）；
 *   logic_port    : 转发面 gport（HSAI logic_port），仅透传/日志用；
 *   vpp_name      : 绑定到的 VPP 接口名，由 sw_interface_dump 结果填充；
 *   sw_if_index   : 绑定到的 VPP 顶层接口索引，0 表示尚未就绪；
 *   bound         : 是否已完成一次成功绑定；
 *   link_up       : 绑定时父接口 flags 的 IFF_UP 近似值。
 *
 * 生命周期与 struct vpp_sdk 分离：
 *   - vpp_sdk_init() 会 memset(struct vpp_sdk)，但映射表保持；
 *   - VPP 重启后只有 sw_if_index/vpp_name 需要重新绑定，
 *     Linux 名与 logic_port 不变。
 */
struct vpp_sdk_portmap_entry {
	char linux_name[IFNAMSIZ];
	uint32_t linux_ifindex;
	uint32_t logic_port;
	char *vpp_name;		/* 堆分配，可为 NULL */
	uint32_t sw_if_index;
	bool bound;
	bool link_up;
};

struct vpp_sdk_portmap {
	struct vpp_sdk_portmap_entry entries[VPP_SDK_MAX_PORTS];
	int count;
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
#ifdef VPP_SDK_PORTMAP_UNIT_TEST
/* portmap 单测只链接 util.c，不链接定义 vpp_sdk_dbg 的 vpp_sdk.c */
#define vpp_sdk_dbg vpp_sdk_log
#endif
/* 清空本线程错误文本（成功路径用）。 */
void vpp_sdk_clear_error(void);

/* 记录错误并输出；错误文本保存在线程局部缓冲区。 */
void vpp_sdk_set_error(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

/* 重新执行 sw_interface_dump，重建端口映射。 */
int vpp_sdk_reload_ports(void);
/* 按 Linux 名或 VPP 名查找端口影子对象。 */
struct vpp_port *vpp_sdk_find_port(const char *ifname);

/*
 * 以下函数由 vpp_sdk_portmap.c 实现（端口映射：port-mapping.json +
 * iflink + sw_interface_dump 绑定）。具体语义见该文件头注释。
 */
int vpp_sdk_port_map_load(void);
void vpp_sdk_port_map_reset(void);
int vpp_sdk_port_map_bind(void);
struct vpp_sdk_portmap_entry *vpp_sdk_port_map_find(const char *linux_name);
uint32_t vpp_sdk_port_map_sw_if_index(const char *linux_name);
const char *vpp_sdk_port_map_vpp_name(const char *linux_name);
const char *vpp_sdk_port_map_linux_by_vpp_name(const char *vpp_name);
int vpp_sdk_port_map_count(void);
void vpp_sdk_port_map_dump(void);
/* 按 sw_if_index 在 dump 表中反查端口（不检查占用）。 */
struct vpp_port *vpp_sdk_port_find_by_index_locked(uint32_t sw_if_index);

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
	uint32_t vrf_id;	/* if 模块 get_table 回填的 VRF 表 */
	/* ddosguard 的 get/dump 回调上下文；其他模块忽略这些字段 */
	void *arg;
	void *cb;
	void *cb_arg;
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


/* ================================================================== */
/* laguard（经典攻击防护）——SDK 内部定义                              */
/*                                                                     */
/* 设计依据：02-接口设计-v4.3.md §2.4。                                */
/* 分层：                                                              */
/*   - vpp_sdk.c         : vapi 薄封装 + 能力探测 + 事件回调注册；     */
/*   - vpp_sdk_laguard.c : 业务层（影子状态、幂等、reconcile、队列）。 */
/* ================================================================== */

/* 27 个攻击的数组尺寸（与 laguard.api 的 laguard_attack 枚举一致）。 */
#define VPP_SDK_LAGUARD_N_ATTACKS 27

/*
 * 能力探测结果。
 *
 * 说明：
 *   - 每条消息一个 bool，由 vpp_sdk_init 里的 vapi_is_msg_available 填充；
 *   - alert_event 是事件（vapi_msg_id_laguard_alert），单独探测；
 *   - icmp_amp_supported 是功能级能力（一期插件不支持，恒 false）；
 *   - all_ok 为 true 时 laguard 公共接口才工作，否则一律返回 -ENOSYS，
 *     不影响 VLAN 等其他模块。
 */
struct vpp_sdk_laguard_caps {
	bool attack_enable_disable;
	bool attack_set_action;
	bool attack_get;
	bool attack_dump;
	bool interface_set;
	bool interface_get;
	bool attack_enable_all;
	bool attack_set_action_all;
	bool set_global;
	bool get_global;
	bool stats_dump;
	bool group_stats_dump;
	bool group_flush;
	bool want_alert;
	bool alert_event;
	bool icmp_amp_supported;
	bool all_ok;
};

/* 每次接口配置的期望状态（进程级，跨 VPP 重连保留）。 */
struct vpp_sdk_laguard_ifcfg {
	bool used;
	char name[IFNAMSIZ];		/* Linux 接口名，重连后按名字重映射 */
	uint8_t enabled[VPP_SDK_LAGUARD_N_ATTACKS];
	uint16_t actions[VPP_SDK_LAGUARD_N_ATTACKS];
};

#define VPP_SDK_LAGUARD_MAX_IFCFG 128
#define VPP_SDK_LAGUARD_ALERT_QUEUE 64

/* 按 Linux 名查影子接口配置（供业务层与单元测试使用）。 */
struct vpp_sdk_laguard_ifcfg;
struct vpp_sdk_laguard_ifcfg *lag_ifcfg_find(const char *name);

/* laguard 影子状态（进程级）。 */
struct vpp_sdk_laguard_shadow {
	bool inited;
	struct vpp_sdk_laguard_ifcfg ifcfg[VPP_SDK_LAGUARD_MAX_IFCFG];
	int n_ifcfg;

	/* 接口首次出现时套用的默认策略（set_defaults 设置）。 */
	uint8_t defaults_enabled[VPP_SDK_LAGUARD_N_ATTACKS];
	uint16_t defaults_actions[VPP_SDK_LAGUARD_N_ATTACKS];
	bool defaults_set;

	/* 全局参数影子（get_global 填充，reconcile 用于重放）。 */
	struct vpp_sdk_laguard_global global;

	/* 告警订阅与队列。 */
	bool alert_wanted;
	vpp_sdk_lag_alert_cb_t alert_cb;
	void *alert_arg;
	struct vpp_sdk_laguard_alert alert_q[VPP_SDK_LAGUARD_ALERT_QUEUE];
	uint32_t alert_q_head;
	uint32_t alert_q_tail;
	uint32_t alert_dropped;
};

/* 单条 get 的上下文（vapi 回调填 out）。 */
struct lag_sdk_get_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_laguard_rule *out;
};

/* attack_dump 的上下文。 */
struct lag_sdk_dump_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_laguard_rule *rules;
	size_t n;
};

/* stats_dump 的上下文。 */
struct lag_sdk_stats_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_laguard_stat *stats;
	size_t n;
};

/* group_stats 的上下文。 */
struct lag_sdk_gstats_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_laguard_group_stats *out;
};

/* get_global 的上下文。 */
struct lag_sdk_global_ctx {
	struct vpp_call_ctx call;
	struct vpp_sdk_laguard_global *out;
};

extern struct vpp_sdk_laguard_caps vpp_sdk_laguard_caps;
extern struct vpp_sdk_laguard_shadow vpp_sdk_laguard_shadow;

/* ---------------- vapi 薄封装（vpp_sdk.c 实现） ---------------- */
int vpp_sdk_laguard_api_attack_enable_disable(uint32_t sw_if_index, int attack,
					      int enable);
int vpp_sdk_laguard_api_attack_set_action(uint32_t sw_if_index, int attack,
					  uint16_t actions);
int vpp_sdk_laguard_api_interface_set(uint32_t sw_if_index,
				      const uint8_t *enabled,
				      const uint16_t *actions);
int vpp_sdk_laguard_api_attack_get(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_rule *out);
int vpp_sdk_laguard_api_attack_dump(uint32_t sw_if_index,
				    struct vpp_sdk_laguard_rule *rules,
				    size_t *n);
int vpp_sdk_laguard_api_attack_enable_all(int attack, int enable,
					  uint32_t flags);
int vpp_sdk_laguard_api_attack_set_action_all(int attack, uint16_t actions,
					      uint32_t flags);
int vpp_sdk_laguard_api_set_global(const struct vpp_sdk_laguard_global *cfg,
				   uint32_t which_mask, int port_op,
				   uint32_t port);
int vpp_sdk_laguard_api_get_global(struct vpp_sdk_laguard_global *cfg);
int vpp_sdk_laguard_api_stats_dump(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_stat *stats,
				   size_t *n);
int vpp_sdk_laguard_api_group_stats(struct vpp_sdk_laguard_group_stats *out);
int vpp_sdk_laguard_api_group_flush(uint32_t sw_if_index, uint8_t af);
int vpp_sdk_laguard_api_want_alert(bool enable);

/* ---------------- 生命周期（vpp_sdk.c 调用） ---------------- */
/* 连接成功后探测 laguard 消息能力。 */
void vpp_sdk_laguard_caps_probe(vapi_ctx_t ctx);
/* bond 模块能力探测与影子表复位（vpp_sdk_bond.c / vpp_sdk_bond_util.c）。 */
void vpp_sdk_bond_probe_locked(void);
void vpp_bond_shadow_reset(void);
/* 断开/释放时清理连接级状态（保留影子配置）。 */
void vpp_sdk_laguard_fini(void);

/* ---------------- 业务层（vpp_sdk_laguard.c 实现） ---------------- */
/* 重连/启动后按影子状态重放 laguard 配置；无状态时返回 0。 */
int vpp_sdk_laguard_reconcile(void);
/* 事件回调（vapi_set_event_cb 注册）：只拷贝入队。
 * 注意：26.10 的 vapi_event_cb 签名是 (ctx, callback_ctx, payload)，
 * 不含 vapi_msg_id_t 参数。 */
vapi_error_e vpp_sdk_laguard_alert_event_cb(vapi_ctx_t ctx, void *arg,
					    void *msg);

/* ================= ddosguard（抗 DoS/DDoS）内部定义 ================= */
#define VPP_SDK_DDOSGUARD_N_ATTACKS 11
#define VPP_SDK_DDOSGUARD_MAX_VICTIMS 256
#define VPP_SDK_DDOSGUARD_MAX_BLOCKS 256
#define VPP_SDK_DDOSGUARD_ALERT_QUEUE 64

struct vpp_sdk_ddosguard_caps {
	bool if_set;
	bool attack_get;
	bool victim_add;
	bool prefix_add;
	bool block_add;
	bool global_get;
	bool stats_dump;
	bool want_alert;
	bool alert_event;
	bool all_ok;
};

struct vpp_sdk_ddosguard_shadow {
	bool inited;
	struct vpp_sdk_ddosguard_if ifs[256];
	struct vpp_sdk_ddosguard_attack attacks[VPP_SDK_DDOSGUARD_N_ATTACKS];
	struct vpp_sdk_ddosguard_global global;
	uint32_t n_victims;
	char victims[VPP_SDK_DDOSGUARD_MAX_VICTIMS][64];
	uint32_t n_blocks;
	struct vpp_sdk_ddosguard_block blocks[VPP_SDK_DDOSGUARD_MAX_BLOCKS];
	struct vpp_sdk_ddosguard_alert alert_q[VPP_SDK_DDOSGUARD_ALERT_QUEUE];
	uint32_t alert_head, alert_tail, alert_dropped;
	bool alert_wanted;
	vpp_sdk_ddosguard_alert_cb_t alert_cb;
	void *alert_arg;
};

extern struct vpp_sdk_ddosguard_caps vpp_sdk_ddosguard_caps;
extern struct vpp_sdk_ddosguard_shadow vpp_sdk_ddosguard_shadow;

/* vpp_sdk.c 中的薄封装（每个调用点带中文五要素注释） */
int vpp_sdk_ddosguard_api_if_set(uint32_t sw_if_index, int enabled,
				 int block_allowed);
int vpp_sdk_ddosguard_api_if_get(uint32_t sw_if_index,
				 struct vpp_sdk_ddosguard_if *out);
int vpp_sdk_ddosguard_api_attack_set(
	const struct vpp_sdk_ddosguard_attack *cfg);
int vpp_sdk_ddosguard_api_attack_get(int attack,
				     struct vpp_sdk_ddosguard_attack *out);
int vpp_sdk_ddosguard_api_attack_dump(vpp_sdk_ddosguard_attack_cb_t cb,
				      void *arg);
int vpp_sdk_ddosguard_api_victim_add_del(int is_add, uint8_t af, uint8_t plen,
					 uint32_t fib, const uint8_t addr[16]);
int vpp_sdk_ddosguard_api_prefix_add_del(int is_add, int kind, uint8_t af,
					 uint8_t plen, uint32_t fib,
					 const uint8_t addr[16]);
int vpp_sdk_ddosguard_api_block_add_del(int is_add, uint8_t af, uint8_t plen,
					uint32_t fib, uint32_t timeout_s,
					int manual, const uint8_t addr[16]);
int vpp_sdk_ddosguard_api_block_dump(vpp_sdk_ddosguard_block_cb_t cb,
				     void *arg);
int vpp_sdk_ddosguard_api_global_set(
	const struct vpp_sdk_ddosguard_global *g);
int vpp_sdk_ddosguard_api_global_get(struct vpp_sdk_ddosguard_global *g);
int vpp_sdk_ddosguard_api_stats_dump(struct vpp_sdk_ddosguard_stats *stats,
				     size_t *n);
int vpp_sdk_ddosguard_api_want_alert(bool enable);

void vpp_sdk_ddosguard_caps_probe(vapi_ctx_t ctx);
void vpp_sdk_ddosguard_fini(void);
int vpp_sdk_ddosguard_reconcile(void);
vapi_error_e vpp_sdk_ddosguard_alert_event_cb(vapi_ctx_t ctx, void *arg,
					      void *msg);
int vpp_sdk_ddosguard_drain_alert_queue(void);
int vpp_sdk_ddosguard_dispatch(uint32_t timeout_ms);
int vpp_sdk_ddosguard_parse_prefix(const char *prefix, uint8_t *af,
				   uint8_t *plen, uint8_t addr[16]);

/* ================= scanguard 业务层（src/vpp_sdk_scanguard.c）================= */

#define VPP_SDK_SG_IF_MAX 64
#define VPP_SDK_SG_PREFIX_MAX 256
#define VPP_SDK_SG_BLOCK_MAX 1024
#define VPP_SDK_SG_ALERT_QUEUE 1024
#define VPP_SDK_SG_DEFAULT_BLOCK_S 3600
/* 插件私有 retval：uRPF 未满足，block_allowed 被拒（D-S5） */
#define VPP_SDK_SG_RV_NOT_PERMITTED (-1100)

/* 插件能力（scanguard_caps_get_reply） */
struct vpp_sdk_scanguard_caps {
	bool ok;		/* 已探测且插件可用 */
	uint32_t api_version;
	uint32_t implemented_mask;
	uint32_t features;
	uint32_t max_blocks;
	uint8_t n_attacks;
};

/* 接口影子：键为 Linux 接口名（VPP 重启后 sw_if_index 会变） */
struct sg_if_shadow {
	bool valid;
	char ifname[IFNAMSIZ];
	uint32_t sw_if_index;	/* 最近一次解析结果；告警名称解析用（不调用 VPP） */
	struct vpp_sdk_scanguard_if_cfg cfg;
	/* 检测点是否由 SDK 配置过；未配置的项重放时跳过（零值配置会被插件拒绝） */
	bool attack_known[VPP_SDK_SG_ATTACK_MAX];
	bool dirty;
};

struct sg_prefix_shadow {
	struct vpp_sdk_scanguard_addr p[VPP_SDK_SG_PREFIX_MAX];
	unsigned n;
};

struct sg_block_shadow {
	struct vpp_sdk_scanguard_addr addr;
	uint32_t timeout_s;
	bool permanent;
	bool used;
	uint64_t deadline_ms;	/* 0 表示永久 */
	char reason[128];
};

struct sg_global_shadow {
	bool valid;
	struct vpp_sdk_scanguard_global g;
	bool dirty;
};

/* 后端行结构（dump 结果，由后端按需填充） */
struct sg_attack_row {
	uint32_t sw_if_index;
	int attack;
	struct vpp_sdk_scanguard_attack_cfg cfg;
};

struct sg_prefix_row {
	enum vpp_sdk_scanguard_kind kind;
	struct vpp_sdk_scanguard_addr p;
};

struct sg_stats_row {
	uint32_t sw_if_index;
	int attack;		/* 19 表示人工封禁计数 */
	struct vpp_sdk_scanguard_stats s;
};

/* 后端（vapi 薄封装或测试 mock）。返回 0 或 VPP retval（负数）或 VPP_SDK_ERR。 */
int vpp_sdk_scanguard_api_caps_get(struct vpp_sdk_scanguard_caps *out);
int vpp_sdk_scanguard_api_resolve_if(const char *ifname, uint32_t *sw_if_index);
int vpp_sdk_scanguard_api_ifname(uint32_t sw_if_index, char *buf, size_t len);
int vpp_sdk_scanguard_api_attack_set(uint32_t sw_if_index, int attack,
				     const struct vpp_sdk_scanguard_attack_cfg *cfg);
int vpp_sdk_scanguard_api_attack_get(uint32_t sw_if_index, int attack,
				     struct vpp_sdk_scanguard_attack_cfg *out);
int vpp_sdk_scanguard_api_attack_dump(uint32_t sw_if_index, int attack,
				      struct sg_attack_row *rows,
				      unsigned max, unsigned *n);
int vpp_sdk_scanguard_api_interface_set(uint32_t sw_if_index, bool block_allowed);
int vpp_sdk_scanguard_api_interface_get(uint32_t sw_if_index, bool *block_allowed);
int vpp_sdk_scanguard_api_global_set(const struct vpp_sdk_scanguard_global *g);
int vpp_sdk_scanguard_api_global_get(struct vpp_sdk_scanguard_global *g);
int vpp_sdk_scanguard_api_prefix_add_del(bool add, enum vpp_sdk_scanguard_kind kind,
					 const struct vpp_sdk_scanguard_addr *p);
int vpp_sdk_scanguard_api_prefix_dump(int kind, struct sg_prefix_row *rows,
				      unsigned max, unsigned *n);
int vpp_sdk_scanguard_api_block_add_del(bool add,
					const struct vpp_sdk_scanguard_addr *addr,
					uint32_t timeout_s, bool permanent);
int vpp_sdk_scanguard_api_block_clear(void);
int vpp_sdk_scanguard_api_block_dump(struct vpp_sdk_scanguard_block *rows,
				     unsigned max, unsigned *n);
int vpp_sdk_scanguard_api_stats_dump(uint32_t sw_if_index, int attack,
				     struct sg_stats_row *rows,
				     unsigned max, unsigned *n);
int vpp_sdk_scanguard_api_want_alerts(bool enable);
int vpp_sdk_scanguard_api_dispatch(uint32_t wait_sec);
uint64_t vpp_sdk_scanguard_api_now_ms(void);

/* 业务层内部入口：后端收到告警事件后调用（由 vapi 回调或 mock 调用） */
void vpp_sdk_scanguard_alert_ingest(const struct vpp_sdk_scanguard_alert *a);
/* 业务层内部入口：由 vpp_sdk_reconcile 调用（VPP 重连后） */
int vpp_sdk_scanguard_reconcile(void);
/* 清空业务层全部状态（关闭 SDK 或单元测试复位） */
void vpp_sdk_scanguard_fini(void);
/* 业务层是否持有需要重放的状态（vpp_sdk 重连时使用） */
bool vpp_sdk_scanguard_has_state(void);


/* ==================================================================
 * if 模块（port / subif / svi）
 *
 * 数据结构与影子表声明在 vpp_sdk_if.h；与 VPP 的交互封装在
 * vpp_sdk_if.c。本头文件只放两边共享的内部辅助函数。
 * ================================================================== */

/* 清空 if 模块影子表（VPP 重连/重启后旧索引会失效）。 */
void vpp_sdk_if_shadow_reset(void);

#endif /* VPP_SDK_INTERNAL_H */
