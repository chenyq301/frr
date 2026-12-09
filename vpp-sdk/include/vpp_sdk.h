/*
 * vpp_sdk.h - VPP 南向 SDK 的公共接口（第一阶段：VLAN）。
 *
 * 设计目标：
 *   - 让 FRR/zebra 像调用交换芯片 SDK 一样调用 VPP；
 *   - 本库被链接进 zebra 进程（与 libhsl 同级），不链接 libvlib/libvnet；
 *   - 通过 libvapiclient 连接 VPP binary API handler，不直接操作转发图。
 *
 * 线程模型：
 *   - 当前实现默认“单调用上下文”：调用方（zebra 主线程）串行调用；
 *   - 不要在多个线程里并发调用同一个 vpp_sdk 实例；
 *   - 每次请求最多等待 5 秒（vapi_dispatch_one_timedwait + 单调时钟），
 *     超时返回 -ETIMEDOUT，不会无限阻塞 zebra 主线程。
 *
 * 返回值约定：
 *   - 0 表示成功；
 *   - 负数表示失败：优先是 VPP 返回的 vnet/binary API retval（如 -119），
 *     传输层失败统一为 VPP_SDK_ERR(-1)；
 *   - 详细错误字符串用 vpp_sdk_last_error() 获取。
 *
 * 版本约束：
 *   - 本头文件只使用中性 C 类型，不暴露 vapi/vlib 类型；
 *   - 具体 vapi 头文件版本必须与目标 VPP 二进制一致（生产建议 v26.10）。
 */
#ifndef VPP_SDK_H
#define VPP_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 默认 VPP binary API socket。VPP 的 api-segment prefix 可能把它改成
 * /run/vpp/vpp-api.sock，vpp_sdk_init() 内部会自动探测。 */
#define VPP_SDK_DEFAULT_API_SOCKET "/run/vpp/api.sock"

/* VLAN 取值范围。VPP 的 BD-ID 上限远大于 4094，这里与交换芯片/HSAI 对齐。 */
#define VPP_SDK_VLAN_MIN 1
#define VPP_SDK_VLAN_MAX 4094

/* 端口映射表上限；超过后新端口会被忽略并返回错误。 */
#define VPP_SDK_MAX_PORTS 128

/* trunk allow 位图长度：每个 bit 对应一个 VLAN，VLAN 1..4094。 */
#define VPP_SDK_ALLOW_MAP_BYTES ((VPP_SDK_VLAN_MAX + 8) / 8)

/* 通用返回码。 */
#define VPP_SDK_OK 0
#define VPP_SDK_ERR (-1)

/**
 * 初始化 SDK，连接 VPP binary API handler。
 *
 * @param api_socket 显式指定 socket 路径；NULL 表示按以下顺序选择：
 *                   1) 环境变量 VPP_SDK_API_SOCKET；
 *                   2) /run/vpp/api.sock；
 *                   3) /run/vpp/vpp-api.sock；
 *                   4) /var/run/vpp/... 同名文件。
 *
 * 内部动作：
 *   - vapi_ctx_alloc() 分配客户端上下文；
 *   - vapi_connect_ex() 以 UDS/socket-only 方式建立连接、分配
 *     client_index（v26.10/v27.02 语义一致）；
 *   - vapi_is_msg_available() 检查本模块依赖的 8 条消息是否存在；
 *   - sw_interface_dump 枚举顶层接口，建立端口映射。
 *
 * 注意：
 *   - 该函数不初始化 VPP 核心（vlib/vnet）；VPP 必须已经运行；
 *   - 设置 VPP_SDK_DISABLE=1/true/yes/on 可强制返回失败，让 zebra
 *     回退 Linux bridge；设置为 0/false 不生效；
 *   - VPP_SDK_API_SOCKET 可指定 socket 路径；
 *   - VPP_SDK_PORT_MAP 可指定端口映射文件；默认优先
 *     /etc/frr/vpp-port-map.json，其次 .conf；支持 JSON
 *     {"ports":[{"ifname":"to-h1","vpp_name":"host-to-h1"}]}
 *     和行式文本，格式见 vpp_sdk_internal.h；
 *   - VPP_SDK_LOG_LEVEL=error/warn/info/debug 控制日志级别；
 *   - 成功后可重复调用，直接返回 0。
 *
 * @return 0 成功，VPP_SDK_ERR 失败。
 */
int vpp_sdk_init(const char *api_socket);

/**
 * 懒初始化：VPP 尚未就绪时最多每 5 秒重试一次。
 *
 * zebra 启动早期可能 VPP 还没起，但接口/VLAN 配置事件已经到达；
 * 用该函数可以避免每次事件都打印连接失败日志，又能在 VPP 起来后自动连上。
 *
 * @return 0 已连接，VPP_SDK_ERR 未连接。
 */
int vpp_sdk_init_once(void);

/* 当前是否已连接 VPP。 */
bool vpp_sdk_is_ready(void);

/**
 * 断开连接并释放 vapi 上下文和端口影子状态。
 *
 * 注意：不会删除已经在 VPP 中创建的对象；对象生命周期由 VPP 管理。
 */
void vpp_sdk_fini(void);

/**
 * 创建 VLAN 对应的 bridge domain（bd_id == vid）。
 *
 * 内部发送 bridge_domain_add_del_v2(is_add=true)，并打上 bd_tag
 * "hsai:bd:<vid>"，用于识别本 SDK 创建的对象。
 *
 * 幂等：BD 已存在时校验 bd_tag：
 *   - 标签 "hsai:bd:<vid>" 匹配：视为成功；
 *   - 标签不匹配（外部/其他客户端的 BD）：返回 -EEXIST，拒绝接管。
 *
 * @return 0 成功，负数为 VPP retval 或 VPP_SDK_ERR。
 */
int vpp_sdk_vlan_create(uint16_t vid);

/**
 * 删除 VLAN 对应的 bridge domain。
 *
 * 内部先移除本 SDK 记录的该 VLAN 成员关系，再发送
 * bridge_domain_add_del_v2(is_add=false)，避免 VPP 因仍有成员而拒绝删除。
 *
 * 归属校验：删除前 dump 检查 bd_tag；不是 "hsai:bd:<vid>" 的 BD
 * 返回 -EACCES，不删除外部对象。BD 不存在时按幂等成功返回 0。
 *
 * @return 0 成功，负数为 VPP retval 或 VPP_SDK_ERR。
 */
int vpp_sdk_vlan_delete(uint16_t vid);

/**
 * 查询 VLAN 对应的 bridge domain 是否存在、是否属于本 SDK。
 *
 * 用于上层在提交配置前做归属校验，避免“配置被接受但数据面失败”。
 *
 * @param vid     VLAN ID（1–4094）。
 * @param exists  输出：BD 是否存在。
 * @param owned   输出：存在时 bd_tag 是否为 "hsai:bd:<vid>"。
 *
 * @return 0 查询成功（exists/owned 有效）；VPP_SDK_ERR 未连接/查询失败。
 */
int vpp_sdk_vlan_probe(uint16_t vid, bool *exists, bool *owned);

/**
 * 应用一个端口的完整 switchport 状态。
 *
 * @param ifname      zebra 看到的 Linux 接口名（如 "to-h1"）；
 *                    SDK 会映射到 VPP 名（如 "host-to-h1"）。
 * @param enabled     switchport 是否使能；false 表示清空端口 VLAN 配置。
 * @param trunk       false=access，true=trunk。
 * @param access_vlan access VLAN（trunk=false 时使用）。
 * @param native_vlan trunk native/PVID VLAN；0 表示没有 native。
 * @param allow_map   trunk 允许 VLAN 的 512 字节位图，可为 NULL。
 *
 * 行为：
 *   - access：创建/复用 untagged 子接口（sub_id=0），并把 **父接口**
 *     sw_if_index 加入 access_vlan 的 BD；
 *   - trunk native：untagged 子接口 + 父接口加入 native BD；
 *   - trunk tagged：为每个 allow VLAN 创建/复用 tagged 子接口
 *     （sub_id=vid），并把子接口自身加入对应 BD。
 *
 * 注意：
 *   - VPP 的 untagged 报文在 ethernet-input 快路径保留父接口索引，
 *     所以 access/native 的 BD 成员必须在父接口上，不能只加子接口；
 *   - 该函数是幂等的，会根据影子状态只发送必要的消息；
 *   - 端口必须已经出现在 VPP 的 sw_interface_dump 结果中。
 *
 * @return 0 成功，-ENODEV 端口不存在，其他负数为 VPP retval。
 */
int vpp_sdk_port_apply(const char *ifname, bool enabled, bool trunk,
		       uint16_t access_vlan, uint16_t native_vlan,
		       const uint8_t *allow_map);

/**
 * 清空一个端口的所有 VLAN 成员关系（保留已创建的子接口对象）。
 *
 * @return 0 成功，-ENODEV 端口不存在。
 */
int vpp_sdk_port_clear(const char *ifname);

/* 端口是否存在于当前 VPP 端口映射中。 */
bool vpp_sdk_port_exists(const char *ifname);

/* 打印端口/子接口/BD 影子状态，用于调试和测试日志。 */
void vpp_sdk_dump(void);

/* ==================================================================
 * LagGuard（经典攻击防护）
 *
 * 对应 VPP 插件 src/plugins/laguard（laguard_plugin.so）。
 *
 * 使用顺序：
 *   1) vpp_sdk_init()；
 *   2) vpp_sdk_laguard_available() 探测插件；
 *   3) vpp_sdk_laguard_attack_set_action() 设定动作；
 *   4) vpp_sdk_laguard_attack_enable_disable() 使能；
 *   5) 告警用 vpp_sdk_laguard_register_alert_cb() + poll()。
 *
 * 动作互斥：DROP / FORWARD_TO_CPU / COPY_TO_CPU 至多一个，
 * 违反时 SDK 直接返回 -EINVAL，不会把非法配置发到 VPP。
 * ================================================================== */

/* 攻击检测点：与 laguard.api 的 laguard_attack 逐值一致（追加式演进）。 */
typedef enum {
	VPP_SDK_LAGUARD_ATTACK_LAND = 0,
	VPP_SDK_LAGUARD_ATTACK_LAND_V6 = 1,
	VPP_SDK_LAGUARD_ATTACK_LAND_PORT = 2,
	VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH = 3,
	VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH_V6 = 4,
	VPP_SDK_LAGUARD_ATTACK_JUMBO_OPTION = 5,
	VPP_SDK_LAGUARD_ATTACK_OVERSIZE = 6,
	VPP_SDK_LAGUARD_ATTACK_TRAILING_BYTES = 7,
	VPP_SDK_LAGUARD_ATTACK_SMURF_BROADCAST = 8,
	VPP_SDK_LAGUARD_ATTACK_SMURF_255 = 9,
	VPP_SDK_LAGUARD_ATTACK_FRAGGLE_BROADCAST = 10,
	VPP_SDK_LAGUARD_ATTACK_FRAGGLE_MCAST = 11,
	VPP_SDK_LAGUARD_ATTACK_SMURF_ECHO6 = 12,
	VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO = 13,
	VPP_SDK_LAGUARD_ATTACK_TEARDROP = 14,
	VPP_SDK_LAGUARD_ATTACK_TEARDROP_V6 = 15,
	VPP_SDK_LAGUARD_ATTACK_FRAG_DUPLICATE = 16,
	VPP_SDK_LAGUARD_ATTACK_FRAG_ZERO_LEN = 17,
	VPP_SDK_LAGUARD_ATTACK_FRAG_TOO_LONG = 18,
	VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN = 19,
	VPP_SDK_LAGUARD_ATTACK_ATOMIC_FRAG = 20,
	VPP_SDK_LAGUARD_ATTACK_FRAG_HOLE = 21,
	VPP_SDK_LAGUARD_ATTACK_FRAG_HDR_RSV = 22,
	VPP_SDK_LAGUARD_ATTACK_ICMP_REFLECT = 23,
	VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT = 24,
	VPP_SDK_LAGUARD_ATTACK_ICMP_ERR_MALFORMED = 25,
	VPP_SDK_LAGUARD_ATTACK_IPPROTO_RESERVED = 26,
	VPP_SDK_LAGUARD_ATTACK_MAX /* 27；不是合法配置值 */
} vpp_sdk_laguard_attack_t;

/* 命中动作位：与 laguard.api 的 laguard_action 一致。 */
#define VPP_SDK_LAGUARD_ACTION_NONE            0x0000u
#define VPP_SDK_LAGUARD_ACTION_DROP            0x0001u
#define VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU  0x0002u
#define VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU     0x0004u
#define VPP_SDK_LAGUARD_ACTION_ALERT           0x0008u
#define VPP_SDK_LAGUARD_ACTION_ALL             0x000fu

/* 去向类动作掩码：三者互斥。 */
#define VPP_SDK_LAGUARD_ACTION_DISPOSITION_MASK                              \
	(VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU \
	 | VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU)

/* set_global 的 which_mask 位。 */
#define VPP_SDK_LAGUARD_GF_GROUP_TIMEOUT   0x0001u
#define VPP_SDK_LAGUARD_GF_TOMBSTONE_TTL   0x0002u
#define VPP_SDK_LAGUARD_GF_EXPIRE_INTERVAL 0x0004u
#define VPP_SDK_LAGUARD_GF_MAX_GROUPS      0x0008u
#define VPP_SDK_LAGUARD_GF_MAX_FRAG        0x0010u
#define VPP_SDK_LAGUARD_GF_MTU_LIMIT       0x0020u
#define VPP_SDK_LAGUARD_GF_FRAGGLE_PORT    0x0040u
#define VPP_SDK_LAGUARD_GF_LOG_LEVEL       0x0100u

/* 日志级别。 */
#define VPP_SDK_LAGUARD_LOG_ERROR 0
#define VPP_SDK_LAGUARD_LOG_WARN  1
#define VPP_SDK_LAGUARD_LOG_INFO  2
#define VPP_SDK_LAGUARD_LOG_DEBUG 3

/* 出厂默认值（与插件一致，供上层预填表单）。 */
#define VPP_SDK_LAGUARD_DEF_GROUP_TIMEOUT_MS   200u
#define VPP_SDK_LAGUARD_DEF_TOMBSTONE_TTL_MS   2000u
#define VPP_SDK_LAGUARD_DEF_EXPIRE_INTERVAL_MS 50u
#define VPP_SDK_LAGUARD_DEF_MAX_GROUPS         2048u
#define VPP_SDK_LAGUARD_DEF_MAX_FRAG_PER_GROUP 32u
#define VPP_SDK_LAGUARD_DEF_MTU_LIMIT          9000u
#define VPP_SDK_LAGUARD_MAX_FRAGGLE_PORTS      32u

/* 一条检测点规则。 */
struct vpp_sdk_laguard_rule {
	uint8_t attack;	  /* vpp_sdk_laguard_attack_t */
	uint8_t enabled;  /* 0/1 */
	uint16_t actions; /* VPP_SDK_LAGUARD_ACTION_* */
};

/* 单条统计。 */
struct vpp_sdk_laguard_stat {
	uint32_t sw_if_index;
	uint8_t attack;
	uint8_t enabled;
	uint16_t actions;
	uint64_t packets;
};

/* 全局参数（get/set 共用）。 */
struct vpp_sdk_laguard_global {
	uint32_t group_timeout_ms;
	uint32_t tombstone_ttl_ms;
	uint32_t expire_interval_ms;
	uint32_t max_groups;
	uint32_t max_frag_per_group;
	uint32_t mtu_limit;
	uint32_t n_fraggle_ports;
	uint32_t fraggle_ports[VPP_SDK_LAGUARD_MAX_FRAGGLE_PORTS];
	uint32_t icmp_amp_window_ms; /* 一期只读 */
	uint32_t icmp_amp_limit;     /* 一期只读 */
	uint8_t log_level;
	uint32_t punt_reason[4]; /* 只读：ip4-drop/ip4-copy/ip6-drop/ip6-copy */
};

/* 组表使用量。 */
struct vpp_sdk_laguard_group_stats {
	uint32_t groups_active;
	uint32_t groups_blocked;
	uint32_t groups_tombstone;
	uint32_t groups_evicted;
	uint64_t total_fragments;
	uint32_t max_groups;
	uint32_t max_frag_per_group;
};

/* 告警事件（SDK 内部拷贝，回调返回后失效）。 */
struct vpp_sdk_laguard_alert {
	uint32_t sw_if_index;
	uint8_t attack;
	uint8_t af;
	uint8_t action_taken;
	uint8_t proto;
	uint8_t src_addr[16];
	uint8_t dst_addr[16];
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t pkt_len;
	uint64_t ts_ms;
};

typedef void (*vpp_sdk_lag_alert_cb_t)(
	const struct vpp_sdk_laguard_alert *alert, void *arg);

/* ---- 能力 ---- */

/* laguard 插件是否可用（连接成功且消息能力检查通过）。 */
bool vpp_sdk_laguard_available(void);

/**
 * 按 sw_if_index 反查接口名（zebra/Linux 视角的名字）。
 *
 * 用途：滞后告警事件只带 sw_if_index，上层需要 ifname 才能定位 zone。
 * @param sw_if_index VPP 接口索引；
 * @param buf        输出缓冲；
 * @param len        缓冲长度。
 * @return 0 找到；-ENODEV 未找到。
 */
int vpp_sdk_if_name_by_index(uint32_t sw_if_index, char *buf, size_t len);

/**
 * 某个 Linux 接口当前是否已经映射到 VPP 接口。
 *
 * 端口映射数据来源：
 *   - /etc/frr/port-mapping.json（与 HSL 共用，Linux 名 + ifindex + logic_port）；
 *   - 可选的 /etc/frr/vpp-port-map.json（显式指定 VPP 名）；
 *   - sw_interface_dump（VPP 当前已存在的顶层接口）。
 *
 * @param ifname Linux 接口名（如 "to-h1" 或 "p1"）。
 * @return true 已映射；false 未映射（VPP 尚未创建对应接口，或名字不对）。
 *
 * 注意：该函数返回 false 时 vpp_sdk_port_apply 会返回 -ENODEV，
 * 上层应把它当作“VPP 侧端口未就绪”，而不是“端口不存在”。
 */
bool vpp_sdk_port_mapped(const char *ifname);

/**
 * 强制重新执行 sw_interface_dump 并重建端口映射。
 *
 * 用途：VPP 侧新增/删除 af_packet、linux-cp tap、bond 等接口后，
 * 由调用方（测试脚本或上层事件回调）显式触发。SDK 在 dump 中发现
 * host- / tun / tap 前缀的接口时也会置位，在下一次 vpp_sdk_init_once()
 * 时自动重建。
 *
 * @return 0 成功；VPP_SDK_ERR 传输层失败或未连接。
 */
int vpp_sdk_ports_resync(void);

/* 某攻击是否受当前插件支持（一期 ICMP_AMP_LIMIT 为 false）。 */
bool vpp_sdk_laguard_attack_supported(int attack);

/* ---- 按攻击使能 / 设动作 ---- */

/**
 * 使能/去使能某接口某攻击（只改 enabled）。ifname 非空时忽略 sw_if_index。
 * @return 0 / -ENODEV / -EINVAL / -ENOSYS / VPP_SDK_ERR
 */
int vpp_sdk_laguard_attack_enable_disable(const char *ifname,
					  uint32_t sw_if_index, int attack,
					  int enable);

/**
 * 设定某接口某攻击的动作（只改 actions）。
 * @param actions VPP_SDK_LAGUARD_ACTION_*；0 = 只计数
 * @return 0 / -ENODEV / -EINVAL（动作互斥）/ -ENOSYS / VPP_SDK_ERR
 */
int vpp_sdk_laguard_attack_set_action(const char *ifname,
				      uint32_t sw_if_index, int attack,
				      uint16_t actions);

/* 读取某接口某攻击配置。 */
int vpp_sdk_laguard_attack_get(const char *ifname, uint32_t sw_if_index,
			       int attack, struct vpp_sdk_laguard_rule *rule);

/* 读取某接口全部 27 项配置（rules 按 attack 索引）。 */
int vpp_sdk_laguard_attack_dump(const char *ifname, uint32_t sw_if_index,
				struct vpp_sdk_laguard_rule *rules, size_t *n);

/* ---- 整接口下发 / 读回 ---- */

int vpp_sdk_laguard_interface_set(const char *ifname, uint32_t sw_if_index,
				  const uint8_t *enabled,
				  const uint16_t *actions);
int vpp_sdk_laguard_interface_get(const char *ifname, uint32_t sw_if_index,
				  uint32_t *enable_mask, uint16_t *actions);

/* ---- 全局批量 ---- */

/**
 * 对所有已存在接口使能/去使能某攻击；all_interfaces=1 时作用全部接口。
 */
int vpp_sdk_laguard_attack_enable_all(int attack, int enable,
				      const char *ifname,
				      uint32_t sw_if_index,
				      int all_interfaces);

/* 对所有已存在接口设定某攻击动作。 */
int vpp_sdk_laguard_attack_set_action_all(int attack, uint16_t actions,
					  const char *ifname,
					  uint32_t sw_if_index,
					  int all_interfaces);

/* ---- 默认策略（单一来源在 SDK） ---- */

int vpp_sdk_laguard_set_defaults(const uint8_t *enabled,
				 const uint16_t *actions);

/* 接口首次出现时套用默认策略；override=1 强制覆盖。 */
int vpp_sdk_laguard_interface_ensure(const char *ifname,
				     uint32_t sw_if_index, int override);

/* ---- 统计 / 运维 / 全局参数 ---- */

int vpp_sdk_laguard_get_stats(uint32_t sw_if_index, int attack,
			      struct vpp_sdk_laguard_stat *stats, size_t *n);
int vpp_sdk_laguard_get_group_stats(struct vpp_sdk_laguard_group_stats *out);
int vpp_sdk_laguard_flush_groups(uint32_t sw_if_index, uint8_t af);
int vpp_sdk_laguard_get_global(struct vpp_sdk_laguard_global *cfg);
int vpp_sdk_laguard_set_global(const struct vpp_sdk_laguard_global *cfg,
			       uint32_t which_mask, int port_op, uint32_t port);

/* ---- 告警 ---- */

int vpp_sdk_laguard_register_alert_cb(vpp_sdk_lag_alert_cb_t cb, void *arg);
int vpp_sdk_laguard_poll(uint32_t timeout_ms);

/* ---- 工具 ---- */

const char *vpp_sdk_laguard_attack_name(int attack);
int vpp_sdk_laguard_attack_from_name(const char *name);
const char *vpp_sdk_laguard_action_str(uint16_t actions, char *buf,
				       size_t n);

/*
 * 动作分类（与插件 laguard_action_classify 等价）。
 *
 * 返回值：
 *   0 = DROP，1 = FORWARD_TO_CPU，2 = COPY_TO_CPU，3 = 只转发/仅告警；
 *   <0 = 非法（未知位，或多于一个去向动作）。
 *
 * 用途：上层在提交配置前自检，避免把非法动作发到 VPP。
 */
int vpp_sdk_laguard_action_classify(uint16_t actions);

/* 最近一次错误字符串（内部静态缓冲区，不需要释放）。 */
const char *vpp_sdk_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* VPP_SDK_H */
