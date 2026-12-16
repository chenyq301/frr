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

#include "vpp_sdk_types.h"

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

/*
 * 出厂默认值（供上层预填表单、reconcile 兜底）。
 * 调整：hold 1s / tombstone 5s / max-groups 8096 每线程；
 * expire-interval 50ms、max-frag 32、mtu-limit 9000 保持不变。
 */
#define VPP_SDK_LAGUARD_DEF_GROUP_TIMEOUT_MS   1000u
#define VPP_SDK_LAGUARD_DEF_TOMBSTONE_TTL_MS   5000u
#define VPP_SDK_LAGUARD_DEF_EXPIRE_INTERVAL_MS 50u
#define VPP_SDK_LAGUARD_DEF_MAX_GROUPS         8096u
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

/* ==================================================================
 * if 模块：port / subif / svi
 *
 * 设计文档：~/opencode/vpp-sdk/if/01-方案设计.md
 *
 * 对象模型：
 *   port  : 物理口（af_packet / DPDK / linux-cp），以 Linux 名为键；
 *   subif : VLAN 子接口，以 (父口 Linux 名, sub_id) 为键；
 *   svi   : VLAN 三层口（BVI + BD 绑定 + 接口地址），以 VLAN 为键。
 *
 * 通用约定：
 *   - 所有接口幂等：重复创建返回已有对象，重复删除视为成功；
 *   - 返回值：0 成功；负数为 VPP retval 或 -ENODEV/-EINVAL/-ENOSYS，
 *     -ENODEV 表示端口未映射或 VPP 未连接，-ENOSYS 表示 VPP 不支持；
 *   - 详细文本用 vpp_sdk_last_error()；
 *   - sw_if_index 只作为查询/后续调用参数，重建后可能变化，
 *     调用方应以逻辑名为键重新查询。
 * ================================================================== */

/* VLAN 子接口封装标签模式（对应 VPP sub_if_flags）。 */
enum vpp_sdk_subif_tag_mode {
	VPP_SDK_SUBIF_ONE_TAG = 1,	/* 802.1Q 单标签 */
	VPP_SDK_SUBIF_TWO_TAG = 2,	/* QinQ 双标签 */
};

/* 单条端口信息（vpp_sdk_port_get / dump 回调填充）。 */
struct vpp_sdk_port_info {
	char linux_name[32];		/* Linux 接口名，SDK 逻辑键 */
	char vpp_name[64];		/* VPP 接口名（af_packet 为 host-xx） */
	uint32_t sw_if_index;		/* VPP 顶层接口索引 */
	uint32_t parent_sw_if_index;	/* 顶层口 == sw_if_index */
	bool admin_up;			/* IFF ADMIN_UP */
	bool link_up;			/* 链路状态（只读） */
	uint32_t mtu;			/* L3 MTU（0 表示未上报） */
	bool is_l2;			/* 是否在 bridge domain 中 */
	uint16_t bd_id;			/* is_l2 时有效 */
};

/* 单条子接口信息（vpp_sdk_subif_get / dump 回调填充）。 */
struct vpp_sdk_subif_info {
	uint32_t parent_sw_if_index;	/* 父接口索引 */
	uint32_t sw_if_index;		/* 子接口索引 */
	uint32_t sub_id;		/* 子接口编号 */
	uint8_t tag_mode;		/* enum vpp_sdk_subif_tag_mode */
	uint16_t outer_vid;		/* 外层 VLAN */
	uint16_t inner_vid;		/* 内层 VLAN（QinQ） */
	uint32_t mtu;			/* L3 MTU */
	bool admin_up;
};

/* SVI 信息（vpp_sdk_svi_get 填充）。 */
struct vpp_sdk_svi_info {
	uint16_t vlan;			/* SVI VLAN */
	uint32_t bvi_sw_if_index;	/* BVI 接口索引 */
	uint32_t bd_id;			/* 所属 BD（== vlan） */
	bool bvi_in_bd;			/* BVI 角色是否已加入 BD */
	uint32_t mtu;
	bool admin_up;
	bool link_up;
	uint32_t ip4_table;		/* IPv4 VRF 表 */
	uint32_t ip6_table;		/* IPv6 VRF 表 */
	uint8_t mac[6];			/* BVI 接口 MAC（VPP l2_address；0=未取到） */
};

/* 回调：每个 port 一条；返回 false 时 SDK 停止遍历。 */
typedef bool (*vpp_sdk_port_cb_t)(const struct vpp_sdk_port_info *info,
				  void *arg);
/* 回调：每个 subif 一条；返回 false 时 SDK 停止遍历。 */
typedef bool (*vpp_sdk_subif_cb_t)(const struct vpp_sdk_subif_info *info,
				   void *arg);
/* 回调：每个 SVI 地址一条；addr 为 "a.b.c.d/len" 文本。 */
typedef void (*vpp_sdk_addr_cb_t)(uint16_t vlan, const char *addr,
				  void *arg);

/* ---------------- port ---------------- */

/**
 * 创建 af_packet host-interface（若已存在则复用）。
 *
 * 内部发送 af_packet_create_v3：
 *   - mode = ETHERNET；
 *   - host_if_name = Linux 名；VPP 侧命名为 host-<linux>；
 *   - 创建后接口默认 admin down，需要再调用 vpp_sdk_port_set_admin()。
 *
 * @param linux_name Linux 接口名，例如 "to-h9"；
 * @param sw_if_index 非 NULL 时返回创建的接口索引。
 * @return 0 成功；-EINVAL/-ENODEV/-ENOSYS/VPP retval。
 */
int vpp_sdk_port_create(const char *linux_name, uint32_t *sw_if_index);

/**
 * 删除 af_packet host-interface。
 *
 * 前提：该口已无子接口、不在任何 BD 中，否则 VPP 返回错误。
 * 不存在时视为成功。
 *
 * @return 0 / -ENODEV / VPP retval。
 */
int vpp_sdk_port_delete(const char *linux_name);

/**
 * 设置端口管理态（sw_interface_set_flags，只写 ADMIN_UP）。
 * @param up true=up，false=down。
 */
int vpp_sdk_port_set_admin(const char *linux_name, bool up);

/**
 * 设置端口 L3 MTU（L3/IP4/IP6/MPLS 同值）。
 * @param mtu 1500..9000，0 或超范围返回 -EINVAL。
 */
int vpp_sdk_port_set_mtu(const char *linux_name, uint32_t mtu);

/**
 * 使能/去使能端口上的 IPv4/IPv6 转发（sw_interface_ip4/6_enable_disable）。
 * IPv6 地址、ND 都要先 enable。
 */
int vpp_sdk_port_enable_ip(const char *linux_name, bool ipv6, bool enable);

/**
 * 查询端口信息（基于 sw_interface_dump）。
 * @param ifname Linux 名或 VPP 名；
 * @return 0 / -ENODEV / -EINVAL / -ENOENT。
 */
int vpp_sdk_port_get(const char *ifname, struct vpp_sdk_port_info *out);

/**
 * 遍历所有已映射端口。cb 返回 false 时提前结束。
 * @return 遍历的端口数；负数为错误。
 */
int vpp_sdk_port_dump(vpp_sdk_port_cb_t cb, void *arg);

/**
 * 取端口 sw_if_index；0 表示未映射。
 *
 * 与 vpp_sdk_port_mapped() 的区别：本函数直接返回索引，便于
 * 子接口/SVI 内部链路使用。
 */
uint32_t vpp_sdk_port_sw_if_index(const char *ifname);

/* ---------------- subif ---------------- */

/**
 * 创建（或复用）VLAN 子接口。
 *
 * 内部发送 create_subif：
 *   - sw_if_index = 父口索引；
 *   - sub_id      = 子接口编号；
 *   - sub_if_flags= ONE_TAG|EXACT_MATCH 或 TWO_TAG|EXACT_MATCH；
 *   - outer/inner_vlan_id 按 tag_mode 填充。
 * 创建后自动下发 MTU（父口 MTU）和 ADMIN_UP，避免 VPP 默认 0/ down。
 *
 * @param parent_name 父口 Linux 名；
 * @param sub_id 子接口编号（建议等于 VLAN）；
 * @param tag_mode enum vpp_sdk_subif_tag_mode；
 * @param outer_vid 外层 VLAN（1..4094）；
 * @param inner_vid 内层 VLAN（TWO_TAG 时有效，否则传 0）；
 * @param sw_if_index 返回子接口索引，可为 NULL。
 * @return 0 / -EINVAL / -ENODEV / -ENOSYS / VPP retval。
 */
int vpp_sdk_subif_create(const char *parent_name, uint32_t sub_id,
			 uint8_t tag_mode, uint16_t outer_vid,
			 uint16_t inner_vid, uint32_t *sw_if_index);

/**
 * 删除子接口（delete_subif，参数是子接口索引）。
 * 不存在时视为成功。
 */
int vpp_sdk_subif_delete(const char *parent_name, uint32_t sub_id);

/**
 * 查询子接口信息。
 * @return 0 / -ENOENT / -ENODEV。
 */
int vpp_sdk_subif_get(const char *parent_name, uint32_t sub_id,
		      struct vpp_sdk_subif_info *out);

/**
 * 按 (父口, sub_id, 外/内 VLAN) 反查子接口索引。
 * 父口传 NULL 表示不限。
 */
int vpp_sdk_subif_lookup(const char *parent_name, uint32_t sub_id,
			 uint16_t outer_vid, uint16_t inner_vid,
			 uint32_t *sw_if_index);

/**
 * 遍历子接口。parent_name 为 NULL 遍历全部。
 * @return 遍历数量；负数为错误。
 */
int vpp_sdk_subif_dump(const char *parent_name, vpp_sdk_subif_cb_t cb,
		       void *arg);

/**
 * 设置子接口 MTU（VPP 新建子接口 MTU 为 0，必须显式设置）。
 */
int vpp_sdk_subif_set_mtu(uint32_t sw_if_index, uint32_t mtu);

/** 设置子接口管理态。 */
int vpp_sdk_subif_set_admin(uint32_t sw_if_index, bool up);

/* ---------------- svi ---------------- */

/**
 * 创建（或复用）VLAN 三层接口。
 *
 * 步骤：
 *   1) bridge_domain_add_del_v2(is_add=true, bd_id=vlan)；
 *   2) bvi_create 生成 BVI；
 *   3) sw_interface_set_l2_bridge(bvi, bd_id=vlan, port_type=BVI)。
 *
 * @param vlan 1..4094；
 * @param bvi_sw_if_index 返回 BVI 索引。
 * @return 0 / -EINVAL / -ENODEV / -ENOSYS / VPP retval。
 */
int vpp_sdk_svi_create(uint16_t vlan, uint32_t *bvi_sw_if_index);

/**
 * 删除 SVI。
 *
 * 顺序：删除该 BVI 的全部地址 → 移出 BD（BVI 角色）→ bvi_delete。
 * 默认不删除 BD，BD 仍由 VLAN 模块管理。
 */
int vpp_sdk_svi_delete(uint16_t vlan);

/**
 * 查询 SVI 信息（BVI 索引、BD 归属、MTU、地址 VRF 等）。
 */
int vpp_sdk_svi_get(uint16_t vlan, struct vpp_sdk_svi_info *out);

/**
 * 给 SVI 添加地址（支持 IPv4/IPv6）。
 *
 * @param vlan SVI VLAN；
 * @param addr 文本地址，如 "10.0.0.1/24" 或 "2001:db8::1/64"。
 * @return 0；重复地址视为成功；-EINVAL 格式错误。
 */
int vpp_sdk_svi_add_addr(uint16_t vlan, const char *addr);

/** 删除 SVI 上一个地址。 */
int vpp_sdk_svi_del_addr(uint16_t vlan, const char *addr);

/**
 * 删除 SVI 全部地址（sw_interface_add_del_address del_all=true）。
 */
int vpp_sdk_svi_del_all_addr(uint16_t vlan);

/**
 * 设置 SVI 的 VRF 表（sw_interface_set_table）。
 * @param ipv6 false=IPv4，true=IPv6。
 */
int vpp_sdk_svi_set_table(uint16_t vlan, bool ipv6, uint32_t vrf_id);

/** 查询 SVI 的 VRF 表（sw_interface_get_table）。 */
int vpp_sdk_svi_get_table(uint16_t vlan, bool ipv6, uint32_t *vrf_id);

/** 设置 SVI MTU。 */
int vpp_sdk_svi_set_mtu(uint16_t vlan, uint32_t mtu);

/** 设置 SVI 管理态（BVI 只有 ADMIN_UP 可控）。 */
int vpp_sdk_svi_set_admin(uint16_t vlan, bool up);

/**
 * 设置/取消 SVI 去编号（sw_interface_set_unnumbered）。
 * @param peer_vlan 借用哪个 SVI 的地址。
 */
int vpp_sdk_svi_set_unnumbered(uint16_t vlan, uint16_t peer_vlan,
			       bool enable);

/**
 * 遍历 SVI 地址（ip_address_dump）。
 *
 * @param vlan SVI VLAN；
 * @param cb 每个地址回调一次，addr 为 "a.b.c.d/len" 文本；
 * @param arg 回调私有参数。
 * @return 地址数量；负数为错误。
 */
int vpp_sdk_svi_dump_addr(uint16_t vlan, vpp_sdk_addr_cb_t cb, void *arg);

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

/* ==================================================================
 * DdosGuard（抗 DoS/DDoS）
 *
 * 对应 VPP 插件：src/plugins/ddosguard。公共头不含任何 vapi 类型。
 * 使用顺序：vpp_sdk_init() -> available() -> global_set(enforce=off)
 *   -> if_set() -> victim_add() -> attack_set() -> alert_register()/poll()。
 * ================================================================== */

/* 检测点：取值与 ddosguard.api 的 ddosguard_attack 一致 */
#define VPP_SDK_DDOSGUARD_ATTACK_SYN_FLOOD_DST	  0
#define VPP_SDK_DDOSGUARD_ATTACK_UDP_FLOOD_DST	  1
#define VPP_SDK_DDOSGUARD_ATTACK_ICMP_FLOOD_DST	  2
#define VPP_SDK_DDOSGUARD_ATTACK_TCP_FLAGS_FLOOD_DST 3
#define VPP_SDK_DDOSGUARD_ATTACK_AMPLIFY_RESP_FLOOD 4
#define VPP_SDK_DDOSGUARD_ATTACK_SRC_FLOOD	  5
#define VPP_SDK_DDOSGUARD_ATTACK_CONN_RATE_SRC	  6
#define VPP_SDK_DDOSGUARD_ATTACK_UDP_PORT_FLOOD_DST 7
#define VPP_SDK_DDOSGUARD_ATTACK_MIXED_FLOOD_DST   8
#define VPP_SDK_DDOSGUARD_ATTACK_FRAG_FLOOD_DST	  9
#define VPP_SDK_DDOSGUARD_ATTACK_IP_PROTO_FLOOD_DST 10
#define VPP_SDK_DDOSGUARD_ATTACK_MAX		  11

/* 动作位：与 ddosguard.api 一致 */
#define VPP_SDK_DDOSGUARD_ACTION_NONE	   0x00u
#define VPP_SDK_DDOSGUARD_ACTION_ALERT	   0x01u
#define VPP_SDK_DDOSGUARD_ACTION_DROP	   0x02u
#define VPP_SDK_DDOSGUARD_ACTION_BLOCK	   0x04u
#define VPP_SDK_DDOSGUARD_ACTION_LIMIT	   0x08u
#define VPP_SDK_DDOSGUARD_ACTION_COPY_TO_CPU 0x10u
#define VPP_SDK_DDOSGUARD_ACTION_ALL	   0x1fu
#define VPP_SDK_DDOSGUARD_ACTION_DISPOSITION				 \
  (VPP_SDK_DDOSGUARD_ACTION_DROP | VPP_SDK_DDOSGUARD_ACTION_BLOCK |	 \
   VPP_SDK_DDOSGUARD_ACTION_LIMIT | VPP_SDK_DDOSGUARD_ACTION_COPY_TO_CPU)

/* enforce 三态 */
#define VPP_SDK_DDOSGUARD_ENFORCE_OFF	   0
#define VPP_SDK_DDOSGUARD_ENFORCE_MANUAL   1
#define VPP_SDK_DDOSGUARD_ENFORCE_FULL	   2

/* 前缀类别 */
#define VPP_SDK_DDOSGUARD_KIND_WHITELIST_SRC 0
#define VPP_SDK_DDOSGUARD_KIND_PROTECTED_SRC 1
#define VPP_SDK_DDOSGUARD_KIND_EXCLUDE_DST   2
#define VPP_SDK_DDOSGUARD_KIND_SERVICE_SRC   3

struct vpp_sdk_ddosguard_attack {
	uint8_t attack;
	uint8_t enabled;
	uint8_t actions;
	uint8_t pad;
	uint32_t threshold_pps;
	uint32_t window_ms;
	uint32_t block_time_s;
};

struct vpp_sdk_ddosguard_if {
	uint32_t sw_if_index;
	uint8_t enabled;
	uint8_t block_allowed;
};

struct vpp_sdk_ddosguard_global {
	uint8_t enforce;
	uint32_t alert_rate_per_s;
	uint32_t max_blocks;
	uint32_t limit_pps_src;
	uint32_t limit_pps_victim;
	uint32_t rule_ttl_s;
	uint32_t copy_pps;
};

struct vpp_sdk_ddosguard_block {
	uint32_t fib_index;
	uint8_t af;
	uint8_t plen;
	uint8_t manual;
	uint8_t pad;
	uint8_t addr[16];
	uint32_t attack_id;
	uint32_t expire_s;
	uint64_t blocked;
};

struct vpp_sdk_ddosguard_stats {
	uint8_t attack;
	uint64_t hits;
	uint64_t dropped;
	uint64_t limited;
	uint64_t blocked;
	uint64_t alerted;
	uint64_t alert_dropped;
};

struct vpp_sdk_ddosguard_alert {
	uint32_t sw_if_index;
	uint8_t attack;
	uint8_t actions;
	uint8_t proto;
	uint8_t pad;
	uint32_t fib_index;
	uint8_t victim[16];
	uint8_t src[16];
	uint32_t rate_pps;
	uint64_t ts_ms;
};

typedef void (*vpp_sdk_ddosguard_alert_cb_t)(
	const struct vpp_sdk_ddosguard_alert *ev, void *arg);
typedef void (*vpp_sdk_ddosguard_attack_cb_t)(
	const struct vpp_sdk_ddosguard_attack *cfg, void *arg);
typedef void (*vpp_sdk_ddosguard_block_cb_t)(
	const struct vpp_sdk_ddosguard_block *b, void *arg);

/* 能力 */
bool vpp_sdk_ddosguard_available(void);

/* 接口 */
int vpp_sdk_ddosguard_if_set(const char *ifname, uint32_t sw_if_index,
			     int enabled, int block_allowed);
int vpp_sdk_ddosguard_if_get(const char *ifname, uint32_t sw_if_index,
			     struct vpp_sdk_ddosguard_if *out);

/* 检测点配置 */
int vpp_sdk_ddosguard_attack_set(int attack,
				 const struct vpp_sdk_ddosguard_attack *cfg);
int vpp_sdk_ddosguard_attack_get(int attack,
				 struct vpp_sdk_ddosguard_attack *out);
int vpp_sdk_ddosguard_attack_dump(vpp_sdk_ddosguard_attack_cb_t cb,
				  void *arg);

/* victim：prefix 形如 "10.0.0.1/32" 或 "2001:db8::1/128" */
int vpp_sdk_ddosguard_victim_add(const char *prefix, uint32_t table_id);
int vpp_sdk_ddosguard_victim_del(const char *prefix, uint32_t table_id);

/* 前缀类：whitelist_src / protected_src / exclude_dst / service_src */
int vpp_sdk_ddosguard_prefix_add(int kind, const char *prefix,
				 uint32_t table_id);
int vpp_sdk_ddosguard_prefix_del(int kind, const char *prefix,
				 uint32_t table_id);

/* 人工封禁 */
int vpp_sdk_ddosguard_block_add(const char *addr, uint32_t table_id,
				uint32_t timeout_s, int manual);
int vpp_sdk_ddosguard_block_del(const char *addr, uint32_t table_id);
int vpp_sdk_ddosguard_block_dump(vpp_sdk_ddosguard_block_cb_t cb, void *arg);

/* 全局 / 统计 / 告警 */
int vpp_sdk_ddosguard_global_set(const struct vpp_sdk_ddosguard_global *g);
int vpp_sdk_ddosguard_global_get(struct vpp_sdk_ddosguard_global *g);
int vpp_sdk_ddosguard_stats_get(struct vpp_sdk_ddosguard_stats *stats,
				size_t *n);
int vpp_sdk_ddosguard_alert_register(vpp_sdk_ddosguard_alert_cb_t cb,
				     void *arg);
int vpp_sdk_ddosguard_poll(uint32_t timeout_ms);

/* 工具 */
const char *vpp_sdk_ddosguard_attack_name(int attack);
int vpp_sdk_ddosguard_attack_from_name(const char *name);
int vpp_sdk_ddosguard_action_classify(uint8_t actions);

/* ==================================================================
 * punt_policy（CPU 协议栈保护：l2-punt 上送按协议 reason 限速 + 告警）
 *
 * 对应 VPP 插件 src/plugins/punt-policy（punt_policy_plugin.so）。
 * reason（u16）：
 *   0..7    知名协议（bpdu/lacp/eapol/lldp/ptp/arp/other/reserved）
 *   8..64   预留（未来知名协议）
 *   65..320 自定义 reason（由 vpp_sdk_packet_class_dst_add_reason() 为
 *           自定义 OTHER 规则分配，用于该规则的限速/统计/告警）
 *
 * 两级限速：
 *   - global：所有 reason 上送 CPU 的总速率（global_pps/global_burst），
 *     默认 0=关闭；
 *   - reason：每个 reason 自己的速率（pps/burst，0=不限速）。
 * 超过 pps 的报文被 drop（COPY 丢副本原帧转发；REDIRECT 丢原帧不回弧）
 * 并按 alert_pps 限频发告警（携带 alert_reason 告警原因 + reason_name 协议名）。
 *
 * 使用顺序：
 *   1) vpp_sdk_init()；
 *   2) vpp_sdk_punt_policy_available() 探测插件（缺失时 API 返回 -ENOSYS）；
 *   3) vpp_sdk_punt_policy_global_set()/reason_set() 配置；
 *   4) 告警：vpp_sdk_punt_policy_alert_register() + vpp_sdk_punt_policy_alert_poll()。
 *
 * 设计文档：~/opencode/lldp/punt-policy/02-vpp-sdk-punt_policy-API设计.md
 * ================================================================== */

/* reason（与 VPP l2_punt / punt_policy 常量一致；u16） */
#define VPP_SDK_PUNT_POLICY_REASON_BPDU     0
#define VPP_SDK_PUNT_POLICY_REASON_LACP     1
#define VPP_SDK_PUNT_POLICY_REASON_EAPOL    2
#define VPP_SDK_PUNT_POLICY_REASON_LLDP     3
#define VPP_SDK_PUNT_POLICY_REASON_PTP      4
#define VPP_SDK_PUNT_POLICY_REASON_ARP      5
#define VPP_SDK_PUNT_POLICY_REASON_OTHER    6
/* 7=FWD_CPU、8=IP_EXCEPTION：IP 路由 CPU nexthop 上送的 punt reason
 * （与 VPP punt-policy 的 PUNT_POLICY_REASON_FWD_CPU / IP_EXCEPTION 一致） */
#define VPP_SDK_PUNT_POLICY_REASON_FWD_CPU      7
#define VPP_SDK_PUNT_POLICY_REASON_IP_EXCEPTION 8
/* 兼容旧名：7 过去为保留位，现由 FWD_CPU 占用；保留位从 9 开始 */
#define VPP_SDK_PUNT_POLICY_REASON_RESERVED 9
#define VPP_SDK_PUNT_POLICY_REASON_CUSTOM_BASE 65
#define VPP_SDK_PUNT_POLICY_REASON_CUSTOM_END 321

/* 颜色（报文/策略颜色标记） */
#define VPP_SDK_PUNT_POLICY_COLOR_NONE     0
#define VPP_SDK_PUNT_POLICY_COLOR_GREEN    1
#define VPP_SDK_PUNT_POLICY_COLOR_YELLOW   2
#define VPP_SDK_PUNT_POLICY_COLOR_RED      3
#define VPP_SDK_PUNT_POLICY_COLOR_MAX      4

/* 优先级（0 最高，7 最低） */
#define VPP_SDK_PUNT_POLICY_PRIO_MIN       0
#define VPP_SDK_PUNT_POLICY_PRIO_MAX       7

/* 超限动作（本期固定 DROP；字段保留） */
#define VPP_SDK_PUNT_POLICY_OVER_DROP      0
#define VPP_SDK_PUNT_POLICY_OVER_FWD       1

/* 告警原因（payload.alert_reason） */
#define VPP_SDK_PUNT_POLICY_ALERT_RATE_EXCEEDED   1
#define VPP_SDK_PUNT_POLICY_ALERT_BURST_EXCEEDED  2
#define VPP_SDK_PUNT_POLICY_ALERT_COLOR_RED       3

/* reason_set 的字段更新掩码（与 VPP PUNT_POLICY_F_* 一致） */
#define VPP_SDK_PUNT_POLICY_F_PPS          (1u << 0)
#define VPP_SDK_PUNT_POLICY_F_BURST        (1u << 1)
#define VPP_SDK_PUNT_POLICY_F_COLOR        (1u << 2)
#define VPP_SDK_PUNT_POLICY_F_PRIORITY     (1u << 3)
#define VPP_SDK_PUNT_POLICY_F_OVER_LIMIT   (1u << 4)
#define VPP_SDK_PUNT_POLICY_F_ALERT        (1u << 5)
#define VPP_SDK_PUNT_POLICY_F_ALERT_PPS    (1u << 6)
#define VPP_SDK_PUNT_POLICY_F_DROP_PPS     (1u << 7)
#define VPP_SDK_PUNT_POLICY_F_COLOR_EN     (1u << 8)
#define VPP_SDK_PUNT_POLICY_F_ALL          0x1ffu

/*
 * 默认值（SDK 单一来源；vpp_sdk_init() 后自动下发 global 默认，
 * 用于协议风暴场景保护协议软件本身）：
 *   global_pps=500  : 所有 reason 上送 CPU 的总速率上限（包/秒）。
 *                     控制协议常态合计通常 < 300pps（BPDU ~2pps/口、
 *                     LLDP/LACP ~1pps/口），500pps 留有余量且对 CPU 安全。
 *   global_burst=1000: 全局令牌桶容量（包）= 500pps 下约 2 秒的稳态量，
 *                     用于吸收重启后/多协议同时抖动的小突发；不宜过大，
 *                     否则风暴时会先放行 burst 个包再把客户端 socket 打满。
 *   per-reason 初始值（bps 见各常量）：
 *     bpdu 150/32, lacp 150/32, lldp 100/16, eapol 100/16,
 *     ptp 50/8, arp 200/32, other 100/16, reserved 0/0；
 *     8..320（预留/自定义）全 0（不限速、不告警）。
 *     合计 850 > global 500：单协议风暴最多占自己那份，不会把总配额
 *     全部吃光（防止 BPDU/LACP 被 ARP 风暴饿死）。
 *   alert_pps 默认 10（每秒最多 10 条告警）。
 * 注意：上层可用 vpp_sdk_punt_policy_global_set()/reason_set() 覆盖；
 *       vpp_sdk_punt_policy_defaults_apply() 恢复为上述默认值。
 */
#define VPP_SDK_PUNT_POLICY_DEF_GLOBAL_PPS   500u
#define VPP_SDK_PUNT_POLICY_DEF_GLOBAL_BURST 1000u
#define VPP_SDK_PUNT_POLICY_DEF_PPS          1000u	/* 历史常量，保留兼容 */
#define VPP_SDK_PUNT_POLICY_DEF_BURST        128u
#define VPP_SDK_PUNT_POLICY_DEF_ALERT_PPS    10u
/* per-reason 初始值（SDK 默认表） */
#define VPP_SDK_PUNT_POLICY_DEF_BPDU_PPS   150u
#define VPP_SDK_PUNT_POLICY_DEF_BPDU_BURST 32u
#define VPP_SDK_PUNT_POLICY_DEF_LACP_PPS   150u
#define VPP_SDK_PUNT_POLICY_DEF_LACP_BURST 32u
#define VPP_SDK_PUNT_POLICY_DEF_EAPOL_PPS  100u
#define VPP_SDK_PUNT_POLICY_DEF_EAPOL_BURST 16u
#define VPP_SDK_PUNT_POLICY_DEF_LLDP_PPS   100u
#define VPP_SDK_PUNT_POLICY_DEF_LLDP_BURST 16u
#define VPP_SDK_PUNT_POLICY_DEF_PTP_PPS    50u
#define VPP_SDK_PUNT_POLICY_DEF_PTP_BURST  8u
#define VPP_SDK_PUNT_POLICY_DEF_ARP_PPS    200u
#define VPP_SDK_PUNT_POLICY_DEF_ARP_BURST  32u
#define VPP_SDK_PUNT_POLICY_DEF_OTHER_PPS  100u
#define VPP_SDK_PUNT_POLICY_DEF_OTHER_BURST 16u

/* 全局配置（get/set 共用） */
struct vpp_sdk_punt_policy_global {
	uint8_t enabled;        /* 0=关闭限速（policy 旁路） */
	uint8_t alert_enable;   /* 0=关闭全部告警（drop 照常） */
	uint16_t _pad;
	uint32_t global_pps;    /* 所有 reason 合计的总上送速率（pps）；0=关闭 */
	uint32_t global_burst;  /* 0 时取 global_pps */
};

/* 单 reason 策略（get/set 共用；全部字段可配） */
struct vpp_sdk_punt_policy_reason {
	uint16_t reason;        /* 0..7 知名；8..64 预留；65..320 自定义 */
	uint8_t color;          /* VPP_SDK_PUNT_POLICY_COLOR_* */
	uint8_t priority;       /* 0..7，越小越优先 */
	uint8_t over_limit;     /* VPP_SDK_PUNT_POLICY_OVER_*（本期固定 DROP） */
	uint8_t alert_enable;   /* 超限时是否发告警 */
	uint8_t color_enable;   /* 1=按颜色分桶限速（green 全额/yellow 半额/red 1/10） */
	uint8_t _pad;
	uint32_t pps;           /* 允许上送速率（包/秒）；0=不限速 */
	uint32_t burst;         /* 令牌桶深度；0 时取 pps */
	uint32_t alert_pps;     /* 告警限频（条/秒）；0=默认 10 */
	uint32_t drop_pps;      /* 预留 */
};

/* 单 reason 统计（stat_dump 返回） */
struct vpp_sdk_punt_policy_stat {
	uint16_t reason;
	uint8_t color;
	uint8_t priority;
	uint32_t sw_if_index;   /* 0=聚合（接口维度预留） */
	uint32_t pps;           /* 当前配置 pps */
	uint32_t burst;
	uint64_t passed;        /* 通过的报文数 */
	uint64_t limited;       /* 超限（被限速）报文数 */
	uint64_t dropped;       /* 被丢弃报文数 */
	uint64_t alerted;       /* 已发告警条数 */
	uint64_t tokens_x1000;  /* 当前令牌数 ×1000（诊断） */
};

/* 告警事件（SDK 内部拷贝，回调/poll 返回后由 SDK 管理） */
struct vpp_sdk_punt_policy_alert {
	uint16_t reason;             /* 协议 reason 0..320（65..320=自定义） */
	uint8_t alert_reason;        /* 告警原因 VPP_SDK_PUNT_POLICY_ALERT_* */
	uint8_t color;               /* 该 reason 策略颜色 */
	uint8_t priority;            /* 该 reason 策略优先级 */
	char reason_name[16];        /* 协议名："bpdu"/.../"custom" */
	uint32_t sw_if_index;        /* 观测到超限的接口 */
	uint32_t cfg_pps;            /* 配置的 pps 上限 */
	uint32_t observed_pps;       /* 本周期观测到的上送请求速率 */
	uint32_t dropped;            /* 本周期丢弃数 */
	uint32_t duration_ms;        /* 连续超限持续时间 */
	uint64_t ts_ms;              /* VPP 侧时间戳（毫秒） */
};

typedef void (*vpp_sdk_punt_policy_alert_cb_t)(
	const struct vpp_sdk_punt_policy_alert *alert, void *arg);

/* ---- 名称/工具（纯逻辑，不依赖 VPP，可单测） ---- */
/* 协议名：0..7 知名/预留；8..320 返回 "custom"（自定义/预留槽）；
 * 越界返回 "unknown"（与 VPP punt_policy_reason_name 一致）。 */
const char *vpp_sdk_punt_policy_reason_name(int reason);
const char *vpp_sdk_punt_policy_color_name(int color);
const char *vpp_sdk_punt_policy_alert_reason_name(int alert_reason);
/* 协议名反查：0..7；未知名返回 -1 */
int vpp_sdk_punt_policy_reason_from_name(const char *name);
/* 颜色名反查：0..3；未知返回 -1 */
int vpp_sdk_punt_policy_color_from_name(const char *name);

/* ---- 生命周期 ---- */
/* 插件是否可用（连接成功且 punt_policy 消息能力探测通过）。 */
bool vpp_sdk_punt_policy_available(void);

/* ---- 全局配置（限制所有 reason 上送 CPU 的总速率） ---- */
int vpp_sdk_punt_policy_global_set(const struct vpp_sdk_punt_policy_global *g);
int vpp_sdk_punt_policy_global_get(struct vpp_sdk_punt_policy_global *g);

/* ---- 每 reason 策略（限制该 reason 报文的上送速率） ---- */
/**
 * reason_set：设置某 reason 策略，按 mask 部分/全量更新。
 * @param reason  reason（0..7；8..64 预留；65..320 自定义）
 * @param cfg     策略字段（仅 mask 置位字段生效；mask==0 时全量）
 * @param mask    VPP_SDK_PUNT_POLICY_F_*；0 = F_ALL
 * 返回 0 / -EINVAL（参数非法，不下发）/ -ENOSYS / VPP retval。
 * 幂等：合并后与影子一致时不发 VAPI。
 */
int vpp_sdk_punt_policy_reason_set(uint16_t reason,
	const struct vpp_sdk_punt_policy_reason *cfg, uint32_t mask);
int vpp_sdk_punt_policy_reason_get(uint16_t reason,
	struct vpp_sdk_punt_policy_reason *out);
/* 取默认策略（纯本地；SDK 单一来源默认表）与恢复默认 */
void vpp_sdk_punt_policy_reason_default(uint16_t reason,
	struct vpp_sdk_punt_policy_reason *out);
int vpp_sdk_punt_policy_reason_reset(uint16_t reason);
int vpp_sdk_punt_policy_defaults_apply(void);

/* ---- 统计 ---- */
/**
 * 统计 dump（VAPI punt_policy_stat_dump stream）。
 * @param reason      0..320 指定单一 reason；0xffff=全部（返回 321 条）
 * @param sw_if_index 0=全部（当前为聚合，预留）
 * @param out         输出数组
 * @param max         out 容量（条）
 * @param n_out       实际返回条数（可为 NULL）
 * 容量不足时截断不报错（n_out=实际条数）。
 */
int vpp_sdk_punt_policy_stat_dump(uint16_t reason, uint32_t sw_if_index,
	struct vpp_sdk_punt_policy_stat *out, size_t max, size_t *n_out);

/* ---- 告警 ---- */
int vpp_sdk_punt_policy_alert_register(vpp_sdk_punt_policy_alert_cb_t cb,
	void *arg);
int vpp_sdk_punt_policy_alert_subscribe(bool enable);
/**
 * 轮询取告警事件（非阻塞取队列；timeout_ms>0 时先 dispatch 等待）。
 * 若注册了 cb，每条先回调 cb 再写入 out（两者都给）。
 * @param out    输出数组（可为 NULL 当只用 cb）
 * @param max    out 容量
 * @param n_out  实际条数
 * @return 0 成功；-EINVAL；-ENOSYS。
 */
int vpp_sdk_punt_policy_alert_poll(struct vpp_sdk_punt_policy_alert *out,
	size_t max, size_t *n_out, uint32_t timeout_ms);
void vpp_sdk_punt_policy_alert_stats(uint64_t *rx, uint64_t *dropped);

/* ---- reconcile（VPP 重连/重启后按影子重放） ---- */
int vpp_sdk_punt_policy_reconcile(void);

/* ================================================================== */
/* Stats：stat segment 读取（ACL/policer 计数）                        */
/*                                                                    */
/* 注意：本模块走共享内存（/run/vpp/stats.sock），不依赖 api.sock。    */
/*       依赖 libvppapiclient，而不是 libvapiclient。                  */
/* 设计：~/opencode/vpp-sdk/stats/01-方案设计.md v1.6                 */
/* ================================================================== */

typedef enum {
	VPP_SDK_STAT_SCALAR = 0,	/* double，仅 packets 有意义 */
	VPP_SDK_STAT_COUNTER,		/* 仅包数 */
	VPP_SDK_STAT_COMBINED,		/* 包数 + 字节 */
} vpp_sdk_stat_type_t;

typedef struct {
	vpp_sdk_stat_type_t type;
	uint64_t packets;	/* 所有线程求和 */
	uint64_t bytes;
	uint32_t n_threads;
	uint32_t n_elements;	/* 向量长度 */
} vpp_sdk_stat_value_t;

/* 生命周期。socket_path 为 NULL 时依次取
 * $VPP_SDK_STATS_SOCKET、/run/vpp/stats.sock。 */
int vpp_sdk_stats_init(const char *socket_path);
void vpp_sdk_stats_fini(void);
bool vpp_sdk_stats_is_ready(void);
/* 强制重建目录缓存（VPP 重启后调用）。 */
int vpp_sdk_stats_refresh(void);

/* 读取。错误码：
 *   -EINVAL 参数/正则非法；-ENOENT 名字不存在；-ENODEV 未初始化；
 *   -ERANGE 元素下标越界；-EFAULT 内部目录索引非法（N-1 防护）；
 *   -EPROTO 段布局版本不匹配；-EAGAIN 目录持续变化。 */
int vpp_sdk_stats_get(const char *name, vpp_sdk_stat_value_t *out);
int vpp_sdk_stats_get_index(const char *name, uint32_t index,
			    vpp_sdk_stat_value_t *out);

typedef void (*vpp_sdk_stats_cb)(const char *name, uint32_t index,
				 const vpp_sdk_stat_value_t *v, void *arg);
/*
 * 按正则前缀遍历。
 * 回调在持锁期间执行：不得回调本模块 API，且应保持在微秒级
 * （O-1 结论）。回调返回非 0 提前终止。
 */
int vpp_sdk_stats_walk(const char *prefix, vpp_sdk_stats_cb cb, void *arg);
/* 同上，额外返回被跳过的越界目录项数（P1-2）。 */
int vpp_sdk_stats_walk_ex(const char *prefix, vpp_sdk_stats_cb cb, void *arg,
			  uint32_t *skipped);

/* ACL / policer 便捷封装 */
int vpp_sdk_stats_acl_rule(uint32_t acl_index, uint32_t rule_idx,
			   uint64_t *packets, uint64_t *bytes);
int vpp_sdk_stats_policer(uint32_t policer_idx, uint64_t conform[2],
			  uint64_t exceed[2], uint64_t violate[2]);

/* ---- 计数开关（binary API，归 stats 模块，见设计 §4.2） ---- */
int vpp_sdk_stats_enable_acl_counters(bool enable);

/* ---- 快照与差值（见设计 §4.4） ---- */
typedef struct {
	uint32_t object_index;	/* ACL 索引或 policer 索引 */
	uint32_t rule_idx;	/* 规则号；policer 为 0/1/2 */
	uint32_t is_policer;	/* 0 = ACL，1 = policer（v1.6：消除索引空间歧义） */
	uint64_t generation;	/* 配置内容指纹（64 位） */
	uint32_t sdk_revision;	/* 经 SDK 的写入次数；0 = 未知 */
	uint64_t packets;
	uint64_t bytes;
} vpp_sdk_counter_t;

/*
 * ACL 快照。
 *   out == NULL        → 只返回所需条数（*n_out），返回 0
 *   max_out < 所需条数  → 不写任何条目，*n_out = 所需条数，返回 -ENOSPC
 * 返回：0 / -ENOTSUP（无法取指纹）/ -ENOENT / -ENOSPC / -EAGAIN
 */
int vpp_sdk_stats_acl_snapshot(uint32_t acl_index, vpp_sdk_counter_t *out,
			       uint32_t max_out, uint32_t *n_out);

int vpp_sdk_stats_policer_snapshot(uint32_t policer_idx,
				   vpp_sdk_counter_t out[3],
				   uint32_t *n_out);

/*
 * 求差（v1.6：allowlist 模型，默认 fail-closed）。
 *
 * allow_unsafe = false 时，只对"可证明无外部重置"的对象给差值：
 *   ① 该对象在【写入白名单】中（唯一写入方为本 SDK 进程），且
 *   ② before/after 的 sdk_revision 均非 0 且相等。
 * 其余情况一律返回 -EPERM —— 因为 CLI/其他客户端以相同配置重建时，
 * 配置指纹与 revision 都不变，SDK 侧【没有任何数据】能排除该重置。
 * 这不是"能检测但没做"，而是"物理上不可观测"，故默认拒绝。
 *
 * 白名单由 vpp_sdk_stats_claim_exclusive_write() 声明，通常由 ACL/policer
 * 模块在自己是唯一写入方时调用一次。
 *
 * delta 容量（P2-3）：delta 最多写入 n_after 项。调用方必须保证 capacity
 *   >= n_after；本函数在 capacity 不足时返回 -ENOSPC 且不写入。
 *
 * 返回：0 / -EINVAL / -EPERM / -ENOSPC。
 */
int vpp_sdk_stats_delta(const vpp_sdk_counter_t *before, uint32_t n_before,
			const vpp_sdk_counter_t *after, uint32_t n_after,
			vpp_sdk_counter_t *delta, uint32_t capacity,
			uint32_t *n_delta, bool allow_unsafe);

/*
 * 声明"本对象只由本 SDK 进程写入"（v1.6）。
 * 仅在调用方确实能保证没有其他客户端改该对象时调用。
 * is_policer=false 表示 ACL。
 */
int vpp_sdk_stats_claim_exclusive_write(bool is_policer, uint32_t index);

/* 通知：对象已被本 SDK 写入（P1-1，供 ACL/policer 模块调用）。 */
int vpp_sdk_stats_note_write(bool is_policer, uint32_t index);
/* 返回 0 成功；-EINVAL 参数非法；-ENOSPC 记录表已满。 */

/* ==================================================================
 * route / nbr 模块（VRF / FIB / 邻居）
 *
 * 设计文档：~/opencode/vpp-sdk/route/03-vpp-sdk-route-nbr设计.md
 *
 * 对象模型：
 *   table : IP 表（VRF），键 = (table_id, ipv6)；
 *   route : 前缀路由，键 = (table_id, ipv6, prefix)，路径集整体替换；
 *   nbr   : 邻居（IPv4=ARP，IPv6=ND），键 = (ipv6, ip, sw_if_index)。
 *
 * 通用约定：
 *   - table_id = 0 是默认表，永远存在且不可删除；
 *   - 前缀必须"主机位为 0"（如 10.1.0.0/24），否则返回 -EINVAL；
 *   - 所有接口幂等：重复 set 视为覆盖，重复 del 视为成功；
 *   - 返回值：0 成功；-EINVAL 参数非法；-ENODEV VPP 未连接；
 *     -ENOSYS 当前 VPP 不支持；-ENOENT 查询不到；其余为 VPP retval。
 * ================================================================== */

/* 单条路由最多路径数（ECMP）。与 HSAI_ROUTE_MAX_PATHS 保持一致。 */
#define VPP_SDK_ROUTE_MAX_PATHS 8

/* 路径类型（fib_path_type 的子集）。 */
enum vpp_sdk_path_type {
	VPP_SDK_PATH_NORMAL = 0,	/* 正常转发（需 nh） */
	VPP_SDK_PATH_DROP = 1,		/* 丢弃（blackhole） */
	VPP_SDK_PATH_LOCAL = 2,		/* 本机接收（VPP 自动生成） */
	VPP_SDK_PATH_ICMP_UNREACH = 3,	/* 回 ICMP 不可达 */
	VPP_SDK_PATH_ICMP_PROHIBIT = 4,	/* 回 ICMP 禁止 */
};

/* 邻居标志（映射 ip_neighbor_flags）。 */
#define VPP_SDK_NBR_F_STATIC (1u << 0)	/* 静态：接口 down 不清除 */
#define VPP_SDK_NBR_F_NO_FIB (1u << 1)	/* 不生成主机路由 */

/* 一条转发路径。 */
struct vpp_sdk_route_path {
	enum vpp_sdk_path_type type;	/* 默认 NORMAL */
	char nh[64];			/* 下一跳地址文本；NORMAL 必填 */
	uint32_t sw_if_index;		/* 出接口；0 = 由 VPP 递归解析 */
	uint8_t weight;			/* ECMP 权重，0 视为 1 */
	uint8_t preference;		/* 优先级，默认 0 */
};

/* 单条路由信息（route_get / route_dump 填充）。 */
struct vpp_sdk_route_info {
	uint32_t table_id;
	bool ipv6;
	char prefix[64];		/* "10.1.0.0/24" / "2001:db8::/64" */
	uint8_t n_paths;
	struct vpp_sdk_route_path paths[VPP_SDK_ROUTE_MAX_PATHS];
	uint32_t stats_index;		/* VPP 统计索引（只读） */
};

/* 单条邻居信息（nbr_get / nbr_dump 填充）。 */
struct vpp_sdk_nbr_info {
	uint32_t table_id;		/* 出接口所在 VRF */
	bool ipv6;
	char ip[64];			/* 邻居地址文本 */
	uint8_t mac[6];
	uint32_t sw_if_index;
	uint8_t flags;			/* VPP_SDK_NBR_F_* */
	double age;			/* 老化秒（仅 dump） */
};

/* 路由遍历回调：返回 false 停止遍历。 */
typedef bool (*vpp_sdk_route_cb_t)(const struct vpp_sdk_route_info *r,
				   void *arg);
/* 邻居遍历回调：返回 false 停止遍历。 */
typedef bool (*vpp_sdk_nbr_cb_t)(const struct vpp_sdk_nbr_info *n, void *arg);

/* ---------------- table（VRF） ---------------- */

/**
 * 创建（或复用）IP 表。table_id=0 直接返回 0。
 * @param name 表名（可 NULL，VPP 自动命名）。
 */
int vpp_sdk_table_add(uint32_t table_id, bool ipv6, const char *name);

/** 删除 IP 表。table_id=0 返回 -EINVAL；表非空 VPP 返回错误。 */
int vpp_sdk_table_del(uint32_t table_id, bool ipv6);

/** 查询表是否存在（table_id=0 恒存在）。 */
int vpp_sdk_table_exists(uint32_t table_id, bool ipv6, bool *exists);

/* ---------------- route（FIB） ---------------- */

/**
 * 设置路由（upsert，路径集整体替换）。
 *
 * @param table_id 目标 VRF；
 * @param ipv6     true=IPv6；
 * @param prefix   前缀文本，如 "10.1.0.0/24"（主机位必须为 0）；
 * @param paths    路径数组，1..VPP_SDK_ROUTE_MAX_PATHS 项；
 * @param n_paths  路径数量。
 */
int vpp_sdk_route_set(uint32_t table_id, bool ipv6, const char *prefix,
		      const struct vpp_sdk_route_path *paths, uint8_t n_paths);

/** 删除路由（删除该前缀全部路径）。不存在视为成功。 */
int vpp_sdk_route_del(uint32_t table_id, bool ipv6, const char *prefix);

/** 查询单条路由。不存在返回 -ENOENT；out 可为 NULL。 */
int vpp_sdk_route_get(uint32_t table_id, bool ipv6, const char *prefix,
		      struct vpp_sdk_route_info *out);

/** 遍历某表全部路由。返回条数（>=0）或负错误。 */
int vpp_sdk_route_dump(uint32_t table_id, bool ipv6,
		       vpp_sdk_route_cb_t cb, void *arg);

/**
 * 删除表中全部非本机（LOCAL）路由。
 * VPP 内建的 0.0.0.0/0 drop 与接口地址的 /32 local 不会被删除。
 */
int vpp_sdk_route_flush(uint32_t table_id, bool ipv6);

/* ---------------- nbr（ARP / ND） ---------------- */

/**
 * 设置（upsert）静态邻居。
 *
 * @param table_id    仅用于校验/填充（不进入报文）；
 * @param ipv6        true=ND，false=ARP；
 * @param ip          邻居地址文本；
 * @param mac         邻居 MAC（6 字节，不可全 0）；
 * @param sw_if_index 出接口（HSAI 的 gport），**必需**；
 * @param flags       VPP_SDK_NBR_F_*。
 */
int vpp_sdk_nbr_set(uint32_t table_id, bool ipv6, const char *ip,
		    const uint8_t mac[6], uint32_t sw_if_index, uint8_t flags);

/** 删除邻居。sw_if_index 必需且须与添加时一致。不存在视为成功。 */
int vpp_sdk_nbr_del(bool ipv6, const char *ip, uint32_t sw_if_index);

/** 查询单条邻居。不存在返回 -ENOENT。 */
int vpp_sdk_nbr_get(bool ipv6, const char *ip, uint32_t sw_if_index,
		    struct vpp_sdk_nbr_info *out);

/**
 * 遍历邻居。
 * @param sw_if_index_scope 接口索引；0xFFFFFFFF 表示全部接口。
 */
int vpp_sdk_nbr_dump(bool ipv6, uint32_t sw_if_index_scope,
		     vpp_sdk_nbr_cb_t cb, void *arg);

/* ---------------- 接口属性（if 模块补充） ---------------- */

/**
 * 使能/关闭接口的 IPv4 或 IPv6。
 * IPv6 使能会生成 link-local；关闭会清掉该接口全部 IPv6 地址。
 * 由 FRR 的 "ipv6 enable" CLI 触发，SDK 不隐式调用。
 */
int vpp_sdk_if_set_ip_enable(uint32_t sw_if_index, bool ipv6, bool up);

/** 把接口绑定到指定 VRF（sw_interface_set_table）。 */
int vpp_sdk_if_set_table(uint32_t sw_if_index, bool ipv6, uint32_t table_id);

/** 查询接口所属 VRF（sw_interface_get_table）。 */
int vpp_sdk_if_get_table(uint32_t sw_if_index, bool ipv6, uint32_t *table_id);

/**
 * 给任意接口（物理口 / 子接口 / SVI）添加或删除 IP 地址。
 *
 * @param sw_if_index 接口索引；
 * @param addr        CIDR 文本，如 "10.0.0.1/24"；
 * @param is_add      true=添加，false=删除；
 * @param del_all     true=删除该接口全部地址（忽略 addr，仅 is_add=false 时有效）。
 *
 * 返回：0 成功；-EINVAL 参数/格式错误；-ENODEV VPP 未连接；
 *       重复添加按幂等成功处理（VPP 的 ADDRESS_IN_USE 被吞掉）。
 */
int vpp_sdk_if_add_del_addr(uint32_t sw_if_index, const char *addr,
			    bool is_add, bool del_all);

/* ==================================================================
 * packet 模块：L2 控制报文上送 / 下发
 *
 * 设计文档：~/opencode/vpp-sdk/packet/07、09、11
 * 插件：~/vpp/code/vpp-26.10/src/plugins/l2-punt/
 *
 * 通道：
 *   上行  VPP l2-punt 插件 -> Unix datagram -> SDK 收包线程 -> 回调
 *   下行  模式 A（直发）/ 模式 B（VPP 正常处理），用 flags 区分
 *
 * 报文格式（与 core punt 一致）：
 *   struct { u32 sw_if_index; u32 action; } (8 字节) + 完整以太帧
 *
 * 生命周期：
 *   - 收包线程随进程存活，**不提供 rx_stop**（决策 2026-12-14）；
 *   - 线程在 vpp_sdk_fini() 中随 SDK 一起回收；
 *   - 注册由插件在客户端断连时自动清理。
 * ================================================================== */

/* 单条报文最大长度（与 HSL_PACKET_MAX_FRAME 一致）。 */
#define VPP_SDK_PKT_MAX_FRAME 2048

/* 报文分类（与 HSL hsl_pkt_class / 插件 l2_punt_class 数值一致）。 */
enum vpp_sdk_pkt_class {
	VPP_SDK_PKT_BPDU = 0,	/* STP/RSTP/MSTP：802.3 + LLC DSAP 0x42 */
	VPP_SDK_PKT_LACP = 1,	/* 0x8809 */
	VPP_SDK_PKT_EAPOL = 2,	/* 0x888E */
	VPP_SDK_PKT_LLDP = 3,	/* 0x88CC */
	VPP_SDK_PKT_PTP = 4,	/* 0x88F7 */
	VPP_SDK_PKT_ARP = 5,	/* 0x0806（预留） */
	VPP_SDK_PKT_OTHER = 6,	/* 自定义 */
	VPP_SDK_PKT_CLASS_MAX = 7,
};

/* 自定义 reason 编号（绑定到 OTHER 自定义规则；u16）：
 *   0..7   知名协议 reason（与 enum vpp_sdk_pkt_class 对齐，7 预留）
 *   8..64  预留（未来知名协议扩展）
 *   65..320 自定义 reason（packet_class_dst_add_reason 分配并返回）
 * 与 VPP l2_punt.h L2_PUNT_REASON_* 一致。 */
#define VPP_SDK_PKT_REASON_CUSTOM_BASE 65
#define VPP_SDK_PKT_REASON_CUSTOM_COUNT 256
#define VPP_SDK_PKT_REASON_CUSTOM_MAX 321

/* IP 路由 CPU nexthop 上送的 punt-policy reason（7=FWD_CPU、8=IP_EXCEPTION），
 * 与 VPP punt-policy 插件的 reason 编号及 vpp_pkt_desc.action=6/7 对应：
 *   FWD_CPU      : /32 本机路由命中，报文送 CPU 交内核（action=6）
 *   IP_EXCEPTION : 网段路由命中（网段内非本机地址/ARP miss），
 *                  报文送 CPU 触发 ARP request（action=7） */
#define VPP_SDK_PKT_REASON_FWD_CPU 7
#define VPP_SDK_PKT_REASON_IP_EXCEPTION 8

/* punt_policy 的 reason 最大值（0..320；含知名 0..7 与自定义 65..320） */
#define VPP_SDK_PUNT_POLICY_REASON_MAX 321
#define VPP_SDK_PUNT_POLICY_REASON_CUSTOM_BASE 65
#define VPP_SDK_PUNT_POLICY_REASON_CUSTOM_COUNT 256

/*
 * 处理动作（与 HSL hsl_pkt_action / VPP l2_punt_action 一致）。
 *
 * 语义（per-port × reason 配置）：
 *   FWD            直通，不上送（正常转发）；
 *   DROP           丢弃，不上送；
 *   COPY           = COPY_TO_CPU：数据面继续转发，同时复制一份送 CPU；
 *   REDIRECT       只送 CPU，原帧不再转发（旧语义，兼容保留）；
 *   EXCEPTION      协议/异常报文上 CPU（最高优先级，受 punt-policy 限速）；
 *                  用于 BPDU/LACP/EAPOL/LLDP/PTP/ARP 等协议报文，
 *                  其 reason_id 与原有协议 reason 相同（0..5）；
 *   FORWARD_TO_CPU 普通优先级上送 CPU（如路由到本机的报文），
 *                  数据面语义同 redirect（原帧不再转发），受 punt-policy 限速。
 *
 * 数值与 VPP l2_punt.api 的 l2_punt_action 一致（SDK 历史值特例：
 * 旧版 SDK 的 REDIRECT=1/COPY=2/DROP=3 与插件 API 的 COPY=2/REDIRECT=3
 * 不一致，本版本起统一为插件 API 数值；下方兼容别名见 vpp_sdk_pkt_*.h）。
 */
enum vpp_sdk_pkt_action {
	VPP_SDK_PKT_FWD = 0,		/* 直通，不上送 */
	VPP_SDK_PKT_DROP = 1,		/* 丢弃 */
	VPP_SDK_PKT_COPY = 2,		/* = COPY_TO_CPU：复制送 CPU，原帧继续转发 */
	VPP_SDK_PKT_REDIRECT = 3,	/* 只送 CPU，原帧不转发（旧语义） */
	VPP_SDK_PKT_EXCEPTION = 4,	/* 协议/异常报文上 CPU（最高优先级，受限速） */
	VPP_SDK_PKT_FORWARD_TO_CPU = 5,	/* 普通上送 CPU（受限速） */
	/*
	 * IP 路由 CPU nexthop 上送（VPP FIB_API_PATH_TYPE_CPU，数值与 VPP
	 * l2_punt.api 的 L2_PUNT_API_ACTION_FWD_CPU / _IP_EXCEPTION 一致）：
	 *   FWD_CPU      6：/32 本机路由命中 -> 报文送 CPU 交内核
	 *   IP_EXCEPTION 7：网段路由命中（ARP miss）-> 报文送 CPU 触发 ARP
	 * 仅作为上送报文 rx.action 的取值；不能用于配置下发（l2-punt 没有
	 * 对应的可配动作，端口/全局动作配置会拒绝）。
	 */
	VPP_SDK_PKT_FWD_CPU = 6,
	VPP_SDK_PKT_IP_EXCEPTION = 7,
	VPP_SDK_PKT_ACTION_MAX = 8,
};

/* 语义别名（与用户术语对齐）：COPY_TO_CPU / EXCEPTION / FORWARD_TO_CPU。 */
#define VPP_SDK_PKT_COPY_TO_CPU VPP_SDK_PKT_COPY
#define VPP_SDK_PKT_COMPAT_REDIRECT_OLD_VALUE 1

/*
 * 发送标志。
 *
 * VPP_SDK_PKT_TX_F_BYPASS（模式 A 直发）：
 *   - core PUNT_L2 直接投递到 interface-output；
 *   - 跳过 l2-fwd / l2-flood / ip4-lookup，也跳过接口的 L2 rewrite；
 *   - 不跳过 egress feature（SPAN/IPsec 仍会执行）。
 *
 * 不带该标志（模式 B，VPP 按数据报文处理）：
 *   - IP 报文：PUNT_IP4_ROUTED，按 RIB 路由；
 *   - L2 报文：注入专用 L2 设备口（见 vpp_sdk_packet_set_l2_inject_if）。
 */
#define VPP_SDK_PKT_TX_F_BYPASS (1u << 0)

/* 上送报文的元数据。 */
struct vpp_sdk_pkt_rx {
	uint32_t sw_if_index;	/* 入口接口 */
	uint8_t cls;		/* enum vpp_sdk_pkt_class */
	uint8_t action;		/* 触发上送的动作（enum vpp_sdk_pkt_action；
				 * 含 VPP_SDK_PKT_FWD_CPU / IP_EXCEPTION） */
	uint16_t len;		/* 帧长（不含 punt 描述符） */
};

/*
 * 上送回调：每收到一帧调用一次。
 *
 * 注意：
 *   - 运行在 SDK **收包线程**，不是调用者线程；
 *   - data 指向完整以太帧，回调返回后即失效，需要保留请自行拷贝；
 *   - 回调内**不得**调用受 vpp_sdk_lock 保护的 API（会死锁）。
 */
typedef void (*vpp_sdk_pkt_rx_cb_t)(const struct vpp_sdk_pkt_rx *rx,
				    const uint8_t *data, void *arg);

/** 探测 VPP 是否具备 L2 报文上送能力（l2-punt 插件是否加载）。 */
bool vpp_sdk_packet_supported(void);

/**
 * 启动收包线程并注册回调。
 *
 * 独占语义：同一时刻只允许一个客户端注册；已有存活客户端时返回 -EBUSY。
 *
 * @return 0 成功；-ENODEV VPP 未连接；-ENOSYS 插件不支持；
 *         -EBUSY 已有客户端；-EALREADY 本进程已启动。
 */
int vpp_sdk_packet_rx_start(vpp_sdk_pkt_rx_cb_t cb, void *arg);

/**
 * 设置某分类的全局默认动作。
 *
 * @param cls    报文分类；
 * @param enable false=关闭（等价 FWD）；
 * @param action enable 时生效的动作。
 */
int vpp_sdk_packet_global_class_set(enum vpp_sdk_pkt_class cls, bool enable,
				    enum vpp_sdk_pkt_action action);

/**
 * 设置某接口上某分类的动作（覆盖全局）。
 * @param action VPP_SDK_PKT_FWD 表示清除该接口规则。
 */
int vpp_sdk_packet_port_action_set(uint32_t sw_if_index,
				   enum vpp_sdk_pkt_class cls,
				   enum vpp_sdk_pkt_action action);

/**
 * 设置某接口上某 reason 的报文动作（per-port × reason）。
 *
 * @param sw_if_index 接口索引（VPP sw_if_index）；
 * @param reason      reason 编号（0..320）：0..5 协议（bpdu/lacp/eapol/
 *                    lldp/ptp/arp）、6 other、65..320 自定义；
 * @param action      动作；VPP_SDK_PKT_FWD 表示清除该 (port, reason) 规则
 *                    （回退接口 class 规则/全局默认）。
 *
 * 说明：查找优先级（VPP l2-punt 插件）：接口 reason 规则 > 接口 class 规则
 *       （vpp_sdk_packet_port_action_set）> 全局 class 默认
 *       （vpp_sdk_packet_global_class_set）。
 *
 * @return 0 成功；-EINVAL 参数非法；-ENODEV VPP 未连接；-ENOSYS 插件不支持
 *         l2_punt_itf_reason_set；其它为 VPP retval。
 */
int vpp_sdk_packet_port_reason_set(uint32_t sw_if_index, uint16_t reason,
				   enum vpp_sdk_pkt_action action);

/**
 * 删除某接口上某 reason 的规则（等价 port_reason_set(..., VPP_SDK_PKT_FWD)）。
 * 清除后该 (port, reason) 回退到接口 class 规则/全局默认。
 */
int vpp_sdk_packet_port_reason_del(uint32_t sw_if_index, uint16_t reason);

/**
 * 添加/删除自定义分类的匹配规则（dst MAC + ethertype）。
 * 仅对 VPP_SDK_PKT_OTHER 有意义。
 */
int vpp_sdk_packet_class_dst_add(enum vpp_sdk_pkt_class cls,
				 const uint8_t dst_mac[6], uint16_t ethertype);
int vpp_sdk_packet_class_dst_del(enum vpp_sdk_pkt_class cls,
				 const uint8_t dst_mac[6], uint16_t ethertype);

/**
 * 添加自定义分类规则，并返回该规则绑定的 reason（供 punt_policy 使用）。
 *
 * 语义：
 *   - 仅 VPP_SDK_PKT_OTHER 适用；规则匹配键 (dst_mac, ethertype)；
 *   - 命中该规则的报文由 l2-punt 分类为 reason=返回的 reason；
 *   - 同一匹配键重复调用：返回已绑定的 reason（幂等）；
 *   - VPP 自动分配空闲 reason（65..320）；256 个用满时规则仍接受但
 *     按匿名 OTHER（reason=6）处理，返回 -ENOSPC？→ 当前返回 0 且
 *     *reason_id=6（见 VPP 实现），调用方按 6 视为未绑定。
 *   - 动作（FWD/COPY/REDIRECT/DROP）仍按 cls=OTHER 配置；
 *     reason 用于 punt_policy 的限速/统计/告警维度。
 *
 * @param cls       固定 VPP_SDK_PKT_OTHER（其它返回 -EINVAL）
 * @param dst_mac   目标 MAC（6 字节）
 * @param ethertype 以太类型（如 0x0800）；0xFFFF=任意
 * @param reason_id 输出：分配/绑定的 reason（65..320；6=未绑定匿名 OTHER）
 * @return 0 成功；-EINVAL；-ENODEV/-ENOSYS；VPP retval。
 */
int vpp_sdk_packet_class_dst_add_reason(enum vpp_sdk_pkt_class cls,
					const uint8_t dst_mac[6],
					uint16_t ethertype,
					uint16_t *reason_id);

/**
 * 删除自定义分类规则（并释放其 reason）。
 * @param reason_id 0=按 (dst_mac, ethertype) 删除并释放；
 *                  非 0=按 (dst_mac, ethertype, reason_id) 精确删除。
 */
int vpp_sdk_packet_class_dst_del_reason(enum vpp_sdk_pkt_class cls,
					const uint8_t dst_mac[6],
					uint16_t ethertype,
					uint16_t reason_id);

/**
 * 发送一个完整的以太帧。
 *
 * @param sw_if_index 接口索引：
 *                      - 带 BYPASS：出接口（物理口或 SVI 的 BVI）；
 *                      - 不带 BYPASS 且是 IP 报文：视为入接口（按 RIB 路由）；
 * @param flags       VPP_SDK_PKT_TX_F_*；
 * @param data        完整以太帧（从 dst MAC 开始）；
 * @param len         长度 <= VPP_SDK_PKT_MAX_FRAME。
 */
int vpp_sdk_packet_tx(uint32_t sw_if_index, uint32_t flags,
		      const void *data, size_t len);

/**
 * 设置模式 B 的专用 L2 注入接口（veth 的 VPP 侧）。
 *
 * 该口必须已是 VPP 接口且处于 L2 模式（BD 成员）。
 * @param sw_if_index 接口索引；0 表示清除。
 */
int vpp_sdk_packet_set_l2_inject_if(uint32_t sw_if_index);

/* ==================================================================
 * bond（linkagg）模块：VPP vnet/bonding 封装
 *
 * 设计文档：~/opencode/vpp-sdk/linkagg/01、02
 *
 * 与 CTC agg 语义差异（详见设计文档 §4.5）：
 *   - 句柄是 bond 的 sw_if_index（不是 tid/port_index/gport）；
 *   - LACP 状态机由 VPP lacp 插件实现（需插件加载），控制面无需下发
 *     selected set，只维护"配置成员集合"；
 *   - lb 只有 3 档（L2/L34/L23），且只能在创建时指定（无运行期 set lb）；
 *   - bond 接口名由 VPP 生成（BondEthernetN），无 sw_interface_rename。
 * ================================================================== */

/* 单聚合组成员上限（与 HSL_LAG_MAX_MEMBERS=16 留余量）。 */
#define VPP_SDK_BOND_MAX_MEMBERS 32
/* 接口名缓冲区长度（含 NUL）。 */
#define VPP_SDK_BOND_NAME_LEN 64
/* bond_create2 的 id 默认值：~0 表示由 VPP 自动分配。 */
#define VPP_SDK_BOND_ID_AUTO 0xffffffffu

/* 聚合模式（数值与 VPP bond.api 的 bond_mode 一致）。 */
enum vpp_sdk_bond_mode {
	VPP_SDK_BOND_MODE_ROUND_ROBIN = 1,	/* 轮询 */
	VPP_SDK_BOND_MODE_ACTIVE_BACKUP = 2,	/* 主备 */
	VPP_SDK_BOND_MODE_XOR = 3,		/* 异或（静态聚合常用） */
	VPP_SDK_BOND_MODE_BROADCAST = 4,	/* 广播 */
	VPP_SDK_BOND_MODE_LACP = 5,		/* 802.3ad LACP（需 lacp 插件） */
};

/* 负载均衡算法（数值与 VPP bond.api 的 bond_lb_algo 一致）。 */
enum vpp_sdk_bond_lb {
	VPP_SDK_BOND_LB_L2 = 0,		/* 二层 hash */
	VPP_SDK_BOND_LB_L34 = 1,		/* 三层+四层 hash */
	VPP_SDK_BOND_LB_L23 = 2,		/* 二层+三层 hash */
};

/* 聚合组成员信息（bond_member_dump 回填）。 */
struct vpp_sdk_bond_member {
	uint32_t sw_if_index;			/* 成员 sw_if_index */
	char name[VPP_SDK_BOND_NAME_LEN];	/* 成员接口名 */
	bool is_passive;			/* LACP 被动 */
	bool is_long_timeout;			/* LACP 慢超时 */
	bool is_local_numa;			/* 本地 numa */
	uint32_t weight;			/* active-backup 权重 */
};

/* 聚合组信息（bond_get / bond_dump 回填）。 */
struct vpp_sdk_bond_info {
	uint32_t sw_if_index;			/* bond 的 sw_if_index */
	uint32_t id;				/* bond id（创建时指定或 VPP 分配） */
	char name[VPP_SDK_BOND_NAME_LEN];	/* BondEthernetN */
	uint8_t mode;				/* enum vpp_sdk_bond_mode */
	uint8_t lb;				/* enum vpp_sdk_bond_lb */
	bool numa_only;				/* 仅本地 numa */
	bool gso;				/* GSO 使能 */
	uint32_t member_count;			/* 配置成员数 */
	uint32_t active_members;		/* 当前 active 成员数 */
};

/* LACP 成员状态（lacp 插件 sw_interface_lacp_details；无插件时 -ENOTSUP）。 */
struct vpp_sdk_lacp_info {
	uint32_t sw_if_index;			/* 成员 sw_if_index */
	char name[VPP_SDK_BOND_NAME_LEN];	/* 成员接口名 */
	char bond[VPP_SDK_BOND_NAME_LEN];	/* 所属 bond 名 */
	uint32_t rx_state, tx_state, mux_state, ptx_state;
	uint16_t actor_system_priority;
	uint8_t actor_system[6];
	uint16_t actor_key, actor_port_priority, actor_port_number;
	uint8_t actor_state;
	uint16_t partner_system_priority;
	uint8_t partner_system[6];
	uint16_t partner_key, partner_port_priority, partner_port_number;
	uint8_t partner_state;
};

typedef bool (*vpp_sdk_bond_cb_t)(const struct vpp_sdk_bond_info *info,
				  void *arg);
typedef bool (*vpp_sdk_bond_member_cb_t)(const struct vpp_sdk_bond_member *m,
					 void *arg);
typedef bool (*vpp_sdk_lacp_cb_t)(const struct vpp_sdk_lacp_info *info,
				  void *arg);

/** 探测 VPP 是否支持 bond（bond 相关消息可用）。 */
bool vpp_sdk_bond_supported(void);

/** 探测 LACP 是否可用（lacp 插件已加载，sw_interface_lacp_dump 可用）。 */
bool vpp_sdk_bond_lacp_supported(void);

/**
 * 创建 bond。
 *
 * @param name       提示名（VPP 接口名固定 BondEthernetN；可为 NULL）；
 * @param mode       enum vpp_sdk_bond_mode；
 * @param lb         enum vpp_sdk_bond_lb（仅 XOR/LACP 模式生效）；
 * @param id         bond id；VPP_SDK_BOND_ID_AUTO 表示自动分配；
 *                   指定 id 且已存在同 id 时幂等返回已有 sw_if_index；
 * @param mac        自定义 MAC；NULL 表示由 VPP 随机生成；
 * @param numa_only  仅本地 numa TX（LACP 模式）；
 * @param sw_if_index 输出：新 bond 的 sw_if_index。
 * @return 0 成功；-EINVAL 参数非法；-ENODEV 未连接；-ENOSYS 不支持；
 *         VNET_API_ERROR_FEATURE_DISABLED（-72）LACP 插件未加载；
 *         其它 VPP retval。
 */
int vpp_sdk_bond_create(const char *name, uint8_t mode, uint8_t lb,
			uint32_t id, const uint8_t *mac, bool numa_only,
			uint32_t *sw_if_index);

/**
 * 删除 bond。不存在的 sw_if_index 视为成功（幂等）。
 */
int vpp_sdk_bond_delete(uint32_t sw_if_index);

/**
 * 查询单个 bond 信息。
 * @return 0 成功；-ENOENT 不是 bond 或不存在。
 */
int vpp_sdk_bond_get(uint32_t sw_if_index, struct vpp_sdk_bond_info *out);

/**
 * 遍历所有 bond。回调返回 false 可提前停止。
 */
int vpp_sdk_bond_dump(vpp_sdk_bond_cb_t cb, void *arg);

/**
 * 成员加入 bond。
 *
 * 幂等：成员已在同一 bond 内视为成功；已在其他 bond 返回 VPP retval
 * （VALUE_EXIST）；成员不能是另一个 bond。
 * @param bond_sw_if_index   bond 的 sw_if_index；
 * @param member_sw_if_index 成员的 sw_if_index；
 * @param passive            LACP 被动；
 * @param long_timeout       LACP 慢超时（90s）。
 */
int vpp_sdk_bond_member_add(uint32_t bond_sw_if_index,
			    uint32_t member_sw_if_index, bool passive,
			    bool long_timeout);

/**
 * 成员移出 bond。幂等：成员不在任何 bond 时返回 0。
 *
 * 注意：VPP 的 bond_detach_member 只按成员 sw_if_index（无 bond 参数），
 * 无法校验成员是否属于指定 bond；需要按组删除成员请用
 * vpp_sdk_bond_member_remove()。
 */
int vpp_sdk_bond_member_del(uint32_t member_sw_if_index);

/**
 * 成员从指定 bond 移出（bond 维度校验）。
 *
 * 实现：dump 该 bond 的成员，确认 member 在其内才调用 bond_detach_member；
 *       不在该 bond（或已不存在）按幂等返回 0；member 属于其它 bond 不会被误删
 *       （返回 0 且不动作）。
 * @param bond_sw_if_index   bond 的 sw_if_index；
 * @param member_sw_if_index 成员 sw_if_index。
 */
int vpp_sdk_bond_member_remove(uint32_t bond_sw_if_index,
			       uint32_t member_sw_if_index);

/**
 * 遍历某 bond 的成员。回调返回 false 可提前停止。
 */
int vpp_sdk_bond_member_dump(uint32_t bond_sw_if_index,
			     vpp_sdk_bond_member_cb_t cb, void *arg);

/**
 * 设置成员权重（active-backup 模式）。
 */
int vpp_sdk_bond_set_weight(uint32_t member_sw_if_index, uint32_t weight);

/**
 * 设置 bond 接口 MTU（sw_interface_set_mtu，复用 if 模块封装）。
 */
int vpp_sdk_bond_set_mtu(uint32_t bond_sw_if_index, uint32_t mtu);

/**
 * 设置 bond 接口 MAC（sw_interface_set_mac_address）。
 */
int vpp_sdk_bond_set_mac(uint32_t bond_sw_if_index, const uint8_t mac[6]);

/**
 * 原子替换成员集合（对齐 CTC agg replace_ports）。
 *
 * 实现：dump 当前成员 → 计算差集 → 先 add 后 del；失败时回滚已做操作。
 * @param members 成员 sw_if_index 数组（count=0 表示清空成员）。
 */
int vpp_sdk_bond_replace_members(uint32_t bond_sw_if_index,
				 const uint32_t *members, uint32_t count);

/**
 * 遍历 LACP 成员状态（需 lacp 插件；缺失返回 -ENOTSUP）。
 */
int vpp_sdk_bond_lacp_dump(vpp_sdk_lacp_cb_t cb, void *arg);

#ifdef __cplusplus
}
#endif

#endif /* VPP_SDK_H */
