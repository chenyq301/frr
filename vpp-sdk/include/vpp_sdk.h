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
 *   - 所有等待都走 vapi_wait，阻塞到对应应答/事件到达。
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
 *   - vapi_connect() 建立连接、拿共享内存 fd、分配 client_index；
 *   - vapi_is_msg_available() 检查本模块依赖的消息是否存在；
 *   - sw_interface_dump 枚举顶层接口，建立端口映射。
 *
 * 注意：
 *   - 该函数不初始化 VPP 核心（vlib/vnet）；VPP 必须已经运行；
 *   - 设置 VPP_SDK_DISABLE=1 可强制返回失败，让 zebra 回退 Linux bridge；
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
 * 幂等：BD 已存在（VNET_API_ERROR_BD_ALREADY_EXISTS=-119）视为成功。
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
 * @return 0 成功，负数为 VPP retval 或 VPP_SDK_ERR。
 */
int vpp_sdk_vlan_delete(uint16_t vid);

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

/* 最近一次错误字符串（内部静态缓冲区，不需要释放）。 */
const char *vpp_sdk_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* VPP_SDK_H */
