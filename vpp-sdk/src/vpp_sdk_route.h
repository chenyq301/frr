/*
 * vpp_sdk_route.h - route / nbr 模块的私有数据结构（仅 libvppsdk 内部）。
 *
 * 本头文件只在 src/ 内部使用，不对外暴露；公共 API 见 include/vpp_sdk.h。
 *
 * 设计要点（对应 ~/opencode/vpp-sdk/route/03-vpp-sdk-route-nbr设计.md）：
 *   1. 逻辑键：
 *        table : (table_id, ipv6)
 *        route : (table_id, ipv6, prefix)
 *        nbr   : (ipv6, ip, sw_if_index)  —— VPP 的邻居键含接口
 *   2. 影子表只记录"是否已下发 + 键"，不做完整 desired 状态；
 *      真正的期望配置由 HSL/HSAI 持有。
 *   3. 本头不包含 <vapi/...>，可被纯逻辑单元测试包含。
 */
#ifndef VPP_SDK_ROUTE_H
#define VPP_SDK_ROUTE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk.h"

/* 地址族简写。 */
#define VPP_ROUTE_AF4 0
#define VPP_ROUTE_AF6 1

/*
 * 解析后的地址（16 字节，IPv4 只用前 4 字节）。
 *
 * 与 if 模块的 struct vpp_sdk_if_prefix 保持字段一致，便于互转。
 */
struct vpp_route_addr {
	uint8_t af;		/* 0 = IPv4，1 = IPv6 */
	uint8_t addr[16];	/* 网络序 */
	uint8_t len;		/* 前缀长度（单地址时为 32/128） */
};

/* ---- 纯逻辑工具（vpp_sdk_route_prefix.c，可单测） ---- */

/*
 * 解析前缀文本，并要求"主机位为 0"。
 *
 * 例："10.1.0.0/24" -> OK；"10.1.0.5/24" -> -EINVAL。
 * 不带 '/' 时按主机路由处理（IPv4 /32、IPv6 /128）。
 *
 * @return 0 成功；-EINVAL 格式错误 / 越界 / 主机位非 0。
 */
int vpp_route_parse_prefix(const char *text, struct vpp_route_addr *out);

/*
 * 解析单个地址（不带 '/'），等价于长度为满的主机地址。
 * @return 0 成功；-EINVAL 格式错误。
 */
int vpp_route_parse_addr(const char *text, bool ipv6,
			 struct vpp_route_addr *out);

/*
 * 前缀 -> 文本（"a.b.c.d/len" / "x:x::x/len"）。
 * @return 写入长度（不含结尾 0）；<0 表示缓冲区不足。
 */
int vpp_route_format_prefix(const struct vpp_route_addr *a, char *buf,
			    size_t buflen);

/*
 * 单地址 -> 文本（不带长度）。
 * @return 写入长度（不含结尾 0）；<0 表示缓冲区不足。
 */
int vpp_route_format_addr(bool ipv6, const uint8_t addr[16], char *buf,
			  size_t buflen);

/*
 * 比较两个地址（按 AF 决定比较字节数）。
 * @return true 相等。
 */
bool vpp_route_addr_equal(const struct vpp_route_addr *a,
			  const struct vpp_route_addr *b);

/* ---- 影子表（vpp_sdk_route.c，reconcile / flush 用） ---- */

#define VPP_SDK_ROUTE_SHADOW_MAX 8192
#define VPP_SDK_NBR_SHADOW_MAX 4096

/* 已下发路由的影子项：只缓存键，不缓存完整路径。 */
struct vpp_route_shadow {
	bool used;
	uint32_t table_id;
	bool ipv6;
	uint8_t prefix[16];
	uint8_t len;
	uint8_t n_paths;
	bool installed;
};

/* 已下发邻居的影子项。 */
struct vpp_nbr_shadow {
	bool used;
	bool ipv6;
	uint8_t ip[16];
	uint32_t sw_if_index;
	uint8_t mac[6];
	bool installed;
};

struct vpp_route_shadow_table {
	struct vpp_route_shadow route[VPP_SDK_ROUTE_SHADOW_MAX];
	struct vpp_nbr_shadow nbr[VPP_SDK_NBR_SHADOW_MAX];
	uint32_t n_route;
	uint32_t n_nbr;
	uint32_t dropped_route;	/* 影子表满被丢弃的条数（仅告警） */
	uint32_t dropped_nbr;
};

/* 影子表整体（懒分配）。 */
struct vpp_route_shadow_table *vpp_route_shadow_get(void);

/* 记录 / 查找 / 删除。key 传入已解析的地址。 */
struct vpp_route_shadow *vpp_route_shadow_find(uint32_t table_id, bool ipv6,
					       const uint8_t prefix[16],
					       uint8_t len);
struct vpp_route_shadow *vpp_route_shadow_record(uint32_t table_id, bool ipv6,
						 const uint8_t prefix[16],
						 uint8_t len, uint8_t n_paths);
void vpp_route_shadow_forget(uint32_t table_id, bool ipv6,
			     const uint8_t prefix[16], uint8_t len);

struct vpp_nbr_shadow *vpp_nbr_shadow_find(bool ipv6, const uint8_t ip[16],
					   uint32_t sw_if_index);
struct vpp_nbr_shadow *vpp_nbr_shadow_record(bool ipv6, const uint8_t ip[16],
					     uint32_t sw_if_index,
					     const uint8_t mac[6]);
void vpp_nbr_shadow_forget(bool ipv6, const uint8_t ip[16],
			   uint32_t sw_if_index);

/* 把全部 installed 清零（VPP 重连后调用：对象已不存在）。 */
void vpp_route_shadow_invalidate(void);
/* 释放影子表（fini 时调用）。 */
void vpp_route_shadow_clear(void);

#endif /* VPP_SDK_ROUTE_H */
