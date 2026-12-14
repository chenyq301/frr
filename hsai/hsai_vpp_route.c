// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_route.c - HSAI 路由模块的 VPP 后端实现。
 *
 * 职责：
 *   把 HSAI 的中性参数（网络序 IPv4、掩码长度、下一跳、类型、标志）
 *   转换成 vpp_sdk_route_* 的调用参数。
 *
 * 地址表示：
 *   HSL/HSAI 用"网络序 uint32"表示 IPv4 地址（与 struct in_addr 一致），
 *   本后端把它转成点分十进制文本交给 vpp_sdk_route_set()。
 *   为什么转文本：vpp-sdk 的公共 API 用文本（中性类型），
 *   这样公共头不需要暴露 struct in_addr / vapi 类型。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_log.h"
#include "hsl/hsl_types.h"
#include "hsai/hsai_vpp_route.h"

#ifdef HSL_USE_VPP_SDK

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"

/* 把网络序 IPv4 转成文本；0 表示"无地址"。 */
static const char *ip4_str(uint32_t net_ip, char *buf, size_t len)
{
	struct in_addr a = {.s_addr = net_ip};

	if (!inet_ntop(AF_INET, &a, buf, len))
		snprintf(buf, len, "0.0.0.0");
	return buf;
}

/*
 * 下发一条路由（add/update 共用，VPP 后端天然是 upsert）。
 *
 * 路径构造规则：
 *   1) BLACKHOLE 类型或标志 -> 单路径 DROP；
 *   2) nh_ip=0 且非 blackhole -> 单路径 NORMAL、无下一跳文本：
 *      vpp-sdk 要求 NORMAL 必须有 nh，因此这里改用 DROP 之外的方式：
 *      对 connected/local 我们不下发（VPP 会按接口地址自动生成），
 *      直接返回成功，避免产生错误的路由；
 *   3) 其余 -> 单路径 NORMAL + 下一跳文本。
 */
static int vpp_route_apply(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			   uint32_t nh_ip, uint8_t type, uint8_t flags,
			   uint32_t gport)
{
	struct vpp_sdk_route_path p;
	char pfx[64], nh[32];
	uint32_t net_pfx = prefix;
	int rv;

	if (len > 32)
		return -EINVAL;

	/* 前缀 -> 文本 "a.b.c.d/len"。 */
	snprintf(pfx, sizeof(pfx), "%s/%u", ip4_str(net_pfx, nh, sizeof(nh)), len);

	memset(&p, 0, sizeof(p));

	if (type == HSAI_ROUTE_TYPE_BLACKHOLE ||
	    (flags & HSAI_ROUTE_F_BLACKHOLE)) {
		p.type = VPP_SDK_PATH_DROP;
		rv = vpp_sdk_route_set(vrf_id, false, pfx, &p, 1);
		HSAI_LOG(HSL_HSAI_DBG_ROUTE,
			 "vpp_route: blackhole %s table=%u rv=%d", pfx,
			 vrf_id, rv);
		return rv;
	}

	/*
	 * connected / local：这些路由由 VPP 根据接口地址自动生成，
	 * 显式下发会与 VPP 内部的 /32 local 冲突，因此直接视为成功。
	 */
	if (type == HSAI_ROUTE_TYPE_LOCAL ||
	    (flags & (HSAI_ROUTE_F_CONNECTED | HSAI_ROUTE_F_LOCAL))) {
		HSAI_LOG(HSL_HSAI_DBG_ROUTE,
			 "vpp_route: %s is connected/local, skip (VPP auto)",
			 pfx);
		return 0;
	}

	/*
	 * 无下一跳的 NORMAL（如 "ip route PREFIX IFNAME"）：
	 * VPP 的路径可以只给 sw_if_index、不给 nh 地址（等价于
	 * "经由该接口直连"）。vpp-sdk 的 NORMAL 要求 nh 文本，因此这里
	 * 用 DROP 之外的方式表达不了，暂时跳过并告警。
	 *
	 * 说明：需要先通过 hsai_route_add_if()（下一期）传入出接口 gport，
	 * 或在 vpp-sdk 增加"仅出接口"路径类型。本期（neighbor 未做）
	 * 静态路由统一要求给下一跳地址。
	 */
	if (!nh_ip) {
		HSAI_LOG(HSL_HSAI_DBG_ROUTE | HSL_DBG_ERROR,
			 "vpp_route: %s has no nexthop (interface-only route "
			 "not supported yet), skip",
			 pfx);
		return 0;
	}

	p.type = VPP_SDK_PATH_NORMAL;
	p.weight = 1;
	snprintf(p.nh, sizeof(p.nh), "%s", ip4_str(nh_ip, nh, sizeof(nh)));
	/*
	 * 下一跳出接口（sw_if_index）。
	 *
	 * 为什么必须填：VPP 的 ip_route_add_del 在 path.sw_if_index == 0 时
	 * 只看 nh 地址，下一跳会解析成 local0（dpo-drop），即使同表有
	 * 覆盖该地址的 connected 路由与邻居也不会被挂上；填入出接口后
	 * VPP 直接关联该接口的邻居 adjacency（rewrite MAC 自动带出）。
	 *
	 * 0 = 由 VPP 递归解析（调用方不关心出接口时的兼容路径）。
	 */
	p.sw_if_index = gport;

	rv = vpp_sdk_route_set(vrf_id, false, pfx, &p, 1);
	HSAI_LOG(HSL_HSAI_DBG_ROUTE,
		 "vpp_route: %s via %s sw_if=%u table=%u rv=%d",
		 pfx, p.nh, p.sw_if_index, vrf_id, rv);
	return rv;
}

int hsai_vpp_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		       uint32_t nh_ip, uint8_t type, uint8_t flags)
{
	return vpp_route_apply(vrf_id, prefix, len, nh_ip, type, flags, 0);
}

/*
 * 带下一跳出接口的路由下发（gport = VPP sw_if_index，0=递归解析）。
 *
 * HSL 在 host READY 后调用：host->gport 就是邻居所在接口，
 * 传给 VPP path 的 sw_if_index 后可正确解析到邻居 adjacency。
 */
int hsai_vpp_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			     uint32_t nh_ip, uint8_t type, uint8_t flags,
			     uint32_t gport)
{
	return vpp_route_apply(vrf_id, prefix, len, nh_ip, type, flags, gport);
}

int hsai_vpp_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len)
{
	char pfx[64], tmp[32];
	int rv;

	if (len > 32)
		return -EINVAL;

	snprintf(pfx, sizeof(pfx), "%s/%u", ip4_str(prefix, tmp, sizeof(tmp)),
		 len);
	rv = vpp_sdk_route_del(vrf_id, false, pfx);
	HSAI_LOG(HSL_HSAI_DBG_ROUTE, "vpp_route: del %s table=%u rv=%d", pfx,
		 vrf_id, rv);
	return rv;
}

int hsai_vpp_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		       bool *exists)
{
	struct vpp_sdk_route_info info;
	char pfx[64], tmp[32];
	int rv;

	if (!exists || len > 32)
		return -EINVAL;

	snprintf(pfx, sizeof(pfx), "%s/%u", ip4_str(prefix, tmp, sizeof(tmp)),
		 len);
	rv = vpp_sdk_route_get(vrf_id, false, pfx, &info);
	if (rv == 0) {
		*exists = true;
		return 0;
	}
	if (rv == -ENOENT) {
		*exists = false;
		return 0;
	}
	*exists = false;
	return rv;
}

#endif /* HSL_USE_VPP_SDK */
