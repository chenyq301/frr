// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_nbr.c - HSAI 邻居模块的 VPP 后端实现。
 *
 * 职责：
 *   把 HSAI 的中性参数（网络序 IPv4、MAC、gport）转换成
 *   vpp_sdk_nbr_* 的调用参数。
 *
 * 地址与接口：
 *   - HSL 的 gport 在 VPP 后端就是 sw_if_index
 *     （hsai_vpp_if_svi_create 的输出），可直接用作 ip_neighbor 的接口；
 *   - IP 用文本传给 vpp-sdk（公共 API 只暴露中性类型）。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_log.h"
#include "hsai/hsai_vpp_nbr.h"

#ifdef HSL_USE_VPP_SDK

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"

/* 把网络序 IPv4 转成文本。 */
static const char *ip4_str(uint32_t net_ip, char *buf, size_t len)
{
	struct in_addr a = {.s_addr = net_ip};

	if (!inet_ntop(AF_INET, &a, buf, len))
		snprintf(buf, len, "0.0.0.0");
	return buf;
}

int hsai_vpp_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		     uint32_t gport, uint8_t flags, uint32_t *arp_id)
{
	char ipbuf[32];
	uint8_t vpp_flags = 0;
	int rv;

	if (!mac)
		return -EINVAL;
	/* gport 为 0 时 VPP 无法定位接口，必须拒绝。 */
	if (gport == 0)
		return -EINVAL;

	/* HSAI 标志 -> VPP SDK 标志。 */
	if (flags & HSAI_NBR_F_STATIC)
		vpp_flags |= VPP_SDK_NBR_F_STATIC;
	if (flags & HSAI_NBR_F_NO_FIB)
		vpp_flags |= VPP_SDK_NBR_F_NO_FIB;

	rv = vpp_sdk_nbr_set(vrf_id, false, ip4_str(ip, ipbuf, sizeof(ipbuf)),
			     mac, gport, vpp_flags);

	/*
	 * arp_id 在 VPP 后端没有对应句柄：VPP 的邻居键是
	 * (sw_if_index, af, ip)。这里用 gport 作为标识回填，
	 * 仅用于 HSL 的日志与引用计数，不参与下发。
	 */
	if (arp_id)
		*arp_id = gport;

	HSAI_LOG(HSL_HSAI_DBG_HOST,
		 "vpp_nbr: add %s mac=%02x:%02x:%02x:%02x:%02x:%02x "
		 "gport=%u vrf=%u flags=0x%x rv=%d",
		 ipbuf, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
		 gport, vrf_id, flags, rv);
	return rv;
}

int hsai_vpp_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport)
{
	char ipbuf[32];
	int rv;

	if (gport == 0)
		return -EINVAL;

	rv = vpp_sdk_nbr_del(false, ip4_str(ip, ipbuf, sizeof(ipbuf)), gport);
	/* 不存在按幂等成功处理（vpp-sdk 内部已把 -ENXIO 吞掉）。 */
	HSAI_LOG(HSL_HSAI_DBG_HOST, "vpp_nbr: del %s gport=%u vrf=%u rv=%d",
		 ipbuf, gport, vrf_id, rv);
	return rv;
}

int hsai_vpp_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport,
		     bool *exists)
{
	struct vpp_sdk_nbr_info info;
	char ipbuf[32];
	int rv;

	if (!exists || gport == 0)
		return -EINVAL;

	rv = vpp_sdk_nbr_get(false, ip4_str(ip, ipbuf, sizeof(ipbuf)), gport,
			     &info);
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
