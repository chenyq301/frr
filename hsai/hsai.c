// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI 后端调度层。
 *
 * 职责：
 *   - 对上层（hsl/）暴露与后端无关的 hsai_* 接口；
 *   - 在内部把调用分派到具体后端实现；
 *   - 统一错误码转换（后端负 errno -> HSAI_STATUS_*）。
 *
 * 当前后端：
 *   - VPP（默认）：hsai_vpp_vlan_*，见 hsai/hsai_vpp_vlan.c；
 *   - CTC：预留，后续在 hsai/ 下新增 hsai_ctc_*.c 并在此选择。
 *
 * 后端选择方式：
 *   - 编译期：-DHSL_USE_VPP_SDK 启用 VPP 后端（当前唯一实现）；
 *   - 运行期：环境变量 HSAI_BACKEND=vpp|ctc 可覆盖，便于同二进制切换。
 *
 * 为什么不在 hsl/ 里直接选后端：
 *   hsl/ 是通用行为层，不应包含任何厂商头文件或编译开关；后端差异
 *   全部收敛在 hsai/ 目录内。
 */

#include "hsai/hsai.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "hsai/hsai_nbr.h"
#include "hsai/hsai_pkt.h"
#include "hsai/hsai_agg.h"
#include "hsai/hsai_route.h"
#include "hsai/hsai_vpp_if.h"
#include "hsai/hsai_vpp_nbr.h"
#include "hsai/hsai_vpp_pkt.h"
#include "hsai/hsai_vpp_agg.h"
#include "hsai/hsai_vpp_route.h"
#include "hsai/hsai_vpp_vlan.h"

/* 当前后端标识。 */
enum hsai_backend {
	HSAI_BACKEND_NONE = 0,
	HSAI_BACKEND_VPP,
	HSAI_BACKEND_CTC,
};

static enum hsai_backend hsai_selected = HSAI_BACKEND_NONE;

/*
 * 解析运行期后端选择。
 *
 * 规则：
 *   - HSAI_BACKEND=ctc 时选择 CTC（未实现，返回 NONE）；
 *   - HSAI_BACKEND=vpp 或未设置时选择 VPP；
 *   - VPP 后端未编译进来时也返回 NONE，由上层回退。
 */
static enum hsai_backend hsai_pick_backend(void)
{
	const char *env = getenv("HSAI_BACKEND");

	if (env && strcmp(env, "ctc") == 0)
		return HSAI_BACKEND_CTC;
#ifdef HSL_USE_VPP_SDK
	return HSAI_BACKEND_VPP;
#else
	return HSAI_BACKEND_NONE;
#endif
}

static enum hsai_backend hsai_backend(void)
{
	if (hsai_selected == HSAI_BACKEND_NONE)
		hsai_selected = hsai_pick_backend();
	return hsai_selected;
}

const char *hsai_backend_name(void)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return "vpp";
	case HSAI_BACKEND_CTC:
		return "ctc";
	default:
		return "none";
	}
}

bool hsai_backend_available(void)
{
	if (hsai_backend() != HSAI_BACKEND_VPP)
		return false;
	return hsai_vpp_ready() == 0;
}

/*
 * 把后端返回的负 errno 统一成 HSAI_STATUS_*。
 *
 * 约定：
 *   -ENODEV  -> NOTSUP（后端不可用，上层可回退）
 *   -EINVAL  -> INVALID
 *   -EEXIST  -> EXIST
 *   -ENOENT  -> NOT_EXIST
 *   其他负值 -> SDK
 */
static int hsai_map_rc(int rc)
{
	if (rc == 0)
		return HSAI_STATUS_OK;
	switch (rc) {
	case -ENODEV:
		return HSAI_STATUS_NOTSUP;
	case -EINVAL:
		return HSAI_STATUS_INVALID;
	case -EEXIST:
		return HSAI_STATUS_EXIST;
	case -ENOENT:
		return HSAI_STATUS_NOT_EXIST;
	case -ENOSYS:
	case -ENOTSUP:
		return HSAI_STATUS_NOTSUP;
	default:
		return HSAI_STATUS_SDK;
	}
}

int hsai_vlan_create(uint16_t vlan)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_create(vlan));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_delete(uint16_t vlan)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_delete(vlan));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			 uint16_t access_vlan, uint16_t native_vlan,
			 const uint8_t *allow_map)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_port_apply(
			ifindex, enabled, trunk, access_vlan, native_vlan,
			allow_map));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
			       uint16_t access_vlan, uint16_t native_vlan,
			       const uint8_t *allow_map)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_port_apply_gport(
			gport, enabled, trunk, access_vlan, native_vlan,
			allow_map));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_probe(vlan, exists, owned));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

/* -------------------------------------------------------------------------
 * 接口模块（port / SVI）
 *
 * 调用链：
 *   hsl_sdk_ctc_if_*（HSL 边界）
 *     -> hsai_if_*（本文件，后端分发）
 *       -> hsai_vpp_if_*（VPP 后端）
 *
 * -ENODEV -> NOTSUP：VPP 不可用或端口未映射，由 HSL/zebra 决定是否回退；
 * -ENOSYS -> NOTSUP：后端不支持该能力。
 * ------------------------------------------------------------------------- */

int hsai_if_port_set_admin(uint32_t ifindex, bool up)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_port_set_admin(ifindex, up));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_port_set_mtu(uint32_t ifindex, uint32_t mtu)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_port_set_mtu(ifindex, mtu));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_port_get(uint32_t ifindex, struct hsai_if_port_info *info)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_port_get(ifindex, info));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		       uint32_t *gport, uint16_t *l3if_id)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_create(
			vlan, ifindex, ifname, gport, l3if_id));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_delete(uint16_t vlan)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_delete(vlan));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_get(vlan, info));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_add_addr(uint16_t vlan, const char *addr)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_add_addr(vlan, addr));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_del_addr(uint16_t vlan, const char *addr)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_del_addr(vlan, addr));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_addr_add_del(uint32_t gport, const char *addr, bool is_add,
			 bool del_all)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_addr_add_del(gport, addr, is_add,
							    del_all));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_if_svi_set_admin(uint16_t vlan, bool up)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_if_svi_set_admin(vlan, up));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

/* -------------------------------------------------------------------------
 * 路由模块（FIB）
 *
 * 调用链：
 *   hsl_sdk_ctc_route_*（HSL 边界）
 *     -> hsai_route_*（本文件，后端分发）
 *       -> hsai_vpp_route_*（VPP 后端 -> vpp_sdk_route_*）
 *
 * -ENODEV -> NOTSUP：VPP 不可用（上层据此记录错误，不阻断配置提交）；
 * -EINVAL -> INVALID：参数非法。
 * ------------------------------------------------------------------------- */

int hsai_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   uint32_t nh_ip, uint8_t type, uint8_t flags)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_route_add(vrf_id, prefix, len, nh_ip,
						      type, flags));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		      uint32_t nh_ip, uint8_t type, uint8_t flags)
{
	/* VPP 后端 add 即 upsert，update 直接复用。 */
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_route_add(vrf_id, prefix, len, nh_ip,
						      type, flags));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			 uint32_t nh_ip, uint8_t type, uint8_t flags,
			 uint32_t gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_route_add_gport(
			vrf_id, prefix, len, nh_ip, type, flags, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_route_update_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			    uint32_t nh_ip, uint8_t type, uint8_t flags,
			    uint32_t gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_route_add_gport(
			vrf_id, prefix, len, nh_ip, type, flags, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_route_del(vrf_id, prefix, len));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   bool *exists)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_route_get(vrf_id, prefix, len, exists));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

/* -------------------------------------------------------------------------
 * 邻居模块（ARP / ND）
 *
 * 调用链：
 *   hsl_sdk_ctc_host_*（HSL 边界）
 *     -> hsai_nbr_*（本文件，后端分发）
 *       -> hsai_vpp_nbr_*（VPP 后端 -> vpp_sdk_nbr_*）
 * ------------------------------------------------------------------------- */

int hsai_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		 uint32_t gport, uint8_t flags, uint32_t *arp_id)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_nbr_add(vrf_id, ip, mac, gport,
						    flags, arp_id));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_nbr_update(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		    uint32_t gport)
{
	/* VPP 后端 add 即 upsert，update 直接复用。 */
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_nbr_add(vrf_id, ip, mac, gport,
						    HSAI_NBR_F_STATIC, NULL));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_nbr_del(vrf_id, ip, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport, bool *exists)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_nbr_get(vrf_id, ip, gport, exists));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

/* -------------------------------------------------------------------------
 * 报文模块（L2 控制面上送/下发）
 *
 * 调用链：
 *   hsl_sdk_ctc_pkt_*（HSL 边界）
 *     -> hsai_pkt_*（本文件，后端分发）
 *       -> hsai_vpp_pkt_*（VPP 后端 -> vpp_sdk_packet_*）
 * ------------------------------------------------------------------------- */

bool hsai_pkt_supported(void)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_vpp_pkt_supported();
	default:
		return false;
	}
}

int hsai_pkt_init(hsai_pkt_rx_cb cb, void *cookie)
{
	int rc;

	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		rc = hsai_vpp_pkt_init(cb, cookie);
		/*
		 * -EBUSY 单独透传（已有客户端占用，独占语义），
		 * 其余按统一映射（-ENOSYS/-ENODEV -> NOTSUP）。
		 */
		if (rc == -EBUSY)
			return HSAI_STATUS_EXIST;
		return hsai_map_rc(rc);
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_pkt_global_class_set(cls, enable,
								action));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_pkt_port_action_set(gport, cls,
								action));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_port_reason_set(uint32_t gport, uint16_t reason, uint8_t action)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_pkt_port_reason_set(gport, reason,
								action));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_port_reason_del(uint32_t gport, uint16_t reason)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_pkt_port_reason_del(gport, reason));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_pkt_class_dst_add(cls, dst_mac, ethertype));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_pkt_class_dst_del(cls, dst_mac, ethertype));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		const void *data, size_t len)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_pkt_tx(gport, vlan, flags, data, len));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_pkt_set_l2_inject_if(uint32_t gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_pkt_set_l2_inject_if(gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

/* -------------------------------------------------------------------------
 * 链路聚合（linkagg / LAG）
 *
 * 调用链：
 *   hsl_sdk_ctc_lag_*（HSL 边界）
 *     -> hsai_agg_*（本文件，后端分发）
 *       -> hsai_vpp_agg_*（VPP 后端 -> vpp_sdk_bond_*）
 * ------------------------------------------------------------------------- */

int hsai_agg_module_init(void)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_module_init());
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

bool hsai_agg_lacp_supported(void)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_vpp_agg_lacp_supported();
	default:
		return false;
	}
}

int hsai_agg_group_create_ex(uint8_t tid, uint8_t mode,
			     uint8_t load_balance, uint8_t *port_index,
			     uint32_t *gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_create_ex(
			tid, mode, load_balance, port_index, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_destroy(uint8_t tid)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_destroy(tid));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_get(uint8_t tid, struct hsai_agg_group_info *out)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_get(tid, out));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_gport_get(uint8_t tid, uint32_t *gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_gport_get(tid, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_set_admin(uint8_t tid, bool up)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_set_admin(tid, up));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_member_port_add(uint8_t tid, uint32_t gport)
{
	return hsai_agg_group_member_port_add_ex(tid, gport, false, false);
}

int hsai_agg_group_member_port_add_ex(uint8_t tid, uint32_t gport,
				      bool passive, bool long_timeout)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_member_port_add_ex(
			tid, gport, passive, long_timeout));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_member_port_del(uint8_t tid, uint32_t gport)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_member_port_del(tid, gport));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_replace_ports(uint8_t tid, const uint32_t *gports,
				 uint16_t count)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_replace_ports(
			tid, gports, count));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_get_ports(uint8_t tid, uint32_t *gports,
			     uint16_t *count)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_get_ports(tid, gports, count));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_member_dump(uint8_t tid, hsai_agg_member_cb cb,
			       void *arg)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_member_dump(tid, cb, arg));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_mtu_set(uint8_t tid, uint32_t mtu)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_mtu_set(tid, mtu));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_member_weight_set(uint8_t tid, uint32_t gport,
				     uint32_t weight)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_member_weight_set(
			tid, gport, weight));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_mac_set(uint8_t tid, const uint8_t mac[6])
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_agg_group_mac_set(tid, mac));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_load_balance_set(uint8_t tid, uint8_t load_balance)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_load_balance_set(tid, load_balance));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_load_balance_get(uint8_t tid, uint8_t *load_balance)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_load_balance_get(tid, load_balance));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_global_load_balance_set(uint8_t load_balance)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_global_load_balance_set(
				load_balance));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_global_load_balance_get(uint8_t *load_balance)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_global_load_balance_get(
				load_balance));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_agg_group_get_max_members(uint16_t *max_members)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(
			hsai_vpp_agg_group_get_max_members(max_members));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}
