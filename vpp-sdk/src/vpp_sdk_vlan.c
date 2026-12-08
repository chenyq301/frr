/*
 * vpp_sdk_vlan.c - VLAN（bridge domain）与 switchport 的 VPP 编程。
 *
 * 对象映射（第一阶段）：
 *   VLAN               <-> bridge domain（bd_id == vid）
 *   access / trunk native <-> untagged 子接口（sub_id=0，
 *                            NO_TAGS|EXACT_MATCH）
 *   trunk tagged       <-> tagged 子接口（sub_id=vid，
 *                        ONE_TAG|EXACT_MATCH）
 *   端口成员关系       <-> sw_interface_set_l2_bridge
 *
 * 最重要的 VPP 语义（已由 trace + ping 验证）：
 *   VPP 的 ethernet-input 对 untagged 报文走快路径，buffer 里保留的是
 *   父接口 sw_if_index，而不是 untagged 子接口索引。因此：
 *     - untagged 子接口只承担 L2 模式/MTU/flags 的锚点；
 *     - access/native 的 BD 成员必须加在 **父接口** 上；
 *     - trunk tagged 才把成员加在子接口上。
 *
 * 本文件通过影子状态（struct vpp_port）保证重复 vtysh 配置的幂等性。
 */
#include "vpp_sdk_internal.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

/*
 * interface_types.api.vapi.h：
 *   定义 SUB_IF_API_FLAG_*（子接口匹配标志）、
 *   IF_STATUS_API_FLAG_*（接口状态标志）、
 *   L2_API_PORT_TYPE_*（L2 端口类型）等枚举。
 *
 * 这些枚举的数值由 VPP API 定义，必须与目标 VPP 版本一致；
 * 不要自己硬编码数字。
 */
#include <vapi/interface_types.api.vapi.h>

/*
 * 功能：子接口标志组合。
 *   NO_TAGS|EXACT_MATCH (1|16=17)：
 *     untagged 子接口，只匹配没有 VLAN tag 的报文；
 *   ONE_TAG|EXACT_MATCH (2|16=18)：
 *     单层 802.1Q 子接口，匹配 outer_vlan_id 指定的 VLAN。
 *
 * 注意：VPP 的 CLI `create sub-interfaces ... untagged` 生成的也是
 * no_tags=1 + exact_match=1，和这里一致。
 */
#define SUBIF_NO_TAGS  (SUB_IF_API_FLAG_NO_TAGS | SUB_IF_API_FLAG_EXACT_MATCH)
#define SUBIF_ONE_TAG  (SUB_IF_API_FLAG_ONE_TAG | SUB_IF_API_FLAG_EXACT_MATCH)

/*
 * VPP vnet 错误码（src/vnet/error.h）：
 *   VNET_API_ERROR_VLAN_ALREADY_EXISTS = -56
 *     create_subif 时同一 (parent, sub_id) 已存在；
 *   VNET_API_ERROR_BD_ALREADY_EXISTS = -119
 *     bridge_domain_add_del_v2(is_add=true) 时 BD 已存在。
 *
 * 注意：这些是业务错误码，不是 vapi 传输错误；在回调的 reply->retval
 * 中返回，不能用 VAPI_OK 判断成功。
 */
#define VPP_ERR_SUBIF_EXISTS (-56)   /* VNET_API_ERROR_VLAN_ALREADY_EXISTS */
#define VPP_ERR_BD_EXISTS    (-119)  /* VNET_API_ERROR_BD_ALREADY_EXISTS */

/*
 * trunk allow 位图测试：map 是 512 字节位图，bit v 对应 VLAN v。
 * map 可能为 NULL（表示没有 allow 列表），此时恒为 false。
 */
#define BITMAP_TEST(map, v)                                                    \
	((map) && (((map)[(v) / 8] >> ((v) % 8)) & 1u))

/*
 * 判断 bridge domain 创建结果是否可视为成功。
 *
 * - 0：成功；
 * - -EEXIST：通用 errno 形式（某些封装/版本可能返回）；
 * - -119：VPP 的 BD_ALREADY_EXISTS，重复创建视为幂等成功。
 */
static int is_ok_or_exists(int rv)
{
	return rv == 0 || rv == -EEXIST || rv == VPP_ERR_BD_EXISTS;
}

/*
 * 确保 VLAN 对应的 bridge domain 存在。
 *
 * 底层 API：bridge_domain_add_del_v2（见 vpp_sdk.c 的注释）。
 * 注意：
 *   - 已存在时返回 -119，这里按幂等成功处理；
 *   - 如果 BD 存在但属性（arp_term 等）不同，本函数不会更新，
 *     后续需要 reconcile 时再处理。
 */
static int ensure_bd(uint16_t vid)
{
	int rv = vpp_sdk_bd_add_del(vid, true);

	if (is_ok_or_exists(rv))
		return 0;
	vpp_sdk_set_error("vlan %u: create bridge domain failed: %d", vid, rv);
	return rv;
}

/*
 * 确保端口存在 untagged 子接口（sub_id=0）。
 *
 * 底层 API：create_subif（见 vpp_sdk.c 的注释），参数：
 *   parent = p->sw_if_index
 *   sub_id = 0
 *   flags  = SUBIF_NO_TAGS
 *   outer  = 0
 *
 * 注意事项：
 *   - 一个父接口只能有一个 untagged 子接口；
 *   - 创建失败时先通过 sw_interface_dump 反查，处理“VPP 已创建但
 *     应答丢失”的情况；
 *   - 子接口创建后 MTU 可能为 0，必须显式 set_mtu(1500)；
 *   - 子接口默认可能 down，必须 set_flags(ADMIN_UP)。
 */
static int ensure_untagged_subif(struct vpp_port *p)
{
	int rv;

	if (p->untagged_subif)
		return 0;

	rv = vpp_sdk_create_subif(p->sw_if_index, 0, SUBIF_NO_TAGS, 0,
				  &p->untagged_subif);
	if (rv) {
		uint32_t idx = 0;

		/* 请求可能已经在 VPP 成功，只是应答丢失；用 dump 反查。 */
		if (vpp_sdk_lookup_subif(p->sw_if_index, 0, 0, &idx) == 0) {
			p->untagged_subif = idx;
			rv = 0;
		}
	}
	if (rv) {
		vpp_sdk_set_error("%s: create untagged subif failed: %d",
				  p->name, rv);
		return rv;
	}
	if (p->untagged_subif) {
		/* 子接口 MTU 默认可能是 0；显式设置，避免转发异常。 */
		(void)vpp_sdk_if_set_mtu(p->untagged_subif, 1500);
		/* 子接口创建后可能是 down，需要 admin up。 */
		(void)vpp_sdk_if_set_up(p->untagged_subif);
		vpp_sdk_log("%s: untagged subif %u created", p->name,
			    p->untagged_subif);
	}
	return 0;
}

/*
 * 确保端口存在指定 VLAN 的 tagged 子接口。
 *
 * 底层 API：create_subif，参数：
 *   parent = p->sw_if_index
 *   sub_id = vid
 *   flags  = SUBIF_ONE_TAG
 *   outer  = vid
 *
 * 注意：
 *   - 同一 (parent, sub_id) 已存在返回 -56，通过 dump 反查恢复索引；
 *   - tagged 子接口的 BD 成员加在子接口自身（与 untagged 不同）；
 *   - 同样需要显式 MTU/up。
 */
static int ensure_tagged_subif(struct vpp_port *p, uint16_t vid)
{
	int rv;

	if (p->tagged_subif[vid])
		return 0;

	rv = vpp_sdk_create_subif(p->sw_if_index, vid, SUBIF_ONE_TAG, vid,
				  &p->tagged_subif[vid]);
	if (rv) {
		uint32_t idx = 0;

		if (vpp_sdk_lookup_subif(p->sw_if_index, vid, vid, &idx) == 0) {
			p->tagged_subif[vid] = idx;
			rv = 0;
		}
	}
	if (rv) {
		vpp_sdk_set_error("%s: create tagged subif vid %u failed: %d",
				  p->name, vid, rv);
		p->tagged_subif[vid] = 0;
		return rv;
	}
	if (p->tagged_subif[vid]) {
		(void)vpp_sdk_if_set_mtu(p->tagged_subif[vid], 1500);
		(void)vpp_sdk_if_set_up(p->tagged_subif[vid]);
		vpp_sdk_log("%s: tagged subif %u for vid %u created", p->name,
			    p->tagged_subif[vid], vid);
	}
	return 0;
}

/*
 * 把接口加入指定 BD，并维护影子状态。
 *
 * 底层 API：sw_interface_set_l2_bridge（见 vpp_sdk.c 的注释）：
 *   - enable=true 加入 bd_id；
 *   - enable=false 移出（回到 L3 模式）。
 *
 * 参数 subif 可以是：
 *   - 父接口 sw_if_index（access/native）；
 *   - tagged 子接口 sw_if_index（trunk tagged）。
 *
 * 注意：
 *   - 加入前先确保 BD 存在（ensure_bd）；
 *   - 如果当前已在别的 BD，先移出旧 BD；
 *   - 移出旧 BD 返回 -ENOENT 可以忽略（对象可能已被 VPP 删除）；
 *   - 影子状态 *current 只有在成功后才更新。
 */
static int membership_add(uint32_t subif, uint16_t vid, uint16_t *current)
{
	int rv;

	if (!subif)
		return -EINVAL;
	if (*current == vid)
		return 0;

	rv = ensure_bd(vid);
	if (rv)
		return rv;

	if (*current) {
		rv = vpp_sdk_set_l2_bridge(subif, *current, false);
		if (rv && rv != -ENOENT)
			vpp_sdk_log("subif %u: leave bd %u failed: %d", subif,
				    *current, rv);
		*current = 0;
	}

	rv = vpp_sdk_set_l2_bridge(subif, vid, true);
	if (rv) {
		vpp_sdk_set_error("subif %u: join bd %u failed: %d", subif,
				  vid, rv);
		return rv;
	}
	*current = vid;
	return 0;
}

/*
 * 把接口移出当前 BD。
 *
 * 底层 API：sw_interface_set_l2_bridge(enable=false)。
 * 注意：没有当前 BD 时直接返回；移出失败只记录日志，不阻断上层清理。
 */
static int membership_del(uint32_t subif, uint16_t *current)
{
	int rv;

	if (!subif || !*current)
		return 0;

	rv = vpp_sdk_set_l2_bridge(subif, *current, false);
	if (rv && rv != -ENOENT)
		vpp_sdk_log("subif %u: leave bd %u failed: %d", subif, *current,
			    rv);
	*current = 0;
	return 0;
}

/* 移出所有 tagged 子接口的 BD 成员关系（保留子接口对象）。 */
static void clear_tagged(struct vpp_port *p)
{
	for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++) {
		if (!p->tagged_bd[v])
			continue;
		(void)membership_del(p->tagged_subif[v], &p->tagged_bd[v]);
	}
}

/*
 * 清空一个端口的全部 VLAN 成员关系。
 *
 * untagged 成员在父接口上（这是 VPP untagged 快路径的要求），
 * tagged 成员在各自子接口上。
 */
static int port_clear_internal(struct vpp_port *p)
{
	clear_tagged(p);
	(void)membership_del(p->sw_if_index, &p->untagged_bd);
	return 0;
}

/*
 * 创建 VLAN（bridge domain）。
 *
 * 底层：ensure_bd() -> bridge_domain_add_del_v2(is_add=true)。
 * 该函数只保证 BD 存在；端口成员关系由 vpp_sdk_port_apply() 下发。
 */
int vpp_sdk_vlan_create(uint16_t vid)
{
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	rv = ensure_bd(vid);
	if (rv == 0)
		vpp_sdk_log("vlan %u: bridge domain ready", vid);
	return rv;
}

/*
 * 删除 VLAN（bridge domain）。
 *
 * 顺序：
 *   1. 遍历影子状态，移出该 VLAN 的所有成员（父接口/tagged 子接口）；
 *   2. bridge_domain_add_del_v2(is_add=false)。
 *
 * 注意：VPP 可能因仍有成员而拒绝删除 BD；先清理成员可以避免。
 * 子接口对象本身不删除（保留以便快速重建/复用），只移除成员关系。
 */
int vpp_sdk_vlan_delete(uint16_t vid)
{
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/* 先移除本 SDK 记录的成员关系，避免 BD 删除失败。 */
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (p->untagged_bd == vid)
			(void)membership_del(p->sw_if_index,
					     &p->untagged_bd);
		if (p->tagged_bd[vid] == vid)
			(void)membership_del(p->tagged_subif[vid],
					     &p->tagged_bd[vid]);
	}

	rv = vpp_sdk_bd_add_del(vid, false);
	if (rv == -ENOENT)
		rv = 0;
	if (rv == 0)
		vpp_sdk_log("vlan %u: bridge domain deleted", vid);
	else
		vpp_sdk_set_error("vlan %u: delete bridge domain failed: %d", vid,
				  rv);
	return rv;
}

/*
 * 应用一个端口的完整 switchport 状态。
 *
 * 参数：
 *   ifname      : zebra 的 Linux 接口名；
 *   enabled     : false = 清空端口 VLAN；
 *   trunk       : false = access，true = trunk；
 *   access_vlan : access VLAN；
 *   native_vlan : trunk native/PVID VLAN，0 = 无；
 *   allow_map   : trunk allow 位图（512 字节），可为 NULL。
 *
 * access 分支：
 *   - 创建/复用 untagged 子接口；
 *   - 清掉 tagged 成员；
 *   - 把 **父接口** 加入 access_vlan 的 BD（关键，见文件头说明）。
 *
 * trunk 分支：
 *   - native_vlan 非 0：untagged 子接口 + 父接口加入 native BD；
 *   - native_vlan 为 0：移出父接口的 untagged 成员；
 *   - 遍历 allow_map：为每个允许 VLAN 创建/复用 tagged 子接口，
 *     并把子接口加入对应 BD；
 *   - allow_map 中没有的 VLAN：移出对应 tagged 子接口。
 *
 * 注意：
 *   - 该函数是幂等的，重复调用只发送必要消息；
 *   - 任何一步失败会立即返回，已完成的步骤保留（无事务）；
 *   - 影子状态在成功步骤后更新，失败时可能处于部分状态，需要上层
 *     重新 apply 或 reconcile。
 */
int vpp_sdk_port_apply(const char *ifname, bool enabled, bool trunk,
		       uint16_t access_vlan, uint16_t native_vlan,
		       const uint8_t *allow_map)
{
	struct vpp_port *p = vpp_sdk_find_port(ifname);
	int rv = 0;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!p) {
		vpp_sdk_set_error("port %s not found in VPP interface dump",
				  ifname);
		return -ENODEV;
	}

	vpp_sdk_log("%s -> %s: enabled=%d mode=%s access=%u native=%u",
		    p->name, p->vpp_name, enabled, trunk ? "trunk" : "access",
		    access_vlan, native_vlan);

	if (!enabled) {
		(void)port_clear_internal(p);
		return 0;
	}

	if (!trunk) {
		/* access：一个 untagged 子接口 + 父接口加入 access BD。 */
		clear_tagged(p);
		rv = ensure_untagged_subif(p);
		if (rv)
			return rv;
		/* VPP untagged 报文保留父接口 sw_if_index，成员必须加父接口。 */
		return membership_add(p->sw_if_index, access_vlan,
				      &p->untagged_bd);
	}

	/* trunk：可选 native/PVID untagged 成员 + tagged 成员。 */
	if (native_vlan) {
		rv = ensure_untagged_subif(p);
		if (rv)
			return rv;
		rv = membership_add(p->sw_if_index, native_vlan,
				    &p->untagged_bd);
		if (rv)
			return rv;
	} else {
		(void)membership_del(p->sw_if_index, &p->untagged_bd);
	}

	for (uint16_t vid = VPP_SDK_VLAN_MIN; vid <= VPP_SDK_VLAN_MAX; vid++) {
		if (BITMAP_TEST(allow_map, vid)) {
			rv = ensure_tagged_subif(p, vid);
			if (rv)
				return rv;
			rv = membership_add(p->tagged_subif[vid], vid,
					    &p->tagged_bd[vid]);
			if (rv)
				return rv;
		} else if (p->tagged_bd[vid]) {
			(void)membership_del(p->tagged_subif[vid],
					     &p->tagged_bd[vid]);
		}
	}

	return 0;
}

/* 清空端口的 VLAN 成员关系；端口不存在返回 -ENODEV。 */
int vpp_sdk_port_clear(const char *ifname)
{
	struct vpp_port *p = vpp_sdk_find_port(ifname);

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!p)
		return -ENODEV;
	return port_clear_internal(p);
}

/* 端口是否在 VPP 映射中。 */
bool vpp_sdk_port_exists(const char *ifname)
{
	return vpp_sdk_is_ready() && vpp_sdk_find_port(ifname) != NULL;
}
