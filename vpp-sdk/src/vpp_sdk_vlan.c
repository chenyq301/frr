/*
 * vpp_sdk_vlan.c - VLAN（bridge domain）与 switchport 的 VPP 编程。
 *
 * 对象映射（第一阶段）：
 *   VLAN               <-> bridge domain（bd_id == vid）
 *   access / trunk native <-> 父接口（untagged 报文直接走主接口）
 *   trunk tagged       <-> tagged 子接口（sub_id=vid，
 *                        ONE_TAG|EXACT_MATCH）
 *   端口成员关系       <-> sw_interface_set_l2_bridge
 *
 * 最重要的 VPP 语义（已由 trace + ping 验证）：
 *   VPP 的 ethernet-input 对 untagged 报文走快路径，buffer 里保留的是
 *   父接口 sw_if_index，而不是子接口索引。因此：
 *     - access/native 的 BD 成员必须加在 **父接口** 上；
 *     - trunk tagged 才把成员加在子接口上；
 *     - VPP 主接口自身占用 untagged 匹配槽，无法再创建 sub_id=0 的
 *       untagged 子接口（会返回 "vlan is already in use"，retval=-1），
 *       所以本 SDK 不再创建 untagged 子接口。
 *
 * 本文件通过影子状态（struct vpp_port）保证重复 vtysh 配置的幂等性。
 */
#include "vpp_sdk_internal.h"
#include "vpp_sdk_srcpolicy.h"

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
 * VPP binary API 枚举：SUB_IF_API_FLAG_*（interface_types.api.vapi.h）。
 *
 * 功能：子接口标志组合。
 *   ONE_TAG|EXACT_MATCH (2|16=18)：
 *     单层 802.1Q 子接口，匹配 outer_vlan_id 指定的 VLAN。
 *
 * 注意：不再使用 NO_TAGS 组合创建 untagged 子接口：主接口已经占用
 * untagged 匹配槽，重复创建会被 VPP 拒绝（"vlan is already in use"）。
 * untagged/access/native 一律直接使用父接口。
 */
#define SUBIF_ONE_TAG  (SUB_IF_API_FLAG_ONE_TAG | SUB_IF_API_FLAG_EXACT_MATCH)

/*
 * 错误码统一在 vpp_sdk_internal.h 定义（VPP_ERR_*）：
 *   -56  子接口已存在；
 *   -119 BD 已存在（本 SDK 会再校验 bd_tag）；
 *   -2   索引越界/已回收；
 *   -98  索引存在但不是子接口。
 * 注意：这些是业务错误码，不是 vapi 传输错误；在回调的
 * reply->retval 中返回，不能用 VAPI_OK 判断成功。
 */

/* 前置声明：ensure_tagged_subif 失败回滚时需要删除子接口。 */
static int delete_subif_safe(struct vpp_port *p, uint32_t *idx,
			     const char *what);

/* trunk allow 位图测试宏已统一放在 vpp_sdk_util.h（VPP_SDK_BITMAP_TEST）。 */

/*
 * 确保 VLAN 对应的 bridge domain 存在。
 *
 * 底层 API：bridge_domain_add_del_v2（见 vpp_sdk.c 的注释）。
 * 注意：
 *   - BD 已存在时 vpp_sdk_bd_add_del() 会校验 bd_tag：
 *       本 SDK 的对象 -> 返回 0（幂等）；
 *       外部对象     -> 返回 -EEXIST，这里原样上抛；
 *   - 如果 BD 存在但属性（arp_term 等）不同，本函数不会更新，
 *     后续需要 reconcile 时再处理。
 */
static int ensure_bd(uint16_t vid)
{
	int rv = vpp_sdk_bd_add_del(vid, true);

	if (rv == 0)
		return 0;
	vpp_sdk_set_error("vlan %u: create bridge domain failed: %d", vid, rv);
	return rv;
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
 *   - 子接口 MTU 不会自动继承父接口：这里用 dump 得到的
 *     parent_mtu（未知时回退 1500），避免父口 9000 被截断到 1500；
 *   - set_mtu/set_up 失败必须回滚子接口，不能吞返回值。
 */
static int ensure_tagged_subif(struct vpp_port *p, uint16_t vid)
{
	uint32_t mtu = p->parent_mtu ? p->parent_mtu : 1500;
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

	rv = vpp_sdk_if_set_mtu(p->tagged_subif[vid], mtu);
	if (rv) {
		vpp_sdk_set_error("%s: set tagged subif %u mtu %u failed: %d",
				  p->name, p->tagged_subif[vid], mtu, rv);
		delete_subif_safe(p, &p->tagged_subif[vid], "tagged");
		return rv;
	}
	rv = vpp_sdk_if_set_up(p->tagged_subif[vid]);
	if (rv) {
		vpp_sdk_set_error("%s: set tagged subif %u up failed: %d",
				  p->name, p->tagged_subif[vid], rv);
		delete_subif_safe(p, &p->tagged_subif[vid], "tagged");
		return rv;
	}

	vpp_sdk_log("%s: tagged subif %u for vid %u created (mtu=%u)",
		    p->name, p->tagged_subif[vid], vid, mtu);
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
	uint16_t old = *current;
	int rv;

	if (!subif)
		return -EINVAL;
	if (old == vid)
		return 0;

	rv = ensure_bd(vid);
	if (rv)
		return rv;

	if (old) {
		rv = vpp_sdk_set_l2_bridge(subif, old, false);
		if (rv && rv != -ENOENT) {
			/* 旧 BD 都摘不掉：保持影子不变，直接失败。 */
			vpp_sdk_warn("subif %u: leave bd %u failed: %d",
				     subif, old, rv);
			return rv;
		}
		*current = 0;
	}

	rv = vpp_sdk_set_l2_bridge(subif, vid, true);
	if (rv) {
		vpp_sdk_set_error("subif %u: join bd %u failed: %d", subif,
				  vid, rv);
		/*
		 * P1-3：迁移失败回滚。
		 * 旧 BD 已经摘除，必须重新加回；否则端口会处于“无 BD”
		 * 状态，数据面静默丢包。
		 */
		if (old) {
			int brv = vpp_sdk_set_l2_bridge(subif, old, true);

			if (brv)
				vpp_sdk_warn("subif %u: rollback to bd %u "
					     "failed: %d", subif, old, brv);
			else
				*current = old;
		}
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
	if (rv == -ENOENT || rv == VPP_ERR_INVALID_SW_IF ||
	    rv == VPP_ERR_INVALID_SUBIF) {
		/* 对象已不存在：按成功处理并清零影子。 */
		*current = 0;
		return 0;
	}
	if (rv) {
		/* P1-2：删除失败必须上抛，不能吞掉后返回成功。 */
		vpp_sdk_warn("subif %u: leave bd %u failed: %d", subif,
			     *current, rv);
		return rv;
	}
	*current = 0;
	return 0;
}

/*
 * 删除一个子接口并清零影子索引。
 *
 * 调用前必须先把子接口移出 BD；本函数只处理 delete_subif。
 * - 0：删除成功；
 * - -ENOENT：对象已不存在（通用 errno 形式），视为成功；
 * - -2（INVALID_SW_IF_INDEX）：索引已被回收/越界（例如重复删除），
 *   视为已清理；
 * - -98（INVALID_SUB_SW_IF_INDEX）：索引存在但已不是子接口
 *   （影子记录错误或对象已被替换），也清零，避免每次 apply
 *   都重试同一个无效索引；
 * - 其他错误：保留索引，便于后续重试/对账。
 */
static int delete_subif_safe(struct vpp_port *p, uint32_t *idx,
			     const char *what)
{
	int rv;

	if (!idx || !*idx)
		return 0;

	rv = vpp_sdk_delete_subif(*idx);
	if (rv == 0 || rv == -ENOENT || rv == VPP_ERR_INVALID_SW_IF ||
	    rv == VPP_ERR_INVALID_SUBIF) {
		vpp_sdk_log("%s: %s subif %u cleaned up (rv=%d)",
			    p->name, what, *idx, rv);
		*idx = 0;
		return 0;
	}
	/* P1-2：删除失败保留影子索引，由上层收集并返回。 */
	vpp_sdk_warn("%s: delete %s subif %u failed: %d", p->name, what, *idx,
		     rv);
	return rv;
}

/*
 * 移出所有 tagged 子接口的 BD 成员关系，并删除子接口。
 *
 * P1-2：中途失败不提前返回，继续清理其它 VLAN，返回第一个错误，
 * 避免一个坏索引导致剩余子接口全部泄漏。
 */
static int clear_tagged(struct vpp_port *p)
{
	int first = 0;

	for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++) {
		int rv;

		if (p->tagged_bd[v]) {
			rv = membership_del(p->tagged_subif[v],
					    &p->tagged_bd[v]);
			if (rv && !first)
				first = rv;
		}
		if (p->tagged_subif[v]) {
			rv = delete_subif_safe(p, &p->tagged_subif[v],
					       "tagged");
			if (rv && !first)
				first = rv;
		}
	}
	return first;
}

/*
 * 清空一个端口的全部 VLAN 成员关系，并删除 tagged 子接口。
 *
 * untagged 成员在父接口上（没有独立子接口对象）；
 * tagged 成员在各自子接口上。
 * 顺序：先移出 BD，再 delete_subif，最后清零影子。
 */
/*
 * 设置/清除端口 PVID（access / native VLAN）。
 *
 * 参数：
 *   p     : 端口影子；
 *   on    : true 设置，false 清除；
 *   vid   : PVID 值。
 *
 * 行为：
 *   - VPP 支持 sw_interface_set_pvid 时才下发；否则（旧 VPP）只告警
 *     并返回 0，保证非 native 场景仍可用；
 *   - 设置时 pvid_sw_if_index 用父接口（本 SDK 的 access/native 都
 *     把父接口挂进 BD）；
 *   - 记录 p->pvid_vid 供 reconcile 与删除时清理。
 */
static int port_set_pvid(struct vpp_port *p, bool on, uint16_t vid)
{
	int rv;

	if (!vpp_sdk.has_pvid) {
		if (on)
			vpp_sdk_warn("%s: VPP lacks PVID support; "
				     "native vlan %u not applied",
				     p->name, vid);
		return 0;
	}

	if (on) {
		rv = vpp_sdk_set_pvid(p->sw_if_index, p->sw_if_index, vid);
		if (rv) {
			vpp_sdk_set_error("%s: set pvid %u failed: %d",
					  p->name, vid, rv);
			return rv;
		}
		p->pvid_vid = vid;
	} else {
		rv = vpp_sdk_set_pvid(p->sw_if_index, ~0u, 0);
		if (rv) {
			vpp_sdk_set_error("%s: clear pvid failed: %d",
					  p->name, rv);
			return rv;
		}
		p->pvid_vid = 0;
	}
	return 0;
}

static int port_clear_internal(struct vpp_port *p)
{
	int first = clear_tagged(p);
	int rv = membership_del(p->sw_if_index, &p->untagged_bd);

	if (rv && !first)
		first = rv;
	/* 清空端口时同步清除 PVID，避免残留 native 归类。 */
	rv = port_set_pvid(p, false, 0);
	if (rv && !first)
		first = rv;
	return first;
}

/*
 * 创建 VLAN（bridge domain）。
 *
 * 底层：ensure_bd() -> bridge_domain_add_del_v2(is_add=true)。
 * 该函数只保证 BD 存在；端口成员关系由 vpp_sdk_port_apply() 下发。
 */
static int vpp_sdk_vlan_create_locked(uint16_t vid)
{
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/*
	 * 先记录期望 VLAN：上层（FRR NB）在 APPLY 失败时仍可能提交
	 * 配置；desired 跟随“已提交的意图”，重连后由 reconcile 重试。
	 */
	vpp_sdk_desired.vlans[vid / 8] |= (uint8_t)(1u << (vid % 8));

	rv = ensure_bd(vid);
	if (rv == 0)
		vpp_sdk_log("vlan %u: bridge domain ready", vid);
	return rv;
}

int vpp_sdk_vlan_create(uint16_t vid)
{
	int rv;

	vpp_sdk_lock();
	rv = vpp_sdk_vlan_create_locked(vid);
	vpp_sdk_unlock();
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
 * 该 VLAN 下由本 SDK 创建的 tagged 子接口会一并删除，避免残留；
 * access/native 只移除父接口的成员关系，父接口本身保留。
 */
static int vpp_sdk_vlan_delete_locked(uint16_t vid)
{
	int first = 0;
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/*
	 * 先清除期望位：上层可能已经提交了删除意图；即使本次删除失败，
	 * 重连后也不应把 VLAN 再建回来。
	 */
	vpp_sdk_desired.vlans[vid / 8] &= (uint8_t)~(1u << (vid % 8));

	/*
	 * 先移除本 SDK 记录的成员关系，并删除对应子接口，避免 BD 删除失败。
	 * P1-2：每个失败都记录但继续清理其它端口，最后返回第一个错误。
	 */
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (p->untagged_bd == vid) {
			rv = membership_del(p->sw_if_index,
					    &p->untagged_bd);
			if (rv && !first)
				first = rv;
		}
		if (p->tagged_bd[vid] == vid) {
			rv = membership_del(p->tagged_subif[vid],
					    &p->tagged_bd[vid]);
			if (rv && !first)
				first = rv;
		}
		if (p->tagged_subif[vid]) {
			rv = delete_subif_safe(p, &p->tagged_subif[vid],
					       "tagged");
			if (rv && !first)
				first = rv;
		}
	}

	rv = vpp_sdk_bd_add_del(vid, false);
	if (rv == -ENOENT)
		rv = 0;
	if (rv && !first)
		first = rv;

	if (!first)
		vpp_sdk_log("vlan %u: bridge domain deleted", vid);
	else
		vpp_sdk_set_error("vlan %u: delete failed (first error %d)",
				  vid, first);
	return first;
}

int vpp_sdk_vlan_delete(uint16_t vid)
{
	int rv;

	vpp_sdk_lock();
	rv = vpp_sdk_vlan_delete_locked(vid);
	vpp_sdk_unlock();
	return rv;
}

/*
 * 端口 apply 的实际下发逻辑（不校验、不加锁、不更新期望状态）。
 *
 * 参数：
 *   p           : 已映射的端口影子对象；
 *   enabled     : false = 清空端口；
 *   trunk       : false=access，true=trunk；
 *   access_vlan : access VLAN；
 *   native_vlan : trunk native/PVID，0=无；
 *   allow_map   : trunk allowed 位图，可为 NULL。
 *
 * access 分支：
 *   - 清掉 tagged 成员；
 *   - 把父接口加入 access BD（VPP untagged 快路径保留父接口索引）。
 *
 * trunk 分支：
 *   - native 非 0：父接口加入 native BD；
 *   - native 为 0：父接口移出 BD；
 *   - allow_map 中的 VLAN：创建/复用 tagged 子接口并加入 BD；
 *   - 不在 allow_map 中的 tagged 成员：移出 BD 并删除子接口。
 *
 * 注意：
 *   - 这是“尽力而为”的下发，没有跨消息事务；
 *   - 失败时已完成步骤保留，由调用方决定回滚/对账；
 *   - 所有错误原样返回（-ENOENT/-2/-98 已在子函数里归一）。
 */
static int port_apply_raw(struct vpp_port *p, bool enabled, bool trunk,
			  uint16_t access_vlan, uint16_t native_vlan,
			  const uint8_t *allow_map)
{
	int rv = 0;

	vpp_sdk_log("%s -> %s: enabled=%d mode=%s access=%u native=%u",
		    p->name, p->vpp_name, enabled, trunk ? "trunk" : "access",
		    access_vlan, native_vlan);

	/*
	 * 功能：判断父接口 admin 状态，父口 down 时给出告警。
	 *
	 * IF_STATUS_API_FLAG_ADMIN_UP 是 UAPI 的 admin-up 位（值 1），
	 * 来自 sw_interface_details.flags。
	 * 注意：该标志只读；父口 down 时仍允许预配置，但数据面不转发。
	 */
	uint32_t parent_up = p->parent_flags & IF_STATUS_API_FLAG_ADMIN_UP;

	if (enabled && p->parent_flags && !parent_up) {
		vpp_sdk_warn("%s: parent %s is admin down; VLAN config will "
			     "not forward until the interface is up",
			     p->name, p->vpp_name);
		/*
		 * 默认只告警，允许预配置；严格模式用于“down 端口不得挂
		 * BD”的部署，由 VPP_SDK_PARENT_DOWN_STRICT=1 打开。
		 */
		if (vpp_sdk_env_truthy("VPP_SDK_PARENT_DOWN_STRICT")) {
			vpp_sdk_set_error(
				"%s: parent %s is admin down (strict mode)",
				p->name, p->vpp_name);
			return -ENETDOWN;
		}
	}

	if (!enabled)
		return port_clear_internal(p);

	if (!trunk) {
		rv = clear_tagged(p);
		if (rv) {
			vpp_sdk_set_error("%s: clear tagged members failed: %d",
					  p->name, rv);
			return rv;
		}
		rv = membership_add(p->sw_if_index, access_vlan,
				    &p->untagged_bd);
		if (rv)
			return rv;
		/*
		 * access：父接口即 PVID 接口。无标签帧归类到父接口并进入
		 * access_vlan 的 BD；出向到该 BD 时由 VPP 去标签（见
		 * ethernet_build_rewrite 的 PVID 分支）。
		 */
		return port_set_pvid(p, true, access_vlan);
	}

	if (native_vlan) {
		rv = membership_add(p->sw_if_index, native_vlan,
				    &p->untagged_bd);
		if (rv)
			return rv;
	} else {
		rv = membership_del(p->sw_if_index, &p->untagged_bd);
		if (rv)
			return rv;
	}

	/*
	 * trunk 的 native VLAN：无标签帧进 native 的 BD，其余 VID 走
	 * tagged 子接口。这里把父接口设为 PVID 接口，实现"进出双向"
	 * 标准 native 语义；没有 native 时清除 PVID。
	 */
	rv = port_set_pvid(p, native_vlan != 0, native_vlan);
	if (rv)
		return rv;

	int first = 0;

	for (uint16_t vid = VPP_SDK_VLAN_MIN; vid <= VPP_SDK_VLAN_MAX; vid++) {
		if (VPP_SDK_BITMAP_TEST(allow_map, vid)) {
			rv = ensure_tagged_subif(p, vid);
			if (rv)
				return rv;
			rv = membership_add(p->tagged_subif[vid], vid,
					    &p->tagged_bd[vid]);
			if (rv)
				return rv;
		} else if (p->tagged_bd[vid]) {
			rv = membership_del(p->tagged_subif[vid],
					    &p->tagged_bd[vid]);
			if (rv && !first)
				first = rv;
			rv = delete_subif_safe(p, &p->tagged_subif[vid],
					       "tagged");
			if (rv && !first)
				first = rv;
		}
	}
	return first;
}

/*
 * 应用一个端口的完整 switchport 状态（公共入口）。
 *
 * P1-3：失败回滚。
 *   - 有旧期望配置：重新下发旧配置；
 *   - 没有旧配置：清空本次可能残留的对象。
 * P1-6：成功后把配置写入期望状态，供重连 reconcile 使用。
 */
int vpp_sdk_port_apply(const char *ifname, bool enabled, bool trunk,
		       uint16_t access_vlan, uint16_t native_vlan,
		       const uint8_t *allow_map)
{
	struct vpp_sdk_port_cfg old, *cur;
	bool have_old;
	struct vpp_port *p;
	int rv;

	vpp_sdk_lock();

	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	p = vpp_sdk_find_port(ifname);
	if (!p) {
		vpp_sdk_set_error("port %s not found in VPP interface dump",
				  ifname);
		vpp_sdk_unlock();
		return -ENODEV;
	}

	switch (vpp_sdk_validate_switchport(enabled, trunk, access_vlan,
					    native_vlan, allow_map)) {
	case VPP_SDK_SWPORT_OK:
		break;
	case VPP_SDK_SWPORT_BAD_ACCESS:
		vpp_sdk_set_error("%s: invalid access vlan %u", p->name,
				  access_vlan);
		vpp_sdk_unlock();
		return -EINVAL;
	case VPP_SDK_SWPORT_BAD_NATIVE:
		vpp_sdk_set_error("%s: invalid native vlan %u", p->name,
				  native_vlan);
		vpp_sdk_unlock();
		return -EINVAL;
	case VPP_SDK_SWPORT_NATIVE_CONFLICT:
		vpp_sdk_set_error(
			"%s: native vlan %u is also in allowed list",
			p->name, native_vlan);
		vpp_sdk_unlock();
		return -EINVAL;
	}

	cur = vpp_sdk_desired_find(ifname);
	have_old = cur != NULL;
	if (have_old)
		old = *cur;

	/*
	 * 记录“已提交的期望配置”：即使本次下发失败，FRR NB 也可能
	 * 提交配置；desired 跟随配置意图，重连/下一次 reconcile 重试。
	 * 数据面仍按 P1-3 回滚到旧配置，避免迁移失败后端口无 BD。
	 */
	if (enabled) {
		cur = vpp_sdk_desired_alloc(ifname);
		if (!cur) {
			vpp_sdk_warn("%s: desired state table full", p->name);
		} else {
			cur->enabled = true;
			cur->trunk = trunk;
			cur->access_vlan = access_vlan;
			cur->native_vlan = native_vlan;
			if (allow_map)
				memcpy(cur->allow_map, allow_map,
				       sizeof(cur->allow_map));
			else
				memset(cur->allow_map, 0,
				       sizeof(cur->allow_map));
		}
	} else {
		cur = vpp_sdk_desired_find(ifname);
		if (cur)
			cur->used = false;
	}

	rv = port_apply_raw(p, enabled, trunk, access_vlan, native_vlan,
			    allow_map);
	if (rv) {
		vpp_sdk_warn("%s: apply failed: %d; rolling back", p->name,
			     rv);
		if (have_old) {
			int brv = port_apply_raw(p, old.enabled, old.trunk,
						 old.access_vlan,
						 old.native_vlan,
						 old.allow_map);

			if (brv)
				vpp_sdk_warn("%s: rollback failed: %d",
					     p->name, brv);
		} else {
			/* 没有旧配置：清掉本次可能已经创建的对象。 */
			(void)port_clear_internal(p);
		}
		vpp_sdk_unlock();
		return rv;
	}

	vpp_sdk_unlock();
	return 0;
}

/* 清空端口的 VLAN 成员关系；端口不存在返回 -ENODEV。 */
int vpp_sdk_port_clear(const char *ifname)
{
	struct vpp_sdk_port_cfg *cur;
	struct vpp_port *p;
	int rv;

	vpp_sdk_lock();

	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}
	p = vpp_sdk_find_port(ifname);
	if (!p) {
		vpp_sdk_unlock();
		return -ENODEV;
	}

	rv = port_clear_internal(p);
	if (rv == 0) {
		cur = vpp_sdk_desired_find(ifname);
		if (cur)
			cur->used = false;
	}
	vpp_sdk_unlock();
	return rv;
}

/* 端口是否在 VPP 映射中。 */
bool vpp_sdk_port_exists(const char *ifname)
{
	bool exists;

	vpp_sdk_lock();
	exists = vpp_sdk_is_ready() && vpp_sdk_find_port(ifname) != NULL;
	vpp_sdk_unlock();
	return exists;
}

/*
 * 重连后按期望状态重建 VPP 对象（P1-6）。
 *
 * 顺序：
 *   1. 期望 VLAN：ensure_bd（带 bd_tag 归属校验）；
 *   2. reload ports：按 VPP 名重新映射 sw_if_index，影子状态清零；
 *   3. 逐端口重新下发最后一次成功的 switchport 配置。
 *
 * 说明：
 *   - VPP 未重启时 create_subif 会返回 -56，ensure_tagged_subif 会
 *     通过 dump 反查复用已有子接口；
 *   - VPP 重启后 sw_if_index 变化，reload_ports 会按名字重新绑定；
 *   - 返回第一个错误，但会尽量继续处理其它 VLAN/端口。
 */
int vpp_sdk_reconcile(void)
{
	int first = 0;
	int rv;

	vpp_sdk_lock();

	if (!vpp_sdk_is_ready()) {
		vpp_sdk_unlock();
		return VPP_SDK_ERR;
	}

	for (uint16_t vid = VPP_SDK_VLAN_MIN; vid <= VPP_SDK_VLAN_MAX; vid++) {
		if (!VPP_SDK_BITMAP_TEST(vpp_sdk_desired.vlans, vid))
			continue;
		rv = ensure_bd(vid);
		if (rv && !first)
			first = rv;
	}

	rv = vpp_sdk_reload_ports();
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	/*
	 * laguard 重放：放在 VLAN 部分之后。
	 *
	 * 注意：
	 *   - 失败不阻断 VLAN 对账，只记录第一个错误；
	 *   - 插件未加载时返回 -ENOSYS，属正常情况，静默忽略；
	 *   - 顺序由 vpp_sdk_laguard_reconcile 内部保证
	 *     （global -> 每接口 interface_set -> 告警订阅）。
	 */
	{
		int lag_rv = vpp_sdk_laguard_reconcile();

		if (lag_rv && lag_rv != -ENOSYS && !first)
			first = lag_rv;
	}

	/* ddosguard：沿用同一影子/reconcile 模型，enforce 最后设置。
	 * 插件缺失返回 -ENOSYS，不阻断 VLAN/laguard。 */
	{
		int dd_rv = vpp_sdk_ddosguard_reconcile();

		if (dd_rv && dd_rv != -ENOSYS && !first)
			first = dd_rv;
	}

#ifdef VPP_SDK_ENABLE_SCANGUARD
	/* scanguard：插件缺失返回 -ENOTSUP，属正常情况，不阻断 VLAN/laguard/ddosguard。
	 * 调用时已持有 vpp_sdk_lock，业务层 reconcile 内部不再加锁。 */
	{
		int sg_rv = vpp_sdk_scanguard_reconcile();

		if (sg_rv && sg_rv != -ENOTSUP && !first)
			first = sg_rv;
	}
#endif

	/* srcpolicy（sgcore）：后端未就绪返回 -ENOSYS，属正常情况，不阻断其它模块。 */
	{
		int sp_rv = vpp_sdk_srcpolicy_reconcile();

		if (sp_rv && sp_rv != -ENOSYS && !first)
			first = sp_rv;
	}

	for (int i = 0; i < vpp_sdk_desired.nports; i++) {
		struct vpp_sdk_port_cfg *cfg = &vpp_sdk_desired.ports[i];
		struct vpp_port *p;

		if (!cfg->used)
			continue;
		p = vpp_sdk_find_port(cfg->name);
		if (!p) {
			vpp_sdk_warn("reconcile: port %s not found", cfg->name);
			continue;
		}
		rv = port_apply_raw(p, cfg->enabled, cfg->trunk,
				    cfg->access_vlan, cfg->native_vlan,
				    cfg->allow_map);
		if (rv && !first)
			first = rv;
	}

	if (first)
		vpp_sdk_set_error("reconcile failed (first error %d)", first);
	else {
		int nvlan = 0;

		for (uint16_t vid = VPP_SDK_VLAN_MIN;
		     vid <= VPP_SDK_VLAN_MAX; vid++)
			if (VPP_SDK_BITMAP_TEST(vpp_sdk_desired.vlans, vid))
				nvlan++;
		vpp_sdk_log("reconcile done: %d vlan(s), %d port(s)",
			    nvlan, vpp_sdk_desired.nports);
	}
	vpp_sdk_unlock();
	return first;
}
