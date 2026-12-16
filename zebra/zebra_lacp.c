// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra LACP aggregation state and HAL glue.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "vty.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "zebra/interface.h"
#include "zebra/zebra_lacp.h"
#include "zebra/zebra_switch.h"
#include "zebra/redistribute.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_lldp.h"
#include "zebra/zserv.h"
#include "zebra/zapi_msg.h"
#include "hsl/hsl_lag.h"
#include "hsl/hsl_packet_linux.h"


DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_GROUP, "zebra LACP group");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_MEMBER, "zebra LACP member");

static struct zebra_lacp_group *zebra_lacp_groups;

static void zebra_lag_member_flag(struct interface *ifp, bool member,
				  const char *group);
static void zebra_lag_sync_if_send(struct interface *ifp);
static void zebra_lag_nb_set_if_entry(const char *gname,
				      struct interface *agg);

static const char *zebra_lacp_op_str(uint8_t op)
{
	return op ? "DELETE" : "UPDATE";
}

static struct zebra_lacp_group *zebra_lacp_group_find(const char *name)
{
	struct zebra_lacp_group *group;

	for (group = zebra_lacp_groups; group; group = group->next)
		if (!strcmp(group->name, name))
			return group;

	return NULL;
}

static struct zebra_lacp_group *zebra_lacp_group_get(const char *name)
{
	struct zebra_lacp_group *group;

	group = zebra_lacp_group_find(name);
	if (group)
		return group;

	group = XCALLOC(MTYPE_ZEBRA_LACP_GROUP, sizeof(*group));
	snprintf(group->name, sizeof(group->name), "%s", name);
	group->next = zebra_lacp_groups;
	zebra_lacp_groups = group;
	return group;
}

static struct zebra_lacp_member *
zebra_lacp_member_find(struct zebra_lacp_group *group, const char *name)
{
	struct zebra_lacp_member *member;

	for (member = group->members; member; member = member->next)
		if (!strcmp(member->name, name))
			return member;

	return NULL;
}

static struct zebra_lacp_member *
zebra_lacp_member_get(struct zebra_lacp_group *group, const char *name)
{
	struct zebra_lacp_member *member;

	member = zebra_lacp_member_find(group, name);
	if (member)
		return member;

	member = XCALLOC(MTYPE_ZEBRA_LACP_MEMBER, sizeof(*member));
	snprintf(member->name, sizeof(member->name), "%s", name);
	member->next = group->members;
	group->members = member;
	return member;
}

/* -------------------------------------------------------------------------
 * agg 端口对应内核 bond 设备（aggN <-> Linux bond）
 *
 * 决策（07 方案）：
 *   - 内核 bond 模式固定 XOR（不启用 802.3ad，LACP 协议在 lacpd）；
 *   - 内核成员集合 = lacpd selected 集合（与 VPP BondEthernetN 一致）：
 *     selected 成员以 IFLA_MASTER 挂到内核 bond，非 selected 成员 detach；
 *   - 内核无 bonding / 无权限时只告警，不阻断控制面（降级为 06 的伪接口）。
 * 开关：环境变量 ZEBRA_LAG_KERNEL_BOND=0 关闭（默认开启）。
 * ------------------------------------------------------------------------- */
static int zebra_lag_kernel_bond_enabled(void)
{
	static int cached = -1;

	if (cached < 0) {
		const char *v = getenv("ZEBRA_LAG_KERNEL_BOND");

		cached = (v && !strcmp(v, "0")) ? 0 : 1;
	}
	return cached;
}

/*
 * 通知 lacpd：成员口即将被内核 bond enslave（zebra 为 enslave 会先
 * 临时 down 成员口，lacpd 收到该口的 DOWN/UP 事件时做短暂防抖，
 * 不把 LACP selected 打回 expired）。
 */
static void zebra_lag_enslave_notify(const char *member)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_SYSTEM, 0);
	struct stream *s;
	uint16_t nlen;

	if (!client || !member)
		return;
	s = stream_new(64);
	zclient_create_header(s, ZEBRA_LAG_MEMBER_ENSLAVE, VRF_DEFAULT);
	nlen = strlen(member);
	stream_putw(s, nlen);
	stream_put(s, member, nlen);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zserv_send_message(client, s);
}

/* 把成员口挂到内核 agg bond（master 非空）或 detach（master 为空）。 */
static void zebra_lag_kernel_member_master(struct zebra_lacp_group *group,
					   const char *member_name,
					   ifindex_t m_ifindex, bool enslave)
{
	struct interface *agg, *mifp;

	if (!zebra_lag_kernel_bond_enabled())
		return;
	agg = if_lookup_by_name(group->name, VRF_DEFAULT);
	mifp = if_lookup_by_name(member_name, VRF_DEFAULT);
	if (!mifp)
		return;
	if (enslave) {
		if (!agg || agg->ifindex == IFINDEX_INTERNAL)
			return;
		zebra_lag_enslave_notify(member_name);
		if (kernel_interface_set_master(agg, mifp) != 0)
			zlog_warn("zebra: cannot enslave %s to kernel bond %s",
				  member_name, group->name);
		else
			zlog_info("zebra: kernel bond %s member %s attached (IFLA_MASTER)",
				  group->name, member_name);
	} else {
		/*
		 * detach：IFLA_MASTER=0。kernel_interface_set_master() 不支持
		 * master 为空，这里复用同一 netlink 通道写 master=0。
		 */
		if (kernel_interface_set_master(NULL, mifp) != 0)
			zlog_warn("zebra: cannot detach %s from kernel bond",
				  member_name);
		else
			zlog_info("zebra: kernel bond %s member %s detached",
				  group->name, member_name);
	}
}

/* 当前组的 selected 成员集合是否包含某成员（以 lacpd enabled 为准）。 */
static bool zebra_lag_member_selected(const struct zebra_lacp_group *group,
				      const char *name)
{
	struct zebra_lacp_member *member;

	for (member = group->members; member; member = member->next)
		if (!strcmp(member->name, name))
			return member->enabled;
	return false;
}

static void zebra_lacp_member_remove(struct zebra_lacp_group *group,
				     struct zebra_lacp_member *member)
{
	struct zebra_lacp_member **prev;

	for (prev = &group->members; *prev; prev = &(*prev)->next) {
		if (*prev != member)
			continue;

		*prev = member->next;
		if (member->enslaved) {
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->mode,
				group->name, member->name, member->ifindex,
				false, member->actor_state,
				member->partner_state, member->local_sysid,
				member->remote_sysid);
			/* 内核 bond 成员同样移出（幂等：非 selected 时本就是 detached）。 */
			zebra_lag_kernel_member_master(group, member->name,
						       member->ifindex, false);
		}
		zebra_lag_member_flag(
			if_lookup_by_name(member->name, VRF_DEFAULT), false,
			NULL);
		XFREE(MTYPE_ZEBRA_LACP_MEMBER, member);
		return;
	}
}

static void zebra_lacp_group_delete(struct zebra_lacp_group *group)
{
	struct zebra_lacp_member *member, *next;
	struct zebra_lacp_group **prev;

	if (!group)
		return;

	for (member = group->members; member; member = next) {
		next = member->next;
		if (member->enslaved) {
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->mode,
				group->name, member->name, member->ifindex,
				false, member->actor_state,
				member->partner_state, member->local_sysid,
				member->remote_sysid);
			zebra_lag_kernel_member_master(group, member->name,
						       member->ifindex, false);
		}
		/*
		 * 清除成员口的 LAG 成员标记（zebra_if->lag_member / lag_group）：
		 * 否则组删除后接口仍被视为 LAG 成员，zebra_switchport 的
		 * NB VALIDATE 会拒绝其 L2 配置（"... is a member of aggN;
		 * L2 configuration is not allowed"）。zebra_lacp_member_remove()
		 * 有清除，组删除路径此前漏了。
		 */
		zebra_lag_member_flag(
			if_lookup_by_name(member->name, VRF_DEFAULT), false,
			NULL);
		XFREE(MTYPE_ZEBRA_LACP_MEMBER, member);
	}

	if (group->created)
		(void)zebra_switch_hal_lag_apply(
			ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE, group->mode,
			group->name, NULL, 0, false, 0, 0, NULL, NULL);

	for (prev = &zebra_lacp_groups; *prev; prev = &(*prev)->next) {
		if (*prev != group)
			continue;
		*prev = group->next;
		XFREE(MTYPE_ZEBRA_LACP_GROUP, group);
		return;
	}
}

static bool lag_if_has_global_addr(const struct interface *ifp)
{
	struct connected *ifc;

	if (!ifp)
		return false;

	frr_each (if_connected, ifp->connected, ifc) {
		if (!ifc->address)
			continue;
		if (ifc->address->family == AF_INET)
			return true;
		if (ifc->address->family == AF_INET6 &&
		    !IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6))
			return true;
	}

	return false;
}

static bool lag_if_is_switchport(const struct interface *ifp)
{
	struct zebra_if *zif;
	struct zebra_switchport *sw;

	if (!ifp || !ifp->info)
		return false;
	zif = ifp->info;
	sw = &zif->switchport;
	return sw->enabled || zif->agg_l2_attr;
}

/*
 * 把首个成员口的 L2 profile 复制到 AGG（运行时 switchport 状态）。
 *
 * 说明：
 *   - AGG 的 L2/L3 类型及 L2 profile（enabled/mode/access/native/trunk
 *     allow）全部继承自首个成员口，由 Zebra 按首个成员口 zif->switchport
 *     计算，并在 AGG 创建/注册 HSL 时直接携带该属性（不再先按 L3 创建
 *     再切换）；
 *   - 继承的属性只保存在运行时（zebra_if->switchport）与 HSL（lsl_lag
 *     组），不写 YANG 配置，因此 show running-config 下 agg 不显示
 *     switchport 命令，用户配置保留在首个成员口上；AGG 上的 VLAN 子配置
 *     （mode/access/trunk...）仍由用户通过 CLI 配置并保存/回显；
 *   - 首个成员为 L3 时 AGG 按 L3 创建，不设置 switchport。
 */
static void lag_group_inherit_profile(struct interface *group,
				      struct interface *member,
				      struct zebra_lacp_group *lgrp)
{
	struct zebra_if *mzif, *gzif;
	struct zebra_switchport *msw, *gsw;

	if (!group || !member || !member->info || !group->info || !lgrp)
		return;

	mzif = member->info;
	msw = &mzif->switchport;
	gzif = group->info;
	gsw = &gzif->switchport;

	if (!bf_is_inited(gsw->trunk_allow))
		zebra_switchport_init(gsw);

	lgrp->profile_inited = true;
	lgrp->inherited_l2 = msw->enabled;
	lgrp->inherited_vlan =
		msw->enabled ? msw->access_vlan : 0;
	if (msw->enabled) {
		gzif->agg_l2_attr = true;
		gsw->enabled = true;
		gsw->mode = msw->mode;
		gsw->access_vlan = msw->access_vlan;
		gsw->native_vlan = msw->native_vlan;
		if (msw->mode == ZEBRA_SWITCHPORT_MODE_TRUNK &&
		    bf_is_inited(msw->trunk_allow)) {
			bf_free(gsw->trunk_allow);
			gsw->trunk_allow = bf_copy(msw->trunk_allow);
		} else if (bf_is_inited(gsw->trunk_allow)) {
			/* access 模式：清空可能残留的 trunk allow 位图。 */
			memset(gsw->trunk_allow.data, 0,
			       gsw->trunk_allow.m * sizeof(word_t));
		}
	} else {
		gzif->agg_l2_attr = false;
		gsw->enabled = false;
		gsw->mode = ZEBRA_SWITCHPORT_MODE_ACCESS;
		gsw->access_vlan = ZEBRA_SWITCH_VLAN_MIN;
		gsw->native_vlan = 0;
		if (bf_is_inited(gsw->trunk_allow))
			memset(gsw->trunk_allow.data, 0,
			       gsw->trunk_allow.m * sizeof(word_t));
	}
	zlog_info("zebra: LAG %s inherits %s profile from first member %s (access_vlan=%u)",
		  group->name, msw->enabled ? "L2" : "L3", member->name,
		  msw->access_vlan);
}

/*
 * Compare the member's L2/L3 configuration with the Port-channel.
 * Returns true when compatible; on mismatch fills reason.
 *
 * 按需求：首个成员决定 AGG 类型，后续成员只做一致性校验：
 *   - L2/L3 类型必须与 AGG 一致；
 *   - VLAN 配置统一在 AGG 上完成（AGG 允许 switchport 子命令修改
 *     access/mode/trunk 等），成员口不允许再配置 switchport，因此后续
 *     成员只比较 L2/L3 类型，不再要求其 VLAN profile 必须等于 AGG 当前
 *     AGG 上的 VLAN 配置（否则 AGG 上修改 VLAN 后所有成员都会被误拒）。
 */
static bool lag_profile_match(struct interface *group,
			      struct interface *member, char *reason,
			      size_t reason_len)
{
	struct zebra_if *gzif, *mzif;
	struct zebra_switchport *gsw, *msw;

	if (!group || !member || !group->info || !member->info)
		return true;

	gzif = group->info;
	mzif = member->info;
	gsw = &gzif->switchport;
	msw = &mzif->switchport;

	if (lag_if_is_switchport(group) != msw->enabled) {
		snprintf(reason, reason_len, "switchport mode mismatch");
		return false;
	}

	/* TAP-backed LACP groups may not have an MTU populated yet; zero
	 * means unknown, not a mismatch. */
	if (group->mtu && member->mtu && group->mtu != member->mtu) {
		snprintf(reason, reason_len, "MTU mismatch (%u vs %u)",
			 group->mtu, member->mtu);
		return false;
	}

	if (group->vrf && member->vrf &&
	    group->vrf->vrf_id != member->vrf->vrf_id) {
		snprintf(reason, reason_len, "VRF mismatch");
		return false;
	}

	if (lag_if_has_global_addr(member)) {
		snprintf(reason, reason_len,
			 "member has IP address; configure it on %s",
			 group->name);
		return false;
	}

	return true;
}

static void zebra_lag_member_flag(struct interface *ifp, bool member,
				  const char *group)
{
	struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return;

	zif = ifp->info;
	zif->lag_member = member;
	if (member && group) {
		strlcpy(zif->lag_group, group, sizeof(zif->lag_group));
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_LAG_MEMBER);
	} else {
		zif->lag_group[0] = '\0';
		UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LAG_MEMBER);
	}
}

static void zebra_lag_reject(const char *group, const char *member,
			     const char *reason)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_SYSTEM, 0);
	struct stream *s;
	uint16_t glen, mlen, rlen;

	if (!client)
		return;

	s = stream_new(256);
	zclient_create_header(s, ZEBRA_LAG_REJECT, VRF_DEFAULT);
	glen = strlen(group);
	mlen = strlen(member);
	rlen = strlen(reason);
	stream_putw(s, glen);
	stream_put(s, group, glen);
	stream_putw(s, mlen);
	stream_put(s, member, mlen);
	stream_putw(s, rlen);
	stream_put(s, reason, rlen);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zserv_send_message(client, s);
}

void zebra_lacp_apply(const struct zebra_lacp_msg *msg)
{
	struct zebra_lacp_group *group;
	struct zebra_lacp_member *member, *next;
	bool any_enabled = false;
	uint32_t kernel_tx_ifindex = 0;
	uint16_t i;

	if (!msg)
		return;

	if (msg->op) {
		group = zebra_lacp_group_find(msg->group);
		if (group) {
			zlog_info("zebra: LACP aggregator %s deleted",
				  group->name);
			zebra_lacp_group_delete(group);
		}
		return;
	}

	group = zebra_lacp_group_get(msg->group);
	group->mode = msg->mode;

	/*
	 * 若本组尚未确定类型/profile（例如 zebra 重启后由 lacpd 上报补建，
	 * 或配置阶段的 GROUP_CREATE 失败在此补建）：先用首个成员口确定
	 * AGG 的 L2/L3 类型与 L2 profile，再按该属性补建 HSL 组，避免组先按
	 * 默认 L3 建成后又切换。
	 */
	if (msg->member_count && !group->profile_inited) {
		struct interface *agg_if =
			if_lookup_by_name(group->name, VRF_DEFAULT);

		for (i = 0; i < msg->member_count; i++) {
			const struct zebra_lacp_member_msg *m =
				&msg->members[i];
			struct interface *mifp =
				if_lookup_by_name(m->name, VRF_DEFAULT);

			if (agg_if && agg_if->info && mifp) {
				lag_group_inherit_profile(agg_if, mifp, group);
				snprintf(group->first_member,
					 sizeof(group->first_member), "%s",
					 m->name);
				break;
			}
		}
	}

	/* 确保数据面组已存在：配置阶段 GROUP_CREATE 失败时在这里补建。 */
	if (msg->member_count && (!group->created ||
				  !hsl_lag_group_find(group->name))) {
		/* 补建路径同样携带 AGG 初始 switchport 属性（首个成员口
		 * 决定的 L2/L3 类型与 L2 profile）。 */
		uint16_t swp = group->inherited_l2 ? group->inherited_vlan : 0;
		struct interface *agg_if =
			if_lookup_by_name(group->name, VRF_DEFAULT);

		if (zebra_switch_hal_lag_group_create(group->mode,
						      group->name,
						      swp) == HSL_OK) {
			if (!group->created)
				zlog_info("zebra: LACP aggregator %s created",
					  group->name);
			else
				zlog_info("zebra: LACP aggregator %s created (retry)",
					  group->name);
			if (agg_if && agg_if->ifindex != IFINDEX_INTERNAL)
				(void)hsl_lag_group_set_ifindex(group->name,
								agg_if->ifindex);
		}
		group->created = true;
	}

	for (member = group->members; member; member = member->next)
		member->seen = false;

	for (i = 0; i < msg->member_count; i++) {
		const struct zebra_lacp_member_msg *m = &msg->members[i];
		struct interface *gifp, *mifp;
		char reason[128] = "";

		member = zebra_lacp_member_get(group, m->name);
		gifp = if_lookup_by_name(group->name, VRF_DEFAULT);
		mifp = if_lookup_by_name(m->name, VRF_DEFAULT);

		/*
		 * 首个成员（即便为 L3）决定 AGG 的 L2/L3 类型与 L2 profile：
		 * 用显式 profile_inited 标记判断是否首次确定，不能用
		 * “profile 是否为空”推断（首个成员为 L3 时 profile 看起来
		 * 为空，但 AGG 类型已确定为 L3）。
		 */
		if (gifp && mifp && !group->profile_inited) {
			lag_group_inherit_profile(gifp, mifp, group);
			snprintf(group->first_member,
				 sizeof(group->first_member), "%s", m->name);
		}

		if (gifp && mifp &&
		    !lag_profile_match(gifp, mifp, reason, sizeof(reason))) {
			zlog_err("zebra: LAG %s member %s rejected: %s",
				 group->name, m->name, reason);
			zebra_lag_member_flag(mifp, false, NULL);
			zebra_lag_reject(group->name, m->name, reason);
			member->seen = true;
			member->enabled = false;
			continue;
		}

		if (mifp)
			zebra_lag_member_flag(mifp, true, group->name);

		bool prev_enabled = member->enabled;
		bool state_changed =
			member->enabled != m->enabled ||
			member->actor_state != m->actor_state ||
			member->partner_state != m->partner_state;

		/*
		 * 内核 bond 成员与 VPP 一致：只在 lacpd selected 变化时
		 * 同步 IFLA_MASTER（selected → 挂到 aggN；非 selected → detach）。
		 */
		if (prev_enabled != m->enabled) {
			zebra_lag_kernel_member_master(
				group, m->name, m->ifindex, m->enabled);
		}

		member->seen = true;
		member->ifindex = m->ifindex;
		member->enabled = m->enabled;
		member->status = m->status;
		member->actor_state = m->actor_state;
		member->partner_state = m->partner_state;
		member->local_key = m->local_key;
		member->remote_key = m->remote_key;
		memcpy(member->local_sysid, m->local_sysid, 6);
		memcpy(member->remote_sysid, m->remote_sysid, 6);

		/* A configured member is enslaved early, while the bond is
		 * still administratively down.  This keeps the dataplane ready
		 * without a down/up transition after LACP has synchronized.
		 * Only the bond itself is brought up after negotiation. */
		if (!member->enslaved) {
			/*
			 * 成员尚未成功加入过数据面：首次加入。若 enabled
			 * （selected）则按当前状态直接下发，否则以未选中
			 * 状态加入（后续 update 再下发 selected 变更）。
			 */
			if (zebra_switch_hal_lag_apply(
				    ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD,
				    group->mode, group->name, member->name,
				    member->ifindex, member->enabled,
				    member->actor_state, member->partner_state,
				    member->local_sysid,
				    member->remote_sysid) == 0) {
				member->enslaved = true;
				/* 首次即 selected：同步内核 bond 成员。 */
				if (member->enabled)
					zebra_lag_kernel_member_master(
						group, member->name,
						member->ifindex, true);
			}
		} else if (state_changed) {
			/* enabled=false is a real LACP state transition: the
			 * member must be removed from the hardware selected set. */
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE,
				group->mode, group->name, member->name,
				member->ifindex, member->enabled,
				member->actor_state, member->partner_state,
				member->local_sysid, member->remote_sysid);
		}
		if (member->enabled) {
			any_enabled = true;
			if (!kernel_tx_ifindex && member->ifindex)
				kernel_tx_ifindex = member->ifindex;
		}
	}

	/* Kernel TAP TX uses the first selected member in this group. */
	hsl_packet_linux_set_kernel_tx_ifindex(kernel_tx_ifindex);

	if (any_enabled && !group->up) {
		if (zebra_switch_hal_lag_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_UP, group->mode,
			    group->name, NULL, 0, true, 0, 0, NULL, NULL) == 0) {
			struct interface *agg_if =
				if_lookup_by_name(group->name, VRF_DEFAULT);

			group->up = true;
			/* agg 端口 up：通知协议模块（L2 协议运行在 agg 上）。 */
			if (agg_if) {
				agg_if->flags |= IFF_UP | IFF_RUNNING;
				zebra_interface_up_update(agg_if);
				zebra_lldp_port_update(agg_if);
			}
		}
	} else if (!any_enabled && group->up) {
		if (zebra_switch_hal_lag_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN, group->mode,
			    group->name, NULL, 0, false, 0, 0, NULL, NULL) == 0) {
			struct interface *agg_if =
				if_lookup_by_name(group->name, VRF_DEFAULT);

			group->up = false;
			if (agg_if) {
				agg_if->flags &= ~(uint64_t)(IFF_UP | IFF_RUNNING);
				zebra_interface_down_update(agg_if);
				zebra_lldp_port_update(agg_if);
			}
		}
	}

	for (member = group->members; member; member = next) {
		next = member->next;
		if (!member->seen)
			zebra_lacp_member_remove(group, member);
	}

	if (!group->members) {
		zebra_lacp_group_delete(group);
		return;
	}

	if (zebra_lacp_groups) {
		for (member = group->members; member; member = member->next)
			zlog_debug("zebra: LACP %s member %s ifindex=%u enabled=%d enslaved=%d status=%u actor=0x%02x partner=0x%02x",
				   group->name, member->name, member->ifindex,
				   member->enabled, member->enslaved,
				   member->status, member->actor_state,
				   member->partner_state);
	}
}

int zebra_lacp_decode(struct stream *s, struct zebra_lacp_msg *msg)
{
	uint16_t group_len, count, i;
	uint8_t version;

	memset(msg, 0, sizeof(*msg));

	STREAM_GETC(s, version);
	STREAM_GETC(s, msg->op);
	if (version >= 2)
		STREAM_GETC(s, msg->mode);
	else
		msg->mode = 1;
	STREAM_GETW(s, group_len);
	STREAM_GETW(s, count);

	if ((version != 1 && version != 2) || group_len == 0 ||
	    group_len >= IFNAMSIZ || count > ZEBRA_LACP_MAX_MEMBERS)
		goto stream_failure;

	STREAM_GET(msg->group, s, group_len);
	msg->group[group_len] = '\0';
	msg->member_count = count;

	for (i = 0; i < count; i++) {
		struct zebra_lacp_member_msg *m = &msg->members[i];
		uint16_t name_len;

		STREAM_GETW(s, name_len);
		if (name_len == 0 || name_len >= IFNAMSIZ)
			goto stream_failure;
		STREAM_GET(m->name, s, name_len);
		m->name[name_len] = '\0';
		STREAM_GETL(s, m->ifindex);
		STREAM_GETC(s, m->enabled);
		STREAM_GETC(s, m->status);
		STREAM_GETC(s, m->actor_state);
		STREAM_GETC(s, m->partner_state);
		STREAM_GET(m->local_sysid, s, 6);
		STREAM_GETW(s, m->local_key);
		STREAM_GET(m->remote_sysid, s, 6);
		STREAM_GETW(s, m->remote_key);
	}

	return 0;

stream_failure:
	return -1;
}

void zread_lacp_update(ZAPI_HANDLER_ARGS)
{
	struct zebra_lacp_msg lacp_msg;

	(void)client;
	(void)hdr;
	(void)zvrf;

	if (zebra_lacp_decode(msg, &lacp_msg) < 0) {
		zlog_warn("zebra: malformed LACP update from lacpd");
		return;
	}

	zlog_debug("zebra: received LACP %s for aggregator %s (%u members)",
		   zebra_lacp_op_str(lacp_msg.op), lacp_msg.group,
		   lacp_msg.member_count);

	zebra_lacp_apply(&lacp_msg);
}

/* -------------------------------------------------------------------------
 * channel-group 配置（zebra 侧）
 *
 * 职责划分：
 *   - zebra : channel-group CLI、成员校验、agg<N> 端口创建/删除、HSL/VPP
 *             数据面（hsl_lag_* -> vpp_sdk_bond_*）；
 *   - lacpd : 只做 LACP 协议（LACPDU 收发/状态机），向 zebra 汇报 selected；
 *             不创建/删除 agg 端口（以前 lacpd 建 TAP/bond 的做法已废弃）。
 *
 * 聚合口名称固定 agg<N>（N=channel-group 号），不允许其它名字。
 * ------------------------------------------------------------------------- */

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LAG_CFG, "zebra LAG channel-group cfg");

static struct zebra_lag_cfg *zebra_lag_cfgs;

/* agg 端口（zebra 伪接口）合成 ifindex 基址（仅无内核 bond 的降级路径用）。 */
#define ZEBRA_LAG_SYNTHETIC_IFINDEX_BASE 0x10000000u
/* 内核 bond（aggN）默认 MTU（与成员口 profile 一致）。 */
#define ZEBRA_LAG_KERNEL_BOND_MTU 1500u

const char *zebra_lag_group_name(uint16_t group_id, char *buf, size_t len)
{
	if (!buf || !len)
		return NULL;
	if (group_id == 0 || group_id > 4096) {
		if (len)
			buf[0] = '\0';
		return buf;
	}
	snprintf(buf, len, "agg%u", (unsigned)group_id);
	return buf;
}

static const char *zebra_lag_mode_name(uint8_t mode)
{
	switch (mode) {
	case 0:
		return "on";
	case 2:
		return "passive";
	case 1:
	default:
		return "active";
	}
}

static struct zebra_lag_cfg *zebra_lag_cfg_find(const char *member)
{
	struct zebra_lag_cfg *c;

	for (c = zebra_lag_cfgs; c; c = c->next)
		if (!strcmp(c->member, member))
			return c;
	return NULL;
}

const struct zebra_lag_cfg *zebra_lacp_cfg_first(void)
{
	return zebra_lag_cfgs;
}

const struct zebra_lag_cfg *zebra_lacp_cfg_next(const struct zebra_lag_cfg *c)
{
	return c ? c->next : NULL;
}

uint16_t zebra_lag_cfg_group_id(const struct zebra_lag_cfg *c)
{
	return c ? c->group_id : 0;
}

uint8_t zebra_lag_cfg_mode(const struct zebra_lag_cfg *c)
{
	return c ? c->mode : 0;
}

const char *zebra_lag_cfg_member(const struct zebra_lag_cfg *c)
{
	return c ? c->member : "";
}

/*
 * 通知 lacpd 成员口的 channel-group 配置（ZAPI ZEBRA_LACP_CFG）。
 *
 * 消息体：op(u8: 0=set 1=del) + mode(u8) + glen(u16) + group + mlen(u16) + member。
 * lacpd 收到后只更新自己的 LACP 协议状态（端口 -> 聚合组映射），不建接口。
 */
static void zebra_lacp_cfg_send(uint8_t op, uint8_t mode, const char *group,
				const char *member)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_SYSTEM, 0);
	struct stream *s;
	uint16_t glen, mlen;

	if (!client || !group || !member)
		return;

	s = stream_new(256);
	zclient_create_header(s, ZEBRA_LACP_CFG, VRF_DEFAULT);
	glen = strlen(group);
	mlen = strlen(member);
	stream_putc(s, op);
	stream_putc(s, mode);
	stream_putw(s, glen);
	stream_put(s, group, glen);
	stream_putw(s, mlen);
	stream_put(s, member, mlen);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zserv_send_message(client, s);
}

/* 某 group 当前有几个已配置的成员。 */
static unsigned int zebra_lag_cfg_member_count(uint16_t group_id)
{
	struct zebra_lag_cfg *c;
	unsigned int n = 0;

	for (c = zebra_lag_cfgs; c; c = c->next)
		if (c->group_id == group_id)
			n++;
	return n;
}

/*
 * 同步 agg 接口到内核与各协议模块（ZAPI 客户端）。
 *
 * agg 端口由 zebra 创建（伪接口），需要像普通接口一样：
 *   - 设置 zif_type=ZEBRA_IF_BOND、hw_addr_len=6（ZAPI 编码需要），
 *     供各协议模块识别为聚合口；
 *   - lldp（L2 协议）在聚合口上运行：通知 lldp 端口信息（zebra_lldp_port_update）；
 *   - 广播 ZEBRA_INTERFACE_ADD 给所有 zserv 客户端（zebra_interface_add_update），
 *     使协议模块/ns 侧知道有 aggN 接口（name/ifindex/status/hw_addr）。
 * 删除时对称：zebra_lldp_port_delete + zebra_interface_delete_update。
 */
static void zebra_lag_sync_if_prepare(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!ifp)
		return;
	zif = ifp->info;
	if (zif) {
		zif->zif_type = ZEBRA_IF_BOND;
		zif->zif_slave_type = ZEBRA_IF_SLAVE_NONE;
	}
	ifp->zif_type = ZEBRA_IF_BOND;
	/*
	 * 内核 bond 已创建（ifindex 为内核真实值，MAC 由内核 bond 通过
	 * netlink 事件同步到 ifp->hw_addr）；仅在内核 bond 不可用（降级）
	 * 时保留合成 MAC 以保证 ZAPI 编码非零长度。
	 */
	if (!ifp->hw_addr_len) {
		ifp->hw_addr_len = 6;
		ifp->hw_addr[0] = 0x02;
		ifp->hw_addr[1] = 0xaa;
		ifp->hw_addr[2] = 0x00;
		ifp->hw_addr[3] = 0x00;
		ifp->hw_addr[4] = (uint8_t)((ifp->ifindex >> 8) & 0xff);
		ifp->hw_addr[5] = (uint8_t)(ifp->ifindex & 0xff);
	}
	SET_FLAG(ifp->status, ZEBRA_INTERFACE_ACTIVE);
}

/* 广播 agg 接口 ADD/UP 给协议模块，并通知 L2（lldp）端口。 */
static void zebra_lag_sync_if_send(struct interface *ifp)
{
	if (!ifp)
		return;
	zebra_lag_sync_if_prepare(ifp);
	/* 日志留痕：便于确认 ADD 已发给 zserv 客户端（包括 lacpd 之外的协议模块）。 */
	zlog_info("zebra: agg port %s synced to zserv clients (ZEBRA_INTERFACE_ADD/ZEBRA_LLDP_PORT)",
		  ifp->name);
	zebra_interface_add_update(ifp);
	zebra_lldp_port_update(ifp);
	/* agg 内核 bond 就绪后重放之前 deferred 的 switchport 配置。 */
	zebra_switchport_replay(ifp);
}

static void zebra_lag_sync_if_del(struct interface *ifp)
{
	if (!ifp)
		return;
	zlog_info("zebra: agg port %s removed from zserv clients (ZEBRA_INTERFACE_DELETE)",
		  ifp->name);
	zebra_lldp_port_delete(ifp);
	zebra_interface_delete_update(ifp);
}

/* 内核 bond 创建结果回调（dplane 结果在 zebra_lag_dplane_result 中）。 */
static void zebra_lag_kernel_bond_created(struct interface *agg,
					  ifindex_t kernel_ifindex)
{
	struct zebra_lacp_group *group;

	if (!agg)
		return;
	/*
	 * dplane 的 ctx->zd_ifindex 在创建 bond 前未知（为 0）；内核真实
	 * ifindex 从当前命名空间（if_nametoindex）获取，接口名 aggN 唯一。
	 */
	if (!kernel_ifindex || kernel_ifindex == IFINDEX_INTERNAL)
		kernel_ifindex = (ifindex_t)if_nametoindex(agg->name);
	if (kernel_ifindex && kernel_ifindex != IFINDEX_INTERNAL &&
	    agg->ifindex != kernel_ifindex) {
		/*
		 * 用内核真实 ifindex 替换合成 ifindex。if_set_index 会做
		 * IFINDEX_RB 插入与（ifp->state 有效时）NB 状态更新；
		 * ifp->state 若为创建期未挂接的树则先释放。
		 */
		if (agg->state) {
			lyd_free_all(agg->state);
			agg->state = NULL;
		}
		(void)if_set_index(agg, kernel_ifindex);
	}
	group = zebra_lacp_group_find(agg->name);
	if (group) {
		group->kernel_bond = true;
		/*
		 * 内核 bond 就绪：把真实 ifindex 登记给 HSL（switchport 用）。
		 * HSL 按继承属性 rekey/注册（保持 L2/L3 类型），随后把当前
		 * AGG 上的 switchport/VLAN 配置重放到数据面。
		 */
		if (agg->ifindex != IFINDEX_INTERNAL)
			(void)hsl_lag_group_set_ifindex(group->name,
							agg->ifindex);
		zebra_switchport_replay(agg);
	}
	zlog_info("zebra: agg port %s kernel bond ready (ifindex=%u)", agg->name,
		  agg->ifindex);
	zebra_lag_sync_if_send(agg);
}

/*
 * 设置成员口的 channel-group。
 *
 * 步骤：
 *   1) 成员不能是 agg 端口本身；不能配到非法的组号；
 *   2) 若成员已在其它组：先撤销旧组（移出成员；组空了删 agg 端口）；
 *   3) 创建/复用 agg<N> 端口（zebra 接口对象）—— 仅首次建组时建；
 *   4) HSL/VPP：GROUP_CREATE + MEMBER_ADD；
 *   5) 通知 lacpd（ZEBRA_LACP_CFG set）。
 */
int zebra_lacp_channel_group_set(struct interface *ifp, uint16_t group_id,
				 uint8_t mode)
{
	struct zebra_lag_cfg *c;
	struct zebra_lacp_group *group;
	struct interface *agg;
	char gname[IFNAMSIZ];
	unsigned int members_before;

	if (!ifp || !ifp->name[0])
		return -EINVAL;
	if (group_id == 0 || group_id > 4096)
		return -EINVAL;
	if (hsl_lag_group_find(ifp->name) ||
	    !strncmp(ifp->name, "agg", 3))
		return -EINVAL; /* agg 端口不能再作为成员 */

	zebra_lag_group_name(group_id, gname, sizeof(gname));

	/* 成员已在别的组：先撤销旧配置。 */
	c = zebra_lag_cfg_find(ifp->name);
	if (c && c->group_id != group_id)
		(void)zebra_lacp_channel_group_unset(ifp);

	/*
	 * 成员口类型一致性校验（在创建组/接口前拦截）：
	 *   首个成员决定 AGG 的 L2/L3 类型；已有成员的组再加入新成员时，
	 *   新成员的 L2/L3 类型必须与目标 AGG 一致，否则直接拒绝（避免创建
	 *   组/接口后再被 lacpd 上报拒绝产生不一致状态）。
	 */
	{
		struct zebra_lacp_group *tg = zebra_lacp_group_find(gname);
		bool member_l2 = (ifp->info &&
				  ((struct zebra_if *)ifp->info)
					  ->switchport.enabled);

		if (tg && tg->profile_inited && tg->inherited_l2 != member_l2) {
			zlog_err("zebra: LAG %s member %s rejected: switchport mode mismatch",
				 gname, ifp->name);
			return -EINVAL;
		}
	}

	/*
	 * 3) agg 端口：由 zebra 创建（不是 lacpd 的 TAP）。
	 *
	 * FRR 的 agg 端口是伪接口（无 Linux ifindex，ifindex=IFINDEX_INTERNAL）；
	 * 给它分配一个合成 ifindex（0x80010000 | group_id，与 SVI 的
	 * 0x80000000|vlan 区分子段），供 HSL 识别聚合口的 switchport 下发。
	 * 注意：先设置 ifindex 再让 NB/if_add 完整创建接口对象，避免
	 * if_set_index 在未挂接的状态树上做 NB 更新（zebra 下会断言）。
	 */
	agg = if_lookup_by_name(gname, VRF_DEFAULT);
	if (!agg) {
		agg = if_get_by_name(gname, VRF_DEFAULT, NULL);
		if (!agg) {
			zlog_warn("zebra: cannot create agg port %s", gname);
			return -ENOMEM;
		}
		zlog_info("zebra: created agg port %s", gname);
	}
	/* 若 YANG 中已有 interface agg<N> 节点（如 AGG 上的 VLAN 子配置），
	 * 重新登记其 running entry 指向新建/复用的 agg ifp。 */
	zebra_lag_nb_set_if_entry(gname, agg);
	/*
	 * 4) 先确定 AGG 初始 L2/L3 属性并创建数据面组：
	 *   - 首个成员口（含三层口）决定 AGG 的 L2/L3 类型与 L2 profile；
	 *     之后成员只做一致性校验，不再覆盖；
	 *   - 创建 HSL 组时直接携带该属性（不再先按 L3 创建再切换），
	 *     随后登记 AGG ifindex（合成 ifindex，若内核 bond 已存在则为
	 *     真实 ifindex）即按属性注册 hsl_if/packet 端口。
	 */
	members_before = zebra_lag_cfg_member_count(group_id);
	group = zebra_lacp_group_get(gname);
	if (!group->profile_inited) {
		lag_group_inherit_profile(agg, ifp, group);
		snprintf(group->first_member, sizeof(group->first_member), "%s",
			 ifp->name);
	}
	{
		uint16_t swp = group->inherited_l2 ? group->inherited_vlan : 0;

		/*
		 * 数据面下发失败（如 VPP 侧建组失败）只告警、不拒绝 NB 事务：
		 * 配置/接口/协议状态仍保留，lacpd 上报 selected 时会再次尝试
		 * MEMBER_UPDATE（幂等），避免一次瞬时失败让 CLI 配置不生效或
		 * 触发 NB 反复重试。
		 */
		if (zebra_switch_hal_lag_group_create(mode, gname, swp) !=
		    HSL_OK)
			zlog_warn("zebra: LAG %s create failed in HAL (deferred to LACP update)",
				  gname);
	}
	group->mode = mode;
	/* 记录组配置/接口（group->created 仅表示配置已下发过）。 */
	group->created = true;
	if (agg && agg->ifindex == IFINDEX_INTERNAL) {
		/* 先分配合成 ifindex，让 HSL 立即按属性登记 AGG（真实 ifindex
		 * 在内核 bond 就绪后由 zebra_lag_kernel_bond_created rekey）。 */
		agg->ifindex = ZEBRA_LAG_SYNTHETIC_IFINDEX_BASE |
			       (ifindex_t)group_id;
		if (agg->state) {
			lyd_free_all(agg->state);
			agg->state = NULL;
		}
	}
	if (agg && agg->ifindex != IFINDEX_INTERNAL)
		(void)hsl_lag_group_set_ifindex(gname, agg->ifindex);
	if (group->inherited_l2)
		zebra_switchport_replay(agg);
	/*
	 * 创建内核 bond（aggN，XOR）：dplane 异步发 RTM_NEWLINK，结果回来自
	 * zebra_lag_dplane_result()；ifindex/MAC 随后由内核真实值同步。先不
	 * 广播 ZEBRA_INTERFACE_ADD，等内核 bond 就绪（zebra_lag_kernel_bond_created）
	 * 再发。
	 *
	 * 注意：agg 接口也可能已存在（mgmtd replay 时 "interface aggN" 节点
	 * 先于 channel-group 回放，创建了 zebra 接口对象）；只要内核 bond
	 * 尚未建立（group->kernel_bond 为 false 且 ifindex 仍为 INTERNAL），
	 * 仍需发起 dplane ASYNC 创建。
	 */
	group = zebra_lacp_group_get(gname);
	if (zebra_lag_kernel_bond_enabled()) {
		if (!group->kernel_bond) {
			unsigned int exist_idx = if_nametoindex(gname);

			if (exist_idx) {
				/*
				 * 内核已有同名 agg（例如 zebra 重启后遗留的
				 * bond）：直接复用，不再 RTM_NEWLINK（NLM_F_EXCL
				 * 会 EEXIST 失败）。
				 */
				zebra_lag_kernel_bond_created(
					agg, (ifindex_t)exist_idx);
			} else {
				/*
				 * 内核 bond 尚未创建：先登记合成 ifindex 到 HSL，
				 * 保证建组后 AGG 立即按继承属性注册 hsl_if/packet
				 * 并拿到数据面 VLAN 配置；内核 bond 就绪后再 rekey
				 * 到真实 ifindex（保持属性）。
				 */
				if (agg->ifindex == IFINDEX_INTERNAL) {
					agg->ifindex =
						ZEBRA_LAG_SYNTHETIC_IFINDEX_BASE |
						(ifindex_t)group_id;
					if (agg->state) {
						lyd_free_all(agg->state);
						agg->state = NULL;
					}
				}
				(void)dplane_bond_set(
					gname, (uint8_t)group_id,
					ZEBRA_LAG_KERNEL_BOND_MTU, true);
				agg->flags |= IFF_UP;
			}
		}
	} else {
		/* 降级：无内核 bond，用合成 ifindex（06 行为）。 */
		if (agg->ifindex == IFINDEX_INTERNAL) {
			agg->ifindex = ZEBRA_LAG_SYNTHETIC_IFINDEX_BASE |
				       (ifindex_t)group_id;
			if (agg->state) {
				lyd_free_all(agg->state);
				agg->state = NULL;
			}
		}
		zebra_lag_sync_if_send(agg);
	}

	/* 4.1) 向 HSL 加成员（初始未选中）。 */
	if (zebra_switch_hal_lag_apply(
		    ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD, mode, gname, ifp->name,
		    ifp->ifindex, false, 0, 0, NULL, NULL) != HSL_OK)
		zlog_warn("zebra: LAG %s member %s add failed in HAL",
			  gname, ifp->name);
	/*
	 * 配置成功即标记成员口（zif->lag_member/lag_group、接口 status 的
	 * ZEBRA_INTERFACE_LAG_MEMBER 标志），不等 lacpd 上报：成员口的
	 * switchport/VLAN/IP 配置锁定（NB VALIDATE 与 CLI）立即生效。
	 */
	zebra_lag_member_flag(ifp, true, gname);
	/* 同步 zebra 侧 LACP 成员簿记：成员已加入组（enabled 等 lacpd 上报）。 */
	{
		struct zebra_lacp_member *lm =
			zebra_lacp_member_get(group, ifp->name);

		if (lm) {
			lm->ifindex = ifp->ifindex;
			lm->enslaved = true;
		}
	}

	/* 记录 zebra 侧配置（重复配置同一组 = 覆盖更新）。 */
	if (!c) {
		c = XCALLOC(MTYPE_ZEBRA_LAG_CFG, sizeof(*c));
		snprintf(c->member, sizeof(c->member), "%s", ifp->name);
		c->next = zebra_lag_cfgs;
		zebra_lag_cfgs = c;
	}
	c->group_id = group_id;
	c->mode = mode;

	/* 5) 通知 lacpd（只更新协议状态）。 */
	zebra_lacp_cfg_send(0, mode, gname, ifp->name);
	zlog_info("zebra: channel-group %s member %s mode %s (members %u->%u)",
		  gname, ifp->name, zebra_lag_mode_name(mode), members_before,
		  members_before + (c ? 1 : 0));
	return 0;
}

/*
 * 清除 running-config 中指定接口节点及其子树的 NB running entry。
 *
 * 背景：agg<N> 接口对象由 channel-group 动态创建/删除（if_delete 释放
 * ifp 与 zebra_if）。若 running-config 中仍保留 interface agg<N> 节点
 * （如 AGG 上的 switchport VLAN 子配置），其子节点（switchport/mode 等）
 * 仍登记了指向已释放 ifp 的 running entry；后续任何 NB VALIDATE 通过
 * nb_running_get_entry() 会拿到悬空指针并导致 zebra 段错误
 * （曾观察到 lib_interface_zebra_switchport_mode_modify SIGSEGV）。
 * 删除 agg 接口对象前先清除这些登记，避免悬空指针。
 */
struct zebra_lag_nb_clear_ctx {
	struct list *nodes;
};
typedef struct zebra_lag_nb_clear_ctx zebra_lag_nb_clear_ctx_t;

static int zebra_lag_nb_clear_collect_cb(const struct lyd_node *dnode,
					 void *arg)
{
	zebra_lag_nb_clear_ctx_t *ctx = arg;

	if (ctx && ctx->nodes)
		listnode_add(ctx->nodes, (void *)dnode);
	return YANG_ITER_CONTINUE;
}

static void zebra_lag_nb_clear_if_entries(const char *gname)
{
	char ifpath[XPATH_MAXLEN];
	struct lyd_node *ifdnode;
	zebra_lag_nb_clear_ctx_t ctx;
	struct listnode *ln, *nln;

	if (!gname || !running_config || !running_config->dnode)
		return;
	snprintf(ifpath, sizeof(ifpath),
		 "/frr-interface:lib/interface[name='%s']", gname);
	ifdnode = yang_dnode_get(running_config->dnode, ifpath);
	if (!ifdnode)
		return;

	ctx.nodes = list_new();
	yang_dnode_iterate(zebra_lag_nb_clear_collect_cb, &ctx, ifdnode,
			   ".");
	/*
	 * 先清子节点再清接口节点（nb_running_clear_entry 单个清除；
	 * 顺序对 hash_release 无依赖，但先子后父更直观）。
	 */
	for (ln = listhead(ctx.nodes); ln; ln = nln) {
		const struct lyd_node *child = listgetdata(ln);

		nln = ln->next;
		if (child)
			nb_running_clear_entry(child);
	}
	list_delete(&ctx.nodes);
	nb_running_clear_entry(ifdnode);
}

/*
 * 为 running-config 中已存在的 interface agg<N> 节点重新登记 nb running
 * entry（对应新建/复用的 agg ifp）。
 *
 * 说明：agg 接口对象由 channel-group 动态创建/删除；删除时
 * zebra_lag_nb_clear_if_entries() 清掉了接口节点及子节点的 running entry
 * （避免悬空 ifp），若 YANG 中仍保留 interface agg<N> 节点（例如 AGG 上的
 * VLAN 子配置），再次配置 channel-group 重建 agg 接口时需要把接口节点的
 * entry 重新指向新 ifp，供后续 NB 回调查找。
 */
static void zebra_lag_nb_set_if_entry(const char *gname, struct interface *agg)
{
	char ifpath[XPATH_MAXLEN];
	struct lyd_node *ifdnode;

	if (!gname || !agg || !running_config || !running_config->dnode)
		return;
	snprintf(ifpath, sizeof(ifpath),
		 "/frr-interface:lib/interface[name='%s']", gname);
	ifdnode = yang_dnode_get(running_config->dnode, ifpath);
	if (!ifdnode)
		return;
	nb_running_set_entry(ifdnode, agg);
}

/*
 * 撤销成员口的 channel-group：
 *   1) 通知 lacpd（del）；
 *   2) HSL/VPP：MEMBER_DEL；若组已无成员则 GROUP_DELETE，并删除 agg<N> 接口。
 */
int zebra_lacp_channel_group_unset(struct interface *ifp)
{
	struct zebra_lag_cfg *c, **prev;
	struct zebra_lacp_group *group;
	char gname[IFNAMSIZ];
	uint16_t gid;
	uint8_t mode;

	if (!ifp)
		return -EINVAL;
	c = zebra_lag_cfg_find(ifp->name);
	if (!c)
		return 0; /* 幂等 */
	gid = c->group_id;
	mode = c->mode;
	zebra_lag_group_name(gid, gname, sizeof(gname));

	zebra_lacp_cfg_send(1, mode, gname, ifp->name);

	(void)zebra_switch_hal_lag_apply(
		ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, mode, gname, ifp->name,
		ifp->ifindex, false, 0, 0, NULL, NULL);
	/* 成员口离开组：清除成员标记（恢复 switchport/VLAN/IP 可配置）。 */
	zebra_lag_member_flag(ifp, false, NULL);

	/* 从配置库删除 */
	for (prev = &zebra_lag_cfgs; *prev; prev = &(*prev)->next) {
		if (*prev == c) {
			*prev = c->next;
			break;
		}
	}
	XFREE(MTYPE_ZEBRA_LAG_CFG, c);

	/* 组内已无成员：删 HSL 组、删 zebra 的 agg 端口对象。 */
	if (zebra_lag_cfg_member_count(gid) == 0) {
		struct interface *agg;

		(void)zebra_switch_hal_lag_apply(
			ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE, mode, gname, NULL,
			0, false, 0, 0, NULL, NULL);
		group = zebra_lacp_group_find(gname);
		if (group)
			zebra_lacp_group_delete(group);

		agg = if_lookup_by_name(gname, VRF_DEFAULT);
		if (agg) {
			/* 删内核 bond（RTM_DELLINK），内核会自动 detach 成员。 */
			if (zebra_lag_kernel_bond_enabled())
				(void)dplane_bond_set(gname, (uint8_t)gid,
						      0, false);
			zebra_lag_sync_if_del(agg);
			/* 清除 running entry 中指向即将释放 agg ifp 的登记，
			 * 避免残留 switchport 等子节点 VALIDATE 悬空指针崩溃。 */
			zebra_lag_nb_clear_if_entries(gname);
			if_delete(&agg);
			zlog_info("zebra: deleted agg port %s", gname);
		}
	}
	zlog_info("zebra: channel-group %s member %s removed", gname,
		  ifp->name);
	return 0;
}

/* -------------------------------------------------------------------------
 * NB 回调（/frr-interface:lib/interface/frr-zebra:zebra/lag）
 *
 * YANG 模型：lag 容器（presence）+ group-id（1..4096）+ mode（on/active/passive）。
 * channel-group 配置走 NB（zebra_cli.c DEFPY_YANG），zebra 是配置/agg 端口
 * 的 owner；lacpd 只由 ZEBRA_LACP_CFG 通知并维护协议状态。
 * ------------------------------------------------------------------------- */

/* 从 lag 叶子节点（leaf=group-id 或 mode）取配置并下发（幂等）。 */
static int zebra_lag_nb_apply(struct nb_cb_modify_args *args,
			      const char *leaf)
{
	struct interface *ifp;
	uint16_t gid;
	uint8_t mode;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_ERR_RESOURCE;
	if (!yang_dnode_exists(args->dnode, "../group-id"))
		return NB_OK; /* 必填叶子尚未设置（后续 group-id modify 会下发） */
	gid = yang_dnode_get_uint16(args->dnode, "../group-id");
	if (!strcmp(leaf, "group-id")) {
		if (yang_dnode_exists(args->dnode, "../mode"))
			mode = (uint8_t)yang_dnode_get_enum(args->dnode,
							    "../mode");
		else
			mode = 1; /* YANG 默认 active */
	} else {
		mode = (uint8_t)yang_dnode_get_enum(args->dnode, NULL);
	}
	if (zebra_lacp_channel_group_set(ifp, gid, mode) != 0) {
		snprintfrr(args->errmsg, args->errmsg_len,
			   "Failed to apply channel-group %u on %s",
			   (unsigned)gid, ifp->name);
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

/*
 * 校验成员口 channel-group 的 L2/L3 类型一致性（NB VALIDATE 阶段，
 * 在配置提交前拦截；对应运行期 lacpd 上报时的 lag_profile_match）。
 * 首个成员决定 AGG 类型；已有 AGG（或已有首个成员）时新成员的 L2/L3
 * 类型必须与 AGG 一致。
 */
static int zebra_lag_member_type_validate(struct nb_cb_modify_args *args)
{
	struct interface *ifp;
	char gname[IFNAMSIZ];
	uint16_t gid;
	struct zebra_lacp_group *tg;
	struct interface *agg;
	bool member_l2, group_l2;

	if (!yang_dnode_exists(args->dnode, "../group-id"))
		return NB_OK;
	ifp = nb_running_get_entry(args->dnode, NULL, false);
	if (!ifp || !ifp->info)
		return NB_OK;
	gid = yang_dnode_get_uint16(args->dnode, "../group-id");
	if (gid == 0 || gid > 4096)
		return NB_OK;
	zebra_lag_group_name(gid, gname, sizeof(gname));

	member_l2 = ((struct zebra_if *)ifp->info)->switchport.enabled;

	tg = zebra_lacp_group_find(gname);
	if (tg && tg->profile_inited) {
		group_l2 = tg->inherited_l2;
	} else {
		/*
		 * 组对象尚未创建（例如 mgmtd replay 时 interface aggN 节点先于
		 * channel-group）：AGG 若已有 switchport 配置（YANG）按 L2。
		 * 否则首个成员决定 AGG 类型，不拒绝。
		 */
		agg = if_lookup_by_name(gname, VRF_DEFAULT);
		if (!agg || !agg->info)
			return NB_OK;
		group_l2 = ((struct zebra_if *)agg->info)->switchport.enabled;
		if (!group_l2 && !tg)
			return NB_OK;
	}

	if (group_l2 != member_l2) {
		snprintfrr(args->errmsg, args->errmsg_len,
			   "%s: cannot add to %s: switchport mode mismatch "
			   "(agg is %s, member is %s)",
			   ifp->name, gname, group_l2 ? "L2" : "L3",
			   member_l2 ? "L2" : "L3");
		return NB_ERR_VALIDATION;
	}
	return NB_OK;
}

int lib_interface_zebra_lag_create(struct nb_cb_create_args *args)
{
	if (args->event == NB_EV_VALIDATE) {
		struct interface *ifp = nb_running_get_entry(
			args->dnode, NULL, false);

		if (ifp && (hsl_lag_group_find(ifp->name) ||
			    !strncmp(ifp->name, "agg", 3))) {
			snprintfrr(args->errmsg, args->errmsg_len,
				   "%s is an agg port; it cannot be a LAG member",
				   ifp->name);
			return NB_ERR_VALIDATION;
		}
		if (zebra_lag_member_type_validate(
			    (struct nb_cb_modify_args *)args) != NB_OK)
			return NB_ERR_VALIDATION;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	return zebra_lag_nb_apply((struct nb_cb_modify_args *)args,
				  "group-id");
}

int lib_interface_zebra_lag_destroy(struct nb_cb_destroy_args *args)
{
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;
	(void)zebra_lacp_channel_group_unset(ifp);
	return NB_OK;
}

int lib_interface_zebra_lag_group_id_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_VALIDATE)
		return zebra_lag_member_type_validate(args);
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	return zebra_lag_nb_apply(args, "group-id");
}

int lib_interface_zebra_lag_group_id_destroy(struct nb_cb_destroy_args *args)
{
	return lib_interface_zebra_lag_destroy(args);
}

int lib_interface_zebra_lag_mode_modify(struct nb_cb_modify_args *args)
{
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	return zebra_lag_nb_apply(args, "mode");
}

int lib_interface_zebra_lag_mode_destroy(struct nb_cb_destroy_args *args)
{
	struct interface *ifp;
	uint16_t gid;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;
	/* mode 回默认 active：按新默认重下。 */
	if (!yang_dnode_exists(args->dnode, "../group-id"))
		return NB_OK;
	gid = yang_dnode_get_uint16(args->dnode, "../group-id");
	(void)zebra_lacp_channel_group_set(ifp, gid, 1);
	return NB_OK;
}

/*
 * 内核 bond（aggN）dplane 结果处理。
 *
 * 由 zebra_if_dplane_result() 在 DPLANE_OP_BOND_CREATE/DELETE 结果返回时调用：
 *   - CREATE 成功：ifindex/MAC 由内核 RTM_NEWLINK 事件（netlink_link_change）
 *     同步到 agg 接口；这里补一次 ifindex 查询/登记，然后广播
 *     ZEBRA_INTERFACE_ADD + LLDP，并把真实 ifindex 登记到 HSL；
 *   - CREATE 失败（内核无 bonding 等）：告警并降级为无内核伪接口（合成 ifindex），
 *     不阻断配置；
 *   - DELETE：仅记录日志（接口由 zebra_lacp_channel_group_unset 删除）。
 */
void zebra_lag_dplane_result(struct zebra_dplane_ctx *ctx)
{
	enum dplane_op_e op = dplane_ctx_get_op(ctx);
	enum zebra_dplane_result res = dplane_ctx_get_status(ctx);
	const char *ifname = dplane_ctx_get_ifname(ctx);
	struct interface *agg;

	if (op != DPLANE_OP_BOND_CREATE && op != DPLANE_OP_BOND_DELETE)
		return;
	agg = ifname ? if_lookup_by_name(ifname, VRF_DEFAULT) : NULL;
	zlog_info("zebra: kernel bond %s %s result=%s", ifname ? ifname : "-",
		  op == DPLANE_OP_BOND_CREATE ? "create" : "delete",
		  dplane_res2str(res));

	if (op == DPLANE_OP_BOND_DELETE || !agg)
		return;
	if (res == ZEBRA_DPLANE_REQUEST_SUCCESS) {
		zebra_lag_kernel_bond_created(agg,
					      dplane_ctx_get_ifindex(ctx));
	} else if (if_nametoindex(agg->name)) {
		/*
		 * RTM_NEWLINK 失败但内核已存在同名 agg（EEXIST / 并发创建）：
		 * 视作已创建，复用其 ifindex。
		 */
		zebra_lag_kernel_bond_created(agg,
					      (ifindex_t)if_nametoindex(agg->name));
	} else {
		struct zebra_lacp_group *group =
			zebra_lacp_group_find(agg->name);

		zlog_warn("zebra: kernel bond %s create failed (%s); fallback to zebra pseudo interface",
			  agg->name, dplane_res2str(res));
		if (group)
			group->kernel_bond = false;
		/* 降级：合成 ifindex + 广播（保证协议模块仍可见 aggN）。 */
		if (agg->ifindex == IFINDEX_INTERNAL) {
			unsigned int gid = 0;

			if (strncmp(agg->name, "agg", 3) == 0)
				gid = (unsigned int)strtoul(agg->name + 3,
							     NULL, 10);
			agg->ifindex = ZEBRA_LAG_SYNTHETIC_IFINDEX_BASE |
				       (ifindex_t)gid;
			if (agg->state) {
				lyd_free_all(agg->state);
				agg->state = NULL;
			}
		}
		if (group)
			(void)hsl_lag_group_set_ifindex(group->name,
							agg->ifindex);
		zebra_lag_sync_if_send(agg);
	}
}

void zebra_lacp_init(void)
{
	zebra_lacp_groups = NULL;
	zebra_lag_cfgs = NULL;
}

void zebra_lacp_fini(void)
{
	while (zebra_lacp_groups)
		zebra_lacp_group_delete(zebra_lacp_groups);
	while (zebra_lag_cfgs) {
		struct zebra_lag_cfg *c = zebra_lag_cfgs;

		zebra_lag_cfgs = c->next;
		XFREE(MTYPE_ZEBRA_LAG_CFG, c);
	}
}
