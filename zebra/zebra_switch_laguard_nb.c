// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard_nb.c - 经典攻击防护的北向（YANG/NB）回调
 *
 * 作用：
 *   把提交到候选配置的 laguard 配置，在事务 apply 阶段同步到 HSL 对象层，
 *   再由 HSL 展开下发到 HSAI/VPP。
 *
 * 为什么这样分层（可回滚的关键）：
 *   - zebra 不保存业务状态，一致性 / 展开 / 差集撤销都在 HSL；
 *   - 各 create/modify/destroy 回调**不下发**，只在 apply_finish 里依据
 *     "当前候选配置"做一次全量重建。于是：
 *       1) 可回滚：配置回滚后候选配置已回到旧值，下一次 apply_finish
 *          重建出的自然就是旧状态，无需手工补偿；
 *       2) 幂等：同一份配置重复提交，结果完全一致；
 *       3) 无中间态：不会出现"profile 已建、zone 未绑定"的部分写入。
 *   - 对象规模只有 32 个 profile + 32 个 zone，全量重建代价可忽略。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD)，由
 *       "debug zebra hal laguard" 控制。
 */
#include <zebra.h>

#include "libfrr.h"
#include "log.h"
#include "northbound.h"
#include "yang.h"

#include "hsl/hsl_laguard.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_laguard.h"
#include "zebra/zebra_switch_laguard_nb.h"
#include "zebra/zebra_switch_scanguard.h"

#define LAG_NB_CFG_PATH "/frr-zebra:zebra/switch/laguard"

/* YANG 枚举名（必须与 yang/frr-zebra.yang 的 enum 保持同序同值）。 */
const char *zebra_laguard_mal_names[ZEBRA_LAGUARD_MAL_MAX] = {
	"land",	      "land-port", "ping-of-death",
	"jumbo",      "smurf",	   "fraggle",
	"teardrop",   "frag-anomaly", "icmp",
};

/* ------------------------------------------------------------------ */
/* 枚举 <-> 内部值                                                     */
/* ------------------------------------------------------------------ */

/*
 * YANG action 枚举 -> HSL 动作位。
 *
 * 说明：按需求只保留 drop / alert / drop-alert 三种；
 * forward-to-cpu / copy-to-cpu 只在 SDK 层存在，不再由配置暴露。
 */
uint16_t zebra_laguard_action_from_nb(const char *name)
{
	if (!name || !strcmp(name, "drop-alert"))
		return HSL_LAGUARD_ACT_DROP | HSL_LAGUARD_ACT_ALERT;
	if (!strcmp(name, "drop"))
		return HSL_LAGUARD_ACT_DROP;
	if (!strcmp(name, "alert"))
		return HSL_LAGUARD_ACT_ALERT;
	return HSL_LAGUARD_ACT_DROP | HSL_LAGUARD_ACT_ALERT;
}

const char *zebra_laguard_action_to_nb(uint16_t actions)
{
	if ((actions & HSL_LAGUARD_ACT_DROP)
	    && (actions & HSL_LAGUARD_ACT_ALERT))
		return "drop-alert";
	if (actions & HSL_LAGUARD_ACT_DROP)
		return "drop";
	if (actions & HSL_LAGUARD_ACT_ALERT)
		return "alert";
	return "drop-alert";
}

int zebra_laguard_mal_from_nb(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < ZEBRA_LAGUARD_MAL_MAX; i++)
		if (!strcmp(name, zebra_laguard_mal_names[i]))
			return i;
	return -1;
}

/* 读取 leaf-list 条目的字符串值（libyang 2 的 term 节点）。 */
static const char *lag_nb_leaf_value(const struct lyd_node *dnode)
{
	/* libyang 2 官方接口：leaf / leaf-list 的值直接取即可。 */
	return lyd_get_value(dnode);
}

/* ------------------------------------------------------------------ */
/* 全量重建                                                            */
/* ------------------------------------------------------------------ */

/*
 * 由候选配置重建 HSL。
 *
 * 调用前提：候选配置树上 laguard 子树已经是最新（apply_finish 时机）。
 *
 * 顺序：
 *   1) 清空所有 zone（HSL 会撤销已下发到接口的规则并解除 profile 引用）；
 *   2) 清空所有 profile；
 *   3) 建 profile：描述 + 每个 malformed 条目的动作；
 *   4) 建 zone：描述、优先级、接口，最后绑定 profile。
 */
void zebra_laguard_nb_rebuild(const struct lyd_node *root)
{
	const struct lyd_node *lg;
	const struct lyd_node *node;
	const struct lyd_node *sub;
	int i;
	size_t n_prof = 0, n_zone = 0;

	if (!root)
		return;
	/*
	 * apply_finish 传入的是"被修改的节点"，不一定是配置根；
	 * 绝对路径要以根节点为基准，这里先上溯到根。
	 */
	while (lyd_parent(root))
		root = lyd_parent(root);
	lg = yang_dnode_get(root, LAG_NB_CFG_PATH);
	if (!lg)
		return;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "nb rebuild start");

	/* 1) 清空 zone。 */
	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++) {
		struct hsl_laguard_zone *z = &hsl_laguard_m.zones[i];

		if (z->used)
			(void)hsl_laguard_zone_delete(z->name);
	}
	/* 2) 清空 profile。 */
	for (i = 0; i < HSL_LAGUARD_MAX_PROFILES; i++) {
		struct hsl_laguard_profile *p = &hsl_laguard_m.profiles[i];

		if (p->used)
			(void)hsl_laguard_profile_delete(p->name);
	}

	/* 3) profile。 */
	LY_LIST_FOR (lyd_child(lg), node) {
		const char *name;
		int idx;

		if (strcmp(node->schema->name, "profile"))
			continue;
		name = yang_dnode_get_string(node, "name");
		if (!name || !name[0])
			continue;
		(void)hsl_laguard_profile_create(name);
		idx = hsl_laguard_profile_find(name);
		if (idx < 0)
			continue;
		n_prof++;
		if (yang_dnode_existsf(node, "description"))
			(void)hsl_laguard_profile_set_desc(
				idx, yang_dnode_get_string(node, "description"));

		LY_LIST_FOR (lyd_child(node), sub) {
			int mal;
			uint16_t act;

			if (strcmp(sub->schema->name, "malformed"))
				continue;
			mal = zebra_laguard_mal_from_nb(
				yang_dnode_get_string(sub, "type"));
			if (mal < 0)
				continue;
			act = zebra_laguard_action_from_nb(
				yang_dnode_get_string(sub, "action"));
			(void)hsl_laguard_profile_set_rule(
				idx, (enum hsl_laguard_mal_type)mal, true,
				act);
		}
	}

	/* 4) zone。 */
	LY_LIST_FOR (lyd_child(lg), node) {
		const char *name;
		int idx;

		if (strcmp(node->schema->name, "zone"))
			continue;
		name = yang_dnode_get_string(node, "name");
		if (!name || !name[0])
			continue;
		(void)hsl_laguard_zone_create(name);
		idx = hsl_laguard_zone_find(name);
		if (idx < 0)
			continue;
		n_zone++;
		if (yang_dnode_existsf(node, "description"))
			(void)hsl_laguard_zone_set_desc(
				idx, yang_dnode_get_string(node, "description"));
		if (yang_dnode_existsf(node, "priority"))
			(void)hsl_laguard_zone_set_priority(
				idx, (uint16_t)yang_dnode_get_uint8(node,
								    "priority"));

		LY_LIST_FOR (lyd_child(node), sub) {
			if (strcmp(sub->schema->name, "interface"))
				continue;
			(void)hsl_laguard_zone_add_if(
				idx, lag_nb_leaf_value(sub));
		}

		if (yang_dnode_existsf(node, "profile")) {
			const char *pname =
				yang_dnode_get_string(node, "profile");

			if (pname && pname[0]
			    && hsl_laguard_zone_bind_profile(idx, pname)
				       != HSL_OK)
				zlog_warn("LAGUARD: zone %s bind profile %s "
					  "failed",
					  name, pname);
		}
	}

	/* global 参数。 */
	{
		struct hsl_laguard_global g = hsl_laguard_m.global;

		if (yang_dnode_existsf(lg, "global/hold-time"))
			g.hold_ms =
				yang_dnode_get_uint32(lg, "global/hold-time");
		if (yang_dnode_existsf(lg, "global/tombstone-time"))
			g.tombstone_ms = yang_dnode_get_uint32(
				lg, "global/tombstone-time");
		if (yang_dnode_existsf(lg, "global/max-groups"))
			g.max_groups =
				yang_dnode_get_uint32(lg, "global/max-groups");
		if (yang_dnode_existsf(lg, "global/max-frag-per-group"))
			g.max_frag_per_group = yang_dnode_get_uint32(
				lg, "global/max-frag-per-group");
		if (yang_dnode_existsf(lg, "global/mtu-limit"))
			g.mtu_limit =
				yang_dnode_get_uint32(lg, "global/mtu-limit");
		g.alert_enable =
			yang_dnode_existsf(lg, "global/alert") ? 1 : 0;
		if (g.alert_enable && yang_dnode_existsf(lg,
							 "global/alert/threshold"))
			g.alert_threshold = yang_dnode_get_uint32(
				lg, "global/alert/threshold");
		g.punt_mode =
			(yang_dnode_existsf(lg, "global/punt/mode")
			 && !strcmp(yang_dnode_get_string(
					    lg, "global/punt/mode"),
				    "socket"))
				? HSL_LAGUARD_PUNT_SOCKET
				: HSL_LAGUARD_PUNT_DROP;
		(void)hsl_laguard_global_set(&g);
	}

	/* 共用 profile/zone 容器：同步增量到 scanguard 共享 fwzone（保留
	 * 同名 profile 的 ip-sweep/port-scan 配置），失败由 scanguard pending 重试。 */
	(void)zebra_scanguard_sync_from_laguard(root);

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD,
		      "nb rebuild done: %zu profile, %zu zone", n_prof, n_zone);
}

/* ------------------------------------------------------------------ */
/* NB 回调：所有写操作只在 apply_finish 时收敛一次                     */
/* ------------------------------------------------------------------ */

static void lag_nb_apply_finish_common(struct nb_cb_apply_finish_args *args)
{
	zebra_laguard_nb_rebuild(args->dnode);
}

/* profile 子树 */
int zebra_laguard_nb_profile_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

/*
 * 删除 profile。
 *
 * 一致性检查放在 VALIDATE 阶段：若仍有 zone 引用它，直接拒绝整个事务，
 * 这样配置不会进入"删了 profile、zone 还指着它"的非法状态。
 * 引用关系以候选配置为准（在 dnode 所在树上查找）。
 */
int zebra_laguard_nb_profile_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *root;
	const struct lyd_node *lg;
	const struct lyd_node *zone;
	const char *name;

	if (args->event != NB_EV_VALIDATE)
		return NB_OK;

	name = yang_dnode_get_string(args->dnode, "name");
	if (!name || !name[0])
		return NB_OK;

	root = args->dnode;
	while (lyd_parent(root))
		root = lyd_parent(root);
	lg = yang_dnode_get(root, LAG_NB_CFG_PATH);
	if (!lg)
		return NB_OK;

	LY_LIST_FOR (lyd_child(lg), zone) {
		const char *p;

		if (strcmp(zone->schema->name, "zone"))
			continue;
		if (!yang_dnode_existsf(zone, "profile"))
			continue;
		p = yang_dnode_get_string(zone, "profile");
		if (p && !strcmp(p, name)) {
			snprintf(args->errmsg, args->errmsg_len,
				 "profile %s is still referenced by zone %s",
				 name, yang_dnode_get_string(zone, "name"));
			return NB_ERR_VALIDATION;
		}
	}
	return NB_OK;
}

int zebra_laguard_nb_profile_description_modify(
	struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_profile_description_destroy(
	struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_profile_malformed_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_profile_malformed_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_profile_malformed_action_modify(
	struct nb_cb_modify_args *args)
{
	return NB_OK;
}

void zebra_laguard_nb_profile_apply_finish(
	struct nb_cb_apply_finish_args *args)
{
	lag_nb_apply_finish_common(args);
}

/* zone 子树 */
int zebra_laguard_nb_zone_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_description_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_description_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_priority_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_profile_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_profile_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_interface_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_zone_interface_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

/* leaf-list ordered-by user 需要 move 回调；顺序由 apply_finish 重建决定。 */
int zebra_laguard_nb_zone_interface_move(struct nb_cb_move_args *args)
{
	return NB_OK;
}

void zebra_laguard_nb_zone_apply_finish(struct nb_cb_apply_finish_args *args)
{
	lag_nb_apply_finish_common(args);
}

/* global 子树 */
int zebra_laguard_nb_global_hold_time_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_tombstone_time_modify(
	struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_max_groups_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_max_frag_per_group_modify(
	struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_mtu_limit_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_alert_create(struct nb_cb_create_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_alert_destroy(struct nb_cb_destroy_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_alert_threshold_modify(
	struct nb_cb_modify_args *args)
{
	return NB_OK;
}

int zebra_laguard_nb_global_punt_mode_modify(struct nb_cb_modify_args *args)
{
	return NB_OK;
}

void zebra_laguard_nb_global_apply_finish(
	struct nb_cb_apply_finish_args *args)
{
	lag_nb_apply_finish_common(args);
}
