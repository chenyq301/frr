// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard_nb.h - laguard 北向（YANG/NB）回调声明
 *
 * 说明：
 *   - 回调只做"N个 apply_finish 里的一次全量重建"，保证可回滚；
 *   - 枚举转换函数与 CLI 共用，避免两处字符串不一致。
 */
#ifndef ZEBRA_SWITCH_LAGUARD_NB_H
#define ZEBRA_SWITCH_LAGUARD_NB_H

#include <zebra.h>

#include "northbound.h"
#include "zebra/zebra_switch_laguard.h"

struct lyd_node;

/* YANG 枚举名表（index 与 zebra_laguard_mal 一致）。 */
extern const char *zebra_laguard_mal_names[ZEBRA_LAGUARD_MAL_MAX];

uint16_t zebra_laguard_action_from_nb(const char *name);
const char *zebra_laguard_action_to_nb(uint16_t actions);
int zebra_laguard_mal_from_nb(const char *name);

/* 由候选配置树重建 HSL 状态（apply_finish 调用）。 */
void zebra_laguard_nb_rebuild(const struct lyd_node *root);

/* profile */
int zebra_laguard_nb_profile_create(struct nb_cb_create_args *args);
int zebra_laguard_nb_profile_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_profile_description_modify(
	struct nb_cb_modify_args *args);
int zebra_laguard_nb_profile_description_destroy(
	struct nb_cb_destroy_args *args);
int zebra_laguard_nb_profile_malformed_create(struct nb_cb_create_args *args);
int zebra_laguard_nb_profile_malformed_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_profile_malformed_action_modify(
	struct nb_cb_modify_args *args);
void zebra_laguard_nb_profile_apply_finish(
	struct nb_cb_apply_finish_args *args);

/* zone */
int zebra_laguard_nb_zone_create(struct nb_cb_create_args *args);
int zebra_laguard_nb_zone_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_zone_description_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_zone_description_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_zone_priority_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_zone_profile_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_zone_profile_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_zone_interface_create(struct nb_cb_create_args *args);
int zebra_laguard_nb_zone_interface_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_zone_interface_move(struct nb_cb_move_args *args);
void zebra_laguard_nb_zone_apply_finish(struct nb_cb_apply_finish_args *args);

/* global */
int zebra_laguard_nb_global_hold_time_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_tombstone_time_modify(
	struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_max_groups_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_max_frag_per_group_modify(
	struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_mtu_limit_modify(struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_alert_create(struct nb_cb_create_args *args);
int zebra_laguard_nb_global_alert_destroy(struct nb_cb_destroy_args *args);
int zebra_laguard_nb_global_alert_threshold_modify(
	struct nb_cb_modify_args *args);
int zebra_laguard_nb_global_punt_mode_modify(struct nb_cb_modify_args *args);
void zebra_laguard_nb_global_apply_finish(
	struct nb_cb_apply_finish_args *args);

#endif /* ZEBRA_SWITCH_LAGUARD_NB_H */
