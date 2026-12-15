// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_fwzone.h - 防火墙 profile / zone 共享对象层（scanguard/laguard 共用）。
 *
 * 对象模型（与 CLI 08 一致）：
 *   profile（策略模板） --绑定--> zone（区域） --包含--> interface
 *
 * 职责：
 *   - 保存 profile / zone / 接口归属的唯一运行态副本；
 *   - 维护 profile/zone 名称唯一、接口只属于一个 zone、profile 引用计数；
 *   - 在 zone/接口/绑定变化时调用已注册模块钩子（apply/revoke），
 *     由模块层（hsl_scanguard）按差集把期望配置展开到接口；
 *   - 不直接调用 HSAI/SDK，不保存攻击配置。
 */
#ifndef HSL_FWZONE_H
#define HSL_FWZONE_H

#include <stdbool.h>
#include <stdint.h>

#include "hsl_types.h"

#define HSL_FWZONE_MAX_PROFILES 32
#define HSL_FWZONE_MAX_ZONES 32
#define HSL_FWZONE_MAX_ZONE_IFS 64
#define HSL_FWZONE_MAX_IFS 512
#define HSL_FWZONE_NAME_LEN 32
#define HSL_FWZONE_DESC_LEN 64
#define HSL_FWZONE_IFNAME_LEN 64 /* 63 字符 + NUL，匹配 SDK ifname 上限 */
#define HSL_FWZONE_PRIO_MIN 1
#define HSL_FWZONE_PRIO_MAX 100
#define HSL_FWZONE_PRIO_DEFAULT 50

/* show profile / running-config 行。 */
struct hsl_fwzone_profile_row {
	char name[HSL_FWZONE_NAME_LEN];
	char desc[HSL_FWZONE_DESC_LEN];
	uint16_t refcount;
};

/* show zone / get 行。 */
struct hsl_fwzone_zone_row {
	char name[HSL_FWZONE_NAME_LEN];
	uint16_t priority;
	char profile[HSL_FWZONE_NAME_LEN]; /* 未绑定为空串 */
	uint16_t if_count;
	char interfaces[HSL_FWZONE_MAX_ZONE_IFS][HSL_FWZONE_IFNAME_LEN];
};

typedef void (*hsl_fwzone_profile_cb)(const struct hsl_fwzone_profile_row *row,
				     void *arg);
typedef void (*hsl_fwzone_zone_cb)(const struct hsl_fwzone_zone_row *row,
				   void *arg);

/*
 * 模块钩子（HSL 内部接口）：
 *   profile_changed : profile 内容变化，对绑定该 profile 的 zone 重新展开；
 *   zone_apply      : 对某 zone 执行"期望 vs applied"差集下发；
 *   zone_revoke     : 撤销某 zone（删除/解绑/成员移除后的清理）；
 *   profile_deleted : profile 删除后的清理（void，不阻断删除）；
 *   zone_deleted    : zone 删除后的清理（void，不阻断删除）。
 * 钩子失败时对象状态已保留（期望状态留存），由模块 pending/对账重试。
 */
struct hsl_fwzone_module_ops {
	const char *name; /* "scanguard"（唯一） */
	int (*profile_changed)(int profile_idx);
	int (*zone_apply)(int zone_idx);
	int (*zone_revoke)(int zone_idx);
	void (*profile_deleted)(int profile_idx);
	void (*zone_deleted)(int zone_idx);
};

/* ---------------- 生命周期 ---------------- */
void hsl_fwzone_init(void);
void hsl_fwzone_fini(void);

/* ---------------- 模块钩子注册 ---------------- */
int hsl_fwzone_module_register(const struct hsl_fwzone_module_ops *ops);
int hsl_fwzone_module_unregister(const char *name);

/* ---------------- profile ---------------- */
/* 不存在创建；已存在成功（返回 HSL_OK）。 */
int hsl_fwzone_profile_create(const char *name);
/* 被 zone 引用时返回 HSL_ERR_BUSY。 */
int hsl_fwzone_profile_delete(const char *name);
int hsl_fwzone_profile_set_desc(const char *name, const char *desc);
/* 返回下标；未找到返回 -1。 */
int hsl_fwzone_profile_find(const char *name);
int hsl_fwzone_profile_dump(hsl_fwzone_profile_cb cb, void *arg);

/* ---------------- zone ---------------- */
/* 不存在创建；已存在成功（返回 HSL_OK）。 */
int hsl_fwzone_zone_create(const char *name);
int hsl_fwzone_zone_delete(const char *name);
int hsl_fwzone_zone_set_priority(const char *name, uint16_t prio);
int hsl_fwzone_zone_add_if(const char *zone, const char *ifname);
int hsl_fwzone_zone_del_if(const char *zone, const char *ifname);
int hsl_fwzone_zone_bind_profile(const char *zone, const char *profile);
int hsl_fwzone_zone_unbind_profile(const char *zone);
int hsl_fwzone_zone_find(const char *name);
int hsl_fwzone_zone_dump(hsl_fwzone_zone_cb cb, void *arg);
int hsl_fwzone_zone_get(const char *name,
			struct hsl_fwzone_zone_row *out);

/* ---------------- HSL 内部辅助（非 zebra CLI API） ---------------- */
/* profile 内容变化后通知模块对所有绑定该 profile 的 zone 重新展开。 */
int hsl_fwzone_profile_changed(int profile_idx);
/* 对每个绑定 profile 的 zone 调模块 zone_apply；部分失败返回 PARTIAL。 */
int hsl_fwzone_apply_all(void);
/* 遍历 zone 成员接口（按加入顺序）。 */
int hsl_fwzone_zone_if_foreach(int zone_idx,
			       void (*fn)(const char *, void *), void *arg);
/* 返回 zone 绑定的 profile 下标；无效/未绑定返回 -1。 */
int hsl_fwzone_zone_profile_idx(int zone_idx);

#endif /* HSL_FWZONE_H */
