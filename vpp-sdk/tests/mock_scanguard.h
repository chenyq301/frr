/* SPDX-License-Identifier: Apache-2.0
 * mock_scanguard.h - scanguard 后端内存实现（仅测试使用，v3.5）。
 *
 * 通过 vpp_sdk_scanguard_set_backend() 注入。模拟插件的接口表、攻击配置与计数，
 * 支持：断线（disconnected，读写均 -ENODEV）、一次性写错误注入（next_rv）、
 * 版本注入（caps_version）、能力缺失（caps_missing、feat）、告警事件注入。
 */
#ifndef MOCK_SCANGUARD_H
#define MOCK_SCANGUARD_H

#include <stdbool.h>
#include <stdint.h>

#include "vpp_sdk_types.h"
#include "vpp_sdk_scanguard_internal.h"

#define SGM_MAX_CALLS 1024
#define SGM_CALL_LEN 96
#define SGM_MAX_IFS 8
#define SGM_MAX_ROWS 32
#define SGM_MAX_EV 2048
#define SGM_MAX_AUD 256

struct sgm_if {
	char name[VPP_SDK_SG_IFNAME_MAX + 1];
	uint32_t sw;
};

struct sgm_state {
	/* 插件能力 */
	uint32_t version;		/* 0 表示默认（VPP_SDK_SCANGUARD_VERSION_EXPECT） */
	uint32_t attack_mask;		/* 默认 3 */
	uint32_t workers;
	bool sgcore_available;		/* 默认 true */
	uint32_t alert_rate;		/* 默认 100 */
	uint32_t feat;			/* SG_FEAT_* 位图，默认 0 */
	bool caps_missing;		/* true：caps 消息不可用（-ENOTSUP） */

	/* srcpolicy 读取 */
	bool block_ok;			/* false：block_allowed 返回 -ENOSYS */
	bool block_allowed;		/* sgcore auto_block */

	/* 接口与攻击配置 */
	struct sgm_if ifs[SGM_MAX_IFS];
	int n_ifs;
	struct vpp_sdk_scanguard_row rows[SGM_MAX_ROWS];
	struct vpp_sdk_scanguard_stats st[SGM_MAX_ROWS];	/* 与 rows 同下标 */
	int n_rows;

	/* 告警与审计 */
	bool want_alerts;
	struct vpp_sdk_scanguard_alert ev[SGM_MAX_EV];
	int n_ev;
	struct vpp_sdk_scanguard_audit aud[SGM_MAX_AUD];	/* 审计记录（最旧在前） */
	int n_aud;
	struct vpp_sdk_scanguard_audit aud_ev[SGM_MAX_AUD];	/* 待投递的审计事件 */
	int n_aud_ev;
	uint32_t max_ifs;			/* P-6：默认 256 */
	uint32_t alert_ring;			/* 默认 1024 */
	uint32_t audit_retain;			/* 默认 1000 */

	/* 注入 */
	int next_rv;			/* 下一次写调用返回该值（一次性）；0 关闭 */
	bool disconnected;		/* true：读写均返回 -ENODEV */

	/* 调用记录 */
	char calls[SGM_MAX_CALLS][SGM_CALL_LEN];
	int ncalls;
	int lock_depth;
};

extern struct sgm_state sgm;
extern const struct vpp_sdk_scanguard_ops sgm_ops;

/* 复位插件状态（保留能力默认值）。 */
void sgm_reset(void);
/* 添加接口（sw 从 1 起）。 */
void sgm_add_if(const char *name, uint32_t sw);
/* 直接在插件中放置一行配置（模拟插件已有状态）。 */
void sgm_put_row(uint32_t sw, int attack, const struct vpp_sdk_scanguard_attack_cfg *cfg);
/* 设置某行的计数（模拟计数增长）。 */
void sgm_set_stats(uint32_t sw, int attack, uint64_t triggered);
/* 排队一个告警事件，由下一次 dispatch 投递。 */
void sgm_emit(const struct vpp_sdk_scanguard_alert *a);
/* 直接排队一条审计事件（由下一次 dispatch 投递）。 */
void sgm_emit_audit(const struct vpp_sdk_scanguard_audit *a);
/* 接口索引对应的接口名（未知为空串）。 */
const char *sgm_ifname_for(uint32_t sw);

int sgm_find(const char *prefix, int from);
int sgm_count(const char *prefix);

#endif /* MOCK_SCANGUARD_H */
