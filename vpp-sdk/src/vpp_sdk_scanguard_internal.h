/*
 * vpp_sdk_scanguard_internal.h - scanguard 业务层与后端的内部接口（v3.5）。
 *
 * 业务层（vpp_sdk_scanguard.c）只通过 struct vpp_sdk_scanguard_ops 访问插件：
 *   - 生产：vpp_sdk_scanguard_be.c（vapi，scanguard.api v3.4）；
 *   - 测试：tests/mock_scanguard.c（内存实现）。
 * 不包含 vapi 头文件，使业务层可以独立编译与测试。
 */
#ifndef VPP_SDK_SCANGUARD_INTERNAL_H
#define VPP_SDK_SCANGUARD_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

/* SDK 期望的插件版本（scanguard_caps_get_reply.version，插件当前为 1）。 */
#define VPP_SDK_SCANGUARD_VERSION_EXPECT 1

/* 插件能力特性位（caps 中未直接给出的能力，由后端探测）。 */
#define SG_FEAT_GLOBAL_GET	0x01	/* P-1：scanguard_global_get */
#define SG_FEAT_STATUS_FULL	0x02	/* P-3：attack_details 含挂起原因与时间戳 */

/* 插件 attack_dump 的一行（sw_if_index 为插件接口索引）。 */
struct vpp_sdk_scanguard_row {
	uint32_t sw_if_index;
	int      attack;
	struct vpp_sdk_scanguard_attack_cfg cfg;
	struct vpp_sdk_scanguard_attack_status status;
};

struct vpp_sdk_scanguard_ops {
	/* 连接与探测 */
	bool (*connected)(void);
	int  (*resolve_if)(const char *ifname, uint32_t *sw_if_index);	/* 未知 -ENODEV */
	int  (*ifname_of)(uint32_t sw_if_index, char *buf, size_t len);	/* 未知 -ENODEV */

	/* 能力：feat 为 SG_FEAT_* 位图；插件缺失返回 -ENOTSUP */
	int  (*caps_get)(struct vpp_sdk_scanguard_caps *out, uint32_t *feat);

	/* 全局 */
	int  (*global_set)(uint32_t alert_rate_per_s, const char *reason);
	int  (*global_get)(struct vpp_sdk_scanguard_global *out);

	/* 攻击配置 */
	int  (*attack_set)(uint32_t sw_if_index, int attack,
			   const struct vpp_sdk_scanguard_attack_cfg *cfg, const char *reason);
	int  (*if_clear)(uint32_t sw_if_index, const char *reason);
	/*
	 * 读取行。sw_if_index 为 ~0 表示全部接口。rows 容量为 cap；超出返回 -ENOSPC；
	 * *n 返回实际条数。attack_rows 为全量读取（后端按页循环）。
	 */
	int  (*attack_rows)(uint32_t sw_if_index, struct vpp_sdk_scanguard_row *rows, size_t cap, size_t *n);
	/* 分页读取（P-2）：序号为已配置行的顺序，返回 [start, start+max) 的行。 */
	int  (*attack_page)(uint32_t sw_if_index, uint32_t start, uint32_t max,
			    struct vpp_sdk_scanguard_row *rows, size_t *n);
	/* 审计分页读取（P-8）：最旧在前。 */
	int  (*audit_page)(uint32_t start, uint32_t max, struct vpp_sdk_scanguard_audit *rows, size_t *n);

	/* 统计 */
	int  (*stats_get)(uint32_t sw_if_index, int attack, struct vpp_sdk_scanguard_stats *out);

	/* 告警 */
	int  (*want_alerts)(bool enable);
	int  (*dispatch)(uint32_t timeout_ms);

	/* 紧急停用与 BLOCK 许可（读 srcpolicy；不可用返回负值，业务层跳过预检） */
	int  (*block_allowed)(bool *allowed);
};

/* 设置后端；NULL 恢复默认后端（vpp_sdk_scanguard_be.c）。 */
void vpp_sdk_scanguard_set_backend(const struct vpp_sdk_scanguard_ops *ops);
extern const struct vpp_sdk_scanguard_ops vpp_sdk_scanguard_be_ops;

/* 粗粒度 SDK 锁（vpp_sdk.c 实现；测试中由 mock 提供）。 */
void vpp_sdk_lock(void);
void vpp_sdk_unlock(void);

/* 业务层内部入口（vpp_sdk.c / vpp_sdk_vlan.c 使用）。 */
void vpp_sdk_scanguard_alert_ingest(const struct vpp_sdk_scanguard_alert *a);
void vpp_sdk_scanguard_audit_ingest(const struct vpp_sdk_scanguard_audit *a);
void vpp_sdk_scanguard_fini(void);

#ifdef VPP_SDK_SCANGUARD_TEST
/* 测试钩子：使接下来 n 次影子扩容返回 -ENOMEM（仅测试构建）。 */
void vpp_sdk_scanguard_test_fail_grow(int n);
#endif

#endif /* VPP_SDK_SCANGUARD_INTERNAL_H */
