// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_srcpolicy.h - src-policy 模块 zebra 数据层（CLI 适配）
 *
 * 分层：
 *   zebra_switch_srcpolicy_cli.c（CLI 命令/展示/running-config）
 *     -> zebra_srcpolicy_*（本文件：参数解析/校验、行数据转换、错误）
 *       -> zebra_hal_srcpolicy_*（HAL：HSL 调用封装 + 错误码映射）
 *         -> hsl_sgcore_*（HSL 期望状态/适配）
 *
 * 职责：
 *   - 把 CLI 的 A.B.C.D / expire-time / 可选 reason 转换为 HSL 参数；
 *   - 校验地址/过期时间/reason 格式；
 *   - 把 HSL 行数据转成带点分字符串的 zebra 行结构，供 show/config 使用；
 *   - 不保存业务状态（权威期望状态在 HSL）。
 *
 * 说明：blacklist 总开关（firewall blacklist enable）按计划留在 P-2，
 * 本版本不提供该命令及其期望状态。
 */
#ifndef ZEBRA_SWITCH_SRCPOLICY_H
#define ZEBRA_SWITCH_SRCPOLICY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_SRCPOLICY_REASON_MAX 63
#define ZEBRA_SRCPOLICY_EXPIRE_MIN_MAX 1000

/* show blacklist 行（地址已转为点分字符串）。 */
struct zebra_srcpolicy_blacklist_row {
	char addr[INET_ADDRSTRLEN];
	int origin;          /* 0 manual / 1 auto */
	int owner;           /* 0 manual / 1 scanguard / 2 ddosguard */
	int attack;          /* -1 不适用；0 ip-sweep；1 port-scan */
	bool permanent;
	uint32_t remaining_s;
	uint32_t reason_count;
	uint64_t hits;
	char reason[ZEBRA_SRCPOLICY_REASON_MAX + 1];
};

/* show whitelist 行（CLI 只创建 /32，兼容显示非 /32 前缀）。 */
struct zebra_srcpolicy_whitelist_row {
	char addr[INET_ADDRSTRLEN];
	uint8_t prefix_len;
	bool permanent;
	uint32_t remaining_s;
	uint64_t hits;
	char reason[ZEBRA_SRCPOLICY_REASON_MAX + 1];
};

typedef void (*zebra_srcpolicy_blacklist_row_cb)(
	const struct zebra_srcpolicy_blacklist_row *row, void *arg);
typedef void (*zebra_srcpolicy_whitelist_row_cb)(
	const struct zebra_srcpolicy_whitelist_row *row, void *arg);

/* ---------------- 生命周期 ---------------- */

void zebra_srcpolicy_init(void);
void zebra_srcpolicy_fini(void);
int zebra_srcpolicy_reconcile(void);

/* ---------------- CLI 用参数校验/工具 ---------------- */

/* reason 可为 NULL/空（表示未提供，内部记 "-"）；非空时校验合法性。 */
int zebra_srcpolicy_reason_check(const char *reason);
/* 规范化用于存储/传给 HSL 的 reason：NULL/空返回 "-"。 */
const char *zebra_srcpolicy_reason_display(const char *reason);
const char *zebra_srcpolicy_origin_str(int origin);
const char *zebra_srcpolicy_attack_str(int attack);
/* 将剩余秒数格式化为 CLI 文本（forever / N min / N s）。 */
void zebra_srcpolicy_remaining_str(bool permanent, uint32_t remaining_s,
				   char *buf, size_t len);

/* ---------------- 名单写操作（返回 0 或负 errno） ---------------- */

int zebra_srcpolicy_blacklist_add(const char *addr, uint32_t expire_min,
				  const char *reason);
int zebra_srcpolicy_blacklist_del(const char *addr);
int zebra_srcpolicy_blacklist_clear_auto(void);
int zebra_srcpolicy_blacklist_clear_manual(void);
int zebra_srcpolicy_blacklist_clear_all(void);

int zebra_srcpolicy_whitelist_add(const char *addr, uint32_t expire_min,
				  const char *reason);
int zebra_srcpolicy_whitelist_del(const char *addr);
int zebra_srcpolicy_whitelist_clear(void);

/* ---------------- 查询/遍历（show 与 running-config） ---------------- */

/* 实时遍历（从插件 dump）；filter_addr 非空时按主机地址过滤。 */
int zebra_srcpolicy_blacklist_walk(zebra_srcpolicy_blacklist_row_cb cb,
				   void *arg, const char *filter_addr);
int zebra_srcpolicy_whitelist_walk(zebra_srcpolicy_whitelist_row_cb cb,
				   void *arg, const char *filter_addr);

/* 期望状态遍历（永久手工条目，供 running-config）。 */
int zebra_srcpolicy_blacklist_perm_walk(zebra_srcpolicy_blacklist_row_cb cb,
					void *arg);
int zebra_srcpolicy_whitelist_perm_walk(zebra_srcpolicy_whitelist_row_cb cb,
					void *arg);

/* ---------------- CLI 注册/配置输出 ---------------- */

struct vty;
void srcpolicy_cli_init(void);
int srcpolicy_cli_config_write(struct vty *vty);

#ifdef __cplusplus
}
#endif

#endif /* ZEBRA_SWITCH_SRCPOLICY_H */
