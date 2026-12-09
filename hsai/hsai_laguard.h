/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * hsai_laguard.h - 经典攻击防护 HSAI 边界
 *
 * 职责（只做 SDK 调用编排，不做业务判断）：
 *   - 把 HSL 的攻击规则翻译成 SDK 调用；
 *   - 把 SDK 告警事件转成 HSAI 格式回调给 HSL；
 *   - 提供调试开关（debug hsai laguard）。
 *
 * 编译约束：
 *   本头文件不依赖芯片 SDK 的 sal.h / hsai_debug.h，FRR 侧可直接编译。
 */
#ifndef HSAI_LAGUARD_H
#define HSAI_LAGUARD_H

#include <stdbool.h>
#include <stdint.h>

/* 与芯片 SDK 的 CTC_E_* 对齐，这里用本地定义避免引入 sal.h。 */
#define HSAI_LAGUARD_OK		0
#define HSAI_LAGUARD_ERR_PARAM	(-1)
#define HSAI_LAGUARD_ERR_NOTSUP (-2)
#define HSAI_LAGUARD_ERR_SDK	(-3)

#define HSAI_LAGUARD_ATTACK_MAX 27

/* 动作位：与 VPP SDK 的 vpp_sdk_laguard_action 一致。 */
#define HSAI_LAGUARD_ACT_NONE		 0x0000
#define HSAI_LAGUARD_ACT_DROP		 0x0001
#define HSAI_LAGUARD_ACT_FORWARD_TO_CPU 0x0002
#define HSAI_LAGUARD_ACT_COPY_TO_CPU	 0x0004
#define HSAI_LAGUARD_ACT_ALERT		 0x0008

/* 告警（与 VPP SDK 事件同构，只换命名）。 */
typedef struct {
	char ifname[32];
	uint8_t attack;
	uint8_t af;
	uint8_t action_taken;
	uint8_t proto;
	uint8_t src[16];
	uint8_t dst[16];
	uint16_t src_port;
	uint16_t dst_port;
	uint32_t pkt_len;
	uint64_t ts_ms;
} hsai_laguard_alert_t;

typedef void (*hsai_laguard_alert_cb_t)(const hsai_laguard_alert_t *a,
					void *arg);

/* 调试开关（由 "debug hsai laguard" 控制）。 */
extern int hsai_laguard_debug_on;

int hsai_laguard_module_init(void);
int hsai_laguard_module_fini(void);

/* 单条规则下发：由 hsl_sdk_ctc_laguard_rule_set 调用。 */
int hsai_laguard_rule_set(const char *ifname, uint8_t attack, uint8_t enabled,
			  uint16_t actions);

/* 告警注册与轮询（轮询由 HSAI 主循环或定时器调用）。 */
int hsai_laguard_alert_register(hsai_laguard_alert_cb_t cb, void *arg);
int hsai_laguard_alert_poll(void);

/* 统计。 */
int hsai_laguard_stats_get(const char *ifname, uint8_t attack,
			   uint64_t *packets);

/*
 * 一次取回全部检测点的命中计数。
 *
 * 参数：
 *   packets : 输出数组，调用方保证长度 >= HSAI_LAGUARD_ATTACK_MAX，
 *             按 attack 枚举下标存放，未取到的项保持 0。
 *
 * 说明：
 *   - 插件统计是"按攻击全局汇总"的，一次 dump 即可拿到 27 条；
 *   - 插件缺失返回 HSAI_LAGUARD_ERR_NOTSUP，调用方按"全部 0"处理。
 */
int hsai_laguard_stats_get_all(uint64_t *packets);

/* 插件能力查询（0=可用，非 0=不可用）。 */
int hsai_laguard_available(void);

#endif /* HSAI_LAGUARD_H */
