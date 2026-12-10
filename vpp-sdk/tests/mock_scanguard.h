/* SPDX-License-Identifier: Apache-2.0
 * mock_scanguard.h - scanguard 后端 mock（仅测试使用）。
 *
 * mock 替换 vpp_sdk_scanguard_api_* 与 vpp_sdk_lock/unlock，记录每次后端调用
 * 的字符串形式，供测试断言顺序与次数；支持按"第 N 次变更调用"注入失败。
 */
#ifndef MOCK_SCANGUARD_H
#define MOCK_SCANGUARD_H

#include <stdbool.h>
#include <stdint.h>

#define SGM_MAX_CALLS 4096
#define SGM_CALL_LEN 48

struct sgm_state {
	/* 能力 */
	bool caps_ok;		/* caps_get 成功 */
	uint32_t implemented_mask;
	uint32_t features;
	uint32_t max_blocks;
	uint32_t n_attacks;
	bool urpf_strict;	/* 插件 uRPF 是否 STRICT；否则 block_allowed=1 被拒 */

	/* 故障注入：第 fail_at 次变更调用（1 起）返回 fail_rv；0 表示关闭 */
	int fail_at;
	int fail_rv;
	int mutations;

	uint64_t now_ms;

	/* 调用记录 */
	char calls[SGM_MAX_CALLS][SGM_CALL_LEN];
	int ncalls;
};

extern struct sgm_state sgm;

void sgm_reset(void);
/* 返回从 from 起第一个以 prefix 开头的调用下标；找不到返回 -1 */
int sgm_find(const char *prefix, int from);
/* 统计以 prefix 开头的调用次数 */
int sgm_count(const char *prefix);
/* 模拟后端告警事件（经 vpp_sdk_scanguard_alert_ingest 入队） */
void sgm_emit_alert(uint32_t sw_if_index, int attack, int action);

#endif /* MOCK_SCANGUARD_H */
