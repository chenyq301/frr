/* SPDX-License-Identifier: Apache-2.0
 * mock_srcpolicy.h - srcpolicy 后端内存实现（仅测试使用）。
 *
 * 通过 vpp_sdk_srcpolicy_set_backend() 注入；记录每次后端调用的字符串形式，
 * 支持一次性错误注入（next_rv）、断线模拟（disconnected）与版本注入（caps_version）。
 */
#ifndef MOCK_SRCPOLICY_H
#define MOCK_SRCPOLICY_H

#include <stdbool.h>
#include <stdint.h>

#include "vpp_sdk_types.h"

#define SRM_MAX_CALLS 512
#define SRM_CALL_LEN 96
#define SRM_MAX_ROWS 256

struct srm_state {
	/* 后端状态 */
	bool am_on;
	bool am_set;
	struct vpp_sdk_srcpolicy_block_policy bp;
	struct vpp_sdk_srcpolicy_global g;
	int n_allow;
	struct vpp_sdk_srcpolicy_pfx_entry allow[SRM_MAX_ROWS];
	int n_protect;
	struct vpp_sdk_srcpolicy_pfx_entry protect[SRM_MAX_ROWS];
	int n_block;
	struct vpp_sdk_srcpolicy_entry block[SRM_MAX_ROWS];
	int n_verdict;
	struct vpp_sdk_srcpolicy_verdict_entry verdict[SRM_MAX_ROWS];
	uint64_t stat_block_hits;

	/* 注入 */
	int next_rv;		/* 下一次写调用返回该值（一次性）；0 关闭 */
	bool disconnected;	/* true 时读写调用均返回 -ENODEV */
	uint32_t caps_version;	/* 0 表示默认版本（3）；非 0 时 caps 返回该版本 */

	/* 调用记录 */
	char calls[SRM_MAX_CALLS][SRM_CALL_LEN];
	int ncalls;
	int lock_depth;
	int errors;
};

extern struct srm_state srm;

void srm_reset(void);
int srm_find(const char *prefix, int from);
int srm_count(const char *prefix);

#endif /* MOCK_SRCPOLICY_H */
