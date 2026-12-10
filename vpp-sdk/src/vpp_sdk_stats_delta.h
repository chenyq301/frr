/*
 * vpp_sdk_stats_delta.h - delta 纯逻辑实现（内部头）
 */
#ifndef VPP_SDK_STATS_DELTA_H
#define VPP_SDK_STATS_DELTA_H

#include <stdbool.h>
#include <stdint.h>

#include "vpp_sdk.h"

/*
 * 白名单查询回调：对象是否声明由本 SDK 独占写入。
 * ACL/policer 的写方在调用 claim 后返回 true。
 */
typedef bool (*vpp_stats_exclusive_cb)(bool is_policer, uint32_t index);

int vpp_stats_delta_impl(const vpp_sdk_counter_t *before, uint32_t n_before,
			 const vpp_sdk_counter_t *after, uint32_t n_after,
			 vpp_sdk_counter_t *delta, uint32_t capacity,
			 uint32_t *n_delta, bool allow_unsafe,
			 vpp_stats_exclusive_cb is_exclusive);

#endif /* VPP_SDK_STATS_DELTA_H */
