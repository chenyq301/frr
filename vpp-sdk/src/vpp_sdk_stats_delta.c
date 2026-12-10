/*
 * vpp_sdk_stats_delta.c - 快照求差（纯逻辑，无 VPP/VAPI 依赖）
 *
 * v1.6（P2-1）：本文件不 include 任何 vapi/vppinfra 头，产品库与单元测试
 * 直接链接同一份实现，避免"测试复制一份算法"导致的漂移。
 *
 * 设计依据：~/opencode/vpp-sdk/stats/01-方案设计.md §4.4
 */

#include <stdbool.h>
#include <stdint.h>
#include <errno.h>

#include "vpp_sdk.h"
#include "vpp_sdk_stats_delta.h"

/*
 * 查找基线项（P1-1 修复）。
 *
 * 键必须是 (is_policer, object_index, rule_idx) 三元组：
 * ACL 与 policer 是两套独立索引空间，ACL 5/rule 0 与 policer 5/rule 0
 * 是两个完全不同的对象。只用后两者会把它们混为一谈，
 * 从而拿错对象的 revision/generation/计数求差。
 */
static const vpp_sdk_counter_t *
find_counter(const vpp_sdk_counter_t *a, uint32_t n,
	     const vpp_sdk_counter_t *key)
{
	for (uint32_t i = 0; i < n; i++)
		if (a[i].is_policer == key->is_policer &&
		    a[i].object_index == key->object_index &&
		    a[i].rule_idx == key->rule_idx)
			return &a[i];
	return NULL;
}

int
vpp_stats_delta_impl(const vpp_sdk_counter_t *before, uint32_t n_before,
		     const vpp_sdk_counter_t *after, uint32_t n_after,
		     vpp_sdk_counter_t *delta, uint32_t capacity,
		     uint32_t *n_delta, bool allow_unsafe,
		     vpp_stats_exclusive_cb is_exclusive)
{
	uint32_t n = 0;

	if (!n_delta)
		return -EINVAL;
	if (!after || !n_after) {
		*n_delta = 0;
		return 0;
	}
	if (!delta)
		return -EINVAL;

	/* P2-3：容量不足在任何写入之前拒绝 */
	if (capacity < n_after)
		return -ENOSPC;

	/*
	 * P0-1：默认 fail-closed。
	 *
	 * VPP 在"以相同配置重建"时同样清零计数，而配置指纹和
	 * sdk_revision 都不变，SDK 侧没有任何可观测数据能排除该重置。
	 *
	 * 因此只有同时满足下列条件才放行：
	 *   ① 该对象声明由本 SDK 独占写入（is_exclusive 返回 true）；
	 *   ② before/after 的 sdk_revision 均非 0 且相等。
	 * 其余一律 -EPERM；调用方若接受残余风险必须显式 allow_unsafe。
	 *
	 * 注意：① 成立也不等于"必然无外部重置"——VPP 不区分
	 * "重建"与"更新"。本函数只保证：在已知不可证的场景下不放行。
	 */
	if (!allow_unsafe) {
		for (uint32_t i = 0; i < n_after; i++) {
			const vpp_sdk_counter_t *a = &after[i];
			const vpp_sdk_counter_t *b = NULL;
			bool excl = false;

			if (before && n_before)
				b = find_counter(before, n_before, a);
			if (is_exclusive)
				excl = is_exclusive(a->is_policer != 0,
						    a->object_index);

			if (!b || a->sdk_revision == 0 ||
			    b->sdk_revision == 0 ||
			    a->sdk_revision != b->sdk_revision || !excl)
				return -EPERM;
		}
	}

	for (uint32_t i = 0; i < n_after; i++) {
		const vpp_sdk_counter_t *a = &after[i];
		const vpp_sdk_counter_t *b;

		delta[n] = *a;

		if (!before || !n_before) {
			n++;	/* 无基线：整项视为增量 */
			continue;
		}

		b = find_counter(before, n_before, a);
		if (!b) {
			n++;	/* 新增规则 */
			continue;
		}

		/* 1) revision 变化：经 SDK 的重置 */
		if (a->sdk_revision != b->sdk_revision) {
			n++;
			continue;
		}

		/* 2) 配置内容变化 */
		if (a->generation != b->generation) {
			n++;
			continue;
		}

		/* 3) 同代次：正常求差；回退视为清零 */
		if (a->packets >= b->packets && a->bytes >= b->bytes) {
			delta[n].packets = a->packets - b->packets;
			delta[n].bytes = a->bytes - b->bytes;
		} else {
			delta[n].packets = a->packets;
			delta[n].bytes = a->bytes;
		}
		n++;
	}
	*n_delta = n;
	return 0;
}
