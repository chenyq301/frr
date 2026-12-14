/*
 * vpp_sdk_bond_util.c - bond 模块的纯逻辑（可单测）。
 *
 * 为什么单独成文件：
 *   - 这些函数不接触 vapi / socket，可被 tests/test_bond.c 直接链接；
 *   - vpp_sdk_bond.c 依赖它们，但单元测试不需要 VPP 运行时。
 */
#include "vpp_sdk_bond.h"

#include <errno.h>
#include <string.h>

/* 全局影子表（进程级）。 */
struct vpp_sdk_bond_table vpp_sdk_bond_table;

/*
 * 校验 mode/lb。
 *
 * mode：1..5（VPP bond_mode）；lb：0..2（bond_lb_algo）。
 * lb 仅在 XOR/LACP 模式下有意义，其它模式 VPP 会内部强制，传入值忽略。
 */
int vpp_bond_validate_mode_lb(uint8_t mode, uint8_t lb)
{
	if (mode < VPP_SDK_BOND_MODE_ROUND_ROBIN ||
	    mode > VPP_SDK_BOND_MODE_LACP)
		return -EINVAL;
	if (lb > VPP_SDK_BOND_LB_L23)
		return -EINVAL;
	return 0;
}

/*
 * 计算成员集合差集。
 *
 * to_add = want - cur；to_del = cur - want。
 * sw_if_index 0 在 cur/want 中忽略。
 */
int vpp_bond_diff_members(const uint32_t *cur, uint32_t ncur,
			  const uint32_t *want, uint32_t nwant,
			  uint32_t *to_add, uint32_t *nadd_in,
			  uint32_t *to_del, uint32_t *ndel_in)
{
	uint32_t nadd = 0, ndel = 0;
	uint32_t cap_add, cap_del;
	uint32_t i, j;

	if (!nadd_in || !ndel_in)
		return -EINVAL;
	cap_add = *nadd_in;
	cap_del = *ndel_in;
	*nadd_in = 0;
	*ndel_in = 0;

	if ((ncur && !cur) || (nwant && !want))
		return -EINVAL;
	if ((cap_add && !to_add) || (cap_del && !to_del))
		return -EINVAL;

	/* want - cur → to_add */
	for (i = 0; i < nwant; i++) {
		bool found = false;

		if (want[i] == 0)
			continue;
		for (j = 0; j < ncur; j++) {
			if (cur[j] == want[i]) {
				found = true;
				break;
			}
		}
		if (found)
			continue;
		if (nadd >= cap_add)
			return -ENOSPC;
		to_add[nadd++] = want[i];
	}

	/* cur - want → to_del */
	for (i = 0; i < ncur; i++) {
		bool found = false;

		if (cur[i] == 0)
			continue;
		for (j = 0; j < nwant; j++) {
			if (want[j] == cur[i]) {
				found = true;
				break;
			}
		}
		if (found)
			continue;
		if (ndel >= cap_del)
			return -ENOSPC;
		to_del[ndel++] = cur[i];
	}

	*nadd_in = nadd;
	*ndel_in = ndel;
	return 0;
}

/* 清空影子表（fini / 重连时调用）。 */
void vpp_bond_shadow_reset(void)
{
	memset(&vpp_sdk_bond_table, 0, sizeof(vpp_sdk_bond_table));
}

/* 按 sw_if_index 查找影子项。 */
struct vpp_sdk_bond_shadow *vpp_bond_shadow_find_idx(uint32_t sw_if_index)
{
	for (int i = 0; i < VPP_SDK_BOND_MAX_GROUPS; i++) {
		struct vpp_sdk_bond_shadow *g = &vpp_sdk_bond_table.groups[i];

		if (g->used && g->sw_if_index == sw_if_index)
			return g;
	}
	return NULL;
}

/* 按 id 查找影子项。 */
struct vpp_sdk_bond_shadow *vpp_bond_shadow_find_id(uint32_t id)
{
	for (int i = 0; i < VPP_SDK_BOND_MAX_GROUPS; i++) {
		struct vpp_sdk_bond_shadow *g = &vpp_sdk_bond_table.groups[i];

		if (g->used && g->id == id)
			return g;
	}
	return NULL;
}

/* 分配一个空闲影子项。 */
struct vpp_sdk_bond_shadow *vpp_bond_shadow_alloc(void)
{
	for (int i = 0; i < VPP_SDK_BOND_MAX_GROUPS; i++) {
		struct vpp_sdk_bond_shadow *g = &vpp_sdk_bond_table.groups[i];

		if (!g->used) {
			memset(g, 0, sizeof(*g));
			g->used = true;
			return g;
		}
	}
	return NULL;
}

/* 按 sw_if_index 移除影子项。 */
void vpp_bond_shadow_remove(uint32_t sw_if_index)
{
	for (int i = 0; i < VPP_SDK_BOND_MAX_GROUPS; i++) {
		struct vpp_sdk_bond_shadow *g = &vpp_sdk_bond_table.groups[i];

		if (g->used && g->sw_if_index == sw_if_index) {
			memset(g, 0, sizeof(*g));
			return;
		}
	}
}
