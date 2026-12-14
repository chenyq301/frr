/*
 * vpp_sdk_bond.h - bond（linkagg）模块的私有数据结构与纯逻辑声明。
 *
 * 本头文件只在 src/ 内部使用，不对外暴露；公共 API 见 include/vpp_sdk.h。
 * 不包含 <vapi/...>，可被纯逻辑单元测试包含。
 *
 * 设计要点（对应 ~/opencode/vpp-sdk/linkagg/01、02）：
 *   1. 句柄是 bond 的 sw_if_index（不是 tid/port_index/gport）；
 *   2. 影子表只缓存"已创建的 bond 的 id/name/mode/lb -> sw_if_index"，
 *      以及每个 bond 的成员 sw_if_index 集合；
 *   3. 幂等由公共层做：create 同 id 幂等、delete 不存在视为成功、
 *      member_add 已在组内视为成功、member_del 不在组内视为成功。
 */
#ifndef VPP_SDK_BOND_H
#define VPP_SDK_BOND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vpp_sdk.h"

/* 影子表容量：bond 上限 64（与 HSL_LAG_MAX_GROUPS 对齐）。 */
#define VPP_SDK_BOND_MAX_GROUPS 64

/*
 * bond 影子表项。
 *
 * 用途：
 *   - 记录本 SDK 创建的 bond（id -> sw_if_index），供 create 幂等与
 *     replace_members 的 diff 使用；
 *   - 成员集合（member_sw_if_index[]）用于计算 to_add/to_del。
 */
struct vpp_sdk_bond_shadow {
	bool used;
	uint32_t id;			/* bond id（创建时指定或 VPP 分配） */
	uint32_t sw_if_index;		/* bond 的 sw_if_index */
	char name[VPP_SDK_BOND_NAME_LEN];	/* BondEthernetN */
	uint8_t mode;
	uint8_t lb;
	uint16_t nmembers;
	uint32_t members[VPP_SDK_BOND_MAX_MEMBERS];
};

/* 全局影子表（进程级；VPP 重连后由 vpp_sdk_bond_dump 重建）。 */
struct vpp_sdk_bond_table {
	struct vpp_sdk_bond_shadow groups[VPP_SDK_BOND_MAX_GROUPS];
};

extern struct vpp_sdk_bond_table vpp_sdk_bond_table;

/* ---- 纯逻辑（vpp_sdk_bond_util.c，可单测） ---- */

/*
 * 校验 mode/lb 是否合法。
 * mode 必须是 enum vpp_sdk_bond_mode 的 1..5；lb 必须是 0..2。
 * 注意：lb 仅 XOR(3)/LACP(5) 有效，其他模式忽略（VPP 内部强制）。
 * @return 0 合法；-EINVAL 非法。
 */
int vpp_bond_validate_mode_lb(uint8_t mode, uint8_t lb);

/*
 * 计算成员集合的差集（用于 replace_members 的 diff）。
 *
 * @param cur       当前成员集合（通常来自 bond_member_dump）；
 * @param ncur      当前成员数；
 * @param want      目标成员集合；
 * @param nwant     目标成员数；
 * @param to_add    输出：需要 add 的成员（want - cur）；
 * @param nadd_in   输入：to_add 容量；输出：实际数量；
 * @param to_del    输出：需要 del 的成员（cur - want）；
 * @param ndel_in   输入：to_del 容量；输出：实际数量。
 * @return 0 成功；-EINVAL 参数非法；-ENOSPC 输出缓冲区不足。
 *
 * 注意：
 *   - cur/want 中的 sw_if_index 0 会被忽略（防御）；
 *   - to_add/to_del 顺序保持输入顺序，便于日志分析。
 */
int vpp_bond_diff_members(const uint32_t *cur, uint32_t ncur,
			  const uint32_t *want, uint32_t nwant,
			  uint32_t *to_add, uint32_t *nadd_in,
			  uint32_t *to_del, uint32_t *ndel_in);

/* 影子表操作（无锁，调用方持 vpp_sdk_lock）。 */
void vpp_bond_shadow_reset(void);
struct vpp_sdk_bond_shadow *vpp_bond_shadow_find_idx(uint32_t sw_if_index);
struct vpp_sdk_bond_shadow *vpp_bond_shadow_find_id(uint32_t id);
struct vpp_sdk_bond_shadow *vpp_bond_shadow_alloc(void);
void vpp_bond_shadow_remove(uint32_t sw_if_index);

#endif /* VPP_SDK_BOND_H */
