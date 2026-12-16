// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport / VLAN support.
 */

#ifndef _ZEBRA_SWITCH_H
#define _ZEBRA_SWITCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>
#include <netinet/in.h>

#include "bitfield.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_SWITCH_VLAN_MIN 1
#define ZEBRA_SWITCH_VLAN_MAX 4094
#define ZEBRA_SWITCH_VLAN_MAP_BYTES ((ZEBRA_SWITCH_VLAN_MAX + 8) / 8)

struct interface;
struct ethaddr;
struct json_object;
struct vty;
struct zebra_if;
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_modify_args;

enum zebra_switchport_mode {
	ZEBRA_SWITCHPORT_MODE_ACCESS = 0,
	ZEBRA_SWITCHPORT_MODE_TRUNK = 1,
};

struct zebra_switchport {
	bool enabled;
	enum zebra_switchport_mode mode;
	uint16_t access_vlan; /* default VLAN 1 */
	uint16_t native_vlan; /* 0 means unset, CLI name is pvlan */
	bitfield_t trunk_allow;
};

enum zebra_switch_hal_port_op {
	ZEBRA_SWITCH_HAL_PORT_ENABLE,
	ZEBRA_SWITCH_HAL_PORT_DISABLE,
	ZEBRA_SWITCH_HAL_PORT_MODE,
	ZEBRA_SWITCH_HAL_ACCESS_VLAN,
	ZEBRA_SWITCH_HAL_TRUNK_ALLOW_ADD,
	ZEBRA_SWITCH_HAL_TRUNK_ALLOW_DEL,
	ZEBRA_SWITCH_HAL_TRUNK_NATIVE_VLAN,
	ZEBRA_SWITCH_HAL_TRUNK_CLEAR,
};

enum zebra_switch_hal_vlan_op {
	ZEBRA_SWITCH_HAL_VLAN_CREATE,
	ZEBRA_SWITCH_HAL_VLAN_DELETE,
};

enum zebra_switch_hal_svi_op {
	ZEBRA_SWITCH_HAL_SVI_CREATE,
	ZEBRA_SWITCH_HAL_SVI_DELETE,
	ZEBRA_SWITCH_HAL_SVI_MEMBERS_UPDATE,
};

enum zebra_switch_hal_stp_op {
	ZEBRA_SWITCH_HAL_STP_PORT_VLAN_STATE,
	ZEBRA_SWITCH_HAL_STP_FDB_FLUSH,
	ZEBRA_SWITCH_HAL_STP_AGEING_TIME,
	ZEBRA_SWITCH_HAL_STP_BRIDGE_STATE,
};

struct zebra_switch_stp_state {
	char bridge[IFNAMSIZ];
	char port[IFNAMSIZ];
	uint32_t ifindex;
	uint16_t vlan;
	uint16_t mstid;
	uint8_t role;
	uint8_t state;
	bool edge;
	bool p2p;
	bool topology_change;
};

enum zebra_switch_hal_dot1x_op {
	ZEBRA_SWITCH_HAL_DOT1X_PORT_UNAUTH,
	ZEBRA_SWITCH_HAL_DOT1X_PORT_AUTH,
	ZEBRA_SWITCH_HAL_DOT1X_PORT_VLAN,
	ZEBRA_SWITCH_HAL_DOT1X_FDB_ADD,
	ZEBRA_SWITCH_HAL_DOT1X_FDB_DEL,
	ZEBRA_SWITCH_HAL_DOT1X_ACL,
};

struct zebra_switch_dot1x_state {
	char port[IFNAMSIZ];
	uint32_t ifindex;
	uint8_t mode;
	bool authorized;
	uint16_t session_count;
	uint16_t vlan;
	struct ethaddr mac;
	char acl[64];
	uint8_t acl_dir;
};

enum zebra_switch_hal_lacp_op {
	ZEBRA_SWITCH_HAL_LACP_GROUP_CREATE,
	ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE,
	ZEBRA_SWITCH_HAL_LACP_GROUP_UP,
	ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN,
	ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD,
	ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL,
	ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE,
};

/* switchport state */
void zebra_switchport_init(struct zebra_switchport *cfg);
void zebra_switchport_fini(struct zebra_switchport *cfg);
const char *zebra_switchport_mode_str(enum zebra_switchport_mode mode);
bool zebra_switchport_vlan_contains(const struct zebra_switchport *cfg,
				    uint16_t vlan_id);
void zebra_switchport_vlans_string(const struct zebra_switchport *cfg,
				   char *buf, size_t len);

int zebra_switchport_enable(struct interface *ifp, bool enable);
int zebra_switchport_set_mode(struct interface *ifp,
			      enum zebra_switchport_mode mode);
int zebra_switchport_set_access_vlan(struct interface *ifp, uint16_t vlan_id);
int zebra_switchport_set_trunk_allow(struct interface *ifp, uint16_t vlan_id,
				     bool add);
int zebra_switchport_set_trunk_native_vlan(struct interface *ifp,
					   uint16_t vlan_id, bool set);
int zebra_switchport_clear_trunk(struct interface *ifp);
/* agg 端口就绪后重放其 switchport 配置（zebra_lacp.c 调用）。 */
void zebra_switchport_replay(struct interface *ifp);
/*
 * 接口类型辅助判断（switchport/CLI/NB 校验与 lacp 成员一致性复用）：
 *   - is_lag_member : 是否为 LAG 成员口（禁止 switchport/VLAN 与 IP 配置）；
 *   - is_agg        : 是否为 AGG 聚合口 agg<N>（禁止自身 switchport/no
 *                     switchport 开关，允许 VLAN 子命令与 IP 配置）。
 */
bool zebra_switchport_if_is_lag_member(const struct interface *ifp);
bool zebra_switchport_if_is_agg(const struct interface *ifp);
/*
 * 成员口 IP 配置运行期兜底检查：成员口返回 -EPERM 并填写 errmsg
 * （提示 IP 地址应配置在所属 AGG 端口上）；非成员口返回 0。
 */
int zebra_switchport_reject_member_ip(const struct interface *ifp,
				      char *errmsg, size_t errmsg_len);

/* switch VLAN database and SVI helpers */
void zebra_switch_vlan_init(void);
void zebra_switch_vlan_fini(void);
bool zebra_switch_vlan_exists(uint16_t vlan_id);
int zebra_switch_vlan_add(uint16_t vlan_id);
int zebra_switch_vlan_del(uint16_t vlan_id);
void zebra_switch_vlan_members_string(uint16_t vlan_id, char *buf, size_t len);
void zebra_switch_vlan_members_update(uint16_t vlan_id);
void zebra_switch_vlan_members_update_all(void);
void zebra_switch_vlan_members_update_vlans(const uint8_t *changed);

bool zebra_switch_svi_parse(const char *ifname, uint16_t *vlan_id);
bool zebra_switch_svi_name(uint16_t vlan_id, char *buf, size_t len);
/*
 * 校验 VLAN 在数据面（VPP/CTC）的归属。
 *
 * 用于 NB validate 阶段：外部 BD（bd_tag 不匹配）直接拒绝配置，
 * 避免 APPLY 阶段失败但配置仍被提交。
 *
 * 返回 0 或 NB_ERR_VALIDATION/NB_ERR_RESOURCE。
 */
int zebra_switch_vlan_validate_owner(uint16_t vlan_id, char *errmsg,
				     size_t errmsg_len);
bool zebra_switch_svi_exists(uint16_t vlan_id);
struct interface *zebra_switch_interface_lookup(const char *ifname);

/* interface integration */
void zebra_switch_if_init(struct interface *ifp, struct zebra_if *zif);
void zebra_switch_if_fini(struct interface *ifp, struct zebra_if *zif);

/* HAL adaptation */
int zebra_switch_hal_port_apply(const struct interface *ifp,
				const struct zebra_switchport *cfg,
				enum zebra_switch_hal_port_op op,
				uint16_t vlan_id);
int zebra_switch_hal_vlan_apply(enum zebra_switch_hal_vlan_op op,
				uint16_t vlan_id);
void zebra_switch_hal_svi_apply(enum zebra_switch_hal_svi_op op,
				const struct interface *ifp, uint16_t vlan_id,
				const char *members);

/* STP/RSTP/MSTP dataplane programming. */
int zebra_switch_hal_stp_apply(enum zebra_switch_hal_stp_op op,
			       const struct zebra_switch_stp_state *st);

/* 802.1X dataplane programming. */
int zebra_switch_hal_dot1x_apply(
	enum zebra_switch_hal_dot1x_op op,
	const struct zebra_switch_dot1x_state *st);

/* L2 FDB dataplane programming. */
uint32_t zebra_switch_hal_bridge_ifindex(void);
int zebra_switch_hal_fdb_ageing_time(uint32_t seconds);
int zebra_switch_hal_fdb_flush(uint32_t ifindex, uint16_t vlan,
			       bool dynamic_only);
int zebra_switch_hal_fdb_delete(uint32_t ifindex, uint16_t vlan,
				const struct ethaddr *mac);

/* IGMP snooping dataplane programming. */
int zebra_switch_hal_mcast_set_global(bool enabled, bool querier,
				      uint8_t igmp_version,
				      uint16_t max_member);
int zebra_switch_hal_mcast_set_mrouter(uint32_t port_ifindex, bool enable);
int zebra_switch_hal_mcast_mdb_add(uint32_t br_ifindex,
				   uint32_t port_ifindex, uint16_t vid,
				   struct in_addr group,
				   const struct in_addr *source,
				   bool permanent);
int zebra_switch_hal_mcast_mdb_del(uint32_t br_ifindex,
				   uint32_t port_ifindex, uint16_t vid,
				   struct in_addr group,
				   const struct in_addr *source);

/* Unified LAG dataplane programming (static + LACP selected set). */
int zebra_switch_hal_lag_apply(enum zebra_switch_hal_lacp_op op,
			      uint8_t mode, const char *group,
			      const char *member, uint32_t ifindex,
			      bool enabled, uint8_t actor_state,
			      uint8_t partner_state,
			      const uint8_t local_sysid[6],
			      const uint8_t remote_sysid[6]);

/*
 * 带 AGG 初始 switchport 属性创建聚合组（LACP 建组/补建路径专用）。
 *
 * switchport_vlan:
 *   - 0         : 三层聚合口（L3）；
 *   - 1..4094   : 二层聚合口（L2），值为从首个成员口继承的 access VLAN。
 * 该属性由 zebra 根据首个成员口的 zif->switchport 计算并透传到 HSL，
 * HSL 在建组/注册聚合口时直接按属性设置 packet 端口角色，不再先按 L3
 * 创建再切换。
 */
int zebra_switch_hal_lag_group_create(uint8_t mode, const char *group,
				      uint16_t switchport_vlan);

/* Backward-compatible wrapper; new code should use zebra_switch_hal_lag_apply. */
/* LACP dataplane programming. */
int zebra_switch_hal_lacp_apply(enum zebra_switch_hal_lacp_op op,
				const char *group, const char *member,
				uint32_t ifindex, bool enabled,
				uint8_t actor_state, uint8_t partner_state,
				const uint8_t local_sysid[6],
				const uint8_t remote_sysid[6]);

/* show helpers */
void zebra_switch_if_brief_vty(const struct interface *ifp, char *mode,
			       size_t mode_len, char *detail,
			       size_t detail_len);
void zebra_switch_if_brief_json(struct json_object *json_if,
				const struct interface *ifp);
void zebra_switch_show_init(void);

/* northbound callbacks */
int lib_interface_zebra_switchport_create(struct nb_cb_create_args *args);
int lib_interface_zebra_switchport_destroy(struct nb_cb_destroy_args *args);
int lib_interface_zebra_switchport_mode_modify(struct nb_cb_modify_args *args);
int lib_interface_zebra_switchport_mode_destroy(struct nb_cb_destroy_args *args);
int lib_interface_zebra_switchport_access_vlan_modify(
	struct nb_cb_modify_args *args);
int lib_interface_zebra_switchport_access_vlan_destroy(
	struct nb_cb_destroy_args *args);
int lib_interface_zebra_switchport_trunk_create(struct nb_cb_create_args *args);
int lib_interface_zebra_switchport_trunk_destroy(
	struct nb_cb_destroy_args *args);
int lib_interface_zebra_switchport_trunk_native_vlan_modify(
	struct nb_cb_modify_args *args);
int lib_interface_zebra_switchport_trunk_native_vlan_destroy(
	struct nb_cb_destroy_args *args);
int lib_interface_zebra_switchport_trunk_allow_vlan_create(
	struct nb_cb_create_args *args);
int lib_interface_zebra_switchport_trunk_allow_vlan_destroy(
	struct nb_cb_destroy_args *args);

int zebra_switch_vlan_create(struct nb_cb_create_args *args);
int zebra_switch_vlan_destroy(struct nb_cb_destroy_args *args);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_H */
