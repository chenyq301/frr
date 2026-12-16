// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra LACP aggregation state.
 *
 * lacpd owns the protocol and sends us the negotiated state through ZAPI.
 * Zebra keeps the aggregation/member bookkeeping and programs the forwarding
 * plane through the switch HAL.
 */

#ifndef _ZEBRA_LACP_H
#define _ZEBRA_LACP_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct vty;
struct zserv;
struct zmsghdr;
struct zebra_vrf;
struct interface;

#define ZEBRA_LACP_MAX_MEMBERS 64

struct zebra_lacp_member {
	struct zebra_lacp_member *next;
	char name[IFNAMSIZ];
	uint32_t ifindex;
	bool enabled;
	bool enslaved;
	bool seen;
	uint8_t status;
	uint8_t actor_state;
	uint8_t partner_state;
	uint16_t local_key;
	uint16_t remote_key;
	uint8_t local_sysid[6];
	uint8_t remote_sysid[6];
};

struct zebra_lacp_group {
	struct zebra_lacp_group *next;
	char name[IFNAMSIZ];
	uint8_t mode; /* 0=static, 1=LACP active, 2=LACP passive */
	bool created;
	bool up;
	/* 内核 bond（aggN <-> Linux bond）是否已创建成功。 */
	bool kernel_bond;
	/*
	 * AGG 的 L2/L3 类型/profile 是否已经由首个成员口确定。
	 *
	 * 只要第一个成员口加入（即使它是三层口）就置 true，后续成员只做
	 * 一致性校验，不再重新继承/覆盖 AGG 类型；不能用“profile 是否
	 * 为空”推断是否首次初始化（首个成员为 L3 时 profile 看起来为空，
	 * 但 AGG 类型已确定为 L3）。
	 */
	bool profile_inited;
	/* 首个成员口决定并传给 HSL 的 AGG 初始 switchport 属性。 */
	bool inherited_l2;	/* true=L2 聚合口，false=L3 聚合口 */
	uint16_t inherited_vlan; /* L2 时的 access VLAN（继承快照） */
	/* 首个成员口名（保证首个成员离开后仍可追溯/重选首成员）。 */
	char first_member[IFNAMSIZ];
	struct zebra_lacp_member *members;
};

struct zebra_lacp_member_msg {
	char name[IFNAMSIZ];
	uint32_t ifindex;
	bool enabled;
	uint8_t status;
	uint8_t actor_state;
	uint8_t partner_state;
	uint16_t local_key;
	uint16_t remote_key;
	uint8_t local_sysid[6];
	uint8_t remote_sysid[6];
};

/* 成员口的 channel-group 配置（zebra 侧配置库）。 */
struct zebra_lag_cfg {
	struct zebra_lag_cfg *next;
	char member[IFNAMSIZ];	/* 成员口名（如 to-h1） */
	uint16_t group_id;	/* channel-group 号 1..4096 */
	uint8_t mode;		/* 0=on(static), 1=active, 2=passive */
};

struct zebra_lacp_msg {
	char group[IFNAMSIZ];
	uint8_t op;
	uint8_t mode; /* 0=static, 1=LACP active, 2=LACP passive */
	uint16_t member_count;
	struct zebra_lacp_member_msg members[ZEBRA_LACP_MAX_MEMBERS];
};

void zebra_lacp_init(void);
/* 内核 bond（aggN）dplane 结果回调（interface.c zebra_if_dplane_result 调用）。 */
struct zebra_dplane_ctx;
void zebra_lag_dplane_result(struct zebra_dplane_ctx *ctx);
/*
 * channel-group 配置（zebra 拥有 agg 端口与配置；lacpd 只维护 LACP 状态）：
 *   set   : 创建/复用 agg<N> 端口，建 HSL LAG 组、加成员，并通知 lacpd；
 *   unset : 成员移出组，组空了删 agg<N> 端口；通知 lacpd。
 * mode: 0=on(static), 1=active, 2=passive。
 * 返回 0 成功；负值为 HSL/参数错误。
 */
int zebra_lacp_channel_group_set(struct interface *ifp, uint16_t group_id,
				 uint8_t mode);
int zebra_lacp_channel_group_unset(struct interface *ifp);
/* 成员是否配置了 channel-group（配置写用）。 */
const struct zebra_lag_cfg *zebra_lacp_cfg_first(void);
const struct zebra_lag_cfg *zebra_lacp_cfg_next(const struct zebra_lag_cfg *c);
uint16_t zebra_lag_cfg_group_id(const struct zebra_lag_cfg *c);
uint8_t zebra_lag_cfg_mode(const struct zebra_lag_cfg *c);
const char *zebra_lag_cfg_member(const struct zebra_lag_cfg *c);
/* 根据 channel-group 号生成聚合口名：agg<N>（不允许其它名字）。 */
const char *zebra_lag_group_name(uint16_t group_id, char *buf, size_t len);

/* northbound callbacks（/frr-interface:lib/interface/frr-zebra:zebra/lag） */
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_modify_args;
int lib_interface_zebra_lag_create(struct nb_cb_create_args *args);
int lib_interface_zebra_lag_destroy(struct nb_cb_destroy_args *args);
int lib_interface_zebra_lag_group_id_modify(struct nb_cb_modify_args *args);
int lib_interface_zebra_lag_group_id_destroy(
	struct nb_cb_destroy_args *args);
int lib_interface_zebra_lag_mode_modify(struct nb_cb_modify_args *args);
int lib_interface_zebra_lag_mode_destroy(struct nb_cb_destroy_args *args);
/* CLI 配置输出（走 NB cli_show） */
void zebra_lag_cli_show(struct vty *vty, const struct lyd_node *dnode,
			bool hidden);
void zebra_lacp_fini(void);
int zebra_lacp_decode(struct stream *s, struct zebra_lacp_msg *msg);
void zebra_lacp_apply(const struct zebra_lacp_msg *msg);
void zread_lacp_update(struct zserv *client, struct zmsghdr *hdr,
		       struct stream *msg, struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_LACP_H */
