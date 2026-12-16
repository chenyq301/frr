// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL LAG object layer.
 *
 * This module owns the platform-independent LAG/Port-channel object model:
 *   - PoN name <-> HSL lag_id <-> SDK tid mapping
 *   - member ifindex/ifname <-> SDK port_index/gport mapping
 *   - selected member set (LACP) and group up/down semantics
 *   - hash / MTU / MAC capability forwarding
 *
 * The SDK boundary is in hsl_sdk_ctc.c.  That file calls the HSAI
 * xnt_tl_linkagg_* API on a real board; the direct CTC SDK calls are kept as
 * commented reference code with their meaning documented.
 */

#ifndef HSL_LAG_H
#define HSL_LAG_H

#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_LAG_MAX_GROUPS 64
#define HSL_LAG_MAX_MEMBERS 16
#define HSL_LAG_MAX_PORTS 256
#define HSL_LAG_NAME_LEN 16
/* HSAI invalid gport sentinel; logic_port 0 is a valid physical port. */
#define HSL_LAG_INVALID_GPORT 0xFFFFFFFFu

enum hsl_lag_mode {
	HSL_LAG_MODE_STATIC = 0,
	HSL_LAG_MODE_LACP = 1,
};

/* Keep in sync with xnt_tl_agg_load_balance_t. */
enum hsl_lag_hash {
	HSL_LAG_HASH_DST_MAC = 0,
	HSL_LAG_HASH_SRC_MAC,
	HSL_LAG_HASH_SRC_DST_MAC,
	HSL_LAG_HASH_SRC_IP,
	HSL_LAG_HASH_DST_IP,
	HSL_LAG_HASH_SRC_DST_IP,
	HSL_LAG_HASH_IPV6_FLOW_LABEL,
	HSL_LAG_HASH_L3_PROTOCOL,
	HSL_LAG_HASH_L4_SRC_PORT,
	HSL_LAG_HASH_L4_DST_PORT,
};

struct hsl_lag_member {
	bool used;
	char name[HSL_LAG_NAME_LEN];
	uint32_t ifindex;
	uint32_t port_index; /* HSAI/SDK port index, not Linux ifindex */
	uint32_t gport;      /* SDK global port */
	bool selected;       /* LACP selected (collecting && distributing) */
	bool hardware;       /* currently present in the SDK member set */
	bool carrier_up;
};

struct hsl_lag_group {
	bool used;
	char name[HSL_LAG_NAME_LEN]; /* PoN */
	uint32_t lag_id;             /* HSL id, 1..HSL_LAG_MAX_GROUPS */
	uint8_t tid;                 /* SDK linkagg tid */
	uint8_t port_index;          /* HSAI LAG port index */
	uint32_t gport;              /* HSAI LAG gport (logic_port) */
	/*
	 * 聚合口（aggN）在 zebra 侧的接口索引。
	 * FRR 的 agg 端口是 zebra 创建的伪接口（无 Linux ifindex），zebra 给它
	 * 分配一个合成 ifindex 并登记在这里，供 hsl_vlan_port_apply 识别
	 * （aggregate 口的 switchport 需要按 gport 下发）。
	 */
	uint32_t ifindex;
	uint8_t mode;                /* hsl_lag_mode */
	uint8_t hash;                /* hsl_lag_hash */
	uint16_t max_members;
	uint32_t mtu;
	/*
	 * AGG 端口初始 switchport 属性（由 Zebra 按首个成员口类型继承并在
	 * 建组时传入）：
	 *   0        = 三层聚合口（L3）；
	 *   1..4094  = 二层聚合口（L2），值为 access VLAN。
	 * 该属性只保存在 HSL 运行时，不写 YANG；ifindex rekey 时保持不变，
	 * 聚合口注册 hsl_if 时按它直接设置 packet 端口角色（避免先 L3 再
	 * 切换）。后续 zebra 在 AGG 上修改 VLAN 配置时由 hsl_vlan_port_apply
	 * 覆盖数据面 VLAN 成员关系与角色。
	 */
	uint16_t switchport_vlan;
	bool created;
	bool up;
	uint16_t member_count;
	struct hsl_lag_member members[HSL_LAG_MAX_MEMBERS];
};

struct hsl_lag_port_map {
	bool used;
	char ifname[HSL_LAG_NAME_LEN];
	uint32_t ifindex;
	uint32_t port_index;
	uint32_t gport;
};

/*
 * 聚合口命名校验：只允许 agg<N>（N=1..4096，无前导 0）。
 * 名字由 lacpd 按 channel-group 号生成（agg%u），不允许别名。
 */
bool hsl_lag_name_valid(const char *name);

void hsl_lag_init(void);
void hsl_lag_fini(void);

/* Port mapping: board bring-up populates this from NOS/SDK port metadata. */
int hsl_lag_port_map_add(const char *ifname, uint32_t ifindex,
			 uint32_t port_index, uint32_t gport);
/*
 * 按接口名更新 LAG 端口映射中的 ifindex（保留 port_index/gport）。
 * 目标 ifindex 已被其它接口名占用时返回 HSL_ERR_EXIST。
 */
int hsl_lag_port_map_rekey(const char *ifname, uint32_t new_ifindex);
uint32_t hsl_lag_port_index_by_ifindex(uint32_t ifindex);
uint32_t hsl_lag_gport_by_ifindex(uint32_t ifindex);
/*
 * HSAI 边界使用 uint8_t port_index（板卡合成索引），VPP 后端需要 gport
 * （= sw_if_index）；这两个函数做双向转换。找不到返回 0 / INVALID。
 */
uint32_t hsl_lag_gport_by_port_index(uint32_t port_index);
uint32_t hsl_lag_port_index_by_gport(uint32_t gport);

/* Group lifecycle. */
/*
 * 创建 LAG 组（兼容接口，等同于 switchport_vlan=0 的 L3 聚合口）。
 */
int hsl_lag_group_create(const char *name, uint8_t mode, uint8_t hash,
			 uint32_t mtu, uint32_t *lag_id);
/*
 * 带 AGG 初始 switchport 属性创建 LAG 组：
 *   switchport_vlan == 0          -> 三层聚合口（L3）；
 *   switchport_vlan 在 1..4094 内 -> 二层聚合口（L2），值为 access VLAN；
 * 其它值返回 HSL_ERR_INVAL。
 * 属性保存在 hsl_lag_group.switchport_vlan，后续聚合口注册 hsl_if 时
 * 直接按该属性初始化 packet 端口角色（不再先按 L3 再切换）。
 */
int hsl_lag_group_create_attr(const char *name, uint8_t mode, uint8_t hash,
			      uint32_t mtu, uint32_t *lag_id,
			      uint16_t switchport_vlan);
int hsl_lag_group_delete(uint32_t lag_id);
struct hsl_lag_group *hsl_lag_group_find(const char *name);
struct hsl_lag_group *hsl_lag_group_lookup(uint32_t lag_id);

/* 聚合口接口索引（zebra 合成 ifindex）登记 / 反查。 */
int hsl_lag_group_set_ifindex(const char *name, uint32_t ifindex);
struct hsl_lag_group *hsl_lag_group_by_ifindex(uint32_t ifindex);

/* Group properties. */
int hsl_lag_set_hash(uint32_t lag_id, uint8_t hash);
int hsl_lag_set_mtu(uint32_t lag_id, uint32_t mtu);
int hsl_lag_set_mac(uint32_t lag_id, const uint8_t mac[6]);
int hsl_lag_group_up(uint32_t lag_id);
int hsl_lag_group_down(uint32_t lag_id);

/* Member / selected-set programming. */
int hsl_lag_member_add(uint32_t lag_id, const char *name, uint32_t ifindex,
		       bool selected);
int hsl_lag_member_del(uint32_t lag_id, const char *name);
int hsl_lag_member_set_selected(uint32_t lag_id, const char *name,
				bool selected);
int hsl_lag_set_selected(uint32_t lag_id, const char *const *names,
			 size_t count);

/* Reconcile/dump. */
int hsl_lag_reconcile(uint32_t lag_id);
void hsl_lag_dump(void);

const char *hsl_lag_mode_str(uint8_t mode);
const char *hsl_lag_hash_str(uint8_t hash);

#endif /* HSL_LAG_H */
