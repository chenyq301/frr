// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL LAG object layer implementation.
 *
 * This file is the platform-independent LAG HSL.  It does not include any
 * CTC/HSAI headers: the SDK boundary is hsl_sdk_ctc.c, which documents and
 * (on a board) calls xnt_tl_linkagg_*.
 */

#include "hsl_lag.h"
#include "hsl_if.h"
#include "hsl_vlan.h"
#ifdef HSL_USE_VPP_SDK
#include "hsai/hsai_agg.h"
#endif

#include <errno.h>

static struct hsl_lag_group lag_groups[HSL_LAG_MAX_GROUPS];
static struct hsl_lag_port_map lag_ports[HSL_LAG_MAX_PORTS];
static uint32_t next_lag_id = 1;
static uint16_t lag_max_members = HSL_LAG_MAX_MEMBERS;
static bool lag_inited;

const char *hsl_lag_mode_str(uint8_t mode)
{
	return mode == HSL_LAG_MODE_LACP ? "LACP" : "STATIC";
}

const char *hsl_lag_hash_str(uint8_t hash)
{
	switch (hash) {
	case HSL_LAG_HASH_DST_MAC:
		return "dst-mac";
	case HSL_LAG_HASH_SRC_MAC:
		return "src-mac";
	case HSL_LAG_HASH_SRC_DST_MAC:
		return "src-dst-mac";
	case HSL_LAG_HASH_SRC_IP:
		return "src-ip";
	case HSL_LAG_HASH_DST_IP:
		return "dst-ip";
	case HSL_LAG_HASH_SRC_DST_IP:
		return "src-dst-ip";
	case HSL_LAG_HASH_IPV6_FLOW_LABEL:
		return "ipv6-flow-label";
	case HSL_LAG_HASH_L3_PROTOCOL:
		return "l3-protocol";
	case HSL_LAG_HASH_L4_SRC_PORT:
		return "l4-src-port";
	case HSL_LAG_HASH_L4_DST_PORT:
		return "l4-dst-port";
	}
	return "unknown";
}

static struct hsl_lag_group *lag_group_slot(uint32_t lag_id)
{
	if (lag_id == 0 || lag_id > HSL_LAG_MAX_GROUPS)
		return NULL;
	return &lag_groups[lag_id - 1];
}

struct hsl_lag_group *hsl_lag_group_lookup(uint32_t lag_id)
{
	struct hsl_lag_group *g = lag_group_slot(lag_id);

	return g && g->used ? g : NULL;
}

/*
 * 聚合口（aggN）在 hsl_if 表的登记 / 注销。
 *
 * 为什么需要：
 *   - hsl_if 表是 ifindex(控制面) <-> gport(转发面) 的唯一映射；
 *     聚合口原来不在表里，导致两处断链：
 *       1) hsl_sdk_ctc_if_addr_add_del / hsl_route 只能靠
 *          hsl_lag_group_find/by_ifindex 兜底；
 *       2) hsl_sdk_pkt_vpp_rx 收到 ARP 上送（meta.gport = BondEthernet
 *          sw_if_index）后 hsl_if_ifindex_by_gport(gport) 查不到 agg，
 *          回退 port_index = gport；zebra 的 zebra_packet_arp_rx_worker
 *          if_lookup_by_index(port_index) 也找不到 agg 接口
 *          （zebra 里 agg1 的 ifindex 是内核 bond 的 ifindex），ARP 被丢弃，
 *          show ip arp 为空。
 *   - hsl_if_map_add(HSL_IF_TYPE_AGG, ...) 会像三层物理口一样注册
 *     packet 端口并下发 ARP(reason 5)=EXCEPTION 规则（VPP BondEthernet
 *     的 arp 弧打开 l2-punt-input），ARP 才能上送 zebra_arp_rx_frame 学习。
 *
 * 幂等：ifindex/gport 没变时 hsl_if_map_add 返回 HSL_OK；ifindex 变化
 * （合成 ifindex -> 内核 bond ifindex）时先注销旧的再登记新的。
 * 失败只记日志，不影响 LAG 状态机（与物理口 hsl_if_map_add 处理一致）。
 */
static void hsl_lag_agg_if_sync(struct hsl_lag_group *g)
{
	struct hsl_if_entry *e;
	int ret;
	bool swp;

	if (!g || !g->used || !g->created || !g->ifindex || !g->gport)
		return;
	/* 聚合口 gport 0 不可能是合法句柄（VPP sw_if_index 从 1 开始）。 */
	e = hsl_if_lookup_ifindex(g->ifindex);
	if (e && e->type == HSL_IF_TYPE_AGG && e->gport == g->gport)
		return;
	if (e && e->type == HSL_IF_TYPE_AGG)
		(void)hsl_if_map_del(g->ifindex);
	/*
	 * 聚合口按创建时继承的 switchport 属性注册：
	 *   switchport_vlan == 0        -> L3（非 switchport）；
	 *   switchport_vlan 在 1..4094  -> L2。
	 * hsl_if_map_add_attr 按属性直接初始化 packet 端口角色，避免先按
	 * 默认 L3 注册再切换的中间状态。
	 */
	swp = (g->switchport_vlan >= HSL_VLAN_MIN &&
	       g->switchport_vlan <= HSL_VLAN_MAX);
	ret = hsl_if_map_add_attr(HSL_IF_TYPE_AGG, g->ifindex, g->gport, 0, 0,
				  g->name, swp);
	if (ret != HSL_OK)
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG %s agg-if map add ifindex=%u gport=%u switchport=%d failed: %s",
			g->name, g->ifindex, g->gport, swp ? 1 : 0,
			hsl_status_str(ret));
}

static void hsl_lag_agg_if_unregister(struct hsl_lag_group *g)
{
	struct hsl_if_entry *e;

	if (!g || !g->ifindex)
		return;
	e = hsl_if_lookup_ifindex(g->ifindex);
	if (!e || e->type != HSL_IF_TYPE_AGG)
		return;
	(void)hsl_if_map_del(g->ifindex);
}

/* 登记聚合口的 zebra 合成 ifindex（zebra 创建 aggN 接口后调用）。 */
int hsl_lag_group_set_ifindex(const char *name, uint32_t ifindex)
{
	struct hsl_lag_group *g = hsl_lag_group_find(name);

	if (!g)
		return HSL_ERR_NOENT;
	/* ifindex 变化（合成 ifindex 变成内核 bond ifindex）：先注销旧映射。 */
	if (g->ifindex && g->ifindex != ifindex)
		hsl_lag_agg_if_unregister(g);
	g->ifindex = ifindex;
	hsl_lag_agg_if_sync(g);
	return HSL_OK;
}

/* 按聚合口 ifindex 查组（hsl_vlan_port_apply 用）。 */
struct hsl_lag_group *hsl_lag_group_by_ifindex(uint32_t ifindex)
{
	if (!ifindex)
		return NULL;
	for (uint32_t i = 0; i < HSL_LAG_MAX_GROUPS; i++)
		if (lag_groups[i].used && lag_groups[i].ifindex == ifindex)
			return &lag_groups[i];
	return NULL;
}

struct hsl_lag_group *hsl_lag_group_find(const char *name)
{
	if (!name)
		return NULL;
	for (uint32_t i = 0; i < HSL_LAG_MAX_GROUPS; i++)
		if (lag_groups[i].used && !strcmp(lag_groups[i].name, name))
			return &lag_groups[i];
	return NULL;
}

static uint32_t lag_alloc_id(void)
{
	for (uint32_t i = 0; i < HSL_LAG_MAX_GROUPS; i++) {
		uint32_t id = next_lag_id++;

		if (next_lag_id > HSL_LAG_MAX_GROUPS)
			next_lag_id = 1;
		if (!hsl_lag_group_lookup(id))
			return id;
	}
	return 0;
}

void hsl_lag_init(void)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	if (lag_inited)
		return;
	memset(lag_groups, 0, sizeof(lag_groups));
	memset(lag_ports, 0, sizeof(lag_ports));
	next_lag_id = 1;
	lag_max_members = HSL_LAG_MAX_MEMBERS;
	lag_inited = true;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG, "LAG init");
	(void)hsl_sdk_ctc_lag_init();
	(void)hsl_sdk_ctc_lag_get_max_members(&lag_max_members);
	if (!lag_max_members || lag_max_members > HSL_LAG_MAX_MEMBERS)
		lag_max_members = HSL_LAG_MAX_MEMBERS;
}

void hsl_lag_fini(void)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	for (uint32_t i = 1; i <= HSL_LAG_MAX_GROUPS; i++)
		if (hsl_lag_group_lookup(i))
			(void)hsl_lag_group_delete(i);
	memset(lag_ports, 0, sizeof(lag_ports));
	lag_inited = false;
}

/* -------------------------------------------------------------------------
 * Port mapping
 * ------------------------------------------------------------------------- */

int hsl_lag_port_map_add(const char *ifname, uint32_t ifindex,
			 uint32_t port_index, uint32_t gport)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_port_map *free_slot = NULL;

	if (!ifname || !ifname[0] || !ifindex)
		return HSL_ERR_INVAL;

	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++) {
		struct hsl_lag_port_map *p = &lag_ports[i];

		if (p->used && p->ifindex == ifindex) {
			snprintf(p->ifname, sizeof(p->ifname), "%s", ifname);
			p->port_index = port_index;
			p->gport = gport;
			return HSL_OK;
		}
		if (!p->used && !free_slot)
			free_slot = p;
	}
	if (!free_slot)
		return HSL_ERR_NOMEM;
	free_slot->used = true;
	snprintf(free_slot->ifname, sizeof(free_slot->ifname), "%s", ifname);
	free_slot->ifindex = ifindex;
	free_slot->port_index = port_index;
	free_slot->gport = gport;
	return HSL_OK;
}

int hsl_lag_port_map_rekey(const char *ifname, uint32_t new_ifindex)
{
	HSL_ENTER(HSL_DBG_LAG, "ifname=%s new_ifindex=%u",
		  ifname ? ifname : "-", new_ifindex);
	struct hsl_lag_port_map *target = NULL;
	uint32_t old_ifindex;

	if (!ifname || !ifname[0] || !new_ifindex)
		return HSL_ERR_INVAL;
	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++) {
		struct hsl_lag_port_map *p = &lag_ports[i];

		if (!p->used)
			continue;
		if (!strcmp(p->ifname, ifname)) {
			target = p;
			continue;
		}
		/* 目标 ifindex 已被其它接口占用：拒绝迁移，避免歧义。 */
		if (p->ifindex == new_ifindex)
			return HSL_ERR_EXIST;
	}
	if (!target)
		return HSL_ERR_NOENT;
	old_ifindex = target->ifindex;
	if (old_ifindex == new_ifindex)
		return HSL_OK;
	target->ifindex = new_ifindex;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG,
		"LAG port map rekey ifname=%s ifindex %u->%u port_index=%u gport=%u",
		target->ifname, old_ifindex, new_ifindex, target->port_index,
		target->gport);
	return HSL_OK;
}

uint32_t hsl_lag_port_index_by_ifindex(uint32_t ifindex)
{
	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++)
		if (lag_ports[i].used && lag_ports[i].ifindex == ifindex)
			return lag_ports[i].port_index;
	return 0;
}

uint32_t hsl_lag_gport_by_ifindex(uint32_t ifindex)
{
	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++)
		if (lag_ports[i].used && lag_ports[i].ifindex == ifindex)
			return lag_ports[i].gport;
	return HSL_LAG_INVALID_GPORT;
}

/* port_index -> gport（VPP 后端把 uint8_t port_index 转成 sw_if_index 用）。 */
uint32_t hsl_lag_gport_by_port_index(uint32_t port_index)
{
	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++)
		if (lag_ports[i].used && lag_ports[i].port_index == port_index)
			return lag_ports[i].gport;
	return HSL_LAG_INVALID_GPORT;
}

/* gport -> port_index（VPP 后端把 bond 成员 sw_if_index 转回 port_index）。 */
uint32_t hsl_lag_port_index_by_gport(uint32_t gport)
{
	for (uint32_t i = 0; i < HSL_LAG_MAX_PORTS; i++)
		if (lag_ports[i].used && lag_ports[i].gport == gport)
			return lag_ports[i].port_index;
	return 0;
}

/* -------------------------------------------------------------------------
 * Member helpers
 * ------------------------------------------------------------------------- */

static struct hsl_lag_member *lag_member_find(struct hsl_lag_group *g,
					      const char *name)
{
	if (!g || !name)
		return NULL;
	for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++)
		if (g->members[i].used &&
		    !strcmp(g->members[i].name, name))
			return &g->members[i];
	return NULL;
}

static int lag_sync_selected(struct hsl_lag_group *g)
{
	uint8_t ports[HSL_LAG_MAX_MEMBERS];
	uint16_t count = 0;

	if (!g || !g->created)
		return HSL_ERR_NOENT;

	for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++) {
		struct hsl_lag_member *m = &g->members[i];

		/*
		 * 只把 selected（由 FRR lacpd 的 LACP 状态机判定可启用）的
		 * 成员写进转发面：板卡与 VPP 一致。VPP 的 bond 用 XOR 模式
		 * 承载，成员集合 = lacpd 选中的成员集合，VPP 不跑自己的 LACP。
		 */
		if (!m->used || !m->selected || !m->port_index)
			continue;
		if (count >= HSL_LAG_MAX_MEMBERS)
			return HSL_ERR_NOMEM;
		ports[count++] = (uint8_t)m->port_index;
	}

#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：port_index 是 uint8_t 参数接口（板卡合成索引），但
	 * lab/VPP 下成员的 port_index 通常 = Linux ifindex（可能 >255，
	 * 如 803/805），(uint8_t) 截断后查不到 gport 导致 replace_ports 0
	 * 成员。这里直接按成员 gport（VPP sw_if_index）下发。
	 */
	{
		uint32_t gports[HSL_LAG_MAX_MEMBERS];
		uint16_t gcount = 0;

		for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++) {
			struct hsl_lag_member *m = &g->members[i];

			if (!m->used || !m->selected || !m->gport)
				continue;
			if (gcount >= HSL_LAG_MAX_MEMBERS)
				return HSL_ERR_NOMEM;
			gports[gcount++] = m->gport;
		}
		if (hsai_agg_group_replace_ports(g->tid, gports, gcount) !=
		    HSAI_STATUS_OK) {
			HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
				"LAG %s selected replace failed (%u)", g->name,
				gcount);
			return HSL_ERR_SDK;
		}
	}
#else
	if (hsl_sdk_ctc_lag_replace_ports(g->tid, ports, count) != 0) {
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG %s selected replace failed", g->name);
		return HSL_ERR_SDK;
	}
#endif

	for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++)
		if (g->members[i].used)
			g->members[i].hardware = g->members[i].selected;
	return HSL_OK;
}

/* -------------------------------------------------------------------------
 * Group lifecycle
 * ------------------------------------------------------------------------- */

/*
 * 聚合口命名规则：只允许 "agg<N>"（N 为 1..4096 的十进制，无前导 0）。
 *
 * 为什么强制：linkagg 端口名由 channel-group 号派生（lacpd 生成
 * agg%u），不允许其它名字，避免接口名与 FRR/HAL/config 不一致
 * （如历史上的 Po1/Port-channel1 等别名）。
 * 返回 true 合法；false 非法。
 */
bool hsl_lag_name_valid(const char *name)
{
	uint32_t v = 0;

	if (!name || strncmp(name, "agg", 3) != 0)
		return false;
	name += 3;
	if (!*name || (*name == '0'))
		return false;
	for (; *name; name++) {
		if (*name < '0' || *name > '9')
			return false;
		v = v * 10 + (uint32_t)(*name - '0');
		if (v > 4096)
			return false;
	}
	return v >= 1 && v <= 4096;
}

int hsl_lag_group_create_attr(const char *name, uint8_t mode, uint8_t hash,
			      uint32_t mtu, uint32_t *lag_id,
			      uint16_t switchport_vlan)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g;
	struct hsl_ctc_lag_group sdk;
	uint32_t id;
	uint32_t gport = 0;
	uint8_t port_index = 0;

	if (!lag_inited)
		return HSL_ERR_INVAL;
	if (!name || !name[0] || strlen(name) >= HSL_LAG_NAME_LEN)
		return HSL_ERR_INVAL;
	/* 聚合口名只允许 agg<N>（见 hsl_lag_name_valid）。 */
	if (!hsl_lag_name_valid(name)) {
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG name '%s' rejected: must be agg<N>", name);
		return HSL_ERR_INVAL;
	}
	if (mode != HSL_LAG_MODE_STATIC && mode != HSL_LAG_MODE_LACP)
		return HSL_ERR_INVAL;
	/* switchport_vlan: 0=L3；1..4094=L2（access VLAN）；其它非法。 */
	if (switchport_vlan != 0 &&
	    (switchport_vlan < HSL_VLAN_MIN ||
	     switchport_vlan > HSL_VLAN_MAX))
		return HSL_ERR_INVAL;

	g = hsl_lag_group_find(name);
	if (g) {
		if (lag_id)
			*lag_id = g->lag_id;
		return HSL_OK;
	}

	id = lag_alloc_id();
	if (!id)
		return HSL_ERR_NOMEM;
	g = &lag_groups[id - 1];
	memset(g, 0, sizeof(*g));
	g->used = true;
	g->lag_id = id;
	g->tid = (uint8_t)id;
	g->mode = mode;
	g->hash = hash;
	g->max_members = lag_max_members;
	g->mtu = mtu;
	g->switchport_vlan = switchport_vlan;
	snprintf(g->name, sizeof(g->name), "%s", name);

	memset(&sdk, 0, sizeof(sdk));
	sdk.tid = g->tid;
	/*
	 * 板卡/CTC 的 linkagg 没有 LACP 模式：硬件组固定 STATIC，只编程选中
	 * 的成员集合（LACP 控制面在 FRR lacpd）。VPP 后端有原生 LACP，需要
	 * 把 HSL 的聚合模式透传下去（hsl_mode）并带上 hash（VPP 创建时定 lb）。
	 */
	sdk.mode = HSL_CTC_LAG_MODE_STATIC;
	sdk.hsl_mode = g->mode;
	sdk.hash = hash;
	sdk.member_num = g->max_members;
	if (hsl_sdk_ctc_lag_group_create(&sdk, &port_index, &gport) != 0) {
		memset(g, 0, sizeof(*g));
		return HSL_ERR_SDK;
	}
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：没有板卡的合成 port_index（恒 0），句柄是 gport
	 * （bond sw_if_index）；因此只校验 gport，且不做 port_index 冲突检测。
	 */
	if (!gport) {
		(void)hsl_sdk_ctc_lag_group_destroy(g->tid);
		memset(g, 0, sizeof(*g));
		return HSL_ERR_SDK;
	}
#else
	if (!port_index || !gport) {
		(void)hsl_sdk_ctc_lag_group_destroy(g->tid);
		memset(g, 0, sizeof(*g));
		return HSL_ERR_SDK;
	}
	for (uint32_t i = 0; i < HSL_LAG_MAX_GROUPS; i++) {
		if (&lag_groups[i] == g || !lag_groups[i].used)
			continue;
		if (lag_groups[i].port_index == port_index) {
			HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
				"LAG %s port_index %u collides with %s (HSAI 0xF0+tid overflow?)",
				g->name, port_index, lag_groups[i].name);
			(void)hsl_sdk_ctc_lag_group_destroy(g->tid);
			memset(g, 0, sizeof(*g));
			return HSL_ERR_EXIST;
		}
	}
#endif
	g->port_index = port_index;
	g->gport = gport;
	g->created = true;

	if (hsl_sdk_ctc_lag_set_global_hash(hash) != 0) {
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG %s global hash set failed", name);
		(void)hsl_sdk_ctc_lag_group_destroy(g->tid);
		memset(g, 0, sizeof(*g));
		return HSL_ERR_SDK;
	}
	if (mtu && hsl_sdk_ctc_lag_set_mtu(g->tid, mtu) != 0) {
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG %s MTU set failed", name);
		(void)hsl_sdk_ctc_lag_group_destroy(g->tid);
		memset(g, 0, sizeof(*g));
		return HSL_ERR_SDK;
	}

	if (lag_id)
		*lag_id = g->lag_id;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG create: name=%s lag_id=%u tid=%u port_index=%u gport=0x%x logic_port=0x%x mode=%s hash=%s mtu=%u switchport=%u",
		g->name, g->lag_id, g->tid, g->port_index, g->gport,
		g->gport, hsl_lag_mode_str(g->mode),
		hsl_lag_hash_str(g->hash), g->mtu, g->switchport_vlan);
	return HSL_OK;
}

int hsl_lag_group_create(const char *name, uint8_t mode, uint8_t hash,
			 uint32_t mtu, uint32_t *lag_id)
{
	return hsl_lag_group_create_attr(name, mode, hash, mtu, lag_id, 0);
}

int hsl_lag_group_delete(uint32_t lag_id)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g)
		return HSL_ERR_NOENT;
	(void)hsl_lag_group_down(lag_id);
	/* 注销聚合口在 hsl_if / hsl_packet 的登记（物理口不受影响）。 */
	hsl_lag_agg_if_unregister(g);
	if (g->created && hsl_sdk_ctc_lag_group_destroy(g->tid) != 0)
		return HSL_ERR_SDK;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG delete: name=%s lag_id=%u tid=%u", g->name, g->lag_id,
		g->tid);
	memset(g, 0, sizeof(*g));
	return HSL_OK;
}

int hsl_lag_set_hash(uint32_t lag_id, uint8_t hash)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g)
		return HSL_ERR_NOENT;
	if (hsl_sdk_ctc_lag_set_group_hash(g->tid, hash) != 0)
		return HSL_ERR_SDK;
	g->hash = hash;
	return HSL_OK;
}

int hsl_lag_set_mtu(uint32_t lag_id, uint32_t mtu)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g || !mtu)
		return HSL_ERR_INVAL;
	if (hsl_sdk_ctc_lag_set_mtu(g->tid, mtu) != 0)
		return HSL_ERR_SDK;
	g->mtu = mtu;
	return HSL_OK;
}

int hsl_lag_set_mac(uint32_t lag_id, const uint8_t mac[6])
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);
	int ret;

	if (!g || !mac)
		return HSL_ERR_INVAL;
	ret = hsl_sdk_ctc_lag_set_mac(g->tid, mac);
	return ret == 0 ? HSL_OK : ret;
}

/* -------------------------------------------------------------------------
 * Members / selected set
 * ------------------------------------------------------------------------- */

int hsl_lag_member_add(uint32_t lag_id, const char *name, uint32_t ifindex,
		       bool selected)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);
	struct hsl_lag_member *m;
	uint32_t port_index;

	if (!g || !name || !name[0] || !ifindex)
		return HSL_ERR_INVAL;
	port_index = hsl_lag_port_index_by_ifindex(ifindex);
	if (!port_index) {
		/*
		 * Lab/reference fallback.  A board must populate the real
		 * ifindex -> HSAI port_index/gport map at bring-up; Linux
		 * ifindex is not the SDK port index.
		 */
		port_index = ifindex & 0xff;
		if (!port_index)
			port_index = 1;
		(void)hsl_lag_port_map_add(name, ifindex, port_index, ifindex);
		HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
			"LAG %s member %s has no port map; using lab fallback port_index=%u",
			g->name, name, port_index);
	}

	m = lag_member_find(g, name);
	if (!m) {
		for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++) {
			if (g->members[i].used)
				continue;
			m = &g->members[i];
			memset(m, 0, sizeof(*m));
			m->used = true;
			snprintf(m->name, sizeof(m->name), "%s", name);
			g->member_count++;
			break;
		}
	}
	if (!m)
		return HSL_ERR_NOMEM;

	{
		struct hsl_lag_member old = *m;
		bool was_new = !old.selected && old.ifindex == 0;

		m->ifindex = ifindex;
		m->port_index = port_index;
		m->gport = hsl_lag_gport_by_ifindex(ifindex);
		if (m->gport == HSL_LAG_INVALID_GPORT)
			m->gport = 0;
		m->selected = selected;
		m->carrier_up = true;
		m->hardware = false;

		/*
		 * 成员添加/删除走 HSAI 成员接口（而非整组 replace_ports）：
		 *   selected 成员 -> hsl_sdk_ctc_lag_member_add(tid, gport)
		 *     -> hsai_agg_group_member_port_add -> vpp_sdk_bond_member_add；
		 *   非 selected 成员只记录 HSL 状态（VPP bond 只含 selected 成员，
		 *   选中变化时在 set_selected 里 add/del）。
		 */
		if (selected) {
			if (!m->gport) {
				*m = old;
				if (was_new) {
					memset(m, 0, sizeof(*m));
					g->member_count--;
				}
				HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
					"LAG %s member %s has no gport", g->name,
					name);
				return HSL_ERR_SDK;
			}
			if (hsl_sdk_ctc_lag_member_add(g->tid, m->gport) != HSL_OK) {
				*m = old;
				if (was_new) {
					memset(m, 0, sizeof(*m));
					g->member_count--;
				}
				HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
					"LAG %s member %s add failed (gport=%u)",
					g->name, name, m->gport);
				return HSL_ERR_SDK;
			}
			m->hardware = true;
		}
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG member add: %s/%s ifindex=%u port_index=%u gport=%u selected=%d hardware=%d lag_id=%u",
		g->name, name, ifindex, port_index, m->gport, selected,
		m->hardware, g->lag_id);
	return HSL_OK;
}

int hsl_lag_member_del(uint32_t lag_id, const char *name)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);
	struct hsl_lag_member *m = lag_member_find(g, name);

	if (!g || !m)
		return HSL_ERR_NOENT;
	/*
	 * 成员删除：若成员已下发到转发面（hardware），调成员删除接口
	 *   hsl_sdk_ctc_lag_member_del(tid, gport)
	 *     -> hsai_agg_group_member_port_del
	 *       -> vpp_sdk_bond_member_remove(bond, member)（按组校验归属）；
	 *   未下发（非 selected）只删 HSL 记录。
	 */
	if (m->hardware && m->gport) {
		if (hsl_sdk_ctc_lag_member_del(g->tid, m->gport) != HSL_OK) {
			HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
				"LAG %s member %s del failed (gport=%u)",
				g->name, name, m->gport);
			return HSL_ERR_SDK;
		}
		m->hardware = false;
	}
	memset(m, 0, sizeof(*m));
	if (g->member_count)
		g->member_count--;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG member del: %s/%s lag_id=%u", g->name, name, lag_id);
	return HSL_OK;
}

int hsl_lag_member_set_selected(uint32_t lag_id, const char *name,
				bool selected)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);
	struct hsl_lag_member *m = lag_member_find(g, name);

	if (!g || !m)
		return HSL_ERR_NOENT;
	if (m->selected == selected && m->hardware == selected)
		return HSL_OK;
	/*
	 * selected 变化 -> 成员 add/del（HSAI 成员接口，而不是整组 replace）：
	 *   selected=true  -> hsl_sdk_ctc_lag_member_add(tid, gport)
	 *   selected=false -> hsl_sdk_ctc_lag_member_del(tid, gport)
	 */
	if (selected) {
		if (!m->gport)
			return HSL_ERR_SDK;
		if (!m->hardware) {
			if (hsl_sdk_ctc_lag_member_add(g->tid, m->gport) !=
			    HSL_OK) {
				HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
					"LAG %s member %s select add failed",
					g->name, name);
				return HSL_ERR_SDK;
			}
			m->hardware = true;
		}
		m->selected = true;
	} else {
		if (m->hardware) {
			if (hsl_sdk_ctc_lag_member_del(g->tid, m->gport) !=
			    HSL_OK) {
				HSL_LOG(HSL_DBG_LAG | HSL_DBG_ERROR,
					"LAG %s member %s select del failed",
					g->name, name);
				return HSL_ERR_SDK;
			}
			m->hardware = false;
		}
		m->selected = false;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG member select: %s/%s selected=%d hardware=%d lag_id=%u",
		g->name, name, selected, m->hardware, lag_id);
	return HSL_OK;
}

int hsl_lag_set_selected(uint32_t lag_id, const char *const *names,
			 size_t count)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g)
		return HSL_ERR_NOENT;
	for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++)
		if (g->members[i].used)
			g->members[i].selected = false;
	for (size_t i = 0; i < count; i++) {
		struct hsl_lag_member *m = lag_member_find(g, names[i]);

		if (m)
			m->selected = true;
	}
	if (lag_sync_selected(g) != 0)
		return HSL_ERR_SDK;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG selected set: %s count=%zu lag_id=%u", g->name, count,
		lag_id);
	return HSL_OK;
}

int hsl_lag_group_up(uint32_t lag_id)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g)
		return HSL_ERR_NOENT;
	if (lag_sync_selected(g) != 0)
		return HSL_ERR_SDK;
	/* 聚合口拉起（VPP BondEthernetN 默认 admin down；L3 聚合口配 IP 后
	 * 接口 up 才会生成 connected 路由）。 */
	(void)hsl_sdk_ctc_lag_group_set_admin(g->tid, true);
	/*
	 * 聚合口拉起后确保 hsl_if(AGG) <-> packet 端口登记存在：
	 * 若 zebra 的 agg ifindex 已登记（hsl_lag_group_set_ifindex），这里
	 * 幂等补一次，保证 BondEthernet 的 ARP 上送规则/收包映射就绪。
	 */
	hsl_lag_agg_if_sync(g);
	g->up = true;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG group up: %s lag_id=%u members=%u", g->name, lag_id,
		g->member_count);
	return HSL_OK;
}

int hsl_lag_group_down(uint32_t lag_id)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);

	if (!g)
		return HSL_ERR_NOENT;
	if (hsl_sdk_ctc_lag_replace_ports(g->tid, NULL, 0) != 0)
		return HSL_ERR_SDK;
	(void)hsl_sdk_ctc_lag_group_set_admin(g->tid, false);
	for (uint16_t i = 0; i < HSL_LAG_MAX_MEMBERS; i++)
		if (g->members[i].used)
			g->members[i].hardware = false;
	g->up = false;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG group down: %s lag_id=%u", g->name, lag_id);
	return HSL_OK;
}

int hsl_lag_reconcile(uint32_t lag_id)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	struct hsl_lag_group *g = hsl_lag_group_lookup(lag_id);
	uint8_t ports[HSL_LAG_MAX_MEMBERS];
	uint16_t count = HSL_LAG_MAX_MEMBERS;

	if (!g)
		return HSL_ERR_NOENT;
	if (hsl_sdk_ctc_lag_get_ports(g->tid, ports, &count) != 0)
		return HSL_ERR_SDK;
	HSL_LOG(HSL_DBG_API | HSL_DBG_LAG | HSL_DBG_STATE,
		"LAG reconcile: %s lag_id=%u hw_members=%u sw_members=%u",
		g->name, lag_id, count, g->member_count);
	return HSL_OK;
}

void hsl_lag_dump(void)
{
	HSL_ENTER(HSL_DBG_LAG, "");
	for (uint32_t i = 0; i < HSL_LAG_MAX_GROUPS; i++) {
		struct hsl_lag_group *g = &lag_groups[i];

		if (!g->used)
			continue;
		HSL_LOG(HSL_DBG_STATE,
			"LAG %s lag_id=%u tid=%u port_index=%u gport=0x%x mode=%s hash=%s mtu=%u up=%d members=%u",
			g->name, g->lag_id, g->tid, g->port_index, g->gport,
			hsl_lag_mode_str(g->mode), hsl_lag_hash_str(g->hash),
			g->mtu, g->up, g->member_count);
		for (uint16_t m = 0; m < HSL_LAG_MAX_MEMBERS; m++) {
			struct hsl_lag_member *mem = &g->members[m];

			if (!mem->used)
				continue;
			HSL_LOG(HSL_DBG_STATE,
				"  member %s ifindex=%u port_index=%u gport=%u selected=%d hw=%d carrier=%d",
				mem->name, mem->ifindex, mem->port_index,
				mem->gport, mem->selected, mem->hardware,
				mem->carrier_up);
		}
	}
}
