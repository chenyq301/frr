// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL interface / SVI object implementation.
 */

#include "hsl_if.h"
#include "hsl_packet.h"
#include "hsai/hsai_if.h"

#include <errno.h>

static struct hsl_if_entry if_entries[HSL_IF_MAX_ENTRIES];
static bool if_inited;

static struct hsl_if_entry *if_alloc(void)
{
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++) {
		if (!if_entries[i].used) {
			memset(&if_entries[i], 0, sizeof(if_entries[i]));
			if_entries[i].used = true;
			return &if_entries[i];
		}
	}
	return NULL;
}

static void if_free(struct hsl_if_entry *e)
{
	if (!e)
		return;
	memset(e, 0, sizeof(*e));
}

static struct hsl_if_entry *if_find_ifindex(uint32_t ifindex)
{
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++)
		if (if_entries[i].used && if_entries[i].ifindex == ifindex)
			return &if_entries[i];
	return NULL;
}

static struct hsl_if_entry *if_find_gport(uint32_t gport)
{
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++)
		if (if_entries[i].used && if_entries[i].gport == gport)
			return &if_entries[i];
	return NULL;
}

static struct hsl_if_entry *if_find_vlan(uint16_t vlan)
{
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++)
		if (if_entries[i].used && if_entries[i].type == HSL_IF_TYPE_SVI &&
		    if_entries[i].vlan == vlan)
			return &if_entries[i];
	return NULL;
}

void hsl_if_init(void)
{
	HSL_ENTER(HSL_DBG_IF, "");
	if (if_inited)
		return;
	memset(if_entries, 0, sizeof(if_entries));
	if_inited = true;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF, "IF init");
	(void)hsl_sdk_ctc_init();
	(void)hsl_sdk_ctc_if_init();
}

void hsl_if_fini(void)
{
	HSL_ENTER(HSL_DBG_IF, "");
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++)
		if (if_entries[i].used && if_entries[i].type == HSL_IF_TYPE_SVI)
			(void)hsl_if_svi_delete(if_entries[i].vlan);
	memset(if_entries, 0, sizeof(if_entries));
	if_inited = false;
}

int hsl_if_map_add_attr(uint8_t type, uint32_t ifindex, uint32_t gport,
			uint16_t vlan, uint16_t l3if_id, const char *name,
			bool switchport)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e;

	if (!if_inited)
		return HSL_ERR_NOTSUP;
	/* gport 0 is a valid logic_port in xnt_app/port-mapping.json
	 * (HSAI's invalid gport sentinel is 0xFFFFFFFF, not 0).
	 */
	if (!ifindex)
		return HSL_ERR_INVAL;
	if (type != HSL_IF_TYPE_PORT && type != HSL_IF_TYPE_SVI &&
	    type != HSL_IF_TYPE_AGG)
		return HSL_ERR_INVAL;

	e = if_find_ifindex(ifindex);
	if (e) {
		if (e->gport != gport || e->vlan != vlan || e->type != type)
			return HSL_ERR_EXIST;
		return HSL_OK;
	}
	e = if_find_gport(gport);
	if (e)
		return HSL_ERR_EXIST;

	e = if_alloc();
	if (!e)
		return HSL_ERR_NOMEM;
	e->type = type;
	e->vlan = vlan;
	e->ifindex = ifindex;
	e->port_index = ifindex; /* lab default; board may override */
	e->gport = gport;
	e->l3if_id = l3if_id;
	if (name)
		snprintf(e->name, sizeof(e->name), "%s", name);

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"IF map add type=%s ifindex=%u gport=%u vlan=%u l3if=%u name=%s",
		hsl_if_type_str(type), ifindex, gport, vlan, l3if_id,
		e->name[0] ? e->name : "-");

	/*
	 * HSL 端口注册到 packet 对象层（per-port reason 规则、per-port class
	 * 规则都挂在 hsl_packet_port 上；此前只在测试里手动调用，zebra 不调，
	 * 导致端口未注册、per-port 规则无法生效）。
	 * 端口类型由后续 hsl_vlan_port_apply / hsl_if_svi_* 触发角色更新下发；
	 * 这里先注册端口（默认未配置 per-port reason，继承全局）。
	 */
	if (type == HSL_IF_TYPE_PORT || type == HSL_IF_TYPE_AGG) {
		/*
		 * 物理口默认角色为三层口（zebra 默认非 switchport）：
		 * 注册端口并按 L3 角色下发 ARP=EXCEPTION、L2 协议=FWD；
		 * 若随后被配置为 switchport，hsl_vlan_port_apply 会改为
		 * L2 / SVI_MEMBER 角色并覆盖规则。
		 *
		 * 聚合口（aggN）：port_index 用 zebra 侧的 ifindex，gport 用
		 * BondEthernet sw_if_index；hsl_sdk_ctc_pkt_port_reason_set()
		 * 经 hsl_if_gport_by_ifindex(port_index) 取到 gport 后下发到
		 * VPP l2_punt_itf_reason_set(sw_if_index=gport, reason=5,
		 * EXCEPTION)，打开 BondEthernet 的 arp 弧 l2-punt-input。
		 *
		 * 聚合口初始化时若携带 switchport 属性（由 Zebra 根据首个成员口
		 * 类型计算并透传）：直接按属性设置 packet 端口角色，避免先按
		 * L3 注册再切换的中间状态（首成员为 L2 时直接下发 L2/SVI_MEMBER
		 * 角色；首成员为 L3 时按 L3 角色）。
		 */
		(void)hsl_packet_port_add(ifindex, gport, e->name);
		if (type == HSL_IF_TYPE_AGG && switchport) {
			/*
			 * L2 聚合口：初始按纯 L2 角色注册（ARP=FWD，L2 协议
			 * EXCEPTION）；若该 VLAN 已有 SVI，后续 hsl_vlan_port_apply
			 * 按 access VLAN 刷成 SVI_MEMBER（ARP=EXCEPTION）。
			 * 这里不依赖 vlan 参数（聚合口注册时 vlan=0），保证
			 * 首成员为 L2 时聚合口从创建起就是 L2 属性。
			 */
			(void)hsl_packet_port_role_update(
				ifindex, HSL_PACKET_PORT_ROLE_L2, 0);
		} else {
			(void)hsl_packet_port_role_update(
				ifindex, HSL_PACKET_PORT_ROLE_L3, 0);
		}
	} else {
		/* SVI（BVI）：注册端口并按 SVI 角色下发 ARP=EXCEPTION。 */
		(void)hsl_packet_port_add(ifindex, gport, e->name);
		(void)hsl_packet_port_role_update(
			ifindex, HSL_PACKET_PORT_ROLE_SVI, vlan);
	}
	return HSL_OK;
}

int hsl_if_map_add(uint8_t type, uint32_t ifindex, uint32_t gport,
		   uint16_t vlan, uint16_t l3if_id, const char *name)
{
	return hsl_if_map_add_attr(type, ifindex, gport, vlan, l3if_id, name,
				   false);
}

int hsl_if_map_del(uint32_t ifindex)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_ifindex(ifindex);

	if (!e)
		return HSL_ERR_NOENT;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"IF map del ifindex=%u gport=%u vlan=%u", ifindex, e->gport,
		e->vlan);
	/* 同步删除 packet 端口（per-port 规则随端口删除）。 */
	(void)hsl_packet_port_del(ifindex);
	if_free(e);
	return HSL_OK;
}

int hsl_if_gport_by_ifindex(uint32_t ifindex, uint32_t *gport)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_ifindex(ifindex);

	if (!e)
		return HSL_ERR_NOENT;
	if (gport)
		*gport = e->gport;
	return HSL_OK;
}

int hsl_if_ifindex_by_gport(uint32_t gport, uint32_t *ifindex)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_gport(gport);

	if (!e)
		return HSL_ERR_NOENT;
	if (ifindex)
		*ifindex = e->ifindex;
	return HSL_OK;
}

int hsl_if_port_index_set(uint32_t ifindex, uint32_t port_index)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_ifindex(ifindex);

	if (!e)
		return HSL_ERR_NOENT;
	if (!port_index)
		return HSL_ERR_INVAL;
	e->port_index = port_index;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"IF port_index set ifindex=%u port_index=%u", ifindex,
		port_index);
	return HSL_OK;
}

int hsl_if_port_index_by_ifindex(uint32_t ifindex, uint32_t *port_index)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_ifindex(ifindex);

	if (!e || !e->port_index)
		return HSL_ERR_NOENT;
	if (port_index)
		*port_index = e->port_index;
	return HSL_OK;
}

int hsl_if_map_rekey_ifindex(const char *name, uint32_t new_ifindex)
{
	HSL_ENTER(HSL_DBG_IF, "name=%s new_ifindex=%u",
		  name ? name : "-", new_ifindex);
	struct hsl_if_entry *e;
	uint32_t old_ifindex;
	int ret;

	if (!name || !name[0] || !new_ifindex)
		return HSL_ERR_INVAL;
	e = hsl_if_lookup_by_name(name);
	if (!e)
		return HSL_ERR_NOENT;
	if (e->type != HSL_IF_TYPE_PORT)
		return HSL_ERR_INVAL;

	old_ifindex = e->ifindex;
	if (old_ifindex == new_ifindex)
		return HSL_OK;
	if (if_find_ifindex(new_ifindex))
		return HSL_ERR_EXIST;
	/*
	 * packet 端口也以 ifindex 为键，先检查目标键是否被占用，
	 * 避免更新 hsl_if 后 packet 迁移失败造成两边不一致。
	 */
	if (hsl_packet_port_lookup(new_ifindex))
		return HSL_ERR_EXIST;

	/*
	 * 先更新 hsl_if 的 ifindex，再迁移 packet 端口：packet 重键后会
	 * 按新 port_index 重新下发规则，SDK 通过 hsl_if_gport_by_ifindex()
	 * 解析 gport，此时必须命中新 ifindex。
	 */
	e->ifindex = new_ifindex;
	ret = hsl_packet_port_rekey(old_ifindex, new_ifindex, e->gport,
				    e->name);
	if (ret != HSL_OK) {
		e->ifindex = old_ifindex;
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_IF,
			"IF map rekey name=%s %u->%u failed: %s", name,
			old_ifindex, new_ifindex, hsl_status_str(ret));
		return ret;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"IF map rekey type=%s name=%s ifindex %u->%u port_index=%u gport=%u",
		hsl_if_type_str(e->type), e->name, old_ifindex, new_ifindex,
		e->port_index, e->gport);
	return HSL_OK;
}

int hsl_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		      uint32_t *gport, uint16_t *l3if_id)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e;
	uint32_t sdk_gport = 0;
	uint16_t sdk_l3if = 0;
	int ret;

	if (!if_inited)
		return HSL_ERR_NOTSUP;
	if (vlan < HSL_IF_MIN_VLAN || vlan > HSL_IF_MAX_VLAN)
		return HSL_ERR_INVAL;
	if (!ifindex)
		ifindex = HSL_IF_SYNTHETIC_IFINDEX_BASE | vlan;

	e = if_find_vlan(vlan);
	if (e) {
		/* Mirror HSAI: an SVI VLAN is bound to exactly one ifindex. */
		if (e->ifindex != ifindex) {
			HSL_LOG(HSL_DBG_ERROR,
				"SVI vlan=%u already bound to ifindex=%u, requested %u",
				vlan, e->ifindex, ifindex);
			return HSL_ERR_EXIST;
		}
		if (gport)
			*gport = e->gport;
		if (l3if_id)
			*l3if_id = e->l3if_id;
		return HSL_OK;
	}

	ret = hsl_sdk_ctc_if_svi_create(vlan, ifindex, ifname, &sdk_gport,
					&sdk_l3if);
	if (ret != 0)
		return HSL_ERR_SDK;
	if (!sdk_gport)
		return HSL_ERR_SDK;

	ret = hsl_if_map_add(HSL_IF_TYPE_SVI, ifindex, sdk_gport, vlan,
			     sdk_l3if, ifname);
	if (ret != HSL_OK) {
		(void)hsl_sdk_ctc_if_svi_delete(vlan);
		return ret;
	}

	e = if_find_vlan(vlan);
	if (!e)
		return HSL_ERR_SDK;
	if (gport)
		*gport = e->gport;
	if (l3if_id)
		*l3if_id = e->l3if_id;

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"SVI create vlan=%u ifindex=%u name=%s gport=%u l3if=%u", vlan,
		ifindex, ifname ? ifname : "-", e->gport, e->l3if_id);
	return HSL_OK;
}

int hsl_if_svi_delete(uint16_t vlan)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_vlan(vlan);
	int ret;

	if (!e)
		return HSL_ERR_NOENT;
	ret = hsl_sdk_ctc_if_svi_delete(vlan);
	if (ret != 0)
		return HSL_ERR_SDK;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
		"SVI delete vlan=%u ifindex=%u gport=%u", vlan, e->ifindex,
		e->gport);
	(void)hsl_packet_port_del(e->ifindex);
	if_free(e);
	return HSL_OK;
}

struct hsl_if_entry *hsl_if_svi_lookup(uint16_t vlan)
{
	return if_find_vlan(vlan);
}

/*
 * 取 SVI 的 BVI 接口 MAC（VPP l2_address）。
 *
 * 用途：zebra 的 SVI 接口（vlanN）没有内核 netdev，若 hw_addr 为空，
 * zebra_arp 回复 SVI 地址的 ARP 时会取不到 MAC 或用到成员口 MAC，而 VPP
 * BD 内只有目的 MAC == BVI MAC 的帧才会送往 BVI（L3）；因此创建 SVI 后
 * 用 BVI 的真实 MAC 回填 zebra 接口 hw_addr。
 */
int hsl_if_svi_mac(uint16_t vlan, uint8_t mac[6])
{
	struct hsl_if_entry *e = if_find_vlan(vlan);
	struct hsai_if_svi_info info;
	int ret;

	if (!mac)
		return HSL_ERR_INVAL;
	if (!e)
		return HSL_ERR_NOENT;
	ret = hsl_sdk_ctc_if_svi_get(vlan, &info);
	if (ret != HSL_OK)
		return ret;
	if (!info.mac[0] && !info.mac[1] && !info.mac[2] && !info.mac[3] &&
	    !info.mac[4] && !info.mac[5])
		return HSL_ERR_NOENT;
	memcpy(mac, info.mac, 6);
	return HSL_OK;
}

int hsl_if_svi_ifindex(uint16_t vlan, uint32_t *ifindex)
{
	HSL_ENTER(HSL_DBG_IF, "");
	struct hsl_if_entry *e = if_find_vlan(vlan);

	if (!e)
		return HSL_ERR_NOENT;
	if (ifindex)
		*ifindex = e->ifindex;
	return HSL_OK;
}

struct hsl_if_entry *hsl_if_lookup_by_name(const char *name)
{
	if (!name || !name[0])
		return NULL;
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++) {
		struct hsl_if_entry *e = &if_entries[i];

		if (e->used && strcmp(e->name, name) == 0)
			return e;
	}
	return NULL;
}

struct hsl_if_entry *hsl_if_lookup_ifindex(uint32_t ifindex)
{
	return if_find_ifindex(ifindex);
}

void hsl_if_walk(void (*cb)(const struct hsl_if_entry *entry, void *arg),
		 void *arg)
{
	HSL_ENTER(HSL_DBG_IF, "");
	if (!cb)
		return;
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++)
		if (if_entries[i].used)
			cb(&if_entries[i], arg);
}

const char *hsl_if_type_str(uint8_t type)
{
	switch (type) {
	case HSL_IF_TYPE_SVI:
		return "SVI";
	case HSL_IF_TYPE_AGG:
		return "AGG";
	default:
		return "PORT";
	}
}

void hsl_if_dump(void)
{
	HSL_ENTER(HSL_DBG_IF, "");
	for (size_t i = 0; i < HSL_IF_MAX_ENTRIES; i++) {
		struct hsl_if_entry *e = &if_entries[i];

		if (!e->used)
			continue;
		HSL_LOG(HSL_DBG_IF,
			"IF dump type=%s ifindex=%u port_index=%u gport=%u vlan=%u l3if=%u name=%s",
			hsl_if_type_str(e->type), e->ifindex, e->port_index,
			e->gport, e->vlan, e->l3if_id, e->name);
	}
}
