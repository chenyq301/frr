// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport configuration and northbound callbacks.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "northbound.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/interface.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_lldp.h"
#include "hsl/hsl_lag.h"

static struct zebra_switchport *
switchport_of(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return NULL;

	zif = ifp->info;
	return &zif->switchport;
}

/*
 * 判断接口是否为 LAG 成员口（含防御检查，供运行期/校验复用）。
 * 成员口禁止 switchport/no switchport 及所有 switchport 子命令（含 VLAN
 * 配置）和 IP 配置；VLAN 配置应在 AGG 上完成，IP 地址应在 AGG 上配置。
 */
bool zebra_switchport_if_is_lag_member(const struct interface *ifp)
{
	const struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return false;
	zif = ifp->info;
	if (zif->ifp != ifp)
		return false;
	return zif->lag_member || (zif->lag_group && zif->lag_group[0]) ||
	       zebra_if_is_lag_member(ifp);
}

/*
 * 判断接口是否为 AGG 聚合口（agg<N>）。
 * AGG 自身禁止 switchport / no switchport 模式开关，但允许在 AGG 上
 * 配置 VLAN 相关子命令（switchport mode/access vlan/trunk...）及 IP 地址；
 * AGG 的 L2/L3 类型由首个成员口继承并在创建时直接携带给 HSL。
 */
bool zebra_switchport_if_is_agg(const struct interface *ifp)
{
	return ifp && hsl_lag_name_valid(ifp->name);
}

static bool switchport_locked(const struct interface *ifp)
{
	const struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return false;
	zif = ifp->info;
	/* 防御：NB VALIDATE 阶段可能拿到 ifp->info 为空/结构异常的对象，
	 * 不能直接解引用（曾导致 mgmtd 回放 switchport 配置时 zebra 段错误）。 */
	if (zif->ifp != ifp) {
		zlog_warn("zebra: %s: zebra_if layout mismatch in switchport_locked; ignore",
			  ifp->name);
		return false;
	}
	if (zif->lag_member || (zif->lag_group && zif->lag_group[0])) {
		zlog_warn("zebra: %s is a member of %s; L2 configuration is locked",
			  ifp->name, zif->lag_group ? zif->lag_group : "-");
		return true;
	}
	if (zebra_if_is_lag_member(ifp))
		return true;
	return false;
}

/*
 * 成员口 switchport/VLAN 配置 NB VALIDATE 校验：
 *   成员口禁止 switchport/no switchport 及所有 switchport 子命令（含 VLAN
 *   配置）；VLAN 配置应在 AGG（如 aggN）上完成。
 * 提示中给出所属 AGG 名（zif->lag_group），便于用户切换到 AGG 操作。
 */
/*
 * 判断 switchport 相关 NB 节点所属接口在 YANG 配置中是否配置了
 * channel-group（frr-zebra:zebra/lag 容器存在）。
 * 用于成员口锁定兜底：即使运行期成员标记未置（如 lacpd 拒绝/重启），
 * 只要接口配置了 channel-group，仍禁止 switchport/VLAN 配置。
 * 实现：沿 dnode 的 parent 链找到 interface（含 name 键）节点，再检查
 * 其 frr-zebra:zebra/lag 容器是否存在。
 */
static bool switchport_dnode_is_lag_cfg(const struct lyd_node *dnode)
{
	const struct lyd_node *node;

	for (node = dnode; node; node = lyd_parent(node)) {
		const struct lyd_node *child;

		if (!node->schema ||
		    strcmp(node->schema->name, "interface") != 0)
			continue;
		LY_LIST_FOR (lyd_child(node), child) {
			if (child->schema && child->schema->name &&
			    strcmp(child->schema->name, "lag") == 0)
				return true;
		}
		return false;
	}
	return false;
}

#define SWITCHPORT_NB_LAG_CHECK(args)                                          \
	do {                                                                   \
		if ((args)->event == NB_EV_VALIDATE) {                         \
			struct interface *ifp = nb_running_get_entry(          \
				(args)->dnode, NULL, false);                   \
			if (switchport_dnode_is_lag_cfg((args)->dnode)) {      \
				snprintfrr((args)->errmsg,                    \
					   (args)->errmsg_len,                   \
					   "%s: switchport/VLAN configuration is not allowed on a LAG member; configure it on the agg port", \
					   ifp ? ifp->name : "interface");     \
				return NB_ERR_VALIDATION;                      \
			}                                                      \
			/*                                                    \
			 * 防御：VALIDATE 阶段 ifp 可能已释放/ifp->info 为悬空， \
			 * 校验 ifp->info 反指 zif->ifp == ifp 后再读 LAG 标记，\
			 * 否则会段错误（si_addr 0xe00000000）。               \
			 */                                                   \
			if (ifp && ifp->info) {                                \
				const struct zebra_if *zif = ifp->info;        \
				if (zif->ifp == ifp &&                         \
				    (zif->lag_member ||                        \
				     (zif->lag_group && zif->lag_group[0]))) { \
					snprintfrr(                            \
						(args)->errmsg,                \
						(args)->errmsg_len,            \
						"%s is a member of %s; switchport/VLAN configuration is not allowed, configure it on %s", \
						ifp->name,                     \
						zif->lag_group &&              \
							zif->lag_group[0]      \
							? zif->lag_group       \
							: "the agg port",      \
						zif->lag_group &&              \
							zif->lag_group[0]      \
							? zif->lag_group       \
							: "the agg port");     \
					return NB_ERR_VALIDATION;              \
				}                                              \
			}                                                      \
		}                                                              \
	} while (0)

void zebra_switchport_init(struct zebra_switchport *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->mode = ZEBRA_SWITCHPORT_MODE_ACCESS;
	cfg->access_vlan = ZEBRA_SWITCH_VLAN_MIN;
	bf_init(cfg->trunk_allow, ZEBRA_SWITCH_VLAN_MAX + 1);
}

void zebra_switchport_fini(struct zebra_switchport *cfg)
{
	if (bf_is_inited(cfg->trunk_allow))
		bf_free(cfg->trunk_allow);

	memset(cfg, 0, sizeof(*cfg));
}

const char *zebra_switchport_mode_str(enum zebra_switchport_mode mode)
{
	return mode == ZEBRA_SWITCHPORT_MODE_TRUNK ? "trunk" : "access";
}

bool zebra_switchport_vlan_contains(const struct zebra_switchport *cfg,
				    uint16_t vlan_id)
{
	if (!cfg || !cfg->enabled)
		return false;

	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return false;

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS)
		return cfg->access_vlan == vlan_id;

	if (cfg->native_vlan == vlan_id)
		return true;

	if (!bf_is_inited(cfg->trunk_allow))
		return false;

	return !!bf_test_index(cfg->trunk_allow, vlan_id);
}

void zebra_switchport_vlans_string(const struct zebra_switchport *cfg,
				   char *buf, size_t len)
{
	uint16_t start = 0, prev = 0;
	size_t used = 0;
	bool first = true;

	if (!buf || !len)
		return;
	buf[0] = '\0';

	if (!cfg || !cfg->enabled ||
	    !bf_is_inited(cfg->trunk_allow))
		return;

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		if (!bf_test_index(cfg->trunk_allow, vid))
			continue;

		if (!start) {
			start = prev = vid;
			continue;
		}

		if (vid == prev + 1) {
			prev = vid;
			continue;
		}

		if (used < len) {
			int n;

			if (start == prev)
				n = snprintf(buf + used, len - used, "%s%u",
					     first ? "" : ",", start);
			else
				n = snprintf(buf + used, len - used,
					     "%s%u-%u", first ? "" : ",", start,
					     prev);
			if (n > 0)
				used += MIN((size_t)n, len - used);
		}
		first = false;
		start = prev = vid;
	}

	if (start && used < len) {
		int n;

		if (start == prev)
			n = snprintf(buf + used, len - used, "%s%u",
				     first ? "" : ",", start);
		else
			n = snprintf(buf + used, len - used, "%s%u-%u",
				     first ? "" : ",", start, prev);
		(void)n;
	}
}

static void switchport_reset_trunk(struct zebra_switchport *cfg)
{
	cfg->native_vlan = 0;
	if (bf_is_inited(cfg->trunk_allow))
		memset(cfg->trunk_allow.data, 0,
		       cfg->trunk_allow.m * sizeof(word_t));
}

static bool switchport_trunk_empty(const struct zebra_switchport *cfg)
{
	if (!cfg || !bf_is_inited(cfg->trunk_allow))
		return true;

	for (size_t i = 0; i < cfg->trunk_allow.m; i++)
		if (cfg->trunk_allow.data[i])
			return false;

	return true;
}

static void switchport_copy(struct zebra_switchport *dst,
			    const struct zebra_switchport *src)
{
	*dst = *src;
	dst->trunk_allow = bf_copy(src->trunk_allow);
}

static void switchport_vlan_map_set(uint8_t *map, uint16_t vid)
{
	if (vid >= ZEBRA_SWITCH_VLAN_MIN && vid <= ZEBRA_SWITCH_VLAN_MAX)
		map[vid / 8] |= (uint8_t)(1u << (vid % 8));
}

static void switchport_membership_map(const struct zebra_switchport *cfg,
				      uint8_t *map)
{
	memset(map, 0, ZEBRA_SWITCH_VLAN_MAP_BYTES);
	if (!cfg || !cfg->enabled)
		return;

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		switchport_vlan_map_set(map, cfg->access_vlan);
		return;
	}

	switchport_vlan_map_set(map, cfg->native_vlan);
	if (bf_is_inited(cfg->trunk_allow)) {
		uint16_t vid;

		bf_for_each_set_bit(cfg->trunk_allow, vid,
				    ZEBRA_SWITCH_VLAN_MAX + 1)
			switchport_vlan_map_set(map, vid);
	}
}

static void switchport_changed_vlans(const struct zebra_switchport *old,
				     const struct zebra_switchport *new,
				     uint8_t *changed)
{
	uint8_t old_map[ZEBRA_SWITCH_VLAN_MAP_BYTES];
	uint8_t new_map[ZEBRA_SWITCH_VLAN_MAP_BYTES];

	switchport_membership_map(old, old_map);
	switchport_membership_map(new, new_map);
	for (size_t i = 0; i < ZEBRA_SWITCH_VLAN_MAP_BYTES; i++)
		changed[i] = old_map[i] ^ new_map[i];
}

static int switchport_commit(struct interface *ifp,
			     struct zebra_switchport *newcfg,
			     enum zebra_switch_hal_port_op op, uint16_t vlan_id)
{
	struct zebra_switchport *cfg;
	uint8_t changed[ZEBRA_SWITCH_VLAN_MAP_BYTES];
	int ret;

	ret = zebra_switch_hal_port_apply(ifp, newcfg, op, vlan_id);
	if (ret) {
		/*
		 * agg 端口（aggN）尚未被 channel-group/内核 bond 创建时
		 * （mgmtd 重启 replay 顺序：interface aggN 的 switchport
		 * 排在 interface to-hX/channel-group 之前；或 agg 内核
		 * ifindex 尚未就绪），数据面暂不能下发。这里保留 NB 配置、
		 * 不报错；agg 就绪后由 zebra_lag_sync_if_send() 调
		 * zebra_switchport_replay() 重放。
		 */
		if (hsl_lag_name_valid(ifp->name) &&
		    (ret == HSL_ERR_INVAL || ret == HSL_ERR_NOTSUP ||
		     ret == -EINVAL)) {
			zlog_info("zebra: agg %s not ready for switchport; "
				  "defer applying (config kept)",
				  ifp->name);
		} else {
			zebra_switchport_fini(newcfg);
			return ret;
		}
	}

	cfg = switchport_of(ifp);

	/* Compare old/new membership before replacing the runtime config. */
	switchport_changed_vlans(cfg, newcfg, changed);
	zebra_switch_vlan_members_update_vlans(changed);
	zebra_mcast_apply_vlans(changed);

	zebra_switchport_fini(cfg);
	*cfg = *newcfg;
	zebra_lldp_port_update(ifp);

	return 0;
}

static bool switchport_has_user_ip(const struct interface *ifp)
{
	const struct connected *ifc;

	if (!ifp)
		return false;
	for (ifc = if_connected_first(ifp->connected); ifc;
	     ifc = if_connected_next(ifp->connected, ifc)) {
		if (!ifc->address)
			continue;
		if (ifc->address->family == AF_INET6 &&
		    IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6))
			continue;
		return true;
	}
	return false;
}

int zebra_switchport_enable(struct interface *ifp, bool enable)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;
	bool has_ip = switchport_has_user_ip(ifp);

	if (!cfg)
		return -ENODEV;
	/* 防御：agg 等自动创建接口的 switchport 可能未被 zebra_switch_if_init
	 * 初始化（trunk_allow bitfield 未 inited），就地初始化避免 bf_copy 断言。 */
	if (!bf_is_inited(cfg->trunk_allow))
		zebra_switchport_init(cfg);
	if (switchport_locked(ifp))
		return -EBUSY;
	/*
	 * AGG 自身禁止 switchport / no switchport 模式切换：
	 * AGG 的 L2/L3 类型由首个成员口继承（创建时直接携带属性给 HSL），
	 * 不允许通过 switchport/no switchport 再切换；AGG 上允许 VLAN 相关
	 * 子配置（mode/access/trunk...），由 zebra_switchport_set_* 处理。
	 */
	if (zebra_switchport_if_is_agg(ifp)) {
		zlog_warn("zebra: %s: switchport/no switchport is not allowed on agg port",
			  ifp->name);
		return -EPERM;
	}

	if (enable && zebra_mirror_is_dest(ifp))
		return -EBUSY;

	/*
	 * L2/L3 互斥：接口上已经配置了 IP 地址时，不能再变成 switchport。
	 * 物理口一旦成为二层口，它的地址必须由 SVI 承担；这里显式拒绝
	 * 而不是静默保留地址，避免出现“既是 L2 口又有 L3 地址”的歧义。
	 */
	if (enable && has_ip)
		return -EADDRINUSE;

	if (enable == cfg->enabled)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.enabled = enable;
	newcfg.mode = ZEBRA_SWITCHPORT_MODE_ACCESS;
	newcfg.access_vlan = ZEBRA_SWITCH_VLAN_MIN;
	switchport_reset_trunk(&newcfg);

	int ret = switchport_commit(ifp, &newcfg,
				    enable ? ZEBRA_SWITCH_HAL_PORT_ENABLE
					   : ZEBRA_SWITCH_HAL_PORT_DISABLE,
				    0);

	if (!ret) {
		if (enable)
			zebra_fdb_reconcile_if(ifp);
		else
			zebra_fdb_flush_port(ifp->ifindex);
	}

	return ret;
}

int zebra_switchport_set_mode(struct interface *ifp,
			      enum zebra_switchport_mode mode)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (mode != ZEBRA_SWITCHPORT_MODE_ACCESS &&
	    mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EINVAL;

	if (cfg->mode == mode) {
		/* 再次执行相同 mode：保持语义一致，access/native 回到默认 1。
		 * 这与 CLI 侧“switchport mode access/trunk 时把 access 和
		 * native 都初始化为 1”的要求一致，避免 no switchport 后残留
		 * 旧 VLAN 配置。 */
		switchport_reset_trunk(cfg);
		cfg->access_vlan = ZEBRA_SWITCH_VLAN_MIN;
		return zebra_switchport_clear_trunk(ifp);
	}

	/*
	 * 切换到 access/trunk：按需求把 access VLAN 与 native VLAN
	 * 都重置为默认 VLAN 1（native_vlan 用 0 表示“未设置”，
	 * 由 access VLAN 1 承担默认 PVID）。
	 */
	switchport_copy(&newcfg, cfg);
	newcfg.mode = mode;
	newcfg.access_vlan = ZEBRA_SWITCH_VLAN_MIN;
	switchport_reset_trunk(&newcfg);

	int ret = switchport_commit(ifp, &newcfg, ZEBRA_SWITCH_HAL_PORT_MODE, 0);

	if (!ret)
		zebra_fdb_flush_port(ifp->ifindex);

	return ret;
}

int zebra_switchport_set_access_vlan(struct interface *ifp, uint16_t vlan_id)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return -EINVAL;
	if (cfg->access_vlan == vlan_id)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.access_vlan = vlan_id;

	{
		uint16_t old_vlan = cfg->access_vlan;
		int ret = switchport_commit(ifp, &newcfg,
					    ZEBRA_SWITCH_HAL_ACCESS_VLAN,
					    vlan_id);

		if (!ret) {
			if (old_vlan != vlan_id)
				zebra_fdb_flush_port_vlan(ifp->ifindex,
							  old_vlan);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

int zebra_switchport_set_trunk_allow(struct interface *ifp, uint16_t vlan_id,
				     bool add)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (cfg->mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EPERM;
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return -EINVAL;

	if (!!bf_test_index(cfg->trunk_allow, vlan_id) == add)
		return 0;

	switchport_copy(&newcfg, cfg);
	if (add)
		bf_set_bit(newcfg.trunk_allow, vlan_id);
	else
		bf_release_index(newcfg.trunk_allow, vlan_id);

	int ret = switchport_commit(ifp, &newcfg,
				    add ? ZEBRA_SWITCH_HAL_TRUNK_ALLOW_ADD
					: ZEBRA_SWITCH_HAL_TRUNK_ALLOW_DEL,
				    vlan_id);

	if (!ret && !add)
		zebra_fdb_flush_port_vlan(ifp->ifindex, vlan_id);
	else if (!ret && add)
		zebra_fdb_reconcile_if(ifp);

	return ret;
}

int zebra_switchport_set_trunk_native_vlan(struct interface *ifp,
					   uint16_t vlan_id, bool set)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (cfg->mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EPERM;
	if (set && (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
		    vlan_id > ZEBRA_SWITCH_VLAN_MAX))
		return -EINVAL;

	if ((set ? vlan_id : 0) == cfg->native_vlan)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.native_vlan = set ? vlan_id : 0;

	{
		uint16_t old_vlan = cfg->native_vlan;
		int ret = switchport_commit(
			ifp, &newcfg, ZEBRA_SWITCH_HAL_TRUNK_NATIVE_VLAN,
			vlan_id);

		if (!ret) {
			if (old_vlan && old_vlan != vlan_id)
				zebra_fdb_flush_port_vlan(ifp->ifindex,
							  old_vlan);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

int zebra_switchport_clear_trunk(struct interface *ifp)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg || !cfg->enabled)
		return 0;
	if (switchport_locked(ifp))
		return -EBUSY;

	if (!cfg->native_vlan && switchport_trunk_empty(cfg))
		return 0;

	switchport_copy(&newcfg, cfg);
	switchport_reset_trunk(&newcfg);

	{
		int ret = switchport_commit(
			ifp, &newcfg, ZEBRA_SWITCH_HAL_TRUNK_CLEAR, 0);

		if (!ret) {
			zebra_fdb_flush_port(ifp->ifindex);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

/*
 * SVI 创建/删除后刷新该 VLAN 成员口（含 agg 聚合口）的 packet 端口角色。
 *
 * 为什么需要：成员口的 packets 角色（L2 / SVI_MEMBER）是在配置
 * switchport 时由 hsl_vlan_port_apply() 按"该 VLAN 是否已有 SVI"一次
 * 性判定的。若成员口先于 SVI 配置（典型场景：frr.conf replay 顺序
 * `interface agg1 switchport access vlan 10` 在 `interface vlan10`
 * 之前），成员口会停留在 L2 角色（ARP=FWD），SVI 创建后 ARP 报文不会被
 * l2-punt 上送（"agg 上配置 SVI 收不到 ARP" 的根因）。
 * SVI 创建后重新下发成员口 switchport 配置（hsl_vlan_port_apply 幂等，
 * 此时 hsl_if_svi_lookup 能找到 SVI -> 角色改为 SVI_MEMBER，ARP=EXCEPTION）；
 * SVI 删除后同理回退为 L2 角色。
 */
static void zebra_switchport_members_role_refresh(uint16_t vlan_id)
{
	struct vrf *vrf;
	struct interface *ifp;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		FOR_ALL_INTERFACES (vrf, ifp) {
			struct zebra_if *zif = ifp->info;
			struct zebra_switchport *cfg;

			if (!zif)
				continue;
			cfg = &zif->switchport;
			if (!zebra_switchport_vlan_contains(cfg, vlan_id))
				continue;
			/* 只刷新 HSL 数据面端口角色，不改 zebra 侧配置。 */
			(void)zebra_switch_hal_port_apply(
				ifp, cfg, ZEBRA_SWITCH_HAL_PORT_ENABLE, vlan_id);
		}
	}
}

void zebra_switch_if_init(struct interface *ifp, struct zebra_if *zif)
{
	uint16_t vlan_id;
	char members[512];

	zebra_switchport_init(&zif->switchport);

	if (zebra_switch_svi_parse(ifp->name, &vlan_id)) {
		zebra_switch_vlan_members_string(vlan_id, members,
						 sizeof(members));
		(void)zebra_hal_if_svi_create(ifp, vlan_id);
		zebra_switch_hal_svi_apply(ZEBRA_SWITCH_HAL_SVI_CREATE, ifp,
					   vlan_id, members);
		/* SVI 就绪 -> 刷新成员口角色（L2 -> SVI_MEMBER，ARP=EXCEPTION）。 */
		zebra_switchport_members_role_refresh(vlan_id);
	}
}

void zebra_switch_if_fini(struct interface *ifp, struct zebra_if *zif)
{
	uint16_t vlan_id;

	if (zebra_switch_svi_parse(ifp->name, &vlan_id)) {
		(void)zebra_hal_if_svi_delete(ifp, vlan_id);
		zebra_switch_hal_svi_apply(ZEBRA_SWITCH_HAL_SVI_DELETE, ifp,
					   vlan_id, NULL);
		/* SVI 删除 -> 成员口回退 L2 角色（ARP=FWD）。 */
		zebra_switchport_members_role_refresh(vlan_id);
	}

	zebra_switchport_fini(&zif->switchport);
}

/* -------------------------------------------------------------------------
 * Northbound callbacks
 * ------------------------------------------------------------------------- */

/*
 * 成员口禁止配置 IP 地址（运行期兜底；CLI/NB VALIDATE 已拦）。
 * IP 地址应配置在 AGG 端口上。
 */
int zebra_switchport_reject_member_ip(const struct interface *ifp,
				      char *errmsg, size_t errmsg_len)
{
	const struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return 0;
	zif = ifp->info;
	if (zif->ifp != ifp)
		return 0;
	if (!(zif->lag_member || (zif->lag_group && zif->lag_group[0]) ||
	      zebra_if_is_lag_member(ifp)))
		return 0;
	if (errmsg && errmsg_len)
		snprintfrr(errmsg, errmsg_len,
			   "%s is a member of %s; IP address configuration is not allowed, configure it on %s",
			   ifp->name,
			   zif->lag_group && zif->lag_group[0]
				   ? zif->lag_group
				   : "the agg port",
			   zif->lag_group && zif->lag_group[0]
				   ? zif->lag_group
				   : "the agg port");
	return -EPERM;
}

static int switchport_nb_error(char *errmsg, size_t errmsg_len,
			       const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, errmsg_len, fmt, ap);
	va_end(ap);

	return NB_ERR_VALIDATION;
}

/*
 * 判断接口上是否存在“用户配置的”L3 地址。
 *
 * 只统计真正表示 L3 配置的地址：
 *   - 忽略 IPv6 link-local（内核/自动生成，fe80::/10）；
 *   - 忽略只有 ZEBRA_IFC_REAL、没有 ZEBRA_IFC_CONFIGURED 的地址
 *     （那是内核自动地址，如 link-local）。
 * 这样“删掉 IP 后立刻 switchport”不会因为残留的 link-local 被误拒。
 */


/*
 * AGG 上 VLAN 子命令（mode/access-vlan/trunk...）NB VALIDATE 校验：
 *   - AGG 类型由首个成员口继承（L2/L3）。AGG 为 L3 时（zebra_if.switchport
 *     .enabled == false）不允许配置 VLAN 子命令，给出明确提示（与成员口
 *     提示区分）；AGG 为 L2 时允许在 AGG 上配置 VLAN。
 *   - 成员口由 SWITCHPORT_NB_LAG_CHECK 已拦截。
 * 普通物理口/成员口由 existing 逻辑处理（非 switchport 由 APPLY 阶段
 * zebra_switchport_set_* 返回 -EINVAL）。
 */
#define SWITCHPORT_NB_AGG_L3_CHECK(args)                                       \
	do {                                                                   \
		if ((args)->event == NB_EV_VALIDATE) {                         \
			struct interface *ifp = nb_running_get_entry(          \
				(args)->dnode, NULL, false);                   \
			if (ifp && ifp->info &&                        \
			    ((struct zebra_if *)ifp->info)->ifp == ifp) {  \
				const struct zebra_if *zif = ifp->info;        \
				if (zebra_switchport_if_is_agg(ifp) &&         \
				    !zif->switchport.enabled) {                \
					snprintfrr(                            \
						(args)->errmsg,                \
						(args)->errmsg_len,            \
						"%s is an L3 agg port (inherited from its first member); VLAN configuration is only allowed on an L2 agg port", \
						ifp->name);                    \
					return NB_ERR_VALIDATION;              \
				}                                              \
			}                                                      \
		}                                                              \
	} while (0)

int lib_interface_zebra_switchport_create(struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	int ret;

	/*
	 * 防御：mgmtd 回放/事务 APPLY 时 nb_running_get_entry(..., true) 返回空
	 * （接口条目的顺序/未建立）时不能继续，否则会拿 NULL ifp 进
	 * switchport_has_user_ip()/zebra_switchport_enable() 导致 zebra 段错误。
	 */

	/*
	 * VALIDATE 阶段就拦住“已有 IP 的 L3 口转 L2”：
	 * 若等到 APPLY 才返回错误，配置树可能已经写入，出现
	 * “运行配置里有 switchport、数据面却没生效”的不一致。
	 */
	if (args->event == NB_EV_VALIDATE) {
		/*
		 * VALIDATE 阶段 entry 可能尚未建立（mgmtd 回放、接口首次
		 * 出现），必须传 abort_if_not_found=false 并判空，
		 * 否则会直接 abort 导致 zebra 启动崩溃。
		 */
		ifp = nb_running_get_entry(args->dnode, NULL, false);
		if (!ifp)
			return NB_OK;
		/*
		 * AGG 端口的 switchport 容器仅作为 VLAN 子配置（mode/access/
		 * trunk）的承载：AGG 自身禁止 switchport/no switchport 模式
		 * 开关（CLI 层 switchport_cmd 已拦截，返回明确警告）；AGG 的
		 * L2/L3 类型由首个成员口继承（建组时直接携带属性给 HSL），
		 * 容器存在与否不改变其类型，因此这里放行。
		 */
		if (zebra_switchport_if_is_agg(ifp))
			return NB_OK;
		if (switchport_has_user_ip(ifp))
			return switchport_nb_error(
				args->errmsg, args->errmsg_len,
				"%s: remove all IP addresses before enabling "
				"switchport (convert the port to L2 first)",
				ifp->name);
		return NB_OK;
	}

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp) {
		/* 接口条目缺失：只记日志跳过，避免 NULL 解引用崩溃。 */
		zlog_err("zebra: switchport apply: interface entry not found");
		return NB_OK;
	}

	/*
	 * AGG 端口：switchport 容器仅作为 VLAN 子配置承载，不触发 L2/L3
	 * 切换（AGG 类型由首个成员口继承），直接返回成功。
	 */
	if (zebra_switchport_if_is_agg(ifp))
		return NB_OK;

	ret = zebra_switchport_enable(ifp, true);
	if (ret == -EPERM && zebra_switchport_if_is_agg(ifp))
		return switchport_nb_error(
			args->errmsg, args->errmsg_len,
			"%s is an agg port; switchport/no switchport is not allowed on agg port",
			ifp->name);
	if (ret == -EADDRINUSE)
		return switchport_nb_error(
			args->errmsg, args->errmsg_len,
			"%s: remove all IP addresses before enabling switchport "
			"(convert the port to L2 first)",
			ifp->name);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to enable switchport: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_destroy(struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	/*
	 * AGG 端口：switchport 容器销毁仅表示承载容器移除（CLI 已拦截
	 * switchport/no switchport 开关），不改变 AGG 继承的 L2/L3 类型。
	 */
	if (args->event == NB_EV_VALIDATE)
		return NB_OK;
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	if (zebra_switchport_if_is_agg(ifp))
		return NB_OK;
	(void)zebra_switchport_enable(ifp, false);
	return NB_OK;
}

int lib_interface_zebra_switchport_mode_modify(struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;
	enum zebra_switchport_mode mode;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	mode = yang_dnode_get_enum(args->dnode, NULL);
	ret = zebra_switchport_set_mode(ifp, mode);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set switchport mode: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_mode_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_mode(ifp, ZEBRA_SWITCHPORT_MODE_ACCESS);
	return NB_OK;
}

int lib_interface_zebra_switchport_access_vlan_modify(
	struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	vlan_id = yang_dnode_get_uint16(args->dnode, NULL);
	if (args->event == NB_EV_VALIDATE)
		return zebra_switch_vlan_validate_owner(
			vlan_id, args->errmsg, args->errmsg_len);
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	ret = zebra_switchport_set_access_vlan(ifp, vlan_id);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set access VLAN: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_access_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_access_vlan(ifp, ZEBRA_SWITCH_VLAN_MIN);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_create(struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_clear_trunk(ifp);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_native_vlan_modify(
	struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	vlan_id = yang_dnode_get_uint16(args->dnode, NULL);
	if (args->event == NB_EV_VALIDATE)
		return zebra_switch_vlan_validate_owner(
			vlan_id, args->errmsg, args->errmsg_len);
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	ret = zebra_switchport_set_trunk_native_vlan(ifp, vlan_id, true);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set trunk native VLAN: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_native_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_trunk_native_vlan(ifp, 0, false);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_allow_vlan_create(
	struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");
	if (args->event == NB_EV_VALIDATE)
		return zebra_switch_vlan_validate_owner(
			vlan_id, args->errmsg, args->errmsg_len);
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	ret = zebra_switchport_set_trunk_allow(ifp, vlan_id, true);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to add trunk VLAN %u: %s",
					   vlan_id, strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_allow_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	SWITCHPORT_NB_AGG_L3_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");
	(void)zebra_switchport_set_trunk_allow(ifp, vlan_id, false);
	return NB_OK;
}


/*
 * 重放 agg 端口的 switchport 配置到数据面（agg 内核 bond/HSL 组就绪后
 * 由 zebra_lacp.c 的 zebra_lag_sync_if_send() 调用）。
 *
 * 说明：agg 的 switchport 配置在 NB 中已保存（见 switchport_commit 的
 * 延迟处理）；这里把当前生效配置重新下发到 HSL（agg 口走 gport）：
 * 先处理 access/trunk 成员关系，再按 cfg 应用。
 */
void zebra_switchport_replay(struct interface *ifp)
{
	struct zebra_switchport *cfg;

	if (!ifp)
		return;
	cfg = switchport_of(ifp);
	if (!cfg || !cfg->enabled)
		return;
	if (!hsl_lag_name_valid(ifp->name))
		return;
	zlog_info("zebra: replay switchport on agg %s (enabled=%d mode=%s access=%u)",
		  ifp->name, cfg->enabled, zebra_switchport_mode_str(cfg->mode),
		  cfg->access_vlan);
	/*
	 * 注意：不能直接 switchport_commit(ifp, cfg, ...)——commit 内部会对
	 * 同一个结构先 switchport_fini() 再 *cfg = *newcfg，newcfg == cfg 时
	 * 会把 trunk_allow 位图清空。这里直接重放 HSL 数据面（不改 zebra
	 * 侧配置）；hsl_vlan_port_apply 按当前 SVI 是否存在决定
	 * SVI_MEMBER/L2 角色并幂等下发给 packet 端口（agg 走 gport）。
	 */
	(void)zebra_switch_hal_port_apply(ifp, cfg,
					  ZEBRA_SWITCH_HAL_PORT_ENABLE,
					  cfg->access_vlan);
}
