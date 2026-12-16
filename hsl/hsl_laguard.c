// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_laguard.c - 经典攻击防护对象层实现
 *
 * 核心职责见 hsl_laguard.h。本文件重点实现：
 *   1) profile / zone / 接口归属的数据管理与一致性约束；
 *   2) profile 到 zone 内接口的"差集展开"（applied_mask）；
 *   3) 告警聚合（zone 标签 + 限速去重）。
 */
#include "hsl_laguard.h"
#include "hsl_sdk_ctc.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

struct hsl_laguard_main hsl_laguard_m;

/* 前向声明：下发路径里会调用，实现位于文件后半部分。 */
static void lag_recompute_attack_any(void);

/*
 * malformed 组名 -> 展开的 SDK 原子攻击。
 *
 * 注意：与 vpp_sdk_laguard_attack_t 的取值一一对应（0..26），
 * 顺序见 01-方案设计-v4.3.md §2。
 */
struct lag_type_map {
	const char *name;
	int attacks[8];
};

static const struct lag_type_map lag_types[HSL_LAGUARD_MAL_MAX] = {
	[HSL_LAGUARD_MAL_LAND] = { "land", { 0, 1, -1, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_LAND_PORT] =
		{ "land-port", { 2, -1, -1, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_PING_OF_DEATH] =
		{ "ping-of-death", { 3, 4, -1, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_JUMBO] =
		{ "jumbo", { 5, 6, 7, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_SMURF] =
		{ "smurf", { 8, 9, 12, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_FRAGGLE] =
		{ "fraggle", { 10, 11, 13, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_TEARDROP] =
		{ "teardrop", { 14, 15, -1, -1, -1, -1, -1, -1 } },
	[HSL_LAGUARD_MAL_FRAG_ANOMALY] =
		{ "frag-anomaly", { 16, 17, 18, 19, 20, 21, 22, -1 } },
	[HSL_LAGUARD_MAL_ICMP] =
		{ "icmp", { 23, 24, 25, -1, -1, -1, -1, -1 } },
};

/* 27 个原子攻击名（与 SDK 一致）。 */
static const char *const lag_attack_names[HSL_LAGUARD_ATTACK_MAX] = {
	"land", "land-v6", "land-port", "ping-of-death",
	"ping-of-death-v6", "jumbo-option", "oversize", "trailing-bytes",
	"smurf-broadcast", "smurf-255", "fraggle-broadcast", "fraggle-mcast",
	"smurf-echo6", "udp-port-zero", "teardrop", "teardrop-v6",
	"frag-duplicate", "frag-zero-len", "frag-too-long", "frag-align",
	"atomic-frag", "frag-hole", "frag-hdr-rsv", "icmp-reflect",
	"icmp-amp-limit", "icmp-err-malformed", "ipproto-reserved",
};

/*
 * 告警去重表：同 (zone, attack, src) 在 threshold 秒内只记一条。
 * 简化实现：固定 256 槽开放寻址，冲突直接覆盖最旧。时间基准用 time()。
 */
#define LAG_ALERT_DEDUP_SLOTS 256

struct lag_alert_dedup {
	bool used;
	char ifname[HSL_LAGUARD_IFNAME_LEN];
	uint8_t attack;
	uint8_t src[16];
	time_t ts;
};

static struct lag_alert_dedup lag_alert_dedup[LAG_ALERT_DEDUP_SLOTS];

/* ---------------- 工具 ---------------- */

const char *hsl_laguard_mal_name(int type)
{
	if (type < 0 || type >= HSL_LAGUARD_MAL_MAX)
		return "unknown";
	return lag_types[type].name;
}

int hsl_laguard_mal_from_name(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < HSL_LAGUARD_MAL_MAX; i++)
		if (lag_types[i].name && !strcmp(name, lag_types[i].name))
			return i;
	/* 兼容写法：jumbo-option -> jumbo, frag -> frag-anomaly */
	if (!strcmp(name, "jumbo-option"))
		return HSL_LAGUARD_MAL_JUMBO;
	if (!strcmp(name, "frag"))
		return HSL_LAGUARD_MAL_FRAG_ANOMALY;
	return -1;
}

const char *hsl_laguard_attack_name(int attack)
{
	if (attack < 0 || attack >= HSL_LAGUARD_ATTACK_MAX)
		return "unknown";
	return lag_attack_names[attack];
}

uint32_t hsl_laguard_mal_to_mask(int type)
{
	uint32_t m = 0;
	int i;

	if (type < 0 || type >= HSL_LAGUARD_MAL_MAX)
		return 0;
	for (i = 0; i < 8; i++) {
		int a = lag_types[type].attacks[i];

		if (a < 0)
			break;
		m |= (1u << a);
	}
	return m;
}

uint32_t hsl_laguard_all_attack_mask(void)
{
	return (HSL_LAGUARD_ATTACK_MAX >= 32)
		       ? 0xffffffffu
		       : ((1u << HSL_LAGUARD_ATTACK_MAX) - 1);
}

/* 校验动作位：未知位或多于一个去向动作都算非法。 */
static bool lag_actions_valid(uint16_t actions)
{
	int n;

	if (actions & ~HSL_LAGUARD_ACT_ALL)
		return false;
	n = !!(actions & HSL_LAGUARD_ACT_DROP)
	    + !!(actions & HSL_LAGUARD_ACT_FORWARD_TO_CPU)
	    + !!(actions & HSL_LAGUARD_ACT_COPY_TO_CPU);
	return n <= 1;
}

/* ---------------- 生命周期 ---------------- */

void hsl_laguard_init(void)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int i;

	memset(m, 0, sizeof(*m));
	m->global.hold_ms = HSL_LAGUARD_DFLT_HOLD_MS;
	m->global.tombstone_ms = HSL_LAGUARD_DFLT_TOMBSTONE_MS;
	m->global.max_groups = HSL_LAGUARD_DFLT_MAX_GROUPS;
	m->global.max_frag_per_group = HSL_LAGUARD_DFLT_MAX_FRAG_PER_GROUP;
	m->global.mtu_limit = HSL_LAGUARD_DFLT_MTU_LIMIT;
	m->global.alert_enable = HSL_LAGUARD_DFLT_ALERT_ENABLE;
	m->global.alert_threshold = HSL_LAGUARD_DFLT_ALERT_THRESHOLD;
	m->global.punt_mode = HSL_LAGUARD_DFLT_PUNT_MODE;
	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++)
		m->zones[i].profile = -1;
	for (i = 0; i < HSL_LAGUARD_MAX_IFS; i++)
		m->ifs[i].zone = -1;
	m->attack_enabled_any = 0;
	memset(m->attack_actions_any, 0, sizeof(m->attack_actions_any));
	memset(m->attack_alerts, 0, sizeof(m->attack_alerts));
	m->inited = true;

	HSL_LOG(HSL_DBG_LAGUARD, "ENTER %s: init", __func__);
}

void hsl_laguard_fini(void)
{
	memset(&hsl_laguard_m, 0, sizeof(hsl_laguard_m));
	HSL_LOG(HSL_DBG_LAGUARD, "ENTER %s: fini", __func__);
}

/* ---------------- profile ---------------- */

int hsl_laguard_profile_find(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < HSL_LAGUARD_MAX_PROFILES; i++)
		if (hsl_laguard_m.profiles[i].used
		    && !strcmp(hsl_laguard_m.profiles[i].name, name))
			return i;
	return -1;
}

const char *hsl_laguard_profile_name(int idx)
{
	if (idx < 0 || idx >= HSL_LAGUARD_MAX_PROFILES)
		return NULL;
	return hsl_laguard_m.profiles[idx].used ? hsl_laguard_m.profiles[idx].name
						: NULL;
}

static int lag_profile_alloc(void)
{
	int i;

	for (i = 0; i < HSL_LAGUARD_MAX_PROFILES; i++)
		if (!hsl_laguard_m.profiles[i].used)
			return i;
	return -1;
}

int hsl_laguard_profile_create(const char *name)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int idx;

	if (!name || !name[0] || strlen(name) >= HSL_LAGUARD_NAME_LEN)
		return HSL_ERR_INVAL;
	if (hsl_laguard_profile_find(name) >= 0)
		return HSL_OK;	/* 幂等 */

	idx = lag_profile_alloc();
	if (idx < 0)
		return HSL_ERR_NOMEM;

	memset(&m->profiles[idx], 0, sizeof(m->profiles[idx]));
	m->profiles[idx].used = true;
	snprintf(m->profiles[idx].name, sizeof(m->profiles[idx].name), "%s",
		 name);
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"profile create %s idx=%d", name, idx);
	return HSL_OK;
}

int hsl_laguard_profile_delete(const char *name)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int idx = hsl_laguard_profile_find(name);

	if (idx < 0)
		return HSL_ERR_NOENT;
	if (m->profiles[idx].refcount > 0) {
		HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_ERROR,
			"profile %s still referenced by %u zone(s)",
			name, m->profiles[idx].refcount);
		return HSL_ERR_BUSY;
	}
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE, "profile delete %s", name);
	memset(&m->profiles[idx], 0, sizeof(m->profiles[idx]));
	return HSL_OK;
}

int hsl_laguard_profile_set_desc(int idx, const char *desc)
{
	if (idx < 0 || idx >= HSL_LAGUARD_MAX_PROFILES
	    || !hsl_laguard_m.profiles[idx].used)
		return HSL_ERR_NOENT;
	snprintf(hsl_laguard_m.profiles[idx].desc,
		 sizeof(hsl_laguard_m.profiles[idx].desc), "%s",
		 desc ? desc : "");
	return HSL_OK;
}

int hsl_laguard_profile_get_rule(int idx, enum hsl_laguard_mal_type type,
				 uint8_t *enabled, uint16_t *actions)
{
	struct hsl_laguard_profile *p;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_PROFILES)
		return HSL_ERR_INVAL;
	p = &hsl_laguard_m.profiles[idx];
	if (!p->used || type >= HSL_LAGUARD_MAL_MAX)
		return HSL_ERR_INVAL;
	if (enabled)
		*enabled = p->rule[type].enabled;
	if (actions)
		*actions = p->rule[type].actions;
	return HSL_OK;
}

/*
 * 设置 profile 内一条 malformed 规则。
 *
 * 约束：
 *   - 动作合法（互斥）；
 *   - 规则变更后立即重新展开到所有引用该 profile 的 zone。
 */
int hsl_laguard_profile_set_rule(int idx, enum hsl_laguard_mal_type type,
				 bool enabled, uint16_t actions)
{
	struct hsl_laguard_profile *p;
	int i, rc;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_PROFILES)
		return HSL_ERR_INVAL;
	p = &hsl_laguard_m.profiles[idx];
	if (!p->used)
		return HSL_ERR_NOENT;
	if (type >= HSL_LAGUARD_MAL_MAX)
		return HSL_ERR_INVAL;
	if (!lag_actions_valid(actions)) {
		HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_ERROR,
			"profile %s malformed %s invalid actions 0x%x",
			p->name, hsl_laguard_mal_name(type), actions);
		return HSL_ERR_INVAL;
	}

	p->rule[type].used = enabled;
	p->rule[type].enabled = enabled ? 1 : 0;
	p->rule[type].actions = actions;

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"profile %s rule %s enabled=%u actions=0x%x", p->name,
		hsl_laguard_mal_name(type), p->rule[type].enabled, actions);

	/* 立即展开到所有引用该 profile 的 zone */
	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++) {
		struct hsl_laguard_zone *z = &hsl_laguard_m.zones[i];

		if (!z->used || z->profile != idx)
			continue;
		rc = hsl_laguard_zone_apply(i);
		if (rc && rc != HSL_OK)
			return rc;
	}
	return HSL_OK;
}

/* 把 profile 展开成"攻击 -> 动作"的期望表。 */
static void lag_profile_to_expect(const struct hsl_laguard_profile *p,
				  uint32_t *mask, uint16_t *actions)
{
	int t, i;

	*mask = 0;
	memset(actions, 0, sizeof(uint16_t) * HSL_LAGUARD_ATTACK_MAX);
	if (!p || !p->used)
		return;

	for (t = 0; t < HSL_LAGUARD_MAL_MAX; t++) {
		if (!p->rule[t].enabled)
			continue;
		for (i = 0; i < 8; i++) {
			int a = lag_types[t].attacks[i];

			if (a < 0)
				break;
			*mask |= (1u << a);
			actions[a] = p->rule[t].actions;
		}
	}
}

/* 取/建接口状态表项（按接口名）。 */
static struct hsl_laguard_if_state *lag_if_state_get(const char *ifname)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int i;

	for (i = 0; i < m->n_ifs; i++)
		if (m->ifs[i].used && !strcmp(m->ifs[i].ifname, ifname))
			return &m->ifs[i];
	if (m->n_ifs >= HSL_LAGUARD_MAX_IFS)
		return NULL;
	memset(&m->ifs[m->n_ifs], 0, sizeof(m->ifs[m->n_ifs]));
	m->ifs[m->n_ifs].used = true;
	snprintf(m->ifs[m->n_ifs].ifname, HSL_LAGUARD_IFNAME_LEN, "%s",
		 ifname);
	m->ifs[m->n_ifs].zone = -1;
	return &m->ifs[m->n_ifs++];
}

int hsl_laguard_zone_of_if(const char *ifname)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int i;

	for (i = 0; i < m->n_ifs; i++)
		if (m->ifs[i].used && !strcmp(m->ifs[i].ifname, ifname))
			return m->ifs[i].zone;
	return -1;
}

/*
 * 对一个接口做"差集下发"。
 *
 * 期望：want_mask/want_actions（由 zone 的 profile 展开得到）
 * 现状：st->applied_mask / st->applied_actions
 *
 * 差额：
 *   to_disable = applied & ~want      -> 撤销
 *   to_enable  = want & ~applied      -> 新增
 *   to_update  = applied & want 且动作改变 -> 重设动作
 */
static int lag_if_apply(const char *ifname, uint32_t want_mask,
			const uint16_t *want_actions)
{
	struct hsl_laguard_if_state *st = lag_if_state_get(ifname);
	uint32_t to_disable, to_enable, common;
	int rv = HSL_OK;
	int a;

	if (!st)
		return HSL_ERR_NOMEM;

	to_disable = st->applied_mask & ~want_mask;
	to_enable = want_mask & ~st->applied_mask;
	common = st->applied_mask & want_mask;

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_TRACE,
		"if_apply if=%s applied=0x%x want=0x%x "
		"disable=0x%x enable=0x%x",
		ifname, st->applied_mask, want_mask, to_disable, to_enable);

	for (a = 0; a < HSL_LAGUARD_ATTACK_MAX; a++) {
		if (to_disable & (1u << a)) {
			int rc = hsl_sdk_ctc_laguard_rule_set(ifname, a, false, 0);

			if (rc)
				rv = HSL_ERR_SDK;
			else
				st->applied_mask &= ~(1u << a);
			HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_SDK,
				"disable %s on %s rc=%d",
				hsl_laguard_attack_name(a), ifname, rc);
		}
		if (to_enable & (1u << a)) {
			int rc = hsl_sdk_ctc_laguard_rule_set(
				ifname, a, true, want_actions[a]);

			if (rc)
				rv = HSL_ERR_SDK;
			else {
				st->applied_mask |= (1u << a);
				st->applied_actions[a] = want_actions[a];
			}
			HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_SDK,
				"enable %s on %s actions=0x%x rc=%d",
				hsl_laguard_attack_name(a), ifname,
				want_actions[a], rc);
		}
		if (common & (1u << a)
		    && st->applied_actions[a] != want_actions[a]) {
			int rc = hsl_sdk_ctc_laguard_rule_set(
				ifname, a, true, want_actions[a]);

			if (rc)
				rv = HSL_ERR_SDK;
			else
				st->applied_actions[a] = want_actions[a];
			HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_SDK,
				"update %s on %s actions 0x%x->0x%x rc=%d",
				hsl_laguard_attack_name(a), ifname,
				st->applied_actions[a], want_actions[a], rc);
		}
	}

	if (rv == HSL_OK) {
		hsl_laguard_m.stats.apply_ok++;
		/* 重新计算攻击使能聚合视图（任一接口下发即置位）。 */
		lag_recompute_attack_any();
	} else {
		hsl_laguard_m.stats.apply_fail++;
	}
	return rv;
}

/* ---------------- zone ---------------- */

int hsl_laguard_zone_find(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++)
		if (hsl_laguard_m.zones[i].used
		    && !strcmp(hsl_laguard_m.zones[i].name, name))
			return i;
	return -1;
}

const char *hsl_laguard_zone_name(int idx)
{
	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES)
		return NULL;
	return hsl_laguard_m.zones[idx].used ? hsl_laguard_m.zones[idx].name
					     : NULL;
}

static int lag_zone_alloc(void)
{
	int i;

	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++)
		if (!hsl_laguard_m.zones[i].used)
			return i;
	return -1;
}

int hsl_laguard_zone_create(const char *name)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int idx;

	if (!name || !name[0] || strlen(name) >= HSL_LAGUARD_NAME_LEN)
		return HSL_ERR_INVAL;
	if (hsl_laguard_zone_find(name) >= 0)
		return HSL_OK;

	idx = lag_zone_alloc();
	if (idx < 0)
		return HSL_ERR_NOMEM;

	memset(&m->zones[idx], 0, sizeof(m->zones[idx]));
	m->zones[idx].used = true;
	m->zones[idx].priority = HSL_LAGUARD_DEFAULT_PRIO;
	m->zones[idx].profile = -1;
	snprintf(m->zones[idx].name, sizeof(m->zones[idx].name), "%s", name);
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE, "zone create %s idx=%d",
		name, idx);
	return HSL_OK;
}

/* 撤销一个 zone 内所有接口的配置。 */
static void lag_zone_revoke(int idx)
{
	struct hsl_laguard_zone *z = &hsl_laguard_m.zones[idx];
	uint16_t dummy[HSL_LAGUARD_ATTACK_MAX] = { 0 };
	int i;

	for (i = 0; i < z->if_count; i++)
		(void)lag_if_apply(z->interfaces[i], 0, dummy);
}

int hsl_laguard_zone_delete(const char *name)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int idx = hsl_laguard_zone_find(name);

	if (idx < 0)
		return HSL_ERR_NOENT;

	/* 先撤销接口配置，再解绑 profile */
	lag_zone_revoke(idx);
	if (m->zones[idx].profile >= 0
	    && m->profiles[m->zones[idx].profile].refcount > 0)
		m->profiles[m->zones[idx].profile].refcount--;

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE, "zone delete %s", name);
	memset(&m->zones[idx], 0, sizeof(m->zones[idx]));
	m->zones[idx].profile = -1;
	return HSL_OK;
}

int hsl_laguard_zone_set_desc(int idx, const char *desc)
{
	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES
	    || !hsl_laguard_m.zones[idx].used)
		return HSL_ERR_NOENT;
	snprintf(hsl_laguard_m.zones[idx].desc,
		 sizeof(hsl_laguard_m.zones[idx].desc), "%s",
		 desc ? desc : "");
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE, "zone %s description set",
		hsl_laguard_m.zones[idx].name);
	return HSL_OK;
}

int hsl_laguard_zone_set_priority(int idx, uint16_t prio)
{
	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES
	    || !hsl_laguard_m.zones[idx].used)
		return HSL_ERR_NOENT;
	if (prio < 1 || prio > 100)
		return HSL_ERR_INVAL;
	hsl_laguard_m.zones[idx].priority = prio;
	return HSL_OK;
}

int hsl_laguard_zone_add_if(int idx, const char *ifname)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	struct hsl_laguard_zone *z;
	struct hsl_laguard_if_state *st;
	int i, old_zone;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES)
		return HSL_ERR_INVAL;
	if (!ifname || !ifname[0] || strlen(ifname) >= HSL_LAGUARD_IFNAME_LEN)
		return HSL_ERR_INVAL;
	z = &m->zones[idx];
	if (!z->used)
		return HSL_ERR_NOENT;

	/* 已在其他 zone：先从原 zone 移除（一个接口只属于一个 zone） */
	old_zone = hsl_laguard_zone_of_if(ifname);
	if (old_zone >= 0 && old_zone != idx)
		(void)hsl_laguard_zone_del_if(old_zone, ifname);

	for (i = 0; i < z->if_count; i++)
		if (!strcmp(z->interfaces[i], ifname))
			return hsl_laguard_zone_apply(idx);	/* 幂等 */

	if (z->if_count >= HSL_LAGUARD_MAX_ZONE_IFS)
		return HSL_ERR_NOMEM;

	snprintf(z->interfaces[z->if_count], HSL_LAGUARD_IFNAME_LEN, "%s",
		 ifname);
	z->if_count++;
	st = lag_if_state_get(ifname);
	if (!st)
		return HSL_ERR_NOMEM;
	st->zone = (int16_t)idx;

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"zone %s add interface %s", z->name, ifname);

	/* 立即套用本 zone 的 profile */
	return hsl_laguard_zone_apply(idx);
}

int hsl_laguard_zone_del_if(int idx, const char *ifname)
{
	struct hsl_laguard_zone *z;
	struct hsl_laguard_if_state *st;
	uint16_t dummy[HSL_LAGUARD_ATTACK_MAX] = { 0 };
	int i;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES)
		return HSL_ERR_INVAL;
	if (!ifname)
		return HSL_ERR_INVAL;
	z = &hsl_laguard_m.zones[idx];
	if (!z->used)
		return HSL_ERR_NOENT;

	for (i = 0; i < z->if_count; i++) {
		if (strcmp(z->interfaces[i], ifname))
			continue;
		if (i != z->if_count - 1)
			memcpy(z->interfaces[i], z->interfaces[z->if_count - 1],
			       HSL_LAGUARD_IFNAME_LEN);
		z->if_count--;
		st = lag_if_state_get(ifname);
		if (st)
			st->zone = -1;
		HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
			"zone %s remove interface %s", z->name, ifname);
		return lag_if_apply(ifname, 0, dummy);
	}
	return HSL_ERR_NOENT;
}

int hsl_laguard_zone_bind_profile(int idx, const char *profile)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	struct hsl_laguard_zone *z;
	int pidx;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES)
		return HSL_ERR_INVAL;
	z = &m->zones[idx];
	if (!z->used)
		return HSL_ERR_NOENT;

	pidx = hsl_laguard_profile_find(profile);
	if (pidx < 0)
		return HSL_ERR_NOENT;

	/* 只允许一个 profile：先解绑旧的 */
	if (z->profile >= 0) {
		if (z->profile == pidx)
			return hsl_laguard_zone_apply(idx);
		if (m->profiles[z->profile].refcount > 0)
			m->profiles[z->profile].refcount--;
	}

	z->profile = (int16_t)pidx;
	m->profiles[pidx].refcount++;
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"zone %s bind profile %s (refcount=%u)", z->name, profile,
		m->profiles[pidx].refcount);

	return hsl_laguard_zone_apply(idx);
}

int hsl_laguard_zone_unbind_profile(int idx)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	struct hsl_laguard_zone *z;
	uint16_t dummy[HSL_LAGUARD_ATTACK_MAX] = { 0 };
	int i;

	if (idx < 0 || idx >= HSL_LAGUARD_MAX_ZONES)
		return HSL_ERR_INVAL;
	z = &m->zones[idx];
	if (!z->used)
		return HSL_ERR_NOENT;
	if (z->profile < 0)
		return HSL_OK;

	if (m->profiles[z->profile].refcount > 0)
		m->profiles[z->profile].refcount--;
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"zone %s unbind profile", z->name);
	z->profile = -1;

	/* 撤销本 zone 所有接口的配置 */
	for (i = 0; i < z->if_count; i++)
		(void)lag_if_apply(z->interfaces[i], 0, dummy);
	return HSL_OK;
}

/*
 * 重新计算 zone 内所有接口的配置（差集下发）。
 *
 * 这是 profile / zone / 接口三者变更后的唯一收敛入口。
 */
int hsl_laguard_zone_apply(int zone_idx)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	struct hsl_laguard_zone *z;
	struct hsl_laguard_profile *p = NULL;
	uint32_t mask = 0;
	uint16_t actions[HSL_LAGUARD_ATTACK_MAX] = { 0 };
	int i, rv, first = HSL_OK;

	if (zone_idx < 0 || zone_idx >= HSL_LAGUARD_MAX_ZONES)
		return HSL_ERR_INVAL;
	z = &m->zones[zone_idx];
	if (!z->used)
		return HSL_ERR_NOENT;

	if (z->profile >= 0)
		p = &m->profiles[z->profile];
	lag_profile_to_expect(p, &mask, actions);

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_TRACE,
		"zone_apply %s profile=%s mask=0x%x ifs=%u", z->name,
		p ? p->name : "(none)", mask, z->if_count);

	for (i = 0; i < z->if_count; i++) {
		rv = lag_if_apply(z->interfaces[i], mask, actions);
		if (rv != HSL_OK && first == HSL_OK)
			first = rv;
	}
	return first;
}

int hsl_laguard_apply_all(void)
{
	int i, rv, first = HSL_OK;

	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++) {
		if (!hsl_laguard_m.zones[i].used)
			continue;
		rv = hsl_laguard_zone_apply(i);
		if (rv != HSL_OK && first == HSL_OK)
			first = rv;
	}
	return first;
}

/* ---------------- 告警 ---------------- */

/*
 * 告警去重：同 (ifname, attack, src) 在 alert_threshold 秒内只收一条。
 * 返回 true 表示应当记录。
 */
static bool lag_alert_dedup_ok(const char *ifname, uint8_t attack,
			       const uint8_t *src)
{
	time_t now = time(NULL);
	uint32_t h = 0;
	const char *p;

	for (p = ifname; *p; p++)
		h = h * 31u + (uint8_t)*p;
	h ^= ((uint32_t)attack << 24) ^ ((uint32_t)src[0] << 16)
	     ^ ((uint32_t)src[1] << 8) ^ src[2];
	struct lag_alert_dedup *d = &lag_alert_dedup[h % LAG_ALERT_DEDUP_SLOTS];
	uint32_t thr = hsl_laguard_m.global.alert_threshold;

	if (thr == 0)
		thr = 5;

	if (d->used && !strcmp(d->ifname, ifname) && d->attack == attack
	    && !memcmp(d->src, src, 16) && now - d->ts < (time_t)thr)
		return false;

	d->used = true;
	snprintf(d->ifname, sizeof(d->ifname), "%s", ifname);
	d->attack = attack;
	memcpy(d->src, src, 16);
	d->ts = now;
	return true;
}

void hsl_laguard_alert_add(const char *ifname, uint8_t attack, uint8_t af,
			   uint8_t action_taken, uint8_t proto,
			   const uint8_t *src, const uint8_t *dst,
			   uint16_t src_port, uint16_t dst_port,
			   uint32_t pkt_len, uint64_t ts_ms)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	struct hsl_laguard_alert *a;
	uint16_t next;
	int z;

	(void)ts_ms;
	m->stats.alerts_seen++;

	if (!m->global.alert_enable) {
		m->stats.alerts_dropped++;
		return;
	}

	if (!ifname || !ifname[0])
		return;
	if (!lag_alert_dedup_ok(ifname, attack, src)) {
		m->stats.alerts_suppressed++;
		return;
	}

	next = (uint16_t)((m->alert_tail + 1) % HSL_LAGUARD_ALERT_RING);
	if (next == m->alert_head) {
		/* 队列满：丢最旧 */
		m->alert_head = (uint16_t)((m->alert_head + 1)
					   % HSL_LAGUARD_ALERT_RING);
		m->stats.alerts_dropped++;
	}

	a = &m->alert_ring[m->alert_tail];
	memset(a, 0, sizeof(*a));

	z = hsl_laguard_zone_of_if(ifname);
	if (z >= 0) {
		snprintf(a->zone, sizeof(a->zone), "%s",
			 hsl_laguard_zone_name(z) ?: "-");
		if (m->zones[z].profile >= 0)
			snprintf(a->profile, sizeof(a->profile), "%s",
				 hsl_laguard_profile_name(
					 m->zones[z].profile)
					 ?: "-");
	} else {
		snprintf(a->zone, sizeof(a->zone), "-");
	}

	a->ts = (double)time(NULL);
	snprintf(a->ifname, sizeof(a->ifname), "%s", ifname);
	a->attack = attack;
	a->af = af;
	a->action_taken = action_taken;
	a->proto = proto;
	memcpy(a->src, src, 16);
	memcpy(a->dst, dst, 16);
	a->src_port = src_port;
	a->dst_port = dst_port;
	a->pkt_len = pkt_len;

	m->alert_tail = next;

	/* 按攻击分类计数（只统计 HSL 真正收下的告警）。 */
	if (attack < HSL_LAGUARD_ATTACK_MAX)
		m->attack_alerts[attack]++;

	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"alert zone=%s atk=%s src=%u.%u.%u.%u if=%s",
		a->zone, hsl_laguard_attack_name(attack), src[0], src[1],
		src[2], src[3], ifname);
}

int hsl_laguard_alert_pop(struct hsl_laguard_alert *out)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;

	if (m->alert_head == m->alert_tail)
		return 0;
	*out = m->alert_ring[m->alert_head];
	m->alert_head = (uint16_t)((m->alert_head + 1) % HSL_LAGUARD_ALERT_RING);
	return 1;
}

void hsl_laguard_alert_clear(void)
{
	hsl_laguard_m.alert_head = hsl_laguard_m.alert_tail = 0;
	memset(lag_alert_dedup, 0, sizeof(lag_alert_dedup));
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE, "alert clear");
}

/* ---------------- 按攻击分类统计 ---------------- */

/*
 * 重新计算"哪些攻击至少在一个接口上使能"的聚合视图。
 *
 * 实现：遍历所有接口状态表的 applied_mask；同时记录每个攻击最近一次
 * 下发的动作，供 CLI 展示。
 */
static void lag_recompute_attack_any(void)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;
	int i, a;

	m->attack_enabled_any = 0;
	for (i = 0; i < m->n_ifs; i++) {
		struct hsl_laguard_if_state *st = &m->ifs[i];

		if (!st->used)
			continue;
		for (a = 0; a < HSL_LAGUARD_ATTACK_MAX; a++)
			if (st->applied_mask & (1u << a)) {
				m->attack_enabled_any |= (1u << a);
				m->attack_actions_any[a] = st->applied_actions[a];
			}
	}
}

void hsl_laguard_attack_alert_count(uint8_t attack)
{
	if (attack >= HSL_LAGUARD_ATTACK_MAX)
		return;
	hsl_laguard_m.attack_alerts[attack]++;
}

void hsl_laguard_attack_packets_set(uint8_t attack, uint64_t packets)
{
	if (attack >= HSL_LAGUARD_ATTACK_MAX)
		return;
	hsl_laguard_m.stats.attack[attack].packets = packets;
}

int hsl_laguard_attack_stats_get(uint8_t attack,
				 struct hsl_laguard_attack_stats *out)
{
	struct hsl_laguard_main *m = &hsl_laguard_m;

	if (!out || attack >= HSL_LAGUARD_ATTACK_MAX)
		return HSL_ERR_INVAL;

	out->packets = m->stats.attack[attack].packets;
	out->alerts = m->attack_alerts[attack];
	out->enabled = !!(m->attack_enabled_any & (1u << attack));
	out->actions = m->attack_actions_any[attack];
	return HSL_OK;
}

/* ---------------- 全局 / 统计 ---------------- */

int hsl_laguard_global_set(const struct hsl_laguard_global *g)
{
	if (!g)
		return HSL_ERR_INVAL;
	if (g->punt_mode > HSL_LAGUARD_PUNT_SOCKET)
		return HSL_ERR_INVAL;
	hsl_laguard_m.global = *g;
	HSL_LOG(HSL_DBG_LAGUARD | HSL_DBG_STATE,
		"global set hold=%u tombstone=%u alert=%u thr=%u punt=%u",
		g->hold_ms, g->tombstone_ms, g->alert_enable,
		g->alert_threshold, g->punt_mode);
	return HSL_OK;
}

void hsl_laguard_stats_get(struct hsl_laguard_stats *out)
{
	if (out)
		*out = hsl_laguard_m.stats;
}

void hsl_laguard_stats_reset(void)
{
	memset(&hsl_laguard_m.stats, 0, sizeof(hsl_laguard_m.stats));
	memset(hsl_laguard_m.attack_alerts, 0,
	       sizeof(hsl_laguard_m.attack_alerts));
}
