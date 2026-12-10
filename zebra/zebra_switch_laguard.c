// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_laguard.c - 经典攻击防护 zebra 适配层
 *
 * 与 zebra_mirror_hsl.c 同构：
 *   - 本文件只做"翻译 + 错误码 + 查询"，不存业务规则；
 *   - 真正的对象与状态在 HSL（hsl_laguard.c）；
 *   - 所有下游调用都经过 HSL 的 hsl_laguard_* API。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, ...)，由
 *       "debug zebra hal laguard" 控制。
 */
#include <zebra.h>

#include "if.h"
#include "log.h"
#include "vrf.h"

#include "hsl/hsl_laguard.h"
#include "hsl/hsl_sdk_ctc.h"
#include "zebra/interface.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_laguard.h"

/* HSL 状态码 -> errno（与 zebra_mirror_hsl.c 的映射保持一致）。 */
static int laguard_hsl_errno(int ret)
{
	switch (ret) {
	case HSL_OK:
		return 0;
	case HSL_ERR_INVAL:
		return -EINVAL;
	case HSL_ERR_NOTSUP:
		return -EOPNOTSUPP;
	case HSL_ERR_NOENT:
		return -ENODEV;
	case HSL_ERR_NOMEM:
		return -ENOMEM;
	case HSL_ERR_EXIST:
		return -EEXIST;
	case HSL_ERR_BUSY:
		return -EBUSY;
	case HSL_ERR_SDK:
		return -EIO;
	case HSL_ERR_PARTIAL:
		return -EREMOTEIO;
	default:
		return -EIO;
	}
}

/*
 * 校验接口存在（zebra 视角）。
 *
 * 说明：必须存在，否则 SDK 侧也会因为找不到端口而失败；
 * 这里提前拦截给出更清晰的错误。
 */
static bool laguard_if_exists(const char *ifname)
{
	struct interface *ifp = ifname ? if_lookup_by_name(ifname, VRF_DEFAULT)
					: NULL;

	return ifp != NULL;
}

/* ---------------- 初始化 ---------------- */

void zebra_laguard_init(void)
{
	int rv;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "laguard init");
	hsl_laguard_init();

	/*
	 * 初始化 HSL→HSAI 边界：连接 VPP SDK、探测插件能力并注册
	 * 告警回调。插件缺失时返回 NOTSUP，降级为"只保存配置"。
	 */
	rv = hsl_sdk_ctc_laguard_init();
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "laguard HSAI init rv=%d", rv);
	if (rv != HSL_OK)
		zlog_info("LAGUARD: VPP laguard plugin unavailable "
			  "(rv=%d), configuration only", rv);
}

void zebra_laguard_fini(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "laguard fini");
	hsl_laguard_fini();
}

/* ---------------- profile ---------------- */

int zebra_laguard_profile_set(const char *name, const char *desc)
{
	int rv;

	if (!name || !name[0])
		return -EINVAL;

	rv = laguard_hsl_errno(hsl_laguard_profile_create(name));
	if (rv)
		return rv;
	if (desc)
		(void)hsl_laguard_profile_set_desc(hsl_laguard_profile_find(name),
						   desc);

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "profile set %s", name);
	return 0;
}

int zebra_laguard_profile_del(const char *name)
{
	int rv = laguard_hsl_errno(hsl_laguard_profile_delete(name));

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "profile del %s rv=%d", name, rv);
	return rv;
}

/* CLI 动作枚举 -> HSL 位图。 */
static uint16_t laguard_action_mask(int action)
{
	switch (action) {
	case ZEBRA_LAGUARD_ACT_DROP:
		return HSL_LAGUARD_ACT_DROP;
	case ZEBRA_LAGUARD_ACT_FORWARD_TO_CPU:
		return HSL_LAGUARD_ACT_FORWARD_TO_CPU;
	case ZEBRA_LAGUARD_ACT_COPY_TO_CPU:
		return HSL_LAGUARD_ACT_COPY_TO_CPU;
	case ZEBRA_LAGUARD_ACT_ALERT:
		return HSL_LAGUARD_ACT_ALERT;
	case ZEBRA_LAGUARD_ACT_DROP_ALERT:
		return HSL_LAGUARD_ACT_DROP | HSL_LAGUARD_ACT_ALERT;
	case ZEBRA_LAGUARD_ACT_COPY_ALERT:
		return HSL_LAGUARD_ACT_COPY_TO_CPU | HSL_LAGUARD_ACT_ALERT;
	case ZEBRA_LAGUARD_ACT_NONE:
	default:
		return HSL_LAGUARD_ACT_NONE;
	}
}

int zebra_laguard_profile_set_malformed(const char *name, int mal,
					bool enabled, int action)
{
	int idx, rv;
	uint16_t mask;

	if (mal < 0 || mal >= ZEBRA_LAGUARD_MAL_MAX)
		return -EINVAL;

	idx = hsl_laguard_profile_find(name);
	if (idx < 0)
		return -ENODEV;

	mask = laguard_action_mask(action);
	rv = laguard_hsl_errno(hsl_laguard_profile_set_rule(
		idx, (enum hsl_laguard_mal_type)mal, enabled, mask));

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD,
		      "profile %s malformed %s enabled=%d action=%s rv=%d",
		      name, zebra_laguard_mal_name(mal), enabled,
		      zebra_laguard_action_name(action), rv);
	return rv;
}

int zebra_laguard_profile_del_malformed(const char *name, int mal)
{
	return zebra_laguard_profile_set_malformed(name, mal, false,
						   ZEBRA_LAGUARD_ACT_NONE);
}

/* ---------------- zone ---------------- */

int zebra_laguard_zone_set(const char *name, int priority,
			   const char *profile)
{
	int idx, rv;

	if (!name || !name[0])
		return -EINVAL;

	rv = laguard_hsl_errno(hsl_laguard_zone_create(name));
	if (rv)
		return rv;
	idx = hsl_laguard_zone_find(name);

	if (priority > 0)
		rv = laguard_hsl_errno(
			hsl_laguard_zone_set_priority(idx, (uint16_t)priority));
	if (rv)
		return rv;

	if (profile && profile[0])
		rv = laguard_hsl_errno(
			hsl_laguard_zone_bind_profile(idx, profile));

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD,
		      "zone %s priority=%d profile=%s rv=%d", name, priority,
		      profile ? profile : "-", rv);
	return rv;
}

int zebra_laguard_zone_set_desc(const char *name, const char *desc)
{
	int idx = hsl_laguard_zone_find(name);
	int rv;

	if (idx < 0)
		return -ENODEV;
	rv = laguard_hsl_errno(hsl_laguard_zone_set_desc(idx, desc));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "zone %s description %s rv=%d",
		      name, desc ? desc : "", rv);
	return rv;
}

int zebra_laguard_zone_del(const char *name)
{
	int rv = laguard_hsl_errno(hsl_laguard_zone_delete(name));

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "zone del %s rv=%d", name, rv);
	return rv;
}

int zebra_laguard_zone_add_if(const char *zone, const char *ifname)
{
	int idx, rv;

	idx = hsl_laguard_zone_find(zone);
	if (idx < 0)
		return -ENODEV;
	if (!laguard_if_exists(ifname))
		return -ENODEV;

	rv = laguard_hsl_errno(hsl_laguard_zone_add_if(idx, ifname));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "zone %s add if %s rv=%d", zone,
		      ifname, rv);
	return rv;
}

int zebra_laguard_zone_del_if(const char *zone, const char *ifname)
{
	int idx, rv;

	idx = hsl_laguard_zone_find(zone);
	if (idx < 0)
		return -ENODEV;

	rv = laguard_hsl_errno(hsl_laguard_zone_del_if(idx, ifname));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "zone %s del if %s rv=%d", zone,
		      ifname, rv);
	return rv;
}

int zebra_laguard_zone_unbind_profile(const char *zone)
{
	int idx, rv;

	idx = hsl_laguard_zone_find(zone);
	if (idx < 0)
		return -ENODEV;
	rv = laguard_hsl_errno(hsl_laguard_zone_unbind_profile(idx));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "zone %s unbind profile rv=%d",
		      zone, rv);
	return rv;
}

/* ---------------- global ---------------- */

int zebra_laguard_global_set(const struct zebra_laguard_global *g)
{
	struct hsl_laguard_global hg;
	int rv;

	if (!g)
		return -EINVAL;

	memset(&hg, 0, sizeof(hg));
	hg.hold_ms = g->hold_ms;
	hg.tombstone_ms = g->tombstone_ms;
	hg.max_groups = g->max_groups;
	hg.max_frag_per_group = g->max_frag_per_group;
	hg.mtu_limit = g->mtu_limit;
	hg.alert_enable = g->alert_enable;
	hg.alert_threshold = g->alert_threshold;
	hg.punt_mode = g->punt_mode ? HSL_LAGUARD_PUNT_SOCKET
				    : HSL_LAGUARD_PUNT_DROP;

	rv = laguard_hsl_errno(hsl_laguard_global_set(&hg));
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "global set rv=%d", rv);
	return rv;
}

int zebra_laguard_global_get(struct zebra_laguard_global *g)
{
	if (!g)
		return -EINVAL;
	g->hold_ms = hsl_laguard_m.global.hold_ms;
	g->tombstone_ms = hsl_laguard_m.global.tombstone_ms;
	g->max_groups = hsl_laguard_m.global.max_groups;
	g->max_frag_per_group = hsl_laguard_m.global.max_frag_per_group;
	g->mtu_limit = hsl_laguard_m.global.mtu_limit;
	g->alert_enable = hsl_laguard_m.global.alert_enable;
	g->alert_threshold = hsl_laguard_m.global.alert_threshold;
	g->punt_mode = hsl_laguard_m.global.punt_mode == HSL_LAGUARD_PUNT_SOCKET;
	return 0;
}

/* ---------------- 查询 ---------------- */

int zebra_laguard_profile_dump(struct zebra_laguard_profile_row *rows, size_t *n)
{
	int i, cnt = 0;

	if (!rows || !n)
		return -EINVAL;

	for (i = 0; i < HSL_LAGUARD_MAX_PROFILES; i++) {
		struct hsl_laguard_profile *p = &hsl_laguard_m.profiles[i];
		int t;

		if (!p->used)
			continue;
		memset(&rows[cnt], 0, sizeof(rows[cnt]));
		snprintf(rows[cnt].name, sizeof(rows[cnt].name), "%s", p->name);
		snprintf(rows[cnt].desc, sizeof(rows[cnt].desc), "%s", p->desc);
		rows[cnt].refcount = p->refcount;
		for (t = 0; t < HSL_LAGUARD_MAL_MAX; t++)
			if (p->rule[t].enabled)
				rows[cnt].enabled_count++;
		cnt++;
	}
	*n = (size_t)cnt;
	return 0;
}

int zebra_laguard_profile_malformed_get(const char *name, int mal,
					uint8_t *enabled, uint32_t *actions)
{
	int idx = hsl_laguard_profile_find(name);
	uint16_t a = 0;
	uint8_t e = 0;
	int rv;

	if (idx < 0)
		return -ENODEV;
	rv = hsl_laguard_profile_get_rule(idx, (enum hsl_laguard_mal_type)mal,
					  &e, &a);
	if (rv)
		return laguard_hsl_errno(rv);
	if (enabled)
		*enabled = e;
	if (actions)
		*actions = a;
	return 0;
}

int zebra_laguard_zone_dump(struct zebra_laguard_zone_row *rows, size_t *n)
{
	int i, cnt = 0;

	if (!rows || !n)
		return -EINVAL;

	for (i = 0; i < HSL_LAGUARD_MAX_ZONES; i++) {
		struct hsl_laguard_zone *z = &hsl_laguard_m.zones[i];
		int j;

		if (!z->used)
			continue;
		memset(&rows[cnt], 0, sizeof(rows[cnt]));
		snprintf(rows[cnt].name, sizeof(rows[cnt].name), "%s", z->name);
		snprintf(rows[cnt].desc, sizeof(rows[cnt].desc), "%s", z->desc);
		rows[cnt].priority = z->priority;
		if (z->profile >= 0)
			snprintf(rows[cnt].profile, sizeof(rows[cnt].profile),
				 "%s", hsl_laguard_profile_name(z->profile));
		rows[cnt].if_count = z->if_count;
		for (j = 0; j < z->if_count && j < 64; j++)
			snprintf(rows[cnt].interfaces[j], IFNAMSIZ, "%s",
				 z->interfaces[j]);
		cnt++;
	}
	*n = (size_t)cnt;
	return 0;
}

int zebra_laguard_zone_get(const char *name, struct zebra_laguard_zone_row *row)
{
	int idx = hsl_laguard_zone_find(name);
	struct hsl_laguard_zone *z;
	int j;

	if (idx < 0 || !row)
		return -ENODEV;
	z = &hsl_laguard_m.zones[idx];
	memset(row, 0, sizeof(*row));
	snprintf(row->name, sizeof(row->name), "%s", z->name);
	snprintf(row->desc, sizeof(row->desc), "%s", z->desc);
	row->priority = z->priority;
	if (z->profile >= 0)
		snprintf(row->profile, sizeof(row->profile), "%s",
			 hsl_laguard_profile_name(z->profile));
	row->if_count = z->if_count;
	for (j = 0; j < z->if_count && j < 64; j++)
		snprintf(row->interfaces[j], IFNAMSIZ, "%s", z->interfaces[j]);
	return 0;
}

int zebra_laguard_alert_drain(struct zebra_laguard_alert_row *rows, size_t *n)
{
	struct hsl_laguard_alert a;
	int cnt = 0;

	if (!rows || !n)
		return -EINVAL;

	/* 触发一次 SDK 非阻塞轮询，把新到事件送进 HSL 队列。 */
	hsl_sdk_ctc_laguard_alert_poll();

	while (cnt < 256 && hsl_laguard_alert_pop(&a)) {
		struct zebra_laguard_alert_row *r = &rows[cnt];

		memset(r, 0, sizeof(*r));
		r->ts = a.ts;
		snprintf(r->zone, sizeof(r->zone), "%s", a.zone);
		snprintf(r->profile, sizeof(r->profile), "%s", a.profile);
		snprintf(r->ifname, sizeof(r->ifname), "%s", a.ifname);
		r->attack = a.attack;
		r->proto = a.proto;
		r->af = a.af;
		memcpy(r->src, a.src, 16);
		memcpy(r->dst, a.dst, 16);
		r->src_port = a.src_port;
		r->dst_port = a.dst_port;
		r->pkt_len = a.pkt_len;
		cnt++;
	}
	*n = (size_t)cnt;
	return 0;
}

int zebra_laguard_if_effective(const char *ifname, int *mal_enabled,
			       uint32_t *actions)
{
	int z;

	if (!ifname)
		return -ENODEV;
	z = hsl_laguard_zone_of_if(ifname);
	if (z < 0) {
		if (mal_enabled)
			*mal_enabled = 0;
		if (actions)
			*actions = 0;
		return -ENODEV;
	}
	if (actions) {
		int i;

		*actions = 0;
		for (i = 0; i < HSL_LAGUARD_MAX_IFS; i++)
			if (hsl_laguard_m.ifs[i].used
			    && !strcmp(hsl_laguard_m.ifs[i].ifname, ifname)) {
				*actions = hsl_laguard_m.ifs[i].applied_mask;
				break;
			}
	}
	if (mal_enabled)
		*mal_enabled = 1;
	return 0;
}

void zebra_laguard_stats_get(uint64_t *apply_ok, uint64_t *apply_fail,
			     uint64_t *alerts_seen, uint64_t *alerts_suppressed,
			     uint64_t *alerts_dropped, uint64_t *punt_received)
{
	struct hsl_laguard_stats st;

	hsl_laguard_stats_get(&st);
	if (apply_ok)
		*apply_ok = st.apply_ok;
	if (apply_fail)
		*apply_fail = st.apply_fail;
	if (alerts_seen)
		*alerts_seen = st.alerts_seen;
	if (alerts_suppressed)
		*alerts_suppressed = st.alerts_suppressed;
	if (alerts_dropped)
		*alerts_dropped = st.alerts_dropped;
	if (punt_received)
		*punt_received = st.punt_received;
}

/* ---------------- 按攻击分类统计 ---------------- */

/*
 * 从 VPP 拉取全部检测点的命中计数并写入 HSL。
 *
 * 说明：
 *   - 只在 show 之前调用，不注册常驻定时器；
 *   - 插件计数是累加值，因此拉取结果可以直接覆盖 HSL 中的快照；
 *   - 插件/SDK 不可用时返回错误，但不清零已有数据（避免误报"归零"）。
 */
int zebra_laguard_attack_stats_sync(void)
{
	uint64_t pkt[HSL_LAGUARD_ATTACK_MAX] = {0};
	int rv, a;

	/*
	 * 先触发一次非阻塞告警轮询：
	 * 插件的告警事件是异步到达的，若统计前不 poll，
	 * 刚产生的告警还停留在 SDK 队列里，会表现为 alerts 偏小。
	 */
	hsl_sdk_ctc_laguard_alert_poll();

	rv = hsl_sdk_ctc_laguard_attack_stats(pkt);
	if (rv != HSL_OK) {
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD,
			      "attack stats sync failed rv=%d", rv);
		return rv;
	}

	for (a = 0; a < HSL_LAGUARD_ATTACK_MAX; a++)
		hsl_laguard_attack_packets_set((uint8_t)a, pkt[a]);

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_LAGUARD, "attack stats synced");
	return 0;
}

int zebra_laguard_attack_stats_get(uint8_t attack,
				   struct zebra_laguard_attack_row *out)
{
	struct hsl_laguard_attack_stats st;
	int rv;

	if (!out)
		return -EINVAL;
	rv = hsl_laguard_attack_stats_get(attack, &st);
	if (rv)
		return laguard_hsl_errno(rv);
	out->packets = st.packets;
	out->alerts = st.alerts;
	out->enabled = st.enabled;
	out->actions = st.actions;
	return 0;
}


/* ---------------- 攻击类别（展示口径） ---------------- */

/*
 * 类别描述表。名字用于 CLI 与 show；help 用于分发的帮助文本。
 * 与 HSL 的 9 个检测组只是"多对一"关系，不改变 HSL 的状态。
 */
/*
 * 类别名表。顺序与 enum zebra_laguard_category 一致。
 * 帮助文本由 CLI 的 DEFPY 提供（不能在此处拼装），这里只维护名字。
 */
static const char *const laguard_cat_names[ZLG_CAT_MAX] = {
	[ZLG_CAT_LAND] = "land",
	[ZLG_CAT_PING_OF_DEATH] = "ping-of-death",
	[ZLG_CAT_TEARDROP] = "teardrop",
	[ZLG_CAT_FRAG_ANOMALY] = "frag-anomaly",
	[ZLG_CAT_JUMBO] = "jumbo",
	[ZLG_CAT_SMURF] = "smurf",
	[ZLG_CAT_FRAGGLE] = "fraggle",
	[ZLG_CAT_ICMP] = "icmp",
};

/*
 * HSL 检测组索引 -> 组名（与 hsl_laguard_mal_type 同序）。
 *
 * 这里维护一份字面量表，而不是调用 hsl_laguard_mal_name()：
 * 后者返回 HSL 内部静态表的指针，跨编译单元使用时若对象布局不一致
 * 会出现非法指针（实测曾导致 snprintf 崩溃）。
 */
static const char *const laguard_hsl_group_names[HSL_LAGUARD_MAL_MAX] = {
	"land", "land-port", "ping-of-death", "jumbo", "smurf",
	"fraggle", "teardrop", "frag-anomaly", "icmp",
};

/* 类别 -> HSL 检测组（以 -1 结尾）。 */
static const int laguard_cat_groups[ZLG_CAT_MAX][3] = {
	[ZLG_CAT_LAND] = { HSL_LAGUARD_MAL_LAND, HSL_LAGUARD_MAL_LAND_PORT,
			   -1 },
	[ZLG_CAT_PING_OF_DEATH] = { HSL_LAGUARD_MAL_PING_OF_DEATH, -1, -1 },
	[ZLG_CAT_TEARDROP] = { HSL_LAGUARD_MAL_TEARDROP, -1, -1 },
	[ZLG_CAT_FRAG_ANOMALY] = { HSL_LAGUARD_MAL_FRAG_ANOMALY, -1, -1 },
	[ZLG_CAT_JUMBO] = { HSL_LAGUARD_MAL_JUMBO, -1, -1 },
	[ZLG_CAT_SMURF] = { HSL_LAGUARD_MAL_SMURF, -1, -1 },
	[ZLG_CAT_FRAGGLE] = { HSL_LAGUARD_MAL_FRAGGLE, -1, -1 },
	[ZLG_CAT_ICMP] = { HSL_LAGUARD_MAL_ICMP, -1, -1 },
};

/*
 * 原子检测点 -> 类别（编号与 vpp_sdk_laguard_attack_t 一致）：
 *   0 land, 1 land-v6, 2 land-port
 *   3 ping-of-death, 4 ping-of-death-v6
 *   5 jumbo-option, 6 oversize, 7 trailing-bytes
 *   8 smurf-broadcast, 9 smurf-255, 12 smurf-echo6
 *  10 fraggle-broadcast, 11 fraggle-mcast, 13 udp-port-zero
 *  14 teardrop, 15 teardrop-v6, 16..22 frag-*
 *  23 icmp-reflect, 24 icmp-amp-limit, 25 icmp-err-malformed
 *  26 ipproto-reserved（暂不归类）
 */
static const signed char laguard_attack_cat[ZEBRA_LAGUARD_ATTACK_MAX] = {
	[0] = ZLG_CAT_LAND,
	[1] = ZLG_CAT_LAND,
	[2] = ZLG_CAT_LAND,
	[3] = ZLG_CAT_PING_OF_DEATH,
	[4] = ZLG_CAT_PING_OF_DEATH,
	[5] = ZLG_CAT_JUMBO,
	[6] = ZLG_CAT_JUMBO,
	[7] = ZLG_CAT_JUMBO,
	[8] = ZLG_CAT_SMURF,
	[9] = ZLG_CAT_SMURF,
	[10] = ZLG_CAT_FRAGGLE,
	[11] = ZLG_CAT_FRAGGLE,
	[12] = ZLG_CAT_SMURF,
	[13] = ZLG_CAT_FRAGGLE,
	[14] = ZLG_CAT_TEARDROP,
	[15] = ZLG_CAT_TEARDROP,
	[16] = ZLG_CAT_FRAG_ANOMALY,
	[17] = ZLG_CAT_FRAG_ANOMALY,
	[18] = ZLG_CAT_FRAG_ANOMALY,
	[19] = ZLG_CAT_FRAG_ANOMALY,
	[20] = ZLG_CAT_FRAG_ANOMALY,
	[21] = ZLG_CAT_FRAG_ANOMALY,
	[22] = ZLG_CAT_FRAG_ANOMALY,
	[23] = ZLG_CAT_ICMP,
	[24] = ZLG_CAT_ICMP,
	[25] = ZLG_CAT_ICMP,
	[26] = -1,
};

const char *zebra_laguard_hsl_group_name(int group)
{
	if (group < 0 || group >= HSL_LAGUARD_MAL_MAX)
		return NULL;
	return laguard_hsl_group_names[group];
}

const char *zebra_laguard_cat_name(enum zebra_laguard_category cat)
{
	if ((int)cat < 0 || cat >= ZLG_CAT_MAX)
		return "unknown";
	return laguard_cat_names[cat];
}

int zebra_laguard_cat_from_name(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < ZLG_CAT_MAX; i++)
		if (!strcmp(name, laguard_cat_names[i]))
			return i;

	/* 不做旧名兼容：CLI 枚举只接受 7 个类别名，
	 * 旧写法（teardrop / frag-anomaly / land-port）在解析阶段即被拒绝。 */
	return -1;
}

int zebra_laguard_cat_expand(enum zebra_laguard_category cat, int *out,
			     int max)
{
	int i, n = 0;

	if ((int)cat < 0 || cat >= ZLG_CAT_MAX || !out || max <= 0)
		return 0;

	for (i = 0; i < 3; i++) {
		int g = laguard_cat_groups[cat][i];

		if (g < 0 || n >= max)
			break;
		out[n++] = g;
	}
	return n;
}

int zebra_laguard_attack_cat_of_attack(int attack)
{
	if (attack < 0 || attack >= ZEBRA_LAGUARD_ATTACK_MAX)
		return -1;
	return laguard_attack_cat[attack];
}

const char *zebra_laguard_attack_cat_name(int attack)
{
	int c = zebra_laguard_attack_cat_of_attack(attack);

	if (c < 0)
		return "-";
	return laguard_cat_names[c];
}

/* ---------------- 名称工具 ---------------- */

/*
 * HSL 动作位图 -> 可读名称。
 *
 * 说明：CLI 的 zebra_laguard_action_name() 接收的是 CLI 枚举，
 * 而统计里的 actions 是 HSL 位图，两者不能混用。
 */
const char *zebra_laguard_action_mask_name(uint16_t mask)
{
	switch (mask) {
	case 0:
		return "count";
	case HSL_LAGUARD_ACT_DROP:
		return "drop";
	case HSL_LAGUARD_ACT_ALERT:
		return "alert";
	case HSL_LAGUARD_ACT_DROP | HSL_LAGUARD_ACT_ALERT:
		return "drop-alert";
	case HSL_LAGUARD_ACT_FORWARD_TO_CPU:
		return "forward-to-cpu";
	case HSL_LAGUARD_ACT_COPY_TO_CPU:
		return "copy-to-cpu";
	default:
		return "other";
	}
}

const char *zebra_laguard_attack_name(int attack)
{
	return hsl_laguard_attack_name(attack);
}

/* 查询某接口某攻击已下发的动作位（0 表示未下发）。 */
int zebra_laguard_if_rule_get(const char *ifname, int attack,
			      uint16_t *actions)
{
	int i;

	if (!actions)
		return -EINVAL;
	*actions = 0;
	if (attack < 0 || attack >= HSL_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	for (i = 0; i < HSL_LAGUARD_MAX_IFS; i++)
		if (hsl_laguard_m.ifs[i].used
		    && !strcmp(hsl_laguard_m.ifs[i].ifname, ifname)) {
			*actions = hsl_laguard_m.ifs[i].applied_actions[attack];
			return 0;
		}
	return -ENODEV;
}

const char *zebra_laguard_mal_name(int mal)
{
	return hsl_laguard_mal_name(mal);
}

int zebra_laguard_mal_from_name(const char *s)
{
	return hsl_laguard_mal_from_name(s);
}

const char *zebra_laguard_action_name(int action)
{
	switch (action) {
	case ZEBRA_LAGUARD_ACT_NONE:
		return "none";
	case ZEBRA_LAGUARD_ACT_DROP:
		return "drop";
	case ZEBRA_LAGUARD_ACT_FORWARD_TO_CPU:
		return "forward-to-cpu";
	case ZEBRA_LAGUARD_ACT_COPY_TO_CPU:
		return "copy-to-cpu";
	case ZEBRA_LAGUARD_ACT_ALERT:
		return "alert";
	case ZEBRA_LAGUARD_ACT_DROP_ALERT:
		return "drop+alert";
	case ZEBRA_LAGUARD_ACT_COPY_ALERT:
		return "copy+alert";
	default:
		return "?";
	}
}

/*
 * 告警轮询：把 HSL 队列里的告警取出来并 zlog_warn。
 *
 * 由 zebra 的主循环或定时器周期调用（见 zebra_laguard_timer）。
 */
void zebra_laguard_alert_poll(void)
{
	struct zebra_laguard_alert_row rows[64];
	size_t n = 0, i;

	/* 先把 SDK 侧已到达的告警事件取进 HSL，再排空 HSL 队列。 */
	hsl_sdk_ctc_laguard_alert_poll();
	zebra_laguard_alert_drain(rows, &n);
	for (i = 0; i < n; i++) {
		struct zebra_laguard_alert_row *r = &rows[i];

		zlog_warn("LAGUARD[%s/%s] attack=%s %s %u.%u.%u.%u:%u -> "
			  "port %u len=%u",
			  r->zone, r->profile,
			  hsl_laguard_attack_name(r->attack), r->ifname,
			  r->src[0], r->src[1], r->src[2], r->src[3],
			  r->src_port, r->dst_port, r->pkt_len);
	}
}
