// SPDX-License-Identifier: GPL-2.0-or-later
#include <zebra.h>

#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>

#include "log.h"
#include "frr_pthread.h"

#include "hsl/hsl_acl.h"
#include "hsl/hsl_if.h"
#include "hsl/hsl_lag.h"
#include "hsl/hsl_mirror.h"
#include "hsl/hsl_packet.h"
#include "hsl/hsl_port_map.h"
#include "hsl/hsl_qos.h"
#include "zebra/zebra_hal_lib.h"
#include "zebra/zebra_dplane.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_acl_hal.h"
#include "zebra/zebra_switch_policy.h"

/*
 * HSL/HSAI 日志回调。
 *
 * 说明：VPP 模式下 l2-punt 上送回调运行在 vpp-sdk 的收包 pthread（非 FRR
 * 主线程）。libfrr 的 zlog 内部走 RCU/zlog TLS，非 FRR 线程直接 zlog 会在
 * rcu_read_lock() 处断言崩溃（vpp_pkt_cb -> HSL/HSAI 日志）。
 * 处理：首次在该线程打印日志时用 frr_pthread_non_controlled_startup()
 * 注册为 FRR 外部线程并初始化 zlog TLS，之后再 zlog_info 即安全。
 */
static pthread_t hsl_log_main_tid;
static bool hsl_log_main_tid_set;

static void hsl_lib_log(const char *msg)
{
	if (!hsl_log_main_tid_set) {
		hsl_log_main_tid = pthread_self();
		hsl_log_main_tid_set = true;
	}

	if (!pthread_equal(pthread_self(), hsl_log_main_tid)) {
		static __thread bool ext_registered;

		if (!ext_registered) {
			/* 注册外部线程（vpp-sdk 收包线程）以支持 zlog */
			(void)frr_pthread_non_controlled_startup(
				pthread_self(), "vpp-sdk-rx", "vpp-sdk-rx");
			zlog_tls_buffer_init();
			ext_registered = true;
		}
	}
	zlog_info("HSL-LIB: %s", msg);
}

static uint8_t hsl_acl_key_from_zebra(uint8_t key_type)
{
	switch (key_type) {
	case ZEBRA_ACL_KEY_MAC:
		return HSL_ACL_KEY_MAC;
	case ZEBRA_ACL_KEY_IPV4:
		return HSL_ACL_KEY_IPV4;
	case ZEBRA_ACL_KEY_MAC_IPV4:
		return HSL_ACL_KEY_MAC_IPV4;
	case ZEBRA_ACL_KEY_IPV6:
		return HSL_ACL_KEY_IPV6;
	case ZEBRA_ACL_KEY_MAC_IPV6:
		return HSL_ACL_KEY_MAC_IPV6;
	}
	return HSL_ACL_KEY_IPV4;
}

static uint8_t hsl_acl_dir_from_zebra(uint8_t dir)
{
	return dir == ZEBRA_ACL_DIR_INGRESS ? HSL_ACL_DIR_INGRESS
					    : HSL_ACL_DIR_EGRESS;
}

static bool parse_ipv4_prefix(const char *s, uint32_t *ip, uint8_t *len)
{
	char buf[64];
	char *slash;
	struct in_addr a;

	if (!s || !s[0] || !strcmp(s, "any"))
		return false;
	snprintf(buf, sizeof(buf), "%s", s);
	slash = strchr(buf, '/');
	if (slash) {
		*slash = '\0';
		*len = (uint8_t)atoi(slash + 1);
	} else {
		*len = 32;
	}
	if (inet_pton(AF_INET, buf, &a) != 1)
		return false;
	*ip = a.s_addr;
	return true;
}

static bool parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];

	if (!s || !s[0])
		return false;
	if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return false;
	for (size_t i = 0; i < 6; i++)
		mac[i] = (uint8_t)b[i];
	return true;
}

static uint8_t protocol_number(const char *s)
{
	if (!s || !s[0] || !strcmp(s, "any"))
		return 0;
	if (!strcmp(s, "tcp"))
		return 6;
	if (!strcmp(s, "udp"))
		return 17;
	if (!strcmp(s, "icmp"))
		return 1;
	return (uint8_t)atoi(s);
}

static void fill_match(struct hsl_acl_match *hm,
		       const struct zebra_policy_ace *ace)
{
	memset(hm, 0, sizeof(*hm));
	if (parse_ipv4_prefix(ace->src, &hm->src_ip, &hm->src_ip_len))
		hm->has_src_ip = true;
	if (parse_ipv4_prefix(ace->dst, &hm->dst_ip, &hm->dst_ip_len))
		hm->has_dst_ip = true;
	hm->protocol = protocol_number(ace->protocol);
	hm->has_protocol = hm->protocol != 0;
	if (ace->src_port) {
		hm->has_src_port = true;
		hm->src_port = ace->src_port;
	}
	if (ace->dst_port) {
		hm->has_dst_port = true;
		hm->dst_port = ace->dst_port;
	}
	if (parse_mac(ace->src_mac, hm->src_mac))
		hm->has_src_mac = true;
	if (parse_mac(ace->dst_mac, hm->dst_mac))
		hm->has_dst_mac = true;
	if (ace->vlan) {
		hm->has_vlan = true;
		hm->vlan = ace->vlan;
	}
	if (ace->ether_type) {
		hm->has_ether_type = true;
		hm->ether_type = ace->ether_type;
	}
}

void zebra_hal_lib_init(void)
{
	const char *dbg = getenv("FRR_HSL_DEBUG");
	const char *hsai_dbg = getenv("FRR_HSAI_DEBUG");

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SWITCH, "zebra_hal_lib_init");
	hsl_log_set_callback(hsl_lib_log);
	/*
	 * Keep the HSL API contract logs (table import/rule sync/bind,
	 * QoS policer/queue programming) visible by default.  The ACL/QoS
	 * regression consumes these lines; FRR_HSL_DEBUG can still override
	 * the mask for a quieter or more verbose build.
	 */
	hsl_debug_set(dbg ? dbg : "api");
	/* HSAI boundary debug defaults to all-on during development. */
	if (hsai_dbg)
		hsl_hsai_debug_set(hsai_dbg);
	hsl_acl_init();
	hsl_qos_init();
	hsl_lag_init();
	hsl_if_init();
	hsl_mirror_init();
	/*
	 * 物理端口集合在启动时固定：加载 SDK logic_port <-> ifindex 映射。
	 *
	 * 文件路径由板型 FLAG 决定（见 hsl_port_map.c）：
	 *   - VPP 版型（HSL_PORT_MAP_TPL_VPP）：src/hsai/port-mapping.json，
	 *     安装为 /etc/frr/port-mapping.json，hardware_model=docker-vpp；
	 *   - 非 VPP 版型：xnt_app/hsai/port-mapping.json。
	 * 启动后只允许 AGG 和 SVI 接口动态创建/删除。
	 */
	(void)hsl_port_map_load_default();
	hsl_packet_set_switch_mode(hsl_port_map_switch_mode() ==
						   HSL_SWITCH_MODE_ASIC
					   ? HSL_PACKET_MODE_ASIC
					   : HSL_PACKET_MODE_LINUX);
}

void zebra_hal_lib_fini(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SWITCH, "zebra_hal_lib_fini");
	hsl_acl_fini();
	hsl_qos_fini();
	hsl_lag_fini();
	hsl_mirror_fini();
}

/* port-mapping 端口同步创建到内核时使用的默认 MTU。 */
#define ZEBRA_PORT_KERNEL_SYNC_MTU 1500

static unsigned int port_kernel_total;
static unsigned int port_kernel_done;
static bool port_kernel_pending;
static bool port_kernel_synced;

struct port_kernel_sync_ctx {
	unsigned int total;
	unsigned int done;
};

static void port_kernel_sync_after_done(void)
{
	int ret;

	if (port_kernel_synced)
		return;
	port_kernel_synced = true;
	ret = hsl_port_map_sync_kernel_ifindexes();
	if (ret != HSL_OK)
		zlog_warn("zebra: port-mapping HSL ifindex sync result=%d "
			  "(ports keep partial mapping)",
			  ret);
	else
		zlog_info("zebra: port-mapping HSL ifindex sync completed");
}

/*
 * hsl_port_map_walk 回调：对每个显式命名端口检查内核同名 netdev，
 * 缺失时排队 DPLANE_OP_PORT_CREATE；已存在则直接计入已完成。
 */
static void port_kernel_sync_walk_cb(const struct hsl_port_map_entry_info *info,
				     void *arg)
{
	struct port_kernel_sync_ctx *ctx = arg;
	unsigned int idx;
	enum zebra_dplane_result res;

	if (!info || !info->explicit_name || !info->name || !info->name[0])
		return;
	ctx->total++;
	idx = if_nametoindex(info->name);
	if (idx) {
		zlog_info("zebra: port-mapping reuse kernel port %s ifindex=%u",
			  info->name, idx);
		ctx->done++;
		return;
	}
	res = dplane_port_create(info->name, ZEBRA_PORT_KERNEL_SYNC_MTU);
	if (res == ZEBRA_DPLANE_REQUEST_QUEUED) {
		zlog_info("zebra: port-mapping queue kernel port create %s",
			  info->name);
		return;
	}
	zlog_warn("zebra: port-mapping enqueue kernel port create %s failed "
		  "(result=%d)",
		  info->name, res);
	ctx->done++;
}

void zebra_hal_ports_kernel_sync(void)
{
	struct port_kernel_sync_ctx ctx = {0};

	port_kernel_total = 0;
	port_kernel_done = 0;
	port_kernel_pending = false;
	port_kernel_synced = false;

	hsl_port_map_walk(port_kernel_sync_walk_cb, &ctx);
	if (!ctx.total) {
		zlog_info("zebra: port-mapping has no explicit named ports, "
			  "skip kernel sync");
		return;
	}
	port_kernel_total = ctx.total;
	port_kernel_done = ctx.done;
	port_kernel_pending = port_kernel_done < port_kernel_total;
	zlog_info("zebra: port-mapping kernel sync start total=%u queued=%u",
		  port_kernel_total, port_kernel_total - port_kernel_done);
	if (!port_kernel_pending)
		port_kernel_sync_after_done();
}

void zebra_hal_port_kernel_done(const char *ifname, ifindex_t ifindex)
{
	if (!ifname)
		ifname = "-";
	if (ifindex && ifindex != IFINDEX_INTERNAL)
		zlog_info("zebra: port-mapping kernel port %s ready "
			  "ifindex=%u", ifname, ifindex);
	else
		zlog_warn("zebra: port-mapping kernel port %s unavailable, "
			  "keep HSL mapping", ifname);

	if (!port_kernel_pending)
		return;
	if (port_kernel_done < port_kernel_total)
		port_kernel_done++;
	if (port_kernel_done >= port_kernel_total) {
		port_kernel_pending = false;
		port_kernel_sync_after_done();
	}
}

static uint8_t hsl_acl_hw_class_id(uint16_t zebra_class)
{
	/* ctc_acl_property_t.class_id is uint8; keep the board value in 10..255. */
	if (zebra_class <= 255)
		return (uint8_t)zebra_class;
	return (uint8_t)((zebra_class % 246) + 10);
}

void zebra_hal_acl_group_create(const struct zebra_acl_hal_group *g)
{
	char table_name[HSL_ACL_QOS_NAME_LEN];

	if (!g || !g->group_id)
		return;
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL,
		      "acl group create id=%u key=%u dir=%u prio=%u",
		      g->group_id, g->key_type, g->direction, g->priority);
	if (hsl_acl_table_lookup_group(g->group_id))
		return;
	snprintf(table_name, sizeof(table_name), "%s/%s",
		 g->policy_name ? g->policy_name : "-",
		 g->direction == ZEBRA_ACL_DIR_INGRESS ? "in" : "out");
	(void)hsl_acl_table_create_ex(table_name, g->group_id, g->group_id,
				      hsl_acl_hw_class_id(g->port_class_id),
				      hsl_acl_key_from_zebra(g->key_type),
				      hsl_acl_dir_from_zebra(g->direction),
				      g->priority);
}

void zebra_hal_acl_group_install(uint32_t group_id)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL, "acl group install id=%u", group_id);
	if (hsl_acl_table_lookup_group(group_id))
		(void)hsl_acl_table_install(group_id);
}

void zebra_hal_acl_group_destroy(uint32_t group_id)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL, "acl group destroy id=%u", group_id);
	if (hsl_acl_table_lookup_group(group_id))
		(void)hsl_acl_table_destroy(group_id);
}

void zebra_hal_acl_entry_sync(const struct zebra_acl_group_dp *g,
			      struct zebra_policy_acl *acl,
			      const struct zebra_policy_map *pm)
{
	struct hsl_acl_rule *rules;
	uint16_t count = 0;

	if (!g || !acl || !pm || !hsl_acl_table_lookup_group(g->group_id))
		return;
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL, "acl entry sync group=%u policy=%s",
		      g->group_id, pm->name);
	rules = calloc(ZEBRA_POLICY_MAX_ACE, sizeof(*rules));
	if (!rules)
		return;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		const struct zebra_acl_dp_entry *e = &g->entries[i];
		struct hsl_acl_rule *r = &rules[count];
		struct hsl_qos_policer *pol;
		unsigned int ifindex;

		if (!e->used)
			continue;
		r->used = true;
		r->entry_id = e->entry_id;
		r->seq = e->seq;
		r->hw_priority = e->hw_priority;
		fill_match(&r->match, &e->ace);
		r->action.discard =
			e->action == ZEBRA_POLICY_ACTION_DENY;
		r->action.stats = true;
		r->action.stats_id = e->entry_id;
		if (pm->policer[0] &&
		    (pol = hsl_qos_policer_lookup(pm->policer))) {
			r->action.policer = true;
			r->action.policer_id = pol->policer_id;
		}
		if (pm->redirect[0]) {
			ifindex = if_nametoindex(pm->redirect);
			if (ifindex) {
				r->action.redirect = true;
				r->action.redirect_ifindex = ifindex;
			}
		}
		count++;
	}
	(void)hsl_acl_rule_sync(g->group_id, rules, count);
	free(rules);
}

void zebra_hal_acl_bind(const char *ifname, uint8_t direction,
			const struct zebra_acl_hal_group *g)
{
	unsigned int ifindex;

	if (!ifname || !g)
		return;
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL, "acl bind if=%s dir=%u group=%u",
		      ifname, direction, g->group_id);
	ifindex = if_nametoindex(ifname);
	(void)hsl_acl_bind(ifname, ifindex, hsl_acl_dir_from_zebra(direction),
			   g->group_id);
}

void zebra_hal_acl_unbind(const char *ifname, uint8_t direction,
			  uint32_t group_id)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_ACL, "acl unbind if=%s dir=%u group=%u",
		      ifname, direction, group_id);
	(void)group_id;
	(void)hsl_acl_unbind(ifname, hsl_acl_dir_from_zebra(direction));
}

static void zebra_hal_qos_sync_profiles(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_QOS, "qos sync profiles");
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
		struct zebra_policy_policer *p = &zebra_policy_policers[i];
		struct zebra_policy_scheduler *s = &zebra_policy_schedulers[i];
		struct zebra_policy_drop *d = &zebra_policy_drops[i];
		uint32_t id;

		if (p->used && !hsl_qos_policer_lookup(p->name))
			(void)hsl_qos_policer_create(
				p->name, HSL_CTC_QOS_POLICER_FLOW,
				HSL_CTC_INGRESS,
				HSL_CTC_QOS_POLICER_MODE_RFC2697, p->cir,
				p->cbs, p->eir, p->ebs, &id);
		if (s->used && !hsl_qos_sched_lookup(s->name))
			(void)hsl_qos_sched_set(
				s->name,
				s->mode == 0 ? HSL_CTC_QOS_SCHED_SP
					     : HSL_CTC_QOS_SCHED_DWRR,
				s->weight, s->pir);
		if (d->used && !hsl_qos_drop_lookup(d->name)) {
			uint32_t min_th[3], max_th[3];
			uint16_t prob[3];

			max_th[0] = d->green_max;
			max_th[1] = d->yellow_max;
			max_th[2] = d->red_max;
			min_th[0] = d->green_max / 4;
			min_th[1] = d->yellow_max / 4;
			min_th[2] = d->red_max / 4;
			prob[0] = d->green_prob;
			prob[1] = d->yellow_prob;
			prob[2] = d->red_prob;
			(void)hsl_qos_drop_set(d->name,
					       HSL_CTC_QUEUE_DROP_WRED, min_th,
					       max_th, prob);
		}
	}
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_DOMAIN; i++) {
		struct zebra_policy_domain *d = &zebra_policy_domains[i];
		struct hsl_qos_domain_map maps[8];

		if (!d->used)
			continue;
		for (uint8_t cos = 0; cos < 8; cos++) {
			maps[cos].cos = cos;
			maps[cos].tc = d->cos_tc[cos];
			maps[cos].color = d->cos_color[cos] ?
						  d->cos_color[cos] + 1
						: HSL_CTC_QOS_COLOR_GREEN;
		}
		(void)hsl_qos_domain_set(d->id, maps, 8);
	}
}

static void zebra_hal_qos_sync_port(struct zebra_policy_if *cfg)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_QOS, "qos sync port if=%s", cfg->ifname);
	uint32_t gport = if_nametoindex(cfg->ifname);
	struct zebra_policy_shape *sh;
	struct hsl_qos_policer *pol;

	if (cfg->trust[0]) {
		if (!strcmp(cfg->trust, "port"))
			(void)hsl_qos_port_set_trust(cfg->ifname, gport,
						     HSL_CTC_QOS_TRUST_PORT);
		else if (!strcmp(cfg->trust, "cos"))
			(void)hsl_qos_port_set_trust(cfg->ifname, gport,
						     HSL_CTC_QOS_TRUST_COS);
	}
	if (cfg->set_cos)
		(void)hsl_qos_port_set_cos(cfg->ifname, gport, cfg->set_cos);
	if (cfg->shape[0] &&
	    (sh = zebra_policy_shape_lookup(cfg->shape)))
		(void)hsl_qos_port_set_shape(cfg->ifname, gport, sh->pir);
	if (cfg->policer_in[0] &&
	    (pol = hsl_qos_policer_lookup(cfg->policer_in)))
		(void)hsl_qos_port_set_policer(cfg->ifname, gport,
					       HSL_CTC_INGRESS,
					       pol->policer_id);
	if (cfg->policer_out[0] &&
	    (pol = hsl_qos_policer_lookup(cfg->policer_out)))
		(void)hsl_qos_port_set_policer(cfg->ifname, gport,
					       HSL_CTC_EGRESS,
					       pol->policer_id);
	(void)hsl_qos_port_set_domain(cfg->ifname, gport, HSL_CTC_INGRESS,
				      cfg->domain);
	for (uint8_t q = 0; q < ZEBRA_POLICY_MAX_QUEUE; q++) {
		if (cfg->queue_red[q])
			(void)hsl_qos_port_set_queue_red(cfg->ifname, gport, q,
							 true);
		if (cfg->queue_sched[q][0])
			(void)hsl_qos_port_set_queue_sched(
				cfg->ifname, gport, q, cfg->queue_sched[q]);
		if (cfg->queue_drop[q][0])
			(void)hsl_qos_port_set_queue_drop(
				cfg->ifname, gport, q, cfg->queue_drop[q]);
		(void)hsl_qos_port_set_queue_map(cfg->ifname, gport, q, q,
						 HSL_CTC_QOS_COLOR_GREEN, 0);
	}
}

void zebra_hal_lib_sync(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_POLICY, "policy sync -> HSL/HAL");
	zebra_hal_qos_sync_profiles();
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++)
		if (zebra_policy_ifs[i].used && zebra_policy_ifs[i].ifname[0])
			zebra_hal_qos_sync_port(&zebra_policy_ifs[i]);
}
