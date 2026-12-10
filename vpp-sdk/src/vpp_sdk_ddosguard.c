/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_ddosguard.c - ddosguard 业务层
 *
 * 职责：影子状态、幂等、reconcile、告警队列 poll、名称工具。
 * 不直接调用 vapi_*，只调用 vpp_sdk.c 中的薄封装。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_util.h"

struct vpp_sdk_ddosguard_caps vpp_sdk_ddosguard_caps;
struct vpp_sdk_ddosguard_shadow vpp_sdk_ddosguard_shadow;

static const char *attack_names[VPP_SDK_DDOSGUARD_N_ATTACKS] = {
	"syn-flood-dst", "udp-flood-dst", "icmp-flood-dst",
	"tcp-flags-flood-dst", "amplify-resp-flood", "src-flood",
	"conn-rate-src", "udp-port-flood-dst", "mixed-flood-dst",
	"frag-flood-dst", "ip-proto-flood-dst",
};

const char *
vpp_sdk_ddosguard_attack_name(int attack)
{
	return (attack >= 0 && attack < VPP_SDK_DDOSGUARD_N_ATTACKS) ?
		attack_names[attack] : "unknown";
}

int
vpp_sdk_ddosguard_attack_from_name(const char *name)
{
	int i;
	if (!name)
		return -1;
	for (i = 0; i < VPP_SDK_DDOSGUARD_N_ATTACKS; i++)
		if (!strcmp(name, attack_names[i]))
			return i;
	return -1;
}

int
vpp_sdk_ddosguard_action_classify(uint8_t actions)
{
	int n = !!(actions & VPP_SDK_DDOSGUARD_ACTION_DROP) +
		!!(actions & VPP_SDK_DDOSGUARD_ACTION_BLOCK) +
		!!(actions & VPP_SDK_DDOSGUARD_ACTION_LIMIT) +
		!!(actions & VPP_SDK_DDOSGUARD_ACTION_COPY_TO_CPU);
	if (actions & ~VPP_SDK_DDOSGUARD_ACTION_ALL)
		return -1;
	return n > 1 ? -1 : 0;
}

/* 解析 "addr/prefix"，af=4/6，plen 为前缀长度 */
int
vpp_sdk_ddosguard_parse_prefix(const char *prefix, uint8_t *af, uint8_t *plen,
			       uint8_t addr[16])
{
	char buf[128], *slash;
	int len;

	if (!prefix || strlen(prefix) >= sizeof(buf))
		return -EINVAL;
	snprintf(buf, sizeof(buf), "%s", prefix);
	slash = strrchr(buf, '/');
	len = slash ? atoi(slash + 1) : -1;
	if (slash)
		*slash = '\0';
	memset(addr, 0, 16);
	if (strchr(buf, ':')) {
		if (inet_pton(AF_INET6, buf, addr) != 1)
			return -EINVAL;
		*af = 6;
		if (len < 0)
			len = 128;
		if (len > 128)
			return -EINVAL;
	} else {
		uint32_t a4;
		if (inet_pton(AF_INET, buf, &a4) != 1)
			return -EINVAL;
		memcpy(addr, &a4, 4);
		*af = 4;
		if (len < 0)
			len = 32;
		if (len > 32)
			return -EINVAL;
	}
	*plen = (uint8_t) len;
	return 0;
}

static void shadow_init(void);

bool
vpp_sdk_ddosguard_available(void)
{
	shadow_init();
	return vpp_sdk_ddosguard_caps.all_ok;
}

/* 影子初始化（默认值与插件 init 对齐） */
static void
shadow_init(void)
{
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;
	int i;

	if (sh->inited)
		return;
	memset(sh, 0, sizeof(*sh));
	sh->global.enforce = VPP_SDK_DDOSGUARD_ENFORCE_OFF;
	sh->global.alert_rate_per_s = 100;
	sh->global.max_blocks = 16384;
	sh->global.limit_pps_src = 1000;
	sh->global.limit_pps_victim = 20000;
	sh->global.rule_ttl_s = 60;
	sh->global.copy_pps = 1000;
	for (i = 0; i < VPP_SDK_DDOSGUARD_N_ATTACKS; i++) {
		sh->attacks[i].attack = i;
		sh->attacks[i].enabled = 1;
		sh->attacks[i].actions = VPP_SDK_DDOSGUARD_ACTION_ALERT;
		sh->attacks[i].threshold_pps = 10000;
		sh->attacks[i].window_ms = 1000;
		sh->attacks[i].block_time_s = 300;
	}
	sh->attacks[VPP_SDK_DDOSGUARD_ATTACK_UDP_FLOOD_DST].threshold_pps = 20000;
	sh->attacks[VPP_SDK_DDOSGUARD_ATTACK_CONN_RATE_SRC].threshold_pps = 1000;
	sh->inited = true;
}

static int
guard_ok(void)
{
	shadow_init();
	return vpp_sdk_ddosguard_caps.all_ok ? 0 : -ENOSYS;
}

static int
find_if(const char *ifname, uint32_t sw_if_index,
	struct vpp_sdk_ddosguard_if **out)
{
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;

	if (ifname) {
		struct vpp_port *p = vpp_sdk_find_port(ifname);
		if (!p)
			return -ENODEV;
		sw_if_index = p->sw_if_index;
	}
	if (sw_if_index >= 256)
		return -ENODEV;
	*out = &sh->ifs[sw_if_index];
	(*out)->sw_if_index = sw_if_index;
	return 0;
}

int
vpp_sdk_ddosguard_if_set(const char *ifname, uint32_t sw_if_index,
			 int enabled, int block_allowed)
{
	struct vpp_sdk_ddosguard_if *ifcfg;
	int rv = guard_ok();
	if (rv)
		return rv;
	rv = find_if(ifname, sw_if_index, &ifcfg);
	if (rv)
		return rv;
	if (ifcfg->enabled == !!enabled &&
	    ifcfg->block_allowed == !!block_allowed)
		return 0;
	rv = vpp_sdk_ddosguard_api_if_set(ifcfg->sw_if_index, enabled,
					  block_allowed);
	if (rv == 0) {
		ifcfg->enabled = !!enabled;
		ifcfg->block_allowed = !!block_allowed;
	}
	return rv;
}

int
vpp_sdk_ddosguard_if_get(const char *ifname, uint32_t sw_if_index,
			 struct vpp_sdk_ddosguard_if *out)
{
	struct vpp_sdk_ddosguard_if *ifcfg;
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!out)
		return -EINVAL;
	rv = find_if(ifname, sw_if_index, &ifcfg);
	if (rv)
		return rv;
	return vpp_sdk_ddosguard_api_if_get(ifcfg->sw_if_index, out);
}

int
vpp_sdk_ddosguard_attack_set(int attack,
			     const struct vpp_sdk_ddosguard_attack *cfg)
{
	struct vpp_sdk_ddosguard_attack *cur;
	int rv = guard_ok();
	if (rv)
		return rv;
	if (attack < 0 || attack >= VPP_SDK_DDOSGUARD_N_ATTACKS || !cfg)
		return -EINVAL;
	if (vpp_sdk_ddosguard_action_classify(cfg->actions) < 0)
		return -EINVAL;
	cur = &vpp_sdk_ddosguard_shadow.attacks[attack];
	if (cur->enabled == cfg->enabled && cur->actions == cfg->actions &&
	    cur->threshold_pps == cfg->threshold_pps &&
	    cur->window_ms == cfg->window_ms &&
	    cur->block_time_s == cfg->block_time_s)
		return 0;
	rv = vpp_sdk_ddosguard_api_attack_set(cfg);
	if (rv == 0)
		*cur = *cfg;
	return rv;
}

int
vpp_sdk_ddosguard_attack_get(int attack,
			     struct vpp_sdk_ddosguard_attack *out)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	if (attack < 0 || attack >= VPP_SDK_DDOSGUARD_N_ATTACKS || !out)
		return -EINVAL;
	return vpp_sdk_ddosguard_api_attack_get(attack, out);
}

int
vpp_sdk_ddosguard_attack_dump(vpp_sdk_ddosguard_attack_cb_t cb, void *arg)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!cb)
		return -EINVAL;
	return vpp_sdk_ddosguard_api_attack_dump(cb, arg);
}

int
vpp_sdk_ddosguard_victim_add(const char *prefix, uint32_t table_id)
{
	struct vpp_sdk_ddosguard_shadow *sh;
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	int i;
	if (rv)
		return rv;
	rv = vpp_sdk_ddosguard_parse_prefix(prefix, &af, &plen, addr);
	if (rv)
		return rv;
	sh = &vpp_sdk_ddosguard_shadow;
	for (i = 0; i < (int) sh->n_victims; i++)
		if (!strcmp(sh->victims[i], prefix))
			return 0;
	rv = vpp_sdk_ddosguard_api_victim_add_del(1, af, plen, table_id, addr);
	if (rv == 0 && sh->n_victims < VPP_SDK_DDOSGUARD_MAX_VICTIMS)
		snprintf(sh->victims[sh->n_victims++], 64, "%s", prefix);
	return rv;
}

int
vpp_sdk_ddosguard_victim_del(const char *prefix, uint32_t table_id)
{
	struct vpp_sdk_ddosguard_shadow *sh;
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	int i, found = -1;
	if (rv)
		return rv;
	rv = vpp_sdk_ddosguard_parse_prefix(prefix, &af, &plen, addr);
	if (rv)
		return rv;
	sh = &vpp_sdk_ddosguard_shadow;
	for (i = 0; i < (int) sh->n_victims; i++)
		if (!strcmp(sh->victims[i], prefix))
			found = i;
	if (found < 0)
		return 0;
	rv = vpp_sdk_ddosguard_api_victim_add_del(0, af, plen, table_id, addr);
	if (rv == 0) {
		for (i = found; i + 1 < (int) sh->n_victims; i++)
			snprintf(sh->victims[i], 64, "%s", sh->victims[i + 1]);
		sh->n_victims--;
	}
	return rv;
}

int
vpp_sdk_ddosguard_prefix_add(int kind, const char *prefix, uint32_t table_id)
{
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	if (rv)
		return rv;
	if (kind < 0 || kind >= 4)
		return -EINVAL;
	rv = vpp_sdk_ddosguard_parse_prefix(prefix, &af, &plen, addr);
	if (rv)
		return rv;
	return vpp_sdk_ddosguard_api_prefix_add_del(1, kind, af, plen, table_id,
						    addr);
}

int
vpp_sdk_ddosguard_prefix_del(int kind, const char *prefix, uint32_t table_id)
{
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	if (rv)
		return rv;
	if (kind < 0 || kind >= 4)
		return -EINVAL;
	rv = vpp_sdk_ddosguard_parse_prefix(prefix, &af, &plen, addr);
	if (rv)
		return rv;
	return vpp_sdk_ddosguard_api_prefix_add_del(0, kind, af, plen, table_id,
						    addr);
}

int
vpp_sdk_ddosguard_block_add(const char *addr_str, uint32_t table_id,
			    uint32_t timeout_s, int manual)
{
	struct vpp_sdk_ddosguard_shadow *sh;
	struct vpp_sdk_ddosguard_block b;
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	int i;
	if (rv)
		return rv;
	rv = vpp_sdk_ddosguard_parse_prefix(addr_str, &af, &plen, addr);
	if (rv)
		return rv;
	memset(&b, 0, sizeof(b));
	b.af = af;
	b.plen = plen;
	b.fib_index = table_id;
	b.manual = manual ? 1 : 0;
	memcpy(b.addr, addr, 16);
	sh = &vpp_sdk_ddosguard_shadow;
	for (i = 0; i < (int) sh->n_blocks; i++)
		if (sh->blocks[i].af == af &&
		    !memcmp(sh->blocks[i].addr, addr, 16) &&
		    sh->blocks[i].fib_index == table_id)
			return 0;
	rv = vpp_sdk_ddosguard_api_block_add_del(1, af, plen, table_id,
						timeout_s, manual, addr);
	if (rv == 0 && sh->n_blocks < VPP_SDK_DDOSGUARD_MAX_BLOCKS)
		sh->blocks[sh->n_blocks++] = b;
	return rv;
}

int
vpp_sdk_ddosguard_block_del(const char *addr_str, uint32_t table_id)
{
	struct vpp_sdk_ddosguard_shadow *sh;
	uint8_t af, plen, addr[16];
	int rv = guard_ok();
	int i, found = -1;
	if (rv)
		return rv;
	rv = vpp_sdk_ddosguard_parse_prefix(addr_str, &af, &plen, addr);
	if (rv)
		return rv;
	sh = &vpp_sdk_ddosguard_shadow;
	for (i = 0; i < (int) sh->n_blocks; i++)
		if (sh->blocks[i].af == af &&
		    !memcmp(sh->blocks[i].addr, addr, 16) &&
		    sh->blocks[i].fib_index == table_id)
			found = i;
	if (found < 0)
		return 0;
	rv = vpp_sdk_ddosguard_api_block_add_del(0, af, plen, table_id, 0, 0,
						addr);
	if (rv == 0) {
		memmove(&sh->blocks[found], &sh->blocks[found + 1],
			(sh->n_blocks - found - 1) * sizeof(sh->blocks[0]));
		sh->n_blocks--;
	}
	return rv;
}

int
vpp_sdk_ddosguard_block_dump(vpp_sdk_ddosguard_block_cb_t cb, void *arg)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!cb)
		return -EINVAL;
	return vpp_sdk_ddosguard_api_block_dump(cb, arg);
}

int
vpp_sdk_ddosguard_global_set(const struct vpp_sdk_ddosguard_global *g)
{
	struct vpp_sdk_ddosguard_global *cur;
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!g)
		return -EINVAL;
	cur = &vpp_sdk_ddosguard_shadow.global;
	if (!memcmp(cur, g, sizeof(*g)))
		return 0;
	rv = vpp_sdk_ddosguard_api_global_set(g);
	if (rv == 0)
		*cur = *g;
	return rv;
}

int
vpp_sdk_ddosguard_global_get(struct vpp_sdk_ddosguard_global *g)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!g)
		return -EINVAL;
	return vpp_sdk_ddosguard_api_global_get(g);
}

int
vpp_sdk_ddosguard_stats_get(struct vpp_sdk_ddosguard_stats *stats, size_t *n)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	if (!stats || !n)
		return -EINVAL;
	{
		size_t cnt = 0;
		rv = vpp_sdk_ddosguard_api_stats_dump(stats, &cnt);
		if (rv == 0)
			*n = cnt;
		return rv;
	}
}

int
vpp_sdk_ddosguard_alert_register(vpp_sdk_ddosguard_alert_cb_t cb, void *arg)
{
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;
	int rv = guard_ok();
	if (rv)
		return rv;
	sh->alert_cb = cb;
	sh->alert_arg = arg;
	sh->alert_wanted = cb ? true : false;
	return vpp_sdk_ddosguard_api_want_alert(sh->alert_wanted);
}

int
vpp_sdk_ddosguard_drain_alert_queue(void)
{
	struct vpp_sdk_ddosguard_shadow *sh = &vpp_sdk_ddosguard_shadow;
	int n = 0;

	while (sh->alert_head != sh->alert_tail) {
		struct vpp_sdk_ddosguard_alert *e =
			&sh->alert_q[sh->alert_head];
		sh->alert_head = (sh->alert_head + 1) %
			VPP_SDK_DDOSGUARD_ALERT_QUEUE;
		if (sh->alert_cb)
			sh->alert_cb(e, sh->alert_arg);
		n++;
	}
	return n;
}

int
vpp_sdk_ddosguard_poll(uint32_t timeout_ms)
{
	int rv = guard_ok();
	if (rv)
		return rv;
	/* 每次最多 dispatch 一条消息；上层循环 poll(0) 可清空队列 */
	rv = vpp_sdk_ddosguard_dispatch(timeout_ms);
	return rv == 0 ? vpp_sdk_ddosguard_drain_alert_queue() : rv;
}

/* 重连/启动后按影子状态重放。enforce 最后设置，避免配置未完成时阻断。 */
int
vpp_sdk_ddosguard_reconcile(void)
{
	struct vpp_sdk_ddosguard_shadow *sh;
	struct vpp_sdk_ddosguard_global g;
	int i, rv;

	shadow_init();
	if (!vpp_sdk_ddosguard_caps.all_ok)
		return -ENOSYS;
	sh = &vpp_sdk_ddosguard_shadow;

	g = sh->global;
	g.enforce = VPP_SDK_DDOSGUARD_ENFORCE_OFF;
	rv = vpp_sdk_ddosguard_api_global_set(&g);
	if (rv)
		return rv;
	for (i = 0; i < (int) sh->n_victims; i++) {
		uint8_t af, plen, addr[16];
		rv = vpp_sdk_ddosguard_parse_prefix(sh->victims[i], &af, &plen,
						    addr);
		if (rv)
			continue;
		rv = vpp_sdk_ddosguard_api_victim_add_del(1, af, plen, 0, addr);
		if (rv)
			return rv;
	}
	for (i = 0; i < VPP_SDK_DDOSGUARD_N_ATTACKS; i++)
		if (sh->attacks[i].enabled)
			(void) vpp_sdk_ddosguard_api_attack_set(&sh->attacks[i]);
	for (i = 0; i < (int) sh->n_blocks; i++)
		(void) vpp_sdk_ddosguard_api_block_add_del(
			1, sh->blocks[i].af, sh->blocks[i].plen,
			sh->blocks[i].fib_index, 0, 1, sh->blocks[i].addr);
	(void) vpp_sdk_ddosguard_api_global_set(&sh->global);
	if (sh->alert_wanted)
		(void) vpp_sdk_ddosguard_api_want_alert(true);
	return 0;
}
