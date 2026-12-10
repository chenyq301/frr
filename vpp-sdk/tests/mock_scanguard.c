/* SPDX-License-Identifier: Apache-2.0
 * mock_scanguard.c - scanguard 后端 mock 实现（仅测试使用）。
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "mock_scanguard.h"

struct sgm_state sgm;

/* 模拟两个接口：sg0=1、sg1=2 */
static const char *sgm_if_name[3] = { "", "sg0", "sg1" };

/* 模拟 VPP 侧的状态（按 sw_if_index 下标，0 不用） */
static struct vpp_sdk_scanguard_attack_cfg sgm_attack[3][VPP_SDK_SG_ATTACK_MAX];
static uint8_t sgm_ba[3];
static struct vpp_sdk_scanguard_global sgm_global;
static struct vpp_sdk_scanguard_addr sgm_prefix[64];
static int sgm_prefix_kind[64];
static int sgm_nprefix;
static struct vpp_sdk_scanguard_addr sgm_block[1100];
static int sgm_nblock;

/* 互斥锁桩：单线程测试，仅记录 */
void vpp_sdk_lock(void) {}
void vpp_sdk_unlock(void) {}

void vpp_sdk_set_error(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_warn(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_log(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_dbg(const char *fmt, ...)
{
	(void)fmt;
}

static void sgm_rec(const char *fmt, ...)
{
	va_list ap;

	if (sgm.ncalls >= SGM_MAX_CALLS)
		return;
	va_start(ap, fmt);
	vsnprintf(sgm.calls[sgm.ncalls], SGM_CALL_LEN, fmt, ap);
	va_end(ap);
	sgm.ncalls++;
}

/* 变更类调用：记录后按计数判断是否注入失败 */
static int sgm_mutate(const char *op_fmt, ...)
{
	va_list ap;
	char buf[SGM_CALL_LEN];

	va_start(ap, op_fmt);
	vsnprintf(buf, sizeof(buf), op_fmt, ap);
	va_end(ap);
	sgm_rec("%s", buf);
	sgm.mutations++;
	if (sgm.fail_at && sgm.mutations == sgm.fail_at)
		return sgm.fail_rv;
	return 0;
}

void sgm_reset(void)
{
	memset(&sgm, 0, sizeof(sgm));
	sgm.caps_ok = true;
	sgm.implemented_mask = 0x7ffffu;
	sgm.features = 0x5u;	/* bit0 uRPF gate, bit2 manual block */
	sgm.max_blocks = 1024;
	sgm.n_attacks = VPP_SDK_SG_ATTACK_MAX;
	sgm.urpf_strict = true;
	sgm.now_ms = 1000000;
	memset(sgm_attack, 0, sizeof(sgm_attack));
	memset(sgm_ba, 0, sizeof(sgm_ba));
	memset(&sgm_global, 0, sizeof(sgm_global));
	memset(sgm_prefix, 0, sizeof(sgm_prefix));
	sgm_nprefix = 0;
	memset(sgm_block, 0, sizeof(sgm_block));
	sgm_nblock = 0;
}

int sgm_find(const char *prefix, int from)
{
	int i;

	for (i = from; i < sgm.ncalls; i++)
		if (!strncmp(sgm.calls[i], prefix, strlen(prefix)))
			return i;
	return -1;
}

int sgm_count(const char *prefix)
{
	int i, n = 0;

	for (i = 0; i < sgm.ncalls; i++)
		if (!strncmp(sgm.calls[i], prefix, strlen(prefix)))
			n++;
	return n;
}

void sgm_emit_alert(uint32_t sw_if_index, int attack, int action)
{
	struct vpp_sdk_scanguard_alert a;

	memset(&a, 0, sizeof(a));
	a.sw_if_index = sw_if_index;
	a.attack = attack;
	a.action = action;
	a.count = 1;
	vpp_sdk_scanguard_alert_ingest(&a);
}

/* ---------------- 后端实现 ---------------- */

int vpp_sdk_scanguard_api_caps_get(struct vpp_sdk_scanguard_caps *out)
{
	sgm_rec("caps");
	if (!sgm.caps_ok)
		return VPP_SDK_ERR;
	out->api_version = 1;
	out->implemented_mask = sgm.implemented_mask;
	out->features = sgm.features;
	out->max_blocks = sgm.max_blocks;
	out->n_attacks = (uint8_t)sgm.n_attacks;
	return 0;
}

int vpp_sdk_scanguard_api_resolve_if(const char *ifname, uint32_t *sw_if_index)
{
	int i;

	for (i = 1; i <= 2; i++)
		if (!strcmp(ifname, sgm_if_name[i])) {
			*sw_if_index = (uint32_t)i;
			return 0;
		}
	return -1;
}

int vpp_sdk_scanguard_api_ifname(uint32_t sw_if_index, char *buf, size_t len)
{
	if (sw_if_index >= 1 && sw_if_index <= 2)
		snprintf(buf, len, "%s", sgm_if_name[sw_if_index]);
	return 0;
}

int vpp_sdk_scanguard_api_attack_set(uint32_t sw_if_index, int attack,
				     const struct vpp_sdk_scanguard_attack_cfg *cfg)
{
	int rv;

	rv = sgm_mutate("attack_set:%u:%d:%d:%u", sw_if_index, attack,
			cfg->enabled, cfg->actions);
	if (rv)
		return rv;
	if (cfg->enabled && !((sgm.implemented_mask >> attack) & 1u))
		return -9;
	sgm_attack[sw_if_index][attack] = *cfg;
	return 0;
}

int vpp_sdk_scanguard_api_attack_get(uint32_t sw_if_index, int attack,
				     struct vpp_sdk_scanguard_attack_cfg *out)
{
	sgm_rec("attack_get:%u:%d", sw_if_index, attack);
	*out = sgm_attack[sw_if_index][attack];
	return 0;
}

int vpp_sdk_scanguard_api_attack_dump(uint32_t sw_if_index, int attack,
				      struct sg_attack_row *rows,
				      unsigned max, unsigned *n)
{
	unsigned i, a, k = 0;

	(void)sw_if_index;
	(void)attack;
	sgm_rec("attack_dump");
	for (i = 1; i <= 2; i++)
		for (a = 0; a < VPP_SDK_SG_ATTACK_MAX && k < max; a++) {
			rows[k].sw_if_index = i;
			rows[k].attack = (int)a;
			rows[k].cfg = sgm_attack[i][a];
			k++;
		}
	*n = k;
	return 0;
}

int vpp_sdk_scanguard_api_interface_set(uint32_t sw_if_index, bool block_allowed)
{
	int rv;

	rv = sgm_mutate("interface_set:%u:%d", sw_if_index, block_allowed);
	if (rv)
		return rv;
	if (block_allowed && !sgm.urpf_strict)
		return -1100;
	sgm_ba[sw_if_index] = block_allowed ? 1 : 0;
	return 0;
}

int vpp_sdk_scanguard_api_interface_get(uint32_t sw_if_index, bool *block_allowed)
{
	sgm_rec("interface_get:%u", sw_if_index);
	*block_allowed = sgm_ba[sw_if_index] != 0;
	return 0;
}

int vpp_sdk_scanguard_api_global_set(const struct vpp_sdk_scanguard_global *g)
{
	int rv;

	rv = sgm_mutate("global:%d", (int)g->enforce);
	if (rv)
		return rv;
	sgm_global = *g;
	return 0;
}

int vpp_sdk_scanguard_api_global_get(struct vpp_sdk_scanguard_global *g)
{
	sgm_rec("global_get");
	*g = sgm_global;
	return 0;
}

int vpp_sdk_scanguard_api_prefix_add_del(bool add,
					 enum vpp_sdk_scanguard_kind kind,
					 const struct vpp_sdk_scanguard_addr *p)
{
	int rv, i;

	rv = sgm_mutate("prefix:%s:%d", add ? "add" : "del", (int)kind);
	if (rv)
		return rv;
	if (add) {
		sgm_prefix[sgm_nprefix] = *p;
		sgm_prefix_kind[sgm_nprefix++] = (int)kind;
		return 0;
	}
	for (i = 0; i < sgm_nprefix; i++)
		if (sgm_prefix_kind[i] == (int)kind &&
		    sgm_prefix[i].af == p->af && sgm_prefix[i].len == p->len &&
		    !memcmp(sgm_prefix[i].addr, p->addr, sizeof(p->addr))) {
			sgm_prefix[i] = sgm_prefix[--sgm_nprefix];
			sgm_prefix_kind[i] = sgm_prefix_kind[sgm_nprefix];
			break;
		}
	return 0;
}

int vpp_sdk_scanguard_api_prefix_dump(int kind, struct sg_prefix_row *rows,
				      unsigned max, unsigned *n)
{
	unsigned i, k = 0;

	sgm_rec("prefix_dump:%d", kind);
	for (i = 0; i < (unsigned)sgm_nprefix && k < max; i++) {
		if (sgm_prefix_kind[i] != kind)
			continue;
		rows[k].kind = (enum vpp_sdk_scanguard_kind)kind;
		rows[k].p = sgm_prefix[i];
		k++;
	}
	*n = k;
	return 0;
}

int vpp_sdk_scanguard_api_block_add_del(bool add,
					const struct vpp_sdk_scanguard_addr *addr,
					uint32_t timeout_s, bool permanent)
{
	int rv;

	rv = sgm_mutate("block:%s:%u:%d", add ? "add" : "del", timeout_s,
			permanent);
	if (rv)
		return rv;
	if (add && sgm_nblock < (int)sgm.max_blocks)
		sgm_block[sgm_nblock++] = *addr;
	return 0;
}

int vpp_sdk_scanguard_api_block_clear(void)
{
	int rv;

	rv = sgm_mutate("block_clear");
	if (rv)
		return rv;
	sgm_nblock = 0;
	return 0;
}

int vpp_sdk_scanguard_api_block_dump(struct vpp_sdk_scanguard_block *rows,
				     unsigned max, unsigned *n)
{
	unsigned i, k = 0;

	sgm_rec("block_dump");
	for (i = 0; i < (unsigned)sgm_nblock && k < max; i++) {
		memset(&rows[k], 0, sizeof(rows[k]));
		rows[k].addr = sgm_block[i];
		rows[k].attack = VPP_SDK_SG_ATTACK_MAX;
		rows[k].sw_if_index = ~0u;
		rows[k].manual = 1;
		k++;
	}
	*n = k;
	return 0;
}

int vpp_sdk_scanguard_api_stats_dump(uint32_t sw_if_index, int attack,
				     struct sg_stats_row *rows,
				     unsigned max, unsigned *n)
{
	(void)attack;
	(void)max;
	sgm_rec("stats_dump:%u", sw_if_index);
	memset(rows, 0, sizeof(*rows));
	rows[0].sw_if_index = sw_if_index;
	rows[0].attack = 0;
	rows[0].s.enabled = 1;
	rows[0].s.hits = 7;
	*n = 1;
	return 0;
}

int vpp_sdk_scanguard_api_want_alerts(bool enable)
{
	return sgm_mutate("want_alerts:%d", enable);
}

int vpp_sdk_scanguard_api_dispatch(uint32_t wait_sec)
{
	sgm_rec("dispatch:%u", wait_sec);
	return 0;
}

uint64_t vpp_sdk_scanguard_api_now_ms(void)
{
	return sgm.now_ms;
}
