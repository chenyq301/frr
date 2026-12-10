/* SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_scanguard.c - scanguard 业务层
 *
 * 职责：影子状态、校验矩阵、幂等、多消息下发顺序与补偿、reconcile、
 *       告警队列与 poll、审计。不直接调用 vapi_*，只调用 vpp_sdk_scanguard_api_*。
 * 设计依据：~/opencode/vpp-sdk/scanguard/07-VPP-SDK接口设计.md §5–§7。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "vpp_sdk_util.h"

#define SG_FEATURE_MANUAL_BLOCK (1u << 2)
#define SG_ACTION_MASK 0x1f
#define SG_EXCLUSIVE_MASK (VPP_SDK_SG_ACTION_DROP | VPP_SDK_SG_ACTION_BLOCK | \
			   VPP_SDK_SG_ACTION_LIMIT | VPP_SDK_SG_ACTION_COPY)

static const char *sg_names[VPP_SDK_SG_ATTACK_MAX] = {
	"h-addr-tcp", "h-addr-udp", "h-addr-icmp",
	"v-port-tcp", "v-port-udp", "proto-scan",
	"tcp-null", "tcp-fin", "tcp-xmas",
	"tcp-synfin", "tcp-synrst", "tcp-maimon",
	"tcp-ack-unsol", "tcp-bad-hdr", "halfopen-rst",
	"closed-fb", "slow-h-addr", "slow-v-port",
	"syn-flood-dst",
};

static struct vpp_sdk_scanguard_caps sg_caps;
static struct sg_if_shadow sg_ifs[VPP_SDK_SG_IF_MAX];
static struct sg_global_shadow sg_global;
static struct sg_prefix_shadow sg_prefix[4];
static struct sg_block_shadow sg_blocks[VPP_SDK_SG_BLOCK_MAX];

static vpp_sdk_scanguard_alert_cb sg_alert_cb;
static void *sg_alert_arg;
static vpp_sdk_scanguard_audit_cb sg_audit_cb;
static void *sg_audit_arg;

struct sg_alert_q {
	struct vpp_sdk_scanguard_alert buf[VPP_SDK_SG_ALERT_QUEUE];
	unsigned head;
	unsigned n;
	uint64_t dropped;
};
static struct sg_alert_q sg_q;

static struct sg_attack_row sg_attack_rows[VPP_SDK_SG_IF_MAX *
					   VPP_SDK_SG_ATTACK_MAX];
static struct sg_stats_row sg_stats_rows[VPP_SDK_SG_IF_MAX *
					 (VPP_SDK_SG_ATTACK_MAX + 1)];
static struct sg_prefix_row sg_prefix_rows[VPP_SDK_SG_PREFIX_MAX];
static struct vpp_sdk_scanguard_block sg_block_rows[VPP_SDK_SG_BLOCK_MAX];

/* ---------------- 内部工具 ---------------- */

/* 把插件/传输层返回值映射为 SDK 错误码（07 §7）。 */
static int sg_map_rv(int rv)
{
	switch (rv) {
	case 0:
		return 0;
	case -2:
		return -ENODEV;
	case -6:
		return -ENOENT;
	case -7:
		return -EINVAL;
	case -9:
		return -ENOTSUP;
	case -ENOTSUP:
		return -ENOTSUP;
	case -ENOSPC:
		return -ENOSPC;
	case -165:
		return -EAGAIN;
	case VPP_SDK_SG_RV_NOT_PERMITTED:
		return -EPERM;
	case VPP_SDK_ERR:
		return VPP_SDK_ERR;
	case -ETIMEDOUT:
		return -ETIMEDOUT;
	default:
		return -EIO;
	}
}

static int sg_fail(const char *what, int rv)
{
	vpp_sdk_set_error("scanguard %s: retval=%d", what, rv);
	return sg_map_rv(rv);
}

static bool sg_attack_valid(int attack)
{
	return attack >= 0 && attack < VPP_SDK_SG_ATTACK_MAX;
}

/*
 * 惰性探测能力。
 *
 * 能力只在 reconcile 时探测；若 SDK 通过 vpp_sdk_init 直接连接而未经过对账，
 * 第一次调用时探测一次。探测失败则保持不可用，所有 API 返回 -ENOTSUP。
 * 调用方可能已持有 vpp_sdk_lock（递归锁，可重入）。
 */
static bool sg_ensure_caps(void)
{
	struct vpp_sdk_scanguard_caps caps;
	int rv;

	if (sg_caps.ok)
		return true;
	memset(&caps, 0, sizeof(caps));
	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_caps_get(&caps);
	if (rv == 0 && caps.n_attacks == VPP_SDK_SG_ATTACK_MAX) {
		caps.ok = true;
		sg_caps = caps;
	}
	vpp_sdk_unlock();
	return sg_caps.ok;
}

static bool sg_attack_impl(int attack)
{
	return sg_caps.ok && sg_attack_valid(attack) &&
	       ((sg_caps.implemented_mask >> attack) & 1u);
}

/*
 * 未实现且未使能的检测点不下发：插件对任何配置（包括禁用）都返回 UNIMPLEMENTED，
 * SDK 只在影子中记录。使能未实现的检测点由 sg_cfg_check 返回 -ENOTSUP。
 */
static bool sg_attack_skip_send(int attack, const struct vpp_sdk_scanguard_attack_cfg *c)
{
	return !c->enabled && !sg_attack_impl(attack);
}

static bool sg_cfg_eq(const struct vpp_sdk_scanguard_attack_cfg *a,
		      const struct vpp_sdk_scanguard_attack_cfg *b)
{
	return a->enabled == b->enabled && a->actions == b->actions &&
	       a->threshold == b->threshold && a->window_ms == b->window_ms &&
	       a->block_time_s == b->block_time_s;
}

/* 收缩（关闭或去掉动作位）的变更先于增强的变更下发（07 §6.3）。 */
static bool sg_is_closing(const struct vpp_sdk_scanguard_attack_cfg *o,
			  const struct vpp_sdk_scanguard_attack_cfg *n)
{
	return (o->enabled && !n->enabled) || ((o->actions & ~n->actions) != 0);
}

static bool sg_addr_eq(const struct vpp_sdk_scanguard_addr *a,
		       const struct vpp_sdk_scanguard_addr *b)
{
	return a->af == b->af && a->len == b->len &&
	       a->table_id == b->table_id &&
	       memcmp(a->addr, b->addr, sizeof(a->addr)) == 0;
}

static bool sg_prefix_valid(const struct vpp_sdk_scanguard_addr *p)
{
	if (!p)
		return false;
	if (p->af == 4)
		return p->len <= 32;
	if (p->af == 6)
		return p->len <= 128;
	return false;
}

static bool sg_kind_valid(int kind)
{
	return kind >= VPP_SDK_SG_KIND_WHITELIST_SRC &&
	       kind <= VPP_SDK_SG_KIND_SERVICE_SRC;
}

static bool sg_ifname_valid(const char *ifname)
{
	return ifname && ifname[0] && strlen(ifname) < IFNAMSIZ;
}

static struct sg_if_shadow *sg_if_find(const char *ifname)
{
	unsigned i;

	for (i = 0; i < VPP_SDK_SG_IF_MAX; i++)
		if (sg_ifs[i].valid && !strcmp(sg_ifs[i].ifname, ifname))
			return &sg_ifs[i];
	return NULL;
}

static struct sg_if_shadow *sg_if_alloc(const char *ifname)
{
	unsigned i;

	for (i = 0; i < VPP_SDK_SG_IF_MAX; i++) {
		if (sg_ifs[i].valid)
			continue;
		memset(&sg_ifs[i], 0, sizeof(sg_ifs[i]));
		sg_ifs[i].valid = true;
		snprintf(sg_ifs[i].ifname, sizeof(sg_ifs[i].ifname), "%s",
			 ifname);
		return &sg_ifs[i];
	}
	return NULL;
}

static const char *sg_if_name_by_index(uint32_t sw_if_index)
{
	unsigned i;

	for (i = 0; i < VPP_SDK_SG_IF_MAX; i++)
		if (sg_ifs[i].valid && sg_ifs[i].sw_if_index == sw_if_index)
			return sg_ifs[i].ifname;
	return "";
}

static int sg_prefix_find(int kind, const struct vpp_sdk_scanguard_addr *p)
{
	unsigned i;

	for (i = 0; i < sg_prefix[kind].n; i++)
		if (sg_addr_eq(&sg_prefix[kind].p[i], p))
			return (int)i;
	return -1;
}

static int sg_block_find(const struct vpp_sdk_scanguard_addr *addr)
{
	unsigned i;

	for (i = 0; i < VPP_SDK_SG_BLOCK_MAX; i++)
		if (sg_blocks[i].used && sg_addr_eq(&sg_blocks[i].addr, addr))
			return (int)i;
	return -1;
}

static int sg_block_alloc(void)
{
	unsigned i;

	for (i = 0; i < VPP_SDK_SG_BLOCK_MAX; i++)
		if (!sg_blocks[i].used)
			return (int)i;
	return -1;
}

static void sg_audit(enum vpp_sdk_scanguard_audit_op op, const char *ifname,
		     const struct vpp_sdk_scanguard_addr *addr,
		     const char *reason, uint32_t timeout_s, int permanent,
		     int old_value, int new_value)
{
	struct vpp_sdk_scanguard_audit a;

	if (!sg_audit_cb)
		return;
	memset(&a, 0, sizeof(a));
	a.op = op;
	a.ts_ms = vpp_sdk_scanguard_api_now_ms();
	a.reason = reason ? reason : "";
	a.ifname = ifname;
	if (addr)
		a.addr = *addr;
	a.timeout_s = timeout_s;
	a.permanent = permanent;
	a.old_value = old_value;
	a.new_value = new_value;
	sg_audit_cb(&a, sg_audit_arg);
}

/* 校验单个检测点配置（07 §6.2）。block_allowed 为该接口的声明值。 */
static int sg_cfg_check(int attack,
			const struct vpp_sdk_scanguard_attack_cfg *c,
			bool block_allowed)
{
	int rv;

	if (!c || c->enabled > 1 || c->threshold == 0)
		return -EINVAL;
	rv = vpp_sdk_scanguard_action_validate(attack, c->actions);
	if (rv)
		return rv;
	if (c->enabled && !sg_attack_impl(attack))
		return -ENOTSUP;
	if ((c->actions & VPP_SDK_SG_ACTION_BLOCK) && !block_allowed)
		return -EPERM;
	return 0;
}

/* ---------------- 能力与生命周期 ---------------- */

/*
 * 业务层是否持有需要重放的状态（供 vpp_sdk 重连时决定是否对账）。
 * 与 VLAN/端口期望状态无关：纯 scanguard 配置同样需要重放。
 */
bool vpp_sdk_scanguard_has_state(void)
{
	unsigned i;

	if (sg_global.valid || sg_alert_cb)
		return true;
	for (i = 0; i < VPP_SDK_SG_IF_MAX; i++)
		if (sg_ifs[i].valid)
			return true;
	for (i = 0; i < 4; i++)
		if (sg_prefix[i].n)
			return true;
	for (i = 0; i < VPP_SDK_SG_BLOCK_MAX; i++)
		if (sg_blocks[i].used)
			return true;
	return false;
}

/* 清空全部影子、告警队列与回调（vpp_sdk 关闭或单元测试复位时调用）。 */
void vpp_sdk_scanguard_fini(void)
{
	vpp_sdk_lock();
	memset(&sg_caps, 0, sizeof(sg_caps));
	memset(sg_ifs, 0, sizeof(sg_ifs));
	memset(&sg_global, 0, sizeof(sg_global));
	memset(sg_prefix, 0, sizeof(sg_prefix));
	memset(sg_blocks, 0, sizeof(sg_blocks));
	memset(&sg_q, 0, sizeof(sg_q));
	sg_alert_cb = NULL;
	sg_alert_arg = NULL;
	sg_audit_cb = NULL;
	sg_audit_arg = NULL;
	vpp_sdk_unlock();
}

bool vpp_sdk_scanguard_available(void)
{
	return sg_ensure_caps();
}

bool vpp_sdk_scanguard_attack_supported(int attack)
{
	return sg_attack_impl(attack);
}

bool vpp_sdk_scanguard_feature(uint32_t feature_bit)
{
	return sg_ensure_caps() && (sg_caps.features & feature_bit) != 0;
}

/* ---------------- 接口级 ---------------- */

/*
 * 整接口下发（07 §6.3）：
 *   1. interface_set（block_allowed）最先；
 *   2. 收缩类 attack_set 先于增强类；
 *   3. 任一步失败：按已执行步骤的影子旧值补偿（best effort），接口标记 dirty。
 */
int vpp_sdk_scanguard_if_set(const char *ifname,
			     const struct vpp_sdk_scanguard_if_cfg *cfg)
{
	struct vpp_sdk_scanguard_if_cfg zero;
	struct sg_if_shadow *sh;
	const struct vpp_sdk_scanguard_if_cfg *old;
	unsigned order[VPP_SDK_SG_ATTACK_MAX];
	unsigned done[VPP_SDK_SG_ATTACK_MAX];
	unsigned i, n = 0, nd = 0;
	uint32_t idx;
	bool ba_send, ba_done = false;
	int rv, old_ba;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_ifname_valid(ifname) || !cfg || cfg->block_allowed > 1)
		return -EINVAL;
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++) {
		rv = sg_cfg_check((int)i, &cfg->attacks[i], cfg->block_allowed);
		if (rv)
			return rv;
	}

	vpp_sdk_lock();
	if (vpp_sdk_scanguard_api_resolve_if(ifname, &idx)) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	sh = sg_if_find(ifname);
	if (!sh) {
		unsigned free_slots = 0;

		for (i = 0; i < VPP_SDK_SG_IF_MAX; i++)
			free_slots += !sg_ifs[i].valid;
		if (!free_slots) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
	}

	memset(&zero, 0, sizeof(zero));
	old = sh ? &sh->cfg : &zero;
	old_ba = old->block_allowed;
	ba_send = sh ? (cfg->block_allowed != old_ba) : (cfg->block_allowed != 0);

	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++)
		if (!sg_cfg_eq(&old->attacks[i], &cfg->attacks[i]) &&
		    !sg_attack_skip_send((int)i, &cfg->attacks[i]) &&
		    sg_is_closing(&old->attacks[i], &cfg->attacks[i]))
			order[n++] = i;
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++)
		if (!sg_cfg_eq(&old->attacks[i], &cfg->attacks[i]) &&
		    !sg_attack_skip_send((int)i, &cfg->attacks[i]) &&
		    !sg_is_closing(&old->attacks[i], &cfg->attacks[i]))
			order[n++] = i;

	rv = 0;
	if (ba_send) {
		rv = vpp_sdk_scanguard_api_interface_set(idx, cfg->block_allowed);
		if (rv == 0)
			ba_done = true;
	}
	for (i = 0; rv == 0 && i < n; i++) {
		rv = vpp_sdk_scanguard_api_attack_set(idx, (int)order[i],
						      &cfg->attacks[order[i]]);
		if (rv == 0)
			done[nd++] = order[i];
	}

	if (rv) {
		/* 补偿：先恢复 block_allowed（BLOCK 依赖它），再逆序恢复已下发的检测点 */
		if (ba_done)
			vpp_sdk_scanguard_api_interface_set(idx, old_ba);
		while (nd--)
			vpp_sdk_scanguard_api_attack_set(idx, (int)done[nd],
							 &old->attacks[done[nd]]);
		if (sh)
			sh->dirty = true;
		rv = sg_fail("if_set", rv);
		vpp_sdk_unlock();
		return rv;
	}

	if (!sh)
		sh = sg_if_alloc(ifname);
	sh->sw_if_index = idx;
	sh->cfg = *cfg;
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++)
		sh->attack_known[i] = true;	/* 整接口下发：19 项均由 SDK 确定 */
	sh->dirty = false;
	if (ba_send)
		sg_audit(VPP_SDK_SG_AUDIT_IF_BLOCK_ALLOWED, ifname, NULL, NULL,
			 0, 0, old_ba, cfg->block_allowed);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_if_get(const char *ifname,
			     struct vpp_sdk_scanguard_if_cfg *out)
{
	uint32_t idx;
	bool ba = false;
	unsigned i;
	int rv = 0;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_ifname_valid(ifname) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (vpp_sdk_scanguard_api_resolve_if(ifname, &idx)) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_sdk_scanguard_api_interface_get(idx, &ba);
	if (rv) {
		rv = sg_fail("interface_get", rv);
		vpp_sdk_unlock();
		return rv;
	}
	memset(out, 0, sizeof(*out));
	out->block_allowed = ba ? 1 : 0;
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++) {
		if (!sg_attack_impl((int)i)) {
			/* 未实现：插件对查询同样返回 UNIMPLEMENTED，按禁用默认值呈现 */
			continue;
		}
		rv = vpp_sdk_scanguard_api_attack_get(idx, (int)i,
						      &out->attacks[i]);
		if (rv) {
			rv = sg_fail("attack_get", rv);
			break;
		}
	}
	vpp_sdk_unlock();
	return rv;
}

/* 单个检测点：全量替换；幂等；BLOCK 依据影子中的 block_allowed 校验。 */
int vpp_sdk_scanguard_attack_set(const char *ifname, int attack,
				 const struct vpp_sdk_scanguard_attack_cfg *cfg)
{
	struct sg_if_shadow *sh;
	bool old_ba = false;
	uint32_t idx;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_ifname_valid(ifname) || !sg_attack_valid(attack) || !cfg)
		return -EINVAL;

	vpp_sdk_lock();
	if (vpp_sdk_scanguard_api_resolve_if(ifname, &idx)) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	sh = sg_if_find(ifname);
	if (sh)
		old_ba = sh->cfg.block_allowed != 0;
	rv = sg_cfg_check(attack, cfg, old_ba);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	if (sh && sh->attack_known[attack] &&
	    sg_cfg_eq(&sh->cfg.attacks[attack], cfg)) {
		vpp_sdk_unlock();
		return 0;
	}
	if (!sh) {
		unsigned free_slots = 0, i;

		for (i = 0; i < VPP_SDK_SG_IF_MAX; i++)
			free_slots += !sg_ifs[i].valid;
		if (!free_slots) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
	}

	if (!sg_attack_skip_send(attack, cfg)) {
		rv = vpp_sdk_scanguard_api_attack_set(idx, attack, cfg);
		if (rv) {
			if (sh)
				sh->dirty = true;
			rv = sg_fail("attack_set", rv);
			vpp_sdk_unlock();
			return rv;
		}
	}
	if (!sh)
		sh = sg_if_alloc(ifname);
	sh->sw_if_index = idx;
	sh->cfg.attacks[attack] = *cfg;
	sh->attack_known[attack] = true;
	sh->dirty = false;
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_attack_get(const char *ifname, int attack,
				 struct vpp_sdk_scanguard_attack_cfg *out)
{
	uint32_t idx;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_ifname_valid(ifname) || !sg_attack_valid(attack) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (vpp_sdk_scanguard_api_resolve_if(ifname, &idx)) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_sdk_scanguard_api_attack_get(idx, attack, out);
	if (rv)
		rv = sg_fail("attack_get", rv);
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_attack_dump(vpp_sdk_scanguard_attack_cb cb, void *arg)
{
	unsigned i, n = 0;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_attack_dump(~0u, 0xff, sg_attack_rows,
					       VPP_SDK_SG_IF_MAX *
					       VPP_SDK_SG_ATTACK_MAX, &n);
	if (rv) {
		rv = sg_fail("attack_dump", rv);
		vpp_sdk_unlock();
		return rv;
	}
	for (i = 0; i < n; i++) {
		char name[64] = "";

		vpp_sdk_scanguard_api_ifname(sg_attack_rows[i].sw_if_index,
					     name, sizeof(name));
		cb(name, sg_attack_rows[i].attack, &sg_attack_rows[i].cfg, arg);
	}
	vpp_sdk_unlock();
	return 0;
}

/* ---------------- 全局 ---------------- */

int vpp_sdk_scanguard_global_set(const struct vpp_sdk_scanguard_global *g,
				 const char *reason)
{
	int old, rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!g || (unsigned)g->enforce > VPP_SDK_SG_ENFORCE_FULL)
		return -EINVAL;
	if (g->enforce == VPP_SDK_SG_ENFORCE_FULL && (!reason || !reason[0]))
		return -EINVAL;

	vpp_sdk_lock();
	old = sg_global.valid ? (int)sg_global.g.enforce : -1;
	rv = vpp_sdk_scanguard_api_global_set(g);
	if (rv) {
		if (sg_global.valid)
			sg_global.dirty = true;
		rv = sg_fail("global_set", rv);
		vpp_sdk_unlock();
		return rv;
	}
	sg_global.valid = true;
	sg_global.g = *g;
	sg_global.dirty = false;
	if (old != (int)g->enforce)
		sg_audit(VPP_SDK_SG_AUDIT_ENFORCE, NULL, NULL, reason, 0, 0,
			 old, (int)g->enforce);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_global_get(struct vpp_sdk_scanguard_global *out)
{
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!out)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_global_get(out);
	if (rv)
		rv = sg_fail("global_get", rv);
	vpp_sdk_unlock();
	return rv;
}

/* ---------------- 前缀类 ---------------- */

int vpp_sdk_scanguard_prefix_add(enum vpp_sdk_scanguard_kind kind,
				 const struct vpp_sdk_scanguard_addr *p)
{
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_kind_valid(kind) || !sg_prefix_valid(p))
		return -EINVAL;

	vpp_sdk_lock();
	if (sg_prefix_find((int)kind, p) >= 0) {
		vpp_sdk_unlock();
		return 0;
	}
	if (sg_prefix[kind].n >= VPP_SDK_SG_PREFIX_MAX) {
		vpp_sdk_unlock();
		return -ENOSPC;
	}
	rv = vpp_sdk_scanguard_api_prefix_add_del(true, kind, p);
	if (rv) {
		rv = sg_fail("prefix_add", rv);
		vpp_sdk_unlock();
		return rv;
	}
	sg_prefix[kind].p[sg_prefix[kind].n++] = *p;
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_prefix_del(enum vpp_sdk_scanguard_kind kind,
				 const struct vpp_sdk_scanguard_addr *p)
{
	int i, rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_kind_valid(kind) || !sg_prefix_valid(p))
		return -EINVAL;

	vpp_sdk_lock();
	i = sg_prefix_find((int)kind, p);
	if (i < 0) {
		vpp_sdk_unlock();
		return -ENOENT;
	}
	rv = vpp_sdk_scanguard_api_prefix_add_del(false, kind, p);
	if (rv) {
		rv = sg_fail("prefix_del", rv);
		vpp_sdk_unlock();
		return rv;
	}
	sg_prefix[kind].p[i] = sg_prefix[kind].p[--sg_prefix[kind].n];
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_prefix_dump(enum vpp_sdk_scanguard_kind kind,
				  vpp_sdk_scanguard_prefix_cb cb, void *arg)
{
	unsigned i, n = 0;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_kind_valid(kind) || !cb)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_prefix_dump((int)kind, sg_prefix_rows,
					       VPP_SDK_SG_PREFIX_MAX, &n);
	if (rv) {
		rv = sg_fail("prefix_dump", rv);
		vpp_sdk_unlock();
		return rv;
	}
	for (i = 0; i < n; i++)
		cb(sg_prefix_rows[i].kind, &sg_prefix_rows[i].p, arg);
	vpp_sdk_unlock();
	return 0;
}

/* ---------------- 人工封禁 ---------------- */

int vpp_sdk_scanguard_block_add(const struct vpp_sdk_scanguard_addr *addr,
				uint32_t timeout_s, bool permanent,
				const char *reason)
{
	struct sg_block_shadow *b;
	int i, rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!addr || !reason || !reason[0])
		return -EINVAL;
	if ((addr->af == 4 && addr->len != 32) ||
	    (addr->af == 6 && addr->len != 128) ||
	    (addr->af != 4 && addr->af != 6))
		return -EINVAL;
	if (permanent && timeout_s)
		return -EINVAL;
	if (!permanent && !timeout_s)
		timeout_s = VPP_SDK_SG_DEFAULT_BLOCK_S;
	if (!(sg_caps.features & SG_FEATURE_MANUAL_BLOCK))
		return -ENOTSUP;

	vpp_sdk_lock();
	i = sg_block_find(addr);
	if (i < 0) {
		i = sg_block_alloc();
		if (i < 0) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
	}
	rv = vpp_sdk_scanguard_api_block_add_del(true, addr, timeout_s,
						 permanent);
	if (rv) {
		rv = sg_fail("block_add", rv);
		vpp_sdk_unlock();
		return rv;
	}
	b = &sg_blocks[i];
	b->used = true;
	b->addr = *addr;
	b->timeout_s = timeout_s;
	b->permanent = permanent;
	b->deadline_ms = permanent ? 0 :
		vpp_sdk_scanguard_api_now_ms() + (uint64_t)timeout_s * 1000u;
	snprintf(b->reason, sizeof(b->reason), "%s", reason);
	sg_audit(VPP_SDK_SG_AUDIT_BLOCK_ADD, NULL, addr, reason, timeout_s,
		 permanent, 0, 0);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_block_del(const struct vpp_sdk_scanguard_addr *addr,
				const char *reason)
{
	int i, rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!addr)
		return -EINVAL;

	vpp_sdk_lock();
	i = sg_block_find(addr);
	if (i < 0) {
		vpp_sdk_unlock();
		return -ENOENT;
	}
	rv = vpp_sdk_scanguard_api_block_add_del(false, addr, 0, false);
	if (rv) {
		rv = sg_fail("block_del", rv);
		vpp_sdk_unlock();
		return rv;
	}
	sg_blocks[i].used = false;
	sg_audit(VPP_SDK_SG_AUDIT_BLOCK_DEL, NULL, addr, reason, 0, 0, 0, 0);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_block_clear(const char *reason)
{
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_block_clear();
	if (rv) {
		rv = sg_fail("block_clear", rv);
		vpp_sdk_unlock();
		return rv;
	}
	memset(sg_blocks, 0, sizeof(sg_blocks));
	sg_audit(VPP_SDK_SG_AUDIT_BLOCK_CLEAR, NULL, NULL, reason, 0, 0, 0, 0);
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_block_dump(vpp_sdk_scanguard_block_cb cb, void *arg)
{
	unsigned i, n = 0;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_block_dump(sg_block_rows,
					      VPP_SDK_SG_BLOCK_MAX, &n);
	if (rv) {
		rv = sg_fail("block_dump", rv);
		vpp_sdk_unlock();
		return rv;
	}
	for (i = 0; i < n; i++)
		cb(&sg_block_rows[i], arg);
	vpp_sdk_unlock();
	return 0;
}

/* ---------------- 统计 ---------------- */

int vpp_sdk_scanguard_stats_get(const char *ifname, int attack,
				struct vpp_sdk_scanguard_stats *out)
{
	uint32_t idx;
	unsigned i, n = 0;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!sg_ifname_valid(ifname) || !sg_attack_valid(attack) || !out)
		return -EINVAL;

	vpp_sdk_lock();
	if (vpp_sdk_scanguard_api_resolve_if(ifname, &idx)) {
		vpp_sdk_unlock();
		return -ENODEV;
	}
	rv = vpp_sdk_scanguard_api_stats_dump(idx, attack, sg_stats_rows,
					      sizeof(sg_stats_rows) /
					      sizeof(sg_stats_rows[0]), &n);
	if (rv) {
		rv = sg_fail("stats_dump", rv);
		vpp_sdk_unlock();
		return rv;
	}
	rv = -ENOENT;
	for (i = 0; i < n; i++)
		if (sg_stats_rows[i].sw_if_index == idx &&
		    sg_stats_rows[i].attack == attack) {
			*out = sg_stats_rows[i].s;
			rv = 0;
			break;
		}
	vpp_sdk_unlock();
	return rv;
}

int vpp_sdk_scanguard_stats_dump(vpp_sdk_scanguard_stats_cb cb, void *arg)
{
	unsigned i, n = 0;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;
	if (!cb)
		return -EINVAL;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_stats_dump(~0u, 0xff, sg_stats_rows,
					      sizeof(sg_stats_rows) /
					      sizeof(sg_stats_rows[0]), &n);
	if (rv) {
		rv = sg_fail("stats_dump", rv);
		vpp_sdk_unlock();
		return rv;
	}
	for (i = 0; i < n; i++) {
		char name[64] = "";

		if (sg_stats_rows[i].attack < VPP_SDK_SG_ATTACK_MAX)
			vpp_sdk_scanguard_api_ifname(sg_stats_rows[i].sw_if_index,
						     name, sizeof(name));
		cb(name, sg_stats_rows[i].attack, &sg_stats_rows[i].s, arg);
	}
	vpp_sdk_unlock();
	return 0;
}

/* ---------------- 告警与审计 ---------------- */

int vpp_sdk_scanguard_alert_register(vpp_sdk_scanguard_alert_cb cb, void *arg)
{
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;

	vpp_sdk_lock();
	rv = vpp_sdk_scanguard_api_want_alerts(cb != NULL);
	if (rv) {
		rv = sg_fail("want_alerts", rv);
		vpp_sdk_unlock();
		return rv;
	}
	sg_alert_cb = cb;
	sg_alert_arg = arg;
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_scanguard_audit_register(vpp_sdk_scanguard_audit_cb cb, void *arg)
{
	vpp_sdk_lock();
	sg_audit_cb = cb;
	sg_audit_arg = arg;
	vpp_sdk_unlock();
	return 0;
}

/*
 * 告警入队（后端事件回调调用）。
 * 不加锁：事件在 vapi_wait/poll 的同一线程中触发，且可能发生在持锁的
 * 业务调用内部，加锁会自死锁。
 */
void vpp_sdk_scanguard_alert_ingest(const struct vpp_sdk_scanguard_alert *a)
{
	struct vpp_sdk_scanguard_alert *slot;
	const char *name;

	if (!a)
		return;
	if (sg_q.n == VPP_SDK_SG_ALERT_QUEUE) {
		sg_q.head = (sg_q.head + 1) % VPP_SDK_SG_ALERT_QUEUE;
		sg_q.n--;
		sg_q.dropped++;
	}
	slot = &sg_q.buf[(sg_q.head + sg_q.n) % VPP_SDK_SG_ALERT_QUEUE];
	*slot = *a;
	name = sg_if_name_by_index(a->sw_if_index);
	snprintf(slot->ifname, sizeof(slot->ifname), "%s", name);
	sg_q.n++;
}

/*
 * 轮询：等待后端事件（超时向上取整为秒，0 为非阻塞），然后在调用方线程
 * 逐条调用告警回调。回调内禁止调用 vpp_sdk_*。
 */
int vpp_sdk_scanguard_poll(uint32_t timeout_ms)
{
	uint32_t wait_sec;
	int rv;

	if (!sg_ensure_caps())
		return -ENOTSUP;

	wait_sec = timeout_ms ? (timeout_ms + 999u) / 1000u : 0;
	rv = vpp_sdk_scanguard_api_dispatch(wait_sec);
	if (rv)
		return sg_fail("poll", rv);

	while (sg_q.n) {
		struct vpp_sdk_scanguard_alert a = sg_q.buf[sg_q.head];

		sg_q.head = (sg_q.head + 1) % VPP_SDK_SG_ALERT_QUEUE;
		sg_q.n--;
		if (sg_alert_cb)
			sg_alert_cb(&a, sg_alert_arg);
	}
	return 0;
}

uint64_t vpp_sdk_scanguard_alert_dropped(void)
{
	return sg_q.dropped;
}

/* ---------------- 工具 ---------------- */

const char *vpp_sdk_scanguard_attack_name(int attack)
{
	return sg_attack_valid(attack) ? sg_names[attack] : "unknown";
}

int vpp_sdk_scanguard_attack_from_name(const char *name)
{
	int i;

	if (!name)
		return -EINVAL;
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++)
		if (!strcmp(name, sg_names[i]))
			return i;
	return -EINVAL;
}

const char *vpp_sdk_scanguard_action_str(uint8_t actions, char *buf, size_t len)
{
	static const struct {
		uint8_t bit;
		const char *name;
	} tab[] = {
		{ VPP_SDK_SG_ACTION_ALERT, "alert" },
		{ VPP_SDK_SG_ACTION_DROP, "drop" },
		{ VPP_SDK_SG_ACTION_BLOCK, "block" },
		{ VPP_SDK_SG_ACTION_LIMIT, "limit" },
		{ VPP_SDK_SG_ACTION_COPY, "copy" },
	};
	size_t i, used = 0;
	bool first = true;

	if (!buf || !len)
		return NULL;
	buf[0] = '\0';
	if (!actions) {
		snprintf(buf, len, "none");
		return buf;
	}
	for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++) {
		if (!(actions & tab[i].bit))
			continue;
		used += snprintf(buf + used, len > used ? len - used : 0,
				 "%s%s", first ? "" : ",", tab[i].name);
		first = false;
	}
	return buf;
}

/*
 * 纯语法校验（与接口无关）：未知位、去向互斥、S14/S19 限制（07 §6.2）。
 */
int vpp_sdk_scanguard_action_validate(int attack, uint8_t actions)
{
	uint8_t excl;

	if (!sg_attack_valid(attack))
		return -EINVAL;
	if (actions & ~SG_ACTION_MASK)
		return -EINVAL;
	excl = actions & SG_EXCLUSIVE_MASK;
	if (excl & (excl - 1))
		return -EINVAL;
	if (attack == VPP_SDK_SG_TCP_BAD_HDR &&
	    (actions & VPP_SDK_SG_ACTION_BLOCK))
		return -EINVAL;
	if (attack == VPP_SDK_SG_SYN_FLOOD_DST &&
	    (actions & (VPP_SDK_SG_ACTION_DROP | VPP_SDK_SG_ACTION_LIMIT |
			VPP_SDK_SG_ACTION_BLOCK)))
		return -EINVAL;
	return 0;
}

/* ---------------- reconcile（07 §6.5） ---------------- */

/*
 * VPP 重连或 SDK 重启后按影子重放。enforce 最后开启；任一步失败则保持 OFF。
 *
 * 调用约定：调用方（vpp_sdk_reconcile）已持有 vpp_sdk_lock()，本函数不再加锁。
 */
int vpp_sdk_scanguard_reconcile(void)
{
	struct vpp_sdk_scanguard_global off;
	struct vpp_sdk_scanguard_caps caps;
	unsigned i, k, j;
	uint64_t now;
	int rv;

	memset(&caps, 0, sizeof(caps));
	rv = vpp_sdk_scanguard_api_caps_get(&caps);
	if (rv) {
		sg_caps.ok = false;
		rv = sg_fail("caps_get", rv);
		goto out;
	}
	if (caps.n_attacks != VPP_SDK_SG_ATTACK_MAX) {
		sg_caps.ok = false;
		rv = -ENOTSUP;
		goto out;
	}
	caps.ok = true;
	sg_caps = caps;

	if (sg_global.valid) {
		off = sg_global.g;
		off.enforce = VPP_SDK_SG_ENFORCE_OFF;
		rv = vpp_sdk_scanguard_api_global_set(&off);
		if (rv) {
			rv = sg_fail("reconcile global off", rv);
			goto out;
		}
	}

	for (k = 0; k < 4; k++)
		for (j = 0; j < sg_prefix[k].n; j++) {
			rv = vpp_sdk_scanguard_api_prefix_add_del(true, k,
							&sg_prefix[k].p[j]);
			if (rv) {
				rv = sg_fail("reconcile prefix", rv);
				goto out;
			}
		}

	for (i = 0; i < VPP_SDK_SG_IF_MAX; i++) {
		struct sg_if_shadow *sh = &sg_ifs[i];
		uint32_t idx;
		int a;

		if (!sh->valid)
			continue;
		if (vpp_sdk_scanguard_api_resolve_if(sh->ifname, &idx)) {
			rv = -ENODEV;
			goto out;
		}
		sh->sw_if_index = idx;
		rv = vpp_sdk_scanguard_api_interface_set(idx,
						sh->cfg.block_allowed);
		if (rv) {
			rv = sg_fail("reconcile interface", rv);
			goto out;
		}
		/* 先关后开：enabled=0 的检测点先下发 */
		for (a = 0; a < 2; a++)
			for (j = 0; j < VPP_SDK_SG_ATTACK_MAX; j++) {
				struct vpp_sdk_scanguard_attack_cfg *c =
					&sh->cfg.attacks[j];

				if ((a == 0) == (c->enabled != 0))
					continue;
				if (!sh->attack_known[j] || sg_attack_skip_send((int)j, c))
					continue;
				rv = vpp_sdk_scanguard_api_attack_set(idx,
							(int)j, c);
				if (rv) {
					rv = sg_fail("reconcile attack", rv);
					sh->dirty = true;
					goto out;
				}
			}
		sh->dirty = false;
	}

	now = vpp_sdk_scanguard_api_now_ms();
	for (i = 0; i < VPP_SDK_SG_BLOCK_MAX; i++) {
		struct sg_block_shadow *b = &sg_blocks[i];
		uint32_t remain = 0;

		if (!b->used)
			continue;
		if (!b->permanent) {
			if (now >= b->deadline_ms) {
				b->used = false;
				continue;
			}
			remain = (uint32_t)((b->deadline_ms - now + 999) / 1000);
		}
		rv = vpp_sdk_scanguard_api_block_add_del(true, &b->addr,
							 remain, b->permanent);
		if (rv) {
			rv = sg_fail("reconcile block", rv);
			goto out;
		}
	}

	if (sg_global.valid) {
		rv = vpp_sdk_scanguard_api_global_set(&sg_global.g);
		if (rv) {
			rv = sg_fail("reconcile global", rv);
			goto out;
		}
		sg_global.dirty = false;
	}
	if (sg_alert_cb) {
		rv = vpp_sdk_scanguard_api_want_alerts(true);
		if (rv) {
			rv = sg_fail("reconcile want_alerts", rv);
			goto out;
		}
	}
	rv = 0;
out:
	return rv;
}
