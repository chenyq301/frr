// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_vpp_agg.c - HSAI 链路聚合（linkagg）的 VPP 后端实现。
 *
 * 职责：
 *   把 HSAI 的中性参数（tid、mode、load_balance、gport）转换成
 *   vpp_sdk_bond_* 的调用参数；维护 tid <-> bond sw_if_index 映射表
 *   （VPP 的句柄是 sw_if_index，不是 tid）。
 *
 * 映射规则（设计文档 02 号 §2.3）：
 *   - tid          : 1..64，作为 bond_create2 的 id（id=tid）；
 *   - gport        : VPP = bond 的 sw_if_index（成员 gport 即成员 sw_if_index）；
 *   - port_index   : VPP 不使用（填 0）；
 *   - mode         : HSAI_AGG_MODE_STATIC -> VPP_SDK_BOND_MODE_XOR（全成员转发）；
 *                    HSAI_AGG_MODE_LACP   -> VPP_SDK_BOND_MODE_LACP；
 *   - load_balance : 10 种 HSL hash 收缩成 VPP 的 3 档 lb（L2/L34/L23）；
 *   - 成员选中     : VPP LACP 由 lacp 插件自行选成员，控制面只维护成员集合。
 *
 * 返回约定：0 成功；负 errno 失败；hsai.c 把负 errno 映射为 HSAI_STATUS_*。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_log.h"
#include "hsai/hsai_vpp_agg.h"

#ifdef HSL_USE_VPP_SDK

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "hsai/hsai_vpp_vlan.h"	/* hsai_vpp_ready(): 懒连接 VPP SDK */
#include "vpp_sdk.h"

/*
 * 一次调用前的统一准备：连接 VPP SDK，失败返回 -ENODEV（hsai.c 映射成
 * HSAI_STATUS_NOTSUP）。与 hsai_vpp_if.c 的 HSAI_VPP_IF_ENTER 同构。
 */
#define HSAI_VPP_AGG_ENTER()                                                \
	do {                                                                 \
		if (hsai_vpp_ready() != 0) {                                 \
			HSAI_LOG(HSL_HSAI_DBG_LAG | HSAI_DBG_COMMON,        \
				 "vpp_agg: VPP SDK not ready");              \
			return -ENODEV;                                      \
		}                                                            \
	} while (0)

/* tid -> 影子（sw_if_index / mode / lb）。 */
struct agg_tid_entry {
	bool used;
	uint8_t tid;
	uint8_t mode;	/* enum hsai_agg_mode */
	uint8_t lb;	/* 实际生效的 VPP_SDK_BOND_LB_* */
	uint32_t sw_if_index;
	char name[VPP_SDK_BOND_NAME_LEN];
};

static struct agg_tid_entry agg_tbl[HSAI_AGG_MAX_GROUPS + 1];
static uint8_t agg_default_lb = VPP_SDK_BOND_LB_L2;

static struct agg_tid_entry *agg_find_tid(uint8_t tid)
{
	if (!tid || tid > HSAI_AGG_MAX_GROUPS)
		return NULL;
	return agg_tbl[tid].used ? &agg_tbl[tid] : NULL;
}

/*
 * 把 HSAI/HSL 的 10 种 hash 收缩成 VPP 的 3 档 lb。
 *
 * VPP 只有 L2/L34/L23 三档：
 *   - DST_MAC / SRC_MAC / SRC_DST_MAC → L2
 *   - 其余（IP/端口/协议/流标签）→ L34
 * 注意：这是能力收缩，调用方通过 group_get 读回实际生效值。
 */
static uint8_t agg_hash_to_vpp_lb(uint8_t hash)
{
	switch (hash) {
	case HSAI_AGG_LB_DST_MAC:
	case HSAI_AGG_LB_SRC_MAC:
	case HSAI_AGG_LB_SRC_DST_MAC:
		return VPP_SDK_BOND_LB_L2;
	default:
		return VPP_SDK_BOND_LB_L34;
	}
}

/* 把 VPP 的 3 档 lb 转回 HSL 可读的值（与 HSL hash 前缀匹配）。 */
static uint8_t agg_vpp_lb_to_hash(uint8_t lb)
{
	switch (lb) {
	case VPP_SDK_BOND_LB_L2:
		return HSAI_AGG_LB_SRC_DST_MAC;
	case VPP_SDK_BOND_LB_L23:
		return HSAI_AGG_LB_SRC_DST_IP;
	case VPP_SDK_BOND_LB_L34:
	default:
		return HSAI_AGG_LB_SRC_DST_IP;
	}
}

/*
 * 初始化：重置 tid 表；探测 bond 能力。
 * 不返回 NOTSUP 之外的错误：VPP 未连接时由后续调用返回 NOTSUP/SDK。
 */
int hsai_vpp_agg_module_init(void)
{
	HSAI_VPP_AGG_ENTER();
	memset(agg_tbl, 0, sizeof(agg_tbl));
	agg_default_lb = VPP_SDK_BOND_LB_L2;
	if (!vpp_sdk_bond_supported())
		return -ENODEV;
	HSAI_LOG(HSL_HSAI_DBG_LAG, "vpp_agg: module init ok");
	return 0;
}

bool hsai_vpp_agg_lacp_supported(void)
{
	if (hsai_vpp_ready() != 0)
		return false;
	return vpp_sdk_bond_lacp_supported();
}

/*
 * 创建聚合组。
 *
 * 把 tid 作为 bond id 传给 VPP；已存在同 tid 时幂等返回已有 sw_if_index。
 */
int hsai_vpp_agg_group_create_ex(uint8_t tid, uint8_t mode, uint8_t lb,
				 uint8_t *port_index, uint32_t *gport)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e;
	uint32_t sw_if_index = 0;
	uint8_t vpp_mode, vpp_lb;
	int rv;

	if (!tid || tid > HSAI_AGG_MAX_GROUPS || !gport)
		return -EINVAL;
	if (mode != HSAI_AGG_MODE_STATIC && mode != HSAI_AGG_MODE_LACP)
		return -EINVAL;
	if (lb >= HSAI_AGG_LB_MAX)
		return -EINVAL;

	/*
	 * 关键：FRR 的 LACP 协议运行在 lacpd 模块内（FRR 侧的状态机），
	 * 由 lacpd 通过 ZAPI 把"选中成员集合"经 zebra -> HSL 下发给本后端；
	 * VPP 侧**不能**用 bond 的 LACP 模式（那会启用 VPP lacp 插件，与
	 * lacpd 抢协议/发重复 LACPDU）。
	 *
	 * 所以 STATIC 与 LACP 都建 VPP bond 的 XOR 模式：
	 * 成员集合 = HSL 传入的 selected 集合（replace_ports）。
	 */
	vpp_mode = VPP_SDK_BOND_MODE_XOR;
	(void)mode;
	vpp_lb = agg_hash_to_vpp_lb(lb);

	/* 幂等：同 tid 已建。 */
	e = agg_find_tid(tid);
	if (e) {
		*gport = e->sw_if_index;
		if (port_index)
			*port_index = 0;
		return 0;
	}

	rv = vpp_sdk_bond_create(NULL, vpp_mode, vpp_lb, tid, NULL, false,
				 &sw_if_index);
	if (rv != 0) {
		HSAI_LOG(HSL_HSAI_DBG_LAG | HSAI_DBG_COMMON,
			 "vpp_agg: create tid=%u mode=%u lb=%u rv=%d", tid,
			 mode, vpp_lb, rv);
		return rv;
	}

	/*
	 * 说明：bond_create2 的 id=tid 只标识“bond 实例编号”（VPP 侧对
	 * id 做唯一性检查），vpp-sdk 返回的 sw_if_index 才是后续所有
	 * vpp_sdk_bond_* 调用的句柄（delete/get/member_add/member_remove/
	 * member_dump/replace_members/set_mtu/set_mac/... 都按 sw_if_index）。
	 * 这里把 VPP 返回的 sw_if_index 记入 agg_tbl，并作为 *gport 返回
	 * 给 HSL（即 hsl_lag_group.gport）；HSL 后续以 gport(= sw_if_index)
	 * 传回（如成员 gport / route 出接口），HSAI 内部再经
	 * agg_find_tid(tid) 取 e->sw_if_index 调 vpp-sdk，不会把 tid 当作
	 * sw_if_index 使用。
	 */
	e = &agg_tbl[tid];
	memset(e, 0, sizeof(*e));
	e->used = true;
	e->tid = tid;
	e->mode = mode;
	e->lb = vpp_lb;
	e->sw_if_index = sw_if_index;
	*gport = sw_if_index;
	if (port_index)
		*port_index = 0;

	HSAI_LOG(HSL_HSAI_DBG_LAG | HSAI_DBG_COMMON,
		 "vpp_agg: create tid=%u mode=%s lb=%u -> sw_if_index=%u",
		 tid, mode == HSAI_AGG_MODE_LACP ? "lacp" : "static", vpp_lb,
		 sw_if_index);
	return 0;
}

/*
 * 清除聚合口（BondEthernet sw_if_index）在 VPP l2-punt 上的 per-port 策略：
 *   - per-port × reason 规则（0..5：bpdu/lacp/eapol/lldp/ptp/arp）；
 *   - per-port class 规则（0..6）。
 *
 * 为什么必须在 vpp_sdk_bond_delete() 之前做：
 *   - VPP l2-punt 没有接口删除钩子，itf_reason_action[sw] / itf_action[sw]
 *     按 sw_if_index 常驻；接口删除后再调 l2_punt_itf_reason_set 会因
 *     sw_if_index 无效被 API 拒绝（INVALID_SW_IF_INDEX），规则无法清掉，
 *     形成 VPP 配置残留；sw_if_index 被复用时会误命中旧规则。
 *   - 失败只记日志，不影响 bond 删除（尽力清理）。
 */
static void hsai_vpp_agg_punt_rules_clear(uint32_t sw_if_index)
{
	uint8_t cls;
	uint16_t r;

	if (!sw_if_index)
		return;
	/* reason 0..5 与 VPP_SDK_PKT_BPDU..VPP_SDK_PKT_ARP 数值一致（0 基）。 */
	for (r = VPP_SDK_PKT_BPDU; r <= VPP_SDK_PKT_ARP; r++) {
		int rv = vpp_sdk_packet_port_reason_del(sw_if_index, r);

		if (rv != 0)
			HSAI_LOG(HSL_HSAI_DBG_LAG,
				 "vpp_agg: clear reason sw=%u reason=%u rv=%d",
				 sw_if_index, r, rv);
	}
	for (cls = VPP_SDK_PKT_BPDU; cls < VPP_SDK_PKT_CLASS_MAX; cls++) {
		int rv = vpp_sdk_packet_port_action_set(
			sw_if_index, (enum vpp_sdk_pkt_class)cls,
			VPP_SDK_PKT_FWD);

		if (rv != 0)
			HSAI_LOG(HSL_HSAI_DBG_LAG,
				 "vpp_agg: clear class sw=%u cls=%u rv=%d",
				 sw_if_index, cls, rv);
	}
}

int hsai_vpp_agg_group_destroy(uint8_t tid)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	int rv;

	if (!e)
		return 0; /* 幂等 */
	/*
	 * 先删除该聚合口的 punt_policy（l2-punt per-port reason/class 规则），
	 * 再删除 bond：否则 VPP l2-punt 留下 sw_if_index 维度的残留配置
	 * （见 hsai_vpp_agg_punt_rules_clear 注释）。
	 */
	hsai_vpp_agg_punt_rules_clear(e->sw_if_index);
	rv = vpp_sdk_bond_delete(e->sw_if_index);
	if (rv != 0)
		return rv;
	memset(e, 0, sizeof(*e));
	HSAI_LOG(HSL_HSAI_DBG_LAG, "vpp_agg: destroy tid=%u", tid);
	return 0;
}

int hsai_vpp_agg_group_get(uint8_t tid, struct hsai_agg_group_info *out)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	struct vpp_sdk_bond_info info;
	int rv;

	if (!out)
		return -EINVAL;
	if (!e)
		return -ENOENT;
	rv = vpp_sdk_bond_get(e->sw_if_index, &info);
	if (rv != 0)
		return rv;
	memset(out, 0, sizeof(*out));
	out->tid = tid;
	out->mode = e->mode;
	out->load_balance = agg_vpp_lb_to_hash(info.lb);
	out->gport = info.sw_if_index;
	out->port_index = 0;
	out->member_count = (uint16_t)info.member_count;
	out->active_count = (uint16_t)info.active_members;
	memcpy(out->name, info.name, sizeof(out->name) - 1);
	return 0;
}

int hsai_vpp_agg_group_gport_get(uint8_t tid, uint32_t *gport)
{
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!gport)
		return -EINVAL;
	if (!e)
		return -ENOENT;
	*gport = e->sw_if_index;
	return 0;
}

int hsai_vpp_agg_group_member_port_add_ex(uint8_t tid, uint32_t gport,
					  bool passive, bool long_timeout)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	int rv;

	if (!e || !gport)
		return -EINVAL;
	rv = vpp_sdk_bond_member_add(e->sw_if_index, gport, passive,
				     long_timeout);
	if (rv != 0)
		HSAI_LOG(HSL_HSAI_DBG_LAG,
			 "vpp_agg: member add tid=%u gport=%u rv=%d", tid,
			 gport, rv);
	return rv;
}

int hsai_vpp_agg_group_member_port_del(uint8_t tid, uint32_t gport)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	int rv;

	if (!e || !gport)
		return -EINVAL;
	/*
	 * 按组删除成员：vpp_sdk_bond_member_remove(bond, member) 先校验成员
	 * 属于该 bond 再 detach，避免 tid 传错时 detach 掉其它组的成员。
	 * 成员不在组内按幂等成功。
	 */
	rv = vpp_sdk_bond_member_remove(e->sw_if_index, gport);
	if (rv != 0)
		HSAI_LOG(HSL_HSAI_DBG_LAG,
			 "vpp_agg: member del tid=%u gport=%u rv=%d", tid,
			 gport, rv);
	return rv;
}

int hsai_vpp_agg_group_replace_ports(uint8_t tid, const uint32_t *gports,
				     uint16_t count)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!e)
		return -ENOENT;
	if (count && !gports)
		return -EINVAL;
	return vpp_sdk_bond_replace_members(e->sw_if_index, gports, count);
}

/* member_dump 的转发上下文。 */
struct agg_dump_ctx {
	hsai_agg_member_cb cb;
	void *arg;
	bool stop;
};

static bool agg_member_dump_cb(const struct vpp_sdk_bond_member *m,
			       void *arg)
{
	struct agg_dump_ctx *c = arg;
	struct hsai_agg_member_info info;

	if (c->stop)
		return false;
	memset(&info, 0, sizeof(info));
	info.gport = m->sw_if_index;
	info.selected = true; /* VPP: 成员集合即参与转发的成员 */
	info.is_passive = m->is_passive;
	info.is_long_timeout = m->is_long_timeout;
	info.weight = m->weight;
	memcpy(info.name, m->name, sizeof(info.name) - 1);
	if (c->cb && !c->cb(&info, c->arg))
		c->stop = true;
	return !c->stop;
}

/* 收集成员 sw_if_index 的回调（供 get_ports 使用）。 */
struct agg_ports_ctx {
	uint32_t *out;
	uint16_t cap;
	uint16_t n;
};

static bool agg_ports_cb(const struct vpp_sdk_bond_member *m, void *arg)
{
	struct agg_ports_ctx *c = arg;

	if (c->out && c->n < c->cap)
		c->out[c->n] = m->sw_if_index;
	c->n++;
	return true;
}

/*
 * 读取当前成员集合。
 *
 * 返回成员 gport（VPP = sw_if_index）；*count 输入容量、输出实际数量。
 */
int hsai_vpp_agg_group_get_ports(uint8_t tid, uint32_t *gports,
				 uint16_t *count)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	struct agg_ports_ctx c;
	int rv;

	if (!e || !count || (!gports && *count))
		return -EINVAL;
	memset(&c, 0, sizeof(c));
	c.out = gports;
	c.cap = *count;
	rv = vpp_sdk_bond_member_dump(e->sw_if_index, agg_ports_cb, &c);
	if (rv != 0)
		return rv;
	*count = c.n;
	return 0;
}

int hsai_vpp_agg_group_member_dump(uint8_t tid, hsai_agg_member_cb cb,
				   void *arg)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);
	struct agg_dump_ctx c;

	if (!e)
		return -ENOENT;
	memset(&c, 0, sizeof(c));
	c.cb = cb;
	c.arg = arg;
	return vpp_sdk_bond_member_dump(e->sw_if_index, agg_member_dump_cb,
					&c);
}

int hsai_vpp_agg_group_mtu_set(uint8_t tid, uint32_t mtu)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!e || !mtu)
		return -EINVAL;
	return vpp_sdk_bond_set_mtu(e->sw_if_index, mtu);
}

int hsai_vpp_agg_group_member_weight_set(uint8_t tid, uint32_t gport,
					 uint32_t weight)
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!e || !gport)
		return -EINVAL;
	return vpp_sdk_bond_set_weight(gport, weight);
}

int hsai_vpp_agg_group_mac_set(uint8_t tid, const uint8_t mac[6])
{
	HSAI_VPP_AGG_ENTER();
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!e || !mac)
		return -EINVAL;
	return vpp_sdk_bond_set_mac(e->sw_if_index, mac);
}

/*
 * 设置单组负载均衡。
 * VPP 无运行期改 lb 的 API（bond 创建时确定），返回 -ENOTSUP。
 */
int hsai_vpp_agg_group_load_balance_set(uint8_t tid, uint8_t lb)
{
	struct agg_tid_entry *e = agg_find_tid(tid);

	if (!e || lb >= HSAI_AGG_LB_MAX)
		return -EINVAL;
	return -ENOTSUP;
}

int hsai_vpp_agg_group_load_balance_get(uint8_t tid, uint8_t *lb)
{
	struct hsai_agg_group_info info;
	int rv;

	if (!lb)
		return -EINVAL;
	rv = hsai_vpp_agg_group_get(tid, &info);
	if (rv != 0)
		return rv;
	*lb = info.load_balance;
	return 0;
}

int hsai_vpp_agg_group_global_load_balance_set(uint8_t lb)
{
	if (lb >= HSAI_AGG_LB_MAX)
		return -EINVAL;
	agg_default_lb = agg_hash_to_vpp_lb(lb);
	return 0;
}

int hsai_vpp_agg_group_global_load_balance_get(uint8_t *lb)
{
	if (!lb)
		return -EINVAL;
	*lb = agg_vpp_lb_to_hash(agg_default_lb);
	return 0;
}

int hsai_vpp_agg_group_get_max_members(uint16_t *max_members)
{
	if (!max_members)
		return -EINVAL;
	*max_members = VPP_SDK_BOND_MAX_MEMBERS;
	return 0;
}

int hsai_vpp_agg_group_set_admin(uint8_t tid, bool up)
{
	struct agg_tid_entry *e = agg_find_tid(tid);
	int rv;

	if (!e)
		return -ENOENT;
	/* vpp_sdk_subif_set_admin：按 sw_if_index 设置接口 admin up/down
	 * （VPP bond 接口 create 后默认 admin down，需在组 up 时拉起）。 */
	rv = vpp_sdk_subif_set_admin(e->sw_if_index, up);
	HSAI_LOG(HSAI_DBG_COMMON,
		 "vpp_agg: tid=%u gport=%u admin up=%d -> %d", tid,
		 e->sw_if_index, up, rv);
	return rv;
}

#endif /* HSL_USE_VPP_SDK */
