/*
 * SPDX-License-Identifier: Apache-2.0
 * vpp_sdk_laguard.c - 经典攻击防护（laguard）SDK 业务层
 *
 * 职责（与 02-接口设计-v4.3.md §2.6 对应）：
 *   1. 影子状态：按 Linux 接口名保存每个接口 27 项 {enabled, actions}；
 *   2. 幂等：与影子一致则不发送消息；
 *   3. 动作合法性：DROP/FORWARD_TO_CPU/COPY_TO_CPU 互斥，SDK 提前 -EINVAL；
 *   4. reconcile：VPP 重启后按影子重放；
 *   5. 默认策略：单一来源在 SDK（set_defaults + interface_ensure）；
 *   6. 告警：vapi 事件回调只入队，用户 poll 取走。
 *
 * 铁律（本文件不直接调用 vapi）：所有 vapi 调用都在 vpp_sdk.c 的
 * vpp_sdk_laguard_api_* 薄封装里，本文件只调用这些封装。
 */
#include "vpp_sdk_internal.h"

/*
 * laguard.api.vapi.h：消息 ID 枚举（vapi_msg_id_laguard_*）与
 * 事件 payload 结构；能力探测与事件注册需要它。
 * 注意：本文件只用 vapi 类型，不调用 vapi 传输函数（那是 vpp_sdk.c 的事）。
 */
#include <vapi/laguard.api.vapi.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>

/* 全局状态（外部通过 include 引用）。 */
struct vpp_sdk_laguard_caps vpp_sdk_laguard_caps;
struct vpp_sdk_laguard_shadow vpp_sdk_laguard_shadow;

/* 攻击名称表：与 laguard.api 的枚举名一致，用于 CLI/日志。 */
static const char *const lag_attack_names[VPP_SDK_LAGUARD_ATTACK_MAX] = {
	[VPP_SDK_LAGUARD_ATTACK_LAND] = "land",
	[VPP_SDK_LAGUARD_ATTACK_LAND_V6] = "land-v6",
	[VPP_SDK_LAGUARD_ATTACK_LAND_PORT] = "land-port",
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH] = "ping-of-death",
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH_V6] = "ping-of-death-v6",
	[VPP_SDK_LAGUARD_ATTACK_JUMBO_OPTION] = "jumbo-option",
	[VPP_SDK_LAGUARD_ATTACK_OVERSIZE] = "oversize",
	[VPP_SDK_LAGUARD_ATTACK_TRAILING_BYTES] = "trailing-bytes",
	[VPP_SDK_LAGUARD_ATTACK_SMURF_BROADCAST] = "smurf-broadcast",
	[VPP_SDK_LAGUARD_ATTACK_SMURF_255] = "smurf-255",
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_BROADCAST] = "fraggle-broadcast",
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_MCAST] = "fraggle-mcast",
	[VPP_SDK_LAGUARD_ATTACK_SMURF_ECHO6] = "smurf-echo6",
	[VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO] = "udp-port-zero",
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP] = "teardrop",
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP_V6] = "teardrop-v6",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_DUPLICATE] = "frag-duplicate",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ZERO_LEN] = "frag-zero-len",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_TOO_LONG] = "frag-too-long",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN] = "frag-align",
	[VPP_SDK_LAGUARD_ATTACK_ATOMIC_FRAG] = "atomic-frag",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HOLE] = "frag-hole",
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HDR_RSV] = "frag-hdr-rsv",
	[VPP_SDK_LAGUARD_ATTACK_ICMP_REFLECT] = "icmp-reflect",
	[VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT] = "icmp-amp-limit",
	[VPP_SDK_LAGUARD_ATTACK_ICMP_ERR_MALFORMED] = "icmp-err-malformed",
	[VPP_SDK_LAGUARD_ATTACK_IPPROTO_RESERVED] = "ipproto-reserved",
};

/*
 * 出厂默认策略（单一来源在 SDK）。
 *
 * 说明（01-方案设计-v4.3.md §4.5.2）：
 *   - 该表只在 interface_ensure 时套用，不覆盖用户显式配置；
 *   - 插件内部不存出厂默认，VPP 侧新建接口 cfg 全 0。
 */
static const uint8_t lag_default_enabled[VPP_SDK_LAGUARD_ATTACK_MAX] = {
	[VPP_SDK_LAGUARD_ATTACK_LAND] = 1,
	[VPP_SDK_LAGUARD_ATTACK_LAND_V6] = 1,
	[VPP_SDK_LAGUARD_ATTACK_LAND_PORT] = 1,
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH] = 1,
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH_V6] = 1,
	[VPP_SDK_LAGUARD_ATTACK_JUMBO_OPTION] = 1,
	[VPP_SDK_LAGUARD_ATTACK_OVERSIZE] = 1,
	[VPP_SDK_LAGUARD_ATTACK_TRAILING_BYTES] = 1,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_BROADCAST] = 1,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_255] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_BROADCAST] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_MCAST] = 1,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_ECHO6] = 1,
	[VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO] = 1,
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP] = 1,
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP_V6] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_DUPLICATE] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ZERO_LEN] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_TOO_LONG] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN] = 1,
	[VPP_SDK_LAGUARD_ATTACK_ATOMIC_FRAG] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HOLE] = 1,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HDR_RSV] = 1,
	[VPP_SDK_LAGUARD_ATTACK_ICMP_REFLECT] = 1,
	[VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT] = 0,
	[VPP_SDK_LAGUARD_ATTACK_ICMP_ERR_MALFORMED] = 1,
	[VPP_SDK_LAGUARD_ATTACK_IPPROTO_RESERVED] = 0,
};

static const uint16_t lag_default_actions[VPP_SDK_LAGUARD_ATTACK_MAX] = {
	[VPP_SDK_LAGUARD_ATTACK_LAND] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_LAND_V6] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_LAND_PORT] = VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU,
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_PING_OF_DEATH_V6] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_JUMBO_OPTION] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	/* A07 超大包：默认直接丢弃且不告警（对标 USG 严格模式）。 */
	[VPP_SDK_LAGUARD_ATTACK_OVERSIZE] = VPP_SDK_LAGUARD_ACTION_DROP,
	[VPP_SDK_LAGUARD_ATTACK_TRAILING_BYTES] = VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_BROADCAST] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_255] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_BROADCAST] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAGGLE_MCAST] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_SMURF_ECHO6] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_UDP_PORT_ZERO] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_TEARDROP_V6] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_DUPLICATE] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ZERO_LEN] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_TOO_LONG] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_ALIGN] = VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_ATOMIC_FRAG] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HOLE] = VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_FRAG_HDR_RSV] = VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_ICMP_REFLECT] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_ICMP_ERR_MALFORMED] =
		VPP_SDK_LAGUARD_ACTION_DROP | VPP_SDK_LAGUARD_ACTION_ALERT,
	[VPP_SDK_LAGUARD_ATTACK_IPPROTO_RESERVED] = VPP_SDK_LAGUARD_ACTION_ALERT,
};

/* 初始化一份"全关"影子接口配置。 */
static void lag_ifcfg_reset(struct vpp_sdk_laguard_ifcfg *c, const char *name)
{
	memset(c, 0, sizeof(*c));
	c->used = true;
	if (name)
		snprintf(c->name, sizeof(c->name), "%s", name);
}

/* 按 Linux 名查影子配置；不存在返回 NULL。
 * 非 static：单元测试（test_laguard_mock.c）需要断言影子内容。 */
struct vpp_sdk_laguard_ifcfg *lag_ifcfg_find(const char *name)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	int i;

	for (i = 0; i < sh->n_ifcfg; i++)
		if (sh->ifcfg[i].used && !strcmp(sh->ifcfg[i].name, name))
			return &sh->ifcfg[i];
	return NULL;
}

/* 查找或创建影子配置；满了返回 NULL。 */
static struct vpp_sdk_laguard_ifcfg *lag_ifcfg_get(const char *name)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	struct vpp_sdk_laguard_ifcfg *c = lag_ifcfg_find(name);

	if (c)
		return c;
	if (sh->n_ifcfg >= VPP_SDK_LAGUARD_MAX_IFCFG)
		return NULL;
	c = &sh->ifcfg[sh->n_ifcfg++];
	lag_ifcfg_reset(c, name);
	return c;
}

/*
 * 解析接口：ifname 非空时优先，否则用 sw_if_index。
 *
 * 说明（B7）：ifname 与 sw_if_index 同时给出时以 ifname 为准；
 * 两者都缺失返回 -EINVAL。
 */
static int lag_resolve_if(const char *ifname, uint32_t sw_if_index,
			  struct vpp_port **pp, uint32_t *idx)
{
	struct vpp_port *p;

	if (ifname && ifname[0]) {
		p = vpp_sdk_find_port(ifname);
		if (!p) {
			vpp_sdk_set_error("laguard: interface %s not found",
					  ifname);
			return -ENODEV;
		}
		if (pp)
			*pp = p;
		if (idx)
			*idx = p->sw_if_index;
		return 0;
	}
	if (sw_if_index == ~0U)
		return -EINVAL;
	if (pp)
		*pp = NULL;
	if (idx)
		*idx = sw_if_index;
	return 0;
}

/*
 * 动作合法性校验：与插件 laguard_action_classify 等价。
 *
 * 返回 0 合法；-1 非法（未知位，或多于一个去向动作）。
 */
static int lag_actions_valid(uint16_t actions)
{
	return vpp_sdk_laguard_action_classify(actions) < 0 ? -1 : 0;
}

/* 公共接口：动作分类（供上层与单测使用）。 */
int vpp_sdk_laguard_action_classify(uint16_t actions)
{
	int n;

	if (actions & ~VPP_SDK_LAGUARD_ACTION_ALL)
		return -1;
	n = !!(actions & VPP_SDK_LAGUARD_ACTION_DROP)
	    + !!(actions & VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU)
	    + !!(actions & VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU);
	if (n > 1)
		return -1;
	if (actions & VPP_SDK_LAGUARD_ACTION_DROP)
		return 0;
	if (actions & VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU)
		return 1;
	if (actions & VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU)
		return 2;
	return 3;
}

/* 公共接口成功时清空错误缓冲，避免上一次失败的错误文本残留。 */
#define LAG_OK(rv)                                                            \
	do {                                                                  \
		if ((rv) == 0)                                                \
			vpp_sdk_clear_error();                                \
	} while (0)

/* 把插件 retval 映射为 errno 风格返回值。 */
static int lag_map_retval(int retval)
{
	switch (retval) {
	case 0:
		return 0;
	case -2: /* VNET_API_ERROR_INVALID_SW_IF_INDEX */
		return -ENODEV;
	case -6: /* VNET_API_ERROR_NO_SUCH_ENTRY：插件未加载 */
		return -ENOSYS;
	case -7: /* VNET_API_ERROR_INVALID_VALUE */
		return -EINVAL;
	default:
		return retval < 0 ? retval : VPP_SDK_ERR;
	}
}

/* ---------------- 工具 ---------------- */

const char *vpp_sdk_laguard_attack_name(int attack)
{
	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return "unknown";
	return lag_attack_names[attack];
}

int vpp_sdk_laguard_attack_from_name(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++)
		if (lag_attack_names[i] && !strcmp(name, lag_attack_names[i]))
			return i;
	return -1;
}

const char *vpp_sdk_laguard_action_str(uint16_t actions, char *buf, size_t n)
{
	int off = 0;

	if (!buf || n == 0)
		return "";
	buf[0] = '\0';
	if (actions == 0)
		return "none";
#define APPEND(sym, txt)                                                     \
	do {                                                                  \
		if (actions & (sym))                                          \
			off += snprintf(buf + off, n > (size_t)off ? n - off : 0, \
					"%s%s", off ? "+" : "", (txt));       \
	} while (0)
	APPEND(VPP_SDK_LAGUARD_ACTION_DROP, "drop");
	APPEND(VPP_SDK_LAGUARD_ACTION_FORWARD_TO_CPU, "forward-to-cpu");
	APPEND(VPP_SDK_LAGUARD_ACTION_COPY_TO_CPU, "copy-to-cpu");
	APPEND(VPP_SDK_LAGUARD_ACTION_ALERT, "alert");
#undef APPEND
	return buf;
}

/* ---------------- 能力 ---------------- */

bool vpp_sdk_laguard_available(void)
{
	return vpp_sdk_laguard_caps.all_ok;
}

bool vpp_sdk_laguard_attack_supported(int attack)
{
	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return false;
	if (attack == VPP_SDK_LAGUARD_ATTACK_ICMP_AMP_LIMIT)
		return vpp_sdk_laguard_caps.icmp_amp_supported;
	return vpp_sdk_laguard_caps.all_ok;
}

/* ---------------- 按攻击配置 ---------------- */

int vpp_sdk_laguard_attack_enable_disable(const char *ifname,
					  uint32_t sw_if_index, int attack,
					  int enable)
{
	struct vpp_sdk_laguard_ifcfg *c;
	uint32_t idx;
	int rv;

	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	c = lag_ifcfg_find(ifname ? ifname : NULL);
	/* 幂等：影子已是目标状态则不发消息 */
	if (c && c->enabled[attack] == (enable ? 1 : 0)) {
		vpp_sdk_unlock();
		return 0;
	}

	rv = lag_map_retval(vpp_sdk_laguard_api_attack_enable_disable(
		idx, attack, enable));
	if (rv == 0) {
		c = lag_ifcfg_get(ifname ? ifname : "");
		if (!c) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
		c->enabled[attack] = enable ? 1 : 0;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_attack_set_action(const char *ifname,
				      uint32_t sw_if_index, int attack,
				      uint16_t actions)
{
	struct vpp_sdk_laguard_ifcfg *c;
	uint32_t idx;
	int rv;

	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	if (lag_actions_valid(actions)) {
		vpp_sdk_set_error("laguard: invalid actions 0x%x "
				  "(drop/forward-to-cpu/copy-to-cpu are "
				  "mutually exclusive)",
				  actions);
		return -EINVAL;
	}
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	c = lag_ifcfg_find(ifname ? ifname : NULL);
	if (c && c->actions[attack] == actions) {
		vpp_sdk_unlock();
		return 0;
	}

	rv = lag_map_retval(
		vpp_sdk_laguard_api_attack_set_action(idx, attack, actions));
	if (rv == 0) {
		c = lag_ifcfg_get(ifname ? ifname : "");
		if (!c) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
		c->actions[attack] = actions;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_attack_get(const char *ifname, uint32_t sw_if_index,
			       int attack, struct vpp_sdk_laguard_rule *rule)
{
	uint32_t idx;
	int rv;

	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	if (!rule)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv == 0) {
		struct vpp_sdk_laguard_rule r = { 0 };

		rv = lag_map_retval(
			vpp_sdk_laguard_api_attack_get(idx, attack, &r));
		if (rv == 0)
			*rule = r;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_attack_dump(const char *ifname, uint32_t sw_if_index,
				struct vpp_sdk_laguard_rule *rules, size_t *n)
{
	uint32_t idx;
	int rv;

	if (!rules || !n)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	memset(rules, 0, sizeof(*rules) * VPP_SDK_LAGUARD_ATTACK_MAX);
	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv == 0) {
		size_t got = 0;

		rv = lag_map_retval(
			vpp_sdk_laguard_api_attack_dump(idx, rules, &got));
		if (rv == 0)
			*n = got;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/* ---------------- 整接口 ---------------- */

int vpp_sdk_laguard_interface_set(const char *ifname, uint32_t sw_if_index,
				  const uint8_t *enabled,
				  const uint16_t *actions)
{
	struct vpp_sdk_laguard_ifcfg *c;
	uint32_t idx;
	int rv, i;

	if (!enabled || !actions)
		return -EINVAL;
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++)
		if (lag_actions_valid(actions[i])) {
			vpp_sdk_set_error("laguard: invalid actions[%d]=0x%x", i,
					  actions[i]);
			return -EINVAL;
		}
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}

	rv = lag_map_retval(
		vpp_sdk_laguard_api_interface_set(idx, enabled, actions));
	if (rv == 0) {
		c = lag_ifcfg_get(ifname ? ifname : "");
		if (!c) {
			vpp_sdk_unlock();
			return -ENOSPC;
		}
		for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
			c->enabled[i] = enabled[i] ? 1 : 0;
			c->actions[i] = actions[i];
		}
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_interface_get(const char *ifname, uint32_t sw_if_index,
				  uint32_t *enable_mask, uint16_t *actions)
{
	uint32_t idx;
	int rv;

	if (!enable_mask || !actions)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
	if (rv == 0) {
		struct vpp_sdk_laguard_rule rules[VPP_SDK_LAGUARD_ATTACK_MAX];
		size_t n = 0;
		uint32_t mask = 0;
		int i;

		rv = lag_map_retval(
			vpp_sdk_laguard_api_attack_dump(idx, rules, &n));
		if (rv == 0) {
			memset(actions, 0,
			       sizeof(uint16_t) * VPP_SDK_LAGUARD_ATTACK_MAX);
			for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
				actions[i] = rules[i].actions;
				if (rules[i].enabled)
					mask |= (1u << i);
			}
			*enable_mask = mask;
		}
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/* ---------------- 全局批量 ---------------- */

int vpp_sdk_laguard_attack_enable_all(int attack, int enable,
				      const char *ifname,
				      uint32_t sw_if_index,
				      int all_interfaces)
{
	uint32_t idx;
	uint32_t flags = 0;
	int rv;

	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	if (!all_interfaces) {
		vpp_sdk_lock();
		rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
		vpp_sdk_unlock();
		if (rv)
			return rv;
		return vpp_sdk_laguard_attack_enable_disable(ifname, idx,
							     attack, enable);
	}

	vpp_sdk_lock();
	rv = lag_map_retval(
		vpp_sdk_laguard_api_attack_enable_all(attack, enable, flags));
	/* 批量下发成功后，把影子中所有接口的该项也同步过去 */
	if (rv == 0) {
		struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
		int i;

		for (i = 0; i < sh->n_ifcfg; i++)
			if (sh->ifcfg[i].used)
				sh->ifcfg[i].enabled[attack] = enable ? 1 : 0;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_attack_set_action_all(int attack, uint16_t actions,
					  const char *ifname,
					  uint32_t sw_if_index,
					  int all_interfaces)
{
	uint32_t idx;
	int rv;

	if (attack < 0 || attack >= VPP_SDK_LAGUARD_ATTACK_MAX)
		return -EINVAL;
	if (lag_actions_valid(actions))
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	if (!all_interfaces) {
		vpp_sdk_lock();
		rv = lag_resolve_if(ifname, sw_if_index, NULL, &idx);
		vpp_sdk_unlock();
		if (rv)
			return rv;
		return vpp_sdk_laguard_attack_set_action(ifname, idx, attack,
							 actions);
	}

	vpp_sdk_lock();
	rv = lag_map_retval(vpp_sdk_laguard_api_attack_set_action_all(
		attack, actions, 0));
	if (rv == 0) {
		struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
		int i;

		for (i = 0; i < sh->n_ifcfg; i++)
			if (sh->ifcfg[i].used)
				sh->ifcfg[i].actions[attack] = actions;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/* ---------------- 默认策略 ---------------- */

int vpp_sdk_laguard_set_defaults(const uint8_t *enabled,
				 const uint16_t *actions)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	int i;

	if (!enabled || !actions)
		return -EINVAL;
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++)
		if (lag_actions_valid(actions[i]))
			return -EINVAL;

	vpp_sdk_lock();
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
		sh->defaults_enabled[i] = enabled[i] ? 1 : 0;
		sh->defaults_actions[i] = actions[i];
	}
	sh->defaults_set = true;
	vpp_sdk_unlock();
	return 0;
}

int vpp_sdk_laguard_interface_ensure(const char *ifname, uint32_t sw_if_index,
				     int override)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	struct vpp_port *p = NULL;
	uint32_t idx = sw_if_index;
	const uint8_t *en;
	const uint16_t *ac;
	int rv, i;

	vpp_sdk_lock();

	/* 接口必须存在；优先用 ifname 映射 */
	rv = lag_resolve_if(ifname, sw_if_index, &p, &idx);
	if (rv) {
		vpp_sdk_unlock();
		return rv;
	}
	/* 只处理顶层接口（子接口一期不支持，N7） */
	if (p && p->sw_if_index != idx) {
		vpp_sdk_unlock();
		return -EOPNOTSUPP;
	}

	/* 已配置且不强制覆盖：保持现有配置 */
	if (!override && lag_ifcfg_find(ifname)) {
		vpp_sdk_unlock();
		return 0;
	}

	en = sh->defaults_set ? sh->defaults_enabled : lag_default_enabled;
	ac = sh->defaults_set ? sh->defaults_actions : lag_default_actions;

	rv = vpp_sdk_laguard_interface_set(ifname, idx, en, ac);
	(void)i;
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/* ---------------- 统计 / 运维 / 全局 ---------------- */

int vpp_sdk_laguard_get_stats(uint32_t sw_if_index, int attack,
			      struct vpp_sdk_laguard_stat *stats, size_t *n)
{
	int rv;

	if (!stats || !n)
		return -EINVAL;
	if (attack < 0)
		attack = VPP_SDK_LAGUARD_ATTACK_MAX; /* NONE = 全部 */
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_map_retval(
		vpp_sdk_laguard_api_stats_dump(sw_if_index, attack, stats, n));
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_get_group_stats(struct vpp_sdk_laguard_group_stats *out)
{
	int rv;

	if (!out)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_map_retval(vpp_sdk_laguard_api_group_stats(out));
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_flush_groups(uint32_t sw_if_index, uint8_t af)
{
	int rv;

	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_map_retval(
		vpp_sdk_laguard_api_group_flush(sw_if_index, af));
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_get_global(struct vpp_sdk_laguard_global *cfg)
{
	int rv;

	if (!cfg)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_map_retval(vpp_sdk_laguard_api_get_global(cfg));
	if (rv == 0)
		vpp_sdk_laguard_shadow.global = *cfg;
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

int vpp_sdk_laguard_set_global(const struct vpp_sdk_laguard_global *cfg,
			       uint32_t which_mask, int port_op, uint32_t port)
{
	int rv;

	if (!cfg)
		return -EINVAL;
	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	rv = lag_map_retval(
		vpp_sdk_laguard_api_set_global(cfg, which_mask, port_op, port));
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/* ---------------- 告警 ---------------- */

/*
 * 告警事件回调（vapi_set_event_cb 注册）。
 *
 * 参数：
 *   ctx : vapi 上下文；
 *   arg : 注册时传入（本 SDK 传 NULL）；
 *   id  : 事件 ID（固定 laguard_alert）；
 *   msg : vapi_payload_laguard_alert *。
 *
 * 注意：
 *   - 只把事件拷贝进定长环形队列，不做 IO、不加锁；
 *   - 队列满丢最旧并 alert_dropped++；
 *   - 字段已是主机序，不要再 ntohl（vapi.c 已 swap_to_host）。
 */
vapi_error_e vpp_sdk_laguard_alert_event_cb(vapi_ctx_t ctx, void *arg,
					    void *msg)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	vapi_payload_laguard_alert *p = msg;
	struct vpp_sdk_laguard_alert *d;
	uint32_t next;

	(void)ctx;
	(void)arg;
	if (!p)
		return VAPI_OK;

	next = (sh->alert_q_tail + 1) % VPP_SDK_LAGUARD_ALERT_QUEUE;
	if (next == sh->alert_q_head) {
		/* 队列满：丢最旧 */
		sh->alert_q_head = (sh->alert_q_head + 1)
				   % VPP_SDK_LAGUARD_ALERT_QUEUE;
		sh->alert_dropped++;
	}
	d = &sh->alert_q[sh->alert_q_tail];
	d->sw_if_index = p->sw_if_index;
	d->attack = p->attack;
	d->af = p->af;
	d->action_taken = p->action_taken;
	d->proto = p->proto;
	memcpy(d->src_addr, p->src, sizeof(d->src_addr));
	memcpy(d->dst_addr, p->dst, sizeof(d->dst_addr));
	d->src_port = p->src_port;
	d->dst_port = p->dst_port;
	d->pkt_len = p->pkt_len;
	d->ts_ms = p->ts_ms;
	sh->alert_q_tail = next;
	return VAPI_OK;
}

int vpp_sdk_laguard_register_alert_cb(vpp_sdk_lag_alert_cb_t cb, void *arg)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	int rv = 0;

	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	vpp_sdk_lock();
	if (cb) {
		/* 先注册本地事件回调，再让 VPP 开始推送 */
		vapi_set_event_cb(vpp_sdk.ctx, vapi_msg_id_laguard_alert,
				  vpp_sdk_laguard_alert_event_cb, NULL);
		sh->alert_cb = cb;
		sh->alert_arg = arg;
		rv = lag_map_retval(vpp_sdk_laguard_api_want_alert(true));
		if (rv == 0)
			sh->alert_wanted = true;
	} else {
		if (sh->alert_wanted)
			(void)vpp_sdk_laguard_api_want_alert(false);
		vapi_clear_event_cb(vpp_sdk.ctx, vapi_msg_id_laguard_alert);
		sh->alert_wanted = false;
		sh->alert_cb = NULL;
		sh->alert_arg = NULL;
	}
	vpp_sdk_unlock();
	LAG_OK(rv);
	return rv;
}

/*
 * 轮询并派发告警。
 *
 * 语义（A1）：
 *   - timeout_ms == 0：非阻塞，只处理已在队列中的事件；
 *   - timeout_ms > 0 ：按秒向上取整等待（vapi 最小粒度 1 秒），
 *     总时长被切成 timeout_ms 毫秒内的若干 1 秒窗口。
 *
 * 返回值：本次派发的告警条数（>=0）；-ENOSYS / VPP_SDK_ERR。
 */
int vpp_sdk_laguard_poll(uint32_t timeout_ms)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	uint32_t wait_sec;
	int dispatched = 0;

	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;

	/*
	 * vapi 的 wait_time 是 u32 秒（不是毫秒；vapi.h:222）：
	 *   - 0  -> SVM_Q_NOWAIT；
	 *   - >0 -> 最多等待 N 秒。
	 * 因此对外毫秒语义必须换算：0 表示非阻塞，>0 向上取整到秒。
	 */
	wait_sec = timeout_ms ? (timeout_ms + 999) / 1000 : 0;

	vpp_sdk_lock();

	/* 先分发 VPP 队列里已到达的事件（事件回调把数据拷进 alert_q）。 */
	{
		vapi_error_e rv = wait_sec
			? vapi_dispatch_one_timedwait(vpp_sdk.ctx, wait_sec)
			: vapi_dispatch_one(vpp_sdk.ctx);

		if (rv != VAPI_OK && rv != VAPI_EAGAIN) {
			vpp_sdk_unlock();
			vpp_sdk_set_error("laguard: dispatch failed: %d",
					  (int)rv);
			return VPP_SDK_ERR;
		}
	}

	/* 处理队列中已有事件 */
	for (;;) {
		struct vpp_sdk_laguard_alert a;

		if (sh->alert_q_head == sh->alert_q_tail)
			break;
		a = sh->alert_q[sh->alert_q_head];
		sh->alert_q_head = (sh->alert_q_head + 1)
				   % VPP_SDK_LAGUARD_ALERT_QUEUE;
		/* 回调里禁止再调用 vpp_sdk_*（递归锁 + 等应答会死锁），
		 * 这里先解锁再回调、回调后再加锁。 */
		vpp_sdk_unlock();
		if (sh->alert_cb)
			sh->alert_cb(&a, sh->alert_arg);
		vpp_sdk_lock();
		dispatched++;
	}
	vpp_sdk_unlock();
	return dispatched;
}

/* ---------------- 能力探测与 reconcile ---------------- */

/*
 * 探测 laguard 消息能力（由 vpp_sdk_init 在 connect 之后调用）。
 *
 * 说明：
 *   - 用 vapi_is_msg_available 按"消息名+CRC"检查；缺失说明插件未加载
 *     或版本不匹配；
 *   - 任意一条缺失即 all_ok=false，laguard 公共接口返回 -ENOSYS，
 *     不影响 VLAN；
 *   - icmp_amp_supported 一期恒 false（插件未实现）。
 */
void vpp_sdk_laguard_caps_probe(vapi_ctx_t ctx)
{
	struct vpp_sdk_laguard_caps *c = &vpp_sdk_laguard_caps;

	memset(c, 0, sizeof(*c));
	c->attack_enable_disable = vapi_is_msg_available(
		ctx, vapi_msg_id_laguard_attack_enable_disable);
	c->attack_set_action =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_attack_set_action);
	c->attack_get = vapi_is_msg_available(ctx, vapi_msg_id_laguard_attack_get);
	c->attack_dump =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_attack_dump);
	c->interface_set =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_interface_set);
	c->interface_get =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_interface_get);
	c->attack_enable_all =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_attack_enable_all);
	c->attack_set_action_all = vapi_is_msg_available(
		ctx, vapi_msg_id_laguard_attack_set_action_all);
	c->set_global = vapi_is_msg_available(ctx, vapi_msg_id_laguard_set_global);
	c->get_global = vapi_is_msg_available(ctx, vapi_msg_id_laguard_get_global);
	c->stats_dump = vapi_is_msg_available(ctx, vapi_msg_id_laguard_stats_dump);
	c->group_stats_dump =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_group_stats_dump);
	c->group_flush =
		vapi_is_msg_available(ctx, vapi_msg_id_laguard_group_flush);
	c->want_alert = vapi_is_msg_available(ctx, vapi_msg_id_laguard_want_alert);
	c->alert_event = vapi_is_msg_available(ctx, vapi_msg_id_laguard_alert);
	c->icmp_amp_supported = false; /* 一期插件未实现（Q13） */

	c->all_ok = c->attack_enable_disable && c->attack_set_action
		    && c->attack_get && c->attack_dump && c->interface_set
		    && c->interface_get && c->attack_enable_all
		    && c->attack_set_action_all && c->set_global
		    && c->get_global && c->stats_dump && c->group_stats_dump
		    && c->group_flush && c->want_alert && c->alert_event;

	if (c->all_ok)
		vpp_sdk_log("laguard: plugin detected (15 messages + event)");
	else
		vpp_sdk_log("laguard: plugin not available; "
			    "laguard APIs disabled (-ENOSYS)");
}

/* 断开/释放时清理连接级状态（保留影子配置，供重连后 reconcile）。 */
void vpp_sdk_laguard_fini(void)
{
	memset(&vpp_sdk_laguard_caps, 0, sizeof(vpp_sdk_laguard_caps));
	vpp_sdk_laguard_shadow.alert_wanted = false;
	vpp_sdk_laguard_shadow.alert_q_head = vpp_sdk_laguard_shadow.alert_q_tail;
}

/*
 * 重连/启动后按影子重放 laguard 配置。
 *
 * 顺序（02-接口设计-v4.3.md §2.6.3）：
 *   1. 重新探测能力；
 *   2. set_global（影子）；
 *   3. 逐接口 interface_set（单次原子下发）；
 *   4. 若曾订阅告警，重新 want_alert。
 *
 * 注意：
 *   - 无任何影子配置时直接返回 0；
 *   - 能力不可用时返回 -ENOSYS，但不阻断 VLAN 对账。
 */
int vpp_sdk_laguard_reconcile(void)
{
	struct vpp_sdk_laguard_shadow *sh = &vpp_sdk_laguard_shadow;
	struct vpp_sdk_laguard_global g;
	int rv, first = 0, i;

	if (!vpp_sdk_laguard_caps.all_ok)
		return -ENOSYS;
	if (!sh->inited || sh->n_ifcfg == 0)
		return 0;

	/* 1) 全局参数 */
	g = sh->global;
	g.group_timeout_ms = g.group_timeout_ms ? g.group_timeout_ms
						: VPP_SDK_LAGUARD_DEF_GROUP_TIMEOUT_MS;
	g.tombstone_ttl_ms = g.tombstone_ttl_ms ? g.tombstone_ttl_ms
						: VPP_SDK_LAGUARD_DEF_TOMBSTONE_TTL_MS;
	g.expire_interval_ms = g.expire_interval_ms
					 ? g.expire_interval_ms
					 : VPP_SDK_LAGUARD_DEF_EXPIRE_INTERVAL_MS;
	g.max_groups = g.max_groups ? g.max_groups
				    : VPP_SDK_LAGUARD_DEF_MAX_GROUPS;
	g.max_frag_per_group = g.max_frag_per_group
				       ? g.max_frag_per_group
				       : VPP_SDK_LAGUARD_DEF_MAX_FRAG_PER_GROUP;
	g.mtu_limit = g.mtu_limit ? g.mtu_limit
				  : VPP_SDK_LAGUARD_DEF_MTU_LIMIT;
	rv = vpp_sdk_laguard_set_global(&g,
					VPP_SDK_LAGUARD_GF_GROUP_TIMEOUT
						| VPP_SDK_LAGUARD_GF_TOMBSTONE_TTL
						| VPP_SDK_LAGUARD_GF_EXPIRE_INTERVAL
						| VPP_SDK_LAGUARD_GF_MAX_GROUPS
						| VPP_SDK_LAGUARD_GF_MAX_FRAG
						| VPP_SDK_LAGUARD_GF_MTU_LIMIT,
					0, 0);
	if (rv && !first)
		first = rv;

	/* 2) 逐接口整段下发 */
	for (i = 0; i < sh->n_ifcfg; i++) {
		struct vpp_sdk_laguard_ifcfg *c = &sh->ifcfg[i];

		if (!c->used)
			continue;
		rv = vpp_sdk_laguard_interface_set(c->name, ~0U, c->enabled,
						   c->actions);
		if (rv && !first)
			first = rv;
	}

	/* 3) 告警订阅 */
	if (sh->alert_wanted && sh->alert_cb) {
		vapi_set_event_cb(vpp_sdk.ctx, vapi_msg_id_laguard_alert,
				  vpp_sdk_laguard_alert_event_cb, NULL);
		rv = lag_map_retval(vpp_sdk_laguard_api_want_alert(true));
		if (rv && !first)
			first = rv;
	}

	if (first)
		vpp_sdk_set_error("laguard reconcile failed (first error %d)",
				  first);
	else
		vpp_sdk_log("laguard reconcile done: %d interface(s)",
			    sh->n_ifcfg);
	return first;
}
