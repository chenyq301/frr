/*
 * mock_vpp_sdk.c - VLAN 状态机单元测试的 mock 后端。
 *
 * 说明：
 *   - 本文件实现 vpp_sdk_vlan.c 依赖的 vpp_sdk_* 接口，不调用 vapi；
 *   - 记录调用顺序，并允许注入 create_subif/set_mtu/set_up 等失败；
 *   - 仅供 `make test` 使用，不进入 libvppsdk.so。
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

/* vlan.c 直接访问的全局单例与期望状态。 */
struct vpp_sdk vpp_sdk;
struct vpp_sdk_desired vpp_sdk_desired;

/* 测试不涉及真实加锁。 */
void vpp_sdk_lock(void) {}
void vpp_sdk_unlock(void) {}

bool vpp_sdk_env_truthy(const char *name)
{
	if (!strcmp(name, "VPP_SDK_PARENT_DOWN_STRICT"))
		return mock.parent_down_strict;
	return false;
}

/* 期望状态辅助：与 vpp_sdk.c 的实现保持同一语义（简化版）。 */
struct vpp_sdk_port_cfg *vpp_sdk_desired_find(const char *name)
{
	for (int i = 0; i < vpp_sdk_desired.nports; i++)
		if (vpp_sdk_desired.ports[i].used &&
		    !strcmp(vpp_sdk_desired.ports[i].name, name))
			return &vpp_sdk_desired.ports[i];
	return NULL;
}

struct vpp_sdk_port_cfg *vpp_sdk_desired_alloc(const char *name)
{
	struct vpp_sdk_port_cfg *cfg = vpp_sdk_desired_find(name);

	if (cfg)
		return cfg;
	for (int i = 0; i < vpp_sdk_desired.nports; i++) {
		if (!vpp_sdk_desired.ports[i].used) {
			cfg = &vpp_sdk_desired.ports[i];
			memset(cfg, 0, sizeof(*cfg));
			cfg->used = true;
			snprintf(cfg->name, sizeof(cfg->name), "%s", name);
			return cfg;
		}
	}
	if (vpp_sdk_desired.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	cfg = &vpp_sdk_desired.ports[vpp_sdk_desired.nports++];
	memset(cfg, 0, sizeof(*cfg));
	cfg->used = true;
	snprintf(cfg->name, sizeof(cfg->name), "%s", name);
	return cfg;
}

bool vpp_sdk_desired_has_state(void)
{
	return false;
}

/* reconcile 未在 mock 测试中调用，但链接需要该符号。 */
int vpp_sdk_reload_ports(void)
{
	return 0;
}

/* mock 全局状态。 */
struct mock_state mock;

/* 记录一次调用；超过上限则忽略。 */
static void record(const char *op, int a, int b, int c)
{
	if (mock.ncalls >= MOCK_MAX_CALLS)
		return;
	mock.calls[mock.ncalls].op = op;
	mock.calls[mock.ncalls].a = a;
	mock.calls[mock.ncalls].b = b;
	mock.calls[mock.ncalls].c = c;
	mock.ncalls++;
}

/* 统计某操作被调用的次数。 */
int mock_count(const char *op)
{
	int n = 0;

	for (int i = 0; i < mock.ncalls; i++)
		if (!strcmp(mock.calls[i].op, op))
			n++;
	return n;
}

/* 取第 n 次某操作的记录；找不到返回 NULL。 */
const struct mock_call *mock_get(const char *op, int n)
{
	for (int i = 0; i < mock.ncalls; i++) {
		if (!strcmp(mock.calls[i].op, op)) {
			if (n-- == 0)
				return &mock.calls[i];
		}
	}
	return NULL;
}

/* 清空调用记录与失败注入（保留 vpp_sdk 影子状态由测试管理）。 */
void mock_reset(void)
{
	mock.ncalls = 0;

	mock.create_fail = 0;
	mock.mtu_fail = 0;
	mock.up_fail = 0;
	mock.l2_fail = 0;
	mock.l2_fail_at = 0;
	mock.l2_calls = 0;
	mock.lookup_fail = 0;
	mock.pvid_fail = 0;
	mock.parent_down_strict = false;
	mock.next_index = 100;
	mock.lag_calls = 0;
	mock_lag_calls = 0;
	memset(mock.lag_last_enabled, 0, sizeof(mock.lag_last_enabled));
	memset(mock.lag_last_actions, 0, sizeof(mock.lag_last_actions));
	mock.last_error[0] = '\0';
	/* 测试默认模拟支持 PVID 的 VPP；需要验证降级时单独置 false。 */
	vpp_sdk.has_pvid = true;
}

/* ---- 被 vlan.c 调用的后端接口 ---- */

bool vpp_sdk_is_ready(void)
{
	return mock.ready;
}

struct vpp_port *vpp_sdk_find_port(const char *ifname)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

int vpp_sdk_bd_add_del(uint16_t vid, bool add)
{
	record(add ? "bd_add" : "bd_del", vid, 0, 0);
	return 0;
}

int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index)
{
	record("create_subif", (int)sub_id, (int)parent_sw_if_index,
	       (int)flags);
	if (mock.create_fail)
		return mock.create_fail;
	if (subif_sw_if_index)
		*subif_sw_if_index = mock.next_index++;
	return 0;
}

int vpp_sdk_delete_subif(uint32_t sw_if_index)
{
	record("delete_subif", (int)sw_if_index, 0, 0);
	return 0;
}

int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index)
{
	record("lookup_subif", (int)sub_id, (int)parent_sw_if_index, 0);
	if (mock.lookup_fail)
		return -ENOENT;
	return -ENOENT;
}

int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable)
{
	record(enable ? "l2_add" : "l2_del", (int)sw_if_index, bd_id, 0);
	mock.l2_calls++;
	if (mock.l2_fail &&
	    (mock.l2_fail_at == 0 || mock.l2_calls == mock.l2_fail_at))
		return mock.l2_fail;
	return 0;
}

int vpp_sdk_if_set_up(uint32_t sw_if_index)
{
	record("set_up", (int)sw_if_index, 0, 0);
	return mock.up_fail;
}

/*
 * mock：设置端口 PVID。记录为 "pvid_set"/"pvid_clear"，
 * 便于测试断言 native VLAN 的进出双向配置是否下发。
 */
int vpp_sdk_set_pvid(uint32_t sw_if_index, uint32_t pvid_sw_if_index,
		     uint16_t pvid_vid)
{
	bool on = (pvid_vid != 0 && pvid_sw_if_index != ~0u);

	record(on ? "pvid_set" : "pvid_clear", (int)sw_if_index,
	       (int)pvid_sw_if_index, (int)pvid_vid);
	return mock.pvid_fail;
}

int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	record("set_mtu", (int)sw_if_index, (int)mtu, 0);
	return mock.mtu_fail;
}

/* ---- 日志/错误：mock 只保存，不输出 ---- */

void vpp_sdk_log(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_warn(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_dbg(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_set_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(mock.last_error, sizeof(mock.last_error), fmt, ap);
	va_end(ap);
}

/* 清空错误文本（vpp_sdk.c 有此实现；mock 里同样清空）。 */
void vpp_sdk_clear_error(void)
{
	mock.last_error[0] = '\0';
}

const char *vpp_sdk_last_error(void)
{
	return mock.last_error[0] ? mock.last_error : "no error";
}

/* ================================================================== */
/* laguard 薄封装桩（只记录，不发送）                                  */
/*                                                                     */
/* 说明：单元测试只验证业务层的影子状态/幂等/默认策略，不需要真实    */
/* vapi；这里把 14 个 api_* 实现为"记录调用 + 成功返回"。              */
/* ================================================================== */

int mock_lag_calls;
int mock_lag_last_enabled[VPP_SDK_LAGUARD_ATTACK_MAX];

int vpp_sdk_laguard_api_attack_enable_disable(uint32_t sw_if_index, int attack,
					      int enable)
{
	record("lag_enable_disable", (int)sw_if_index, attack, enable);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_attack_set_action(uint32_t sw_if_index, int attack,
					  uint16_t actions)
{
	record("lag_set_action", (int)sw_if_index, attack, (int)actions);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_interface_set(uint32_t sw_if_index,
				      const uint8_t *enabled,
				      const uint16_t *actions)
{
	int i;

	record("lag_interface_set", (int)sw_if_index, 0, 0);
	mock.lag_calls++;
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
		mock.lag_last_enabled[i] = enabled[i];
		mock.lag_last_actions[i] = actions[i];
		mock_lag_last_enabled[i] = enabled[i];
	}
	mock_lag_calls = mock.lag_calls;
	return 0;
}

int vpp_sdk_laguard_api_attack_get(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_rule *out)
{
	record("lag_attack_get", (int)sw_if_index, attack, 0);
	mock.lag_calls++;
	if (out) {
		out->attack = (uint8_t)attack;
		out->enabled = 0;
		out->actions = 0;
	}
	return 0;
}

int vpp_sdk_laguard_api_attack_dump(uint32_t sw_if_index,
				    struct vpp_sdk_laguard_rule *rules,
				    size_t *n)
{
	int i;

	record("lag_attack_dump", (int)sw_if_index, 0, 0);
	mock.lag_calls++;
	for (i = 0; i < VPP_SDK_LAGUARD_ATTACK_MAX; i++) {
		rules[i].attack = (uint8_t)i;
		rules[i].enabled = 0;
		rules[i].actions = 0;
	}
	*n = VPP_SDK_LAGUARD_ATTACK_MAX;
	return 0;
}

int vpp_sdk_laguard_api_attack_enable_all(int attack, int enable,
					  uint32_t flags)
{
	record("lag_enable_all", attack, enable, (int)flags);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_attack_set_action_all(int attack, uint16_t actions,
					      uint32_t flags)
{
	record("lag_set_action_all", attack, (int)actions, (int)flags);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_set_global(const struct vpp_sdk_laguard_global *cfg,
				   uint32_t which_mask, int port_op,
				   uint32_t port)
{
	(void)cfg;
	record("lag_set_global", (int)which_mask, port_op, (int)port);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_get_global(struct vpp_sdk_laguard_global *cfg)
{
	record("lag_get_global", 0, 0, 0);
	mock.lag_calls++;
	if (cfg) {
		cfg->group_timeout_ms = 200;
		cfg->tombstone_ttl_ms = 2000;
		cfg->expire_interval_ms = 50;
		cfg->max_groups = 2048;
		cfg->max_frag_per_group = 32;
		cfg->mtu_limit = 9000;
	}
	return 0;
}

int vpp_sdk_laguard_api_stats_dump(uint32_t sw_if_index, int attack,
				   struct vpp_sdk_laguard_stat *stats,
				   size_t *n)
{
	record("lag_stats_dump", (int)sw_if_index, attack, 0);
	mock.lag_calls++;
	stats[0].sw_if_index = sw_if_index;
	stats[0].attack = (uint8_t)attack;
	stats[0].packets = 0;
	*n = 1;
	return 0;
}

int vpp_sdk_laguard_api_group_stats(struct vpp_sdk_laguard_group_stats *out)
{
	record("lag_group_stats", 0, 0, 0);
	mock.lag_calls++;
	if (out)
		memset(out, 0, sizeof(*out));
	return 0;
}

int vpp_sdk_laguard_api_group_flush(uint32_t sw_if_index, uint8_t af)
{
	record("lag_group_flush", (int)sw_if_index, af, 0);
	mock.lag_calls++;
	return 0;
}

int vpp_sdk_laguard_api_want_alert(bool enable)
{
	record("lag_want_alert", enable ? 1 : 0, 0, 0);
	mock.lag_calls++;
	return 0;
}

/* vapi 事件注册桩：单元测试不真正分发事件。 */
void vapi_set_event_cb(vapi_ctx_t ctx, vapi_msg_id_t id, vapi_event_cb cb,
		       void *arg)
{
	(void)ctx;
	(void)id;
	(void)cb;
	(void)arg;
}

void vapi_clear_event_cb(vapi_ctx_t ctx, vapi_msg_id_t id)
{
	(void)ctx;
	(void)id;
}

/* ================================================================== */
/* vapi 运行时桩（单元测试不需要真实 libvapiclient）                    */
/* ================================================================== */

/* 消息 ID 变量：由生成头声明为 extern，这里给出定义。 */
vapi_msg_id_t vapi_msg_id_laguard_attack_enable_disable = 1;
vapi_msg_id_t vapi_msg_id_laguard_attack_set_action = 2;
vapi_msg_id_t vapi_msg_id_laguard_attack_get = 3;
vapi_msg_id_t vapi_msg_id_laguard_attack_dump = 4;
vapi_msg_id_t vapi_msg_id_laguard_interface_set = 5;
vapi_msg_id_t vapi_msg_id_laguard_interface_get = 6;
vapi_msg_id_t vapi_msg_id_laguard_attack_enable_all = 7;
vapi_msg_id_t vapi_msg_id_laguard_attack_set_action_all = 8;
vapi_msg_id_t vapi_msg_id_laguard_set_global = 9;
vapi_msg_id_t vapi_msg_id_laguard_get_global = 10;
vapi_msg_id_t vapi_msg_id_laguard_stats_dump = 11;
vapi_msg_id_t vapi_msg_id_laguard_group_stats_dump = 12;
vapi_msg_id_t vapi_msg_id_laguard_group_flush = 13;
vapi_msg_id_t vapi_msg_id_laguard_want_alert = 14;
vapi_msg_id_t vapi_msg_id_laguard_alert = 15;

/* 能力探测：mock 一律返回"可用"，业务层测试用 caps_enable 覆盖。 */
bool vapi_is_msg_available(vapi_ctx_t ctx, vapi_msg_id_t id)
{
	(void)ctx;
	(void)id;
	return true;
}

/* 事件分发：单元测试不产生事件。 */
vapi_error_e vapi_dispatch_one(vapi_ctx_t ctx)
{
	(void)ctx;
	return VAPI_EAGAIN;
}

vapi_error_e vapi_dispatch_one_timedwait(vapi_ctx_t ctx, u32 wait_time)
{
	(void)ctx;
	(void)wait_time;
	return VAPI_EAGAIN;
}

/* vlan.c 的 reconcile 会调用 laguard 重放。
 * 用弱符号：test_laguard_mock 链接了真实业务层时以业务层为准，
 * test_vlan_mock 不链接业务层时用这个桩。 */
__attribute__((weak)) int vpp_sdk_laguard_reconcile(void)
{
	return 0;
}

/*
 * 预置若干端口映射（laguard 单元测试专用）。
 *
 * 说明：VLAN 测试自己用 add_port() 建端口，所以不能放进 mock_reset；
 * 这里单独提供，由 test_laguard_mock.c 在用例开始时调用。
 */
void mock_lag_setup_ports(void)
{
	memset(&vpp_sdk, 0, sizeof(vpp_sdk));
	vpp_sdk.ready = true;
	vpp_sdk.nports = 10;
	for (int i = 0; i < 10; i++) {
		snprintf(vpp_sdk.ports[i].name, sizeof(vpp_sdk.ports[i].name),
			 "eth%d", i);
		snprintf(vpp_sdk.ports[i].vpp_name,
			 sizeof(vpp_sdk.ports[i].vpp_name), "host-eth%d", i);
		vpp_sdk.ports[i].sw_if_index = (uint32_t)i;
	}
}

int mock_dd_calls = 0;

/* ---------------- ddosguard 薄封装桩（供 test_ddosguard_mock 使用） ---------------- */
int vpp_sdk_ddosguard_api_if_set(uint32_t sw_if_index, int enabled,
				 int block_allowed)
{
	mock_dd_calls++;
	(void) sw_if_index; (void) enabled; (void) block_allowed;
	return 0;
}

int vpp_sdk_ddosguard_api_if_get(uint32_t sw_if_index,
				 struct vpp_sdk_ddosguard_if *out)
{
	mock_dd_calls++;
	(void) sw_if_index;
	if (out)
		memset(out, 0, sizeof(*out));
	return 0;
}

int vpp_sdk_ddosguard_api_attack_set(
	const struct vpp_sdk_ddosguard_attack *cfg)
{
	mock_dd_calls++;
	(void) cfg;
	return 0;
}

int vpp_sdk_ddosguard_api_attack_get(int attack,
				     struct vpp_sdk_ddosguard_attack *out)
{
	mock_dd_calls++;
	(void) attack;
	if (out)
		memset(out, 0, sizeof(*out));
	return 0;
}

int vpp_sdk_ddosguard_api_attack_dump(vpp_sdk_ddosguard_attack_cb_t cb,
				      void *arg)
{
	mock_dd_calls++;
	(void) cb; (void) arg;
	return 0;
}

int vpp_sdk_ddosguard_api_victim_add_del(int is_add, uint8_t af, uint8_t plen,
					 uint32_t fib, const uint8_t addr[16])
{
	mock_dd_calls++;
	(void) is_add; (void) af; (void) plen; (void) fib; (void) addr;
	return 0;
}

int vpp_sdk_ddosguard_api_prefix_add_del(int is_add, int kind, uint8_t af,
					 uint8_t plen, uint32_t fib,
					 const uint8_t addr[16])
{
	mock_dd_calls++;
	(void) is_add; (void) kind; (void) af; (void) plen; (void) fib;
	(void) addr;
	return 0;
}

int vpp_sdk_ddosguard_api_block_add_del(int is_add, uint8_t af, uint8_t plen,
					uint32_t fib, uint32_t timeout_s,
					int manual, const uint8_t addr[16])
{
	mock_dd_calls++;
	(void) is_add; (void) af; (void) plen; (void) fib; (void) timeout_s;
	(void) manual; (void) addr;
	return 0;
}

int vpp_sdk_ddosguard_api_block_dump(vpp_sdk_ddosguard_block_cb_t cb,
				     void *arg)
{
	mock_dd_calls++;
	(void) cb; (void) arg;
	return 0;
}

int vpp_sdk_ddosguard_api_global_set(
	const struct vpp_sdk_ddosguard_global *g)
{
	mock_dd_calls++;
	(void) g;
	return 0;
}

int vpp_sdk_ddosguard_api_global_get(struct vpp_sdk_ddosguard_global *g)
{
	mock_dd_calls++;
	if (g)
		memset(g, 0, sizeof(*g));
	return 0;
}

int vpp_sdk_ddosguard_api_stats_dump(struct vpp_sdk_ddosguard_stats *stats,
				     size_t *n)
{
	mock_dd_calls++;
	(void) stats;
	if (n)
		*n = 0;
	return 0;
}

int vpp_sdk_ddosguard_api_want_alert(bool enable)
{
	mock_dd_calls++;
	(void) enable;
	return 0;
}

int vpp_sdk_ddosguard_dispatch(uint32_t timeout_ms)
{
	(void) timeout_ms;
	return 0;
}

__attribute__((weak)) int vpp_sdk_ddosguard_reconcile(void)
{
	return 0;
}


/* ================================================================== */
/* punt_policy 薄封装桩（只记录调用次数，不发送 VAPI）                 */
/* ================================================================== */
int mock_pp_calls = 0;
int mock_pp_last_reason_set = -1;
uint32_t mock_pp_last_mask = 0;
struct vpp_sdk_punt_policy_reason mock_pp_last_cfg;

int vpp_sdk_punt_policy_api_global_set(
	const struct vpp_sdk_punt_policy_global *g)
{
	mock_pp_calls++;
	(void) g;
	return 0;
}

int vpp_sdk_punt_policy_api_global_get(struct vpp_sdk_punt_policy_global *g)
{
	mock_pp_calls++;
	if (g) {
		g->enabled = 1;
		g->alert_enable = 1;
		g->global_pps = 0;
		g->global_burst = 0;
	}
	return 0;
}

int vpp_sdk_punt_policy_api_reason_set(uint16_t reason, uint32_t mask,
	const struct vpp_sdk_punt_policy_reason *cfg)
{
	mock_pp_calls++;
	mock_pp_last_reason_set = reason;
	mock_pp_last_mask = mask;
	if (cfg)
		mock_pp_last_cfg = *cfg;
	return 0;
}

/*
 * mock 版 punt_policy 默认值（真实实现位于 src/vpp_sdk_punt_policy.c，该文件
 * 依赖 punt_policy vapi 消息 ID，不编入本 mock 测试；这里给最小默认，
 * 只保证 mock_vpp_sdk 自足）。
 */
__attribute__((weak)) void
vpp_sdk_punt_policy_reason_default(uint16_t reason,
				   struct vpp_sdk_punt_policy_reason *out)
{
	if (!out)
		return;
	memset(out, 0, sizeof(*out));
	out->reason = reason;
	out->over_limit = VPP_SDK_PUNT_POLICY_OVER_DROP;
	out->priority = 7;
}

int vpp_sdk_punt_policy_api_reason_get(uint16_t reason,
	struct vpp_sdk_punt_policy_reason *out)
{
	mock_pp_calls++;
	if (out) {
		vpp_sdk_punt_policy_reason_default(reason, out);
		out->reason = reason;
	}
	return 0;
}

int vpp_sdk_punt_policy_api_stat_dump(uint16_t reason, uint32_t sw_if_index,
	struct vpp_sdk_punt_policy_stat *out, size_t max, size_t *n_out)
{
	(void) reason; (void) sw_if_index; (void) out; (void) max;
	mock_pp_calls++;
	if (n_out)
		*n_out = 0;
	return 0;
}

int vpp_sdk_punt_policy_api_want_alert(bool enable)
{
	mock_pp_calls++;
	(void) enable;
	return 0;
}

int vpp_sdk_punt_policy_api_dispatch(uint32_t timeout_sec)
{
	(void) timeout_sec;
	return 0;
}
