// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_srcpolicy.c - sgcore 源策略（srcpolicy）HSAI 边界实现。
 *
 * 职责（只做 SDK 调用编排，不含业务逻辑）：
 *   - 与 vpp-sdk 的 vpp_sdk_srcpolicy_* 一一对应封装（34 个函数）；
 *   - 每次调用前先触发懒连接（hsai_vpp_ready），但不因懒连接失败短路，
 *     保证 SDK 在未连接(-ENODEV)/超时(-ETIMEDOUT)时的影子语义不被破坏；
 *   - 返回值原样透传 SDK 负 errno；
 *   - 通过 HSAI_LOG(HSL_HSAI_DBG_SGCORE, ...) 输出边界调用日志。
 *
 * 非 VPP 构建（未定义 HSL_USE_VPP_SDK）：
 *   - 提供全部符号的桩实现，统一返回 -ENOSYS（has_state/pending 为 false，
 *     caps_get 清零后返回 -ENOSYS，gate_name 使用本地纯字符串实现）。
 */
#include "hsai/hsai_srcpolicy.h"
#include "hsai/hsai_log.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#if defined(HSL_USE_VPP_SDK)

#include "hsai/hsai_vpp_vlan.h" /* hsai_vpp_ready()：懒连接 VPP SDK */
#include "vpp_sdk.h"
#include "vpp_sdk_srcpolicy.h"

/* 触发懒连接/重连；返回值不用于短路，仅告诉调用方可尝试，SDK 自己判状态。 */
#define SR_READY() ((void)hsai_vpp_ready())

/* ---------------- 初始化与全局参数 ---------------- */

int hsai_srcpolicy_init(const struct vpp_sdk_srcpolicy_config *cfg,
			const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_init(cfg, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_init cfg=%s reason=%s rv=%d",
		 cfg ? "custom" : "NULL", reason ? reason : "(null)", rv);
	return rv;
}

int hsai_srcpolicy_global_set(const struct vpp_sdk_srcpolicy_global *g,
			      const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_global_set(g, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_global_set cap=%u audit=%u hyst=%u rv=%d",
		 g ? g->verdict_drop_cap : 0, g ? g->audit_retain : 0,
		 g ? g->verdict_hyst_pct : 0, rv);
	return rv;
}

int hsai_srcpolicy_global_get(struct vpp_sdk_srcpolicy_global *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_global_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_global_get rv=%d", rv);
	return rv;
}

/* ---------------- 能力与状态（只读） ---------------- */

int hsai_srcpolicy_caps_get(struct vpp_sdk_srcpolicy_caps *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_caps_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_caps_get ver=%u sgcore=%d rv=%d",
		 out ? out->version : 0, (out && out->sgcore_available) ? 1 : 0,
		 rv);
	return rv;
}

int hsai_srcpolicy_sync_status_get(struct vpp_sdk_srcpolicy_sync_status *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_sync_status_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_sync_status_get stalled=%d pending=%d rv=%d",
		 (out && out->proc_stalled) ? 1 : 0,
		 (out && out->pending) ? 1 : 0, rv);
	return rv;
}

int hsai_srcpolicy_stats_get(struct vpp_sdk_srcpolicy_stats *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_stats_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_stats_get rv=%d", rv);
	return rv;
}

/* ---------------- 开关与门槛 ---------------- */

int hsai_srcpolicy_auto_mitigation_set(bool on, const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(on, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_auto_mitigation_set on=%d reason=%s rv=%d",
		 on ? 1 : 0, reason ? reason : "(null)", rv);
	return rv;
}

int hsai_srcpolicy_auto_mitigation_get(bool *on)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_auto_mitigation_get(on);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_auto_mitigation_get on=%d rv=%d",
		 (on && *on) ? 1 : 0, rv);
	return rv;
}

int hsai_srcpolicy_block_policy_set(
	const struct vpp_sdk_srcpolicy_block_policy *p, const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_policy_set(p, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_policy_set auto_block=%d gate=0x%x rv=%d",
		 (p && p->auto_block) ? 1 : 0, p ? p->gate_mask : 0, rv);
	return rv;
}

int hsai_srcpolicy_block_policy_get(
	struct vpp_sdk_srcpolicy_block_policy *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_policy_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_policy_get auto_block=%d gate=0x%x rv=%d",
		 (out && out->auto_block) ? 1 : 0, out ? out->gate_mask : 0,
		 rv);
	return rv;
}

/* ---------------- 白名单与保护前缀 ---------------- */

int hsai_srcpolicy_allow_add(const struct vpp_sdk_srcpolicy_prefix *p,
			     uint32_t expire_min, const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_allow_add(p, expire_min, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_allow_add pfx=%u.%u.%u.%u/%u expire=%u rv=%d",
		 p ? p->addr[0] : 0, p ? p->addr[1] : 0, p ? p->addr[2] : 0,
		 p ? p->addr[3] : 0, p ? p->len : 0, expire_min, rv);
	return rv;
}

int hsai_srcpolicy_allow_del(const struct vpp_sdk_srcpolicy_prefix *p,
			     const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_allow_del(p, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_allow_del pfx=%u.%u.%u.%u/%u rv=%d",
		 p ? p->addr[0] : 0, p ? p->addr[1] : 0, p ? p->addr[2] : 0,
		 p ? p->addr[3] : 0, p ? p->len : 0, rv);
	return rv;
}

int hsai_srcpolicy_allow_clear(const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_allow_clear(reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_allow_clear rv=%d", rv);
	return rv;
}

int hsai_srcpolicy_allow_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
			      uint32_t *next)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_allow_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_allow_dump start=%u max=%u next=%u rv=%d",
		 start, max, next ? *next : 0, rv);
	return rv;
}

int hsai_srcpolicy_protect_add(const struct vpp_sdk_srcpolicy_prefix *p,
			       const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_protect_add(p, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_protect_add pfx=%u.%u.%u.%u/%u rv=%d",
		 p ? p->addr[0] : 0, p ? p->addr[1] : 0, p ? p->addr[2] : 0,
		 p ? p->addr[3] : 0, p ? p->len : 0, rv);
	return rv;
}

int hsai_srcpolicy_protect_del(const struct vpp_sdk_srcpolicy_prefix *p,
			       const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_protect_del(p, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_protect_del pfx=%u.%u.%u.%u/%u rv=%d",
		 p ? p->addr[0] : 0, p ? p->addr[1] : 0, p ? p->addr[2] : 0,
		 p ? p->addr[3] : 0, p ? p->len : 0, rv);
	return rv;
}

int hsai_srcpolicy_protect_clear(const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_protect_clear(reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_protect_clear rv=%d", rv);
	return rv;
}

int hsai_srcpolicy_protect_dump(uint32_t start, uint32_t max,
				vpp_sdk_srcpolicy_prefix_cb cb, void *arg,
				uint32_t *next)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_protect_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_protect_dump start=%u max=%u next=%u rv=%d",
		 start, max, next ? *next : 0, rv);
	return rv;
}

/* ---------------- 黑名单 ---------------- */

int hsai_srcpolicy_block_add(const struct vpp_sdk_srcpolicy_ip4 *addr,
			     uint32_t expire_min, const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_add(addr, expire_min, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_add addr=%u.%u.%u.%u expire=%u rv=%d",
		 addr ? addr->addr[0] : 0, addr ? addr->addr[1] : 0,
		 addr ? addr->addr[2] : 0, addr ? addr->addr[3] : 0,
		 expire_min, rv);
	return rv;
}

int hsai_srcpolicy_block_del(const struct vpp_sdk_srcpolicy_ip4 *addr,
			     const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_del(addr, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_del addr=%u.%u.%u.%u rv=%d",
		 addr ? addr->addr[0] : 0, addr ? addr->addr[1] : 0,
		 addr ? addr->addr[2] : 0, addr ? addr->addr[3] : 0, rv);
	return rv;
}

int hsai_srcpolicy_block_clear(enum vpp_sdk_srcpolicy_clear_scope scope,
			       const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_clear(scope, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_clear scope=%d rv=%d", (int)scope, rv);
	return rv;
}

int hsai_srcpolicy_block_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_entry_cb cb, void *arg,
			      uint32_t *next)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_block_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_block_dump start=%u max=%u next=%u rv=%d",
		 start, max, next ? *next : 0, rv);
	return rv;
}

/* ---------------- 持久 DROP 裁决 ---------------- */

int hsai_srcpolicy_verdict_dump(uint32_t start, uint32_t max,
				vpp_sdk_srcpolicy_verdict_cb cb, void *arg,
				uint32_t *next)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_verdict_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_verdict_dump start=%u max=%u next=%u rv=%d",
		 start, max, next ? *next : 0, rv);
	return rv;
}

int hsai_srcpolicy_verdict_usage_get(
	struct vpp_sdk_srcpolicy_verdict_usage *out)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_verdict_usage_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_verdict_usage_get live=%u cap=%u full=%d rv=%d",
		 out ? out->live : 0, out ? out->cap : 0,
		 (out && out->full) ? 1 : 0, rv);
	return rv;
}

int hsai_srcpolicy_verdict_clear(
	const struct vpp_sdk_srcpolicy_verdict_filter *f, const char *reason)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_verdict_clear(f, reason);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_verdict_clear all=%d if=%u attack=%d has_src=%d rv=%d",
		 (f && f->all) ? 1 : 0, f ? f->sw_if_index : 0,
		 f ? f->attack : -1, (f && f->has_src) ? 1 : 0, rv);
	return rv;
}

/* ---------------- 告警与审计（SDK 预留） ---------------- */

int hsai_srcpolicy_alert_register(vpp_sdk_srcpolicy_alert_cb cb, void *arg)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_alert_register(cb, arg);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_alert_register cb=%s rv=%d", cb ? "set" : "NULL",
		 rv);
	return rv;
}

int hsai_srcpolicy_poll(uint32_t timeout_ms)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_poll(timeout_ms);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_poll timeout_ms=%u rv=%d", timeout_ms, rv);
	return rv;
}

int hsai_srcpolicy_audit_dump(uint32_t start, uint32_t max,
			      vpp_sdk_srcpolicy_audit_cb cb, void *arg,
			      uint32_t *next)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_audit_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_audit_dump start=%u max=%u next=%u rv=%d",
		 start, max, next ? *next : 0, rv);
	return rv;
}

/* ---------------- 对账与影子 ---------------- */

int hsai_srcpolicy_reconcile(void)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_reconcile();
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_reconcile rv=%d", rv);
	return rv;
}

int hsai_srcpolicy_reconcile_full(void)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_reconcile_full();
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_reconcile_full rv=%d", rv);
	return rv;
}

bool hsai_srcpolicy_has_state(void)
{
	bool has;

	SR_READY();
	has = vpp_sdk_srcpolicy_has_state();
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_has_state has=%d",
		 has ? 1 : 0);
	return has;
}

bool hsai_srcpolicy_pending(void)
{
	bool pending;

	SR_READY();
	pending = vpp_sdk_srcpolicy_pending();
	HSAI_LOG(HSL_HSAI_DBG_SGCORE, "srcpolicy_pending pending=%d",
		 pending ? 1 : 0);
	return pending;
}

int hsai_srcpolicy_reset_shadow(bool confirm)
{
	int rv;

	SR_READY();
	rv = vpp_sdk_srcpolicy_reset_shadow(confirm);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_reset_shadow confirm=%d rv=%d", confirm ? 1 : 0,
		 rv);
	return rv;
}

/* ---------------- 工具 ---------------- */

const char *hsai_srcpolicy_gate_name(uint32_t gate_mask, char *buf,
				     size_t len)
{
	const char *ret;

	SR_READY();
	ret = vpp_sdk_srcpolicy_gate_name(gate_mask, buf, len);
	HSAI_LOG(HSL_HSAI_DBG_SGCORE,
		 "srcpolicy_gate_name mask=0x%x name=%s rv=%s", gate_mask,
		 ret ? ret : "(null)", ret ? "ok" : "NULL");
	return ret;
}

#else /* !HSL_USE_VPP_SDK：非 VPP 构建桩实现 */

/* 所有读写/对账/预留接口统一返回 -ENOSYS。 */
#define SR_STUB_INT(name, params, args)                                       \
	int name params                                                       \
	{                                                                     \
		args;                                                         \
		return -ENOSYS;                                               \
	}

SR_STUB_INT(hsai_srcpolicy_init,
	    (const struct vpp_sdk_srcpolicy_config *cfg, const char *reason),
	    (void)cfg; (void)reason)
SR_STUB_INT(hsai_srcpolicy_global_set,
	    (const struct vpp_sdk_srcpolicy_global *g, const char *reason),
	    (void)g; (void)reason)
SR_STUB_INT(hsai_srcpolicy_global_get,
	    (struct vpp_sdk_srcpolicy_global *out), (void)out)
SR_STUB_INT(hsai_srcpolicy_caps_get,
	    (struct vpp_sdk_srcpolicy_caps *out),
	    if (out) memset(out, 0, sizeof(*out)))
SR_STUB_INT(hsai_srcpolicy_sync_status_get,
	    (struct vpp_sdk_srcpolicy_sync_status *out), (void)out)
SR_STUB_INT(hsai_srcpolicy_stats_get,
	    (struct vpp_sdk_srcpolicy_stats *out), (void)out)
SR_STUB_INT(hsai_srcpolicy_auto_mitigation_set,
	    (bool on, const char *reason), (void)on; (void)reason)
SR_STUB_INT(hsai_srcpolicy_auto_mitigation_get, (bool *on), (void)on)
SR_STUB_INT(hsai_srcpolicy_block_policy_set,
	    (const struct vpp_sdk_srcpolicy_block_policy *p,
	     const char *reason),
	    (void)p; (void)reason)
SR_STUB_INT(hsai_srcpolicy_block_policy_get,
	    (struct vpp_sdk_srcpolicy_block_policy *out), (void)out)
SR_STUB_INT(hsai_srcpolicy_allow_add,
	    (const struct vpp_sdk_srcpolicy_prefix *p, uint32_t expire_min,
	     const char *reason),
	    (void)p; (void)expire_min; (void)reason)
SR_STUB_INT(hsai_srcpolicy_allow_del,
	    (const struct vpp_sdk_srcpolicy_prefix *p, const char *reason),
	    (void)p; (void)reason)
SR_STUB_INT(hsai_srcpolicy_allow_clear, (const char *reason), (void)reason)
SR_STUB_INT(hsai_srcpolicy_allow_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SR_STUB_INT(hsai_srcpolicy_protect_add,
	    (const struct vpp_sdk_srcpolicy_prefix *p, const char *reason),
	    (void)p; (void)reason)
SR_STUB_INT(hsai_srcpolicy_protect_del,
	    (const struct vpp_sdk_srcpolicy_prefix *p, const char *reason),
	    (void)p; (void)reason)
SR_STUB_INT(hsai_srcpolicy_protect_clear, (const char *reason), (void)reason)
SR_STUB_INT(hsai_srcpolicy_protect_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_srcpolicy_prefix_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SR_STUB_INT(hsai_srcpolicy_block_add,
	    (const struct vpp_sdk_srcpolicy_ip4 *addr, uint32_t expire_min,
	     const char *reason),
	    (void)addr; (void)expire_min; (void)reason)
SR_STUB_INT(hsai_srcpolicy_block_del,
	    (const struct vpp_sdk_srcpolicy_ip4 *addr, const char *reason),
	    (void)addr; (void)reason)
SR_STUB_INT(hsai_srcpolicy_block_clear,
	    (enum vpp_sdk_srcpolicy_clear_scope scope, const char *reason),
	    (void)scope; (void)reason)
SR_STUB_INT(hsai_srcpolicy_block_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_srcpolicy_entry_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SR_STUB_INT(hsai_srcpolicy_verdict_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_srcpolicy_verdict_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SR_STUB_INT(hsai_srcpolicy_verdict_usage_get,
	    (struct vpp_sdk_srcpolicy_verdict_usage *out), (void)out)
SR_STUB_INT(hsai_srcpolicy_verdict_clear,
	    (const struct vpp_sdk_srcpolicy_verdict_filter *f,
	     const char *reason),
	    (void)f; (void)reason)
SR_STUB_INT(hsai_srcpolicy_alert_register,
	    (vpp_sdk_srcpolicy_alert_cb cb, void *arg), (void)cb; (void)arg)
SR_STUB_INT(hsai_srcpolicy_poll, (uint32_t timeout_ms), (void)timeout_ms)
SR_STUB_INT(hsai_srcpolicy_audit_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_srcpolicy_audit_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SR_STUB_INT(hsai_srcpolicy_reconcile, (void), (void)0)
SR_STUB_INT(hsai_srcpolicy_reconcile_full, (void), (void)0)
SR_STUB_INT(hsai_srcpolicy_reset_shadow, (bool confirm), (void)confirm)

bool hsai_srcpolicy_has_state(void)
{
	return false;
}

bool hsai_srcpolicy_pending(void)
{
	return false;
}

/*
 * 非 VPP 构建的 gate_name 本地实现：
 * 与 SDK vpp_sdk_srcpolicy_gate_name 保持同样的输出格式：
 *   mask==0 -> "none"；否则按 syn-complete、urpf-strict 顺序以空格拼接。
 */
const char *hsai_srcpolicy_gate_name(uint32_t gate_mask, char *buf,
				     size_t len)
{
	if (!buf || len == 0)
		return NULL;
	if (gate_mask == VPP_SDK_SRCPOLICY_GATE_NONE) {
		snprintf(buf, len, "none");
		return buf;
	}
	buf[0] = '\0';
	if (gate_mask & VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE)
		snprintf(buf, len, "syn-complete");
	if (gate_mask & VPP_SDK_SRCPOLICY_GATE_URPF_STRICT)
		snprintf(buf + strlen(buf), len - strlen(buf), "%s%s",
			 buf[0] ? " " : "", "urpf-strict");
	return buf;
}

#endif /* HSL_USE_VPP_SDK */
