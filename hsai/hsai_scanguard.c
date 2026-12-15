// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_scanguard.c - scanguard（扫描探测防护）HSAI 边界实现。
 *
 * 职责（只做 SDK 调用编排，不含业务逻辑）：
 *   - 与 vpp-sdk 的 vpp_sdk_scanguard_* 一一对应封装（29 个函数）；
 *   - 每次调用前先触发懒连接（hsai_vpp_ready），但不因懒连接失败短路，
 *     保证 SDK 在未连接(-ENODEV)/超时(-ETIMEDOUT)时的影子语义不被破坏；
 *   - 返回值原样透传 SDK 负 errno；
 *   - 通过 HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, ...) 输出边界调用日志。
 *
 * 非 VPP 构建（未定义 HSL_USE_VPP_SDK）：
 *   - 提供全部符号的桩实现，统一返回 -ENOSYS（bool 返回 false、
 *     alert_dropped 返回 0、caps_get 清零后返回 -ENOSYS）；
 *   - 工具函数使用本地纯实现，语义与 SDK 一致。
 */
#include "hsai/hsai_scanguard.h"
#include "hsai/hsai_log.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#if defined(HSL_USE_VPP_SDK)

#include "hsai/hsai_vpp_vlan.h" /* hsai_vpp_ready()：懒连接 VPP SDK */
#include "vpp_sdk.h"
#include "vpp_sdk_scanguard.h"

/* 触发懒连接/重连；返回值不用于短路，仅告诉调用方可尝试，SDK 自己判状态。 */
#define SG_READY() ((void)hsai_vpp_ready())

/* ---------------- 能力 ---------------- */

bool hsai_scanguard_available(void)
{
	bool v;

	SG_READY();
	v = vpp_sdk_scanguard_available();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, "scanguard_available rv=%d",
		 v ? 1 : 0);
	return v;
}

bool hsai_scanguard_attack_supported(enum vpp_sdk_scanguard_attack attack)
{
	bool v;

	SG_READY();
	v = vpp_sdk_scanguard_attack_supported(attack);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_supported attack=%d rv=%d", (int)attack,
		 v ? 1 : 0);
	return v;
}

int hsai_scanguard_caps_get(struct vpp_sdk_scanguard_caps *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_caps_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_caps_get ver=%u mask=0x%x max_ifs=%u rv=%d",
		 out ? out->version : 0, out ? out->attack_mask : 0,
		 out ? out->max_ifs : 0, rv);
	return rv;
}

/* ---------------- 全局（告警限速） ---------------- */

int hsai_scanguard_global_set(const struct vpp_sdk_scanguard_global *g,
			      const char *reason)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_global_set(g, reason);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_global_set alert_rate=%u reason=%s rv=%d",
		 g ? g->alert_rate_per_s : 0, reason ? reason : "(null)", rv);
	return rv;
}

int hsai_scanguard_global_get(struct vpp_sdk_scanguard_global *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_global_get(out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_global_get alert_rate=%u rv=%d",
		 out ? out->alert_rate_per_s : 0, rv);
	return rv;
}

/* ---------------- 攻击配置（按接口与检测类） ---------------- */

int hsai_scanguard_attack_set(const char *ifname,
			      enum vpp_sdk_scanguard_attack attack,
			      const struct vpp_sdk_scanguard_attack_cfg *cfg,
			      const char *reason)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_attack_set(ifname, attack, cfg, reason);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_set if=%s attack=%s en=%d act=0x%x rate=%u win=%u blk=%u reason=%s rv=%d",
		 ifname ? ifname : "(null)",
		 attack == VPP_SDK_SG_IP_SWEEP
			 ? "ip-sweep"
			 : (attack == VPP_SDK_SG_PORT_SCAN ? "port-scan"
							    : "?"),
		 (cfg && cfg->enabled) ? 1 : 0, cfg ? cfg->actions : 0,
		 cfg ? cfg->max_rate : 0, cfg ? cfg->window_ms : 0,
		 cfg ? cfg->block_time_min : 0, reason ? reason : "(null)",
		 rv);
	return rv;
}

int hsai_scanguard_attack_get(const char *ifname,
			      enum vpp_sdk_scanguard_attack attack,
			      struct vpp_sdk_scanguard_attack_cfg *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_attack_get(ifname, attack, out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_get if=%s attack=%d rv=%d",
		 ifname ? ifname : "(null)", (int)attack, rv);
	return rv;
}

int hsai_scanguard_attack_status_get(const char *ifname,
				     enum vpp_sdk_scanguard_attack attack,
				     struct vpp_sdk_scanguard_attack_status *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_attack_status_get(ifname, attack, out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_status_get if=%s attack=%d eff=0x%x susp=%d reason=%d rv=%d",
		 ifname ? ifname : "(null)", (int)attack,
		 out ? out->effective_actions : 0,
		 (out && out->block_suspended) ? 1 : 0,
		 out ? (int)out->suspend_reason : 0, rv);
	return rv;
}

int hsai_scanguard_attack_dump(uint32_t start, uint32_t max,
			       vpp_sdk_scanguard_attack_cb cb, void *arg,
			       uint32_t *next)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_attack_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_dump start=%u max=%u next=%u rv=%d", start,
		 max, next ? *next : 0, rv);
	return rv;
}

int hsai_scanguard_if_clear(const char *ifname, const char *reason)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_if_clear(ifname, reason);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_if_clear if=%s reason=%s rv=%d",
		 ifname ? ifname : "(null)", reason ? reason : "(null)", rv);
	return rv;
}

/* ---------------- 统计 ---------------- */

int hsai_scanguard_stats_get(const char *ifname,
			     enum vpp_sdk_scanguard_attack attack,
			     struct vpp_sdk_scanguard_stats *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_stats_get(ifname, attack, out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_stats_get if=%s attack=%d rv=%d",
		 ifname ? ifname : "(null)", (int)attack, rv);
	return rv;
}

int hsai_scanguard_stats_dump(uint32_t start, uint32_t max,
			      vpp_sdk_scanguard_stats_cb cb, void *arg,
			      uint32_t *next)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_stats_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_stats_dump start=%u max=%u next=%u rv=%d", start,
		 max, next ? *next : 0, rv);
	return rv;
}

/* ---------------- 告警与审计 ---------------- */

int hsai_scanguard_alert_register(vpp_sdk_scanguard_alert_cb cb, void *arg)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_alert_register(cb, arg);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_alert_register cb=%p arg=%p rv=%d",
		 (void *)cb, arg, rv);
	return rv;
}

int hsai_scanguard_alert_unregister(void)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_alert_unregister();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_alert_unregister rv=%d", rv);
	return rv;
}

int hsai_scanguard_poll(uint32_t timeout_ms)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_poll(timeout_ms);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_poll timeout=%u rv=%d", timeout_ms, rv);
	return rv;
}

uint64_t hsai_scanguard_alert_dropped(void)
{
	uint64_t v;

	SG_READY();
	v = vpp_sdk_scanguard_alert_dropped();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_alert_dropped dropped=%llu",
		 (unsigned long long)v);
	return v;
}

int hsai_scanguard_audit_register(vpp_sdk_scanguard_audit_cb cb, void *arg)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_audit_register(cb, arg);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_audit_register cb=%p arg=%p rv=%d",
		 (void *)cb, arg, rv);
	return rv;
}

int hsai_scanguard_audit_unregister(void)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_audit_unregister();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_audit_unregister rv=%d", rv);
	return rv;
}

int hsai_scanguard_audit_dump(uint32_t start, uint32_t max,
			      vpp_sdk_scanguard_audit_cb cb, void *arg,
			      uint32_t *next)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_audit_dump(start, max, cb, arg, next);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_audit_dump start=%u max=%u next=%u rv=%d", start,
		 max, next ? *next : 0, rv);
	return rv;
}

/* ---------------- 导入与对账 ---------------- */

int hsai_scanguard_import(void)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_import();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, "scanguard_import rv=%d", rv);
	return rv;
}

int hsai_scanguard_reconcile(void)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_reconcile();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, "scanguard_reconcile rv=%d", rv);
	return rv;
}

bool hsai_scanguard_has_state(void)
{
	bool v;

	SG_READY();
	v = vpp_sdk_scanguard_has_state();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, "scanguard_has_state rv=%d",
		 v ? 1 : 0);
	return v;
}

bool hsai_scanguard_pending(void)
{
	bool v;

	SG_READY();
	v = vpp_sdk_scanguard_pending();
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD, "scanguard_pending rv=%d",
		 v ? 1 : 0);
	return v;
}

int hsai_scanguard_reset_shadow(bool confirm)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_reset_shadow(confirm);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_reset_shadow confirm=%d rv=%d", confirm ? 1 : 0,
		 rv);
	return rv;
}

/* ---------------- 工具 ---------------- */

const char *hsai_scanguard_attack_name(enum vpp_sdk_scanguard_attack attack)
{
	const char *ret;

	SG_READY();
	ret = vpp_sdk_scanguard_attack_name(attack);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_name attack=%d name=%s", (int)attack,
		 ret ? ret : "(null)");
	return ret;
}

int hsai_scanguard_attack_from_name(const char *name,
				    enum vpp_sdk_scanguard_attack *out)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_attack_from_name(name, out);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_attack_from_name name=%s attack=%d rv=%d",
		 name ? name : "(null)", out ? (int)*out : -1, rv);
	return rv;
}

const char *hsai_scanguard_action_str(uint8_t actions, char *buf,
				      size_t len)
{
	const char *ret;

	SG_READY();
	ret = vpp_sdk_scanguard_action_str(actions, buf, len);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_action_str actions=0x%x str=%s", actions,
		 ret ? ret : "(null)");
	return ret;
}

int hsai_scanguard_action_validate(enum vpp_sdk_scanguard_attack attack,
				   uint8_t actions)
{
	int rv;

	SG_READY();
	rv = vpp_sdk_scanguard_action_validate(attack, actions);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_action_validate attack=%d actions=0x%x rv=%d",
		 (int)attack, actions, rv);
	return rv;
}

const char *hsai_scanguard_suspend_reason_str(
	enum vpp_sdk_scanguard_suspend_reason r)
{
	const char *ret;

	SG_READY();
	ret = vpp_sdk_scanguard_suspend_reason_str(r);
	HSAI_LOG(HSL_HSAI_DBG_SCANGUARD,
		 "scanguard_suspend_reason_str reason=%d str=%s", (int)r,
		 ret ? ret : "(null)");
	return ret;
}

#else /* !HSL_USE_VPP_SDK：非 VPP 构建桩实现 */

/* 所有读写/对账/预留/回调/分页接口统一返回 -ENOSYS。 */
#define SG_STUB_INT(name, params, args)                                       \
	int name params                                                       \
	{                                                                     \
		args;                                                         \
		return -ENOSYS;                                               \
	}

SG_STUB_INT(hsai_scanguard_caps_get,
	    (struct vpp_sdk_scanguard_caps *out),
	    if (out) memset(out, 0, sizeof(*out)))
SG_STUB_INT(hsai_scanguard_global_set,
	    (const struct vpp_sdk_scanguard_global *g, const char *reason),
	    (void)g; (void)reason)
SG_STUB_INT(hsai_scanguard_global_get,
	    (struct vpp_sdk_scanguard_global *out), (void)out)
SG_STUB_INT(hsai_scanguard_attack_set,
	    (const char *ifname, enum vpp_sdk_scanguard_attack attack,
	     const struct vpp_sdk_scanguard_attack_cfg *cfg,
	     const char *reason),
	    (void)ifname; (void)attack; (void)cfg; (void)reason)
SG_STUB_INT(hsai_scanguard_attack_get,
	    (const char *ifname, enum vpp_sdk_scanguard_attack attack,
	     struct vpp_sdk_scanguard_attack_cfg *out),
	    (void)ifname; (void)attack; (void)out)
SG_STUB_INT(hsai_scanguard_attack_status_get,
	    (const char *ifname, enum vpp_sdk_scanguard_attack attack,
	     struct vpp_sdk_scanguard_attack_status *out),
	    (void)ifname; (void)attack; (void)out)
SG_STUB_INT(hsai_scanguard_attack_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_scanguard_attack_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SG_STUB_INT(hsai_scanguard_if_clear,
	    (const char *ifname, const char *reason),
	    (void)ifname; (void)reason)
SG_STUB_INT(hsai_scanguard_stats_get,
	    (const char *ifname, enum vpp_sdk_scanguard_attack attack,
	     struct vpp_sdk_scanguard_stats *out),
	    (void)ifname; (void)attack; (void)out)
SG_STUB_INT(hsai_scanguard_stats_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_scanguard_stats_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SG_STUB_INT(hsai_scanguard_alert_register,
	    (vpp_sdk_scanguard_alert_cb cb, void *arg), (void)cb; (void)arg)
SG_STUB_INT(hsai_scanguard_alert_unregister, (void), (void)0)
SG_STUB_INT(hsai_scanguard_poll, (uint32_t timeout_ms), (void)timeout_ms)
SG_STUB_INT(hsai_scanguard_audit_register,
	    (vpp_sdk_scanguard_audit_cb cb, void *arg), (void)cb; (void)arg)
SG_STUB_INT(hsai_scanguard_audit_unregister, (void), (void)0)
SG_STUB_INT(hsai_scanguard_audit_dump,
	    (uint32_t start, uint32_t max, vpp_sdk_scanguard_audit_cb cb,
	     void *arg, uint32_t *next),
	    (void)start; (void)max; (void)cb; (void)arg; (void)next)
SG_STUB_INT(hsai_scanguard_import, (void), (void)0)
SG_STUB_INT(hsai_scanguard_reconcile, (void), (void)0)
SG_STUB_INT(hsai_scanguard_reset_shadow, (bool confirm), (void)confirm)

bool hsai_scanguard_available(void)
{
	return false;
}

bool hsai_scanguard_attack_supported(enum vpp_sdk_scanguard_attack attack)
{
	(void)attack;
	return false;
}

uint64_t hsai_scanguard_alert_dropped(void)
{
	return 0;
}

bool hsai_scanguard_has_state(void)
{
	return false;
}

bool hsai_scanguard_pending(void)
{
	return false;
}

/*
 * 非 VPP 构建的本地工具函数：与 SDK v3.5 语义保持一致，保证
 * 无后端时 CLI 解析/校验/展示仍可工作。
 */
const char *hsai_scanguard_attack_name(enum vpp_sdk_scanguard_attack attack)
{
	switch (attack) {
	case VPP_SDK_SG_IP_SWEEP:
		return "ip-sweep";
	case VPP_SDK_SG_PORT_SCAN:
		return "port-scan";
	default:
		return NULL;
	}
}

int hsai_scanguard_attack_from_name(const char *name,
				    enum vpp_sdk_scanguard_attack *out)
{
	if (!name || !out)
		return -EINVAL;
	if (strcmp(name, "ip-sweep") == 0) {
		*out = VPP_SDK_SG_IP_SWEEP;
		return 0;
	}
	if (strcmp(name, "port-scan") == 0) {
		*out = VPP_SDK_SG_PORT_SCAN;
		return 0;
	}
	return -EINVAL;
}

const char *hsai_scanguard_action_str(uint8_t actions, char *buf,
				      size_t len)
{
	static const struct {
		uint8_t bit;
		const char *name;
	} names[] = {
		{ VPP_SDK_SG_ACTION_ALERT, "alert" },
		{ VPP_SDK_SG_ACTION_DROP, "drop" },
		{ VPP_SDK_SG_ACTION_BLOCK, "block" },
		{ VPP_SDK_SG_ACTION_COPY_COUNT, "copy-count" },
	};
	size_t i, used = 0;

	if (!buf || len == 0)
		return NULL;
	buf[0] = '\0';
	if (actions == 0) {
		snprintf(buf, len, "none");
		return buf;
	}
	for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
		int w;

		if (!(actions & names[i].bit))
			continue;
		w = snprintf(buf + used, len - used, "%s%s",
			     used ? " " : "", names[i].name);
		if (w < 0 || (size_t)w >= len - used)
			break;
		used += (size_t)w;
	}
	return buf;
}

int hsai_scanguard_action_validate(enum vpp_sdk_scanguard_attack attack,
				   uint8_t actions)
{
	int n;

	if ((int)attack < 0 || (int)attack >= VPP_SDK_SG_ATTACK_MAX)
		return -EINVAL;
	if (actions & ~VPP_SDK_SG_ACTION_ALL)
		return -EINVAL;
	n = !!(actions & VPP_SDK_SG_ACTION_DROP) +
	    !!(actions & VPP_SDK_SG_ACTION_BLOCK) +
	    !!(actions & VPP_SDK_SG_ACTION_COPY_COUNT);
	return n > 1 ? -EINVAL : 0;
}

const char *hsai_scanguard_suspend_reason_str(
	enum vpp_sdk_scanguard_suspend_reason r)
{
	switch (r) {
	case VPP_SDK_SG_SUSPEND_NONE:
		return "none";
	case VPP_SDK_SG_SUSPEND_AUTO_MITIGATION_OFF:
		return "auto-mitigation-off";
	case VPP_SDK_SG_SUSPEND_AUTO_BLOCK_OFF:
		return "auto-block-off";
	case VPP_SDK_SG_SUSPEND_GATE_DENIED:
		return "gate-denied";
	case VPP_SDK_SG_SUSPEND_URPF_DENIED:
		return "urpf-denied";
	case VPP_SDK_SG_SUSPEND_POLICY_SKIP:
		return "policy-skip";
	case VPP_SDK_SG_SUSPEND_TABLE_FULL:
		return "table-full";
	case VPP_SDK_SG_SUSPEND_SGCORE_UNAVAILABLE:
		return "sgcore-unavailable";
	default:
		return "unknown";
	}
}

#endif /* HSL_USE_VPP_SDK */
