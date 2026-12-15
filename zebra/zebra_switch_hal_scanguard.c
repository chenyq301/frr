// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_hal_scanguard.c - scanguard HAL 适配层实现
 *
 * 只做两件事：
 *   1. 调用 HSL（hsl_sgcore_* / hsl_fwzone_* / hsl_scanguard_*）完成操作；
 *   2. 把 HSL 状态码统一映射成 errno 负值，供 zebra 数据层/CLI 使用。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SCANGUARD, ...)，由
 *       "debug zebra hal scanguard" 控制。
 */
#include <zebra.h>

#include <errno.h>

#include "log.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_hal_scanguard.h"

/* CLI 无用户 reason，HAL 为 BLOCK urpf-strict 合成合法固定 reason。 */
#define SC_HAL_REASON_URPF "hsl_sg_urpf"

#define SC_HAL_DBG(fmt, ...)                                                  \
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)

/* HSL 状态码 -> errno 负值。 */
int zebra_hal_scanguard_errno(int hsl_rc)
{
	switch (hsl_rc) {
	case HSL_OK:
		return 0;
	case HSL_ERR_INVAL:
		return -EINVAL;
	case HSL_ERR_NOMEM:
		return -ENOMEM;
	case HSL_ERR_NOTSUP:
		return -EOPNOTSUPP;
	case HSL_ERR_EXIST:
		return -EEXIST;
	case HSL_ERR_NOENT:
		return -ENOENT;
	case HSL_ERR_BUSY:
		return -EBUSY;
	case HSL_ERR_SDK:
		return -EIO;
	case HSL_ERR_PARTIAL:
		return -EREMOTEIO;
	case HSL_ERR_NOSPC:
		return -ENOSPC;
	case HSL_ERR_PERM:
		return -EPERM;
	case HSL_ERR_NODEV:
		return -ENODEV;
	case HSL_ERR_TIMEDOUT:
		return -ETIMEDOUT;
	default:
		return -EIO;
	}
}

/* ---------------- 生命周期/对账 ---------------- */

int zebra_hal_scanguard_init(void)
{
	SC_HAL_DBG("scanguard HAL init");
	/* fwzone 必须在 hsl_scanguard_init 之前初始化；sgcore 由 srcpolicy HAL 初始化。 */
	hsl_fwzone_init();
	hsl_scanguard_init();
	return 0;
}

void zebra_hal_scanguard_fini(void)
{
	SC_HAL_DBG("scanguard HAL fini");
	hsl_scanguard_fini();
	hsl_fwzone_fini();
}

int zebra_hal_scanguard_reconcile(void)
{
	int rc, rc2;

	/* 按设计顺序：src-policy（sgcore）先于 scanguard。 */
	rc = hsl_sgcore_reconcile();
	SC_HAL_DBG("reconcile sgcore rc=%d", rc);
	rc2 = hsl_scanguard_reconcile();
	SC_HAL_DBG("reconcile scanguard rc=%d", rc2);
	if (rc == HSL_OK && rc2 == HSL_OK)
		return 0;
	/* 优先返回非 OK 的一个；两者都失败且不同则返回首个。 */
	if (rc != HSL_OK)
		return zebra_hal_scanguard_errno(rc);
	return zebra_hal_scanguard_errno(rc2);
}

bool zebra_hal_scanguard_pending(void)
{
	return hsl_scanguard_pending() || hsl_sgcore_pending();
}

/* ---------------- profile / zone ---------------- */

int zebra_hal_scanguard_profile_create(const char *name)
{
	int rc = hsl_fwzone_profile_create(name);

	SC_HAL_DBG("profile create %s rc=%d", name ? name : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_profile_delete(const char *name)
{
	int rc = hsl_fwzone_profile_delete(name);

	SC_HAL_DBG("profile delete %s rc=%d", name ? name : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_profile_set_desc(const char *name, const char *desc)
{
	int rc = hsl_fwzone_profile_set_desc(name, desc);

	SC_HAL_DBG("profile desc %s rc=%d", name ? name : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_profile_dump(hsl_fwzone_profile_cb cb, void *arg)
{
	int rc = hsl_fwzone_profile_dump(cb, arg);

	SC_HAL_DBG("profile dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_create(const char *name)
{
	int rc = hsl_fwzone_zone_create(name);

	SC_HAL_DBG("zone create %s rc=%d", name ? name : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_delete(const char *name)
{
	int rc = hsl_fwzone_zone_delete(name);

	SC_HAL_DBG("zone delete %s rc=%d", name ? name : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_set_priority(const char *name, uint16_t prio)
{
	int rc = hsl_fwzone_zone_set_priority(name, prio);

	SC_HAL_DBG("zone priority %s %u rc=%d", name ? name : "(null)",
		   prio, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_add_if(const char *zone, const char *ifname)
{
	int rc = hsl_fwzone_zone_add_if(zone, ifname);

	SC_HAL_DBG("zone add if %s %s rc=%d", zone ? zone : "(null)",
		   ifname ? ifname : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_del_if(const char *zone, const char *ifname)
{
	int rc = hsl_fwzone_zone_del_if(zone, ifname);

	SC_HAL_DBG("zone del if %s %s rc=%d", zone ? zone : "(null)",
		   ifname ? ifname : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_bind_profile(const char *zone,
					  const char *profile)
{
	int rc = hsl_fwzone_zone_bind_profile(zone, profile);

	SC_HAL_DBG("zone bind %s -> %s rc=%d", zone ? zone : "(null)",
		   profile ? profile : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_unbind_profile(const char *zone)
{
	int rc = hsl_fwzone_zone_unbind_profile(zone);

	SC_HAL_DBG("zone unbind %s rc=%d", zone ? zone : "(null)", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_dump(hsl_fwzone_zone_cb cb, void *arg)
{
	int rc = hsl_fwzone_zone_dump(cb, arg);

	SC_HAL_DBG("zone dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_zone_find(const char *name)
{
	return hsl_fwzone_zone_find(name);
}

int zebra_hal_scanguard_zone_profile_idx(int zone_idx)
{
	return hsl_fwzone_zone_profile_idx(zone_idx);
}

int zebra_hal_scanguard_zone_if_foreach(int zone_idx,
					void (*fn)(const char *, void *),
					void *arg)
{
	int rc = hsl_fwzone_zone_if_foreach(zone_idx, fn, arg);

	return zebra_hal_scanguard_errno(rc);
}

/* ---------------- profile 攻击配置 ---------------- */

int zebra_hal_scanguard_attack_enable(const char *profile,
				      enum hsl_sg_attack attack, bool enable)
{
	int rc = hsl_scanguard_attack_enable(profile, attack, enable);

	SC_HAL_DBG("attack enable profile=%s attack=%d en=%d rc=%d",
		   profile ? profile : "(null)", (int)attack, enable ? 1 : 0,
		   rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_set_max_rate(const char *profile,
					    enum hsl_sg_attack attack,
					    uint32_t max_rate)
{
	int rc = hsl_scanguard_attack_set_max_rate(profile, attack, max_rate);

	SC_HAL_DBG("attack max-rate profile=%s attack=%d rate=%u rc=%d",
		   profile ? profile : "(null)", (int)attack, max_rate, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_set_block_time(const char *profile,
					      enum hsl_sg_attack attack,
					      uint32_t block_time_min)
{
	int rc = hsl_scanguard_attack_set_block_time(profile, attack,
						     block_time_min);

	SC_HAL_DBG("attack block-time profile=%s attack=%d blk=%u rc=%d",
		   profile ? profile : "(null)", (int)attack, block_time_min,
		   rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_action_add(const char *profile,
					  enum hsl_sg_attack attack,
					  uint8_t action)
{
	int rc = hsl_scanguard_attack_action_add(profile, attack, action);

	SC_HAL_DBG("attack action add profile=%s attack=%d action=0x%x rc=%d",
		   profile ? profile : "(null)", (int)attack, action, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_action_del(const char *profile,
					  enum hsl_sg_attack attack,
					  uint8_t action)
{
	int rc = hsl_scanguard_attack_action_del(profile, attack, action);

	SC_HAL_DBG("attack action del profile=%s attack=%d action=0x%x rc=%d",
		   profile ? profile : "(null)", (int)attack, action, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_clear(const char *profile,
				     enum hsl_sg_attack attack)
{
	int rc = hsl_scanguard_attack_clear(profile, attack);

	SC_HAL_DBG("attack clear profile=%s attack=%d rc=%d",
		   profile ? profile : "(null)", (int)attack, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_get(const char *profile,
				   enum hsl_sg_attack attack,
				   struct hsl_scanguard_attack_cfg *out)
{
	int rc = hsl_scanguard_attack_get(profile, attack, out);

	SC_HAL_DBG("attack get profile=%s attack=%d rc=%d",
		   profile ? profile : "(null)", (int)attack, rc);
	return zebra_hal_scanguard_errno(rc);
}

/* ---------------- 查询 ---------------- */

int zebra_hal_scanguard_attack_status_get(
	const char *ifname, enum hsl_sg_attack attack,
	struct hsl_scanguard_attack_status *out)
{
	int rc = hsl_scanguard_attack_status_get(ifname, attack, out);

	SC_HAL_DBG("attack status get if=%s attack=%d rc=%d",
		   ifname ? ifname : "(null)", (int)attack, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_attack_dump(hsl_scanguard_attack_cb cb, void *arg)
{
	int rc = hsl_scanguard_attack_dump(cb, arg);

	SC_HAL_DBG("attack dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_stats_get(const char *ifname, enum hsl_sg_attack attack,
				  struct hsl_scanguard_stats *out)
{
	int rc = hsl_scanguard_stats_get(ifname, attack, out);

	SC_HAL_DBG("stats get if=%s attack=%d rc=%d",
		   ifname ? ifname : "(null)", (int)attack, rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_stats_dump(hsl_scanguard_stats_cb cb, void *arg)
{
	int rc = hsl_scanguard_stats_dump(cb, arg);

	SC_HAL_DBG("stats dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_if_state_get(const char *ifname,
				     struct hsl_scanguard_if_state *out)
{
	int rc = hsl_scanguard_if_state_get(ifname, out);

	SC_HAL_DBG("if state get if=%s rc=%d", ifname ? ifname : "(null)",
		   rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_audit_dump(hsl_scanguard_audit_cb cb, void *arg)
{
	int rc = hsl_scanguard_audit_dump(cb, arg);

	SC_HAL_DBG("audit dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

/* ---------------- BLOCK urpf-strict ---------------- */

int zebra_hal_scanguard_block_urpf_strict_set(bool enable, const char *reason)
{
	const char *r = (reason && reason[0]) ? reason : SC_HAL_REASON_URPF;
	int rc = hsl_sgcore_block_urpf_strict_set(enable, r);

	SC_HAL_DBG("block urpf-strict %s rc=%d", enable ? "enable" : "disable",
		   rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_block_urpf_strict_get(bool *enable)
{
	int rc = hsl_sgcore_block_urpf_strict_get(enable);

	SC_HAL_DBG("block urpf-strict get rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_block_get(struct hsl_sgcore_block_policy *out)
{
	int rc = hsl_sgcore_block_get(out);

	SC_HAL_DBG("block get rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

/* ---------------- 持久裁决与同步状态 ---------------- */

int zebra_hal_scanguard_verdict_usage_get(
	struct hsl_sgcore_verdict_usage *out)
{
	int rc = hsl_sgcore_verdict_usage_get(out);

	SC_HAL_DBG("verdict usage get rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_verdict_dump(hsl_sgcore_verdict_cb cb, void *arg,
				     const struct hsl_sgcore_verdict_filter *f)
{
	int rc = hsl_sgcore_verdict_dump(cb, arg, f);

	SC_HAL_DBG("verdict dump rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_sgcore_stats_get(struct hsl_sgcore_stats *out)
{
	int rc = hsl_sgcore_stats_get(out);

	SC_HAL_DBG("sgcore stats get rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}

int zebra_hal_scanguard_sgcore_sync_status_get(
	struct hsl_sgcore_sync_status *out)
{
	int rc = hsl_sgcore_sync_status_get(out);

	SC_HAL_DBG("sgcore sync status get rc=%d", rc);
	return zebra_hal_scanguard_errno(rc);
}
