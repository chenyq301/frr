// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra_switch_hal_srcpolicy.c - src-policy HAL 适配层实现
 *
 * 只做两件事：
 *   1. 调用 HSL（hsl_sgcore_*）完成名单增删/清空/查询；
 *   2. 把 HSL 状态码统一映射成 errno 负值，供 zebra 数据层/CLI 使用。
 *
 * 日志：ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, ...)，由
 *       "debug zebra hal src-policy" 控制。
 */
#include <zebra.h>

#include <errno.h>

#include "log.h"

#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_hal_srcpolicy.h"

/*
 * HSL 状态码 -> errno。
 * 注意：这里把 HSL_ERR_NOENT 映射为 -ENOENT（与旧 laguard 的映射不同，
 * 名单语义里“条目不存在”就是 ENOENT，CLI 据此给出明确提示）。
 */
int zebra_hal_srcpolicy_errno(int hsl_rc)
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

int zebra_hal_srcpolicy_init(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "src-policy HAL init");
	hsl_sgcore_init();
	return 0;
}

void zebra_hal_srcpolicy_fini(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "src-policy HAL fini");
	hsl_sgcore_fini();
}

/* ---------------- 黑名单 ---------------- */

int zebra_hal_srcpolicy_blacklist_add(const struct hsl_ip4 *addr,
				      uint32_t expire_min,
				      const char *reason)
{
	int rc;

	if (!addr)
		return -EINVAL;
	rc = hsl_sgcore_blacklist_add(addr, expire_min, reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
		      "blacklist add expire=%u rc=%d", expire_min, rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_blacklist_del(const struct hsl_ip4 *addr,
				      const char *reason)
{
	int rc;

	if (!addr)
		return -EINVAL;
	rc = hsl_sgcore_blacklist_del(addr, reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "blacklist del rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_blacklist_clear(enum hsl_sgcore_clear_scope scope,
					const char *reason)
{
	int rc;

	rc = hsl_sgcore_blacklist_clear(scope, reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
		      "blacklist clear scope=%d rc=%d", (int)scope, rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_blacklist_dump(hsl_sgcore_entry_cb cb, void *arg)
{
	int rc;

	rc = hsl_sgcore_blacklist_dump(cb, arg);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "blacklist dump rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_blacklist_expected_dump(hsl_sgcore_entry_cb cb,
						void *arg)
{
	int rc;

	rc = hsl_sgcore_blacklist_expected_dump(cb, arg);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
		      "blacklist expected dump rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

/* ---------------- 白名单 ---------------- */

int zebra_hal_srcpolicy_whitelist_add(const struct hsl_prefix4 *prefix,
				      uint32_t expire_min,
				      const char *reason)
{
	int rc;

	if (!prefix)
		return -EINVAL;
	rc = hsl_sgcore_whitelist_add(prefix, expire_min, reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
		      "whitelist add expire=%u rc=%d", expire_min, rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_whitelist_del(const struct hsl_prefix4 *prefix,
				      const char *reason)
{
	int rc;

	if (!prefix)
		return -EINVAL;
	rc = hsl_sgcore_whitelist_del(prefix, reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "whitelist del rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_whitelist_clear(const char *reason)
{
	int rc;

	rc = hsl_sgcore_whitelist_clear(reason);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "whitelist clear rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_whitelist_dump(hsl_sgcore_prefix_cb cb, void *arg)
{
	int rc;

	rc = hsl_sgcore_whitelist_dump(cb, arg);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "whitelist dump rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

int zebra_hal_srcpolicy_whitelist_expected_dump(hsl_sgcore_prefix_cb cb,
						void *arg)
{
	int rc;

	rc = hsl_sgcore_whitelist_expected_dump(cb, arg);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY,
		      "whitelist expected dump rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

/* ---------------- 对账/状态 ---------------- */

int zebra_hal_srcpolicy_reconcile(void)
{
	int rc;

	rc = hsl_sgcore_reconcile();
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SRCPOLICY, "reconcile rc=%d", rc);
	return zebra_hal_srcpolicy_errno(rc);
}

bool zebra_hal_srcpolicy_pending(void)
{
	return hsl_sgcore_pending();
}
