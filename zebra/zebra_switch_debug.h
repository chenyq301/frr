// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Per-module switch/HAL debug helpers.
 *
 * The module bit is the caller-facing module (port, vlan, svi, fdb, mcast,
 * lag, lacp, stp, dot1x, acl, qos, mirror, route, host, packet, policy, if).
 * CLI: "debug zebra hal <module>".
 */

#ifndef _ZEBRA_SWITCH_DEBUG_H
#define _ZEBRA_SWITCH_DEBUG_H

#include "log.h"
#include "zebra/debug.h"

#define ZEBRA_HAL_DBG(module, fmt, ...)                                      \
	do {                                                                 \
		unsigned int _hal_mod = (module);                            \
		if (IS_ZEBRA_DEBUG_HAL(_hal_mod))                            \
			zlog_debug("SWITCH-HAL[%s]: " fmt,                    \
				   zebra_hal_debug_module_name(_hal_mod),     \
				   ##__VA_ARGS__);                           \
	} while (0)

#define ZEBRA_POLICY_HAL_DBG(module, fmt, ...)                               \
	do {                                                                 \
		unsigned int _hal_mod = (module);                            \
		if (IS_ZEBRA_DEBUG_HAL(_hal_mod))                            \
			zlog_debug("POLICY-HAL[%s]: " fmt,                    \
				   zebra_hal_debug_module_name(_hal_mod),     \
				   ##__VA_ARGS__);                           \
	} while (0)

#endif /* _ZEBRA_SWITCH_DEBUG_H */
