// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Small HAL execution helper.
 *
 * HAL layers build a trusted command line (no shell metacharacters) and use
 * this helper instead of system(3).  It tokenizes on whitespace and uses
 * posix_spawnp(), so no shell is involved.
 *
 * Set FRR_HAL_PRINT_ONLY=1 to make HAL calls print-only.
 */

#ifndef _ZEBRA_SWITCH_HAL_UTIL_H
#define _ZEBRA_SWITCH_HAL_UTIL_H

#ifdef __cplusplus
extern "C" {
#endif

int zebra_switch_hal_exec(const char *cmd);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_HAL_UTIL_H */
