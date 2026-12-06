// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * PTP platform HAL.
 *
 * All host/kernel/linuxptp interactions used by ptpd go through this
 * interface.  An ASIC backend can replace these helpers without changing
 * the PTP configuration and state machine.
 */

#ifndef _PTPD_HAL_H
#define _PTPD_HAL_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Link state from the host network stack. */
bool ptpd_hal_link_is_up(const char *ifname);

/* Start a linuxptp helper process (ptp4l/phc2sys). */
pid_t ptpd_hal_spawn(char **argv, const char *log_path);

/* Query the running ptp4l instance through pmc(8). */
int ptpd_hal_pmc_query(const char *id, char *out, size_t outlen);

#ifdef __cplusplus
}
#endif

#endif /* _PTPD_HAL_H */
