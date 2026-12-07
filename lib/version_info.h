// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Product version information for show version.
 *
 * The board/product description is kept in /etc/frr/port-mapping.json so
 * that it can be changed together with the port mapping without rebuilding
 * FRR.  Only the top-level company/software_version/hardware_model fields are
 * consumed here.
 */

#ifndef _FRR_VERSION_INFO_H
#define _FRR_VERSION_INFO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define FRR_VERSION_INFO_FILE "/etc/frr/port-mapping.json"
#define FRR_VERSION_INFO_ENV "FRR_VERSION_INFO_FILE"
#define FRR_VERSION_INFO_COMPANY_DEFAULT "国信蓝盾"
#define FRR_VERSION_INFO_SOFTWARE_VERSION_DEFAULT "0.1"
#define FRR_VERSION_INFO_HARDWARE_MODEL_DEFAULT "unknown"

struct frr_version_info {
	char company[64];
	char software_version[32];
	char hardware_model[64];
};

/* Load product information from port-mapping.json.  Missing fields and
 * unreadable files fall back to the defaults above.
 */
void frr_version_info_load(struct frr_version_info *info);

/* Return the time elapsed since system boot. */
bool frr_system_boot_uptime(uint64_t *seconds);

/* Format "N days, N hours, N minutes". */
void frr_format_uptime(uint64_t seconds, char *buf, size_t len);

/* Format the wall clock time corresponding to the system boot. */
void frr_format_boot_time(uint64_t uptime_seconds, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_VERSION_INFO_H */
