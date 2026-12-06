// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra ACL HAL interface.
 *
 * Semantic group / entry / binding API.  The tc backend expands a group
 * into per-interface chains; a future ASIC backend maps the same calls to
 * ctc_acl_create_group()/ctc_acl_add_entry()/ctc_port_set_acl_property().
 */

#ifndef _ZEBRA_SWITCH_ACL_HAL_H
#define _ZEBRA_SWITCH_ACL_HAL_H

#include <stdbool.h>
#include <stdint.h>

#include "zebra/zebra_switch_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

struct zebra_acl_hal_group {
	uint32_t group_id;
	uint32_t port_class_id;
	uint8_t direction;
	uint8_t priority;
	uint8_t group_type;
	uint8_t key_type;
	uint16_t tcam_lkup_type;
	uint16_t entry_count;
	const struct zebra_acl_dp_entry *entries;
	const char *policy_name;
	const char *acl_name;
};

int zebra_acl_hal_group_create(const struct zebra_acl_hal_group *group);
int zebra_acl_hal_group_install(const struct zebra_acl_hal_group *group);
int zebra_acl_hal_group_uninstall(uint32_t group_id);
int zebra_acl_hal_group_destroy(uint32_t group_id);

int zebra_acl_hal_entry_add(const struct zebra_acl_dp_entry *entry);
int zebra_acl_hal_entry_del(uint32_t entry_id);

int zebra_acl_hal_bind(const char *ifname, uint8_t direction,
		       const struct zebra_acl_hal_group *group,
		       bool qos_next, uint32_t refcnt);
int zebra_acl_hal_unbind(const char *ifname, uint8_t direction,
			 uint32_t group_id, uint32_t refcnt);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_ACL_HAL_H */
