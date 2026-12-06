// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * zebra HAL interface layer (zebra_hal_*).
 *
 * This is the interface zebra directly calls.  The implementation lives in
 * src/hsl/ (HSL_LIB mode): hsl_acl / hsl_qos / hsl_sdk_ctc.  Keeping the
 * zebra_hal_* names here separates the zebra-facing contract from the HSL
 * library, so the HSL backend can be replaced without touching zebra policy
 * code.
 *
 * The Linux tc backend is still the dataplane backend for this stage; the
 * HSL object layer is kept in lock-step with zebra's compiled ACL/QoS model
 * so that switching to the HSAI/CTC backend is a backend change, not a zebra
 * rewrite.
 */

#ifndef ZEBRA_HAL_LIB_H
#define ZEBRA_HAL_LIB_H

#include <stdint.h>

struct zebra_acl_hal_group;
struct zebra_acl_group_dp;
struct zebra_policy_acl;
struct zebra_policy_map;
struct zebra_policy_if;

void zebra_hal_lib_init(void);
void zebra_hal_lib_fini(void);
void zebra_hal_lib_sync(void);

/* ACL lifecycle hooks from zebra_switch_policy.c */
void zebra_hal_acl_group_create(const struct zebra_acl_hal_group *g);
void zebra_hal_acl_group_install(uint32_t group_id);
void zebra_hal_acl_group_destroy(uint32_t group_id);
void zebra_hal_acl_entry_sync(const struct zebra_acl_group_dp *g,
			      struct zebra_policy_acl *acl,
			      const struct zebra_policy_map *pm);
void zebra_hal_acl_bind(const char *ifname, uint8_t direction,
			const struct zebra_acl_hal_group *g);
void zebra_hal_acl_unbind(const char *ifname, uint8_t direction,
			  uint32_t group_id);

#endif /* ZEBRA_HAL_LIB_H */
