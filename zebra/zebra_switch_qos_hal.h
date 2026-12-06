// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra QoS HAL interface.
 *
 * The QoS policy logic (zebra_switch_policy.c) must not build or execute
 * tc commands directly.  All dataplane operations go through this HAL.
 *
 * The current implementation is a Linux tc software backend.  It prints
 * every operation as "POLICY-HAL: QOS ..." and executes tc.  Setting
 * FRR_QOS_HAL_PRINT_ONLY=1 turns it into a pure print-only stub, which is
 * useful for ASIC integration and for reviewing the HAL sequence.
 */

#ifndef _ZEBRA_SWITCH_QOS_HAL_H
#define _ZEBRA_SWITCH_QOS_HAL_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* tc/qdisc/class/filter primitives. */
int zebra_qos_hal_clsact(const char *ifname);
int zebra_qos_hal_filter_del_chain(const char *ifname, bool ingress,
				   uint16_t chain);
int zebra_qos_hal_filter_del_pref(const char *ifname, bool ingress,
				  uint16_t pref);

/* Egress root scheduler and shaper. */
int zebra_qos_hal_root_htb_qdisc(const char *ifname);
int zebra_qos_hal_root_htb_class(const char *ifname, uint32_t rate);
int zebra_qos_hal_root_tbf(const char *ifname, uint32_t pir);
int zebra_qos_hal_queue_class(const char *ifname, uint8_t queue,
			      uint32_t rate, uint32_t ceil, uint8_t prio,
			      uint32_t quantum);
int zebra_qos_hal_queue_red(const char *ifname, uint8_t queue, uint32_t limit,
			    uint32_t min, uint32_t max, uint32_t prob_pct);
int zebra_qos_hal_queue_pfifo(const char *ifname, uint8_t queue);
int zebra_qos_hal_fw_classifier(const char *ifname, uint8_t tc);

/* Ingress marking and policing. */
int zebra_qos_hal_trust_cos(const char *ifname, uint8_t cos, uint8_t tc,
			    uint16_t pref);
int zebra_qos_hal_set_cos(const char *ifname, uint8_t cos, uint16_t pref);
int zebra_qos_hal_port_policer(const char *ifname, bool ingress, uint32_t cir,
			       uint32_t cbs, uint16_t pref);
int zebra_qos_hal_ingress_actions(const char *ifname, uint16_t pref,
				  const char *actions);
int zebra_qos_hal_chain0_jump(const char *ifname, uint16_t chain);

/* ASIC intent logs (no dataplane programming). */
void zebra_qos_hal_log_domain(uint8_t domain, uint8_t cos, uint8_t tc,
			      uint8_t color);
void zebra_qos_hal_log_drop(const char *name, uint32_t green_max,
			    uint32_t green_prob, uint32_t yellow_max,
			    uint32_t yellow_prob, uint32_t red_max,
			    uint32_t red_prob);
void zebra_qos_hal_log_queue(uint8_t queue, const char *sched, uint8_t mode,
			     uint32_t weight, uint32_t pir, const char *drop,
			     bool red);
void zebra_qos_hal_log_port_policer(const char *direction,
				    const char *profile, uint32_t cir,
				    uint32_t cbs);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_SWITCH_QOS_HAL_H */
