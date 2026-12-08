// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra QoS HAL - Linux tc software backend.
 *
 * Every QoS dataplane operation is expressed as a semantic HAL call here.
 * The QoS policy code never builds or executes tc command lines itself.
 *
 * No system(3) is used.  Commands are tokenized and executed with
 * posix_spawnp() by zebra_switch_hal_exec(), or printed only when
 * FRR_HAL_PRINT_ONLY=1.
 */

#include <zebra.h>

#include <stdarg.h>
#include <stdio.h>

#include "log.h"

#include "zebra/debug.h"
#include "zebra/zebra_switch_debug.h"
#include "zebra/zebra_switch_hal_util.h"
#include "zebra/zebra_switch_qos_hal.h"

/*
 * Contract log for the QoS dataplane model.  These lines are consumed by
 * the ACL/QoS regression and describe the semantic ASIC/HAL operation;
 * they are emitted at info level, like the ACL policy policer/redirect
 * contract logs in zebra_switch_policy.c.
 */
#define ZEBRA_POLICY_HAL_CONTRACT(fmt, ...)                                   \
	zlog_info("POLICY-HAL: " fmt, ##__VA_ARGS__)

static int qos_hal_run(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_QOS, "QOS %s", cmd);

	return zebra_switch_hal_exec(cmd);
}

int zebra_qos_hal_clsact(const char *ifname)
{
	return qos_hal_run("tc qdisc add dev %s clsact", ifname);
}

int zebra_qos_hal_filter_del_chain(const char *ifname, bool ingress,
				   uint16_t chain)
{
	return qos_hal_run("tc filter del dev %s %s chain %u", ifname,
			   ingress ? "ingress" : "egress", chain);
}

int zebra_qos_hal_filter_del_pref(const char *ifname, bool ingress,
				  uint16_t pref)
{
	return qos_hal_run("tc filter del dev %s %s pref %u", ifname,
			   ingress ? "ingress" : "egress", pref);
}

int zebra_qos_hal_root_htb_qdisc(const char *ifname)
{
	return qos_hal_run(
		"tc qdisc replace dev %s root handle 1: htb default 10",
		ifname);
}

int zebra_qos_hal_root_htb_class(const char *ifname, uint32_t rate)
{
	return qos_hal_run(
		"tc class replace dev %s parent 1: classid 1:1 htb rate %ukbit ceil %ukbit",
		ifname, rate, rate);
}

int zebra_qos_hal_root_tbf(const char *ifname, uint32_t pir)
{
	return qos_hal_run(
		"tc qdisc replace dev %s root handle 1: tbf rate %ukbit burst 32k latency 50ms",
		ifname, pir);
}

int zebra_qos_hal_queue_class(const char *ifname, uint8_t queue, uint32_t rate,
			      uint32_t ceil, uint8_t prio, uint32_t quantum)
{
	return qos_hal_run(
		"tc class replace dev %s parent 1:1 classid 1:%u htb rate %ukbit ceil %ukbit prio %u quantum %u",
		ifname, 10 + queue, rate, ceil, prio, quantum);
}

int zebra_qos_hal_queue_red(const char *ifname, uint8_t queue, uint32_t limit,
			    uint32_t min, uint32_t max, uint32_t prob_pct)
{
	return qos_hal_run(
		"tc qdisc add dev %s parent 1:%u handle %u: red limit %u min %u max %u probability %.2f avpkt 1000 burst 1000",
		ifname, 10 + queue, 10 + queue, limit, min, max,
		(double)prob_pct / 100.0);
}

int zebra_qos_hal_queue_pfifo(const char *ifname, uint8_t queue)
{
	return qos_hal_run(
		"tc qdisc add dev %s parent 1:%u handle %u: pfifo limit 1000",
		ifname, 10 + queue, 10 + queue);
}

int zebra_qos_hal_fw_classifier(const char *ifname, uint8_t tc)
{
	return qos_hal_run(
		"tc filter replace dev %s parent 1: protocol all handle %u fw flowid 1:%u",
		ifname, tc + 1, 10 + tc);
}

int zebra_qos_hal_trust_cos(const char *ifname, uint8_t cos, uint8_t tc,
			    uint16_t pref)
{
	return qos_hal_run(
		"tc filter add dev %s ingress chain 30 protocol 802.1Q pref %u flower vlan_prio %u action skbedit mark %u action skbedit priority %u action ok",
		ifname, pref, cos, tc + 1, tc);
}

int zebra_qos_hal_set_cos(const char *ifname, uint8_t cos, uint16_t pref)
{
	return qos_hal_run(
		"tc filter add dev %s ingress chain 30 protocol all pref %u matchall action skbedit mark %u action skbedit priority %u action ok",
		ifname, pref, cos + 1, cos);
}

int zebra_qos_hal_port_policer(const char *ifname, bool ingress, uint32_t cir,
			       uint32_t cbs, uint16_t pref)
{
	return qos_hal_run(
		"tc filter add dev %s %s pref %u matchall action police rate %ukbit burst %u drop",
		ifname, ingress ? "ingress" : "egress", pref, cir, cbs);
}

int zebra_qos_hal_ingress_actions(const char *ifname, uint16_t pref,
				  const char *actions)
{
	return qos_hal_run(
		"tc filter add dev %s ingress chain 30 pref %u matchall %s",
		ifname, pref, actions);
}

int zebra_qos_hal_chain0_jump(const char *ifname, uint16_t chain)
{
	return qos_hal_run(
		"tc filter add dev %s ingress chain 0 protocol all pref 1 matchall action goto chain %u",
		ifname, chain);
}

void zebra_qos_hal_log_domain(uint8_t domain, uint8_t cos, uint8_t tc,
			      uint8_t color)
{
	ZEBRA_POLICY_HAL_DBG(ZEBRA_HAL_DBG_QOS, "qos domain %u cos %u -> tc %u color %u",
		  domain, cos, tc, color);
}

void zebra_qos_hal_log_drop(const char *name, uint32_t green_max,
			    uint32_t green_prob, uint32_t yellow_max,
			    uint32_t yellow_prob, uint32_t red_max,
			    uint32_t red_prob)
{
	ZEBRA_POLICY_HAL_CONTRACT(
		"ASIC drop-profile %s green %u/%u yellow %u/%u red %u/%u",
		name, green_max, green_prob, yellow_max, yellow_prob, red_max,
		red_prob);
}

void zebra_qos_hal_log_queue(uint8_t queue, const char *sched, uint8_t mode,
			     uint32_t weight, uint32_t pir, const char *drop,
			     bool red)
{
	ZEBRA_POLICY_HAL_CONTRACT(
		"ASIC queue %u sched=%s mode=%s weight=%u pir=%u drop=%s red=%s",
		queue, sched, mode == 0 ? "sp" : "dwrr", weight, pir, drop,
		red ? "yes" : "no");
}

void zebra_qos_hal_log_port_policer(const char *direction,
				   const char *profile, uint32_t cir,
				   uint32_t cbs)
{
	ZEBRA_POLICY_HAL_CONTRACT(
		"ASIC port policer %s profile=%s cir=%u cbs=%u", direction,
		profile, cir, cbs);
}
