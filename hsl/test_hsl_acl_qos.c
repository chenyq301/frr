// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL ACL/QoS unit test.
 *
 * Exercises every HSL object operation and the complete HSAI boundary
 * (hsl_sdk_ctc.c).  The HSAI calls are simulated; the test checks:
 *   - HSL return codes and object state;
 *   - every hsai_* API was reached (see run_tests.sh);
 *   - failure injection is propagated as HSL_ERR_SDK;
 *   - DEBUG output contains the HSAI-API trace.
 *   - ACL entry IDs stay inside the HSAI 0..0xFFFF range.
 */

#include "hsl_acl.h"
#include "hsl_qos.h"

#include <assert.h>
#include <stdio.h>

static int pass;
static int fail;

#define CHECK(cond, fmt, ...)                                                \
	do {                                                                 \
		if (cond) {                                                  \
			pass++;                                              \
			printf("  PASS  " fmt "\n", ##__VA_ARGS__);          \
		} else {                                                     \
			fail++;                                              \
			printf("  FAIL  " fmt "\n", ##__VA_ARGS__);          \
		}                                                            \
	} while (0)

static int ipv4(const char *s)
{
	uint32_t a, b, c, d;

	if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4)
		return 0;
	return (a << 24) | (b << 16) | (c << 8) | d;
}

static void test_acl(void)
{
	uint32_t t_ip, t_mac, t_ip6, t_fail;
	struct hsl_acl_match m = {0};
	struct hsl_acl_action a = {0};
	uint32_t entry;

	printf("\n[ACL] IPv4 table / entries / binding\n");
	CHECK(hsl_acl_table_create("ACL-IP", HSL_ACL_KEY_IPV4,
				   HSL_ACL_DIR_INGRESS, 0, 10,
				   &t_ip) == HSL_OK,
	      "create IPv4 ACL table");
	CHECK(hsl_acl_table_install(t_ip) == HSL_OK, "install IPv4 ACL table");

	m.has_src_ip = true;
	m.src_ip = ipv4("10.10.1.2");
	m.src_ip_len = 32;
	m.has_dst_ip = true;
	m.dst_ip = ipv4("10.10.1.3");
	m.dst_ip_len = 32;
	m.has_protocol = true;
	m.protocol = 6;
	m.has_src_port = true;
	m.src_port = 1234;
	m.has_dst_port = true;
	m.dst_port = 80;

	a.stats = true;
	a.stats_id = 100;
	CHECK(hsl_acl_rule_add(t_ip, 10, &m, &a, &entry) == HSL_OK,
	      "add IPv4 permit+stats rule");
	CHECK(entry > 0 && entry <= 0xFFFF,
	      "ACL entry id limited to HSAI range (0x%08x)", entry);
	a.stats = false;
	a.discard = true;
	CHECK(hsl_acl_rule_add(t_ip, 20, &m, &a, &entry) == HSL_OK,
	      "add IPv4 deny rule");
	a.discard = false;
	a.policer = true;
	a.policer_id = 1;
	a.redirect = true;
	a.redirect_nh_id = 5;
	CHECK(hsl_acl_rule_add(t_ip, 30, &m, &a, &entry) == HSL_OK,
	      "add IPv4 policer+redirect rule");
	CHECK(hsl_acl_bind("p1", 1, HSL_ACL_DIR_INGRESS, t_ip) == HSL_OK,
	      "bind IPv4 ACL to p1");
	CHECK(hsl_acl_bind("p1", 1, HSL_ACL_DIR_INGRESS, t_ip) == HSL_OK,
	      "duplicate bind is idempotent");

	printf("\n[ACL] MAC table / EtherType / VLAN\n");
	CHECK(hsl_acl_table_create("ACL-MAC", HSL_ACL_KEY_MAC,
				   HSL_ACL_DIR_INGRESS, 1, 11,
				   &t_mac) == HSL_OK,
	      "create MAC ACL table");
	CHECK(hsl_acl_table_install(t_mac) == HSL_OK, "install MAC ACL table");
	memset(&m, 0, sizeof(m));
	m.has_src_mac = true;
	memcpy(m.src_mac, "\x00\x11\x22\x33\x44\x55", 6);
	m.has_dst_mac = true;
	memcpy(m.dst_mac, "\x66\x77\x88\x99\xaa\xbb", 6);
	m.has_vlan = true;
	m.vlan = 10;
	m.has_ether_type = true;
	m.ether_type = 0x0800;
	memset(&a, 0, sizeof(a));
	a.stats = true;
	a.stats_id = 101;
	CHECK(hsl_acl_rule_add(t_mac, 10, &m, &a, &entry) == HSL_OK,
	      "add MAC rule with EtherType/VLAN");
	CHECK(hsl_acl_bind("p2", 2, HSL_ACL_DIR_INGRESS, t_mac) == HSL_OK,
	      "bind MAC ACL to p2");

	printf("\n[ACL] IPv6 table / bind (HSAI ipv6 port API)\n");
	CHECK(hsl_acl_table_create("ACL-IP6", HSL_ACL_KEY_IPV6,
				   HSL_ACL_DIR_INGRESS, 2, 12,
				   &t_ip6) == HSL_OK,
	      "create IPv6 ACL table");
	CHECK(hsl_acl_table_install(t_ip6) == HSL_OK, "install IPv6 ACL table");
	memset(&m, 0, sizeof(m));
	memset(&a, 0, sizeof(a));
	a.discard = true;
	CHECK(hsl_acl_rule_add(t_ip6, 10, &m, &a, &entry) == HSL_OK,
	      "add IPv6 deny rule");
	CHECK(hsl_acl_bind("p3", 3, HSL_ACL_DIR_INGRESS, t_ip6) == HSL_OK,
	      "bind IPv6 ACL to p3");
	CHECK(hsl_acl_unbind("p3", HSL_ACL_DIR_INGRESS) == HSL_OK,
	      "unbind IPv6 p3");
	CHECK(hsl_acl_table_destroy(t_ip6) == HSL_OK, "destroy IPv6 table");

	printf("\n[ACL] HSAI color/priority action coverage\n");
	{
		struct hsl_ctc_acl_entry ce = {0};
		struct hsl_ctc_acl_action_field caf = {0};

		ce.group_id = 125;
		ce.entry_id = 0xfffe;
		ce.key_type = HSL_ACL_KEY_IPV4;
		ce.mode = 1;
		CHECK(hsl_sdk_ctc_acl_add_entry(&ce) == 0,
		      "buffer color action entry");
		caf.type = HSL_CTC_ACL_FIELD_ACTION_COLOR;
		caf.data0 = 1;
		caf.data1 = 2;
		CHECK(hsl_sdk_ctc_acl_add_action_field(ce.entry_id, &caf) == 0,
		      "buffer color/priority action");
		CHECK(hsl_sdk_ctc_acl_install_entry(ce.entry_id) == 0,
		      "install color/priority action entry");
		CHECK(hsl_sdk_ctc_acl_remove_entry(ce.entry_id) == 0,
		      "remove color/priority action entry");
	}

	printf("\n[ACL] Dump / unbind / destroy\n");
	hsl_acl_dump();
	CHECK(hsl_acl_unbind("p1", HSL_ACL_DIR_INGRESS) == HSL_OK,
	      "unbind p1");
	CHECK(hsl_acl_unbind("p2", HSL_ACL_DIR_INGRESS) == HSL_OK,
	      "unbind p2");
	CHECK(hsl_acl_table_destroy(t_ip) == HSL_OK, "destroy IPv4 table");
	CHECK(hsl_acl_table_destroy(t_mac) == HSL_OK, "destroy MAC table");

	printf("\n[ACL] SDK failure injection\n");
	CHECK(hsl_acl_table_create("ACL-FAIL", HSL_ACL_KEY_IPV4,
				   HSL_ACL_DIR_INGRESS, 2, 12,
				   &t_fail) == HSL_OK,
	      "create failure-test table");
	CHECK(hsl_acl_table_install(t_fail) == HSL_OK,
	      "install failure-test table");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_sdk_ctc_fail_set("hsai_acl_entry_add", -100) == 0,
	      "arm hsai_acl_entry_add failure");
	memset(&m, 0, sizeof(m));
	memset(&a, 0, sizeof(a));
	a.discard = true;
	CHECK(hsl_acl_rule_add(t_fail, 1, &m, &a, &entry) == HSL_ERR_SDK,
	      "rule add propagates HSAI failure");
	hsl_sdk_ctc_fail_clear();
	CHECK(hsl_acl_table_destroy(t_fail) == HSL_OK,
	      "destroy failure-test table");
}

static void test_qos(void)
{
	uint32_t pol_id;
	struct hsl_qos_domain_map maps[8];
	uint32_t min_th[3] = { 9000, 12000, 15000 };
	uint32_t max_th[3] = { 30000, 36000, 42000 };
	uint16_t prob[3] = { 10, 20, 30 };
	struct hsl_ctc_qos_stats st;

	printf("\n[QoS] policer / shape / domain / sched / drop\n");
	hsl_qos_init();
	CHECK(hsl_qos_policer_create("P-1M", HSL_CTC_QOS_POLICER_FLOW,
				     HSL_CTC_INGRESS,
				     HSL_CTC_QOS_POLICER_MODE_RFC2697,
				     1000, 32000, 2000, 64000,
				     &pol_id) == HSL_OK,
	      "create flow policer");
	CHECK(hsl_qos_shape_set("S-100M", HSL_CTC_QOS_SHAPE_PORT, 1, 0,
				100000, 0) == HSL_OK,
	      "set port shape");
	CHECK(hsl_qos_shape_set("S-Q3", HSL_CTC_QOS_SHAPE_QUEUE, 1, 3,
				1000, 0) == HSL_OK,
	      "set queue shape (HSAI extension)");
	for (uint8_t i = 0; i < 8; i++) {
		maps[i].cos = i;
		maps[i].tc = i;
		maps[i].color = (i % 3) + 1;
	}
	CHECK(hsl_qos_domain_set(1, maps, 8) == HSL_OK, "set domain 1");
	CHECK(hsl_qos_sched_set("S1", HSL_CTC_QOS_SCHED_DWRR, 10, 100000) ==
		      HSL_OK,
	      "create DWRR scheduler");
	CHECK(hsl_qos_sched_set("S2", HSL_CTC_QOS_SCHED_SP, 20, 100000) ==
		      HSL_OK,
	      "create SP scheduler");
	CHECK(hsl_qos_drop_set("DP1", HSL_CTC_QUEUE_DROP_WRED, min_th, max_th,
			       prob) == HSL_OK,
	      "create WRED drop profile");

	printf("\n[QoS] port properties / queue map / queue sched / queue drop\n");
	CHECK(hsl_qos_port_set_trust("p1", 1, HSL_CTC_QOS_TRUST_COS) == HSL_OK,
	      "set trust cos");
	CHECK(hsl_qos_port_set_cos("p1", 1, 3) == HSL_OK, "set-cos 3");
	CHECK(hsl_qos_port_set_policer("p1", 1, HSL_CTC_INGRESS, pol_id) ==
		      HSL_OK,
	      "bind port policer");
	CHECK(hsl_qos_port_set_shape("p1", 1, 100000) == HSL_OK,
	      "bind port shape");
	CHECK(hsl_qos_port_set_domain("p1", 1, HSL_CTC_INGRESS, 1) == HSL_OK,
	      "bind port domain");
	for (uint8_t p = 0; p < 8; p++)
		CHECK(hsl_qos_port_set_queue_map("p1", 1, p, p,
						 (p % 3) + 1, p % 3) == HSL_OK,
		      "priority->queue map %u", p);
	for (uint8_t q = 0; q < HSL_QOS_QUEUES; q++) {
		CHECK(hsl_qos_port_set_queue_red("p1", 1, q, true) == HSL_OK,
		      "queue red %u", q);
		CHECK(hsl_qos_port_set_queue_sched("p1", 1, q,
						   (q & 1) ? "S1" : "S2") ==
			      HSL_OK,
		      "queue sched %u", q);
		CHECK(hsl_qos_port_set_queue_drop("p1", 1, q, "DP1") == HSL_OK,
		      "queue drop %u", q);
	}

	printf("\n[QoS] stats / dump / reference protection\n");
	CHECK(hsl_sdk_ctc_qos_get_shape(HSL_CTC_QOS_SHAPE_QUEUE, 1, 3) == 0,
	      "HSAI queue shape getter");
	CHECK(hsl_hsai_ext_qos_get_queue_map(1) == 0,
	      "HSAI queue map getter");
	CHECK(hsl_hsai_ext_qos_get_policer(1) == 0,
	      "HSAI policer getter");
	CHECK(hsl_qos_port_stats("p1", 1, 3, &st) == HSL_OK,
	      "query queue stats");
	CHECK(st.packets != 0, "queue stats returned data");
	CHECK(hsl_qos_policer_stats(pol_id, &st) == HSL_OK,
	      "query policer stats");
	CHECK(hsl_qos_policer_delete(pol_id) == HSL_ERR_BUSY,
	      "policer delete blocked by refcnt");
	hsl_qos_dump();
	hsl_qos_fini();
	CHECK(hsl_qos_policer_lookup("P-1M") == NULL,
	      "QoS fini clears policers");
}

int main(void)
{
	/* Tests are executed with stderr redirected by run_tests.sh. */
	hsl_debug_set("all");
	printf("HSL ACL/QoS unit test\n");
	printf("debug mask=0x%x\n", hsl_debug_mask);

	hsl_acl_init();
	hsl_qos_init();
	/* hsl_qos_init() is called again in test_qos; that is intentional:
	 * it verifies re-init is safe and covers qos init APIs twice. */
	test_acl();
	test_qos();

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
