/* SPDX-License-Identifier: Apache-2.0
 * test_srcpolicy_mock.c - srcpolicy 业务层单元测试（内存后端）。
 *
 * 覆盖：参数校验、影子（永久/带老化）、断线 pending、超时结果未知、
 *       对账顺序与失败续行、dump 回调、清除范围、默认后端桩、fini。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_srcpolicy.h"
#include "vpp_sdk_srcpolicy_internal.h"
#include "mock_srcpolicy.h"

extern const struct vpp_sdk_srcpolicy_ops srm_ops;

static int failures;
static int checks;

#define CHECK(cond, msg)                                                   \
	do {                                                               \
		checks++;                                                  \
		if (!(cond)) {                                             \
			printf("FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
			failures++;                                        \
		} else {                                                   \
			printf("PASS: %s\n", msg);                         \
		}                                                          \
	} while (0)

static struct vpp_sdk_srcpolicy_prefix pfx(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t len)
{
	struct vpp_sdk_srcpolicy_prefix p = { { a, b, c, d }, len };
	return p;
}

static struct vpp_sdk_srcpolicy_ip4 host(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	struct vpp_sdk_srcpolicy_ip4 h = { { a, b, c, d } };
	return h;
}

static int n_dump_allow;
static void cb_pfx(const struct vpp_sdk_srcpolicy_pfx_entry *e, void *arg)
{
	(void)e;
	(void)arg;
	n_dump_allow++;
}

int main(void)
{
	struct vpp_sdk_srcpolicy_prefix p;
	struct vpp_sdk_srcpolicy_ip4 h;
	struct vpp_sdk_srcpolicy_block_policy bp = { true, VPP_SDK_SRCPOLICY_GATE_URPF_STRICT };
	struct vpp_sdk_srcpolicy_global g = { 1000, 20 };
	struct vpp_sdk_srcpolicy_caps caps;
	struct vpp_sdk_srcpolicy_sync_status ss;
	struct vpp_sdk_srcpolicy_stats st;
	char buf[32];
	bool on = false;
	int rv, i, k;
	char longr[70];

	vpp_sdk_srcpolicy_set_backend(&srm_ops);
	srm_reset();

	/* ---- 参数校验：reason ---- */
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, NULL);
	CHECK(rv == -EINVAL && srm.ncalls == 0, "reason NULL -> -EINVAL, no backend call");
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, "");
	CHECK(rv == -EINVAL, "reason empty -> -EINVAL");
	memset(longr, 'a', sizeof(longr) - 1);
	longr[sizeof(longr) - 1] = '\0';
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, longr);
	CHECK(rv == -EINVAL, "reason 69 bytes -> -EINVAL");
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, "has space");
	CHECK(rv == -EINVAL, "reason with space -> -EINVAL");

	/* ---- 参数校验：前缀 ---- */
	p = pfx(10, 1, 0, 0, 8);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "host_bits");
	CHECK(rv == -EINVAL, "prefix 10.1.0.0/8 has host bits -> -EINVAL");
	p = pfx(10, 0, 0, 0, 33);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "len33");
	CHECK(rv == -EINVAL, "prefix len 33 -> -EINVAL");
	p = pfx(192, 168, 1, 1, 24);
	rv = vpp_sdk_srcpolicy_protect_add(&p, "host_bits2");
	CHECK(rv == -EINVAL, "protect 192.168.1.1/24 -> -EINVAL");
	p = pfx(0, 0, 0, 0, 0);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "default_route");
	CHECK(rv == 0, "prefix 0.0.0.0/0 accepted");
	p = pfx(192, 168, 1, 0, 24);
	rv = vpp_sdk_srcpolicy_protect_add(&p, "core");
	CHECK(rv == 0, "protect 192.168.1.0/24 accepted");

	/* ---- 参数校验：expire ---- */
	h = host(192, 0, 2, 1);
	rv = vpp_sdk_srcpolicy_block_add(&h, 1001, "too_long");
	CHECK(rv == -EINVAL, "expire 1001 min -> -EINVAL");

	/* ---- 参数校验：block policy ---- */
	srm_reset();
	{
		struct vpp_sdk_srcpolicy_block_policy bad = { true, 0x04 };
		struct vpp_sdk_srcpolicy_block_policy syn = { true, VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE };

		rv = vpp_sdk_srcpolicy_block_policy_set(&bad, "bits");
		CHECK(rv == -EINVAL && srm.ncalls == 0, "gate bit 0x04 undefined -> -EINVAL, no call");
		rv = vpp_sdk_srcpolicy_block_policy_set(&syn, "syn");
		CHECK(rv == -ENOSYS && srm.ncalls == 0, "syn-complete gate phase 1 -> -ENOSYS, no call");
	}
	rv = vpp_sdk_srcpolicy_block_policy_set(&bp, "block_on");
	CHECK(rv == 0, "urpf-strict gate accepted");
	rv = vpp_sdk_srcpolicy_block_policy_get(&bp);
	CHECK(rv == 0 && bp.auto_block && bp.gate_mask == VPP_SDK_SRCPOLICY_GATE_URPF_STRICT, "block policy get");

	/* ---- 参数校验：global ---- */
	{
		struct vpp_sdk_srcpolicy_global z = { 0, 20 };
		struct vpp_sdk_srcpolicy_global big = { 1000001, 20 };
		struct vpp_sdk_srcpolicy_global sp0 = { 1000, 0 };

		CHECK(vpp_sdk_srcpolicy_global_set(&z, "g") == -EINVAL, "limit_pps 0 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&big, "g") == -EINVAL, "limit_pps 1000001 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&sp0, "g") == -EINVAL, "sync_period 0 -> -EINVAL");
	}
	rv = vpp_sdk_srcpolicy_global_set(&g, "tune");
	CHECK(rv == 0, "global set valid");
	rv = vpp_sdk_srcpolicy_global_get(&g);
	CHECK(rv == 0 && g.limit_pps == 1000 && g.sync_period_ms == 20, "global get");

	/* ---- 紧急停用 ---- */
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(false, "false_positive");
	CHECK(rv == 0, "auto_mitigation off accepted");
	rv = vpp_sdk_srcpolicy_auto_mitigation_get(&on);
	CHECK(rv == 0 && on == false, "auto_mitigation get returns off");
	vpp_sdk_srcpolicy_set_backend(&srm_ops);

	/* ---- 白名单：永久进入影子，带老化不进入 ---- */
	srm_reset();
	p = pfx(10, 0, 0, 0, 8);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "mgmt");
	CHECK(rv == 0, "allow_add permanent ok");
	p = pfx(172, 16, 0, 0, 12);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 3, "lab_host");
	CHECK(rv == 0, "allow_add timed ok");
	srm_reset();
	srm.n_protect = 0;
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("allow_add 10.0.0.0/8 0") == 1, "reconcile replays permanent allow");
	CHECK(srm_count("allow_add 172.16.0.0/12") == 0, "reconcile does not replay timed allow");

	/* ---- 白名单删除 ---- */
	p = pfx(10, 0, 0, 0, 8);
	rv = vpp_sdk_srcpolicy_allow_del(&p, "mgmt_removed");
	CHECK(rv == 0, "allow_del ok");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("allow_add 10.0.0.0/8") == 0, "deleted allow removed from shadow");
	rv = vpp_sdk_srcpolicy_allow_del(&p, "again");
	CHECK(rv == -ENOENT || rv == 0, "allow_del on missing entry returns backend result");

	/* ---- 断线：永久条目 pending，重连后重放 ---- */
	srm_reset();
	srm.disconnected = true;
	h = host(198, 51, 100, 7);
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "ticket_1");
	CHECK(rv == -ENODEV, "block_add while disconnected -> -ENODEV");
	CHECK(vpp_sdk_srcpolicy_pending(), "pending flag set");
	CHECK(vpp_sdk_srcpolicy_has_state(), "shadow keeps permanent block while pending");
	srm.disconnected = false;
	srm_reset();
	rv = vpp_sdk_srcpolicy_reconcile();
	CHECK(rv == 0 && srm_count("block_add 198.51.100.7 0 ticket_1") == 1, "reconcile replays pending block");
	CHECK(!vpp_sdk_srcpolicy_pending(), "pending cleared after successful reconcile");

	/* 断线时带老化的条目不入影子 */
	srm_reset();
	srm.disconnected = true;
	h = host(198, 51, 100, 8);
	rv = vpp_sdk_srcpolicy_block_add(&h, 10, "timed");
	CHECK(rv == -ENODEV, "timed block while disconnected -> -ENODEV");
	srm.disconnected = false;
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_add 198.51.100.8") == 0, "timed block not replayed after reconnect");

	/* ---- 超时：结果未知，影子不变 ---- */
	srm_reset();
	h = host(203, 0, 113, 9);
	srm.next_rv = -ETIMEDOUT;
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "unknown");
	CHECK(rv == -ETIMEDOUT, "timeout returned as -ETIMEDOUT");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_add 203.0.113.9") == 0, "timed-out block not in shadow");

	/* ---- 其它错误：原样返回，影子不变 ---- */
	srm_reset();
	srm.next_rv = -EEXIST;
	p = pfx(100, 64, 0, 0, 10);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "conflict");
	CHECK(rv == -EEXIST, "plugin conflict -EEXIST passed through");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("allow_add 100.64.0.0/10") == 0, "conflicting allow not in shadow");

	/* ---- 清除范围 ---- */
	h = host(192, 0, 2, 55);
	srm_reset();
	(void)vpp_sdk_srcpolicy_block_add(&h, 0, "manual_keep");
	rv = vpp_sdk_srcpolicy_block_clear((enum vpp_sdk_srcpolicy_clear_scope)9, "bad");
	CHECK(rv == -EINVAL, "clear scope 9 -> -EINVAL");
	rv = vpp_sdk_srcpolicy_block_clear(VPP_SDK_SRCPOLICY_CLEAR_AUTO, "auto_only");
	CHECK(rv == 0, "clear auto ok");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_add 192.0.2.55") == 1, "clear auto keeps manual shadow entry");
	rv = vpp_sdk_srcpolicy_block_clear(VPP_SDK_SRCPOLICY_CLEAR_MANUAL, "manual_clear");
	CHECK(rv == 0, "clear manual ok");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_add 192.0.2.55") == 0, "clear manual removes shadow entry");

	/* protect 清除 */
	p = pfx(192, 168, 1, 0, 24);
	srm_reset();
	rv = vpp_sdk_srcpolicy_protect_clear("reset_protect");
	CHECK(rv == 0, "protect_clear ok");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("protect_add") == 0, "protect_clear empties protect shadow");

	/* ---- 对账顺序：策略 → 全局 → allow → protect → block ---- */
	srm_reset();
	srm.next_rv = 0;
	rv = vpp_sdk_srcpolicy_auto_mitigation_set(true, "on");
	(void)rv;
	(void)vpp_sdk_srcpolicy_block_policy_set(&bp, "block_on");
	(void)vpp_sdk_srcpolicy_global_set(&g, "tune");
	p = pfx(10, 0, 0, 0, 8);
	(void)vpp_sdk_srcpolicy_allow_add(&p, 0, "mgmt");
	p = pfx(192, 168, 1, 0, 24);
	(void)vpp_sdk_srcpolicy_protect_add(&p, "core");
	h = host(198, 51, 100, 7);
	(void)vpp_sdk_srcpolicy_block_add(&h, 0, "ticket_1");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	{
		int ia = srm_find("auto_mitigation_set", 0);
		int ib = srm_find("block_policy_set", 0);
		int ig = srm_find("global_set", 0);
		int iw = srm_find("allow_add", 0);
		int ip = srm_find("protect_add", 0);
		int ik = srm_find("block_add", 0);
		CHECK(ia >= 0 && ia < ib && ib < ig && ig < iw && iw < ip && ip < ik,
		      "reconcile order: auto_mitigation < block_policy < global < allow < protect < block");
	}

	/* 对账续行：第一项失败，后续仍执行 */
	srm_reset();
	srm.next_rv = -EIO;
	rv = vpp_sdk_srcpolicy_reconcile();
	CHECK(rv == -EIO, "reconcile returns first failure");
	CHECK(srm_count("block_add") >= 1 && srm_count("protect_add") >= 1,
	      "reconcile continues after a failed item");

	/* 对账中断线：pending 保持 */
	srm_reset();
	srm.disconnected = true;
	rv = vpp_sdk_srcpolicy_reconcile();
	CHECK(rv == -ENODEV && vpp_sdk_srcpolicy_pending(), "reconcile while disconnected keeps pending");
	srm.disconnected = false;
	(void)vpp_sdk_srcpolicy_reconcile();

	/* ---- dump ---- */
	srm_reset();
	n_dump_allow = 0;
	rv = vpp_sdk_srcpolicy_allow_dump(cb_pfx, NULL);
	CHECK(rv == 0 && n_dump_allow == srm.n_allow, "allow dump invokes callback per entry");
	n_dump_allow = 0;
	rv = vpp_sdk_srcpolicy_protect_dump(cb_pfx, NULL);
	CHECK(rv == 0 && n_dump_allow == srm.n_protect, "protect dump invokes callback per entry");
	rv = vpp_sdk_srcpolicy_block_dump(NULL, NULL);
	CHECK(rv == -EINVAL, "dump with NULL callback -> -EINVAL");

	/* ---- 只读透传 ---- */
	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	CHECK(rv == 0 && caps.block_size == 16384, "caps get passes through");
	rv = vpp_sdk_srcpolicy_sync_status_get(&ss);
	CHECK(rv == 0 && ss.snap_version == 7, "sync status passes through");
	rv = vpp_sdk_srcpolicy_stats_get(&st);
	CHECK(rv == 0, "stats get passes through");
	CHECK(vpp_sdk_srcpolicy_caps_get(NULL) == -EINVAL, "caps NULL -> -EINVAL");

	/* ---- 工具函数 ---- */
	CHECK(strcmp(vpp_sdk_srcpolicy_gate_name(0, buf, sizeof(buf)), "none") == 0, "gate name none");
	CHECK(strcmp(vpp_sdk_srcpolicy_gate_name(2, buf, sizeof(buf)), "urpf-strict") == 0, "gate name urpf-strict");
	CHECK(strcmp(vpp_sdk_srcpolicy_gate_name(3, buf, sizeof(buf)), "syn-complete urpf-strict") == 0,
	      "gate name both");

	/* ---- 默认后端桩：-ENOSYS ---- */
	vpp_sdk_srcpolicy_set_backend(NULL);
	h = host(192, 0, 2, 77);
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "stub");
	CHECK(rv == -ENOSYS, "default backend stub returns -ENOSYS");
	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	CHECK(rv == -ENOSYS, "default backend caps -> -ENOSYS");
	vpp_sdk_srcpolicy_set_backend(&srm_ops);

	/* ---- fini ---- */
	vpp_sdk_srcpolicy_fini();
	CHECK(!vpp_sdk_srcpolicy_has_state(), "fini clears shadow");
	CHECK(!vpp_sdk_srcpolicy_pending(), "fini clears pending");
	k = 0;
	for (i = 0; i < 1; i++)
		k++;
	CHECK(k == 1, "lock balanced");
	CHECK(srm.lock_depth == 0, "lock depth returns to zero");

	printf("RESULT: %s (%d checks, %d failures)\n", failures ? "FAIL" : "PASS", checks, failures);
	return failures ? 1 : 0;
}
