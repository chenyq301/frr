/* SPDX-License-Identifier: Apache-2.0
 * test_srcpolicy_mock.c - srcpolicy 业务层单元测试（内存后端，v1.1）。
 *
 * 覆盖：
 *   - 参数校验（reason、前缀、老化、门槛、全局参数范围）；
 *   - init 只调用一次、连接后返回 -EBUSY、断线时 init 待对账；
 *   - 影子（永久 / 带老化）、断线 pending、超时 unsure 读回、墓碑删除；
 *   - 对账顺序与失败续行、reconcile_full 全量比对（带老化与自动条目不处理）；
 *   - 清除的影子语义；分页 dump（allow / block / verdict）；
 *   - 持久裁决清除的显式 all 与 -EINVAL 防误清；
 *   - 版本协商（写操作 -ENOSYS）；告警与审计接口预留（-ENOSYS）；
 *   - 默认后端桩、reset_shadow。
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

static int n_cb;
static void cb_pfx(const struct vpp_sdk_srcpolicy_pfx_entry *e, void *arg)
{
	(void)e;
	(void)arg;
	n_cb++;
}
static void cb_verdict(const struct vpp_sdk_srcpolicy_verdict_entry *e, void *arg)
{
	(void)e;
	(void)arg;
	n_cb++;
}

int main(void)
{
	struct vpp_sdk_srcpolicy_prefix p;
	struct vpp_sdk_srcpolicy_ip4 h;
	struct vpp_sdk_srcpolicy_block_policy bp = { true, VPP_SDK_SRCPOLICY_GATE_URPF_STRICT };
	struct vpp_sdk_srcpolicy_global g = { 8192, 500, 20 };
	struct vpp_sdk_srcpolicy_config cfg;
	struct vpp_sdk_srcpolicy_caps caps;
	struct vpp_sdk_srcpolicy_sync_status ss;
	struct vpp_sdk_srcpolicy_stats st;
	struct vpp_sdk_srcpolicy_verdict_filter vf;
	struct vpp_sdk_srcpolicy_verdict_usage vu;
	char buf[32];
	bool on = false;
	uint32_t nx = 0;
	size_t total;
	int rv, i, n;
	char longr[70];

	vpp_sdk_srcpolicy_set_backend(&srm_ops);
	srm_reset();

	/* ---- init：仅一次，连接前可用（06 §11.1） ---- */
	CHECK(vpp_sdk_srcpolicy_init(NULL, "") == -EINVAL, "init reason empty -> -EINVAL");
	memset(&cfg, 0, sizeof(cfg));
	cfg.gate_mask = VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE;
	CHECK(vpp_sdk_srcpolicy_init(&cfg, "boot") == -ENOSYS, "init syn-complete gate -> -ENOSYS");
	cfg.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	cfg.verdict_drop_cap = 0;
	cfg.verdict_hyst_pct = VPP_SDK_SRCPOLICY_HYST_DEFAULT;
	cfg.audit_retain = 1000;
	CHECK(vpp_sdk_srcpolicy_init(&cfg, "boot") == -EINVAL, "init verdict cap 0 -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_init(NULL, "boot") == 0, "init(NULL) defaults accepted");
	CHECK(srm.g.verdict_drop_cap == 16384 && srm.g.audit_retain == 1000 && srm.g.verdict_hyst_pct == 10,
	      "init defaults pushed: cap 16384, audit 1000, hyst 10");
	CHECK(srm.am_on == true, "init default auto_mitigation on (D-1)");
	CHECK(vpp_sdk_srcpolicy_init(NULL, "boot2") == -EBUSY, "init after connection -> -EBUSY");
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

	/* ---- 参数校验：global（C-20 0..10000，C-21 5..50，cap 1..65536） ---- */
	{
		struct vpp_sdk_srcpolicy_global z = { 0, 1000, 10 };
		struct vpp_sdk_srcpolicy_global big = { 65537, 1000, 10 };
		struct vpp_sdk_srcpolicy_global aud = { 1000, 10001, 10 };
		struct vpp_sdk_srcpolicy_global h4 = { 1000, 1000, 4 };
		struct vpp_sdk_srcpolicy_global h51 = { 1000, 1000, 51 };

		CHECK(vpp_sdk_srcpolicy_global_set(&z, "g") == -EINVAL, "verdict cap 0 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&big, "g") == -EINVAL, "verdict cap 65537 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&aud, "g") == -EINVAL, "audit_retain 10001 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&h4, "g") == -EINVAL, "hyst 4 -> -EINVAL");
		CHECK(vpp_sdk_srcpolicy_global_set(&h51, "g") == -EINVAL, "hyst 51 -> -EINVAL");
	}
	rv = vpp_sdk_srcpolicy_global_set(&g, "tune");
	CHECK(rv == 0, "global set valid (cap 8192, audit 500, hyst 20)");
	rv = vpp_sdk_srcpolicy_global_get(&g);
	CHECK(rv == 0 && g.verdict_drop_cap == 8192 && g.audit_retain == 500 && g.verdict_hyst_pct == 20,
	      "global get");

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

	/* 断线时带老化的条目：记为墓碑，对账时删除插件中可能残留的条目 */
	srm_reset();
	srm.disconnected = true;
	h = host(198, 51, 100, 8);
	rv = vpp_sdk_srcpolicy_block_add(&h, 10, "timed");
	CHECK(rv == -ENODEV, "timed block while disconnected -> -ENODEV");
	srm.disconnected = false;
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_add 198.51.100.8") == 0, "timed block not replayed after reconnect");
	CHECK(srm_count("block_del 198.51.100.8") == 1, "timed block tombstone deleted on reconcile");

	/* ---- 超时：结果未知，永久添加记为 unsure，对账时读回核对 ---- */
	srm_reset();
	h = host(203, 0, 113, 9);
	srm.next_rv = -ETIMEDOUT;
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "unknown");
	CHECK(rv == -ETIMEDOUT, "timeout returned as -ETIMEDOUT");
	CHECK(vpp_sdk_srcpolicy_pending(), "timeout sets pending");
	srm_reset();
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_dump") == 1, "unsure entry read back via block_dump");
	CHECK(srm_count("block_add 203.0.113.9 0 unknown") == 1, "unsure entry absent on plugin -> re-added");

	/* 超时的带老化添加：墓碑（unsure）；插件中确实残留时对账删除 */
	srm_reset();
	h = host(203, 0, 113, 20);
	srm.block[0].addr = h;
	srm.block[0].origin = VPP_SDK_SRCPOLICY_ORIGIN_MANUAL;
	srm.block[0].permanent = false;
	srm.block[0].remaining_s = 600;
	srm.n_block = 1;
	srm.next_rv = -ETIMEDOUT;
	rv = vpp_sdk_srcpolicy_block_add(&h, 10, "ghost");
	CHECK(rv == -ETIMEDOUT, "timed add timeout returned");
	srm.ncalls = 0;
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(srm_count("block_del 203.0.113.20") == 1, "timed-out ghost removed by tombstone");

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
	(void)vpp_sdk_srcpolicy_auto_mitigation_set(true, "on");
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

	/* ---- reconcile_full：插件多出的永久手工条目删除；带老化与自动条目不处理 ---- */
	srm_reset();
	strncpy(srm.allow[0].reason, "ghost", sizeof(srm.allow[0].reason) - 1);
	srm.allow[0].prefix = pfx(198, 18, 0, 0, 15);
	srm.allow[0].permanent = true;
	srm.n_allow = 1;
	srm.block[0].addr = host(198, 18, 0, 9);
	srm.block[0].origin = VPP_SDK_SRCPOLICY_ORIGIN_MANUAL;
	srm.block[0].permanent = true;
	srm.block[1].addr = host(198, 18, 0, 10);
	srm.block[1].origin = VPP_SDK_SRCPOLICY_ORIGIN_AUTO;
	srm.block[1].permanent = true;
	srm.block[2].addr = host(198, 18, 0, 11);
	srm.block[2].origin = VPP_SDK_SRCPOLICY_ORIGIN_MANUAL;
	srm.block[2].permanent = false;
	srm.n_block = 3;
	rv = vpp_sdk_srcpolicy_reconcile_full();
	CHECK(rv == 0, "reconcile_full ok");
	CHECK(srm_count("allow_del 198.18.0.0/15") == 1, "reconcile_full deletes plugin-only permanent allow");
	CHECK(srm_count("block_del 198.18.0.9") == 1, "reconcile_full deletes plugin-only permanent block");
	CHECK(srm_count("block_del 198.18.0.10") == 0, "reconcile_full leaves auto block alone");
	CHECK(srm_count("block_del 198.18.0.11") == 0, "reconcile_full leaves timed manual block alone");
	CHECK(srm_count("block_add 198.51.100.7") == 1, "reconcile_full adds shadow entry missing on plugin");

	/* ---- 分页 dump ---- */
	srm_reset();
	n_cb = 0;
	rv = vpp_sdk_srcpolicy_allow_dump(0, 256, cb_pfx, NULL, &nx);
	CHECK(rv == 0 && n_cb == srm.n_allow && nx == 0, "allow dump invokes callback per entry, next 0");
	total = 0;
	n = 0;
	for (i = 0; i < 64; i++) {
		int cnt_before = n_cb;

		rv = vpp_sdk_srcpolicy_allow_dump((uint32_t)total, 1, cb_pfx, NULL, &nx);
		if (rv)
			break;
		total += (size_t)(n_cb - cnt_before);
		n++;
		if (nx == 0)
			break;
	}
	CHECK(rv == 0 && total == (size_t)srm.n_allow, "paged allow dump covers all rows (page size 1)");
	n_cb = 0;
	CHECK(vpp_sdk_srcpolicy_protect_dump(0, 256, cb_pfx, NULL, &nx) == 0 && n_cb == srm.n_protect,
	      "protect dump invokes callback per entry");
	CHECK(vpp_sdk_srcpolicy_block_dump(0, 256, NULL, NULL, NULL) == -EINVAL, "dump with NULL callback -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_block_dump(0, 0, (vpp_sdk_srcpolicy_entry_cb)cb_pfx, NULL, NULL) == -EINVAL,
	      "dump max 0 -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_block_dump(0, 257, (vpp_sdk_srcpolicy_entry_cb)cb_pfx, NULL, NULL) == -EINVAL,
	      "dump max 257 -> -EINVAL");

	/* ---- 持久裁决：清除必须显式 all；不进入影子 ---- */
	srm_reset();
	srm.n_verdict = 3;
	srm.verdict[0].sw_if_index = 1;
	srm.verdict[0].attack = 0;
	srm.verdict[0].src = host(10, 99, 0, 1);
	srm.verdict[1].sw_if_index = 1;
	srm.verdict[1].attack = 1;
	srm.verdict[1].src = host(10, 99, 0, 2);
	srm.verdict[2].sw_if_index = 2;
	srm.verdict[2].attack = 0;
	srm.verdict[2].src = host(10, 99, 0, 3);

	n_cb = 0;
	rv = vpp_sdk_srcpolicy_verdict_dump(0, 2, cb_verdict, NULL, &nx);
	CHECK(rv == 0 && n_cb == 2 && nx == 2, "verdict dump page 1: 2 rows, next 2");
	n_cb = 0;
	rv = vpp_sdk_srcpolicy_verdict_dump(2, 2, cb_verdict, NULL, &nx);
	CHECK(rv == 0 && n_cb == 1 && nx == 0, "verdict dump page 2: 1 row, next 0");

	rv = vpp_sdk_srcpolicy_verdict_usage_get(&vu);
	CHECK(rv == 0 && vu.live == 3 && vu.full == false, "verdict usage live 3, not full");

	memset(&vf, 0, sizeof(vf));
	vf.sw_if_index = VPP_SDK_SRCPOLICY_IF_ANY;
	vf.attack = -1;
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "nofilter") == -EINVAL,
	      "verdict clear with all filters 'any' and all=false -> -EINVAL");
	CHECK(srm.n_verdict == 3, "rejected clear does not touch plugin");
	vf.attack = 2;
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "badattack") == -EINVAL, "verdict clear attack 2 -> -EINVAL");
	vf.attack = -1;
	vf.sw_if_index = 1;
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "bad reason") == -EINVAL, "verdict clear reason with space -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "if1") == 0 && srm.n_verdict == 1,
	      "verdict clear by interface removes 2 of 3");
	memset(&vf, 0, sizeof(vf));
	vf.all = true;
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "all") == 0 && srm.n_verdict == 0, "verdict clear all removes rest");
	CHECK(vpp_sdk_srcpolicy_verdict_clear(&vf, "again") == -ENOENT, "verdict clear all when empty -> backend ENOENT");

	/* ---- 告警与审计：接口预留 ---- */
	CHECK(vpp_sdk_srcpolicy_alert_register(NULL, NULL) == -EINVAL, "alert register NULL cb -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_alert_register((vpp_sdk_srcpolicy_alert_cb)cb_pfx, NULL) == -ENOSYS,
	      "alert register reserved -> -ENOSYS");
	CHECK(vpp_sdk_srcpolicy_poll(10) == -ENOSYS, "poll reserved -> -ENOSYS");
	CHECK(vpp_sdk_srcpolicy_audit_dump(0, 10, (vpp_sdk_srcpolicy_audit_cb)cb_pfx, NULL, &nx) == -ENOSYS,
	      "audit dump reserved -> -ENOSYS");

	/* ---- 只读透传 ---- */
	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	CHECK(rv == 0 && caps.block_slots == 16384 && caps.version == 1, "caps get passes through");
	rv = vpp_sdk_srcpolicy_sync_status_get(&ss);
	CHECK(rv == 0 && ss.last_tick_age_ms == 5, "sync status passes through");
	rv = vpp_sdk_srcpolicy_stats_get(&st);
	CHECK(rv == 0, "stats get passes through");
	CHECK(vpp_sdk_srcpolicy_caps_get(NULL) == -EINVAL, "caps NULL -> -EINVAL");

	/* ---- 版本协商：版本不一致时写操作 -ENOSYS，读操作可用 ---- */
	srm_reset();
	srm.caps_version = 2;
	rv = vpp_sdk_srcpolicy_reconcile();
	CHECK(rv == -ENOSYS, "version mismatch: reconcile -> -ENOSYS");
	h = host(192, 0, 2, 88);
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "vermis");
	CHECK(rv == -ENOSYS, "version mismatch: write -> -ENOSYS");
	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	CHECK(rv == 0 && caps.version == 2, "version mismatch: caps read still works");
	srm.caps_version = 0;
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "vermis");
	CHECK(rv == -ENOSYS, "version still bad until re-handshake: write rejected");
	rv = vpp_sdk_srcpolicy_caps_get(&caps);
	rv = vpp_sdk_srcpolicy_block_add(&h, 0, "vermis");
	CHECK(rv == 0, "re-handshake (caps_get) restores writes");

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

	/* ---- reset_shadow：必须确认 ---- */
	CHECK(vpp_sdk_srcpolicy_reset_shadow(false) == -EINVAL, "reset_shadow without confirm -> -EINVAL");
	CHECK(vpp_sdk_srcpolicy_has_state(), "shadow kept after rejected reset");
	CHECK(vpp_sdk_srcpolicy_reset_shadow(true) == 0, "reset_shadow confirmed");
	CHECK(!vpp_sdk_srcpolicy_has_state(), "reset_shadow clears shadow");
	CHECK(!vpp_sdk_srcpolicy_pending(), "reset_shadow clears pending");

	/* ---- R-S2：影子记录失败（内存不足）：返回 -ENOMEM，pending sticky ---- */
	srm_reset();
	vpp_sdk_srcpolicy_test_fail_grow(1);
	p = pfx(203, 0, 114, 0, 24);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "shadow_oom");
	CHECK(rv == -ENOMEM, "shadow record failure after plugin success -> -ENOMEM");
	CHECK(srm_count("allow_add 203.0.114.0/24 0 shadow_oom") == 1, "plugin already applied the entry");
	CHECK(vpp_sdk_srcpolicy_pending(), "shadow short sets pending");
	p = pfx(203, 0, 115, 0, 24);
	rv = vpp_sdk_srcpolicy_allow_add(&p, 0, "after_oom");
	CHECK(rv == 0, "later write with memory available succeeds");
	(void)vpp_sdk_srcpolicy_reconcile();
	CHECK(vpp_sdk_srcpolicy_pending(), "pending stays sticky after reconcile while shadow short");
	CHECK(vpp_sdk_srcpolicy_reset_shadow(true) == 0 && !vpp_sdk_srcpolicy_pending(),
	      "reset_shadow clears shadow-short pending");

	/* ---- init 断线：待对账，连接后重放 ---- */
	srm_reset();
	srm.disconnected = true;
	memset(&cfg, 0, sizeof(cfg));
	cfg.auto_mitigation = false;
	cfg.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	cfg.verdict_drop_cap = 4096;
	cfg.audit_retain = 0;
	cfg.verdict_hyst_pct = 5;
	rv = vpp_sdk_srcpolicy_init(&cfg, "boot_dc");
	CHECK(rv == -ENODEV && vpp_sdk_srcpolicy_pending(), "init while disconnected -> -ENODEV, pending");
	srm.disconnected = false;
	srm_reset();
	rv = vpp_sdk_srcpolicy_reconcile();
	CHECK(rv == 0, "reconcile after init pending: ok");
	CHECK(srm_count("global_set 4096 0 5 sdk-reconcile") == 1, "pending init replayed: cap 4096, audit 0, hyst 5");
	CHECK(srm_count("auto_mitigation_set 0 sdk-reconcile") == 1, "pending init replayed: auto_mitigation off");
	CHECK(!vpp_sdk_srcpolicy_pending(), "pending cleared after init replay");
	CHECK(vpp_sdk_srcpolicy_reset_shadow(true) == 0, "final shadow reset");

	/* ---- fini 等价：影子与 pending 已清空 ---- */
	CHECK(!vpp_sdk_srcpolicy_has_state(), "final: no state");
	CHECK(srm.lock_depth == 0, "lock depth returns to zero");

	printf("RESULT: %s (%d checks, %d failures)\n", failures ? "FAIL" : "PASS", checks, failures);
	return failures ? 1 : 0;
}
