/* SPDX-License-Identifier: Apache-2.0
 * test_scanguard_mock.c - scanguard 业务层单元测试（mock 后端，无 VPP 运行时）。
 *
 * 覆盖 07 §13.1：校验矩阵、幂等、多消息顺序、失败补偿、reconcile、封禁语义、
 * 审计、告警队列、poll 语义、错误映射、名称工具、前缀与统计。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"
#include "vpp_sdk_internal.h"
#include "mock_scanguard.h"

static int fails;
static int npass;

static void check(bool ok, const char *name)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (ok)
		npass++;
	else
		fails++;
}

static void cfg_default(struct vpp_sdk_scanguard_if_cfg *c)
{
	int i;

	memset(c, 0, sizeof(*c));
	for (i = 0; i < VPP_SDK_SG_ATTACK_MAX; i++) {
		c->attacks[i].threshold = 10;
		c->attacks[i].window_ms = 1000;
		c->attacks[i].block_time_s = 300;
	}
}

static void setup(void)
{
	sgm_reset();
	vpp_sdk_scanguard_fini();
	vpp_sdk_scanguard_reconcile();
}

static struct vpp_sdk_scanguard_attack_cfg acfg(uint8_t enabled, uint8_t actions)
{
	struct vpp_sdk_scanguard_attack_cfg c;

	memset(&c, 0, sizeof(c));
	c.enabled = enabled;
	c.actions = actions;
	c.threshold = 10;
	c.window_ms = 1000;
	c.block_time_s = 300;
	return c;
}

static struct vpp_sdk_scanguard_addr host4(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	struct vpp_sdk_scanguard_addr p;

	memset(&p, 0, sizeof(p));
	p.af = 4;
	p.len = 32;
	p.addr[0] = a;
	p.addr[1] = b;
	p.addr[2] = c;
	p.addr[3] = d;
	return p;
}

/* 审计记录收集 */
static int audit_n;
static enum vpp_sdk_scanguard_audit_op audit_op[16];
static uint32_t audit_timeout;
static int audit_old, audit_new;
static char audit_reason[128];

static void audit_cb(const struct vpp_sdk_scanguard_audit *a, void *arg)
{
	(void)arg;
	if (audit_n < 16)
		audit_op[audit_n] = a->op;
	audit_timeout = a->timeout_s;
	audit_old = a->old_value;
	audit_new = a->new_value;
	snprintf(audit_reason, sizeof(audit_reason), "%s", a->reason);
	audit_n++;
}

static int alert_n;
static char alert_last_if[64];

static void alert_cb(const struct vpp_sdk_scanguard_alert *a, void *arg)
{
	(void)arg;
	alert_n++;
	snprintf(alert_last_if, sizeof(alert_last_if), "%s", a->ifname);
}

static int stat_n;
static uint64_t stat_hits;

static void stat_cb(const char *ifname, int attack,
		    const struct vpp_sdk_scanguard_stats *s, void *arg)
{
	(void)ifname;
	(void)attack;
	(void)arg;
	stat_n++;
	stat_hits = s->hits;
}

static int prefix_n;

static void prefix_cb(enum vpp_sdk_scanguard_kind kind,
		      const struct vpp_sdk_scanguard_addr *p, void *arg)
{
	(void)kind;
	(void)p;
	(void)arg;
	prefix_n++;
}

/* ---- 1. 校验矩阵（纯语法） ---- */
static void test_action_validate(void)
{
	static const uint8_t ex[4] = { VPP_SDK_SG_ACTION_DROP, VPP_SDK_SG_ACTION_BLOCK,
				       VPP_SDK_SG_ACTION_LIMIT, VPP_SDK_SG_ACTION_COPY };
	int i, j, bad = 0;

	setup();
	check(vpp_sdk_scanguard_action_validate(0, 0) == 0, "validate: none");
	check(vpp_sdk_scanguard_action_validate(0, VPP_SDK_SG_ACTION_ALERT) == 0,
	      "validate: ALERT alone");
	check(vpp_sdk_scanguard_action_validate(0, VPP_SDK_SG_ACTION_ALERT |
						VPP_SDK_SG_ACTION_DROP) == 0,
	      "validate: ALERT+DROP");
	for (i = 0; i < 4; i++)
		for (j = i + 1; j < 4; j++)
			if (vpp_sdk_scanguard_action_validate(0, ex[i] | ex[j]) != -EINVAL)
				bad++;
	check(bad == 0, "validate: 6 exclusive pairs rejected");
	check(vpp_sdk_scanguard_action_validate(0, 0x20) == -EINVAL, "validate: unknown bit");
	check(vpp_sdk_scanguard_action_validate(13, VPP_SDK_SG_ACTION_BLOCK) == -EINVAL,
	      "validate: S14 with BLOCK");
	check(vpp_sdk_scanguard_action_validate(13, VPP_SDK_SG_ACTION_DROP) == 0,
	      "validate: S14 with DROP ok");
	check(vpp_sdk_scanguard_action_validate(18, VPP_SDK_SG_ACTION_DROP) == -EINVAL,
	      "validate: S19 with DROP");
	check(vpp_sdk_scanguard_action_validate(18, VPP_SDK_SG_ACTION_LIMIT) == -EINVAL,
	      "validate: S19 with LIMIT");
	check(vpp_sdk_scanguard_action_validate(18, VPP_SDK_SG_ACTION_BLOCK) == -EINVAL,
	      "validate: S19 with BLOCK");
	check(vpp_sdk_scanguard_action_validate(18, VPP_SDK_SG_ACTION_ALERT) == 0,
	      "validate: S19 with ALERT ok");
	check(vpp_sdk_scanguard_action_validate(19, 0) == -EINVAL, "validate: attack 19");
	check(vpp_sdk_scanguard_action_validate(-1, 0) == -EINVAL, "validate: attack -1");
}

/* ---- 2. 能力缺失 ---- */
static void test_caps_missing(void)
{
	struct vpp_sdk_scanguard_attack_cfg c = acfg(1, VPP_SDK_SG_ACTION_ALERT);

	setup();
	sgm.caps_ok = false;
	vpp_sdk_scanguard_reconcile();
	check(!vpp_sdk_scanguard_available(), "caps: unavailable after failed probe");
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == -ENOTSUP,
	      "caps: attack_set -> ENOTSUP");
	check(vpp_sdk_scanguard_block_clear(NULL) == -ENOTSUP, "caps: block_clear -> ENOTSUP");
	sgm.caps_ok = true;
	setup();
}

/* ---- 3. implemented_mask 与参数校验 ---- */
static void test_validation(void)
{
	struct vpp_sdk_scanguard_attack_cfg c;
	int before;

	setup();
	sgm.implemented_mask &= ~(1u << 5);
	vpp_sdk_scanguard_reconcile();
	c = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	check(vpp_sdk_scanguard_attack_set("sg0", 5, &c) == -ENOTSUP,
	      "impl: enabled unimplemented -> ENOTSUP");
	c.enabled = 0;
	check(vpp_sdk_scanguard_attack_set("sg0", 5, &c) == 0,
	      "impl: disabled unimplemented ok");
	check(!vpp_sdk_scanguard_attack_supported(5), "impl: attack_supported(5) false");
	check(vpp_sdk_scanguard_attack_supported(0), "impl: attack_supported(0) true");

	setup();
	c = acfg(1, 0);
	c.threshold = 0;
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == -EINVAL, "param: threshold 0");
	c = acfg(2, 0);
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == -EINVAL, "param: enabled 2");
	before = sgm_count("attack_set");
	c = acfg(1, VPP_SDK_SG_ACTION_BLOCK);
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == -EPERM,
	      "param: BLOCK without block_allowed -> EPERM");
	check(sgm_count("attack_set") == before, "param: EPERM sends nothing");
	check(vpp_sdk_scanguard_attack_set("nope0", 0, &c) == -ENODEV,
	      "param: unknown ifname -> ENODEV");
}

/* ---- 4. 幂等 ---- */
static void test_idempotent(void)
{
	struct vpp_sdk_scanguard_attack_cfg c = acfg(1, VPP_SDK_SG_ACTION_ALERT);

	setup();
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == 0, "idem: first set ok");
	check(sgm_count("attack_set") == 1, "idem: first set sends 1");
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &c) == 0, "idem: second set ok");
	check(sgm_count("attack_set") == 1, "idem: same value sends nothing");
}

/* ---- 5. 多消息顺序：block_allowed 最先，收缩先于增强 ---- */
static void test_if_order(void)
{
	struct vpp_sdk_scanguard_if_cfg c1, c2;
	int mark, ia, ib;

	setup();
	cfg_default(&c1);
	c1.block_allowed = 1;
	c1.attacks[5] = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	mark = sgm.ncalls;
	check(vpp_sdk_scanguard_if_set("sg0", &c1) == 0, "order: first if_set ok");
	ia = sgm_find("interface_set:1:1", mark);
	ib = sgm_find("attack_set:1:5:1:1", mark);
	check(ia >= 0 && ib > ia, "order: interface_set before attack_set");

	cfg_default(&c2);
	c2.block_allowed = 1;
	c2.attacks[5] = acfg(0, 0);	/* 关闭：收缩 */
	c2.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_ALERT);	/* 开启：增强 */
	mark = sgm.ncalls;
	check(vpp_sdk_scanguard_if_set("sg0", &c2) == 0, "order: second if_set ok");
	ia = sgm_find("attack_set:1:5:0:0", mark);
	ib = sgm_find("attack_set:1:0:1:1", mark);
	check(ia >= 0 && ib > ia, "order: closing before opening");
	check(sgm_find("interface_set", mark) < 0, "order: block_allowed unchanged -> not sent");
}

/* ---- 6. 失败补偿 ---- */
static void test_if_compensation(void)
{
	struct vpp_sdk_scanguard_if_cfg c1, c2;
	struct vpp_sdk_scanguard_attack_cfg a0;
	int mark, fail_idx, rv;

	setup();
	cfg_default(&c1);
	c1.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	vpp_sdk_scanguard_if_set("sg0", &c1);

	cfg_default(&c2);
	c2.block_allowed = 1;
	c2.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_DROP);	/* 收缩 ALERT */
	c2.attacks[1] = acfg(1, VPP_SDK_SG_ACTION_ALERT);	/* 增强 */

	sgm.mutations = 0;
	sgm.fail_at = 3;	/* 第 1 步 interface_set，第 2 步 attack0，第 3 步 attack1 失败 */
	sgm.fail_rv = -7;
	mark = sgm.ncalls;
	rv = vpp_sdk_scanguard_if_set("sg0", &c2);
	sgm.fail_at = 0;
	check(rv == -EINVAL, "comp: failed step maps to EINVAL");
	fail_idx = sgm_find("attack_set:1:1:1:1", mark);
	check(fail_idx >= 0, "comp: failing step was attempted");
	check(sgm_find("interface_set:1:0", fail_idx + 1) > fail_idx,
	      "comp: block_allowed restored first");
	check(sgm_find("attack_set:1:0:1:1", fail_idx + 1) > fail_idx,
	      "comp: attack0 restored to old value");

	mark = sgm.ncalls;
	a0 = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	check(vpp_sdk_scanguard_attack_set("sg0", 0, &a0) == 0 && sgm.ncalls == mark,
	      "comp: shadow kept old value (idempotent skip)");
}

/* ---- 7. 审计 ---- */
static void test_audit(void)
{
	struct vpp_sdk_scanguard_addr a = host4(10, 9, 9, 9);
	struct vpp_sdk_scanguard_global g;
	struct vpp_sdk_scanguard_if_cfg c;

	setup();
	vpp_sdk_scanguard_audit_register(audit_cb, NULL);

	audit_n = 0;
	check(vpp_sdk_scanguard_block_add(&a, 0, false, "scan") == 0, "audit: block_add ok");
	check(audit_n == 1 && audit_op[0] == VPP_SDK_SG_AUDIT_BLOCK_ADD,
	      "audit: block_add one BLOCK_ADD record");
	check(audit_timeout == 3600, "audit: default timeout 3600");
	check(!strcmp(audit_reason, "scan"), "audit: reason passed through");

	audit_n = 0;
	check(vpp_sdk_scanguard_block_add(&a, 5, true, "x") == -EINVAL,
	      "audit: permanent with timeout -> EINVAL");
	check(audit_n == 0, "audit: failed op emits nothing");

	sgm.mutations = 0;
	sgm.fail_at = 1;
	sgm.fail_rv = -6;
	check(vpp_sdk_scanguard_block_add(&a, 60, false, "y") == -ENOENT,
	      "audit: failed block_add mapped");
	sgm.fail_at = 0;
	check(audit_n == 0, "audit: failed block_add no record");

	audit_n = 0;
	check(vpp_sdk_scanguard_block_del(&a, "done") == 0, "audit: block_del ok");
	check(audit_n == 1 && audit_op[0] == VPP_SDK_SG_AUDIT_BLOCK_DEL, "audit: BLOCK_DEL");

	audit_n = 0;
	check(vpp_sdk_scanguard_block_clear("reset") == 0, "audit: block_clear ok");
	check(audit_n == 1 && audit_op[0] == VPP_SDK_SG_AUDIT_BLOCK_CLEAR, "audit: BLOCK_CLEAR");

	memset(&g, 0, sizeof(g));
	g.enforce = VPP_SDK_SG_ENFORCE_FULL;
	audit_n = 0;
	check(vpp_sdk_scanguard_global_set(&g, NULL) == -EINVAL,
	      "audit: FULL without reason -> EINVAL");
	check(vpp_sdk_scanguard_global_set(&g, "enable") == 0, "audit: FULL with reason ok");
	check(audit_n == 1 && audit_op[0] == VPP_SDK_SG_AUDIT_ENFORCE &&
	      audit_old == -1 && audit_new == VPP_SDK_SG_ENFORCE_FULL,
	      "audit: ENFORCE old=-1 new=FULL");
	g.enforce = VPP_SDK_SG_ENFORCE_OFF;
	check(vpp_sdk_scanguard_global_set(&g, NULL) == 0, "audit: OFF ok");
	check(audit_old == VPP_SDK_SG_ENFORCE_FULL && audit_new == VPP_SDK_SG_ENFORCE_OFF,
	      "audit: ENFORCE old=FULL new=OFF");

	cfg_default(&c);
	audit_n = 0;
	c.block_allowed = 1;
	check(vpp_sdk_scanguard_if_set("sg1", &c) == 0, "audit: if_set ok");
	check(audit_n == 1 && audit_op[0] == VPP_SDK_SG_AUDIT_IF_BLOCK_ALLOWED,
	      "audit: IF_BLOCK_ALLOWED on change");

	vpp_sdk_scanguard_audit_register(NULL, NULL);
}

/* ---- 8. 封禁语义 ---- */
static void test_block(void)
{
	struct vpp_sdk_scanguard_addr a = host4(10, 1, 1, 1);
	struct vpp_sdk_scanguard_addr net = host4(10, 1, 1, 0);
	struct vpp_sdk_scanguard_addr i;
	int n = 0;

	setup();
	check(vpp_sdk_scanguard_block_add(&a, 60, false, "") == -EINVAL,
	      "block: empty reason -> EINVAL");
	net.len = 24;
	check(vpp_sdk_scanguard_block_add(&net, 60, false, "x") == -EINVAL,
	      "block: non-host prefix -> EINVAL");
	check(vpp_sdk_scanguard_block_del(&a, NULL) == -ENOENT,
	      "block: del missing -> ENOENT");

	sgm.features = 0;
	vpp_sdk_scanguard_reconcile();
	check(vpp_sdk_scanguard_block_add(&a, 60, false, "x") == -ENOTSUP,
	      "block: manual block feature absent -> ENOTSUP");
	sgm.features = 0x5u;
	vpp_sdk_scanguard_reconcile();

	for (n = 0; n < 1024; n++) {
		struct vpp_sdk_scanguard_addr h = host4(10, 2, (uint8_t)(n / 256),
							(uint8_t)(n % 256));
		if (vpp_sdk_scanguard_block_add(&h, 0, true, "fill") != 0)
			break;
	}
	check(n == 1024, "block: 1024 entries accepted");
	i = host4(10, 3, 0, 1);
	check(vpp_sdk_scanguard_block_add(&i, 0, true, "full") == -ENOSPC,
	      "block: 1025th -> ENOSPC");
}

/* ---- 9. reconcile 顺序与失败保持 OFF ---- */
static void test_reconcile(void)
{
	struct vpp_sdk_scanguard_global g;
	struct vpp_sdk_scanguard_if_cfg c;
	struct vpp_sdk_scanguard_addr p = host4(10, 0, 0, 0), perm = host4(1, 2, 3, 4);
	struct vpp_sdk_scanguard_addr exp = host4(5, 5, 5, 5);
	struct vpp_sdk_scanguard_addr prefix;
	int mark, gi, pi;

	setup();
	memset(&g, 0, sizeof(g));
	g.enforce = VPP_SDK_SG_ENFORCE_FULL;
	vpp_sdk_scanguard_global_set(&g, "on");
	prefix = p;
	prefix.len = 8;
	vpp_sdk_scanguard_prefix_add(VPP_SDK_SG_KIND_WHITELIST_SRC, &prefix);
	cfg_default(&c);
	c.block_allowed = 1;
	c.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	vpp_sdk_scanguard_if_set("sg0", &c);
	vpp_sdk_scanguard_block_add(&perm, 0, true, "perm");
	vpp_sdk_scanguard_block_add(&exp, 60, false, "exp");

	sgm.ncalls = 0;
	sgm.mutations = 0;
	check(vpp_sdk_scanguard_reconcile() == 0, "reconcile: ok");
	gi = sgm_find("global:0", 0);
	pi = sgm_find("prefix:add:0", 0);
	check(gi == 1 && pi > gi, "reconcile: global OFF first, prefix after");
	check(sgm_find("interface_set:1:1", 0) > pi, "reconcile: interface after prefix");
	check(sgm_find("attack_set:1:5:0:0", 0) > 0 &&
	      sgm_find("attack_set:1:5:0:0", 0) < sgm_find("attack_set:1:0:1:1", 0),
	      "reconcile: disabled attacks before enabled");
	check(sgm_find("block:add:0:1", 0) > sgm_find("attack_set:1:0:1:1", 0),
	      "reconcile: block replayed after interfaces");
	check(!strcmp(sgm.calls[sgm.ncalls - 1], "global:2"),
	      "reconcile: enforce restored last");

	sgm.now_ms += 120000;
	sgm.ncalls = 0;
	vpp_sdk_scanguard_reconcile();
	check(sgm_count("block:add:60:0") == 0, "reconcile: expired auto block skipped");
	check(sgm_count("block:add:0:1") == 1, "reconcile: permanent block replayed");

	sgm.ncalls = 0;
	sgm.mutations = 0;
	sgm.fail_at = 2;
	sgm.fail_rv = -7;
	mark = sgm.ncalls;
	check(vpp_sdk_scanguard_reconcile() != 0, "reconcile: failure reported");
	sgm.fail_at = 0;
	check(sgm_find("global:2", mark) < 0, "reconcile: failure keeps enforce OFF");

	sgm.caps_ok = false;
	check(vpp_sdk_scanguard_reconcile() != 0 && !vpp_sdk_scanguard_available(),
	      "reconcile: caps failure -> unavailable");
	sgm.caps_ok = true;
	vpp_sdk_scanguard_reconcile();
}

/* ---- 10. 告警队列与 poll ---- */
static void test_alert_queue(void)
{
	struct vpp_sdk_scanguard_if_cfg c;
	uint64_t d0;
	int i;

	setup();
	cfg_default(&c);
	c.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	vpp_sdk_scanguard_if_set("sg0", &c);
	d0 = vpp_sdk_scanguard_alert_dropped();

	check(vpp_sdk_scanguard_alert_register(alert_cb, NULL) == 0, "alert: register ok");
	alert_n = 0;
	for (i = 0; i < 1030; i++)
		sgm_emit_alert(1, 0, VPP_SDK_SG_ACTION_ALERT);
	check(vpp_sdk_scanguard_alert_dropped() - d0 == 6, "alert: overflow counts oldest drops");
	sgm_emit_alert(2, 0, VPP_SDK_SG_ACTION_ALERT);
	check(vpp_sdk_scanguard_poll(0) == 0, "alert: poll ok");
	check(alert_n == 1024, "alert: poll delivers queue (1024)");
	check(!strcmp(alert_last_if, ""), "alert: unknown ifname resolves to empty");
	sgm.ncalls = 0;
	sgm_emit_alert(1, 0, VPP_SDK_SG_ACTION_ALERT);
	alert_n = 0;
	vpp_sdk_scanguard_poll(0);
	check(!strcmp(alert_last_if, "sg0"), "alert: ifname resolved from shadow");
}

static void test_poll_rounding(void)
{
	setup();
	sgm.ncalls = 0;
	vpp_sdk_scanguard_poll(0);
	check(sgm_find("dispatch:0", 0) == 0, "poll: 0 non-blocking");
	sgm.ncalls = 0;
	vpp_sdk_scanguard_poll(1);
	check(sgm_find("dispatch:1", 0) == 0, "poll: 1 ms -> 1 s");
	sgm.ncalls = 0;
	vpp_sdk_scanguard_poll(1000);
	check(sgm_find("dispatch:1", 0) == 0, "poll: 1000 ms -> 1 s");
	sgm.ncalls = 0;
	vpp_sdk_scanguard_poll(1001);
	check(sgm_find("dispatch:2", 0) == 0, "poll: 1001 ms -> 2 s");
	check(vpp_sdk_scanguard_alert_register(NULL, NULL) == 0, "poll: unsubscribe ok");
	check(sgm_find("want_alerts:0", 0) >= 0, "poll: want_alerts(0) sent");
}

/* ---- 11. 错误映射 ---- */
static void test_error_map(void)
{
	static const int rv_in[] = { -2, -6, -7, -9, -165, -1100, VPP_SDK_ERR, -42 };
	static const int rv_out[] = { -ENODEV, -ENOENT, -EINVAL, -ENOTSUP, -EAGAIN,
				      -EPERM, VPP_SDK_ERR, -EIO };
	struct vpp_sdk_scanguard_attack_cfg c = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	unsigned i;
	bool ok = true;

	for (i = 0; i < sizeof(rv_in) / sizeof(rv_in[0]); i++) {
		setup();
		sgm.mutations = 0;
		sgm.fail_at = 1;
		sgm.fail_rv = rv_in[i];
		if (vpp_sdk_scanguard_attack_set("sg0", 1, &c) != rv_out[i])
			ok = false;
		sgm.fail_at = 0;
	}
	check(ok, "errmap: retval table (8 rows)");
}

/* ---- 12. 名称工具 ---- */
static void test_names(void)
{
	char buf[64];

	check(!strcmp(vpp_sdk_scanguard_attack_name(18), "syn-flood-dst"), "name: 18");
	check(!strcmp(vpp_sdk_scanguard_attack_name(99), "unknown"), "name: out of range");
	check(vpp_sdk_scanguard_attack_from_name("tcp-null") == 6, "name: from_name tcp-null");
	check(vpp_sdk_scanguard_attack_from_name("nope") == -EINVAL, "name: unknown name");
	check(!strcmp(vpp_sdk_scanguard_action_str(VPP_SDK_SG_ACTION_ALERT |
						   VPP_SDK_SG_ACTION_DROP, buf, sizeof(buf)),
		      "alert,drop"), "name: action_str alert,drop");
	check(!strcmp(vpp_sdk_scanguard_action_str(0, buf, sizeof(buf)), "none"),
	      "name: action_str none");
}

/* ---- 13. 前缀 ---- */
static void test_prefix(void)
{
	struct vpp_sdk_scanguard_addr p = host4(10, 0, 0, 0);
	int before;

	setup();
	p.len = 8;
	check(vpp_sdk_scanguard_prefix_add(VPP_SDK_SG_KIND_PROTECTED, &p) == 0, "prefix: add ok");
	before = sgm_count("prefix:add");
	check(vpp_sdk_scanguard_prefix_add(VPP_SDK_SG_KIND_PROTECTED, &p) == 0, "prefix: add dup ok");
	check(sgm_count("prefix:add") == before, "prefix: duplicate sends nothing");
	p.len = 33;
	check(vpp_sdk_scanguard_prefix_add(VPP_SDK_SG_KIND_PROTECTED, &p) == -EINVAL,
	      "prefix: v4 len 33 -> EINVAL");
	p.len = 8;
	check(vpp_sdk_scanguard_prefix_add(9, &p) == -EINVAL, "prefix: bad kind");
	check(vpp_sdk_scanguard_prefix_del(VPP_SDK_SG_KIND_EXCLUDE_DST, &p) == -ENOENT,
	      "prefix: del missing -> ENOENT");
	check(vpp_sdk_scanguard_prefix_del(VPP_SDK_SG_KIND_PROTECTED, &p) == 0, "prefix: del ok");
	prefix_n = 0;
	vpp_sdk_scanguard_prefix_add(VPP_SDK_SG_KIND_PROTECTED, &p);
	vpp_sdk_scanguard_prefix_dump(VPP_SDK_SG_KIND_PROTECTED, prefix_cb, NULL);
	check(prefix_n == 1, "prefix: dump visits 1 entry");
}

/* ---- 14. 统计与解析 ---- */
static void test_stats(void)
{
	struct vpp_sdk_scanguard_stats s;

	setup();
	memset(&s, 0, sizeof(s));
	check(vpp_sdk_scanguard_stats_get("sg0", 0, &s) == 0 && s.hits == 7,
	      "stats: get row hits=7");
	check(vpp_sdk_scanguard_stats_get("sg0", 3, &s) == -ENOENT, "stats: missing row -> ENOENT");
	check(vpp_sdk_scanguard_stats_get("nope", 0, &s) == -ENODEV, "stats: unknown if -> ENODEV");
	stat_n = 0;
	vpp_sdk_scanguard_stats_dump(stat_cb, NULL);
	check(stat_n == 1 && stat_hits == 7, "stats: dump visits rows");
}

/* ---- 15. 接口 get 与解析失败 ---- */
static void test_if_get(void)
{
	struct vpp_sdk_scanguard_if_cfg out, c;
	struct vpp_sdk_scanguard_attack_cfg a;

	setup();
	cfg_default(&c);
	c.block_allowed = 1;
	c.attacks[0] = acfg(1, VPP_SDK_SG_ACTION_ALERT);
	check(vpp_sdk_scanguard_if_set("sg0", &c) == 0, "get: prepare if_set");
	check(vpp_sdk_scanguard_if_get("sg0", &out) == 0, "get: if_get ok");
	check(out.block_allowed == 1 && out.attacks[0].enabled == 1,
	      "get: if_get reads backend");
	check(vpp_sdk_scanguard_if_get("nope", &out) == -ENODEV, "get: unknown -> ENODEV");
	check(vpp_sdk_scanguard_attack_get("sg0", 0, &a) == 0 && a.actions == VPP_SDK_SG_ACTION_ALERT,
	      "get: attack_get ok");
}

int main(void)
{
	test_action_validate();
	test_caps_missing();
	test_validation();
	test_idempotent();
	test_if_order();
	test_if_compensation();
	test_audit();
	test_block();
	test_reconcile();
	test_alert_queue();
	test_poll_rounding();
	test_error_map();
	test_names();
	test_prefix();
	test_stats();
	test_if_get();

	printf("=== TOTAL PASS %d FAIL %d ===\n", npass, fails);
	return fails ? 1 : 0;
}
