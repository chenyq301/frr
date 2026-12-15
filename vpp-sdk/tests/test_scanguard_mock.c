/* SPDX-License-Identifier: Apache-2.0
 * test_scanguard_mock.c - scanguard SDK 业务层单元测试（mock 后端，v3.5）。
 *
 * 覆盖：参数校验 V-1..V-8、G-1..G-2；能力与版本协商；攻击配置影子、断线 pending、
 *       超时 unsure 重发；接口清除；导入；全局；分页 dump；统计；告警队列与 OOM；
 *       工具函数；reset_shadow。
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_scanguard.h"
#include "vpp_sdk_scanguard_internal.h"
#include "mock_scanguard.h"

static int failures;
static int checks;

#define CHECK(cond, ...)                                                   \
	do {                                                               \
		checks++;                                                  \
		if (!(cond)) {                                             \
			printf("FAIL: ");                                  \
			printf(__VA_ARGS__);                               \
			printf(" (%s:%d)\n", __FILE__, __LINE__);         \
			failures++;                                        \
		} else {                                                   \
			printf("PASS: ");                                  \
			printf(__VA_ARGS__);                               \
			printf("\n");                                     \
		}                                                          \
	} while (0)

#define ATTACK_IP ((enum vpp_sdk_scanguard_attack)0)
#define ATTACK_PORT ((enum vpp_sdk_scanguard_attack)1)
#define ATTACK_BAD ((enum vpp_sdk_scanguard_attack)2)

static struct vpp_sdk_scanguard_attack_cfg cfg_of(bool en, uint8_t actions, uint32_t rate)
{
	struct vpp_sdk_scanguard_attack_cfg c = { en, actions, rate, 1000, 20 };
	return c;
}

static int n_cb;
static char last_if[VPP_SDK_SG_IFNAME_MAX + 1];
static uint32_t total_triggered;

static void cb_attack(const struct vpp_sdk_scanguard_attack_entry *e, void *arg)
{
	(void)arg;
	n_cb++;
	snprintf(last_if, sizeof(last_if), "%s", e->ifname);
}

static void cb_stats(const struct vpp_sdk_scanguard_stats_entry *e, void *arg)
{
	(void)arg;
	n_cb++;
	total_triggered += (uint32_t)e->s.triggered;
}

static int n_audit;
static char last_audit_reason[64];
static void cb_audit_rec(const struct vpp_sdk_scanguard_audit *a, void *arg)
{
	(void)arg;
	n_audit++;
	snprintf(last_audit_reason, sizeof(last_audit_reason), "%s", a->reason);
}

static int n_alert;
static enum vpp_sdk_scanguard_alert_kind last_kind;
static void cb_alert(const struct vpp_sdk_scanguard_alert *a, void *arg)
{
	(void)arg;
	n_alert++;
	last_kind = a->kind;
}

static char longname[80];
static char longreason[80];

int main(void)
{
	struct vpp_sdk_scanguard_attack_cfg c, out;
	struct vpp_sdk_scanguard_attack_status st;
	struct vpp_sdk_scanguard_caps caps;
	struct vpp_sdk_scanguard_global g, gout;
	struct vpp_sdk_scanguard_alert a;
	struct vpp_sdk_scanguard_stats s;
	enum vpp_sdk_scanguard_attack at;
	char buf[64];
	uint32_t nx = 0;
	size_t total;
	int rv, i;

	memset(longname, 'n', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	memset(longreason, 'r', sizeof(longreason) - 1);
	longreason[sizeof(longreason) - 1] = '\0';

	sgm_reset();
	sgm_add_if("eth0", 1);
	sgm_add_if("eth1", 2);
	vpp_sdk_scanguard_set_backend(&sgm_ops);

	/* ---- V-1..V-4、V-7、V-8：校验在后端调用之前完成 ---- */
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	CHECK(vpp_sdk_scanguard_attack_set(NULL, ATTACK_IP, &c, "t_v") == -EINVAL, "V-7 ifname NULL -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set("", ATTACK_IP, &c, "t_v") == -EINVAL, "V-7 ifname empty -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set(longname, ATTACK_IP, &c, "t_v") == -EINVAL, "V-7 ifname 79 bytes -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_BAD, &c, "t_v") == -EINVAL, "V-1 attack 2 -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, NULL, "t_v") == -EINVAL, "cfg NULL -> -EINVAL");
	c.actions = 0x20;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-2 undefined action bit -> -EINVAL");
	c.actions = VPP_SDK_SG_ACTION_DROP | VPP_SDK_SG_ACTION_BLOCK;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-3 DROP+BLOCK -> -EINVAL");
	c.actions = VPP_SDK_SG_ACTION_DROP | VPP_SDK_SG_ACTION_COPY_COUNT;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-3 DROP+COPY -> -EINVAL");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 0);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-4 max_rate 0 -> -EINVAL");
	c.max_rate = 10001;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-4 max_rate 10001 -> -EINVAL");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	c.window_ms = 99;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-4 window 99 -> -EINVAL");
	c.window_ms = 1000;
	c.block_time_min = 0;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") == -EINVAL, "V-4 block_time 0 -> -EINVAL");
	c.block_time_min = 20;
	CHECK(sgm.ncalls == 0, "validation failures make no backend call");
	c.enabled = false;
	c.max_rate = 0;
	c.window_ms = 0;
	c.block_time_min = 0;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v") != -EINVAL,
	      "V-4 ranges not checked when disabled");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "bad reason") == -EINVAL, "V-8 reason with space -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, longreason) == -EINVAL, "V-8 reason 79 bytes -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, NULL) == -EINVAL, "V-8 reason NULL -> -EINVAL");

	/* ---- 能力与握手 ---- */
	CHECK(vpp_sdk_scanguard_caps_get(NULL) == -EINVAL, "caps_get NULL -> -EINVAL");
	CHECK(!vpp_sdk_scanguard_available(), "not available before handshake");
	rv = vpp_sdk_scanguard_caps_get(&caps);
	CHECK(rv == 0 && caps.version == 1 && caps.attack_mask == 3, "caps_get: version 1, mask 3");
	CHECK(vpp_sdk_scanguard_available(), "available after handshake");
	CHECK(vpp_sdk_scanguard_attack_supported(ATTACK_IP) && vpp_sdk_scanguard_attack_supported(ATTACK_PORT),
	      "both attacks supported");
	CHECK(!vpp_sdk_scanguard_attack_supported(ATTACK_BAD), "attack 2 not supported");
	sgm.caps_missing = true;
	CHECK(vpp_sdk_scanguard_caps_get(&caps) == -ENOSYS, "plugin missing (-ENOTSUP) -> -ENOSYS");
	sgm.caps_missing = false;

	/* ---- 攻击配置：连接后写入 ---- */
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT | VPP_SDK_SG_ACTION_DROP, 5);
	rv = vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_as");
	CHECK(rv == 0 && sgm_count("attack_set 1 0 1 0x3 t_as") == 1, "attack_set connected: sent to plugin");
	CHECK(vpp_sdk_scanguard_attack_get("eth0", ATTACK_IP, &out) == 0 && out.max_rate == 5 && out.enabled,
	      "attack_get reads configured value");
	CHECK(vpp_sdk_scanguard_attack_get("eth0", ATTACK_PORT, &out) == -ENOENT, "attack_get without config -> -ENOENT");
	CHECK(vpp_sdk_scanguard_attack_get("eth9", ATTACK_IP, &out) == -ENODEV, "attack_get unknown interface -> -ENODEV");
	rv = vpp_sdk_scanguard_attack_set("eth9", ATTACK_IP, &c, "t_as");
	CHECK(rv == -ENODEV && sgm_count("attack_set 9") == 0, "unknown interface -> -ENODEV, no call");

	/* ---- V-5：BLOCK 许可 ---- */
	sgm.block_allowed = false;
	c = cfg_of(true, VPP_SDK_SG_ACTION_BLOCK, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_PORT, &c, "t_blk") == -EPERM,
	      "V-5 BLOCK with auto_block off -> -EPERM");
	CHECK(sgm_count("attack_set 1 1") == 0, "V-5 rejected before plugin call");
	sgm.block_ok = false;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_PORT, &c, "t_blk") == 0,
	      "V-5 precheck unavailable: plugin decides (ok here)");
	sgm.block_ok = true;
	sgm.block_allowed = true;
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_PORT, &c, "t_blk") == 0,
	      "V-5 BLOCK with auto_block on -> ok");

	/* ---- V-6：sgcore 不可用 ---- */
	sgm.sgcore_available = false;
	CHECK(vpp_sdk_scanguard_caps_get(&caps) == 0 && !caps.sgcore_available, "caps reports sgcore unavailable");
	c = cfg_of(true, VPP_SDK_SG_ACTION_DROP, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v6") == -ENOSYS,
	      "V-6 DROP with sgcore unavailable -> -ENOSYS");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_v6") == 0,
	      "V-6 ALERT only with sgcore unavailable -> ok");
	sgm.sgcore_available = true;
	(void)vpp_sdk_scanguard_caps_get(&caps);

	/* ---- 断线：pending，重连后重放 ---- */
	sgm.disconnected = true;
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 9);
	rv = vpp_sdk_scanguard_attack_set("eth1", ATTACK_IP, &c, "t_dc");
	CHECK(rv == -ENODEV, "disconnected attack_set -> -ENODEV");
	CHECK(vpp_sdk_scanguard_pending() && vpp_sdk_scanguard_has_state(), "disconnected: pending, shadow kept");
	sgm.disconnected = false;
	sgm.ncalls = 0;
	rv = vpp_sdk_scanguard_reconcile();
	CHECK(rv == 0 && sgm_count("attack_set 2 0 1 0x1 sdk-reconcile") == 1, "reconcile replays disconnected write");
	CHECK(!vpp_sdk_scanguard_pending(), "pending cleared after successful reconcile");

	/* ---- 超时：unsure，重发（幂等） ---- */
	sgm.next_rv = -ETIMEDOUT;
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 11);
	rv = vpp_sdk_scanguard_attack_set("eth1", ATTACK_PORT, &c, "t_to");
	CHECK(rv == -ETIMEDOUT && vpp_sdk_scanguard_pending(), "timeout returned, pending set");
	sgm.ncalls = 0;
	rv = vpp_sdk_scanguard_reconcile();
	CHECK(rv == 0 && sgm_count("attack_set 2 1 1 0x1 sdk-reconcile") == 1, "unsure attack_set resent on reconcile");
	CHECK(!vpp_sdk_scanguard_pending(), "unsure cleared after resend");

	/* ---- 其它错误：影子不变 ---- */
	sgm.next_rv = -EPERM;
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT | VPP_SDK_SG_ACTION_DROP, 99);
	rv = vpp_sdk_scanguard_attack_set("eth1", ATTACK_IP, &c, "t_pe");
	CHECK(rv == -EPERM, "plugin error passed through");
	sgm.ncalls = 0;
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(sgm_count("attack_set 2 0 1 0x1 sdk-reconcile") == 1 && sgm_count("attack_set 2 0 1 0x3") == 0,
	      "plugin error leaves shadow unchanged");

	/* ---- 全局 ---- */
	g.alert_rate_per_s = 0;
	CHECK(vpp_sdk_scanguard_global_set(&g, "t_g") == -EINVAL, "G-1 rate 0 -> -EINVAL");
	g.alert_rate_per_s = 100001;
	CHECK(vpp_sdk_scanguard_global_set(&g, "t_g") == -EINVAL, "G-1 rate 100001 -> -EINVAL");
	g.alert_rate_per_s = 200;
	CHECK(vpp_sdk_scanguard_global_set(&g, "bad reason") == -EINVAL, "G-2 reason with space -> -EINVAL");
	CHECK(vpp_sdk_scanguard_global_set(NULL, "t_g") == -EINVAL, "global_set NULL -> -EINVAL");
	rv = vpp_sdk_scanguard_global_set(&g, "t_g");
	CHECK(rv == 0 && sgm.alert_rate == 200, "global_set rate 200 applied");
	CHECK(vpp_sdk_scanguard_global_get(&gout) == 0 && gout.alert_rate_per_s == 100,
	      "global_get without P-1: last handshake value (100)");
	sgm.feat = SG_FEAT_GLOBAL_GET;
	(void)vpp_sdk_scanguard_caps_get(&caps);
	CHECK(vpp_sdk_scanguard_global_get(&gout) == 0 && gout.alert_rate_per_s == 200,
	      "global_get with P-1: plugin value 200");
	sgm.feat = 0;
	(void)vpp_sdk_scanguard_caps_get(&caps);
	sgm.disconnected = true;
	CHECK(vpp_sdk_scanguard_global_set(&g, "t_g") == -ENODEV && vpp_sdk_scanguard_pending(),
	      "disconnected global_set -> -ENODEV, pending");
	sgm.disconnected = false;
	(void)vpp_sdk_scanguard_reconcile();

	/* ---- 状态：P-3 未实现 ---- */
	CHECK(vpp_sdk_scanguard_attack_status_get("eth0", ATTACK_IP, &st) == -ENOSYS,
	      "attack_status_get without P-3 -> -ENOSYS");

	/* ---- 分页 dump：页大小 1 覆盖全部行 ---- */
	CHECK(vpp_sdk_scanguard_attack_dump(0, 0, cb_attack, NULL, &nx) == -EINVAL, "dump max 0 -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_dump(0, 257, cb_attack, NULL, &nx) == -EINVAL, "dump max 257 -> -EINVAL");
	CHECK(vpp_sdk_scanguard_attack_dump(0, 1, NULL, NULL, &nx) == -EINVAL, "dump NULL cb -> -EINVAL");
	total = 0;
	n_cb = 0;
	for (i = 0; i < 64; i++) {
		int before = n_cb;

		rv = vpp_sdk_scanguard_attack_dump((uint32_t)total, 1, cb_attack, NULL, &nx);
		if (rv)
			break;
		total += (size_t)(n_cb - before);
		if (nx == 0)
			break;
	}
	CHECK(rv == 0 && total == (size_t)sgm.n_rows, "paged attack dump covers all rows");
	n_cb = 0;
	CHECK(vpp_sdk_scanguard_attack_dump(0, 256, cb_attack, NULL, &nx) == 0 && n_cb == sgm.n_rows && nx == 0,
	      "single page dump, next 0");

	/* ---- 接口清除 ---- */
	CHECK(vpp_sdk_scanguard_if_clear("eth1", "") == -EINVAL, "if_clear empty reason -> -EINVAL");
	CHECK(vpp_sdk_scanguard_if_clear("eth9", "t_ic") == -ENODEV, "if_clear unknown interface -> -ENODEV");
	rv = vpp_sdk_scanguard_if_clear("eth1", "t_ic");
	CHECK(rv == 0, "if_clear eth1 ok");
	sgm.ncalls = 0;
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(sgm_count("attack_set 2 ") == 0, "if_clear removes eth1 from shadow");
	sgm.next_rv = -ETIMEDOUT;
	rv = vpp_sdk_scanguard_if_clear("eth0", "t_ic");
	CHECK(rv == -ETIMEDOUT && vpp_sdk_scanguard_pending(), "if_clear timeout: pending");
	sgm.ncalls = 0;
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(sgm_count("attack_set 1 0 0 0x0 sdk-reconcile") == 1 && sgm_count("attack_set 1 1 0 0x0 sdk-reconcile") == 1,
	      "unsure if_clear converges to disabled on resend");

	/* ---- 统计 ---- */
	sgm_set_stats(1, 0, 42);
	CHECK(vpp_sdk_scanguard_stats_get("eth0", ATTACK_IP, &s) == 0 && s.triggered == 42, "stats_get reads counters");
	CHECK(vpp_sdk_scanguard_stats_get("eth9", ATTACK_IP, &s) == -ENODEV, "stats_get unknown interface -> -ENODEV");
	CHECK(vpp_sdk_scanguard_stats_get("eth0", ATTACK_BAD, &s) == -EINVAL, "stats_get attack 2 -> -EINVAL");
	CHECK(vpp_sdk_scanguard_stats_get("eth0", ATTACK_IP, NULL) == -EINVAL, "stats_get out NULL -> -EINVAL");
	n_cb = 0;
	total_triggered = 0;
	total = 0;
	for (i = 0; i < 64; i++) {
		int before = n_cb;

		rv = vpp_sdk_scanguard_stats_dump((uint32_t)total, 1, cb_stats, NULL, &nx);
		if (rv)
			break;
		total += (size_t)(n_cb - before);
		if (nx == 0)
			break;
	}
	CHECK(rv == 0 && total == (size_t)sgm.n_rows && total_triggered == 42, "paged stats dump covers all rows");

	/* ---- 告警 ---- */
	CHECK(vpp_sdk_scanguard_alert_register(NULL, NULL) == -EINVAL, "alert_register NULL -> -EINVAL");
	rv = vpp_sdk_scanguard_alert_register(cb_alert, NULL);
	CHECK(rv == 0 && sgm.want_alerts, "alert_register subscribes");
	memset(&a, 0, sizeof(a));
	a.kind = VPP_SDK_SG_ALERT_DETECT;
	snprintf(a.ifname, sizeof(a.ifname), "eth0");
	a.action = VPP_SDK_SG_ACTION_ALERT;
	sgm_emit(&a);
	n_alert = 0;
	CHECK(vpp_sdk_scanguard_poll(0) == 0 && n_alert == 1, "poll delivers queued alert");
	CHECK(last_kind == VPP_SDK_SG_ALERT_DETECT, "alert kind DETECT");
	for (i = 0; i < 1025; i++)
		sgm_emit(&a);
	n_alert = 0;
	(void)vpp_sdk_scanguard_poll(0);
	CHECK(n_alert == 1024, "alert queue holds 1024; excess counted, not delivered");
	CHECK(vpp_sdk_scanguard_alert_dropped() == 1, "alert_dropped counts overflow");
	CHECK(vpp_sdk_scanguard_alert_unregister() == 0 && !sgm.want_alerts, "alert_unregister unsubscribes");
	sgm_emit(&a);
	n_alert = 0;
	(void)vpp_sdk_scanguard_poll(0);
	CHECK(n_alert == 0, "no delivery after unregister");
	sgm.disconnected = true;
	CHECK(vpp_sdk_scanguard_alert_register(cb_alert, NULL) == 0 && vpp_sdk_scanguard_pending(),
	      "register while disconnected: pending, callback kept");
	sgm.disconnected = false;
	sgm.want_alerts = false;
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(sgm.want_alerts, "reconcile restores alert subscription");
	CHECK(vpp_sdk_scanguard_audit_register(NULL, NULL) == -EINVAL, "audit_register NULL -> -EINVAL");
	CHECK(vpp_sdk_scanguard_audit_unregister() == 0, "audit_unregister with nothing registered ok");

	/* ---- 审计（P-8）：订阅后写操作产生事件；分页查询；取消订阅 ---- */
	n_audit = 0;
	CHECK(vpp_sdk_scanguard_audit_register(cb_audit_rec, NULL) == 0 && sgm.want_alerts,
	      "audit_register subscribes (shared with alerts)");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 6);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_aud") == 0, "attack_set for audit");
	CHECK(vpp_sdk_scanguard_global_set(&g, "t_aud_g") == 0, "global_set for audit");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "bad reason") == -EINVAL, "rejected write not audited");
	n_audit = 0;
	(void)vpp_sdk_scanguard_poll(0);
	CHECK(n_audit == 2, "poll delivers two audit events (got %d)", n_audit);
	CHECK(strcmp(last_audit_reason, "t_aud_g") == 0, "last audit event is the global_set reason");
	{
		uint32_t nx2 = 0;

		n_audit = 0;
		CHECK(vpp_sdk_scanguard_audit_dump(0, 0, cb_audit_rec, NULL, &nx2) == -EINVAL, "audit_dump max 0 -> -EINVAL");
		CHECK(vpp_sdk_scanguard_audit_dump(0, 256, cb_audit_rec, NULL, &nx2) == 0 && nx2 == 0,
		      "audit_dump single page, next 0");
		CHECK(n_audit == sgm.n_aud, "audit_dump returns every retained record (%d)", n_audit);
		n_audit = 0;
		CHECK(vpp_sdk_scanguard_audit_dump(0, 1, cb_audit_rec, NULL, &nx2) == 0 && n_audit == 1 && nx2 == 1,
		      "audit_dump page 1 of size 1 -> next 1");
	}
	(void)vpp_sdk_scanguard_alert_unregister();
	CHECK(sgm.want_alerts, "audit callback keeps subscription after alert_unregister");
	CHECK(vpp_sdk_scanguard_audit_unregister() == 0 && !sgm.want_alerts, "audit_unregister drops subscription");

	/* ---- P-6：接口数上限 ---- */
	(void)vpp_sdk_scanguard_reset_shadow(true);
	sgm.max_ifs = 1;
	CHECK(vpp_sdk_scanguard_caps_get(&caps) == 0 && caps.max_ifs == 1 && caps.alert_ring == 1024 &&
	      caps.audit_retain == 1000, "caps carry max_ifs 1, alert ring 1024, audit retain 1000 (P-6)");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_cap") == 0, "first interface within max_ifs");
	CHECK(vpp_sdk_scanguard_attack_set("eth1", ATTACK_IP, &c, "t_cap") == -ENOSPC,
	      "second interface beyond max_ifs -> -ENOSPC, not sent");
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_PORT, &c, "t_cap") == 0,
	      "existing interface still accepted at the limit");
	sgm.max_ifs = 256;
	(void)vpp_sdk_scanguard_caps_get(&caps);

	/* ---- 版本协商 ---- */
	sgm.version = 2;
	rv = vpp_sdk_scanguard_caps_get(&caps);
	CHECK(rv == 0 && caps.version == 2 && !vpp_sdk_scanguard_available(), "version 2: caps readable, not available");
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 5);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_ver") == -ENOSYS, "version mismatch: write -> -ENOSYS");
	CHECK(vpp_sdk_scanguard_reconcile() == -ENOSYS, "version mismatch: reconcile -> -ENOSYS");
	sgm.version = 0;
	(void)vpp_sdk_scanguard_caps_get(&caps);
	CHECK(vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_ver") == 0, "re-handshake restores writes");

	/* ---- 导入：影子为空时从插件导入 ---- */
	(void)vpp_sdk_scanguard_reset_shadow(true);
	CHECK(!vpp_sdk_scanguard_has_state(), "shadow reset to empty");
	sgm.n_rows = 0;
	{
		struct vpp_sdk_scanguard_attack_cfg pc = { true, VPP_SDK_SG_ACTION_ALERT, 7, 500, 30 };
		struct vpp_sdk_scanguard_attack_cfg pd = { true, VPP_SDK_SG_ACTION_DROP, 9, 1000, 20 };

		sgm_put_row(1, 0, &pc);
		sgm_put_row(2, 1, &pd);
	}
	CHECK(vpp_sdk_scanguard_import() == 0, "import from plugin into empty shadow");
	CHECK(vpp_sdk_scanguard_attack_get("eth0", ATTACK_IP, &out) == 0 && out.max_rate == 7 && out.window_ms == 500,
	      "imported config readable");
	CHECK(vpp_sdk_scanguard_import() == -EBUSY, "import with non-empty shadow -> -EBUSY");
	sgm.ncalls = 0;
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(sgm_count("attack_set 1 0 1 0x1 sdk-reconcile") == 1, "imported config replayed on reconcile");

	/* ---- 工具函数 ---- */
	CHECK(strcmp(vpp_sdk_scanguard_attack_name(ATTACK_IP), "ip-sweep") == 0, "attack name ip-sweep");
	CHECK(strcmp(vpp_sdk_scanguard_attack_name(ATTACK_PORT), "port-scan") == 0, "attack name port-scan");
	CHECK(vpp_sdk_scanguard_attack_name(ATTACK_BAD) == NULL, "attack name 2 -> NULL");
	CHECK(vpp_sdk_scanguard_attack_from_name("port-scan", &at) == 0 && at == ATTACK_PORT, "from_name port-scan");
	CHECK(vpp_sdk_scanguard_attack_from_name("xx", &at) == -EINVAL, "from_name unknown -> -EINVAL");
	CHECK(strcmp(vpp_sdk_scanguard_action_str(0x03, buf, sizeof(buf)), "alert drop") == 0, "action_str alert drop");
	CHECK(strcmp(vpp_sdk_scanguard_action_str(0x17, buf, sizeof(buf)), "alert drop block copy-count") == 0,
	      "action_str all four");
	CHECK(strcmp(vpp_sdk_scanguard_action_str(0, buf, sizeof(buf)), "none") == 0, "action_str none");
	CHECK(vpp_sdk_scanguard_action_str(0x03, buf, 4) != NULL && strlen(buf) < 4, "action_str truncates safely");
	CHECK(vpp_sdk_scanguard_action_validate(ATTACK_IP, 0x06) == -EINVAL, "validate BLOCK|DROP -> -EINVAL");
	CHECK(vpp_sdk_scanguard_action_validate(ATTACK_IP, 0x11) == 0, "validate ALERT|COPY -> ok");
	CHECK(vpp_sdk_scanguard_action_validate(ATTACK_IP, 0x20) == -EINVAL, "validate undefined bit -> -EINVAL");
	CHECK(vpp_sdk_scanguard_action_validate(ATTACK_BAD, 0x01) == -EINVAL, "validate attack 2 -> -EINVAL");
	CHECK(strcmp(vpp_sdk_scanguard_suspend_reason_str(VPP_SDK_SG_SUSPEND_TABLE_FULL), "table-full") == 0,
	      "suspend reason table-full");
	CHECK(strcmp(vpp_sdk_scanguard_suspend_reason_str((enum vpp_sdk_scanguard_suspend_reason)99), "unknown") == 0,
	      "suspend reason unknown");

	/* ---- 影子记录失败（内存不足）：插件已生效，返回 -ENOMEM，pending sticky ---- */
	(void)vpp_sdk_scanguard_reset_shadow(true);
	vpp_sdk_scanguard_test_fail_grow(1);
	c = cfg_of(true, VPP_SDK_SG_ACTION_ALERT, 3);
	rv = vpp_sdk_scanguard_attack_set("eth0", ATTACK_IP, &c, "t_oom");
	CHECK(rv == -ENOMEM, "shadow record failure after plugin success -> -ENOMEM");
	CHECK(sgm_count("attack_set 1 0 1 0x1 t_oom") == 1, "plugin already applied the config");
	CHECK(vpp_sdk_scanguard_pending(), "shadow short sets pending");
	(void)vpp_sdk_scanguard_reconcile();
	CHECK(vpp_sdk_scanguard_pending(), "pending sticky after reconcile while shadow short");

	/* ---- 复位 ---- */
	CHECK(vpp_sdk_scanguard_reset_shadow(false) == -EINVAL, "reset_shadow without confirm -> -EINVAL");
	CHECK(vpp_sdk_scanguard_reset_shadow(true) == 0, "reset_shadow confirmed");
	CHECK(!vpp_sdk_scanguard_has_state() && !vpp_sdk_scanguard_pending(), "reset clears state and pending");
	CHECK(sgm.lock_depth == 0, "lock depth returns to zero");

	printf("RESULT: %s (%d checks, %d failures)\n", failures ? "FAIL" : "PASS", checks, failures);
	return failures ? 1 : 0;
}
