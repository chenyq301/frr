/*
 * test_srcpolicy_types.c - T-1/T-2 验证：srcpolicy 公共类型与纯类型头。
 *
 * 只包含 vpp_sdk_types.h，不包含 vpp_sdk.h、不链接 libvppsdk，
 * 证明 FRR/HSAI 侧只需要类型时可以独立编译。
 *
 * 检查项：
 *   1. 编译期：常量取值与设计文档一致（门槛位、范围、默认值）；
 *   2. 编译期：结构体布局（主机地址 4 字节、前缀 5 字节、reason 64 字节）；
 *   3. 运行期：枚举取值、结构体初始化与 reason 截断边界。
 */
#include <stdio.h>
#include <string.h>

#include "vpp_sdk_types.h"

/* ---- 编译期检查 ---- */
_Static_assert(VPP_SDK_SRCPOLICY_GATE_NONE == 0x00u, "gate none must be 0");
_Static_assert(VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE == 0x01u, "syn-complete bit");
_Static_assert(VPP_SDK_SRCPOLICY_GATE_URPF_STRICT == 0x02u, "urpf-strict bit");
_Static_assert((VPP_SDK_SRCPOLICY_GATE_SYN_COMPLETE | VPP_SDK_SRCPOLICY_GATE_URPF_STRICT) ==
		   VPP_SDK_SRCPOLICY_GATE_MASK_ALL,
	       "gate mask all");
_Static_assert(VPP_SDK_SRCPOLICY_REASON_MAX == 63, "reason max 63 (CLI 08 §7.1)");
_Static_assert(VPP_SDK_SRCPOLICY_EXPIRE_MIN_MAX == 1000, "expire max 1000 min");
_Static_assert(VPP_SDK_SRCPOLICY_PREFIX_LEN_MAX == 32, "prefix len max 32");
_Static_assert(VPP_SDK_SRCPOLICY_DUMP_PAGE_MAX == 256, "dump page max 256");
_Static_assert(VPP_SDK_SRCPOLICY_IF_ANY == 0xFFFFFFFFu, "any interface is 0xFFFFFFFF (SDK-5)");
_Static_assert(VPP_SDK_SRCPOLICY_AUDIT_RETAIN_MIN == 0 && VPP_SDK_SRCPOLICY_AUDIT_RETAIN_MAX == 10000 &&
		   VPP_SDK_SRCPOLICY_AUDIT_RETAIN_DEFAULT == 1000,
	       "audit retain 0..10000, default 1000 (C-20)");
_Static_assert(VPP_SDK_SRCPOLICY_HYST_MIN == 5 && VPP_SDK_SRCPOLICY_HYST_MAX == 50 &&
		   VPP_SDK_SRCPOLICY_HYST_DEFAULT == 10,
	       "hysteresis 5..50, default 10 (C-21)");
_Static_assert(VPP_SDK_SRCPOLICY_VERDICT_CAP_MIN == 1 && VPP_SDK_SRCPOLICY_VERDICT_CAP_MAX == 65536 &&
		   VPP_SDK_SRCPOLICY_VERDICT_CAP_DEFAULT == 16384,
	       "verdict cap 1..65536, default 16384");
_Static_assert(VPP_SDK_SRCPOLICY_BLOCK_LOAD_MAX == 8192, "block load 50% of 16384");

_Static_assert(sizeof(((struct vpp_sdk_srcpolicy_ip4 *)0)->addr) == 4, "ip4 is 4 bytes");
_Static_assert(sizeof(((struct vpp_sdk_srcpolicy_prefix *)0)->addr) == 4, "prefix addr is 4 bytes");
_Static_assert(sizeof(((struct vpp_sdk_srcpolicy_entry *)0)->reason) == 64, "reason buffer 64");
_Static_assert(sizeof(((struct vpp_sdk_srcpolicy_pfx_entry *)0)->reason) == 64, "pfx reason buffer 64");
_Static_assert(sizeof(((struct vpp_sdk_srcpolicy_audit_entry *)0)->reason) == 64, "audit reason buffer 64");

_Static_assert(VPP_SDK_SRCPOLICY_CLEAR_MANUAL == 0 && VPP_SDK_SRCPOLICY_CLEAR_AUTO == 1 &&
		   VPP_SDK_SRCPOLICY_CLEAR_ALL == 2,
	       "clear scope values");
_Static_assert(VPP_SDK_SRCPOLICY_OWNER_MANUAL == 0 && VPP_SDK_SRCPOLICY_OWNER_SCANGUARD == 1 &&
		   VPP_SDK_SRCPOLICY_OWNER_DDOSGUARD == 2,
	       "owner values");
_Static_assert(VPP_SDK_SRCPOLICY_ALERT_VERDICT_FULL == 1 && VPP_SDK_SRCPOLICY_ALERT_VERDICT_RECOVERED == 2,
	       "alert kinds");

static int failures;

#define CHECK(cond, msg)                                              \
	do {                                                          \
		if (!(cond)) {                                        \
			printf("FAIL: %s (%s:%d)\n", msg, __FILE__, __LINE__); \
			failures++;                                   \
		} else {                                              \
			printf("PASS: %s\n", msg);                    \
		}                                                     \
	} while (0)

int main(void)
{
	struct vpp_sdk_srcpolicy_prefix p;
	struct vpp_sdk_srcpolicy_entry e;
	struct vpp_sdk_srcpolicy_block_policy bp;
	struct vpp_sdk_srcpolicy_global g;
	struct vpp_sdk_srcpolicy_config c;
	struct vpp_sdk_srcpolicy_verdict_filter f;
	char longreason[80];

	memset(&p, 0, sizeof(p));
	p.addr[0] = 10;
	p.len = 8;
	CHECK(p.addr[0] == 10 && p.addr[1] == 0 && p.len == 8, "prefix 10.0.0.0/8 initialised");

	memset(&e, 0, sizeof(e));
	e.origin = VPP_SDK_SRCPOLICY_ORIGIN_AUTO;
	e.owner = VPP_SDK_SRCPOLICY_OWNER_DDOSGUARD;
	e.attack = -1;
	CHECK(e.origin == VPP_SDK_SRCPOLICY_ORIGIN_AUTO && e.owner == VPP_SDK_SRCPOLICY_OWNER_DDOSGUARD,
	      "entry origin/owner enums");

	memset(longreason, 'r', sizeof(longreason) - 1);
	longreason[sizeof(longreason) - 1] = '\0';
	memcpy(e.reason, longreason, sizeof(e.reason) - 1);
	e.reason[sizeof(e.reason) - 1] = '\0';
	CHECK(strlen(e.reason) == VPP_SDK_SRCPOLICY_REASON_MAX, "reason truncated to 63 bytes + NUL");

	memset(&bp, 0, sizeof(bp));
	bp.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	CHECK(!bp.auto_block && bp.gate_mask == 0x02u, "block policy default off, urpf gate bit");

	memset(&g, 0, sizeof(g));
	g.verdict_drop_cap = VPP_SDK_SRCPOLICY_VERDICT_CAP_DEFAULT;
	g.audit_retain = VPP_SDK_SRCPOLICY_AUDIT_RETAIN_DEFAULT;
	g.verdict_hyst_pct = VPP_SDK_SRCPOLICY_HYST_DEFAULT;
	CHECK(g.verdict_drop_cap == 16384 && g.audit_retain == 1000 && g.verdict_hyst_pct == 10,
	      "global struct fields (defaults)");

	memset(&c, 0, sizeof(c));
	c.auto_mitigation = true;
	c.gate_mask = VPP_SDK_SRCPOLICY_GATE_URPF_STRICT;
	CHECK(c.auto_mitigation && !c.auto_block && c.gate_mask == 0x02u, "config struct fields");

	memset(&f, 0, sizeof(f));
	f.sw_if_index = VPP_SDK_SRCPOLICY_IF_ANY;
	f.attack = -1;
	CHECK(!f.all && !f.has_src && f.sw_if_index == 0xFFFFFFFFu, "verdict filter default is any");

	if (failures) {
		printf("RESULT: FAIL (%d)\n", failures);
		return 1;
	}
	printf("RESULT: PASS\n");
	return 0;
}
