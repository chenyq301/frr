// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_hsl_agg_arp.c - AGG（aggN / BondEthernet）ARP 上送与学习修复的
 *                     HSL 对象层单元测试（不依赖 VPP 运行时）。
 *
 * 覆盖（对应 agg-arp-learn-fix-design.md）：
 *   A1 hsl_lag_group_create 后 gport = BondEthernet sw_if_index；
 *   A2 hsl_lag_group_set_ifindex(aggN, zebra_ifindex) 后：
 *        - hsl_if_lookup_ifindex(zebra_ifindex) 为 AGG 类型；
 *        - hsl_if_ifindex_by_gport(gport) 反查回 zebra_ifindex
 *          （收包上送的 meta.gport 才能定位到 zebra 的 agg1 接口）；
 *        - hsl_if_gport_by_ifindex(zebra_ifindex) == gport；
 *        - hsl_packet_port_lookup(zebra_ifindex) 存在且 role=L3、
 *          ARP(reason 5)=EXCEPTION 已下发到 mock（gport = agg gport）；
 *   A3 ifindex 变化（合成 ifindex -> 内核 bond ifindex）能重新登记；
 *   A4 AGG 继承首个成员口 L2/L3 属性的建组路径（新增）：
 *        - hsl_lag_group_create_attr(switchport_vlan=10) 后 set_ifindex：
 *          聚合口直接按 L2 注册（无中间 L3 角色下发），role=L2；
 *        - switchport_vlan=0 时直接按 L3 注册，role=L3；
 *        - 非法 switchport_vlan 被拒绝；
 *        - ifindex rekey（合成 -> 内核 bond）后继承属性保持不变；
 *        - 该 VLAN 已有 SVI 时，hsl_vlan_port_apply 下发 access vlan 后
 *          聚合口角色为 SVI_MEMBER；
 *        - trunk 多 VLAN 中任一 VLAN 有 SVI 时聚合口角色为 SVI_MEMBER；
 *   A5 AGG 上 VLAN 配置（hsl_vlan_port_apply，含 no switchport 数据面清理）
 *      用 agg ifindex 找到 packet 端口并切换 L2/SVI_MEMBER/L3 角色；
 *   A6 hsl_lag_group_delete -> hsl_if 条目 / packet 端口注销。
 *
 * 编译（与 test_hsl_packet_vpp.c 同构，本文件自带 hsai_pkt_* mock）：
 *   gcc -std=gnu99 -DHSL_USE_VPP_SDK -Ihsl -I. -Ivpp-sdk/include -I/vpp/include \
 *       hsl/hsl_types.c hsl/hsl_if.c hsl/hsl_lag.c hsl/hsl_vlan.c \
 *       hsl/hsl_sdk_ctc.c hsl/hsl_packet.c hsl/hsl_packet_lacpd.c \
 *       hsl/hsl_packet_lldpd.c hsl/hsl_packet_linux.c hsl/hsl_port_map.c \
 *       hsl/hsl_route.c hsl/hsl_laguard.c \
 *       hsl/test_hsai_stub.c hsl/test_hsl_agg_arp.c -o /tmp/test_hsl_agg_arp
 */
#include "hsl_if.h"
#include "hsl_lag.h"
#include "hsl_packet.h"
#include "hsl_vlan.h"
#include "hsai/hsai_pkt.h"

#include <stdio.h>
#include <string.h>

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

/* ------------------------------------------------------------------ mock */

#define MOCK_MAX_CALLS 64

struct g_call {
	uint8_t kind; /* 0=global_class 1=port_action 2=reason_set 3=reason_del */
	uint32_t gport;
	uint8_t cls;
	bool enable;
	uint8_t action;
	uint16_t reason;
};

static struct g_call calls[MOCK_MAX_CALLS];
static int n_calls;
static int op_ret;

static void record(uint8_t kind, uint32_t gport, uint8_t cls, bool enable,
		   uint8_t action, uint16_t reason)
{
	if (n_calls < MOCK_MAX_CALLS) {
		calls[n_calls].kind = kind;
		calls[n_calls].gport = gport;
		calls[n_calls].cls = cls;
		calls[n_calls].enable = enable;
		calls[n_calls].action = action;
		calls[n_calls].reason = reason;
		n_calls++;
	}
}

/* 找匹配的调用：kind + gport + reason(action 非 0 则也要求相等)。 */
static bool has_call(uint8_t kind, uint32_t gport, uint16_t reason,
		     uint8_t action, int *idx)
{
	for (int i = 0; i < n_calls; i++) {
		if (calls[i].kind != kind || calls[i].gport != gport ||
		    calls[i].reason != reason)
			continue;
		if (action && calls[i].action != action)
			continue;
		if (idx)
			*idx = i;
		return true;
	}
	return false;
}

bool hsai_pkt_supported(void) { return true; }
int hsai_pkt_init(hsai_pkt_rx_cb cb, void *cookie)
{
	(void)cb;
	(void)cookie;
	return 0;
}
int hsai_pkt_global_class_set(uint8_t cls, bool enable, uint8_t action)
{
	record(0, 0, cls, enable, action, 0);
	return op_ret;
}
int hsai_pkt_port_action_set(uint32_t gport, uint8_t cls, uint8_t action)
{
	record(1, gport, cls, true, action, 0);
	return op_ret;
}
int hsai_pkt_port_reason_set(uint32_t gport, uint16_t reason, uint8_t action)
{
	record(2, gport, 0, true, action, reason);
	return op_ret;
}
int hsai_pkt_port_reason_del(uint32_t gport, uint16_t reason)
{
	record(3, gport, 0, false, 0, reason);
	return op_ret;
}
int hsai_pkt_tx(uint32_t gport, uint16_t vlan, uint32_t flags,
		const void *data, size_t len)
{
	(void)gport;
	(void)vlan;
	(void)flags;
	(void)data;
	(void)len;
	return op_ret;
}
int hsai_pkt_class_dst_add(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return op_ret;
}
int hsai_pkt_class_dst_del(uint8_t cls, const uint8_t dst_mac[6],
			   uint16_t ethertype)
{
	(void)cls;
	(void)dst_mac;
	(void)ethertype;
	return op_ret;
}
int hsai_pkt_set_l2_inject_if(uint32_t gport)
{
	(void)gport;
	return op_ret;
}

/* ------------------------------------------------------------- 用例 */

int main(void)
{
	uint32_t lag_id = 0;
	const uint32_t AGG_IFINDEX = 2;
	const uint32_t AGG_GPORT = 5;
	struct hsl_lag_group *g;
	struct hsl_if_entry *e;
	struct hsl_packet_port *pp;
	uint32_t ifindex = 0, gport = 0;
	int idx = -1;

	hsl_debug_set("all");
	hsl_if_init();
	hsl_packet_init();
	hsl_lag_init();

	printf("\n[A1] 创建 agg1（gport = BondEthernet sw_if_index）\n");
	CHECK(hsl_lag_group_create("agg1", HSL_LAG_MODE_STATIC,
				   HSL_LAG_HASH_SRC_DST_IP, 1500,
				   &lag_id) == HSL_OK,
	      "agg1 create");
	g = hsl_lag_group_lookup(lag_id);
	CHECK(g != NULL, "lookup agg1");
	if (!g) {
		printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
		return 1;
	}
	g->gport = AGG_GPORT; /* VPP bond sw_if_index（host 测试无 vpp-sdk） */
	n_calls = 0;

	printf("\n[A2] set_ifindex -> hsl_if(AGG) + packet 端口 + ARP=EXCEPTION\n");
	CHECK(hsl_lag_group_set_ifindex("agg1", AGG_IFINDEX) == HSL_OK,
	      "set agg1 ifindex=2");
	e = hsl_if_lookup_ifindex(AGG_IFINDEX);
	CHECK(e && e->type == HSL_IF_TYPE_AGG && e->gport == AGG_GPORT &&
		      !strcmp(e->name, "agg1"),
	      "hsl_if 条目类型 AGG, ifindex=%u gport=%u name=%s", AGG_IFINDEX,
	      AGG_GPORT, e ? e->name : "-");
	CHECK(!strcmp(hsl_if_type_str(HSL_IF_TYPE_AGG), "AGG"),
	      "type string AGG");
	CHECK(hsl_if_ifindex_by_gport(AGG_GPORT, &ifindex) == HSL_OK &&
		      ifindex == AGG_IFINDEX,
	      "gport %u -> ifindex %u（收包上送反查）", AGG_GPORT, AGG_IFINDEX);
	CHECK(hsl_if_gport_by_ifindex(AGG_IFINDEX, &gport) == HSL_OK &&
		      gport == AGG_GPORT,
	      "ifindex %u -> gport %u（规则下发）", AGG_IFINDEX, AGG_GPORT);
	CHECK(hsl_if_lookup_by_name("agg1") == e,
	      "hsl_if_lookup_by_name(agg1) 命中");
	pp = hsl_packet_port_lookup(AGG_IFINDEX);
	CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L3 &&
		      pp->gport == AGG_GPORT,
	      "packet 端口已注册 (role=L3 gport=%u)", pp ? pp->gport : 0);
	CHECK(has_call(2, AGG_GPORT, HSL_PKT_REASON_ARP,
		       HSL_PKT_ACTION_EXCEPTION, &idx),
	      "hsai_pkt_port_reason_set(gport=%u, reason=%u, EXCEPTION) 已下发",
	      AGG_GPORT, (unsigned)HSL_PKT_REASON_ARP);

	printf("\n[A2.1] 幂等：重复 set_ifindex 不重复注册\n");
	n_calls = 0;
	CHECK(hsl_lag_group_set_ifindex("agg1", AGG_IFINDEX) == HSL_OK,
	      "set_ifindex 重复调用");
	CHECK(hsl_packet_port_lookup(AGG_IFINDEX) != NULL,
	      "packet 端口仍存在");

	printf("\n[A2.2] group_up 也能补登记（set_ifindex 未调用时）\n");
	{
		uint32_t lag2 = 0;
		struct hsl_lag_group *g2;

		CHECK(hsl_lag_group_create("agg2", HSL_LAG_MODE_LACP,
					   HSL_LAG_HASH_SRC_DST_IP, 0,
					   &lag2) == HSL_OK,
		      "agg2 create");
		g2 = hsl_lag_group_lookup(lag2);
		CHECK(g2 != NULL, "lookup agg2");
		if (g2) {
			g2->gport = 7;
			g2->ifindex = 4;
			(void)hsl_lag_group_up(lag2);
			CHECK(hsl_if_ifindex_by_gport(7, &ifindex) == HSL_OK &&
				      ifindex == 4,
			      "group_up 后 gport 7 -> ifindex 4");
			CHECK(hsl_packet_port_lookup(4) != NULL,
			      "group_up 后 packet 端口 4 已注册");
			CHECK(hsl_lag_group_delete(lag2) == HSL_OK,
			      "agg2 delete");
			CHECK(hsl_if_lookup_ifindex(4) == NULL &&
				      hsl_packet_port_lookup(4) == NULL,
			      "agg2 delete 后 hsl_if / packet 端口注销");
		}
	}

	printf("\n[A3] ifindex 变化（合成 -> 内核 bond）重新登记\n");
	CHECK(hsl_lag_group_set_ifindex("agg1", 0x80010001u) == HSL_OK,
	      "set agg1 ifindex=synthetic");
	CHECK(hsl_if_lookup_ifindex(AGG_IFINDEX) == NULL,
	      "旧 ifindex 2 已注销");
	CHECK(hsl_if_gport_by_ifindex(0x80010001u, &gport) == HSL_OK &&
		      gport == AGG_GPORT,
	      "新合成 ifindex -> gport");
	CHECK(hsl_packet_port_lookup(0x80010001u) != NULL,
	      "新 ifindex 的 packet 端口存在");
	CHECK(hsl_lag_group_set_ifindex("agg1", AGG_IFINDEX) == HSL_OK,
	      "set agg1 ifindex=2 (恢复)");
	CHECK(hsl_if_lookup_ifindex(0x80010001u) == NULL,
	      "合成 ifindex 已注销");
	CHECK(hsl_if_lookup_ifindex(AGG_IFINDEX) != NULL,
	      "ifindex 2 重新登记");

	printf("\n[A4] AGG 继承首个成员口属性直接建组（L2/L3 直建 + rekey + SVI）\n");
	{
		uint32_t lag_l2 = 0, lag_l3 = 0;
		struct hsl_lag_group *g_l2, *g_l3;
		const uint32_t L2_IFINDEX = 6;
		const uint32_t L2_GPORT = 11;
		const uint32_t L3_IFINDEX = 7;
		const uint32_t L3_GPORT = 12;
		uint32_t svi_gp = 0;
		uint16_t svi_l3if = 0;

		/* 首个成员为 L2（access vlan 10）：直接按 L2 属性建组。 */
		CHECK(hsl_lag_group_create_attr("agg3", HSL_LAG_MODE_LACP,
						HSL_LAG_HASH_SRC_DST_IP, 0,
						&lag_l2, 10) == HSL_OK,
		      "create agg3 with switchport_vlan=10 (L2)");
		g_l2 = hsl_lag_group_lookup(lag_l2);
		CHECK(g_l2 && g_l2->switchport_vlan == 10,
		      "agg3 switchport_vlan=10 stored (got %u)",
		      g_l2 ? g_l2->switchport_vlan : 0);
		if (g_l2)
			g_l2->gport = L2_GPORT;
		n_calls = 0;
		CHECK(hsl_lag_group_set_ifindex("agg3", L2_IFINDEX) == HSL_OK,
		      "set agg3 ifindex");
		pp = hsl_packet_port_lookup(L2_IFINDEX);
		CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L2,
		      "agg3 直接注册为 L2 角色 (role=%u)",
		      pp ? pp->role : 0);
		/* L2 直接注册：ARP=FWD 时若此前未配置规则则不会下发 reason_del
		 * （pkt_port_set_reason 幂等）；关键是不能出现中间 L3 的
		 * ARP=EXCEPTION 规则下发。 */
		CHECK(!has_call(2, L2_GPORT, HSL_PKT_REASON_ARP,
				HSL_PKT_ACTION_EXCEPTION, NULL),
		      "L2 聚合口注册过程无中间 L3 的 ARP=EXCEPTION 规则下发");
		{
			uint8_t act = 0xff;

			CHECK(hsl_packet_port_reason_get(L2_IFINDEX,
							 HSL_PKT_REASON_ARP,
							 &act) ==
				      HSL_ERR_NOENT,
			      "L2 聚合口 ARP reason 未显式配置（继承 FWD）");
		}

		/* rekey（合成 ifindex -> 内核 bond ifindex）后保持 L2 属性。 */
		n_calls = 0;
		CHECK(hsl_lag_group_set_ifindex("agg3", 0x80010003u) == HSL_OK,
		      "agg3 rekey synthetic");
		pp = hsl_packet_port_lookup(0x80010003u);
		CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L2,
		      "agg3 rekey 后仍为 L2 角色 (role=%u)",
		      pp ? pp->role : 0);
		CHECK(hsl_if_lookup_ifindex(L2_IFINDEX) == NULL,
		      "agg3 旧 ifindex 注销");
		CHECK(hsl_lag_group_set_ifindex("agg3", L2_IFINDEX) == HSL_OK,
		      "agg3 rekey back");

		/* 该 VLAN 已有 SVI：hsl_vlan_port_apply 下发 access vlan 后
		 * 聚合口角色为 SVI_MEMBER（ARP=EXCEPTION）。 */
		CHECK(hsl_if_svi_create(10, 100, "vlan10", &svi_gp, &svi_l3if) ==
			      HSL_OK,
		      "create SVI vlan10");
		n_calls = 0;
		CHECK(hsl_vlan_port_apply(L2_IFINDEX, true, false, 10, 0,
					  NULL) == HSL_OK,
		      "hsl_vlan_port_apply(agg3, access vlan 10)");
		pp = hsl_packet_port_lookup(L2_IFINDEX);
		CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_SVI_MEMBER,
		      "有 SVI 的 access VLAN：agg3 role=SVI_MEMBER (got %u)",
		      pp ? pp->role : 0);
		CHECK(has_call(2, L2_GPORT, HSL_PKT_REASON_ARP,
			       HSL_PKT_ACTION_EXCEPTION, &idx),
		      "SVI_MEMBER：ARP reason 5 = EXCEPTION 已下发");

		/* trunk 多 VLAN 中任一 VLAN 有 SVI -> SVI_MEMBER。 */
		{
			uint8_t allow[HSL_VLAN_ALLOW_BYTES] = { 0 };

			allow[20 / 8] |= (uint8_t)(1u << (20 % 8));
			n_calls = 0;
			CHECK(hsl_vlan_port_apply(L2_IFINDEX, true, true, 1,
						  0, allow) == HSL_OK,
			      "hsl_vlan_port_apply(agg3, trunk allow 20, native 0)");
			pp = hsl_packet_port_lookup(L2_IFINDEX);
			CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L2,
			      "trunk 无 SVI VLAN：agg3 role=L2 (got %u)",
			      pp ? pp->role : 0);
			CHECK(hsl_if_svi_create(20, 102, "vlan20", &svi_gp,
						&svi_l3if) == HSL_OK,
			      "create SVI vlan20");
			n_calls = 0;
			CHECK(hsl_vlan_port_apply(L2_IFINDEX, true, true, 1,
						  0, allow) == HSL_OK,
			      "hsl_vlan_port_apply(agg3, trunk allow 20 with SVI)");
			pp = hsl_packet_port_lookup(L2_IFINDEX);
			CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_SVI_MEMBER,
			      "trunk 成员 VLAN 有 SVI：agg3 role=SVI_MEMBER (got %u)",
			      pp ? pp->role : 0);
		}

		/* 首个成员为 L3（switchport_vlan=0）：直接按 L3 属性建组。 */
		CHECK(hsl_lag_group_create_attr("agg4", HSL_LAG_MODE_STATIC,
						HSL_LAG_HASH_SRC_DST_IP, 0,
						&lag_l3, 0) == HSL_OK,
		      "create agg4 with switchport_vlan=0 (L3)");
		g_l3 = hsl_lag_group_lookup(lag_l3);
		CHECK(g_l3 && g_l3->switchport_vlan == 0,
		      "agg4 switchport_vlan=0 stored");
		if (g_l3)
			g_l3->gport = L3_GPORT;
		n_calls = 0;
		CHECK(hsl_lag_group_set_ifindex("agg4", L3_IFINDEX) == HSL_OK,
		      "set agg4 ifindex");
		pp = hsl_packet_port_lookup(L3_IFINDEX);
		CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L3,
		      "agg4 直接注册为 L3 角色 (role=%u)",
		      pp ? pp->role : 0);
		CHECK(has_call(2, L3_GPORT, HSL_PKT_REASON_ARP,
			       HSL_PKT_ACTION_EXCEPTION, &idx),
		      "L3 聚合口：ARP reason 5 = EXCEPTION 已下发");

		/* 非法 switchport_vlan 被拒绝。 */
		{
			uint32_t bad_id = 0;

			CHECK(hsl_lag_group_create_attr("agg5",
							HSL_LAG_MODE_STATIC,
							HSL_LAG_HASH_SRC_DST_IP,
							0, &bad_id,
							5000) ==
				      HSL_ERR_INVAL,
			      "switchport_vlan=5000 非法被拒绝");
			CHECK(hsl_lag_group_create_attr("agg5",
							HSL_LAG_MODE_STATIC,
							HSL_LAG_HASH_SRC_DST_IP,
							0, &bad_id,
							0) == HSL_OK,
			      "switchport_vlan=0 合法");
			if (bad_id)
				(void)hsl_lag_group_delete(bad_id);
		}

		(void)hsl_if_svi_delete(10);
		(void)hsl_if_svi_delete(20);
		CHECK(hsl_lag_group_delete(lag_l2) == HSL_OK, "agg3 delete");
		CHECK(hsl_lag_group_delete(lag_l3) == HSL_OK, "agg4 delete");
	}

	printf("\n[A5] AGG 上 VLAN 配置角色切换（hsl_vlan_port_apply）\n");
	n_calls = 0;
	CHECK(hsl_vlan_port_apply(AGG_IFINDEX, true, false, 10, 0, NULL) ==
		      HSL_OK,
	      "hsl_vlan_port_apply(agg, switchport access vlan 10)");
	pp = hsl_packet_port_lookup(AGG_IFINDEX);
	CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L2,
	      "agg packet 端口 role=L2 (got %u)", pp ? pp->role : 0);
	CHECK(has_call(3, AGG_GPORT, HSL_PKT_REASON_ARP, 0, &idx),
	      "L2 角色：ARP reason 5 规则删除(FWD) 已下发");
	n_calls = 0;
	CHECK(hsl_vlan_port_apply(AGG_IFINDEX, false, false, 0, 0, NULL) ==
		      HSL_OK,
	      "hsl_vlan_port_apply(agg, no switchport)");
	pp = hsl_packet_port_lookup(AGG_IFINDEX);
	CHECK(pp && pp->role == HSL_PACKET_PORT_ROLE_L3,
	      "agg packet 端口 role=L3 (got %u)", pp ? pp->role : 0);
	CHECK(has_call(2, AGG_GPORT, HSL_PKT_REASON_ARP,
		       HSL_PKT_ACTION_EXCEPTION, &idx),
	      "L3 角色：ARP reason 5 = EXCEPTION 重新下发");

	printf("\n[A6] agg 删除后清理\n");
	CHECK(hsl_lag_group_delete(lag_id) == HSL_OK, "agg1 delete");
	CHECK(hsl_if_lookup_ifindex(AGG_IFINDEX) == NULL,
	      "hsl_if 条目已删除");
	CHECK(hsl_if_ifindex_by_gport(AGG_GPORT, &ifindex) == HSL_ERR_NOENT,
	      "gport 反查已失效");
	CHECK(hsl_packet_port_lookup(AGG_IFINDEX) == NULL,
	      "packet 端口已删除");

	hsl_if_fini();
	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
