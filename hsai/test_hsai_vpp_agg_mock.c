// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * test_hsai_vpp_agg_mock.c - HSAI VPP 聚合后端（hsai_vpp_agg.c）的 mock 单测。
 *
 * 验证重点：
 *   A1 create 后 get 返回 sw_if_index（gport）；
 *   A2 destroy 时**先**清除该聚合口在 l2-punt 的 per-port 规则
 *      （reason 0..5 delete + class 0..6 FWD），**最后**才调
 *      vpp_sdk_bond_delete()；
 *   A3 全部清理调用的 sw_if_index 与 bond 一致；
 *   A4 destroy 幂等（再次调用不再调 SDK），未知 tid 不调任何 SDK。
 *
 * 做法：直接编译真实的 hsai/hsai_vpp_agg.c（-DHSL_USE_VPP_SDK），由本文件
 * 提供 vpp_sdk_bond_* / vpp_sdk_packet_port_* / hsai_vpp_ready 等桩函数
 * （不需要真实 libvppsdk / VPP 运行时）。
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "vpp_sdk.h"
#include "hsai/hsai.h"
#include "hsai/hsai_vpp_agg.h"

static int pass, fail;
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

/* ------------------------------------------------------------ mock/SDK */

static int op_seq;
static struct {
	int seq;
	int op; /* 1=reason_del 2=class_set 3=bond_delete */
	uint32_t sw;
	uint16_t reason;
	uint8_t cls;
	uint8_t action;
} calls[128];
static int n_calls;

static void rec(int op, uint32_t sw, uint16_t reason, uint8_t cls,
		uint8_t action)
{
	if (n_calls < 128) {
		calls[n_calls].seq = ++op_seq;
		calls[n_calls].op = op;
		calls[n_calls].sw = sw;
		calls[n_calls].reason = reason;
		calls[n_calls].cls = cls;
		calls[n_calls].action = action;
		n_calls++;
	} else {
		op_seq++;
	}
}

int hsai_vpp_ready(void) { return 0; }

bool vpp_sdk_bond_supported(void) { return true; }
int vpp_sdk_bond_create(const char *name, uint8_t mode, uint8_t lb,
			uint32_t id, const uint8_t *mac, bool numa_only,
			uint32_t *sw_if_index)
{
	(void)name; (void)mode; (void)lb; (void)mac; (void)numa_only;
	*sw_if_index = 100u + id;
	return 0;
}
int vpp_sdk_bond_delete(uint32_t sw_if_index)
{
	rec(3, sw_if_index, 0, 0, 0);
	if (sw_if_index == 0)
		return -1;
	return 0;
}
int vpp_sdk_bond_get(uint32_t sw_if_index, struct vpp_sdk_bond_info *info)
{
	(void)sw_if_index;
	if (info)
		memset(info, 0, sizeof(*info));
	return 0;
}
bool vpp_sdk_bond_lacp_supported(void) { return false; }
int vpp_sdk_bond_member_add(uint32_t bond_sw_if_index,
			    uint32_t member_sw_if_index, bool passive,
			    bool long_timeout)
{
	(void)bond_sw_if_index; (void)member_sw_if_index; (void)passive;
	(void)long_timeout;
	return 0;
}
int vpp_sdk_bond_member_del(uint32_t member_sw_if_index)
{
	(void)member_sw_if_index;
	return 0;
}
int vpp_sdk_bond_member_remove(uint32_t bond_sw_if_index, uint32_t member_sw_if_index)
{
	(void)bond_sw_if_index; (void)member_sw_if_index;
	return 0;
}
int vpp_sdk_bond_member_dump(uint32_t bond_sw_if_index,
			     vpp_sdk_bond_member_cb_t cb, void *arg)
{
	(void)bond_sw_if_index; (void)cb; (void)arg;
	return 0;
}
int vpp_sdk_bond_set_weight(uint32_t member_sw_if_index, uint32_t weight)
{
	(void)member_sw_if_index; (void)weight;
	return 0;
}
int vpp_sdk_bond_set_mtu(uint32_t bond_sw_if_index, uint32_t mtu)
{
	(void)bond_sw_if_index; (void)mtu;
	return 0;
}
int vpp_sdk_bond_set_mac(uint32_t bond_sw_if_index, const uint8_t mac[6])
{
	(void)bond_sw_if_index; (void)mac;
	return 0;
}
int vpp_sdk_bond_replace_members(uint32_t bond_sw_if_index,
				 const uint32_t *members, uint32_t count)
{
	(void)bond_sw_if_index; (void)members; (void)count;
	return 0;
}
int vpp_sdk_subif_set_admin(uint32_t sw_if_index, bool up)
{
	(void)sw_if_index; (void)up;
	return 0;
}

int vpp_sdk_packet_port_reason_del(uint32_t sw_if_index, uint16_t reason)
{
	rec(1, sw_if_index, reason, 0, 0);
	return 0;
}
int vpp_sdk_packet_port_action_set(uint32_t sw_if_index,
				   enum vpp_sdk_pkt_class cls,
				   enum vpp_sdk_pkt_action action)
{
	rec(2, sw_if_index, 0, (uint8_t)cls, (uint8_t)action);
	return 0;
}

/* hsai_vpp_agg.c 引用的其它 hsai 符号桩。 */
#include <stdarg.h>
void hsl_hsai_log(unsigned int flag, const char *fmt, ...)
{
	(void)flag; (void)fmt;
}
void hsai_vpp_agg_reset(void) {}
int hsai_vpp_if_get(uint32_t gport, void *out)
{
	(void)gport;
	(void)out;
	return -1;
}
int hsai_vpp_if_set_mac(uint32_t gport, const uint8_t *mac) { (void)gport; (void)mac; return 0; }
int hsai_vpp_if_set_mtu(uint32_t gport, uint32_t mtu) { (void)gport; (void)mtu; return 0; }
int hsai_vpp_if_set_admin(uint32_t gport, bool up) { (void)gport; (void)up; return 0; }
int hsai_vpp_if_set_eth_mtu(uint32_t gport, uint32_t mtu) { (void)gport; (void)mtu; return 0; }

int main(void)
{
	uint32_t gport = 0;
	int i, first_clear = -1, bond_del = -1, n_reason = 0, n_class = 0;
	int ok_order = 1;

	printf("[A0] module init / create\n");
	CHECK(hsai_vpp_agg_module_init() == 0, "module init ok");
	CHECK(hsai_vpp_agg_group_create_ex(1, HSAI_AGG_MODE_STATIC,
					   HSAI_AGG_LB_SRC_DST_IP, NULL,
					   &gport) == 0,
	      "create tid=1 ok");
	CHECK(gport == 101, "gport(=sw_if_index)=101 (got %u)", gport);

	printf("\n[A1] destroy: 先删 l2-punt per-port 规则，再删 bond\n");
	n_calls = 0;
	op_seq = 0;
	CHECK(hsai_vpp_agg_group_destroy(1) == 0, "destroy tid=1 ok");
	for (i = 0; i < n_calls; i++) {
		if (calls[i].op == 1 && calls[i].sw == 101)
			n_reason++;
		if (calls[i].op == 2 && calls[i].sw == 101 &&
		    calls[i].action == VPP_SDK_PKT_FWD)
			n_class++;
		if (calls[i].op == 3 && calls[i].sw == 101)
			bond_del = calls[i].seq;
		if (calls[i].op != 3 && first_clear < 0)
			first_clear = calls[i].seq;
	}
	CHECK(n_reason == 6, "reason 0..5 共 6 次 reason_del (got %d)",
	      n_reason);
	CHECK(n_class == 7, "class 0..6 共 7 次 action_set(FWD) (got %d)",
	      n_class);
	CHECK(bond_del > 0, "bond_delete 被调用 (seq=%d)", bond_del);
	CHECK(first_clear > 0 && first_clear < bond_del,
	      "所有清理调用都在 bond_delete 之前 (first=%d bond_del=%d)",
	      first_clear, bond_del);
	for (i = 0; i < n_calls; i++)
		if (calls[i].op != 3 && calls[i].seq > bond_del)
			ok_order = 0;
	CHECK(ok_order, "bond_delete 之后没有 l2-punt 清理调用");

	printf("\n[A2] 幂等 / 未知 tid\n");
	n_calls = 0;
	CHECK(hsai_vpp_agg_group_destroy(1) == 0, "重复 destroy tid=1 幂等");
	CHECK(n_calls == 0, "重复 destroy 不再调 SDK (got %d)", n_calls);
	CHECK(hsai_vpp_agg_group_destroy(9) == 0, "未知 tid=9 返回 0 幂等");
	CHECK(n_calls == 0, "未知 tid 不调 SDK (got %d)", n_calls);

	printf("\n[Summary] PASS=%d FAIL=%d\n", pass, fail);
	return fail ? 1 : 0;
}
