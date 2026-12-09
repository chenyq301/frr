/*
 * test_vlan_mock.c - VLAN 状态机单元测试（mock 后端，无需 VPP）。
 *
 * 覆盖：
 *   - access/native 使用父接口、不创建 untagged 子接口；
 *   - trunk tagged 子接口创建、MTU 继承父接口（P2-3）；
 *   - native VLAN 与 allowed 冲突、非法 VLAN 拒绝（P2-2）；
 *   - set_mtu 失败时回滚子接口（P2-3）；
 *   - port_clear / vlan_delete 删除子接口并清零影子（P0-3 回归）；
 *   - access -> trunk native 0 时移出父接口。
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

static int failures;

#define CHECK(cond, msg)                                                       \
	do {                                                                    \
		if (cond) {                                                      \
			printf("PASS: %s\n", msg);                               \
		} else {                                                         \
			printf("FAIL: %s\n", msg);                               \
			failures++;                                              \
		}                                                                \
	} while (0)

/* IF_STATUS_API_FLAG_ADMIN_UP 的 UAPI 值；这里只需要模拟“up”。 */
#define MOCK_FLAG_UP 1u

/* 释放所有端口的影子数组。 */
static void free_ports(void)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		free(vpp_sdk.ports[i].tagged_subif);
		free(vpp_sdk.ports[i].tagged_bd);
	}
	memset(&vpp_sdk, 0, sizeof(vpp_sdk));
}

/* 添加一个模拟父接口。 */
static struct vpp_port *add_port(const char *name, const char *vpp_name,
				 uint32_t sw_if_index, uint32_t mtu,
				 uint32_t flags)
{
	struct vpp_port *p = &vpp_sdk.ports[vpp_sdk.nports++];

	memset(p, 0, sizeof(*p));
	snprintf(p->name, sizeof(p->name), "%s", name);
	snprintf(p->vpp_name, sizeof(p->vpp_name), "%s", vpp_name);
	p->sw_if_index = sw_if_index;
	p->parent_mtu = mtu;
	p->parent_flags = flags;
	p->tagged_subif = calloc(VPP_SDK_VLAN_MAX + 1,
				 sizeof(*p->tagged_subif));
	p->tagged_bd = calloc(VPP_SDK_VLAN_MAX + 1, sizeof(*p->tagged_bd));
	return p;
}

/* 重置测试环境。 */
static struct vpp_port *setup(void)
{
	free_ports();
	memset(&vpp_sdk_desired, 0, sizeof(vpp_sdk_desired));
	mock_reset();
	mock.ready = true;
	return add_port("to-h1", "host-to-h1", 1, 9000, MOCK_FLAG_UP);
}

/* 设置 allow 位图中的一个 VLAN。 */
static void allow_bit(uint8_t *map, uint16_t vid)
{
	map[vid / 8] |= (uint8_t)(1u << (vid % 8));
}

static void test_access(void)
{
	struct vpp_port *p = setup();
	const struct mock_call *c;
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	int rv;

	rv = vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL);
	CHECK(rv == 0, "access apply succeeds");
	CHECK(mock_count("create_subif") == 0,
	      "access does not create untagged subif");
	CHECK(mock_count("bd_add") == 1, "access ensures bridge domain");
	CHECK(p->untagged_bd == 10, "access shadow bd=10");
	c = mock_get("l2_add", 0);
	CHECK(c && c->a == 1 && c->b == 10,
	      "access membership on parent interface");

	/* 非法 access VLAN：0 与 4095 都应在下发前被拒绝。 */
	mock_reset();
	CHECK(vpp_sdk_port_apply("to-h1", true, false, 0, 0, NULL) == -EINVAL,
	      "access vlan 0 rejected");
	CHECK(mock.ncalls == 0, "no VPP call for invalid access vlan");

	mock_reset();
	CHECK(vpp_sdk_port_apply("to-h1", true, false, 4095, 0, NULL) ==
		      -EINVAL,
	      "access vlan 4095 rejected");

	/* trunk native 与 allowed 冲突。 */
	memset(map, 0, sizeof(map));
	allow_bit(map, 20);
	mock_reset();
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 20, map) == -EINVAL,
	      "native vlan in allowed list rejected");
	CHECK(mock.ncalls == 0, "no VPP call for native/allowed conflict");
}

static void test_trunk_tagged(void)
{
	struct vpp_port *p = setup();
	const struct mock_call *c;
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	int rv;

	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	allow_bit(map, 20);

	rv = vpp_sdk_port_apply("to-h1", true, true, 1, 0, map);
	CHECK(rv == 0, "trunk tagged apply succeeds");
	CHECK(mock_count("create_subif") == 2, "creates two tagged subifs");
	CHECK(p->tagged_subif[10] && p->tagged_subif[20],
	      "tagged shadow indexes recorded");

	c = mock_get("create_subif", 0);
	CHECK(c && c->a == 10 && c->b == 1 && c->c == 0x12,
	      "first subif: sub_id=10 parent=1 flags=ONE_TAG|EXACT");
	c = mock_get("create_subif", 1);
	CHECK(c && c->a == 20, "second subif: sub_id=20");

	CHECK(mock_count("set_mtu") == 2, "sets MTU on both subifs");
	c = mock_get("set_mtu", 0);
	CHECK(c && c->b == 9000, "subif MTU inherits parent 9000");
	CHECK(mock_count("set_up") == 2, "brings both subifs up");

	CHECK(p->tagged_bd[10] == 10 && p->tagged_bd[20] == 20,
	      "tagged membership recorded");
	CHECK(mock_count("l2_add") == 2,
	      "tagged membership applied on subifs only");

	/* 重复 apply 应幂等：不再 create/mtu/up。 */
	mock_reset();
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 0, map) == 0,
	      "repeat trunk apply succeeds");
	CHECK(mock_count("create_subif") == 0 && mock_count("set_mtu") == 0,
	      "repeat apply is idempotent");
}

static void test_mtu_failure_rolls_back(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];

	memset(map, 0, sizeof(map));
	allow_bit(map, 30);
	mock.mtu_fail = -EIO;

	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 0, map) == -EIO,
	      "set_mtu failure propagates");
	CHECK(mock_count("delete_subif") == 1,
	      "failed subif is deleted (no leak)");
	CHECK(p->tagged_subif[30] == 0, "failed subif shadow cleared");
}

static void test_native_and_clear(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	const struct mock_call *c;

	memset(map, 0, sizeof(map));
	allow_bit(map, 20);
	allow_bit(map, 30);

	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 10, map) == 0,
	      "trunk native 10 + tagged 20/30 succeeds");
	CHECK(mock_count("create_subif") == 2,
	      "native does not create untagged subif");
	CHECK(p->untagged_bd == 10, "native shadow bd=10");
	c = mock_get("l2_add", 0);
	CHECK(c && c->a == 1 && c->b == 10,
	      "native membership on parent");
	CHECK(mock_count("l2_add") == 3,
	      "membership: parent + two tagged subifs");

	/* native 改为 0：父接口移出 BD，tagged 保持不变。 */
	mock_reset();
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 0, map) == 0,
	      "trunk native 0 succeeds");
	c = mock_get("l2_del", 0);
	CHECK(c && c->a == 1 && c->b == 10,
	      "parent removed from native bd");
	CHECK(p->untagged_bd == 0, "native shadow cleared");
	CHECK(p->tagged_subif[20] && p->tagged_subif[30],
	      "tagged subifs kept");

	/* port_clear 删除所有 tagged 子接口。 */
	mock_reset();
	CHECK(vpp_sdk_port_clear("to-h1") == 0, "port clear succeeds");
	CHECK(mock_count("delete_subif") == 2,
	      "port clear deletes tagged subifs");
	CHECK(!p->tagged_subif[20] && !p->tagged_subif[30],
	      "port clear clears tagged shadows");
}

static void test_parent_down_policy(void)
{
	struct vpp_port *p = setup();

	/* 父口已知 down（有 flags 但没有 ADMIN_UP）。 */
	p->parent_flags = 0x2;
	mock.parent_down_strict = true;

	CHECK(vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL) ==
		      -ENETDOWN,
	      "strict parent-down policy rejects apply");
	CHECK(mock_count("l2_add") == 0, "strict mode sends no membership");

	mock.parent_down_strict = false;
	CHECK(vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL) == 0,
	      "default parent-down policy allows pre-provisioning");
}

static void test_membership_rollback(void)
{
	struct vpp_port *p = setup();
	int rv;

	/* 先建立 access 10，作为迁移前的旧成员关系。 */
	CHECK(vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL) == 0,
	      "rollback setup: access 10");
	CHECK(p->untagged_bd == 10, "rollback setup: parent in bd 10");

	/* 第 1 次 set_l2_bridge 摘旧 BD 成功，第 2 次加入新 BD 失败。 */
	mock_reset();
	mock.l2_fail = -EIO;
	mock.l2_fail_at = 2;

	rv = vpp_sdk_port_apply("to-h1", true, false, 20, 0, NULL);
	CHECK(rv == -EIO, "migration failure propagated");
	CHECK(p->untagged_bd == 10, "migration rolled back to bd 10");
	CHECK(mock_count("l2_del") == 1, "old bd removed once");
	CHECK(mock_count("l2_add") == 2, "new join failed, old restored");
	CHECK(mock_get("l2_add", 1) && mock_get("l2_add", 1)->b == 10,
	      "rollback re-added old bd");
}

static void test_membership_del_error(void)
{
	struct vpp_port *p = setup();
	int rv;

	CHECK(vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL) == 0,
	      "delete-error setup: access 10");

	mock_reset();
	mock.l2_fail = -EIO;
	mock.l2_fail_at = 1;

	rv = vpp_sdk_vlan_delete(10);
	CHECK(rv == -EIO, "membership delete error propagated");
	CHECK(p->untagged_bd == 10, "shadow kept when leave bd fails");
}

static void test_reconcile(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	int rv;

	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	allow_bit(map, 20);

	CHECK(vpp_sdk_vlan_create(10) == 0, "reconcile: create vlan 10");
	CHECK(vpp_sdk_vlan_create(20) == 0, "reconcile: create vlan 20");
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 0, map) == 0,
	      "reconcile: apply trunk 10/20");
	CHECK(p->tagged_subif[10] && p->tagged_subif[20],
	      "reconcile: subifs created");

	/* 模拟 VPP 重启：影子索引全部失效。 */
	vpp_sdk.ports[0].untagged_bd = 0;
	memset(vpp_sdk.ports[0].tagged_subif, 0,
	       (VPP_SDK_VLAN_MAX + 1) * sizeof(uint32_t));
	memset(vpp_sdk.ports[0].tagged_bd, 0,
	       (VPP_SDK_VLAN_MAX + 1) * sizeof(uint16_t));
	mock_reset();

	rv = vpp_sdk_reconcile();
	CHECK(rv == 0, "reconcile succeeds");
	CHECK(vpp_sdk.ports[0].tagged_subif[10] != 0,
	      "reconcile recreates subif 10");
	CHECK(vpp_sdk.ports[0].tagged_subif[20] != 0,
	      "reconcile recreates subif 20");
	CHECK(mock_count("create_subif") == 2,
	      "reconcile creates two subifs");
	CHECK(mock_count("bd_add") >= 2, "reconcile ensures bds");
}

static void test_vlan_delete(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	const struct mock_call *c;

	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	allow_bit(map, 20);

	CHECK(vpp_sdk_port_apply("to-h1", true, false, 10, 0, NULL) == 0,
	      "access 10 before vlan delete");
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 0, map) == 0,
	      "trunk 10/20 before vlan delete");

	/* 此时 tagged 10/20 在 BD 中，vlan_delete(10) 应清理 10。 */
	mock_reset();
	CHECK(vpp_sdk_vlan_delete(10) == 0, "vlan 10 delete succeeds");
	CHECK(p->tagged_subif[10] == 0, "tagged subif 10 deleted");
	CHECK(p->tagged_bd[10] == 0, "tagged bd 10 cleared");

	c = mock_get("l2_del", 0);
	CHECK(c && c->b == 10, "tagged subif removed from bd 10");
	CHECK(mock_count("bd_del") == 1, "bridge domain delete called");
	c = mock_get("bd_del", 0);
	CHECK(c && c->a == 10, "delete bd id=10");
}

/*
 * native VLAN 的进出双向验证（用户要求）：
 *
 *   入向（ingress）：
 *     - 无标签帧应被归类到 PVID 接口（父接口），进入 native 的 BD；
 *     - 带标签的 allowed VID 走 tagged 子接口，不受 PVID 影响。
 *   出向（egress）：
 *     - 出向到 native BD 时去掉标签（由 VPP ethernet_build_rewrite
 *       的 PVID 分支实现；SDK 侧体现为设置了 pvid_vid）。
 *
 * 本用例在 SDK 层验证"两端配置都被下发且参数正确"，VPP 数据面
 * 的抓包验证见测试说明中的集成用例 T-PVID-*。
 */
static void test_native_pvid_ingress_egress(void)
{
	struct vpp_port *p = setup();
	const struct mock_call *c;
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	int rv;

	/* trunk：native vlan 100，allowed 10/20 */
	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	allow_bit(map, 20);

	rv = vpp_sdk_port_apply("to-h1", true, true, 1, 100, map);
	CHECK(rv == 0, "trunk native apply succeeds");

	/* 入向：PVID 指向父接口，vid=native */
	CHECK(mock_count("pvid_set") == 1, "native sets PVID once");
	c = mock_get("pvid_set", 0);
	CHECK(c && c->a == 1 && c->b == 1 && c->c == 100,
	      "PVID ingress: parent ifindex, pvid_sw_if=parent, vid=100");
	CHECK(p->pvid_vid == 100, "port shadow records native pvid=100");

	/* native 的父接口成员关系仍在（无标签帧进入 native BD） */
	CHECK(p->untagged_bd == 100, "native member on parent bd=100");

	/* 带标签 allowed 仍走子接口 */
	CHECK(mock_count("create_subif") == 2,
	      "allowed vids still get tagged subifs");

	/* 出向：shadow 的 pvid_vid 即"该端口 native 出向去标签"的依据 */
	CHECK(p->pvid_vid == 100, "PVID available for egress untag check");

	/* 改 native 为 200：应重新下发 PVID，而不是叠加 */
	mock_reset();
	allow_bit(map, 30);
	rv = vpp_sdk_port_apply("to-h1", true, true, 1, 200, map);
	CHECK(rv == 0, "native change apply succeeds");
	c = mock_get("pvid_set", 0);
	CHECK(c && c->c == 200, "PVID updated to new native 200");
	CHECK(p->pvid_vid == 200, "shadow pvid updated");

	/* 去掉 native：应清除 PVID */
	mock_reset();
	rv = vpp_sdk_port_apply("to-h1", true, true, 1, 0, map);
	CHECK(rv == 0, "native removed apply succeeds");
	CHECK(mock_count("pvid_clear") == 1, "removing native clears PVID");
	CHECK(p->pvid_vid == 0, "shadow pvid cleared");
}

/* PVID 下发失败时应让本次 apply 失败（数据面不能半配置）。 */
static void test_pvid_failure_rolls_back(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];
	int rv;

	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	mock.pvid_fail = -EIO;
	rv = vpp_sdk_port_apply("to-h1", true, true, 1, 100, map);
	CHECK(rv != 0, "PVID failure makes apply fail");
	CHECK(p->pvid_vid == 0, "PVID not recorded on failure");
}

/* port_clear 必须清除 PVID，避免端口残留 native 归类。 */
static void test_pvid_cleanup_on_clear(void)
{
	struct vpp_port *p = setup();
	uint8_t map[VPP_SDK_ALLOW_MAP_BYTES];

	memset(map, 0, sizeof(map));
	allow_bit(map, 10);
	CHECK(vpp_sdk_port_apply("to-h1", true, true, 1, 100, map) == 0,
	      "native apply before clear");
	CHECK(p->pvid_vid == 100, "pvid set before clear");

	mock_reset();
	CHECK(vpp_sdk_port_clear("to-h1") == 0, "port_clear succeeds");
	CHECK(mock_count("pvid_clear") == 1, "port_clear clears PVID");
	CHECK(p->pvid_vid == 0, "shadow pvid cleared after port_clear");
}

int main(void)
{
	test_access();
	test_trunk_tagged();
	test_mtu_failure_rolls_back();
	test_parent_down_policy();
	test_membership_rollback();
	test_membership_del_error();
	test_reconcile();
	test_native_and_clear();
	test_vlan_delete();
	test_native_pvid_ingress_egress();
	test_pvid_failure_rolls_back();
	test_pvid_cleanup_on_clear();

	free_ports();
	if (failures) {
		printf("RESULT: FAIL (%d)\n", failures);
		return 1;
	}
	printf("RESULT: PASS\n");
	return 0;
}
