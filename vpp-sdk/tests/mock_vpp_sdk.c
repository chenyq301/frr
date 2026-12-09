/*
 * mock_vpp_sdk.c - VLAN 状态机单元测试的 mock 后端。
 *
 * 说明：
 *   - 本文件实现 vpp_sdk_vlan.c 依赖的 vpp_sdk_* 接口，不调用 vapi；
 *   - 记录调用顺序，并允许注入 create_subif/set_mtu/set_up 等失败；
 *   - 仅供 `make test` 使用，不进入 libvppsdk.so。
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "vpp_sdk_internal.h"
#include "mock_vpp_sdk.h"

/* vlan.c 直接访问的全局单例与期望状态。 */
struct vpp_sdk vpp_sdk;
struct vpp_sdk_desired vpp_sdk_desired;

/* 测试不涉及真实加锁。 */
void vpp_sdk_lock(void) {}
void vpp_sdk_unlock(void) {}

bool vpp_sdk_env_truthy(const char *name)
{
	if (!strcmp(name, "VPP_SDK_PARENT_DOWN_STRICT"))
		return mock.parent_down_strict;
	return false;
}

/* 期望状态辅助：与 vpp_sdk.c 的实现保持同一语义（简化版）。 */
struct vpp_sdk_port_cfg *vpp_sdk_desired_find(const char *name)
{
	for (int i = 0; i < vpp_sdk_desired.nports; i++)
		if (vpp_sdk_desired.ports[i].used &&
		    !strcmp(vpp_sdk_desired.ports[i].name, name))
			return &vpp_sdk_desired.ports[i];
	return NULL;
}

struct vpp_sdk_port_cfg *vpp_sdk_desired_alloc(const char *name)
{
	struct vpp_sdk_port_cfg *cfg = vpp_sdk_desired_find(name);

	if (cfg)
		return cfg;
	for (int i = 0; i < vpp_sdk_desired.nports; i++) {
		if (!vpp_sdk_desired.ports[i].used) {
			cfg = &vpp_sdk_desired.ports[i];
			memset(cfg, 0, sizeof(*cfg));
			cfg->used = true;
			snprintf(cfg->name, sizeof(cfg->name), "%s", name);
			return cfg;
		}
	}
	if (vpp_sdk_desired.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	cfg = &vpp_sdk_desired.ports[vpp_sdk_desired.nports++];
	memset(cfg, 0, sizeof(*cfg));
	cfg->used = true;
	snprintf(cfg->name, sizeof(cfg->name), "%s", name);
	return cfg;
}

bool vpp_sdk_desired_has_state(void)
{
	return false;
}

/* reconcile 未在 mock 测试中调用，但链接需要该符号。 */
int vpp_sdk_reload_ports(void)
{
	return 0;
}

/* mock 全局状态。 */
struct mock_state mock;

/* 记录一次调用；超过上限则忽略。 */
static void record(const char *op, int a, int b, int c)
{
	if (mock.ncalls >= MOCK_MAX_CALLS)
		return;
	mock.calls[mock.ncalls].op = op;
	mock.calls[mock.ncalls].a = a;
	mock.calls[mock.ncalls].b = b;
	mock.calls[mock.ncalls].c = c;
	mock.ncalls++;
}

/* 统计某操作被调用的次数。 */
int mock_count(const char *op)
{
	int n = 0;

	for (int i = 0; i < mock.ncalls; i++)
		if (!strcmp(mock.calls[i].op, op))
			n++;
	return n;
}

/* 取第 n 次某操作的记录；找不到返回 NULL。 */
const struct mock_call *mock_get(const char *op, int n)
{
	for (int i = 0; i < mock.ncalls; i++) {
		if (!strcmp(mock.calls[i].op, op)) {
			if (n-- == 0)
				return &mock.calls[i];
		}
	}
	return NULL;
}

/* 清空调用记录与失败注入（保留 vpp_sdk 影子状态由测试管理）。 */
void mock_reset(void)
{
	mock.ncalls = 0;
	mock.create_fail = 0;
	mock.mtu_fail = 0;
	mock.up_fail = 0;
	mock.l2_fail = 0;
	mock.l2_fail_at = 0;
	mock.l2_calls = 0;
	mock.lookup_fail = 0;
	mock.pvid_fail = 0;
	mock.parent_down_strict = false;
	mock.next_index = 100;
	mock.last_error[0] = '\0';
	/* 测试默认模拟支持 PVID 的 VPP；需要验证降级时单独置 false。 */
	vpp_sdk.has_pvid = true;
}

/* ---- 被 vlan.c 调用的后端接口 ---- */

bool vpp_sdk_is_ready(void)
{
	return mock.ready;
}

struct vpp_port *vpp_sdk_find_port(const char *ifname)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

int vpp_sdk_bd_add_del(uint16_t vid, bool add)
{
	record(add ? "bd_add" : "bd_del", vid, 0, 0);
	return 0;
}

int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index)
{
	record("create_subif", (int)sub_id, (int)parent_sw_if_index,
	       (int)flags);
	if (mock.create_fail)
		return mock.create_fail;
	if (subif_sw_if_index)
		*subif_sw_if_index = mock.next_index++;
	return 0;
}

int vpp_sdk_delete_subif(uint32_t sw_if_index)
{
	record("delete_subif", (int)sw_if_index, 0, 0);
	return 0;
}

int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index)
{
	record("lookup_subif", (int)sub_id, (int)parent_sw_if_index, 0);
	if (mock.lookup_fail)
		return -ENOENT;
	return -ENOENT;
}

int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable)
{
	record(enable ? "l2_add" : "l2_del", (int)sw_if_index, bd_id, 0);
	mock.l2_calls++;
	if (mock.l2_fail &&
	    (mock.l2_fail_at == 0 || mock.l2_calls == mock.l2_fail_at))
		return mock.l2_fail;
	return 0;
}

int vpp_sdk_if_set_up(uint32_t sw_if_index)
{
	record("set_up", (int)sw_if_index, 0, 0);
	return mock.up_fail;
}

/*
 * mock：设置端口 PVID。记录为 "pvid_set"/"pvid_clear"，
 * 便于测试断言 native VLAN 的进出双向配置是否下发。
 */
int vpp_sdk_set_pvid(uint32_t sw_if_index, uint32_t pvid_sw_if_index,
		     uint16_t pvid_vid)
{
	bool on = (pvid_vid != 0 && pvid_sw_if_index != ~0u);

	record(on ? "pvid_set" : "pvid_clear", (int)sw_if_index,
	       (int)pvid_sw_if_index, (int)pvid_vid);
	return mock.pvid_fail;
}

int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	record("set_mtu", (int)sw_if_index, (int)mtu, 0);
	return mock.mtu_fail;
}

/* ---- 日志/错误：mock 只保存，不输出 ---- */

void vpp_sdk_log(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_warn(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_dbg(const char *fmt, ...)
{
	(void)fmt;
}

void vpp_sdk_set_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(mock.last_error, sizeof(mock.last_error), fmt, ap);
	va_end(ap);
}

const char *vpp_sdk_last_error(void)
{
	return mock.last_error[0] ? mock.last_error : "no error";
}
