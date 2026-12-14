/*
 * vpp_sdk_route_shadow.c - route / nbr 影子表（纯逻辑，可单测）。
 *
 * 为什么单独成文件：
 *   - 影子表只做内存中的键值记录，不接触 vapi；
 *   - 拆出来后 tests/test_route.c 可以直接链接本文件，
 *     无需包含任何 vapi 头，也无需 VPP 运行时。
 *
 * 用途：
 *   - record / forget：跟随每次成功的下发/删除维护；
 *   - invalidate：VPP 重连后把 installed 清零（对象已不存在）；
 *   - 真正的期望配置由 HSL/HSAI 持有，本表只是"是否已下发"的旁路记录。
 */
#include "vpp_sdk_route.h"

#include <stdbool.h>
#include <stdlib.h>
#include <string.h>


/* 全局影子表指针，首次使用时分配。 */
static struct vpp_route_shadow_table *g_route_shadow;

struct vpp_route_shadow_table *vpp_route_shadow_get(void)
{
	if (!g_route_shadow)
		g_route_shadow = calloc(1, sizeof(*g_route_shadow));
	return g_route_shadow;
}

/* 比较地址（ipv6 决定比较字节数；IPv4 高位已清零）。 */
static bool shadow_addr_eq(const uint8_t a[16], const uint8_t b[16],
			   bool ipv6)
{
	return memcmp(a, b, ipv6 ? 16 : 4) == 0;
}

struct vpp_route_shadow *vpp_route_shadow_find(uint32_t table_id, bool ipv6,
					       const uint8_t prefix[16],
					       uint8_t len)
{
	struct vpp_route_shadow_table *t = g_route_shadow;

	if (!t)
		return NULL;
	for (uint32_t i = 0; i < t->n_route; i++) {
		struct vpp_route_shadow *r = &t->route[i];

		if (r->used && r->table_id == table_id && r->ipv6 == ipv6 &&
		    r->len == len && shadow_addr_eq(r->prefix, prefix, ipv6))
			return r;
	}
	return NULL;
}

struct vpp_route_shadow *vpp_route_shadow_record(uint32_t table_id, bool ipv6,
						 const uint8_t prefix[16],
						 uint8_t len, uint8_t n_paths)
{
	struct vpp_route_shadow_table *t = vpp_route_shadow_get();
	struct vpp_route_shadow *r;

	if (!t)
		return NULL;

	r = vpp_route_shadow_find(table_id, ipv6, prefix, len);
	if (r) {
		r->installed = true;
		r->n_paths = n_paths;
		return r;
	}

	if (t->n_route >= VPP_SDK_ROUTE_SHADOW_MAX) {
		/* 影子表满不影响下发（VPP 才是真相源），只计数告警。 */
		t->dropped_route++;
		return NULL;
	}

	r = &t->route[t->n_route++];
	memset(r, 0, sizeof(*r));
	r->used = true;
	r->table_id = table_id;
	r->ipv6 = ipv6;
	memcpy(r->prefix, prefix, ipv6 ? 16 : 4);
	r->len = len;
	r->n_paths = n_paths;
	r->installed = true;
	return r;
}

void vpp_route_shadow_forget(uint32_t table_id, bool ipv6,
			     const uint8_t prefix[16], uint8_t len)
{
	struct vpp_route_shadow *r =
		vpp_route_shadow_find(table_id, ipv6, prefix, len);

	if (r)
		r->used = false;
}

struct vpp_nbr_shadow *vpp_nbr_shadow_find(bool ipv6, const uint8_t ip[16],
					   uint32_t sw_if_index)
{
	struct vpp_route_shadow_table *t = g_route_shadow;

	if (!t)
		return NULL;
	for (uint32_t i = 0; i < t->n_nbr; i++) {
		struct vpp_nbr_shadow *n = &t->nbr[i];

		if (n->used && n->ipv6 == ipv6 &&
		    n->sw_if_index == sw_if_index &&
		    shadow_addr_eq(n->ip, ip, ipv6))
			return n;
	}
	return NULL;
}

struct vpp_nbr_shadow *vpp_nbr_shadow_record(bool ipv6, const uint8_t ip[16],
					     uint32_t sw_if_index,
					     const uint8_t mac[6])
{
	struct vpp_route_shadow_table *t = vpp_route_shadow_get();
	struct vpp_nbr_shadow *n;

	if (!t)
		return NULL;

	n = vpp_nbr_shadow_find(ipv6, ip, sw_if_index);
	if (n) {
		n->installed = true;
		if (mac)
			memcpy(n->mac, mac, 6);
		return n;
	}

	if (t->n_nbr >= VPP_SDK_NBR_SHADOW_MAX) {
		t->dropped_nbr++;
		return NULL;
	}

	n = &t->nbr[t->n_nbr++];
	memset(n, 0, sizeof(*n));
	n->used = true;
	n->ipv6 = ipv6;
	memcpy(n->ip, ip, ipv6 ? 16 : 4);
	n->sw_if_index = sw_if_index;
	if (mac)
		memcpy(n->mac, mac, 6);
	n->installed = true;
	return n;
}

void vpp_nbr_shadow_forget(bool ipv6, const uint8_t ip[16],
			   uint32_t sw_if_index)
{
	struct vpp_nbr_shadow *n = vpp_nbr_shadow_find(ipv6, ip, sw_if_index);

	if (n)
		n->used = false;
}

/*
 * VPP 重连后，影子表里记录的 sw_if_index / 路由都不再有效。
 *
 * 处理方式：
 *   - 只把 installed 清零，保留键；
 *   - 真正的重放由 HSL/HSAI 的 reconcile 驱动（本模块不自动重放，
 *     因为路由数量大，重放顺序需要上层决定）。
 */
void vpp_route_shadow_invalidate(void)
{
	struct vpp_route_shadow_table *t = g_route_shadow;

	if (!t)
		return;
	for (uint32_t i = 0; i < t->n_route; i++)
		t->route[i].installed = false;
	for (uint32_t i = 0; i < t->n_nbr; i++)
		t->nbr[i].installed = false;
}

void vpp_route_shadow_clear(void)
{
	free(g_route_shadow);
	g_route_shadow = NULL;
}

