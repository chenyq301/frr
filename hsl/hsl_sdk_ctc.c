// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI SDK boundary implementation.
 *
 * NOTE: the file name "hsl_sdk_ctc.c" is retained for build/script
 * compatibility.  The implementation targets HSAI (hsai_acl_*, hsai_qos_*,
 * hsai_if_*), the vendor portability layer above CTC.
 *
 * Every function below logs the exact HSAI API that the HSL would call, its
 * parameters, and the simulated result.  The actual hsai_* calls are
 * commented out on purpose so this reference module and its unit test can
 * build without the HSAI/SDK library.  On a real board:
 *   - add -DHSL_USE_REAL_HSAI
 *   - add the HSAI include path (xnt_app/hsai)
 *   - link the HSAI/SDK platform library
 *   - uncomment the hsai_* call in each function.
 *
 * HSAI 2.0.21 does not expose every feature used by HSL.  Those operations
 * are declared as explicit HSAI extensions (hsl_hsai_ext_*) instead of raw
 * CTC fallbacks; the reference ctc_* implementation is documented in the
 * comments for the HSAI maintainers.
 */

#include "hsl_sdk_ctc.h"
#include "hsl_vlan.h"
#include "hsl_laguard.h"

#include <errno.h>
#include <stdarg.h>

/*
 * 通用 HSAI 接口：后端无关。hsl 只依赖这一层，
 * 具体后端（VPP/CTC）在 hsai/ 内部选择。
 */
#include "hsai/hsai.h"
/* 接口模块（port / SVI）的 HSAI 边界定义。 */
#include "hsai/hsai_if.h"
/* 路由模块（FIB）的 HSAI 边界定义。 */
#include "hsai/hsai_nbr.h"
#include "hsai/hsai_route.h"
/* 报文模块（L2 控制面上送/下发）的 HSAI 边界定义。 */
#include "hsai/hsai_pkt.h"
/* 链路聚合（linkagg）的 HSAI 边界（hsai_agg_* -> VPP: hsai_vpp_agg_*）。 */
#include "hsai/hsai_agg.h"
/* hsl_lag_gport_by_port_index / hsl_lag_port_index_by_gport（port_index<->gport）。 */
#include "hsl/hsl_lag.h"
/* HSL_ROUTE_F_* 枚举（标志换算需要）。 */
#include "hsl/hsl_route.h"
/* hsl_if_entry / hsl_if_lookup_ifindex：接口地址下发时需要 ifindex->gport。 */
#include "hsl/hsl_if.h"

#ifdef HSL_USE_REAL_CTC
/*
 * Board build: add the SDK paths to the compiler include path:
 *   core/api/include
 *   core/common/include
 *   sal/include
 *   dal/include
 */
#include "ctc_api.h"
#include "ctc_acl.h"
#include "ctc_acl_frz.h"
#include "ctc_field.h"
#include "ctc_qos.h"
#include "ctc_port.h"
#include "ctc_const.h"
#endif

#ifdef HSL_USE_REAL_HSAI
/*
 * Board build: HSAI north-bound headers (the portability layer above CTC).
 * Add the HSAI include path (xnt_app/hsai) to the compiler include path.
 */
#include "hsai.h"
#include "hsai_acl.h"
#include "hsai_qos.h"
#include "hsai_if.h"
#include "hsai_svi.h"
#include "hsai_agg.h"
#include "xnt_tl_api.h"
#endif

/*
 * Real SDK headers (the actual ctc_* calls below are commented; uncomment
 * them together with HSL_USE_REAL_CTC on the board build):
 *
 * #include "ctc_api.h"
 * #include "ctc_acl.h"
 * #include "ctc_acl_frz.h"
 * #include "ctc_field.h"
 * #include "ctc_qos.h"
 * #include "ctc_port.h"
 * #include "ctc_const.h"
 */

#define HSL_SDK_MAX_FAIL 16

struct hsl_sdk_fail {
	char api[64];
	int err;
	unsigned int hit;
};

static struct hsl_sdk_fail sdk_fails[HSL_SDK_MAX_FAIL];

void hsl_sdk_ctc_fail_clear(void)
{
	memset(sdk_fails, 0, sizeof(sdk_fails));
}

int hsl_sdk_ctc_fail_set(const char *api, int err)
{
	for (size_t i = 0; i < HSL_SDK_MAX_FAIL; i++) {
		if (sdk_fails[i].api[0])
			continue;
		snprintf(sdk_fails[i].api, sizeof(sdk_fails[i].api), "%s", api);
		sdk_fails[i].err = err;
		sdk_fails[i].hit = 0;
		return 0;
	}
	return HSL_ERR_NOMEM;
}

int hsl_sdk_ctc_fail_hit(const char *api)
{
	for (size_t i = 0; i < HSL_SDK_MAX_FAIL; i++) {
		if (!sdk_fails[i].api[0])
			continue;
		if (strcmp(sdk_fails[i].api, api))
			continue;
		sdk_fails[i].hit++;
		return sdk_fails[i].err;
	}
	return 0;
}

static int sdk_done(const char *api, int ret)
{
	int injected = hsl_sdk_ctc_fail_hit(api);

	if (injected) {
		HSL_HSAI_LOG(HSL_DBG_SDK | HSL_DBG_ERROR,
			"SDK-API %s ret=%d (injected failure)", api, injected);
		return injected;
	}
	HSL_HSAI_LOG(HSL_DBG_SDK, "SDK-API %s ret=%d (simulated success)", api, ret);
	return ret;
}

/* =========================================================================
 * HSAI ACL/QoS boundary
 *
 * Design notes
 * ------------
 * HSAI is an object/profile API, while the HSL object layer historically
 * called the CTC SDK in small field/queue steps.  The boundary below keeps
 * the HSL object layer unchanged but buffers those steps into HSAI objects:
 *
 *   ACL: entry -> key fields -> action fields -> priority -> install
 *        is buffered in hsl_hsai_acl_entry_state and emitted as one
 *        hsai_acl_entry_add() on install.
 *
 *   QoS: each port has an 8-queue desired state.  A changed queue is emitted
 *        incrementally with hsai_qos_port_queue_schedule_shape_set() or
 *        hsai_qos_queue_profile_set().
 *
 * All real hsai_* calls are intentionally commented.  The simulated path
 * logs "HSAI-API <name> ..." so the unit test and FRR regressions can verify
 * the exact call sequence.  On a board, define HSL_USE_REAL_HSAI, include the
 * HSAI headers, uncomment the calls, and link the HSAI platform library.
 * ========================================================================= */

static bool hsai_initialized;

static int hsai_done(const char *api, int ret)
{
	int injected = hsl_sdk_ctc_fail_hit(api);

	if (injected) {
		HSL_HSAI_LOG(HSL_DBG_SDK | HSL_DBG_ERROR,
			"HSAI-API %s ret=%d (injected failure)", api, injected);
		return injected;
	}
	HSL_HSAI_LOG(HSL_DBG_SDK, "HSAI-API %s ret=%d (simulated success)", api,
		ret);
	return ret;
}

/*
 * Port mapping
 * ------------
 * HSL passes the Linux ifindex as the port identifier.  On real hardware the
 * port-mapping.json file registers the mapping with:
 *
 *     hsai_gport_init(gport, ifindex, HSAI_IF_TYPE_PHY);
 *
 * hsai_if_port_index_to_gport() then looks up if_info->ifindex == ifindex and
 * returns the chip gport.  The HSL object layer therefore never hard-codes a
 * gport.  In simulation mode ifindex is used directly as the fake gport.
 */
static uint32_t hsai_gport(uint32_t port_index)
{
#ifdef HSL_USE_REAL_HSAI
	uint32_t gport = hsai_if_port_index_to_gport(port_index);

	if (gport == HSAI_IF_INVALID_GPORT_ID) {
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"HSAI port map missing: ifindex=%u (check port-mapping.json)",
			port_index);
		return 0;
	}
	return gport;
#else
	return port_index;
#endif
}

/* -------------------------------------------------------------------------
 * Interface / SVI boundary
 * ------------------------------------------------------------------------- */

int hsl_sdk_ctc_if_init(void)
{
	/*
	 * HSAI API: hsai_module_init() initializes HSAI_MODULE_INTERFACE.
	 * On a board this is done once by the adapter; keep the call
	 * idempotent for the HSL reference build.
	 */
	(void)hsl_sdk_ctc_init();
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI IF init: hsai_if_module_init()");
	return hsai_done("hsai_if_module_init", 0);
}

int hsl_sdk_ctc_if_svi_create(uint16_t vlan, uint32_t ifindex,
			      const char *ifname, uint32_t *gport,
			      uint16_t *l3if_id)
{
	int ret;

	if (!gport || !l3if_id || !ifindex)
		return HSL_ERR_INVAL;

	/*
	 * Board path: hsai_svi_create() enables the VLAN L3 interface, reads
	 * the SDK-assigned gport from the L3IF create path and publishes the
	 * ifindex <-> gport mapping in the HSAI interface module.
	 *
	 * The host reference build keeps a deterministic fake gport so the
	 * forward/reverse mapping can be tested without hardware.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_svi_create vlan=%u ifindex=%u name=%s", vlan,
		ifindex, ifname ? ifname : "-");

	/*
	 * 走 HSAI 接口模块（hsai_if_svi_create）。
	 *
	 * 后端行为（VPP）：
	 *   - 幂等创建 bridge domain；
	 *   - bvi_create 生成 BVI；
	 *   - BVI 以 BVI 角色加入 BD；
	 *   - 返回 BVI 的 sw_if_index 作为 gport。
	 *
	 * 返回值映射：
	 *   OK      -> HSL_OK
	 *   NOTSUP  -> HSL_ERR_NOTSUP（VPP 不可用/端口未映射，由 zebra 回退）
	 *   INVALID -> HSL_ERR_INVAL
	 *   其他    -> HSL_ERR_SDK
	 */
	ret = hsai_if_svi_create(vlan, ifindex, ifname, gport, l3if_id);
	switch (ret) {
	case HSAI_STATUS_OK:
		break;
	case HSAI_STATUS_NOTSUP:
		HSL_HSAI_LOG(HSL_DBG_IF,
			"hsai_if_svi_create vlan=%u: backend not available",
			vlan);
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"hsai_if_svi_create vlan=%u failed: %d", vlan, ret);
		return HSL_ERR_SDK;
	}
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_svi_create returned vlan=%u gport=%u l3if=%u",
		vlan, *gport, *l3if_id);
	return HSL_OK;
}

int hsl_sdk_ctc_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info)
{
	int ret;

	if (!info)
		return HSL_ERR_INVAL;
	ret = hsai_if_svi_get(vlan, info);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOT_EXIST:
		return HSL_ERR_NOENT;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_if_svi_delete(uint16_t vlan)
{
	int ret;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_svi_delete vlan=%u", vlan);
	/* 走 HSAI 接口模块：先清地址、移出 BD，再删 BVI。 */
	ret = hsai_if_svi_delete(vlan);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOT_EXIST:
		/* 幂等：SVI 已不存在。 */
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"hsai_if_svi_delete vlan=%u failed: %d", vlan, ret);
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_if_addr_add_del(const char *ifname, uint32_t ifindex,
				const char *addr, bool is_add, bool del_all)
{
	struct hsl_if_entry *ifp = NULL;
	struct hsl_lag_group *lag = NULL;
	uint32_t gport;
	int ret;
	const char *name = ifname && ifname[0] ? ifname : "-";

	if (!del_all && (!addr || !addr[0]))
		return HSL_ERR_INVAL;

	/*
	 * 接口 -> gport 的两种解析方式：
	 *   1) 按名字（首选）：物理口 to-h1、SVI vlan10 都在 hsl_if 表里；
	 *   2) 按 ifindex（兜底）：物理口一定有效；伪接口在 NB APPLY
	 *      阶段 ifindex 可能为 0，因此不能只靠它。
	 *
	 * 聚合口（aggN）：聚合口不在 hsl_if 表里，gport 在 hsl_lag 组对象中
	 * （bond 的 VPP sw_if_index，创建时由 hsl_lag_group_create 得到）。
	 * 按名字（interface aggN 的 name）或按 zebra 合成/内核 bond ifindex 查组。
	 */
	if (ifname && ifname[0]) {
		ifp = hsl_if_lookup_by_name(ifname);
		if (!ifp)
			lag = hsl_lag_group_find(ifname);
	}
	if (!ifp && !lag && ifindex) {
		ifp = hsl_if_lookup_ifindex(ifindex);
		if (!ifp)
			lag = hsl_lag_group_by_ifindex(ifindex);
	}
	if (lag && !lag->gport)
		lag = NULL;
	if (!ifp && !lag) {
		HSL_HSAI_LOG(HSL_DBG_IF | HSL_DBG_ERROR,
			"if addr %s: %s(ifindex=%u) not mapped", addr, name,
			ifindex);
		return HSL_ERR_NOTSUP;
	}
	gport = ifp ? ifp->gport : lag->gport;

	ret = hsai_if_addr_add_del(gport, addr, is_add, del_all);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_if_addr_add_del %s%s(ifindex=%u) gport=%u "
		"addr=%s add=%d all=%d ret=%d",
		name, lag ? " [agg]" : "", ifindex, gport,
		del_all ? "(all)" : addr, is_add, del_all, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

/* -------------------------------------------------------------------------
 * VLAN / switchport boundary
 *
 * 调用链：
 *   hsl_vlan.c -> hsl_sdk_ctc_vlan_*（本段）
 *     -> hsai_vpp_vlan_*（VPP 后端，HSL_USE_VPP_SDK）
 *     -> hsai_vlan_* / hsai_if_*（真实 HSAI/CTC 后端）
 *
 * 注意：本文件只做 HSAI 边界/分发，不直接包含 vapi 头；vpp-sdk 的
 * vapi 细节在 libvppsdk 内部。
 * ------------------------------------------------------------------------- */

int hsl_sdk_ctc_vlan_create(uint16_t vlan)
{
	/* 走通用 HSAI 接口，具体后端（VPP/CTC）由 hsai/ 内部选择。 */
	HSL_HSAI_LOG(HSL_HSAI_DBG_IF | HSL_HSAI_DBG_COMMON,
		     "HSAI-%s hsai_vlan_create vlan=%u", hsai_backend_name(),
		     vlan);
	switch (hsai_vlan_create(vlan)) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	case HSAI_STATUS_EXIST:
		return HSL_ERR_EXIST;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_vlan_delete(uint16_t vlan)
{
	HSL_HSAI_LOG(HSL_HSAI_DBG_IF | HSL_HSAI_DBG_COMMON,
		     "HSAI-%s hsai_vlan_delete vlan=%u", hsai_backend_name(),
		     vlan);
	switch (hsai_vlan_delete(vlan)) {
	case HSAI_STATUS_OK:
	case HSAI_STATUS_NOT_EXIST:	/* 幂等删 */
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
				uint16_t access_vlan, uint16_t native_vlan,
				const uint8_t *allow_map)
{
	int ret;

	/*
	 * 通用 HSAI 入口：端口 switchport 状态下发。
	 * 后端（VPP/CTC）由 hsai/ 内部选择；hsl 不感知具体硬件。
	 */
	HSL_HSAI_LOG(HSL_HSAI_DBG_IF | HSL_HSAI_DBG_COMMON,
		     "HSAI-%s hsai_vlan_port_apply ifindex=%u enabled=%d "
		     "trunk=%d access=%u native=%u",
		     hsai_backend_name(), ifindex, enabled, trunk, access_vlan,
		     native_vlan);
	ret = hsai_vlan_port_apply(ifindex, enabled, trunk, access_vlan,
				   native_vlan, allow_map);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	case HSAI_STATUS_EXIST:
		return HSL_ERR_EXIST;
	default:
		HSL_HSAI_LOG(HSL_HSAI_DBG_COMMON | HSL_HSAI_DBG_IF,
			     "hsai_vlan_port_apply ifindex=%u failed: %d",
			     ifindex, ret);
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_vlan_port_apply_gport(uint32_t gport, bool enabled,
				      bool trunk, uint16_t access_vlan,
				      uint16_t native_vlan,
				      const uint8_t *allow_map)
{
	int ret;

	HSL_HSAI_LOG(HSL_HSAI_DBG_IF | HSL_HSAI_DBG_COMMON,
		     "HSAI-%s hsai_vlan_port_apply_gport gport=%u enabled=%d "
		     "trunk=%d access=%u native=%u",
		     hsai_backend_name(), gport, enabled, trunk, access_vlan,
		     native_vlan);
	ret = hsai_vlan_port_apply_gport(gport, enabled, trunk, access_vlan,
					 native_vlan, allow_map);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		HSL_HSAI_LOG(HSL_HSAI_DBG_COMMON | HSL_HSAI_DBG_IF,
			     "hsai_vlan_port_apply_gport gport=%u failed: %d",
			     gport, ret);
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	int ret;

	ret = hsai_vlan_probe(vlan, exists, owned);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		return HSL_ERR_SDK;
	}
}

/* -------------------------------------------------------------------------
 * ACL boundary
 * ------------------------------------------------------------------------- */

static struct hsl_hsai_acl_entry_state
	hsl_hsai_acl_entries[HSL_HSAI_MAX_ACL_ENTRIES];

static struct hsl_hsai_acl_entry_state *hsl_hsai_acl_find(uint32_t entry_id)
{
	for (size_t i = 0; i < HSL_HSAI_MAX_ACL_ENTRIES; i++)
		if (hsl_hsai_acl_entries[i].used &&
		    hsl_hsai_acl_entries[i].entry_id == entry_id)
			return &hsl_hsai_acl_entries[i];
	return NULL;
}

static struct hsl_hsai_acl_entry_state *hsl_hsai_acl_alloc(uint32_t entry_id,
							   uint32_t group_id,
							   uint8_t key_type)
{
	for (size_t i = 0; i < HSL_HSAI_MAX_ACL_ENTRIES; i++) {
		struct hsl_hsai_acl_entry_state *st = &hsl_hsai_acl_entries[i];

		if (st->used)
			continue;
		memset(st, 0, sizeof(*st));
		st->used = true;
		st->entry_id = entry_id;
		st->group_id = group_id;
		st->key_type = key_type;
		return st;
	}
	return NULL;
}

static void hsl_hsai_acl_free(struct hsl_hsai_acl_entry_state *st)
{
	if (st)
		memset(st, 0, sizeof(*st));
}

static void hsl_hsai_acl_free_group(uint32_t group_id)
{
	for (size_t i = 0; i < HSL_HSAI_MAX_ACL_ENTRIES; i++)
		if (hsl_hsai_acl_entries[i].used &&
		    hsl_hsai_acl_entries[i].group_id == group_id)
			hsl_hsai_acl_free(&hsl_hsai_acl_entries[i]);
}

/*
 * Native HSAI can express these key types:
 *   IPv4 / IPv6 / MAC_IPV4 / MAC_IPV6
 * Pure MAC ACL and VLAN/EtherType fields need the HSAI extension.
 */
static bool hsl_hsai_acl_needs_ext(const struct hsl_hsai_acl_entry_state *st)
{
	if (!st)
		return true;
	if (st->key_type == HSL_CTC_ACL_KEY_MAC)
		return true;
	for (uint32_t i = 0; i < st->field_count; i++) {
		switch (st->fields[i].type) {
		case HSL_CTC_FIELD_KEY_ETHER_TYPE:
		case HSL_CTC_FIELD_KEY_SVLAN_ID:
		case HSL_CTC_FIELD_KEY_CVLAN_ID:
		case HSL_CTC_FIELD_KEY_STAG_COS:
		case HSL_CTC_FIELD_KEY_CTAG_COS:
			return true;
		default:
			break;
		}
	}
	return false;
}

int hsl_sdk_ctc_init(void)
{
	if (hsai_initialized)
		return 0;
	hsai_initialized = true;

	/*
	 * HSAI API: hsai_module_init()
	 * Meaning: initialize the HSAI master and all HSAI modules (IF, QoS,
	 * ACL, stats, ...).  In HSL LIB mode zebra owns this call.  In HALD /
	 * adapter process mode the adapter process initializes HSAI itself and
	 * zebra only attaches to the already-initialized master.
	 *
	 * Board build (commented):
	 *   hsai_module_init();
	 *   // or: xnt_tl_init_config_t cfg = {0}; xnt_tl_sdk_init(&cfg);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK,
		"HSAI init: hsai_module_init() (zebra HSL LIB mode; adapter process initializes itself)");
	return hsai_done("hsai_module_init", 0);
}

int hsl_sdk_ctc_acl_init(void)
{
	memset(hsl_hsai_acl_entries, 0, sizeof(hsl_hsai_acl_entries));

	/*
	 * HSAI API: hsai_acl_module_init(hsai_master)
	 * Meaning: ACL module initialization.  hsai_module_init() already
	 * calls hsl_acl_module_init(), so this is an idempotent follow-up in
	 * HSL LIB mode.
	 *
	 * Board build (commented):
	 *   hsai_acl_module_init(p_hsai_master);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"ACL HSAI init (hsai_module_init already initialized ACL)");
	return hsai_done("hsai_acl_module_init", 0);
}

int hsl_sdk_ctc_acl_create_group(const struct hsl_ctc_acl_group *g)
{
	/*
	 * HSAI API: hsai_acl_group_add(hsai_acl_group_info_t *group)
	 * Meaning: create one ACL group and install it.  HSAI maps the HSL
	 * group type to a CTC port-class group:
	 *   IPv4      -> HSAI_ACL_GROUP_TYPE_IPV4      (priority 1)
	 *   IPv6      -> HSAI_ACL_GROUP_TYPE_IPV6      (priority 2)
	 *   IPv4_PBR  -> HSAI_ACL_GROUP_TYPE_IPV4_PBR  (priority 3)
	 *   IPv6_PBR  -> HSAI_ACL_GROUP_TYPE_IPV6_PBR  (priority 4)
	 * group.dir and group.class_id are passed through.  class_id is uint8
	 * and must be 0..0xFF (0 disables the port lookup).
	 *
	 * Board build (commented):
	 *   hsai_acl_group_info_t hg = {0};
	 *   hg.group_id = hsl_hsai_gport_group(g->group_id); // 0..0xFFFF
	 *   hg.type = hsl_hsai_group_type(g->key_type);
	 *   hg.dir = (g->direction == 0) ? HSAI_INGRESS : HSAI_EGRESS;
	 *   hg.class_id = (uint8_t)g->class_id;
	 *   ret = hsai_acl_group_add(&hg);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group add: group=%u key_type=%u dir=%u class=%u prio=%u",
		g->group_id, g->key_type, g->direction, g->class_id,
		g->priority);
	return hsai_done("hsai_acl_group_add", 0);
}

int hsl_sdk_ctc_acl_install_group(const struct hsl_ctc_acl_group *g)
{
	/*
	 * HSAI API: hsai_acl_group_install(group_id)
	 * Meaning: install an already-created ACL group.  hsai_acl_group_add()
	 * already installs the group, so this call is idempotent.  It is kept
	 * because the HSL object layer has a separate "install" step.
	 *
	 * Board build (commented):
	 *   ret = hsai_acl_group_install(g->group_id);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group install (idempotent): group=%u class=%u",
		g->group_id, g->class_id);
	return hsai_done("hsai_acl_group_install", 0);
}

int hsl_sdk_ctc_acl_add_entry(const struct hsl_ctc_acl_entry *e)
{
	struct hsl_hsai_acl_entry_state *st;

	/*
	 * HSAI API: hsai_acl_entry_add(group_id, hsai_acl_entry_t *entry)
	 * Meaning: add one ACL entry with a complete key + action and install
	 * it.  HSAI internally does ctc_acl_add_entry() + ctc_acl_install_entry().
	 *
	 * HSL adds the entry in several calls, so this function only allocates
	 * the assembly state.  The actual HSAI call is emitted from
	 * hsl_sdk_ctc_acl_install_entry() once key/action/priority are known.
	 */
	st = hsl_hsai_acl_alloc(e->entry_id, e->group_id, e->key_type);
	if (!st) {
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"HSAI ACL entry table full: entry=0x%08x group=%u",
			e->entry_id, e->group_id);
		return HSL_ERR_NOMEM;
	}
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"ACL entry buffer: group=%u entry=0x%08x key_type=%u mode=%u",
		e->group_id, e->entry_id, e->key_type, e->mode);
	return 0;
}

int hsl_sdk_ctc_acl_add_key_field(uint32_t entry_id,
				  const struct hsl_ctc_field_key *k)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);

	if (!st || !k)
		return HSL_ERR_NOENT;
	if (st->field_count >= HSL_HSAI_MAX_ACL_FIELDS)
		return HSL_ERR_NOMEM;
	st->fields[st->field_count++] = *k;

	/*
	 * HSAI key fields are not added one by one.  They are translated into
	 * hsai_acl_ipv4_key_t / hsai_acl_ipv6_key_t flags:
	 *   MAC_SA/MAC_DA      -> *_KEY_FLAG_MAC_SA / MAC_DA
	 *   IP_SA/IP_DA        -> *_KEY_FLAG_IP_SA / IP_DA (+ mask)
	 *   IP_PROTOCOL        -> *_KEY_FLAG_L4_PROTOCOL
	 *   L4_SRC/DST_PORT    -> *_KEY_FLAG_L4_SRC_PORT / L4_DST_PORT
	 *   IP_DSCP            -> *_KEY_FLAG_DSCP
	 * VLAN/EtherType are HSAI extensions (see hsl_hsai_ext_*).
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"ACL key buffer: entry=0x%08x field=%u data=0x%x mask=0x%x",
		entry_id, k->type, k->data, k->mask);
	return 0;
}

int hsl_sdk_ctc_acl_add_action_field(uint32_t entry_id,
				     const struct hsl_ctc_acl_action_field *a)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);

	if (!st || !a)
		return HSL_ERR_NOENT;
	if (st->action_count >= HSL_HSAI_MAX_ACL_ACTIONS)
		return HSL_ERR_NOMEM;
	st->actions[st->action_count++] = *a;

	/*
	 * HSAI action flags:
	 *   DISCARD          -> HSAI_ACL_ACTION_FLAG_DISCARD
	 *   REDIRECT_PORT    -> HSAI_ACL_ACTION_FLAG_REDIRECT + fwdGport
	 *   MACRO_FLOW_POLICER -> micro flow policer action field
	 *   STATS            -> HSAI extension
	 *   PRIORITY/COLOR   -> hsai_acl_entry_action_field_color_priority_add
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"ACL action buffer: entry=0x%08x action=%u data0=0x%x data1=0x%x",
		entry_id, a->type, a->data0, a->data1);
	return 0;
}

int hsl_sdk_ctc_acl_set_entry_priority(uint32_t entry_id, uint32_t priority)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);

	if (!st)
		return HSL_ERR_NOENT;
	st->priority = priority;

	/*
	 * Priority translation: HSL hw_priority is 0x7FFFFFFF - seq (larger
	 * numeric value = higher precedence).  HSAI uses "0 = max priority".
	 * Therefore hsai_priority = 0x7FFFFFFF - hw_priority = seq.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"ACL priority buffer: entry=0x%08x hw_prio=0x%08x hsai_prio=0x%08x",
		entry_id, priority, 0x7fffffffU - priority);
	return 0;
}

static int hsl_hsai_acl_emit_actions(struct hsl_hsai_acl_entry_state *st)
{
	int ret = 0;

	for (uint32_t i = 0; i < st->action_count; i++) {
		const struct hsl_ctc_acl_action_field *a = &st->actions[i];

		switch (a->type) {
		case HSL_CTC_ACL_FIELD_ACTION_MACRO_FLOW_POLICER:
			/*
			 * HSAI API:
			 * hsai_acl_entry_action_field_flow_policer_add(
			 *     entry_id, policer_id)
			 * Meaning: attach an ACL micro-flow policer action.
			 */
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
				"HSAI ACL policer action: entry=0x%08x policer=%u",
				st->entry_id, a->data0);
			ret = hsai_done("hsai_acl_entry_action_field_flow_policer_add",
					0);
			break;
		case HSL_CTC_ACL_FIELD_ACTION_STATS:
			/*
			 * HSAI extension: native HSAI has no ACL STATS action.
			 * hsl_hsai_ext_acl_entry_stats_add() is expected to map
			 * to ctc_acl_add_action_field(CTC_ACL_FIELD_ACTION_STATS).
			 */
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
				"HSAI EXT ACL stats action: entry=0x%08x stats=%u",
				st->entry_id, a->data0);
			ret = hsai_done("hsai_ext_acl_entry_stats_add", 0);
			break;
		case HSL_CTC_ACL_FIELD_ACTION_PRIORITY:
		case HSL_CTC_ACL_FIELD_ACTION_COLOR:
			/*
			 * HSAI API:
			 * hsai_acl_entry_action_field_color_priority_add(
			 *     entry_id, color, priority)
			 */
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
				"HSAI ACL color/priority action: entry=0x%08x data0=0x%x data1=0x%x",
				st->entry_id, a->data0, a->data1);
			ret = hsai_done("hsai_acl_entry_action_field_color_priority_add",
					0);
			break;
		case HSL_CTC_ACL_FIELD_ACTION_REDIRECT:
			/*
			 * Native HSAI redirect is port based (fwdGport).  A
			 * next-hop redirect needs the HSAI extension.
			 */
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
				"HSAI EXT ACL redirect-nh: entry=0x%08x nh=%u",
				st->entry_id, a->data0);
			ret = hsai_done("hsai_ext_acl_entry_redirect_nh", 0);
			break;
		default:
			/* DISCARD / REDIRECT_PORT are carried in the entry
			 * action flags and emitted by the entry add call. */
			break;
		}
		if (ret)
			return ret;
	}
	return 0;
}

int hsl_sdk_ctc_acl_install_entry(uint32_t entry_id)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);
	int ret;

	if (!st)
		return HSL_ERR_NOENT;
	if (st->installed)
		return 0;

	/*
	 * Native HSAI entry add:
	 *   hsai_acl_entry_add(group_id, hsai_acl_entry_t *entry)
	 * Meaning: add + install one entry.  The entry contains:
	 *   entry_id, priority (0 = max), key.type, key flags/fields,
	 *   action.flag (DISCARD/REDIRECT/MICRO_FLOW_POLICER/COLOR/PRIORITY).
	 *
	 * Extension path:
	 *   hsl_hsai_ext_acl_entry_add_fields() for pure MAC ACL and
	 *   VLAN/EtherType fields that native HSAI cannot express.
	 *
	 * Board build (commented):
	 *   hsai_acl_entry_t he = {0};
	 *   he.entry_id = st->entry_id;
	 *   he.priority = 0x7fffffffU - st->priority;
	 *   hsl_hsai_fill_acl_key(&he.key, st);
	 *   hsl_hsai_fill_acl_action(&he.action, st);
	 *   ret = hsai_acl_entry_add(st->group_id, &he);
	 */
	if (hsl_hsai_acl_needs_ext(st)) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
			"HSAI EXT ACL entry add fields: group=%u entry=0x%08x fields=%u actions=%u",
			st->group_id, st->entry_id, st->field_count,
			st->action_count);
		ret = hsai_done("hsai_ext_acl_entry_add_fields", 0);
	} else {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
			"HSAI ACL entry add: group=%u entry=0x%08x key_type=%u fields=%u hsai_prio=0x%08x",
			st->group_id, st->entry_id, st->key_type,
			st->field_count, 0x7fffffffU - st->priority);
		ret = hsai_done("hsai_acl_entry_add", 0);
	}
	if (ret)
		return ret;

	ret = hsl_hsai_acl_emit_actions(st);
	if (ret)
		return ret;

	st->installed = true;
	return 0;
}

int hsl_sdk_ctc_acl_uninstall_entry(uint32_t entry_id)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);

	if (!st)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API: hsai_acl_entry_uninstall(entry_id)
	 * Meaning: remove the entry from the TCAM but keep the software node,
	 * so it can be re-installed later.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL entry uninstall: 0x%08x", entry_id);
	st->installed = false;
	return hsai_done("hsai_acl_entry_uninstall", 0);
}

int hsl_sdk_ctc_acl_remove_entry(uint32_t entry_id)
{
	struct hsl_hsai_acl_entry_state *st = hsl_hsai_acl_find(entry_id);
	int ret;

	if (!st)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API: hsai_acl_entry_del(entry_id)
	 * Meaning: uninstall the entry (if needed) and destroy the software
	 * node.  HSAI frees the entry ID for reuse.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL entry del: 0x%08x", entry_id);
	ret = hsai_done("hsai_acl_entry_del", 0);
	hsl_hsai_acl_free(st);
	return ret;
}

int hsl_sdk_ctc_acl_uninstall_group(uint32_t group_id)
{
	/*
	 * HSAI API: hsai_acl_group_uninstall(group_id)
	 * Meaning: uninstall the group from hardware but keep its entries.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group uninstall: %u", group_id);
	return hsai_done("hsai_acl_group_uninstall", 0);
}

int hsl_sdk_ctc_acl_remove_all_entry(uint32_t group_id)
{
	int ret = 0;

	/*
	 * HSAI API: hsai_acl_entry_del(entry_id) per entry
	 * Meaning: remove every entry in the group.  hsai_acl_group_del()
	 * also does this, but the HSL lifecycle calls remove_all and destroy
	 * separately, so emit both for a faithful trace.
	 */
	for (size_t i = 0; i < HSL_HSAI_MAX_ACL_ENTRIES; i++) {
		struct hsl_hsai_acl_entry_state *st = &hsl_hsai_acl_entries[i];

		if (!st->used || st->group_id != group_id)
			continue;
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
			"HSAI ACL entry del (group flush): group=%u entry=0x%08x",
			group_id, st->entry_id);
		ret = hsai_done("hsai_acl_entry_del", 0);
		if (ret)
			return ret;
		hsl_hsai_acl_free(st);
	}
	return 0;
}

int hsl_sdk_ctc_acl_destroy_group(uint32_t group_id)
{
	/*
	 * HSAI API: hsai_acl_group_del(group_id)
	 * Meaning: uninstall the group, remove all remaining entries, and
	 * destroy the group node.
	 */
	hsl_hsai_acl_free_group(group_id);
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group del: %u", group_id);
	return hsai_done("hsai_acl_group_del", 0);
}

int hsl_sdk_ctc_acl_get_group_info(uint32_t group_id)
{
	/*
	 * HSAI API: hsai_acl_group_node_search(group_id)
	 * Meaning: read back the group object for dump/reconcile.
	 *
	 * Board build (commented):
	 *   hsai_acl_group_node_t *gn = hsai_acl_group_node_search(group_id);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group search: %u", group_id);
	return hsai_done("hsai_acl_group_node_search", 0);
}

int hsl_sdk_ctc_acl_get_multi_entry(uint32_t group_id)
{
	/*
	 * HSAI API: hsai_acl_entry_node_search(entry_id)
	 * Meaning: walk the group's entry list for dump/reconcile.
	 *
	 * Board build (commented):
	 *   hsai_acl_group_node_t *gn = hsai_acl_group_node_search(group_id);
	 *   CTC_LIST_LOOP(gn->acl_entry_node_list, entry_n, node) { ... }
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI ACL group entry walk: group=%u", group_id);
	return hsai_done("hsai_acl_entry_node_search", 0);
}

int hsl_sdk_ctc_port_set_acl_property(const struct hsl_ctc_acl_property *p)
{
	uint32_t gport = hsai_gport(p->gport);
	bool ipv6 = (p->key_type == HSL_CTC_ACL_KEY_IPV6 ||
		     p->key_type == HSL_CTC_ACL_KEY_MAC_IPV6);
	const char *api;

	/*
	 * HSAI API:
	 *   hsai_acl_port_ipv4_enable(gport, dir, class_id)
	 *   hsai_acl_port_ipv6_enable(gport, dir, class_id)
	 *   hsai_acl_port_ipv4_disable(gport, dir)
	 *   hsai_acl_port_ipv6_disable(gport, dir)
	 * Meaning: bind/unbind an ACL class to a port direction.  HSAI sets
	 * if_info->ipv4/ipv6_lookup_class_id[dir] and calls
	 * ctc_port_set_acl_property(CTC_ACL_TCAM_LKUP_TYPE_L2_L3).
	 *
	 * class_id is uint8: 0 disables the lookup, 0x100 is invalid.
	 *
	 * Board build (commented):
	 *   if (ipv6)
	 *       p->acl_en ? hsai_acl_port_ipv6_enable(gport, dir, class_id)
	 *                 : hsai_acl_port_ipv6_disable(gport, dir);
	 *   else
	 *       p->acl_en ? hsai_acl_port_ipv4_enable(gport, dir, class_id)
	 *                 : hsai_acl_port_ipv4_disable(gport, dir);
	 */
	if (ipv6)
		api = p->acl_en ? "hsai_acl_port_ipv6_enable"
				: "hsai_acl_port_ipv6_disable";
	else
		api = p->acl_en ? "hsai_acl_port_ipv4_enable"
				: "hsai_acl_port_ipv4_disable";

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI port ACL %s: port_index=%u gport=%u dir=%u class=%u key_type=%u",
		p->acl_en ? "enable" : "disable", p->gport, gport,
		p->direction, p->class_id, p->key_type);
	return hsai_done(api, 0);
}

/* -------------------------------------------------------------------------
 * HSAI ACL extensions
 * ------------------------------------------------------------------------- */

int hsl_hsai_ext_acl_entry_add_fields(uint32_t group_id, uint32_t entry_id,
				      uint32_t priority,
				      const struct hsl_ctc_field_key *fields,
				      uint32_t field_count,
				      const struct hsl_ctc_acl_action_field *actions,
				      uint32_t action_count)
{
	/*
	 * HSAI extension (proposed hsai_ext_acl_entry_add_fields):
	 * Meaning: add an ACL entry using CTC field/action lists.  This is the
	 * escape hatch for features the native hsai_acl_entry_t cannot express:
	 *   - pure MAC ACL (no independent HSAI MAC group type)
	 *   - VLAN ID / CVLAN / STAG-COS fields
	 *   - EtherType field
	 *
	 * Reference implementation for HSAI maintainers (ctc_*):
	 *   ctc_acl_entry_t e = {0};
	 *   e.entry_id = entry_id;
	 *   e.priority = 0xFFFFFFFF - priority;
	 *   ctc_acl_add_entry(group_id, &e);
	 *   for each field: ctc_acl_add_key_field(entry_id, &key);
	 *   for each action: ctc_acl_add_action_field(entry_id, &action);
	 *   ctc_acl_install_entry(entry_id);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI EXT ACL add fields: group=%u entry=0x%08x prio=%u fields=%u actions=%u",
		group_id, entry_id, priority, field_count, action_count);
	return hsai_done("hsai_ext_acl_entry_add_fields", 0);
}

int hsl_hsai_ext_acl_entry_redirect_nh(uint32_t entry_id, uint32_t nh_id)
{
	/*
	 * HSAI extension (proposed hsai_ext_acl_entry_redirect_nh):
	 * Meaning: redirect to a next-hop ID.  Native HSAI non-PBR redirect is
	 * port based (hsai_acl_action_t.fwdGport).
	 *
	 * Reference: ctc_acl_add_action_field(entry_id,
	 *     {.type = CTC_ACL_FIELD_ACTION_REDIRECT, .data0 = nh_id});
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI EXT ACL redirect-nh: entry=0x%08x nh=%u", entry_id,
		nh_id);
	return hsai_done("hsai_ext_acl_entry_redirect_nh", 0);
}

int hsl_hsai_ext_acl_entry_stats_add(uint32_t entry_id, uint32_t stats_id)
{
	/*
	 * HSAI extension (proposed hsai_ext_acl_entry_stats_add):
	 * Meaning: attach the CTC ACL STATS action to an entry.  Native HSAI
	 * action flags do not include STATS.
	 *
	 * Reference: ctc_acl_add_action_field(entry_id,
	 *     {.type = CTC_ACL_FIELD_ACTION_STATS, .data0 = stats_id});
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI EXT ACL stats add: entry=0x%08x stats=%u", entry_id,
		stats_id);
	return hsai_done("hsai_ext_acl_entry_stats_add", 0);
}

int hsl_hsai_ext_acl_entry_stats_del(uint32_t entry_id)
{
	/* HSAI extension: detach the ACL STATS action. */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_ACL,
		"HSAI EXT ACL stats del: entry=0x%08x", entry_id);
	return hsai_done("hsai_ext_acl_entry_stats_del", 0);
}

/* -------------------------------------------------------------------------
 * QoS boundary
 * ------------------------------------------------------------------------- */

static struct hsl_hsai_qos_port_state hsl_hsai_qos_ports[HSL_HSAI_MAX_QOS_PORTS];
static char hsl_hsai_wred_added[HSL_HSAI_MAX_WRED_PROFILES]
			      [HSL_HSAI_PROFILE_NAME_LEN];

static struct hsl_hsai_qos_port_state *hsl_hsai_qos_port(uint32_t port_index,
							 bool create)
{
	struct hsl_hsai_qos_port_state *ps = NULL;

	for (size_t i = 0; i < HSL_HSAI_MAX_QOS_PORTS; i++) {
		if (hsl_hsai_qos_ports[i].used &&
		    hsl_hsai_qos_ports[i].port_index == port_index)
			return &hsl_hsai_qos_ports[i];
		if (!hsl_hsai_qos_ports[i].used && !ps)
			ps = &hsl_hsai_qos_ports[i];
	}
	if (!create || !ps)
		return NULL;

	memset(ps, 0, sizeof(*ps));
	ps->used = true;
	ps->port_index = port_index;
	ps->gport = hsai_gport(port_index);
	snprintf(ps->profile_name, sizeof(ps->profile_name), "hslq-%u",
		 port_index);
	for (uint8_t q = 0; q < HSL_HSAI_QUEUES; q++) {
		ps->queue[q].pri = q;
		ps->queue[q].weight = 1;
	}
	return ps;
}

static bool hsl_hsai_wred_seen(const char *name)
{
	for (size_t i = 0; i < HSL_HSAI_MAX_WRED_PROFILES; i++)
		if (hsl_hsai_wred_added[i][0] &&
		    !strcmp(hsl_hsai_wred_added[i], name))
			return true;
	return false;
}

static void hsl_hsai_wred_mark(const char *name)
{
	for (size_t i = 0; i < HSL_HSAI_MAX_WRED_PROFILES; i++)
		if (!hsl_hsai_wred_added[i][0]) {
			snprintf(hsl_hsai_wred_added[i],
				 sizeof(hsl_hsai_wred_added[i]), "%.*s",
				 (int)sizeof(hsl_hsai_wred_added[i]) - 1, name);
			return;
		}
}

static int hsl_hsai_qos_ensure_profile(struct hsl_hsai_qos_port_state *ps)
{
	int ret;

	if (!ps)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API: hsai_qos_queue_profile_add(profile_name)
	 * Meaning: create a per-port 8-queue profile.  A unique profile per
	 * port is required because hsai_qos_queue_profile_set() updates every
	 * port bound to the profile.
	 */
	if (!ps->profile_created) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS queue profile add: port_index=%u gport=%u profile=%s",
			ps->port_index, ps->gport, ps->profile_name);
		ret = hsai_done("hsai_qos_queue_profile_add", 0);
		if (ret)
			return ret;
		ps->profile_created = true;
	}

	/*
	 * HSAI API: hsai_qos_port_queue_profile_apply(gport, profile_name)
	 * Meaning: program all 8 queues of this port from the profile.  The
	 * first apply establishes the port<->profile binding; later queue
	 * changes use hsai_qos_queue_profile_set() to update only that queue.
	 */
	if (!ps->profile_applied) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port queue profile apply: port_index=%u gport=%u profile=%s",
			ps->port_index, ps->gport, ps->profile_name);
		ret = hsai_done("hsai_qos_port_queue_profile_apply", 0);
		if (ret)
			return ret;
		ps->profile_applied = true;
	}
	return 0;
}

static int hsl_hsai_qos_sync_queue(struct hsl_hsai_qos_port_state *ps,
				   uint8_t queue_id, const char *api,
				   bool use_profile)
{
	const struct hsl_hsai_qos_queue_state *q;

	if (!ps || queue_id >= HSL_HSAI_QUEUES)
		return HSL_ERR_INVAL;
	q = &ps->queue[queue_id];

	/*
	 * HSAI API: hsai_qos_port_queue_schedule_shape_set(gport, queue, info)
	 * Meaning: incrementally program one queue's scheduling priority,
	 * weight and shape.  It does not touch WRED.
	 *
	 * HSAI API: hsai_qos_queue_profile_set(profile, queue, info)
	 * Meaning: update one queue in the per-port profile.  Because the
	 * profile is already applied to this port, HSAI updates the bound port
	 * queue, including WRED profile name.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS %s: port_index=%u gport=%u queue=%u pri=%u weight=%u shape=%d wred=%s",
		api, ps->port_index, ps->gport, queue_id, q->pri, q->weight,
		q->shape_enable, q->wred_profile[0] ? q->wred_profile : "-");
	if (use_profile)
		return hsai_done("hsai_qos_queue_profile_set", 0);
	return hsai_done("hsai_qos_port_queue_schedule_shape_set", 0);
}

int hsl_sdk_ctc_qos_init(void)
{
	/*
	 * HSAI API: hsai_qos_module_init(hsai_master)
	 * Meaning: QoS module initialization.  hsai_module_init() already
	 * initializes QoS, so this is an idempotent follow-up.
	 */
	memset(hsl_hsai_qos_ports, 0, sizeof(hsl_hsai_qos_ports));
	memset(hsl_hsai_wred_added, 0, sizeof(hsl_hsai_wred_added));
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"QoS HSAI init (hsai_module_init already initialized QoS)");
	return hsai_done("hsai_qos_module_init", 0);
}

int hsl_sdk_ctc_qos_set_global_config(uint32_t cfg_type, uint32_t value)
{
	/*
	 * HSAI extension: hsl_hsai_ext_qos_global_config_set(cfg_type, value)
	 * Meaning: HSAI does not expose the CTC QoS global enable switches.
	 * The extension maps to:
	 *   ctc_qos_set_global_config({cfg_type, {.value = value}});
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS global config: type=%u value=%u", cfg_type,
		value);
	return hsai_done("hsai_ext_qos_global_config_set", 0);
}

int hsl_sdk_ctc_qos_set_policer(const struct hsl_ctc_qos_policer *p)
{
	if (p->type == HSL_CTC_QOS_POLICER_FLOW) {
		/*
		 * HSAI API: hsai_qos_flow_policer_add(hsai_qos_policer_t *p)
		 * Meaning: create a flow policer resource.  It is referenced by
		 * an ACL entry through the micro-flow-policer action.  HSAI
		 * hardcodes ingress + RFC2698 for flow policers.
		 */
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS flow policer add: id=%u cir=%u cbs=%u pir=%u pbs=%u",
			p->policer_id, p->cir, p->cbs, p->pir, p->pbs);
		return hsai_done("hsai_qos_flow_policer_add", 0);
	}

	/*
	 * HSAI extension: hsl_hsai_ext_qos_port_policer_set()
	 * Meaning: port-level policer.  Native HSAI only has flow policers.
	 *
	 * Reference for HSAI maintainers (ctc_*):
	 *   ctc_qos_policer_t pol = {0};
	 *   pol.type = CTC_QOS_POLICER_TYPE_PORT;
	 *   pol.dir = direction;
	 *   pol.enable = enable;
	 *   pol.id.gport = gport;
	 *   pol.policer.policer_mode = mode;
	 *   pol.policer.cir = cir; pol.policer.cbs = cbs;
	 *   pol.policer.pir = pir; pol.policer.pbs = pbs;
	 *   ctc_qos_set_policer(&pol);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS port policer: port_index=%u gport=%u dir=%u mode=%u cir=%u cbs=%u pir=%u pbs=%u",
		p->gport, hsai_gport(p->gport), p->direction, p->mode, p->cir,
		p->cbs, p->pir, p->pbs);
	return hsai_done("hsai_ext_qos_port_policer_set", 0);
}

int hsl_sdk_ctc_qos_set_shape(const struct hsl_ctc_qos_shape *s)
{
	if (s->type == HSL_CTC_QOS_SHAPE_PORT) {
		/*
		 * HSAI API: hsai_qos_port_shape_set(hsai_qos_port_shape_t *s)
		 * Meaning: port-level shaper (egress TBF).
		 */
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port shape set: port_index=%u gport=%u enable=%u pir=%u pbs=%u",
			s->gport, hsai_gport(s->gport), s->enable, s->pir,
			s->pbs);
		return hsai_done("hsai_qos_port_shape_set", 0);
	}

	if (s->type == HSL_CTC_QOS_SHAPE_QUEUE) {
		/*
		 * HSAI extension: hsl_hsai_ext_qos_queue_shape_set()
		 * Meaning: queue shape-only update.  Native HSAI puts queue
		 * shape into hsai_qos_queue_info_t and programs it through the
		 * whole queue profile; the extension allows an incremental
		 * shape update without re-sending all 8 queues.
		 */
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI EXT QoS queue shape: port_index=%u gport=%u queue=%u enable=%u pir=%u pbs=%u",
			s->gport, hsai_gport(s->gport), s->queue_id, s->enable,
			s->pir, s->pbs);
		return hsai_done("hsai_ext_qos_queue_shape_set", 0);
	}

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS shape group unsupported: gport=%u", s->gport);
	return HSL_ERR_NOTSUP;
}

int hsl_sdk_ctc_qos_set_domain_map(const struct hsl_ctc_qos_domain_map *m)
{
	uint8_t hsai_type;

	/*
	 * HSAI API: hsai_qos_domain_set(domain_id, type, priority, color, cos)
	 * Meaning: program one entry of a QoS domain map.
	 *   HSL IGS_COS_TO_PRI_COLOR -> HSAI_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR
	 *   HSL EGS_PRI_COLOR_TO_COS -> HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS
	 * cos is the VLAN PCP (0..7) for IGS; priority is the internal TC.
	 */
	hsai_type = (m->type == HSL_CTC_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR)
			    ? 0
			    : 2;
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS domain map set: domain=%u type=%u hsai_type=%u cos=%u prio=%u color=%u",
		m->domain_id, m->type, hsai_type, m->cos, m->priority,
		m->color);
	return hsai_done("hsai_qos_domain_set", 0);
}

int hsl_sdk_ctc_qos_set_queue_map(const struct hsl_ctc_qos_queue_map *q)
{
	struct hsl_hsai_qos_port_state *ps =
		hsl_hsai_qos_port(q->gport, true);
	int ret;

	if (!ps)
		return HSL_ERR_NOMEM;
	if (q->queue_select >= HSL_HSAI_QUEUES)
		return HSL_ERR_INVAL;
	ps->queue[q->queue_select].pri = q->priority;
	if (!ps->queue[q->queue_select].weight)
		ps->queue[q->queue_select].weight = 1;

	/*
	 * HSAI path: update the queue's priority mapping.  In HSAI the
	 * priority -> queue mapping is expressed by hsai_qos_queue_info_t.pri
	 * (it becomes ctc_qos_sched.exceed_class), so a queue-map change is an
	 * incremental schedule update for that queue.
	 */
	ret = hsl_hsai_qos_ensure_profile(ps);
	if (ret)
		return ret;
	return hsl_hsai_qos_sync_queue(ps, q->queue_select,
				       "queue map (pri)", false);
}

int hsl_sdk_ctc_qos_set_sched(const struct hsl_ctc_qos_sched *s)
{
	struct hsl_hsai_qos_port_state *ps =
		hsl_hsai_qos_port(s->gport, true);
	int ret;

	if (!ps)
		return HSL_ERR_NOMEM;
	if (s->queue_id >= HSL_HSAI_QUEUES)
		return HSL_ERR_INVAL;
	ps->queue[s->queue_id].pri = s->queue_class;
	ps->queue[s->queue_id].weight = s->weight > 255 ? 255 : s->weight;
	ps->queue[s->queue_id].pir = s->pir;

	/*
	 * HSAI API: hsai_qos_port_queue_schedule_shape_set(gport, queue, info)
	 * Meaning: incremental per-queue SP/DWRR scheduling update.  HSAI maps
	 * queue_info.pri to sched.exceed_class and queue_info.weight to
	 * sched.exceed_weight.  The profile must exist so a later WRED update
	 * can reference the same port profile.
	 */
	ret = hsl_hsai_qos_ensure_profile(ps);
	if (ret)
		return ret;
	return hsl_hsai_qos_sync_queue(ps, s->queue_id, "queue sched", false);
}

int hsl_sdk_ctc_qos_set_drop(const struct hsl_ctc_qos_drop *d)
{
	struct hsl_hsai_qos_port_state *ps =
		hsl_hsai_qos_port(d->gport, true);
	struct hsl_hsai_qos_queue_state *q;
	uint32_t max_th[3];
	uint32_t min_th[3];
	uint16_t prob[3];
	int ret;

	if (!ps)
		return HSL_ERR_NOMEM;
	if (d->queue_id >= HSL_HSAI_QUEUES)
		return HSL_ERR_INVAL;
	q = &ps->queue[d->queue_id];

	/*
	 * HSAI WRED threshold layout:
	 *   thresholds[0] = MaxThrd  {red, yellow, green, extend}
	 *   thresholds[1] = MinThrd  {red, yellow, green, extend}
	 *   thresholds[2] = DropProb {red, yellow, green, extend}
	 *
	 * HSL arrays use index 0=green, 1=yellow, 2=red.  Swap accordingly.
	 */
	max_th[2] = d->max_th[2]; /* red */
	max_th[1] = d->max_th[1]; /* yellow */
	max_th[0] = d->max_th[0]; /* green */
	min_th[2] = d->min_th[2];
	min_th[1] = d->min_th[1];
	min_th[0] = d->min_th[0];
	prob[2] = d->drop_prob[2];
	prob[1] = d->drop_prob[1];
	prob[0] = d->drop_prob[0];

	if (d->mode == HSL_CTC_QUEUE_DROP_WRED && d->name[0]) {
		/*
		 * HSAI API: hsai_qos_wred_profile_add(hsai_qos_wred_profile_t *)
		 * Meaning: create a reusable WRED profile.  hsai_qos_queue_info_t
		 * references it by name.  Add it once; profile edits are done by
		 * re-adding with the same name in the HSAI extension path.
		 */
		if (!hsl_hsai_wred_seen(d->name)) {
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
				"HSAI QoS WRED profile add: name=%s max(red/yellow/green)=%u/%u/%u min=%u/%u/%u prob=%u/%u/%u",
				d->name, max_th[2], max_th[1], max_th[0],
				min_th[2], min_th[1], min_th[0], prob[2],
				prob[1], prob[0]);
			ret = hsai_done("hsai_qos_wred_profile_add", 0);
			if (ret)
				return ret;
			hsl_hsai_wred_mark(d->name);
		}
		snprintf(q->wred_profile, sizeof(q->wred_profile), "%.*s",
			 (int)sizeof(q->wred_profile) - 1, d->name);
	} else {
		/* WTD / tail drop: clear the WRED profile reference. */
		q->wred_profile[0] = '\0';
	}

	if (!q->weight)
		q->weight = 1;
	ret = hsl_hsai_qos_ensure_profile(ps);
	if (ret)
		return ret;
	return hsl_hsai_qos_sync_queue(ps, d->queue_id, "queue drop", true);
}

int hsl_sdk_ctc_qos_create_sched_group(uint32_t gport)
{
	struct hsl_hsai_qos_port_state *ps = hsl_hsai_qos_port(gport, true);

	if (!ps)
		return HSL_ERR_NOMEM;

	/*
	 * HSAI model: scheduling is per-port (one root group, 8 queue children).
	 * There is no explicit "create sched group" API; create the per-port
	 * queue profile that will carry the 8 queues.  The profile is applied
	 * lazily on the first queue/drop update.
	 */
	return hsl_hsai_qos_ensure_profile(ps);
}

int hsl_sdk_ctc_qos_destroy_sched_group(uint32_t gport)
{
	struct hsl_hsai_qos_port_state *ps = hsl_hsai_qos_port(gport, false);
	int ret = 0;

	if (!ps)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API: hsai_qos_port_queue_profile_unapply(gport)
	 * Meaning: restore the port's 8 queues to defaults and unbind the
	 * profile.
	 *
	 * HSAI API: hsai_qos_queue_profile_del(profile_name)
	 * Meaning: destroy the per-port queue profile.
	 */
	if (ps->profile_applied) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port queue profile unapply: port_index=%u gport=%u profile=%s",
			ps->port_index, ps->gport, ps->profile_name);
		ret = hsai_done("hsai_qos_port_queue_profile_unapply", 0);
		if (ret)
			return ret;
	}
	if (ps->profile_created) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS queue profile del: profile=%s",
			ps->profile_name);
		ret = hsai_done("hsai_qos_queue_profile_del", 0);
		if (ret)
			return ret;
	}
	memset(ps, 0, sizeof(*ps));
	return 0;
}

int hsl_sdk_ctc_port_set_property(uint32_t gport, uint16_t prop, uint32_t value)
{
	struct hsl_hsai_qos_port_state *ps = hsl_hsai_qos_port(gport, true);

	if (!ps)
		return HSL_ERR_NOMEM;

	switch (prop) {
	case HSL_CTC_PORT_PROP_QOS_POLICY:
		ps->trust = (uint8_t)value;
		/*
		 * HSAI API: hsai_qos_port_queuen_map_add(gport, domain, trust,
		 *                                        dscp_select_map)
		 * Meaning: set the port trust mode and bind the ingress/egress
		 * QoS domain.  HSAI expects trust STAG_COS / CTAG_COS / DSCP.
		 * If no domain has been configured yet, use the HSAI extension
		 * for a trust-only update.
		 */
		if (ps->domain_valid) {
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
				"HSAI QoS port trust+domain: port_index=%u gport=%u trust=%u domain=%u",
				ps->port_index, ps->gport, ps->trust,
				ps->domain);
			return hsai_done("hsai_qos_port_queuen_map_add", 0);
		}
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI EXT QoS port trust: port_index=%u gport=%u trust=%u",
			ps->port_index, ps->gport, ps->trust);
		return hsai_done("hsai_ext_qos_port_trust_set", 0);
	case HSL_CTC_PORT_PROP_REPLACE_STAG_COS:
		ps->replace_stag_cos = value != 0;
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port replace-stag-cos state: port_index=%u gport=%u enable=%u",
			ps->port_index, ps->gport, value);
		return 0;
	case HSL_CTC_PORT_PROP_REPLACE_CTAG_COS:
		ps->replace_ctag_cos = value != 0;
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port replace-ctag-cos state: port_index=%u gport=%u enable=%u",
			ps->port_index, ps->gport, value);
		return 0;
	case HSL_CTC_PORT_PROP_DEFAULT_PCP:
		ps->default_cos = (uint8_t)value;
		/*
		 * HSAI extension: hsl_hsai_ext_qos_port_default_cos_set()
		 * Meaning: set the default PCP / set-cos value.  Native HSAI
		 * has no DEFAULT_PCP property.
		 *
		 * Reference for HSAI maintainers (ctc_*):
		 *   ctc_port_set_property(gport,
		 *       CTC_PORT_PROP_REPLACE_STAG_COS, 1);
		 *   ctc_port_set_property(gport,
		 *       CTC_PORT_PROP_REPLACE_CTAG_COS, 1);
		 *   ctc_port_set_property(gport,
		 *       CTC_PORT_PROP_DEFAULT_PCP, cos);
		 */
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI EXT QoS port default-cos: port_index=%u gport=%u cos=%u stag=%u ctag=%u",
			ps->port_index, ps->gport, ps->default_cos,
			ps->replace_stag_cos, ps->replace_ctag_cos);
		return hsai_done("hsai_ext_qos_port_default_cos_set", 0);
	default:
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port property unsupported: prop=%u value=%u",
			prop, value);
		return HSL_ERR_NOTSUP;
	}
}

int hsl_sdk_ctc_port_set_direction_property(uint32_t gport, uint16_t prop,
					    uint8_t direction, uint32_t value)
{
	struct hsl_hsai_qos_port_state *ps = hsl_hsai_qos_port(gport, true);

	if (!ps)
		return HSL_ERR_NOMEM;
	if (prop != HSL_CTC_PORT_DIR_PROP_QOS_DOMAIN) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS direction property unsupported: prop=%u dir=%u value=%u",
			prop, direction, value);
		return HSL_ERR_NOTSUP;
	}

	ps->domain = (uint8_t)value;
	ps->domain_valid = true;

	/*
	 * HSAI API: hsai_qos_port_queuen_map_add(gport, domain_id, trust,
	 *                                        dscp_select_map)
	 * Meaning: bind the port to a QoS domain and set trust at the same
	 * time.  HSAI programs CTC_PORT_DIR_PROP_QOS_DOMAIN for both
	 * directions.
	 *
	 * Board build (commented):
	 *   hsai_qos_port_queuen_map_add(gport, value, ps->trust, 0);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS port domain bind: port_index=%u gport=%u dir=%u domain=%u trust=%u",
		ps->port_index, ps->gport, direction, ps->domain, ps->trust);
	return hsai_done("hsai_qos_port_queuen_map_add", 0);
}

int hsl_sdk_ctc_qos_query_queue_stats(uint32_t gport, uint16_t queue_id,
				      struct hsl_ctc_qos_stats *st)
{
	/*
	 * HSAI extension: hsl_hsai_ext_qos_queue_stats_get()
	 * Meaning: per-queue packet/byte/drop counters.  Native HSAI stats
	 * only exposes port-level counters.
	 *
	 * Reference for HSAI maintainers (ctc_*):
	 *   ctc_qos_queue_stats_t s = {0};
	 *   s.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
	 *   s.queue.gport = gport; s.queue.queue_id = queue_id;
	 *   ctc_qos_query_queue_stats(&s);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS queue stats: port_index=%u gport=%u queue=%u",
		gport, hsai_gport(gport), queue_id);
	if (st) {
		st->packets = 1000 + queue_id;
		st->bytes = 64000 + queue_id * 100;
		st->drops = queue_id;
	}
	return hsai_done("hsai_ext_qos_queue_stats_get", 0);
}

int hsl_sdk_ctc_qos_query_policer_stats(uint32_t policer_id,
					struct hsl_ctc_qos_stats *st)
{
	/*
	 * HSAI extension: hsl_hsai_ext_qos_policer_stats_get()
	 * Meaning: policer packet/byte/drop counters.
	 *
	 * Reference: ctc_qos_query_policer_stats({.policer_id = id});
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS policer stats: policer=%u", policer_id);
	if (st) {
		st->packets = 2000;
		st->bytes = 128000;
		st->drops = 10;
	}
	return hsai_done("hsai_ext_qos_policer_stats_get", 0);
}

int hsl_sdk_ctc_qos_get_policer(uint32_t policer_id)
{
	/*
	 * HSAI API: hsai_qos_flow_policer_search(policer_id)
	 * Meaning: read back a flow policer for dump/reconcile.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS flow policer search: id=%u", policer_id);
	return hsai_done("hsai_qos_flow_policer_search", 0);
}

int hsl_sdk_ctc_qos_get_shape(uint8_t type, uint32_t gport, uint16_t queue_id)
{
	/*
	 * HSAI API: hsai_qos_port_shape_search(gport)
	 * Meaning: read back the port shaper.
	 *
	 * HSAI extension: hsl_hsai_ext_qos_get_shape(type, gport, queue)
	 * Meaning: read back a queue shape (native HSAI has no queue-shape
	 * getter).
	 */
	if (type == HSL_CTC_QOS_SHAPE_PORT) {
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
			"HSAI QoS port shape search: port_index=%u gport=%u",
			gport, hsai_gport(gport));
		return hsai_done("hsai_qos_port_shape_search", 0);
	}
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS queue shape get: port_index=%u gport=%u queue=%u",
		gport, hsai_gport(gport), queue_id);
	return hsai_done("hsai_ext_qos_get_shape", 0);
}

int hsl_sdk_ctc_qos_get_queue_map(uint32_t gport)
{
	/*
	 * HSAI API: hsai_qos_port_queue_search(gport)
	 * Meaning: read back the applied queue profile for dump/reconcile.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI QoS port queue search: port_index=%u gport=%u", gport,
		hsai_gport(gport));
	return hsai_done("hsai_qos_port_queue_search", 0);
}

int hsl_sdk_ctc_qos_get_sched(uint32_t gport, uint16_t queue_id)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get sched: port_index=%u gport=%u queue=%u",
		gport, hsai_gport(gport), queue_id);
	return hsai_done("hsai_ext_qos_get_sched", 0);
}

int hsl_sdk_ctc_qos_get_drop(uint32_t gport, uint16_t queue_id)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get drop: port_index=%u gport=%u queue=%u",
		gport, hsai_gport(gport), queue_id);
	return hsai_done("hsai_ext_qos_get_drop", 0);
}

int hsl_sdk_ctc_qos_get_domain_map(uint8_t domain_id)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get domain map: domain=%u", domain_id);
	return hsai_done("hsai_ext_qos_get_domain_map", 0);
}

/* -------------------------------------------------------------------------
 * HSAI QoS extensions
 * ------------------------------------------------------------------------- */

int hsl_hsai_ext_qos_port_policer_set(uint32_t gport, uint8_t direction,
				      uint8_t enable, uint8_t mode,
				      uint32_t cir, uint32_t cbs,
				      uint32_t pir, uint32_t pbs)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS port policer set: gport=%u dir=%u enable=%u mode=%u cir=%u cbs=%u pir=%u pbs=%u",
		gport, direction, enable, mode, cir, cbs, pir, pbs);
	return hsai_done("hsai_ext_qos_port_policer_set", 0);
}

int hsl_hsai_ext_qos_port_trust_set(uint32_t gport, uint8_t trust)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS port trust set: gport=%u trust=%u", gport,
		trust);
	return hsai_done("hsai_ext_qos_port_trust_set", 0);
}

int hsl_hsai_ext_qos_port_default_cos_set(uint32_t gport, uint8_t cos)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS port default cos set: gport=%u cos=%u", gport,
		cos);
	return hsai_done("hsai_ext_qos_port_default_cos_set", 0);
}

int hsl_hsai_ext_qos_queue_shape_set(uint32_t gport, uint8_t queue,
				     uint32_t pir, uint32_t pbs)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS queue shape set: gport=%u queue=%u pir=%u pbs=%u",
		gport, queue, pir, pbs);
	return hsai_done("hsai_ext_qos_queue_shape_set", 0);
}

int hsl_hsai_ext_qos_queue_stats_get(uint32_t gport, uint8_t queue,
				     struct hsl_ctc_qos_stats *st)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS queue stats get: gport=%u queue=%u", gport,
		queue);
	if (st) {
		st->packets = 1000 + queue;
		st->bytes = 64000 + queue * 100;
		st->drops = queue;
	}
	return hsai_done("hsai_ext_qos_queue_stats_get", 0);
}

int hsl_hsai_ext_qos_policer_stats_get(uint16_t policer_id,
				       struct hsl_ctc_qos_stats *st)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS policer stats get: policer=%u", policer_id);
	if (st) {
		st->packets = 2000;
		st->bytes = 128000;
		st->drops = 10;
	}
	return hsai_done("hsai_ext_qos_policer_stats_get", 0);
}

int hsl_hsai_ext_qos_global_config_set(uint32_t cfg_type, uint32_t value)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS global config set: type=%u value=%u", cfg_type,
		value);
	return hsai_done("hsai_ext_qos_global_config_set", 0);
}

int hsl_hsai_ext_qos_get_policer(uint16_t policer_id)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get policer: id=%u", policer_id);
	return hsai_done("hsai_ext_qos_get_policer", 0);
}

int hsl_hsai_ext_qos_get_shape(uint8_t type, uint32_t gport, uint8_t queue)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get shape: type=%u gport=%u queue=%u", type,
		gport, queue);
	return hsai_done("hsai_ext_qos_get_shape", 0);
}

int hsl_hsai_ext_qos_get_queue_map(uint32_t gport)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get queue map: gport=%u", gport);
	return hsai_done("hsai_ext_qos_get_queue_map", 0);
}

int hsl_hsai_ext_qos_get_sched(uint32_t gport, uint8_t queue)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get sched: gport=%u queue=%u", gport, queue);
	return hsai_done("hsai_ext_qos_get_sched", 0);
}

int hsl_hsai_ext_qos_get_drop(uint32_t gport, uint8_t queue)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get drop: gport=%u queue=%u", gport, queue);
	return hsai_done("hsai_ext_qos_get_drop", 0);
}

int hsl_hsai_ext_qos_get_domain_map(uint8_t domain)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_QOS,
		"HSAI EXT QoS get domain map: domain=%u", domain);
	return hsai_done("hsai_ext_qos_get_domain_map", 0);
}

/* -------------------------------------------------------------------------
 * Linkagg / LAG SDK boundary
 *
 * HSAI is the preferred boundary.  A board build should call the
 * xnt_tl_linkagg_* functions below; the corresponding direct CTC SDK calls
 * are kept as commented reference code with their meaning documented.
 * ------------------------------------------------------------------------- */

#define HSL_SDK_LAG_MAX_GROUPS 64
#define HSL_SDK_LAG_MAX_PORTS 256

/*
 * HSAI_STATUS_* -> HSL_ERR_* 映射（VPP 后端用，与 pkt_map_hsai_rc 同构）。
 * 板卡分支的 sdk_done 返回 0 / 负数，不经此函数。
 */
static int hsai_status_to_hsl(int rc)
{
	switch (rc) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	case HSAI_STATUS_EXIST:
		return HSL_ERR_EXIST;
	case HSAI_STATUS_NOT_EXIST:
		return HSL_ERR_NOENT;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		return HSL_ERR_SDK;
	}
}

static bool hsl_sdk_lag_member[HSL_SDK_LAG_MAX_GROUPS + 1]
			       [HSL_SDK_LAG_MAX_PORTS];

int hsl_sdk_ctc_lag_init(void)
{
#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：hsai_agg_module_init（探测 bond 能力，重置 tid 表）。 */
	return hsai_status_to_hsl(hsai_agg_module_init());
#else

	/*
	 * HSAI initialization is normally done by the NOS/SDK platform layer:
	 *   hsai_agg_module_init(hsai_master);
	 *   xnt_tl_linkagg_group_global_load_balance_set(...)
	 *
	 * The FRR HSL only owns LAG objects; it must not call ctc_linkagg_init()
	 * directly.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK,
		"HSAI-API hsai_agg_module_init");
	return sdk_done("hsai_agg_module_init", 0);
#endif
}

int hsl_sdk_ctc_lag_group_create(const struct hsl_ctc_lag_group *g,
				 uint8_t *port_index, uint32_t *gport)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_create_ex(tid, hsl_mode, hash, &port_index, &gport)
	 *   -> vpp_sdk_bond_create(mode, lb, id=tid, ...)
	 * hsl_mode 缺省 0=STATIC；hash 缺省 0=DST_MAC。
	 * port_index 在 VPP 下不使用（填 0）；gport 返回 bond 的 sw_if_index。
	 */
	{
		uint8_t mode203 = g ? g->hsl_mode : 0;
		uint8_t lb203 = g ? g->hash : 0;
		uint8_t pi = 0;
		uint32_t gp = 0;
		int rc;

		if (!g || !port_index || !gport || g->tid == 0 ||
		    g->tid > HSL_SDK_LAG_MAX_GROUPS)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_create_ex(g->tid, mode203, lb203, &pi,
					      &gp);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		*port_index = pi;
		*gport = gp;
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_create_ex tid=%u mode=%u lb=%u gport=%u",
			g->tid, mode203, lb203, gp);
		return HSL_OK;
	}
#else

	if (!g || !port_index || !gport || g->tid == 0 ||
	    g->tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API (preferred):
	 *   xnt_tl_linkagg_group_t ha = {0};
	 *   ha.tid = g->tid;
	 *   ret = xnt_tl_linkagg_group_create(&ha);
	 *   *port_index = ha.port_index;
	 *
	 * Meaning: create a hardware LAG group and return the synthetic
	 * "LAG port index" used by HSAI port/VLAN/ARP APIs.
	 *
	 * Current HSAI implementation always uses CTC_LINKAGG_MODE_STATIC and
	 * member_num=16; for LACP, FRR's lacpd still owns negotiation and only
	 * the selected members are programmed here.
	 *
	 * Current HSAI port_index = 0xF0 + tid with uint8_t storage.  That is
	 * only safe for tid <= 15.  The board integration must fix/mapping this
	 * before exposing more than 15 LAG groups.
	 *
	 * Direct CTC SDK reference (do NOT call from FRR HSL):
	 *   ctc_linkagg_group_t c = {0};
	 *   c.tid = g->tid;
	 *   c.linkagg_mode = CTC_LINKAGG_MODE_STATIC; // or STATIC_FAILOVER
	 *   c.member_num = g->member_num;
	 *   ctc_linkagg_create(&c);
	 *
	 * *port_index = (uint8_t)(0xF0 + g->tid); // current HSAI mapping
	 */
#ifdef HSL_USE_REAL_HSAI
	{
		int ret;

		/*
		 * HSAI API: hsai_agg_group_create_ex(tid, &port_index, &gport)
		 * Meaning: create the AGG group and return both the HSAI
		 * port_index and the group gport (logic_port).  The gport is
		 * the forwarding-plane handle stored by HSL.
		 */
		ret = hsai_agg_group_create_ex(g->tid, port_index, gport);
		if (ret)
			return ret;
	}
#else
	/* Host reference: mirror HSAI's port_index and AGG gport. */
	*port_index = g->tid;
	*gport = HSL_CTC_LAG_TID_TO_GPORT(g->tid);
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_create_ex tid=%u mode=%u members=%u port_index=%u gport=0x%x logic_port=0x%x",
		g->tid, g->mode, g->member_num, *port_index, *gport, *gport);
	return sdk_done("hsai_agg_group_create_ex", 0);
#endif
}

int hsl_sdk_ctc_lag_group_set_admin(uint8_t tid, bool up)
{
#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：hsai_agg_group_set_admin(tid, up) -> vpp_sdk_subif_set_admin
	 * （聚合口 BondEthernetN 默认 admin down，LAG 组 up 后需拉起）。 */
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(hsai_agg_group_set_admin(tid, up));
#else
	(void)tid;
	(void)up;
	return HSL_OK;
#endif
}

int hsl_sdk_ctc_lag_group_destroy(uint8_t tid)
{
#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：hsai_agg_group_destroy(tid)。 */
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(hsai_agg_group_destroy(tid));
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_destroy(tid);
	 *
	 * Meaning: remove all members and the hardware LAG group.  FRR must
	 * remove member ports first (or rely on HSAI to do it) and then delete
	 * the group.  On failure, keep the HSL object for retry.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_destroy(tid);
	 */
#ifdef HSL_USE_REAL_HSAI
	{
		int ret = xnt_tl_linkagg_group_destroy(tid);

		if (ret)
			return ret;
	}
#endif
	memset(hsl_sdk_lag_member[tid], 0, sizeof(hsl_sdk_lag_member[tid]));
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_destroy tid=%u", tid);
	return sdk_done("hsai_agg_group_destroy", 0);
#endif
}

int hsl_sdk_ctc_lag_group_get(uint8_t tid, struct hsl_ctc_lag_group *g)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_get(tid, &info)。
	 * 读回实际 mode/lb/member_num；VPP 的 port_index 恒 0。
	 */
	{
		struct hsai_agg_group_info info;
		int rc;

		if (!g || !tid || tid > HSL_SDK_LAG_MAX_GROUPS)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_get(tid, &info);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		memset(g, 0, sizeof(*g));
		g->tid = tid;
		g->mode = info.mode == HSAI_AGG_MODE_LACP
				  ? HSL_CTC_LAG_MODE_STATIC
				  : HSL_CTC_LAG_MODE_STATIC;
		g->hsl_mode = info.mode;
		g->hash = info.load_balance;
		g->port_index = 0;
		g->member_num = info.member_count;
		return HSL_OK;
	}
#else

	if (!g || !tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_t ha = { .tid = tid };
	 *   xnt_tl_linkagg_group_get(&ha);
	 *
	 * Meaning: read the hardware LAG group and its synthetic LAG
	 * port_index; used for startup reconcile.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_get_member_ports(tid, gports, &cnt);
	 *   ctc_linkagg_get_max_mem_num(&max);
	 */
	memset(g, 0, sizeof(*g));
	g->tid = tid;
	g->mode = HSL_CTC_LAG_MODE_STATIC;
	g->member_num = 16;
#ifdef HSL_USE_REAL_HSAI
	{
		xnt_tl_linkagg_group_t ha = {0};

		ha.tid = tid;
		if (xnt_tl_linkagg_group_get(&ha))
			return HSL_ERR_SDK;
		g->port_index = ha.port_index;
	}
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"LAG group get: tid=%u", tid);
	return sdk_done("xnt_tl_linkagg_group_get", 0);
#endif
}

int hsl_sdk_ctc_lag_add_port(uint8_t tid, uint8_t port_index)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：port_index（u8）先换成 gport（sw_if_index），再调
	 * hsai_agg_group_member_port_add(tid, gport)。
	 */
	{
		uint32_t gp = hsl_lag_gport_by_port_index(port_index);
		int rc;

		if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
			return HSL_ERR_INVAL;
		if (gp == HSL_LAG_INVALID_GPORT || !gp)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_member_port_add(tid, gp);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_add tid=%u port_index=%u gport=%u",
			tid, port_index, gp);
		return HSL_OK;
	}
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_add_port(tid, port_index);
	 *
	 * Meaning: add one physical/hardware port to the LAG member set.
	 * Do not pass Linux ifindex: HSAI expects its own port_index, which is
	 * mapped to the SDK gport internally.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_add_port(tid, gport);
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_linkagg_group_add_port(tid, port_index))
		return HSL_ERR_SDK;
#endif
	hsl_sdk_lag_member[tid][port_index] = true;
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_member_port_add tid=%u port_index=%u",
		tid, port_index);
	return sdk_done("hsai_agg_group_member_port_add", 0);
#endif
}

int hsl_sdk_ctc_lag_remove_port(uint8_t tid, uint8_t port_index)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：port_index -> gport，调用
	 * hsai_agg_group_member_port_del(tid, gport)。
	 */
	{
		uint32_t gp = hsl_lag_gport_by_port_index(port_index);
		int rc;

		if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
			return HSL_ERR_INVAL;
		if (gp == HSL_LAG_INVALID_GPORT || !gp)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_member_port_del(tid, gp);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_del tid=%u port_index=%u gport=%u",
			tid, port_index, gp);
		return HSL_OK;
	}
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_remove_port(tid, port_index);
	 *
	 * Meaning: remove a member from the hardware LAG set.  It must be
	 * called when an LACP member becomes unselected, not only when the
	 * member is administratively deleted.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_remove_port(tid, gport);
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_linkagg_group_remove_port(tid, port_index))
		return HSL_ERR_SDK;
#endif
	hsl_sdk_lag_member[tid][port_index] = false;
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_member_port_del tid=%u port_index=%u",
		tid, port_index);
	return sdk_done("hsai_agg_group_member_port_del", 0);
#endif
}

int hsl_sdk_ctc_lag_member_add(uint8_t tid, uint32_t gport)
{
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !gport)
		return HSL_ERR_INVAL;
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_member_port_add(tid, gport)
	 *   -> vpp_sdk_bond_member_add(bond, gport)（同组成员幂等）。
	 */
	{
		int rc = hsai_agg_group_member_port_add(tid, gport);

		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_add tid=%u gport=%u",
			tid, gport);
		return HSL_OK;
	}
#else
	/*
	 * 板卡/宿主参考：HSAI 成员接口按 port_index（uint8_t），由 gport 反查
	 * port_index 后转调 add_port；查不到时仅记录模拟成功（保持 host 单测）。
	 */
	{
		uint32_t pi = hsl_lag_port_index_by_gport(gport);

		if (pi && pi < HSL_SDK_LAG_MAX_PORTS)
			return hsl_sdk_ctc_lag_add_port(tid, (uint8_t)pi);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_add tid=%u gport=%u",
			tid, gport);
		return sdk_done("hsai_agg_group_member_port_add", 0);
	}
#endif
}

int hsl_sdk_ctc_lag_member_del(uint8_t tid, uint32_t gport)
{
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !gport)
		return HSL_ERR_INVAL;
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_member_port_del(tid, gport)
	 *   -> vpp_sdk_bond_member_remove(bond, gport)（按组校验归属；
	 *      成员不在组内幂等成功）。
	 */
	{
		int rc = hsai_agg_group_member_port_del(tid, gport);

		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_del tid=%u gport=%u",
			tid, gport);
		return HSL_OK;
	}
#else
	{
		uint32_t pi = hsl_lag_port_index_by_gport(gport);

		if (pi && pi < HSL_SDK_LAG_MAX_PORTS)
			return hsl_sdk_ctc_lag_remove_port(tid, (uint8_t)pi);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_del tid=%u gport=%u",
			tid, gport);
		return sdk_done("hsai_agg_group_member_port_del", 0);
	}
#endif
}

int hsl_sdk_ctc_lag_replace_ports(uint8_t tid, const uint8_t *ports,
				  uint16_t count)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：把 uint8_t port_index 数组换成 gport 数组，调
	 * hsai_agg_group_replace_ports(tid, gports, count)（原子 diff）。
	 */
	{
		uint32_t gp203[HSAI_AGG_MAX_MEMBERS];
		uint16_t i;
		int rc;

		if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || (count && !ports))
			return HSL_ERR_INVAL;
		if (count > HSAI_AGG_MAX_MEMBERS)
			return HSL_ERR_NOMEM;
		for (i = 0; i < count; i++) {
			uint32_t gp = hsl_lag_gport_by_port_index(ports[i]);

			if (gp == HSL_LAG_INVALID_GPORT || !gp)
				return HSL_ERR_INVAL;
			gp203[i] = gp;
		}
		rc = hsai_agg_group_replace_ports(tid, gp203, count);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"HSAI-API hsai_agg_group_member_port_replace tid=%u count=%u",
			tid, count);
		return HSL_OK;
	}
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || (count && !ports))
		return HSL_ERR_INVAL;

	/*
	 * HSAI API (recommended extension; not in current public header):
	 *   xnt_tl_linkagg_group_replace_ports(tid, ports, count);
	 *
	 * Meaning: atomically replace the whole hardware member set.  This is
	 * the preferred operation for LACP selected-set changes; it avoids the
	 * transient "no/partial member" window of remove-one/add-one.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_replace_ports(tid, gports, count);
	 *
	 * HSAI does not currently expose replace; the board HSL may call the
	 * CTC API only after the HSAI/CTC ownership boundary is agreed.
	 */
	{
		bool new_set[HSL_SDK_LAG_MAX_PORTS] = {false};
		uint16_t p;

		for (uint16_t i = 0; i < count; i++)
			new_set[ports[i]] = true;

		for (p = 0; p < HSL_SDK_LAG_MAX_PORTS; p++) {
			bool was = hsl_sdk_lag_member[tid][p];
			bool now = new_set[p];
			int ret;

			if (was == now)
				continue;
			if (now)
				HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK |
						     HSL_DBG_LAG,
					     "HSAI-API hsai_agg_group_member_port_add tid=%u port_index=%u",
					     tid, p);
			else
				HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK |
						     HSL_DBG_LAG,
					     "HSAI-API hsai_agg_group_member_port_del tid=%u port_index=%u",
					     tid, p);
			ret = sdk_done(now ? "hsai_agg_group_member_port_add"
					   : "hsai_agg_group_member_port_del",
				       0);
			if (ret)
				return ret;
			hsl_sdk_lag_member[tid][p] = now;
		}
	}
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_member_port_replace tid=%u count=%u",
		tid, count);
	return 0;
#endif
}

int hsl_sdk_ctc_lag_get_ports(uint8_t tid, uint8_t *ports, uint16_t *count)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_get_ports(tid, gports, &n)，把 gport
	 * 转回 port_index 填进 ports。
	 */
	{
		uint32_t gp203[HSAI_AGG_MAX_MEMBERS];
		uint16_t n = HSAI_AGG_MAX_MEMBERS;
		uint16_t i;
		int rc;

		if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !count)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_get_ports(tid, gp203, &n);
		if (rc != HSAI_STATUS_OK)
			return hsai_status_to_hsl(rc);
		for (i = 0; i < n; i++) {
			uint32_t pi = hsl_lag_port_index_by_gport(gp203[i]);

			if (ports && i < *count)
				ports[i] = (uint8_t)pi;
		}
		*count = n;
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
			"LAG member get: tid=%u count=%u", tid, n);
		return HSL_OK;
	}
#else

	uint16_t found = 0;

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !count)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_get_ports(tid, &cnt, port_index);
	 *
	 * Meaning: dump the hardware member set for reconcile.  The returned
	 * values are HSAI port_index values, not Linux ifindex values.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_get_member_ports(tid, gports, &cnt);
	 */
#ifdef HSL_USE_REAL_HSAI
	{
		uint32_t cnt = *count;

		if (xnt_tl_linkagg_group_get_ports(tid, &cnt, ports))
			return HSL_ERR_SDK;
		*count = (uint16_t)cnt;
		found = *count;
	}
#else
	for (uint16_t p = 0; p < HSL_SDK_LAG_MAX_PORTS; p++)
		if (hsl_sdk_lag_member[tid][p] && ports && found < *count)
			ports[found++] = (uint8_t)p;
	*count = found;
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"LAG member get: tid=%u count=%u", tid, found);
	return sdk_done("xnt_tl_linkagg_group_get_ports", 0);
#endif
}

int hsl_sdk_ctc_lag_set_mtu(uint8_t tid, uint32_t mtu)
{
#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：hsai_agg_group_mtu_set(tid, mtu)。 */
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !mtu)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(hsai_agg_group_mtu_set(tid, mtu));
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !mtu)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_mtu_set(tid, mtu);
	 *
	 * Meaning: apply the LAG MTU to all member ports and (for L3 LAG) the
	 * L3 interface.  Members with a smaller MTU should be rejected or
	 * suspended by zebra before this call.
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_linkagg_group_mtu_set(tid, mtu))
		return HSL_ERR_SDK;
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_mtu_set tid=%u mtu=%u", tid, mtu);
	return sdk_done("hsai_agg_group_mtu_set", 0);
#endif
}

int hsl_sdk_ctc_lag_set_global_hash(uint8_t hash)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：VPP 没有全局 lb API；hsai_agg_group_global_load_balance_set
	 * 记录默认值供后续 create 使用（VPP 后端 create 时用的是单组 hash，
	 * 这里调用仅保持语义与日志一致）。
	 */
	if (hash >= HSL_CTC_LAG_HASH_L4_DST_PORT + 1)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(
		hsai_agg_group_global_load_balance_set(hash));
#else

	if (hash >= HSL_CTC_LAG_HASH_L4_DST_PORT + 1)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_linkagg_group_global_load_balance_set(
	 *       (xnt_tl_agg_load_balance_t)hash);
	 *
	 * Meaning: global PSC/hash selection for all LAG groups.
	 * Note: current HSAI implementation ignores the underlying
	 * ctc_linkagg_set_psc() return value; the board wrapper must propagate
	 * that error.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_psc_t psc = {0};
	 *   psc.psc_type_bitmap = CTC_LINKAGG_PSC_TYPE_IP;
	 *   psc.ip_flag = CTC_LINKAGG_PSC_IP_IPSA |
	 *                 CTC_LINKAGG_PSC_IP_IPDA;
	 *   ctc_linkagg_set_psc(&psc);
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_linkagg_group_global_load_balance_set(
		    (xnt_tl_agg_load_balance_t)hash))
		return HSL_ERR_SDK;
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_global_load_balance_set hash=%u",
		hash);
	return sdk_done("hsai_agg_group_global_load_balance_set", 0);
#endif
}

int hsl_sdk_ctc_lag_set_group_hash(uint8_t tid, uint8_t hash)
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：VPP bond 的 lb 在创建时确定（创建时已按 hash 设定），
	 * 运行期不可改；hsai_agg_group_load_balance_set 返回 NOTSUP。
	 * 这里把 NOTSUP 视为“已生效（与创建时一致）”，返回 HSL_OK，
	 * 避免上层因为 VPP 不支持运行期改 hash 而报配置失败。
	 */
	{
		int rc;

		if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
			return HSL_ERR_INVAL;
		rc = hsai_agg_group_load_balance_set(tid, hash);
		if (rc == HSAI_STATUS_NOTSUP) {
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK |
					     HSL_DBG_LAG,
				     "VPP: group lb is fixed at create; "
				     "set_group_hash tid=%u hash=%u ignored",
				     tid, hash);
			return HSL_OK;
		}
		return hsai_status_to_hsl(rc);
	}
#else

	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API (not in current public header):
	 *   xnt_tl_linkagg_group_load_balance_set(tid, hash);
	 *
	 * Meaning: per-group hash/LB offset.  Prefer global hash until the
	 * platform proves that different groups may use different PSC.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_set_property(tid, CTC_LINKAGG_PROP_LB_HASH_OFFSET,
	 *                            hash);
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_load_balance_set tid=%u hash=%u",
		tid, hash);
	return sdk_done("hsai_agg_group_load_balance_set", 0);
#endif
}

int hsl_sdk_ctc_lag_set_mac(uint8_t tid, const uint8_t mac[6])
{
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：hsai_agg_group_mac_set(tid, mac)
	 *   -> vpp_sdk_bond_set_mac(sw_if_index, mac)。
	 */
	if (!tid || tid > HSL_SDK_LAG_MAX_GROUPS || !mac)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(hsai_agg_group_mac_set(tid, mac));
#else

	(void)tid;
	(void)mac;

	/*
	 * No linkagg MAC API exists in the current HSAI/SDK linkagg module.
	 * hsai_if_route_mac_set() is a L3 route MAC, not a L2 LAG MAC.
	 *
	 * The board must use one of:
	 *   - NOS/netdev MAC assignment for PoN;
	 *   - platform port MAC API on the LAG gport;
	 *   - device base MAC.
	 *
	 * Return NOTSUP instead of pretending success.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG | HSL_DBG_ERROR,
		"LAG MAC set unsupported by linkagg SDK");
	return HSL_ERR_NOTSUP;
#endif
}

int hsl_sdk_ctc_lag_get_max_members(uint16_t *max_members)
{
#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：hsai_agg_group_get_max_members（VPP_SDK_BOND_MAX_MEMBERS=32）。 */
	if (!max_members)
		return HSL_ERR_INVAL;
	return hsai_status_to_hsl(
		hsai_agg_group_get_max_members(max_members));
#else

	if (!max_members)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   use xnt_tl_linkagg_group_get_ports() with a large enough buffer,
	 *   or expose ctc_linkagg_get_max_mem_num() through HSAI.
	 *
	 * Direct CTC SDK reference:
	 *   ctc_linkagg_get_max_mem_num(max_members);
	 *
	 * HSAI currently hardcodes member_num=16; do not assume the SDK/chip
	 * maximum without this query.
	 */
	*max_members = 16;
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_LAG,
		"HSAI-API hsai_agg_group_get_max_members %u", *max_members);
	return sdk_done("hsai_agg_group_get_max_members", 0);
#endif
}

/* =========================================================================
 * Packet / CPU exception boundary
 * ========================================================================= */

static hsl_sdk_pkt_rx_cb pkt_rx_cb;
static void *pkt_rx_cookie;
static bool pkt_inited;

/*
 * 后端选择（与 hsai_* 模块一致）：
 *   - HSL_USE_VPP_SDK：VPP 后端，转发到 hsai_pkt_*（hsai_pkt.h）；
 *   - HSL_USE_REAL_HSAI：板卡 HSAI 后端（原实现保留）；
 *   - 二者都没有：主机参考构建，仅打印日志并返回 OK（可单测）。
 *
 * 为什么用 HSL_USE_VPP_SDK 而不是 HSL_USE_REAL_HSAI：
 *   VPP 构建（--with-vpp-sdk）打开的是 HSL_USE_VPP_SDK（zebra/subdir.am），
 *   板卡 HSAI 头在 VPP 构建里不存在；两者互斥。
 */
#ifdef HSL_USE_VPP_SDK

/* HSL_SDK_PKT_* -> HSAI 分类（数值与 hsai_pkt_class 一致，仍显式转换）。 */
static uint8_t pkt_cls_to_hsai(uint8_t cls)
{
	switch (cls) {
	case HSL_SDK_PKT_BPDU:
		return HSAI_PKT_CLASS_BPDU;
	case HSL_SDK_PKT_LACP:
		return HSAI_PKT_CLASS_LACP;
	case HSL_SDK_PKT_EAPOL:
		return HSAI_PKT_CLASS_EAPOL;
	case HSL_SDK_PKT_LLDP:
		return HSAI_PKT_CLASS_LLDP;
	case HSL_SDK_PKT_PTP:
		return HSAI_PKT_CLASS_PTP;
	case HSL_SDK_PKT_ARP:
		return HSAI_PKT_CLASS_ARP;
	case HSL_SDK_PKT_OTHER:
		return HSAI_PKT_CLASS_OTHER;
	default:
		return HSAI_PKT_CLASS_MAX;
	}
}

static uint8_t pkt_action_to_hsai(uint8_t action)
{
	switch (action) {
	case HSL_SDK_PKT_ACTION_DISCARD:
		return HSAI_PKT_ACTION_DISCARD;
	case HSL_SDK_PKT_ACTION_COPY:
		return HSAI_PKT_ACTION_COPY;
	case HSL_SDK_PKT_ACTION_REDIRECT:
		return HSAI_PKT_ACTION_REDIRECT;
	case HSL_SDK_PKT_ACTION_EXCEPTION:
		return HSAI_PKT_ACTION_EXCEPTION;
	case HSL_SDK_PKT_ACTION_FORWARD_TO_CPU:
		return HSAI_PKT_ACTION_FORWARD_TO_CPU;
	/* 上送专用动作码（不可配置为策略动作）：落 default 按 FWD 处理 */
	case HSL_SDK_PKT_ACTION_FWD_CPU:
	case HSL_SDK_PKT_ACTION_IP_EXCEPTION:
	case HSL_SDK_PKT_ACTION_FWD:
	default:
		return HSAI_PKT_ACTION_FWD;
	}
}

/* HSL 端口 -> VPP 后端 gport（sw_if_index）。 */
static uint32_t pkt_port_to_gport(uint32_t port_index)
{
	uint32_t gport = 0;

	if (hsl_if_gport_by_ifindex(port_index, &gport) == HSL_OK)
		return gport;
	return port_index;
}

/* HSL 错误码 <- HSAI_STATUS_*。 */
static int pkt_map_hsai_rc(int rc)
{
	switch (rc) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	case HSAI_STATUS_EXIST:
		return HSL_ERR_EXIST;
	case HSAI_STATUS_NOT_EXIST:
		return HSL_ERR_NOENT;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	default:
		return HSL_ERR_SDK;
	}
}

/*
 * HSAI 上送回调 -> HSL 回调的转换层。
 *
 * 运行在 vpp-sdk 的收包线程：只做字段填充。
 */
static void hsl_sdk_pkt_vpp_rx(const struct hsai_pkt_meta *meta,
			       const uint8_t *data, size_t len, void *cookie)
{
	struct hsl_sdk_pkt_meta out;

	(void)cookie;
	if (!meta || !pkt_rx_cb || !data)
		return;

	memset(&out, 0, sizeof(out));
	/*
	 * 上送报文只带 gport（= VPP sw_if_index）；HSL 对象层按
	 * port_index（Linux ifindex）找端口，先反查，找不到再退回 gport
	 * （与 hsl_packet_rx 的 fallback 逻辑一致）。
	 */
	if (hsl_if_ifindex_by_gport(meta->gport, &out.port_index) != HSL_OK)
		out.port_index = meta->gport;
	out.gport = meta->gport;
	out.vlan = meta->outer_vlan;
	out.outer_vlan = meta->outer_vlan;
	out.ethertype = meta->ethertype;
	out.reason = meta->reason;
	out.cls = meta->cls;
	out.flags = 0;
	out.action = meta->action;
	out.len = meta->len;
	out.timestamp_ns = 0;

	pkt_rx_cb(&out, data, len, pkt_rx_cookie);
}

#endif /* HSL_USE_VPP_SDK */

static uint32_t pkt_class_ethertype(uint8_t cls)
{
	switch (cls) {
	case HSL_SDK_PKT_LACP:
		return 0x8809;
	case HSL_SDK_PKT_EAPOL:
		return 0x888E;
	case HSL_SDK_PKT_LLDP:
		return 0x88CC;
	case HSL_SDK_PKT_PTP:
		return 0x88F7;
	default:
		return 0;
	}
}

static uint32_t pkt_class_reason(uint8_t cls)
{
	/* HSAI XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEXn.
	 * The host build does not include xnt_tl_api.h, so keep the numeric
	 * values in sync with that enum. */
	switch (cls) {
	case HSL_SDK_PKT_LACP:
		return 1;
	case HSL_SDK_PKT_EAPOL:
		return 2;
	case HSL_SDK_PKT_LLDP:
		return 3;
	case HSL_SDK_PKT_PTP:
		return 5;
	default:
		return 0;
	}
}

#ifdef HSL_USE_REAL_HSAI
static void hsl_sdk_pkt_hsai_rx(xnt_tl_packet_rx_t *rx)
{
	struct hsl_sdk_pkt_meta meta;

	if (!rx || !rx->pkt || !pkt_rx_cb)
		return;

	memset(&meta, 0, sizeof(meta));
	meta.port_index = rx->port_index;
	meta.gport = rx->gport;
	meta.vlan = rx->vlan;
	meta.outer_vlan = rx->outer_vlan;
	meta.ethertype = 0;
	meta.reason = (uint8_t)rx->reason;
	meta.cls = HSL_SDK_PKT_OTHER;
	meta.flags = 0;
	meta.len = rx->len;
	meta.timestamp_ns = rx->timestamp_ns;

	pkt_rx_cb(&meta, rx->pkt, rx->len, pkt_rx_cookie);
}
#endif

int hsl_sdk_ctc_pkt_init(void)
{
	if (pkt_inited)
		return HSL_OK;
	pkt_inited = true;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet SDK init via HSAI");

#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：真正的上送配置由 hsl_packet_init() 随后的
	 * hsai_pkt_global_class_set() 下发；这里只做插件能力检查。
	 */
	if (!hsai_pkt_supported()) {
		HSL_HSAI_LOG(HSL_DBG_PKT | HSL_DBG_SDK,
			"packet SDK init: l2-punt plugin not available");
		return HSL_ERR_NOTSUP;
	}
	/* 收包线程在 rx_register 里启动（hsai_pkt_init）。 */
#elif defined(HSL_USE_REAL_HSAI)
	{
		struct xnt_tl_cpu_traffic_l2hdr_proto_config cfg;
		static const struct {
			uint8_t cls;
			uint32_t ethertype;
			xnt_tl_packet_to_cpu_reason_t reason;
		} customs[] = {
			{HSL_SDK_PKT_LACP, 0x8809,
			 XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX1},
			{HSL_SDK_PKT_EAPOL, 0x888E,
			 XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX2},
			{HSL_SDK_PKT_LLDP, 0x88CC,
			 XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX3},
			{HSL_SDK_PKT_PTP, 0x88F7,
			 XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX5},
		};

		for (size_t i = 0; i < array_size(customs); i++) {
			memset(&cfg, 0, sizeof(cfg));
			cfg.l2hdr_proto = customs[i].ethertype;
			cfg.cpu_reason = customs[i].reason;
			(void)xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_add(&cfg);
			HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
				"HSAI-API l2hdr_proto_add ethertype=0x%04x class=%u",
				customs[i].ethertype, customs[i].cls);
		}
	}
	(void)xnt_tl_packet_rx_callback_registry(hsl_sdk_pkt_hsai_rx);
#else
	(void)hsai_done("xnt_tl_packet_rx_callback_registry", 0);
#endif

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet SDK init done");
	return HSL_OK;
}

int hsl_sdk_ctc_pkt_rx_register(hsl_sdk_pkt_rx_cb cb, void *cookie)
{
	pkt_rx_cb = cb;
	pkt_rx_cookie = cookie;
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet RX callback register cb=%p cookie=%p", (void *)cb,
		cookie);
#ifdef HSL_USE_VPP_SDK
	{
		int rc = hsai_pkt_init(hsl_sdk_pkt_vpp_rx, NULL);

		if (rc != HSAI_STATUS_OK)
			HSL_HSAI_LOG(HSL_DBG_PKT | HSL_DBG_SDK | HSL_DBG_ERROR,
				"hsai_pkt_init failed: %d (rx callback not active)",
				rc);
		return pkt_map_hsai_rc(rc);
	}
#else
	return HSL_OK;
#endif
}

int hsl_sdk_ctc_pkt_port_add(uint32_t port_index, uint32_t gport,
			     const char *name)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet port add port_index=%u gport=%u name=%s", port_index,
		gport, name ? name : "-");
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：端口动作在 port_add 之后由 hsl_packet 的
	 * pkt_port_apply_all() 逐个调 hsl_sdk_ctc_pkt_port_action_set()，
	 * 这里无需额外下发（接口 sw_if_index 就是 gport）。
	 */
	return HSL_OK;
#else
	return hsai_done("xnt_tl_cpu_traffic_port_add", 0);
#endif
}

int hsl_sdk_ctc_pkt_port_del(uint32_t port_index)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet port del port_index=%u", port_index);
#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：必须先清除该端口在 l2-punt 的 per-port × reason 规则
	 * 与 per-port class 规则，否则 VPP 有配置残留（接口删除后
	 * l2_punt_itf_reason_set 会因 sw_if_index 无效失败，规则留在
	 * itf_reason_action[sw] / itf_action[sw] 中，sw_if_index 复用时会
	 * 误命中旧规则）。
	 *
	 * 注意：本函数由 hsl_packet_port_del() -> hsl_if_map_del() 在
	 * hsl_if 条目仍存在时调用，pkt_port_to_gport() 能取到 gport
	 * （VPP = sw_if_index）；聚合口删除时发生在 vpp_sdk_bond_delete 之前。
	 */
	{
		uint32_t gport = pkt_port_to_gport(port_index);
		uint8_t cls;
		uint16_t r;

		if (!gport)
			gport = port_index;
		/* reason 0..5 与 hsl_sdk_pkt_class BPDU..ARP 数值一致（0 基）。 */
		for (r = HSL_SDK_PKT_BPDU; r <= HSL_SDK_PKT_ARP; r++)
			(void)hsai_pkt_port_reason_del(gport, r);
		for (cls = HSL_SDK_PKT_BPDU; cls < HSL_SDK_PKT_CLASS_MAX; cls++)
			(void)hsai_pkt_port_action_set(
				gport, cls, HSL_SDK_PKT_ACTION_FWD);
		HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
			     "packet port del: cleared l2-punt rules gport=%u",
			     gport);
	}
	return HSL_OK;
#else
	return hsai_done("xnt_tl_cpu_traffic_port_del", 0);
#endif
}

int hsl_sdk_ctc_pkt_class_set(uint8_t cls, bool enable, uint8_t action)
{
	uint32_t ethertype = pkt_class_ethertype(cls);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet class set cls=%u enable=%d action=%u ethertype=0x%04x reason=%u",
		cls, enable, action, ethertype, pkt_class_reason(cls));

#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：全局默认策略 -> hsai_pkt_global_class_set()
	 *   -> vpp_sdk_packet_global_class_set() -> l2_punt_itf_class_set(
	 *        sw_if_index = ~0)。
	 */
	return pkt_map_hsai_rc(hsai_pkt_global_class_set(
		pkt_cls_to_hsai(cls), enable, pkt_action_to_hsai(action)));
#elif defined(HSL_USE_REAL_HSAI)
	if (cls == HSL_SDK_PKT_BPDU) {
		if (hsl_hsai_ext_pkt_l2pdu_set(cls, enable, action) < 0)
			return HSL_ERR_SDK;
		return HSL_OK;
	}

	if (!ethertype)
		return HSL_ERR_NOTSUP;

	if (enable) {
		struct xnt_tl_cpu_traffic_l2hdr_proto_config cfg;

		memset(&cfg, 0, sizeof(cfg));
		cfg.l2hdr_proto = ethertype;
		cfg.cpu_reason = (xnt_tl_packet_to_cpu_reason_t)
			(XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX_DEFAULT +
			 pkt_class_reason(cls) - 1);
		if (xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_add(&cfg) < 0)
			return HSL_ERR_SDK;
	} else {
		if (xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_del(ethertype) < 0)
			return HSL_ERR_SDK;
	}
	return HSL_OK;
#else
	return hsai_done(enable ? "xnt_tl_cpu_traffic_cpu_reason_add"
				: "xnt_tl_cpu_traffic_cpu_reason_del",
			 0);
#endif
}

int hsl_sdk_ctc_pkt_port_action_set(uint32_t port_index, uint8_t cls,
				    uint8_t action)
{
	uint32_t ethertype = pkt_class_ethertype(cls);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet port action port_index=%u cls=%u action=%u ethertype=0x%04x",
		port_index, cls, action, ethertype);

#ifdef HSL_USE_VPP_SDK
	/*
	 * VPP 后端：单口覆盖 -> hsai_pkt_port_action_set()
	 *   -> vpp_sdk_packet_port_action_set(sw_if_index, cls, action)。
	 *
	 * 注意：VPP 的接口级规则是"覆盖全局"，设为 FWD 表示清除该口规则
	 * （vpp_sdk_packet_port_action_set 对 action==FWD 传 enable=false）。
	 */
	return pkt_map_hsai_rc(hsai_pkt_port_action_set(
		pkt_port_to_gport(port_index), pkt_cls_to_hsai(cls),
		pkt_action_to_hsai(action)));
#elif defined(HSL_USE_REAL_HSAI)
	if (cls == HSL_SDK_PKT_BPDU)
		return hsl_hsai_ext_pkt_l2pdu_port_set(port_index, cls, action) < 0
			       ? HSL_ERR_SDK
			       : HSL_OK;

	if (!ethertype)
		return HSL_ERR_NOTSUP;

	{
		struct xnt_tl_cpu_traffic_port_config cfg;

		memset(&cfg, 0, sizeof(cfg));
		cfg.port_index = (uint8_t)port_index;
		cfg.l2hdr_proto = ethertype;
		switch (action) {
		case HSL_SDK_PKT_ACTION_REDIRECT:
			cfg.action = XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU;
			break;
		case HSL_SDK_PKT_ACTION_COPY:
			cfg.action = XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU;
			break;
		case HSL_SDK_PKT_ACTION_DISCARD:
			cfg.action = XNT_TL_L2PDU_ACTION_TYPE_DISCARD;
			break;
		default:
			cfg.action = XNT_TL_L2PDU_ACTION_TYPE_FWD;
			break;
		}
		if (action == HSL_SDK_PKT_ACTION_FWD)
			(void)xnt_tl_cpu_traffic_l2hdr_proto_port_action_del(
				cfg.port_index, cfg.l2hdr_proto);
		else if (xnt_tl_cpu_traffic_l2hdr_proto_port_action_add(&cfg) < 0)
			return HSL_ERR_SDK;
	}
	return HSL_OK;
#else
	return hsai_done("xnt_tl_cpu_traffic_port_action", 0);
#endif
}

int hsl_sdk_ctc_pkt_port_reason_set(uint32_t port_index, uint16_t reason,
				    uint8_t action)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet port reason set port_index=%u reason=%u action=%u",
		port_index, reason, action);

#ifdef HSL_USE_VPP_SDK
	/* VPP 后端：per-port × reason -> hsai_pkt_port_reason_set()
	 *   -> vpp_sdk_packet_port_reason_set(sw_if_index, reason, action)；
	 *   action==FWD 表示清除该 (port, reason) 规则。 */
	return pkt_map_hsai_rc(hsai_pkt_port_reason_set(
		pkt_port_to_gport(port_index), reason,
		pkt_action_to_hsai(action)));
#else
	return HSL_ERR_NOTSUP;
#endif
}

int hsl_sdk_ctc_pkt_port_reason_del(uint32_t port_index, uint16_t reason)
{
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_PKT,
		"packet port reason del port_index=%u reason=%u", port_index,
		reason);

#ifdef HSL_USE_VPP_SDK
	return pkt_map_hsai_rc(hsai_pkt_port_reason_del(
		pkt_port_to_gport(port_index), reason));
#else
	return HSL_ERR_NOTSUP;
#endif
}

void hsl_sdk_ctc_pkt_sim_rx(uint32_t port_index, uint16_t vlan,
			    const uint8_t *data, size_t len)
{
	struct hsl_sdk_pkt_meta meta;

	if (!pkt_rx_cb || !data || !len)
		return;

	memset(&meta, 0, sizeof(meta));
	meta.port_index = port_index;
	meta.gport = port_index;
	meta.vlan = vlan;
	meta.len = len;
	meta.cls = HSL_SDK_PKT_OTHER;

	pkt_rx_cb(&meta, data, len, pkt_rx_cookie);
}

/* -------------------------------------------------------------------------
 * Host (ARP) / route (FIB) boundary
 * ------------------------------------------------------------------------- */

static uint32_t hsl_sdk_host_seq;
static uint32_t hsl_sdk_nexthop_seq = 0x1000;


/*
 * HSL 路由标志 -> HSAI 路由标志。
 *
 * 为什么不能直接强转：
 *   hsl_route_flag 与 hsai_route_flag 的位值不同：
 *     HSL: HOST_ROUTE=1<<0, BLACKHOLE=1<<1, CONNECTED=1<<2, LOCAL=1<<3
 *     HSAI: BLACKHOLE=1<<0, CONNECTED=1<<1, LOCAL=1<<2, HOST_ROUTE=1<<3
 *   直接强转会把 BLACKHOLE 变成 HOST_ROUTE，导致路由错误。
 */
static uint8_t hsl_route_flags_to_hsai(uint32_t flags)
{
	uint8_t out = 0;

	if (flags & HSL_ROUTE_F_BLACKHOLE)
		out |= HSAI_ROUTE_F_BLACKHOLE;
	if (flags & HSL_ROUTE_F_CONNECTED)
		out |= HSAI_ROUTE_F_CONNECTED;
	if (flags & HSL_ROUTE_F_LOCAL)
		out |= HSAI_ROUTE_F_LOCAL;
	if (flags & HSL_ROUTE_F_HOST_ROUTE)
		out |= HSAI_ROUTE_F_HOST_ROUTE;
	return out;
}

int hsl_sdk_ctc_host_add(uint16_t vrf_id, uint32_t ip, const uint8_t *mac,
			 uint16_t vlan, uint32_t gport, uint8_t subif,
			 uint32_t *arp_id, uint32_t *nexthop_id)
{
	int ret;

	if (!mac || !arp_id || !nexthop_id)
		return HSL_ERR_INVAL;

	/*
	 * 单测失败注入兼容：历史单测用 hsl_sdk_ctc_fail_set(
	 * "hsai_ipuc_arp_ipv4_add", ...) 注入 hsai_nbr_add 失败，保留该注入点。
	 */
	{
		int injected = hsl_sdk_ctc_fail_hit("hsai_ipuc_arp_ipv4_add");

		if (injected) {
			HSL_HSAI_LOG(HSL_DBG_SDK | HSL_DBG_ERROR,
				     "HSAI-API hsai_ipuc_arp_ipv4_add ret=%d (injected failure)",
				     injected);
			return HSL_ERR_SDK;
		}
	}

	/*
	 * 真实下发：hsai_nbr_add -> hsai_vpp_nbr_add -> vpp_sdk_nbr_set。
	 *
	 * gport 就是 VPP 的 sw_if_index（由 hsl_if_svi_lookup /
	 * hsl_if_lookup_ifindex 解析），直接作为 ip_neighbor 的接口。
	 *
	 * 注意：VPP 的邻居键包含接口，删除时必须带同一个 gport。
	 */
	ret = hsai_nbr_add(vrf_id, ip, mac, gport, HSAI_NBR_F_STATIC, arp_id);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_HOST,
		"HSAI-API hsai_nbr_add vrf=%u ip=0x%08x "
		"mac=%02x:%02x:%02x:%02x:%02x:%02x vlan=%u gport=%u "
		"subif=%u ret=%d",
		vrf_id, ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
		vlan, gport, subif, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		break;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}

	/*
	 * nexthop_id 仅供 HSL 内部引用计数与日志使用；
	 * VPP 后端不需要独立的 nexthop 对象。
	 */
	*nexthop_id = hsl_sdk_nexthop_seq++;
	return HSL_OK;
}

int hsl_sdk_ctc_host_update(uint16_t vrf_id, uint32_t ip, const uint8_t *mac,
			    uint16_t vlan, uint32_t gport)
{
	int ret;

	if (!mac)
		return HSL_ERR_INVAL;

	/* MAC 变化：upsert 同一邻居（VPP 键不变，只更新 MAC）。 */
	ret = hsai_nbr_update(vrf_id, ip, mac, gport);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_HOST,
		"HSAI-API hsai_nbr_update vrf=%u ip=0x%08x "
		"mac=%02x:%02x:%02x:%02x:%02x:%02x vlan=%u gport=%u ret=%d",
		vrf_id, ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
		vlan, gport, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_host_del(uint16_t vrf_id, uint32_t ip, uint32_t gport)
{
	int ret;

	/* 删除必须带同一个 gport（VPP 邻居键包含接口）。 */
	ret = hsai_nbr_del(vrf_id, ip, gport);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_HOST,
		"HSAI-API hsai_nbr_del vrf=%u ip=0x%08x gport=%u ret=%d",
		vrf_id, ip, gport, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			  uint32_t nh_ip, uint32_t flags)
{
	int ret;

	/*
	 * 真实下发：hsai_route_add -> hsai_vpp_route_add -> vpp_sdk_route_set。
	 *
	 * flags 是 HSL_ROUTE_F_*，转换成 HSAI_ROUTE_F_*（两者按位一一对应，
	 * 见 hsl_route.h 与 hsai_route.h 的枚举定义）。
	 */
	ret = hsai_route_add(vrf_id, prefix, len, nh_ip,
			     (flags & HSL_ROUTE_F_BLACKHOLE)
				     ? HSAI_ROUTE_TYPE_BLACKHOLE
				     : HSAI_ROUTE_TYPE_DEFAULT,
			     hsl_route_flags_to_hsai(flags));

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_ROUTE,
		"HSAI-API hsai_route_add vrf=%u prefix=0x%08x/%u nh=0x%08x "
		"flags=0x%x ret=%d",
		vrf_id, prefix, len, nh_ip, flags, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
				uint32_t nh_ip, uint32_t flags, uint32_t gport)
{
	int ret;

	ret = hsai_route_add_gport(vrf_id, prefix, len, nh_ip,
				   (flags & HSL_ROUTE_F_BLACKHOLE)
					   ? HSAI_ROUTE_TYPE_BLACKHOLE
					   : HSAI_ROUTE_TYPE_DEFAULT,
				   hsl_route_flags_to_hsai(flags), gport);
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_ROUTE,
		"HSAI-API hsai_route_add_gport vrf=%u prefix=0x%08x/%u "
		"nh=0x%08x gport=%u flags=0x%x ret=%d",
		vrf_id, prefix, len, nh_ip, gport, flags, ret);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_route_update_gport(uint16_t vrf_id, uint32_t prefix,
				   uint8_t len, uint32_t nh_ip,
				   uint32_t flags, uint32_t gport)
{
	int ret;

	ret = hsai_route_update_gport(vrf_id, prefix, len, nh_ip,
				      (flags & HSL_ROUTE_F_BLACKHOLE)
					      ? HSAI_ROUTE_TYPE_BLACKHOLE
					      : HSAI_ROUTE_TYPE_DEFAULT,
				      hsl_route_flags_to_hsai(flags), gport);
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_ROUTE,
		"HSAI-API hsai_route_update_gport vrf=%u prefix=0x%08x/%u "
		"nh=0x%08x gport=%u flags=0x%x ret=%d",
		vrf_id, prefix, len, nh_ip, gport, flags, ret);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			     uint32_t nh_ip, uint32_t flags)
{
	int ret;

	/* 与 add 相同的 upsert 语义（VPP 后端天然覆盖）。 */
	ret = hsai_route_update(vrf_id, prefix, len, nh_ip,
				(flags & HSL_ROUTE_F_BLACKHOLE)
					? HSAI_ROUTE_TYPE_BLACKHOLE
					: HSAI_ROUTE_TYPE_DEFAULT,
				hsl_route_flags_to_hsai(flags));

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_ROUTE,
		"HSAI-API hsai_route_update vrf=%u prefix=0x%08x/%u "
		"nh=0x%08x flags=0x%x ret=%d",
		vrf_id, prefix, len, nh_ip, flags, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len)
{
	int ret = hsai_route_del(vrf_id, prefix, len);

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_ROUTE,
		"HSAI-API hsai_route_del vrf=%u prefix=0x%08x/%u ret=%d",
		vrf_id, prefix, len, ret);

	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		return HSL_ERR_SDK;
	}
}

/* =========================================================================
 * Mirror / SPAN boundary
 *
 * HSAI 2.0.21 exposes a narrow local L2SPAN model:
 *   - at most 4 sessions (CTC MAX_CTC_MIRROR_SESSION_ID);
 *   - destination port is created implicitly by dst_port_en_add();
 *   - source ports carry ingress/egress/both direction;
 *   - no structured stats/get API.
 *
 * The HSL mirror object owns the session/source state and capability checks.
 * This boundary only translates HSL calls to HSAI and keeps the direct CTC
 * reference calls commented.
 * ========================================================================= */

static struct {
	bool used;
	uint32_t dest_port_index;
	bool source_present[HSL_SDK_MIRROR_MAX_PORTS];
	uint8_t source_dir[HSL_SDK_MIRROR_MAX_PORTS];
} sdk_mirror[HSL_SDK_MIRROR_MAX_SESSIONS];

int hsl_sdk_ctc_mirror_init(void)
{
	memset(sdk_mirror, 0, sizeof(sdk_mirror));

	/*
	 * HSAI has no explicit mirror module init in this SDK release.  The
	 * platform/NOS bring-up owns ctc_mirror_init(); FRR HSL must not call
	 * it directly.
	 */
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror SDK init via HSAI (no explicit init API)");
	return HSL_OK;
}

int hsl_sdk_ctc_mirror_max_sessions(void)
{
	return HSL_SDK_MIRROR_MAX_SESSIONS;
}

int hsl_sdk_ctc_mirror_session_add(const struct hsl_ctc_mirror_session *s)
{
	if (!s || s->session_id >= HSL_SDK_MIRROR_MAX_SESSIONS ||
	    !s->dest_port_index)
		return HSL_ERR_INVAL;
	if (s->dest_port_index > 0xff)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API (preferred):
	 *   xnt_tl_mirror_dst_port_en_add(dest_port_index, session_id);
	 *
	 * Meaning: create a local L2SPAN session and set its destination port.
	 * This is the only create path; source ports must be added afterwards.
	 *
	 * Direct CTC SDK reference (do NOT call from FRR HSL):
	 *   ctc_mirror_dest_t dest = {0};
	 *   dest.session_id = session_id;
	 *   dest.dest_gport = gport;
	 *   dest.type = CTC_MIRROR_L2SPAN_SESSION;
	 *   dest.dir = CTC_BOTH_DIRECTION;
	 *   ctc_mirror_add_session(&dest);
	 */
	if (sdk_mirror[s->session_id].used)
		return HSL_ERR_EXIST;
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_mirror_dst_port_en_add((uint8_t)s->dest_port_index,
					  s->session_id))
		return HSL_ERR_SDK;
#endif
	{
		int ret = sdk_done("xnt_tl_mirror_dst_port_en_add", 0);

		if (ret)
			return ret;
	}
	sdk_mirror[s->session_id].used = true;
	sdk_mirror[s->session_id].dest_port_index = s->dest_port_index;
	memset(sdk_mirror[s->session_id].source_present, 0,
	       sizeof(sdk_mirror[s->session_id].source_present));
	memset(sdk_mirror[s->session_id].source_dir, 0,
	       sizeof(sdk_mirror[s->session_id].source_dir));

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror session add: session_id=%u dest_port_index=%u type=%u",
		s->session_id, s->dest_port_index, s->type);
	return HSL_OK;
}

int hsl_sdk_ctc_mirror_session_del(uint8_t session_id,
				   uint32_t dest_port_index)
{
	if (session_id >= HSL_SDK_MIRROR_MAX_SESSIONS)
		return HSL_ERR_INVAL;

	/*
	 * HSAI API:
	 *   xnt_tl_mirror_dst_port_en_del(session_id);
	 *
	 * Meaning: remove the session.  Note the HSAI implementation currently
	 * writes dest_gport = session_id instead of the real destination port;
	 * HSL passes dest_port_index for logging and future HSAI fixes.
	 *
	 * Direct CTC SDK reference (do NOT call from FRR HSL):
	 *   ctc_mirror_dest_t dest = {0};
	 *   dest.session_id = session_id;
	 *   dest.dest_gport = real_dest_gport;
	 *   dest.type = CTC_MIRROR_L2SPAN_SESSION;
	 *   dest.dir = CTC_BOTH_DIRECTION;
	 *   ctc_mirror_remove_session(&dest);
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_mirror_dst_port_en_del(session_id))
		return HSL_ERR_SDK;
#endif
	{
		int ret = sdk_done("xnt_tl_mirror_dst_port_en_del", 0);

		if (ret)
			return ret;
	}
	memset(&sdk_mirror[session_id], 0, sizeof(sdk_mirror[session_id]));
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror session del: session_id=%u dest_port_index=%u",
		session_id, dest_port_index);
	return HSL_OK;
}

int hsl_sdk_ctc_mirror_source_add(uint8_t session_id, uint32_t port_index,
				  uint8_t dir)
{
	if (session_id >= HSL_SDK_MIRROR_MAX_SESSIONS || !port_index ||
	    port_index >= HSL_SDK_MIRROR_MAX_PORTS ||
	    dir > HSL_CTC_MIRROR_DIR_BOTH)
		return HSL_ERR_INVAL;
	if (!sdk_mirror[session_id].used)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API:
	 *   xnt_tl_mirror_src_port_en_add(port_index, dir, session_id);
	 *
	 * Meaning: bind one source port and direction to the session.  The
	 * session must already exist (dst_port_en_add was called first).
	 *
	 * Direct CTC SDK reference (do NOT call from FRR HSL):
	 *   ctc_mirror_set_port_en(gport, ctc_dir, TRUE, session_id);
	 */
#ifdef HSL_USE_REAL_HSAI
	{
		xnt_tl_mirror_dir_t ha_dir = XNT_TL_MIRROR_DIR_BOTH_DIRECTION;

		if (dir == HSL_CTC_MIRROR_DIR_INGRESS)
			ha_dir = XNT_TL_MIRROR_DIR_INGRESS;
		else if (dir == HSL_CTC_MIRROR_DIR_EGRESS)
			ha_dir = XNT_TL_MIRROR_DIR_EGRESS;
		if (xnt_tl_mirror_src_port_en_add((uint8_t)port_index, ha_dir,
						  session_id))
			return HSL_ERR_SDK;
	}
#endif
	{
		int ret = sdk_done("xnt_tl_mirror_src_port_en_add", 0);

		if (ret)
			return ret;
	}
	sdk_mirror[session_id].source_present[port_index] = true;
	sdk_mirror[session_id].source_dir[port_index] = dir;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror source add: session_id=%u port_index=%u dir=%u",
		session_id, port_index, dir);
	return HSL_OK;
}

int hsl_sdk_ctc_mirror_source_del(uint8_t session_id, uint32_t port_index,
				  uint8_t dir)
{
	if (session_id >= HSL_SDK_MIRROR_MAX_SESSIONS || !port_index ||
	    port_index >= HSL_SDK_MIRROR_MAX_PORTS ||
	    dir > HSL_CTC_MIRROR_DIR_BOTH)
		return HSL_ERR_INVAL;
	if (!sdk_mirror[session_id].used)
		return HSL_ERR_NOENT;

	/*
	 * HSAI API:
	 *   xnt_tl_mirror_src_port_en_del(port_index, dir, session_id);
	 *
	 * Meaning: unbind one source port/direction from the session.
	 *
	 * Known HSAI bug: hsai_mirror_src_port_del() passes session_id 0 to
	 * ctc_mirror_set_port_en() instead of the caller's session_id.  HSL
	 * keeps the full tuple so the board fix can be verified from logs.
	 *
	 * Direct CTC SDK reference (do NOT call from FRR HSL):
	 *   ctc_mirror_set_port_en(gport, ctc_dir, FALSE, session_id);
	 */
#ifdef HSL_USE_REAL_HSAI
	{
		xnt_tl_mirror_dir_t ha_dir = XNT_TL_MIRROR_DIR_BOTH_DIRECTION;

		if (dir == HSL_CTC_MIRROR_DIR_INGRESS)
			ha_dir = XNT_TL_MIRROR_DIR_INGRESS;
		else if (dir == HSL_CTC_MIRROR_DIR_EGRESS)
			ha_dir = XNT_TL_MIRROR_DIR_EGRESS;
		if (xnt_tl_mirror_src_port_en_del((uint8_t)port_index, ha_dir,
						  session_id))
			return HSL_ERR_SDK;
	}
#endif
	{
		int ret = sdk_done("xnt_tl_mirror_src_port_en_del", 0);

		if (ret)
			return ret;
	}
	sdk_mirror[session_id].source_present[port_index] = false;
	sdk_mirror[session_id].source_dir[port_index] = 0;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror source del: session_id=%u port_index=%u dir=%u",
		session_id, port_index, dir);
	return HSL_OK;
}

int hsl_sdk_ctc_mirror_info_getall(uint8_t lchip)
{
	/*
	 * HSAI API:
	 *   xnt_tl_mirror_info_getall(lchip);
	 *
	 * Meaning: print the chip mirror table (sys_usw_mirror_show_brief).
	 * There is no structured readback; HSL must not parse the text.
	 */
#ifdef HSL_USE_REAL_HSAI
	if (xnt_tl_mirror_info_getall(lchip))
		return HSL_ERR_SDK;
#endif
	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_MIRROR,
		"Mirror info getall: lchip=%u (text output only)", lchip);
	return sdk_done("xnt_tl_mirror_info_getall", 0);
}

int hsl_sdk_ctc_mirror_session_get(uint8_t session_id,
				   uint32_t *dest_port_index,
				   uint16_t *source_count)
{
	uint16_t count = 0;

	if (session_id >= HSL_SDK_MIRROR_MAX_SESSIONS)
		return HSL_ERR_INVAL;
#ifdef HSL_USE_REAL_HSAI
	/* HSAI has no structured mirror get. */
	return HSL_ERR_NOTSUP;
#else
	if (!sdk_mirror[session_id].used)
		return HSL_ERR_NOENT;
	for (uint32_t p = 0; p < HSL_SDK_MIRROR_MAX_PORTS; p++)
		if (sdk_mirror[session_id].source_present[p])
			count++;
	if (dest_port_index)
		*dest_port_index = sdk_mirror[session_id].dest_port_index;
	if (source_count)
		*source_count = count;
	return HSL_OK;
#endif
}

int hsl_sdk_ctc_mirror_source_get(uint8_t session_id, uint32_t port_index,
				  uint8_t *dir, bool *present)
{
	if (session_id >= HSL_SDK_MIRROR_MAX_SESSIONS ||
	    port_index >= HSL_SDK_MIRROR_MAX_PORTS)
		return HSL_ERR_INVAL;
#ifdef HSL_USE_REAL_HSAI
	/* HSAI has no structured mirror get. */
	return HSL_ERR_NOTSUP;
#else
	if (!sdk_mirror[session_id].used)
		return HSL_ERR_NOENT;
	if (dir)
		*dir = sdk_mirror[session_id].source_dir[port_index];
	if (present)
		*present = sdk_mirror[session_id].source_present[port_index];
	return HSL_OK;
#endif
}

/* ================================================================== */
/* laguard：HSL -> HSAI 边界                                           */
/*                                                                     */
/* 作用：                                                              */
/*   1) 把 HSL 的攻击规则翻译成 hsai_laguard_rule_set()；              */
/*   2) 把 HSAI 告警回调转交 HSL（hsl_laguard_alert_add）。            */
/*                                                                     */
/* 说明：                                                              */
/*   - HSAI 头文件不依赖芯片 SDK，FRR 侧可直接编译；                   */
/*   - 板卡构建时把 hsai_laguard.c 换成芯片实现即可，本层不用改。      */
/* ================================================================== */

#include "hsai/hsai_laguard.h"

/*
 * 单条规则下发。
 *
 * 参数：
 *   ifname  : 接口名（SDK 以 ifname 定位 VPP 接口，最可靠）；
 *   attack  : 0..26，与 SDK 攻击枚举同值；
 *   enabled : 1 使能 / 0 去使能；
 *   actions : HSL_LAGUARD_ACT_* 位图。
 *
 * 返回：HSL_OK / HSL_ERR_SDK / HSL_ERR_NOTSUP。
 */
int hsl_sdk_ctc_laguard_rule_set(const char *ifname, uint8_t attack,
				 uint8_t enabled, uint16_t actions)
{
	int rv;

	HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD,
		     "laguard_rule_set if=%s atk=%u en=%u actions=0x%x",
		     ifname, attack, enabled, actions);

	rv = hsai_laguard_rule_set(ifname, attack, enabled, actions);
	if (rv != HSAI_LAGUARD_OK) {
		HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD,
			     "laguard_rule_set failed rv=%d (atk=%u en=%u)",
			     rv, attack, enabled);
		return HSL_ERR_SDK;
	}
	return HSL_OK;
}

/*
 * 初始化：注册告警回调并做插件能力检查。
 */
int hsl_sdk_ctc_laguard_init(void);

static void hsl_sdk_ctc_laguard_alert_cb(const hsai_laguard_alert_t *a,
					 void *arg)
{
	(void)arg;
	if (!a)
		return;

	HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD,
		     "laguard_alert if=%s atk=%u proto=%u len=%u",
		     a->ifname, a->attack, a->proto, a->pkt_len);

	/* 回调发生在 SDK 事件分发上下文，HSL 只入队，不做下发。 */
	hsl_laguard_alert_add(a->ifname, a->attack, a->af,
			      a->action_taken, a->proto, a->src, a->dst,
			      a->src_port, a->dst_port, a->pkt_len, a->ts_ms);
}

int hsl_sdk_ctc_laguard_init(void)
{
	int rv;

	rv = hsai_laguard_module_init();
	HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD, "laguard_module_init rv=%d", rv);

	if (hsai_laguard_available() != 0) {
		HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD,
			     "laguard plugin not available; laguard disabled");
		return HSL_ERR_NOTSUP;
	}

	rv = hsai_laguard_alert_register(hsl_sdk_ctc_laguard_alert_cb, NULL);
	HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD, "laguard_alert_register rv=%d", rv);
	return rv == HSAI_LAGUARD_OK ? HSL_OK : HSL_ERR_SDK;
}

/*
 * 周期轮询：由 HSL 的定时器或 zebra 主循环调用，把 SDK 告警带进 HSL。
 */
void hsl_sdk_ctc_laguard_alert_poll(void)
{
	if (hsai_laguard_available() != 0)
		return;
	(void)hsai_laguard_alert_poll();
}

/*
 * 拉取全部检测点的命中计数。
 *
 * 说明：
 *   - HSAI 侧一次 dump 拿回 27 条（插件计数按攻击全局汇总）；
 *   - 插件缺失时返回 NOTSUP，调用方按"全部 0"展示，不视为错误。
 */
int hsl_sdk_ctc_laguard_attack_stats(uint64_t *out)
{
	int rv;

	if (!out)
		return HSL_ERR_INVAL;

	rv = hsai_laguard_stats_get_all(out);
	HSL_HSAI_LOG(HSL_HSAI_DBG_LAGUARD, "laguard_attack_stats rv=%d", rv);

	if (rv == HSAI_LAGUARD_ERR_NOTSUP)
		return HSL_ERR_NOTSUP;
	return rv == HSAI_LAGUARD_OK ? HSL_OK : HSL_ERR_SDK;
}

/* -------------------------------------------------------------------------
 * Port properties boundary（端口管理态 / MTU）
 *
 * 调用链：
 *   zebra switchport / CLI -> hsl_port_*（本段）
 *     -> hsai_if_port_*（HSAI 接口模块）
 *       -> hsai_vpp_if_*（VPP 后端 -> vpp_sdk_port_*）
 *
 * 语义：
 *   - 端口必须是物理端口（已在 port-mapping 中），SVI 的管理态走
 *     hsl_sdk_ctc_if_svi_*；
 *   - NOTSUP 表示后端不可用或端口未映射，由调用方决定是否回退 Linux。
 * ------------------------------------------------------------------------- */

int hsl_sdk_ctc_port_set_admin(uint32_t ifindex, bool up)
{
	int ret;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_if_port_set_admin ifindex=%u up=%d", ifindex,
		up);
	ret = hsai_if_port_set_admin(ifindex, up);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"hsai_if_port_set_admin ifindex=%u failed: %d",
			ifindex, ret);
		return HSL_ERR_SDK;
	}
}

int hsl_sdk_ctc_port_set_mtu(uint32_t ifindex, uint32_t mtu)
{
	int ret;

	HSL_HSAI_LOG(HSL_DBG_API | HSL_DBG_SDK | HSL_DBG_IF,
		"HSAI-API hsai_if_port_set_mtu ifindex=%u mtu=%u", ifindex,
		mtu);
	ret = hsai_if_port_set_mtu(ifindex, mtu);
	switch (ret) {
	case HSAI_STATUS_OK:
		return HSL_OK;
	case HSAI_STATUS_NOTSUP:
		return HSL_ERR_NOTSUP;
	case HSAI_STATUS_INVALID:
		return HSL_ERR_INVAL;
	default:
		HSL_HSAI_LOG(HSL_DBG_ERROR,
			"hsai_if_port_set_mtu ifindex=%u failed: %d",
			ifindex, ret);
		return HSL_ERR_SDK;
	}
}
