// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet object layer implementation.
 */

#include "hsl_packet.h"
#include "hsl_packet_lacpd.h"
#include "hsl_packet_lldpd.h"
#include "hsl_if.h"

#include <arpa/inet.h>
#include <string.h>
#include <time.h>

/*
 * HSAI packet 边界（发包直连 hsai_pkt_tx，不再走 hsl_sdk_ctc_pkt_tx）。
 * hsai_pkt.h 内含 hsai.h；hsl_packet.c 在 VPP 构建下定义 HSL_USE_VPP_SDK。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_pkt.h"

static struct hsl_packet_port pkt_ports[HSL_PACKET_MAX_PORTS];
static struct hsl_packet_class_cfg pkt_classes[HSL_PKT_CLASS_MAX];
static struct {
	bool used;
	uint8_t cls;
	hsl_pkt_rx_cb cb;
	void *cookie;
} pkt_consumers[HSL_PACKET_MAX_CONSUMERS];
static struct hsl_packet_stats pkt_stats;
static hsl_pkt_tx_fn pkt_tx_fn;
static bool pkt_inited;
static uint8_t packet_switch_mode = HSL_PACKET_MODE_LINUX;
static hsl_pkt_kernel_send_fn kernel_send_fn;
static hsl_pkt_ip_exception_cb ip_exception_cb;
static void *ip_exception_cookie;

void hsl_packet_set_ip_exception_cb(hsl_pkt_ip_exception_cb cb, void *cookie)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	ip_exception_cb = cb;
	ip_exception_cookie = cookie;
}

void hsl_packet_set_tx_fn(hsl_pkt_tx_fn fn)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	pkt_tx_fn = fn;
}

void hsl_packet_set_switch_mode(uint8_t mode)
{
	packet_switch_mode = mode == HSL_PACKET_MODE_ASIC
				     ? HSL_PACKET_MODE_ASIC
				     : HSL_PACKET_MODE_LINUX;
}

uint8_t hsl_packet_switch_mode(void)
{
	return packet_switch_mode;
}

void hsl_packet_set_kernel_send_fn(hsl_pkt_kernel_send_fn fn)
{
	kernel_send_fn = fn;
}

int hsl_packet_kernel_send(const void *data, size_t len)
{
	HSL_ENTER(HSL_DBG_PKT, "len=%zu", len);
	if (!kernel_send_fn)
		return HSL_ERR_NOTSUP;
	if (!data || !len)
		return HSL_ERR_INVAL;
	return kernel_send_fn(data, len);
}

static uint64_t pkt_now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static uint8_t hsl_cls_to_sdk(uint8_t cls)
{
	switch (cls) {
	case HSL_PKT_CLASS_BPDU:
		return HSL_SDK_PKT_BPDU;
	case HSL_PKT_CLASS_LACP:
		return HSL_SDK_PKT_LACP;
	case HSL_PKT_CLASS_EAPOL:
		return HSL_SDK_PKT_EAPOL;
	case HSL_PKT_CLASS_LLDP:
		return HSL_SDK_PKT_LLDP;
	case HSL_PKT_CLASS_PTP:
		return HSL_SDK_PKT_PTP;
	case HSL_PKT_CLASS_ARP:
		return HSL_SDK_PKT_ARP;
	case HSL_PKT_CLASS_OTHER:
		return HSL_SDK_PKT_OTHER;
	default:
		return HSL_SDK_PKT_CLASS_MAX;
	}
}

/* HSL class（1 基）-> reason（0 基；OTHER 也按类映射到 6）。 */
static uint16_t hsl_cls_to_reason(uint8_t cls)
{
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_PKT_REASON_OTHER;
	return (uint16_t)(cls - 1);
}

static void hsl_packet_sdk_rx(const struct hsl_sdk_pkt_meta *meta,
			      const uint8_t *data, size_t len, void *cookie)
{
	(void)cookie;
	if (!meta)
		return;
	hsl_packet_rx_action(meta->port_index, data, len, meta->vlan,
			     meta->outer_vlan, meta->reason, meta->action);
}

const char *hsl_packet_class_str(uint8_t cls)
{
	switch (cls) {
	case HSL_PKT_CLASS_BPDU:
		return "bpdu";
	case HSL_PKT_CLASS_LACP:
		return "lacp";
	case HSL_PKT_CLASS_EAPOL:
		return "eapol";
	case HSL_PKT_CLASS_LLDP:
		return "lldp";
	case HSL_PKT_CLASS_PTP:
		return "ptp";
	case HSL_PKT_CLASS_ARP:
		return "arp";
	case HSL_PKT_CLASS_OTHER:
		return "other";
	default:
		return "unknown";
	}
}

const char *hsl_packet_action_str(uint8_t action)
{
	switch (action) {
	case HSL_PKT_ACTION_FWD:
		return "fwd";
	case HSL_PKT_ACTION_DISCARD:
		return "drop";
	case HSL_PKT_ACTION_COPY:
		return "copy";
	case HSL_PKT_ACTION_REDIRECT:
		return "redirect";
	case HSL_PKT_ACTION_EXCEPTION:
		return "exception";
	case HSL_PKT_ACTION_FORWARD_TO_CPU:
		return "forward-to-cpu";
	case HSL_PKT_ACTION_FWD_CPU:
		return "fwd-cpu";
	case HSL_PKT_ACTION_IP_EXCEPTION:
		return "ip-exception";
	default:
		return "unknown";
	}
}

struct hsl_packet_port *hsl_packet_port_lookup(uint32_t port_index)
{
	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++)
		if (pkt_ports[i].used && pkt_ports[i].port_index == port_index)
			return &pkt_ports[i];
	return NULL;
}

static struct hsl_packet_port *pkt_port_alloc(void)
{
	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++) {
		if (!pkt_ports[i].used) {
			memset(&pkt_ports[i], 0, sizeof(pkt_ports[i]));
			pkt_ports[i].used = true;
			memset(pkt_ports[i].reason_action,
			       HSL_PACKET_REASON_UNSET,
			       sizeof(pkt_ports[i].reason_action));
			return &pkt_ports[i];
		}
	}
	return NULL;
}

/*
 * 下发端口的默认 punt_policy（per-port class 动作）与 per-port reason 规则。
 *
 * 默认 punt_policy：全局 class 默认（pkt_classes[]）中每个 class 的动作都
 * 下发到端口（包括 enabled=false 的 class；disabled 的 class 动作按 FWD
 * 下发，等价于"不单独放行/上送"），保证端口创建即有完整的 per-port class
 * 规则（BPDU/LACP/EAPOL/LLDP/PTP=EXCEPTION、ARP=FWD、OTHER=FWD）。
 */
static void pkt_port_apply_all(struct hsl_packet_port *port)
{
	if (!port)
		return;
	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++) {
		uint8_t sdk_cls = hsl_cls_to_sdk(cls);
		uint8_t action;

		if (sdk_cls >= HSL_SDK_PKT_CLASS_MAX)
			continue;
		action = pkt_classes[cls].enabled ?
				       port->action[cls] :
				       HSL_PKT_ACTION_FWD;
		(void)hsl_sdk_ctc_pkt_port_action_set(port->port_index,
						      sdk_cls, action);
	}
	/* per-port reason 规则（显式配置的）一并下发。 */
	for (uint16_t r = 0; r < HSL_PACKET_REASON_MAX; r++) {
		uint8_t a = port->reason_action[r];

		if (a == HSL_PACKET_REASON_UNSET)
			continue;
		(void)hsl_sdk_ctc_pkt_port_reason_set(port->port_index, r,
						      a);
	}
}

/* hsl_if_walk 回调：hsl_packet_init 之后把已注册接口同步到 packet 端口。 */
static void pkt_port_if_walk_cb(const struct hsl_if_entry *entry, void *arg)
{
	(void)arg;
	if (!entry)
		return;
	if (!hsl_packet_port_lookup(entry->ifindex))
		(void)hsl_packet_port_add(entry->ifindex, entry->gport,
					  entry->name);
}

void hsl_packet_init(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (pkt_inited)
		return;

	/*
	 * 端口可能已在 hsl_if_map_add（zebra_hal_lib_init 加载 port-mapping /
	 * SVI）时提前注册：保留这些端口（不清空），只清 consumer/stats；
	 * 若没有任何预注册端口，再整体清零 pkt_ports 保证干净状态。
	 */
	{
		bool any_port = false;

		for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++)
			if (pkt_ports[i].used) {
				any_port = true;
				break;
			}
		if (!any_port)
			memset(pkt_ports, 0, sizeof(pkt_ports));
	}
	memset(pkt_consumers, 0, sizeof(pkt_consumers));
	memset(&pkt_stats, 0, sizeof(pkt_stats));

	for (uint8_t cls = 0; cls < HSL_PKT_CLASS_MAX; cls++) {
		pkt_classes[cls].enabled = false;
		pkt_classes[cls].action = HSL_PKT_ACTION_FWD;
	}

	/* The packet broker's first three protocol classes are the ones
	 * required by the switch control plane today. */
	/*
	 * 默认策略（用户确认：反向默认 —— 全局 ARP=FWD 不上送；协议报文
	 * 为 EXCEPTION（协议/异常上 CPU，reason_id 与原协议一致 0..5）；
	 * 三层口/SVI 的 ARP=EXCEPTION 由端口类型变化时 hsl_packet_port_role_update
	 * 逐口下发）。
	 */
	pkt_classes[HSL_PKT_CLASS_BPDU].enabled = true;
	pkt_classes[HSL_PKT_CLASS_BPDU].action = HSL_PKT_ACTION_EXCEPTION;
	pkt_classes[HSL_PKT_CLASS_LACP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_LACP].action = HSL_PKT_ACTION_EXCEPTION;
	pkt_classes[HSL_PKT_CLASS_EAPOL].enabled = true;
	pkt_classes[HSL_PKT_CLASS_EAPOL].action = HSL_PKT_ACTION_EXCEPTION;
	pkt_classes[HSL_PKT_CLASS_LLDP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_LLDP].action = HSL_PKT_ACTION_EXCEPTION;
	pkt_classes[HSL_PKT_CLASS_PTP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_PTP].action = HSL_PKT_ACTION_EXCEPTION;
	pkt_classes[HSL_PKT_CLASS_ARP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_ARP].action = HSL_PKT_ACTION_FWD;

	pkt_inited = true;
	(void)hsl_sdk_ctc_pkt_init();
	(void)hsl_sdk_ctc_pkt_rx_register(hsl_packet_sdk_rx, NULL);
	/*
	 * LACP 直连 lacpd 通道（hsl-lacp.sock）：创建本侧接收 socket，
	 * 供 lacpd 发来的 LACPDU 经 hsl_packet_send 走 HSAI/VPP 发出。
	 */
	(void)hsl_packet_lacpd_init();
	/* LLDP 直连 lldpd 通道（hsl-lldp.sock）。 */
	(void)hsl_packet_lldpd_init();

	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++) {
		if (!pkt_classes[cls].enabled)
			continue;
		(void)hsl_sdk_ctc_pkt_class_set(hsl_cls_to_sdk(cls), true,
						pkt_classes[cls].action);
	}

	/*
	 * 预注册端口（hsl_if_map_add 早于 packet init 时）：按当前 class 默认
	 * 重新下发端口 class 动作（per-port reason 规则保持不动），并把
	 * hsl_if 中尚未注册为 packet 端口的接口补注册（不触发角色规则，
	 * 角色规则仍由 hsl_vlan_port_apply / hsl_if_svi_create 下发）。
	 */
	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++) {
		if (!pkt_ports[i].used)
			continue;
		for (uint8_t cls = HSL_PKT_CLASS_BPDU;
		     cls < HSL_PKT_CLASS_MAX; cls++)
			pkt_ports[i].action[cls] = pkt_classes[cls].action;
		/* 同时补下发提前登记的 per-port reason 规则（如默认 L3 的 ARP）。 */
		pkt_port_apply_all(&pkt_ports[i]);
	}
	hsl_if_walk(pkt_port_if_walk_cb, NULL);

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT, "packet init");
}

void hsl_packet_fini(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	hsl_packet_lacpd_fini();
	hsl_packet_lldpd_fini();
	memset(pkt_ports, 0, sizeof(pkt_ports));
	memset(pkt_consumers, 0, sizeof(pkt_consumers));
	memset(&pkt_stats, 0, sizeof(pkt_stats));
	pkt_tx_fn = NULL;
	pkt_inited = false;
}

int hsl_packet_port_add(uint32_t port_index, uint32_t gport, const char *name)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port;

	if (!port_index)
		return HSL_ERR_INVAL;

	port = hsl_packet_port_lookup(port_index);
	if (!port) {
		port = pkt_port_alloc();
		if (!port)
			return HSL_ERR_NOMEM;
		port->port_index = port_index;
	}

	port->gport = gport;
	port->enabled = true;
	if (name)
		snprintf(port->name, sizeof(port->name), "%s", name);

	for (uint8_t cls = 0; cls < HSL_PKT_CLASS_MAX; cls++)
		port->action[cls] = pkt_classes[cls].action;

	(void)hsl_sdk_ctc_pkt_port_add(port_index, gport, name);
	pkt_port_apply_all(port);

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port add port_index=%u gport=%u name=%s", port_index,
		gport, name ? name : "-");
	return HSL_OK;
}

int hsl_packet_port_del(uint32_t port_index)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);

	if (!port)
		return HSL_ERR_NOENT;

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port del port_index=%u gport=%u", port_index,
		port->gport);
	(void)hsl_sdk_ctc_pkt_port_del(port_index);
	memset(port, 0, sizeof(*port));
	return HSL_OK;
}

int hsl_packet_port_rekey(uint32_t old_index, uint32_t new_index,
			  uint32_t gport, const char *name)
{
	HSL_ENTER(HSL_DBG_PKT, "old=%u new=%u", old_index, new_index);
	struct hsl_packet_port *port;

	if (!old_index || !new_index)
		return HSL_ERR_INVAL;
	port = hsl_packet_port_lookup(old_index);
	if (!port)
		return HSL_ERR_NOENT;
	if (old_index == new_index) {
		if (gport)
			port->gport = gport;
		if (name && name[0])
			snprintf(port->name, sizeof(port->name), "%s", name);
		return HSL_OK;
	}
	/*
	 * 目标键被其它端口占用时拒绝迁移，避免覆盖已有端口状态。
	 * 查找与迁移都在同一数组内完成，不改变其它槽位顺序。
	 */
	if (hsl_packet_port_lookup(new_index))
		return HSL_ERR_EXIST;

	port->port_index = new_index;
	if (gport)
		port->gport = gport;
	if (name && name[0])
		snprintf(port->name, sizeof(port->name), "%s", name);

	/*
	 * gport（转发面句柄）未变化，但 HSL 侧端口键已改变；按新 port_index
	 * 重新下发一次规则，保证 SDK 侧解析到的 gport 与本地状态一致。
	 */
	pkt_port_apply_all(port);

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port rekey old=%u new=%u gport=%u name=%s role=%u",
		old_index, new_index, port->gport,
		port->name[0] ? port->name : "-", port->role);
	return HSL_OK;
}

int hsl_packet_class_set(uint8_t cls, bool enable, uint8_t action)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;
	if (action >= HSL_PKT_ACTION_MAX)
		return HSL_ERR_INVAL;

	pkt_classes[cls].enabled = enable;
	pkt_classes[cls].action = action;

	{
		uint8_t sdk_cls = hsl_cls_to_sdk(cls);

		if (sdk_cls < HSL_SDK_PKT_CLASS_MAX)
			(void)hsl_sdk_ctc_pkt_class_set(sdk_cls, enable,
							action);
	}

	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++) {
		uint8_t sdk_cls = hsl_cls_to_sdk(cls);

		if (!pkt_ports[i].used)
			continue;
		pkt_ports[i].action[cls] = action;
		if (enable && sdk_cls < HSL_SDK_PKT_CLASS_MAX)
			(void)hsl_sdk_ctc_pkt_port_action_set(
				pkt_ports[i].port_index, sdk_cls, action);
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet class set cls=%s enable=%d action=%s",
		hsl_packet_class_str(cls), enable,
		hsl_packet_action_str(action));
	return HSL_OK;
}

int hsl_packet_class_get(uint8_t cls, struct hsl_packet_class_cfg *cfg)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX || !cfg)
		return HSL_ERR_INVAL;
	*cfg = pkt_classes[cls];
	return HSL_OK;
}

int hsl_packet_port_action_set(uint32_t port_index, uint8_t cls,
			       uint8_t action)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);

	if (!port)
		return HSL_ERR_NOENT;
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;
	if (action >= HSL_PKT_ACTION_MAX)
		return HSL_ERR_INVAL;

	port->action[cls] = action;
	(void)hsl_sdk_ctc_pkt_port_action_set(port_index, hsl_cls_to_sdk(cls),
					      action);
	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port action port=%u cls=%s action=%s", port_index,
		hsl_packet_class_str(cls), hsl_packet_action_str(action));
	return HSL_OK;
}

int hsl_packet_port_action_get(uint32_t port_index, uint8_t cls,
			       uint8_t *action)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);

	if (!port || !action)
		return HSL_ERR_NOENT;
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;
	*action = port->action[cls];
	return HSL_OK;
}

/*
 * per-port × reason 动作设置/清除/查询。
 *
 * reason 0..320；action 为 HSL_PKT_ACTION_*；action==FWD 表示清除该
 * (port, reason) 规则（回退端口 class 规则/全局默认）。
 */
int hsl_packet_port_reason_set(uint32_t port_index, uint16_t reason,
			       uint8_t action)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);

	if (!port)
		return HSL_ERR_NOENT;
	if (reason >= HSL_PACKET_REASON_MAX || action >= HSL_PKT_ACTION_MAX)
		return HSL_ERR_INVAL;

	if (action == HSL_PKT_ACTION_FWD) {
		port->reason_action[reason] = HSL_PACKET_REASON_UNSET;
		(void)hsl_sdk_ctc_pkt_port_reason_del(port_index, reason);
	} else {
		port->reason_action[reason] = action;
		(void)hsl_sdk_ctc_pkt_port_reason_set(port_index, reason,
						      action);
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port reason port=%u reason=%u action=%s", port_index,
		reason, hsl_packet_action_str(action));
	return HSL_OK;
}

int hsl_packet_port_reason_del(uint32_t port_index, uint16_t reason)
{
	return hsl_packet_port_reason_set(port_index, reason,
					  HSL_PKT_ACTION_FWD);
}

int hsl_packet_port_reason_get(uint32_t port_index, uint16_t reason,
			       uint8_t *action)
{
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);

	if (!port || !action)
		return HSL_ERR_NOENT;
	if (reason >= HSL_PACKET_REASON_MAX)
		return HSL_ERR_INVAL;
	if (port->reason_action[reason] == HSL_PACKET_REASON_UNSET)
		return HSL_ERR_NOENT;
	*action = port->reason_action[reason];
	return HSL_OK;
}

/*
 * 端口类型变化 -> HSL 下发 per-port reason 规则（用户确认的规则表）：
 *   L2（纯二层口）      ：ARP=FWD（不上送）；BPDU/LACP/EAPOL/LLDP/PTP=EXCEPTION；
 *   L3（三层物理口）    ：ARP=EXCEPTION；L2 协议=FWD；
 *   SVI（BVI）          ：ARP=EXCEPTION；
 *   SVI_MEMBER（成员口）：ARP=EXCEPTION；L2 协议=EXCEPTION。
 * 规则写入端口 reason 表并下发到 SDK/HSAI/VPP（l2_punt_itf_reason_set）。
 */
static void pkt_port_set_reason(struct hsl_packet_port *port, uint16_t reason,
				uint8_t action)
{
	if (action == HSL_PKT_ACTION_FWD ||
	    action == HSL_PACKET_REASON_UNSET) {
		if (port->reason_action[reason] == HSL_PACKET_REASON_UNSET)
			return;
		port->reason_action[reason] = HSL_PACKET_REASON_UNSET;
		(void)hsl_sdk_ctc_pkt_port_reason_del(port->port_index,
						      reason);
		return;
	}
	port->reason_action[reason] = action;
	(void)hsl_sdk_ctc_pkt_port_reason_set(port->port_index, reason,
					      action);
}

int hsl_packet_port_role_update(uint32_t port_index, uint8_t role,
				uint16_t svi_vlan)
{
	HSL_ENTER(HSL_DBG_PKT, "ifindex=%u role=%u vlan=%u", port_index, role,
		  svi_vlan);
	struct hsl_packet_port *port = hsl_packet_port_lookup(port_index);
	uint8_t l2_action;
	uint8_t arp_action;

	if (!port)
		return HSL_ERR_NOENT;

	switch (role) {
	case HSL_PACKET_PORT_ROLE_L2:
		l2_action = HSL_PKT_ACTION_EXCEPTION;
		arp_action = HSL_PKT_ACTION_FWD;
		break;
	case HSL_PACKET_PORT_ROLE_L3:
		l2_action = HSL_PKT_ACTION_FWD;
		arp_action = HSL_PKT_ACTION_EXCEPTION;
		break;
	case HSL_PACKET_PORT_ROLE_SVI:
		l2_action = HSL_PKT_ACTION_FWD;
		arp_action = HSL_PKT_ACTION_EXCEPTION;
		break;
	case HSL_PACKET_PORT_ROLE_SVI_MEMBER:
		l2_action = HSL_PKT_ACTION_EXCEPTION;
		arp_action = HSL_PKT_ACTION_EXCEPTION;
		break;
	default:
		return HSL_ERR_INVAL;
	}

	port->role = role;
	port->svi_vlan = (role == HSL_PACKET_PORT_ROLE_SVI) ? svi_vlan : 0;

	/* L2 协议 reason 0..4（bpdu..ptp）；ARP=5（HSL_PKT_REASON_*，0 基）。 */
	for (uint16_t r = HSL_PKT_REASON_BPDU; r <= HSL_PKT_REASON_PTP; r++)
		pkt_port_set_reason(port, r, l2_action);
	pkt_port_set_reason(port, HSL_PKT_REASON_ARP, arp_action);

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
		"packet port role port=%u role=%u arp=%s l2=%s", port_index,
		role, hsl_packet_action_str(arp_action),
		hsl_packet_action_str(l2_action));
	return HSL_OK;
}

int hsl_packet_consumer_register(uint8_t cls, hsl_pkt_rx_cb cb, void *cookie)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (!cb)
		return HSL_ERR_INVAL;
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;

	for (size_t i = 0; i < HSL_PACKET_MAX_CONSUMERS; i++) {
		if (pkt_consumers[i].used && pkt_consumers[i].cls == cls) {
			pkt_consumers[i].cb = cb;
			pkt_consumers[i].cookie = cookie;
			return HSL_OK;
		}
	}

	for (size_t i = 0; i < HSL_PACKET_MAX_CONSUMERS; i++) {
		if (pkt_consumers[i].used)
			continue;
		pkt_consumers[i].used = true;
		pkt_consumers[i].cls = cls;
		pkt_consumers[i].cb = cb;
		pkt_consumers[i].cookie = cookie;
		return HSL_OK;
	}

	return HSL_ERR_NOMEM;
}

int hsl_packet_consumer_unregister(uint8_t cls, hsl_pkt_rx_cb cb,
				   void *cookie)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	for (size_t i = 0; i < HSL_PACKET_MAX_CONSUMERS; i++) {
		if (!pkt_consumers[i].used || pkt_consumers[i].cls != cls)
			continue;
		if (cb && pkt_consumers[i].cb != cb)
			continue;
		if (cookie && pkt_consumers[i].cookie != cookie)
			continue;
		memset(&pkt_consumers[i], 0, sizeof(pkt_consumers[i]));
		return HSL_OK;
	}
	return HSL_ERR_NOENT;
}

static hsl_pkt_rx_cb pkt_consumer_cb(uint8_t cls, void **cookie)
{
	for (size_t i = 0; i < HSL_PACKET_MAX_CONSUMERS; i++) {
		if (pkt_consumers[i].used && pkt_consumers[i].cls == cls) {
			*cookie = pkt_consumers[i].cookie;
			return pkt_consumers[i].cb;
		}
	}
	*cookie = NULL;
	return NULL;
}

static uint16_t pkt_get_u16(const uint8_t *p)
{
	uint16_t v;

	memcpy(&v, p, sizeof(v));
	return ntohs(v);
}

static int pkt_parse_l2(const uint8_t *data, size_t len, uint16_t *vlan,
			uint16_t *outer_vlan, uint16_t *ethertype,
			uint8_t dst[6], uint8_t src[6], size_t *l2_off)
{
	size_t off = 12;
	uint16_t et;

	if (len < 14)
		return -1;

	memcpy(dst, data, 6);
	memcpy(src, data + 6, 6);
	et = pkt_get_u16(data + off);

	while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) &&
	       len >= off + 4) {
		uint16_t tci = pkt_get_u16(data + off + 2);

		if (et == 0x8100) {
			if (*vlan == 0)
				*vlan = tci & 0x0fff;
		} else {
			*outer_vlan = tci & 0x0fff;
		}
		off += 4;
		if (len < off + 2)
			return -1;
		et = pkt_get_u16(data + off);
	}

	*ethertype = et;
	*l2_off = off;
	return 0;
}

static uint8_t pkt_classify(const uint8_t *data, size_t len, uint16_t vlan,
			    uint16_t outer_vlan, uint16_t ethertype,
			    const uint8_t dst[6], size_t l2_off)
{
	(void)vlan;
	(void)outer_vlan;

	/* STP/RSTP/MSTP: 01:80:c2:00:00:00 or 00:08, LLC 0x42/0x43. */
	if (dst[0] == 0x01 && dst[1] == 0x80 && dst[2] == 0xc2 &&
	    dst[3] == 0x00 && dst[4] == 0x00 &&
	    (dst[5] == 0x00 || dst[5] == 0x08)) {
		if (ethertype <= 1500 && l2_off + 3 < len) {
			uint8_t dsap = data[l2_off + 2];
			uint8_t ssap = data[l2_off + 3];

			if ((dsap == 0x42 || dsap == 0x43) &&
			    (ssap == 0x42 || ssap == 0x43))
				return HSL_PKT_CLASS_BPDU;
		}
	}

	if (ethertype == 0x8809) {
		if (l2_off + 3 < len) {
			uint8_t subtype = data[l2_off + 2];

			/* LACP and EFM share 0x8809.  The broker only needs
			 * one LACP class today; EFM users can be added later. */
			if (subtype == 0x01 || subtype == 0x03)
				return HSL_PKT_CLASS_LACP;
		}
		return HSL_PKT_CLASS_LACP;
	}
	if (ethertype == 0x888E)
		return HSL_PKT_CLASS_EAPOL;
	if (ethertype == 0x88CC)
		return HSL_PKT_CLASS_LLDP;
	if (ethertype == 0x88F7)
		return HSL_PKT_CLASS_PTP;
	if (ethertype == 0x0806)
		return HSL_PKT_CLASS_ARP;
	if (ethertype >= 0x0600)
		return HSL_PKT_CLASS_OTHER;

	return HSL_PKT_CLASS_UNKNOWN;
}

void hsl_packet_rx(uint32_t port_index, const uint8_t *data, size_t len,
		   uint16_t vlan, uint16_t outer_vlan, uint8_t reason)
{
	hsl_packet_rx_action(port_index, data, len, vlan, outer_vlan, reason,
			     HSL_PKT_ACTION_UNSPECIFIED);
}

void hsl_packet_rx_action(uint32_t port_index, const uint8_t *data,
			  size_t len, uint16_t vlan, uint16_t outer_vlan,
			  uint8_t reason, uint8_t action_in)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port;
	struct hsl_packet_port fallback;
	struct hsl_pkt_meta meta;
	uint8_t cls;
	uint8_t action;
	uint8_t dst[6], src[6];
	size_t l2_off = 0;
	uint16_t ethertype = 0;
	void *cookie = NULL;
	hsl_pkt_rx_cb cb;

	if (!pkt_inited || !data || len < 14) {
		pkt_stats.drop_invalid++;
		return;
	}

	if (pkt_parse_l2(data, len, &vlan, &outer_vlan, &ethertype, dst, src,
			 &l2_off) < 0) {
		pkt_stats.drop_invalid++;
		return;
	}

	/*
	 * IP 路由 CPU nexthop 上送（VPP FIB_API_PATH_TYPE_CPU 命中后经
	 * vpp-sdk -> hsai -> hsl 上送），不走端口/class 策略流程：
	 *   FWD_CPU      ：报文交内核（发回入口，VPP host-interface 出 ->
	 *                  内核接口收；内核持有接口 IP，负责 ICMP 本机应答）
	 *   IP_EXCEPTION ：网段路由命中（ARP miss）-> 通知 zebra_arp 向目的
	 *                  IP 发 ARP request
	 */
	if (action_in == HSL_PKT_ACTION_FWD_CPU ||
	    action_in == HSL_PKT_ACTION_IP_EXCEPTION) {
		if (action_in == HSL_PKT_ACTION_FWD_CPU) {
			int ret;

			HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
				"packet RX port=%u action=fwd-cpu len=%zu "
				"-> kernel (hsl_packet_send)",
				port_index, len);
			ret = hsl_packet_send(port_index, vlan, data, len);
			if (ret != HSL_OK)
				HSL_LOG(HSL_DBG_ERROR | HSL_DBG_PKT,
					"packet RX port=%u fwd-cpu to kernel "
					"failed: %d",
					port_index, ret);
			return;
		}
		/* IP_EXCEPTION */
		HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
			"packet RX port=%u action=ip-exception len=%zu "
			"-> ip_exception_cb",
			port_index, len);
		if (ip_exception_cb)
			ip_exception_cb(port_index, vlan, data, len,
					ip_exception_cookie);
		return;
	}

	cls = pkt_classify(data, len, vlan, outer_vlan, ethertype, dst, l2_off);
	HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
		"packet RX port=%u ethertype=0x%04x vlan=%u class=%s", port_index,
		ethertype, vlan, hsl_packet_class_str(cls));
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX) {
		pkt_stats.drop_invalid++;
		return;
	}

	port = hsl_packet_port_lookup(port_index);
	if (!port) {
		memset(&fallback, 0, sizeof(fallback));
		fallback.used = true;
		fallback.enabled = true;
		fallback.port_index = port_index;
		fallback.gport = port_index;
		memset(fallback.reason_action, HSL_PACKET_REASON_UNSET,
		       sizeof(fallback.reason_action));
		for (uint8_t c = 0; c < HSL_PKT_CLASS_MAX; c++)
			fallback.action[c] = pkt_classes[c].action;
		port = &fallback;
	}

	/*
	 * 生效动作：端口 reason 规则 > 端口 class 规则 > 全局 class 默认。
	 * 上送 reason 目前为 cls（0..6；自定义 reason 的 desc 携带见 08 R4）。
	 */
	action = port->action[cls];
	{
		uint16_t rsn = hsl_cls_to_reason(cls);

		if (rsn < HSL_PACKET_REASON_MAX &&
		    port->reason_action[rsn] != HSL_PACKET_REASON_UNSET)
			action = port->reason_action[rsn];
	}

	if (!pkt_classes[cls].enabled || !port->enabled ||
	    action == HSL_PKT_ACTION_DISCARD) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"packet RX drop class=%s enabled=%d port_enabled=%d action=%s",
			hsl_packet_class_str(cls), pkt_classes[cls].enabled,
			port->enabled, hsl_packet_action_str(action));
		pkt_stats.drop_disabled++;
		return;
	}

	/*
	 * LACP 直连 lacpd（用户确认）：
	 *   VPP -> vpp-sdk -> hsai -> hsl -> lacpd
	 * 不经过 zebra（不走 ZAPI packet broker），也淘汰了旧的
	 * linux mode 丢弃 / asic mode kernel TAP 分支。
	 * 策略判定（端口动作/协议类使能）通过后，把完整帧经 AF_UNIX
	 * 数据报直送 lacpd 的 lacpd-lacp.sock；不经过 consumer 注册表
	 * 与 ZAPI。发送失败只计数+告警（lacpd 未启动时不影响数据面）。
	 */
	if (cls == HSL_PKT_CLASS_LACP) {
		pkt_stats.rx_packets[cls]++;
		pkt_stats.rx_bytes[cls] += len;
		HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
			"packet RX port=%u cls=lacp len=%zu -> lacpd (direct)",
			port_index, len);
		(void)hsl_packet_lacp_deliver(port_index, data, len);
		return;
	}

	/*
	 * LLDP 直连 lldpd（与 LACP 直连 lacpd 同构，用户确认）：
	 *   VPP -> vpp-sdk -> hsai -> hsl -> lldpd
	 * 不经过 zebra（不走 ZAPI packet broker），不经过 consumer 注册表；
	 * 策略判定通过后把完整帧经 AF_UNIX 数据报直送 lldpd-lldp.sock。
	 */
	if (cls == HSL_PKT_CLASS_LLDP) {
		pkt_stats.rx_packets[cls]++;
		pkt_stats.rx_bytes[cls] += len;
		HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
			"packet RX port=%u cls=lldp len=%zu -> lldpd (direct)",
			port_index, len);
		(void)hsl_packet_lldp_deliver(port_index, data, len);
		return;
	}

	cb = pkt_consumer_cb(cls, &cookie);
	if (!cb) {
		pkt_stats.drop_no_consumer++;
		return;
	}

	memset(&meta, 0, sizeof(meta));
	meta.port_index = port_index;
	meta.gport = port->gport;
	meta.vlan = vlan;
	meta.outer_vlan = outer_vlan;
	meta.ethertype = ethertype;
	meta.reason = reason;
	meta.cls = cls;
	meta.action = action_in;
	meta.flags = (vlan || outer_vlan) ? HSL_PKT_FLAG_TAGGED : 0;
	meta.len = (uint16_t)(len > 0xffff ? 0xffff : len);
	meta.timestamp_ns = pkt_now_ns();
	memcpy(meta.dst_mac, dst, 6);
	memcpy(meta.src_mac, src, 6);

	pkt_stats.rx_packets[cls]++;
	pkt_stats.rx_bytes[cls] += len;

	HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
		"packet RX port=%u cls=%s ethertype=0x%04x vlan=%u len=%zu",
		port_index, hsl_packet_class_str(cls), ethertype, vlan, len);

	cb(&meta, data, len, cookie);
}

/*
 * 非 VPP/非真实 HSAI 构建（host 单元测试）没有 hsai 后端实现：
 * 提供 hsai_pkt_tx 弱桩，避免 hsl_packet.c 直连 hsai_pkt_tx 后单元测试
 * 链接失败；真实构建（HSL_USE_VPP_SDK / HSL_USE_REAL_HSAI）由 hsai 提供。
 */
#if !defined(HSL_USE_VPP_SDK) && !defined(HSL_USE_REAL_HSAI)
__attribute__((weak)) int hsai_pkt_tx(uint32_t gport, uint16_t vlan,
				       uint32_t flags, const void *data,
				       size_t len)
{
	(void)gport;
	(void)vlan;
	(void)flags;
	(void)data;
	(void)len;
	return HSAI_STATUS_NOTSUP;
}
#endif

/* hsl_packet_send 用的 HSAI 返回值映射（HSAI_STATUS_* -> HSL_ERR_*）。 */
static int pkt_hsai_rc_to_hsl(int rc)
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
 * 发送一个完整以太帧。
 *
 * 路径（用户确认）：
 *   - Linux 后端：pkt_tx_fn（AF_PACKET），仅 Linux/host 模式注册；
 *   - 否则（VPP 模式）：直接 hsai_pkt_tx(gport, vlan, BYPASS, ...)
 *       -> 后端 VPP -> vpp_sdk_packet_tx；不再经过 hsl_sdk_ctc_pkt_tx。
 *   gport 由 hsl_if_gport_by_ifindex(port_index) 解析（找不到退回 port_index）。
 */
int hsl_packet_send(uint32_t port_index, uint16_t vlan, const void *data,
		    size_t len)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	int ret;

	if (!data || !len)
		return HSL_ERR_INVAL;

	if (pkt_tx_fn) {
		ret = pkt_tx_fn(port_index, vlan, data, len);
	} else {
		uint32_t gport = 0;

		if (hsl_if_gport_by_ifindex(port_index, &gport) != HSL_OK)
			gport = port_index;
		ret = pkt_hsai_rc_to_hsl(hsai_pkt_tx(
			gport, vlan, HSAI_PKT_TX_F_BYPASS, data, len));
	}
	if (ret != HSL_OK) {
		pkt_stats.drop_send++;
		return ret;
	}

	pkt_stats.tx_packets++;
	pkt_stats.tx_bytes += len;
	return HSL_OK;
}

int hsl_packet_send_class(uint8_t cls, uint32_t port_index, uint16_t vlan,
			  const void *data, size_t len)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;
	return hsl_packet_send(port_index, vlan, data, len);
}

const struct hsl_packet_stats *hsl_packet_stats_get(void)
{
	return &pkt_stats;
}

void hsl_packet_stats_clear(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	memset(&pkt_stats, 0, sizeof(pkt_stats));
}

void hsl_packet_dump(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT, "packet classes:");
	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++)
		HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
			"  %-8s enabled=%d action=%s rx=%llu drop_no_consumer=%llu",
			hsl_packet_class_str(cls), pkt_classes[cls].enabled,
			hsl_packet_action_str(pkt_classes[cls].action),
			(unsigned long long)pkt_stats.rx_packets[cls],
			(unsigned long long)pkt_stats.drop_no_consumer);

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT, "packet ports:");
	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++) {
		if (!pkt_ports[i].used)
			continue;
		HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
			"  %s ifindex=%u gport=%u role=%u", pkt_ports[i].name,
			pkt_ports[i].port_index, pkt_ports[i].gport,
			pkt_ports[i].role);
		for (uint16_t r = 0; r < HSL_PACKET_REASON_MAX; r++)
			if (pkt_ports[i].reason_action[r] !=
			    HSL_PACKET_REASON_UNSET)
				HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
					"    reason=%u action=%s", r,
					hsl_packet_action_str(
						pkt_ports[i].reason_action[r]));
	}
}
