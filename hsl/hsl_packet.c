// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet object layer implementation.
 */

#include "hsl_packet.h"

#include <arpa/inet.h>
#include <string.h>
#include <time.h>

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

static void hsl_packet_sdk_rx(const struct hsl_sdk_pkt_meta *meta,
			      const uint8_t *data, size_t len, void *cookie)
{
	(void)cookie;
	if (!meta)
		return;
	hsl_packet_rx(meta->port_index, data, len, meta->vlan,
		      meta->outer_vlan, meta->reason);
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
	case HSL_PKT_ACTION_REDIRECT:
		return "redirect";
	case HSL_PKT_ACTION_COPY:
		return "copy";
	case HSL_PKT_ACTION_DISCARD:
		return "discard";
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
			return &pkt_ports[i];
		}
	}
	return NULL;
}

static void pkt_port_apply_all(struct hsl_packet_port *port)
{
	if (!port)
		return;
	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++) {
		uint8_t sdk_cls = hsl_cls_to_sdk(cls);

		if (!pkt_classes[cls].enabled)
			continue;
		if (sdk_cls >= HSL_SDK_PKT_CLASS_MAX)
			continue;
		(void)hsl_sdk_ctc_pkt_port_action_set(
			port->port_index, sdk_cls, port->action[cls]);
	}
}

void hsl_packet_init(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (pkt_inited)
		return;

	memset(pkt_ports, 0, sizeof(pkt_ports));
	memset(pkt_consumers, 0, sizeof(pkt_consumers));
	memset(&pkt_stats, 0, sizeof(pkt_stats));

	for (uint8_t cls = 0; cls < HSL_PKT_CLASS_MAX; cls++) {
		pkt_classes[cls].enabled = false;
		pkt_classes[cls].action = HSL_PKT_ACTION_FWD;
	}

	/* The packet broker's first three protocol classes are the ones
	 * required by the switch control plane today. */
	pkt_classes[HSL_PKT_CLASS_BPDU].enabled = true;
	pkt_classes[HSL_PKT_CLASS_BPDU].action = HSL_PKT_ACTION_REDIRECT;
	pkt_classes[HSL_PKT_CLASS_LACP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_LACP].action = HSL_PKT_ACTION_REDIRECT;
	pkt_classes[HSL_PKT_CLASS_EAPOL].enabled = true;
	pkt_classes[HSL_PKT_CLASS_EAPOL].action = HSL_PKT_ACTION_REDIRECT;
	pkt_classes[HSL_PKT_CLASS_LLDP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_LLDP].action = HSL_PKT_ACTION_REDIRECT;
	pkt_classes[HSL_PKT_CLASS_ARP].enabled = true;
	pkt_classes[HSL_PKT_CLASS_ARP].action = HSL_PKT_ACTION_COPY;

	pkt_inited = true;
	(void)hsl_sdk_ctc_pkt_init();
	(void)hsl_sdk_ctc_pkt_rx_register(hsl_packet_sdk_rx, NULL);

	for (uint8_t cls = HSL_PKT_CLASS_BPDU; cls < HSL_PKT_CLASS_MAX;
	     cls++) {
		if (!pkt_classes[cls].enabled)
			continue;
		(void)hsl_sdk_ctc_pkt_class_set(hsl_cls_to_sdk(cls), true,
						pkt_classes[cls].action);
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_PKT, "packet init");
}

void hsl_packet_fini(void)
{
	HSL_ENTER(HSL_DBG_PKT, "");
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

int hsl_packet_class_set(uint8_t cls, bool enable, uint8_t action)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX)
		return HSL_ERR_INVAL;
	if (action > HSL_PKT_ACTION_DISCARD)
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
	if (action > HSL_PKT_ACTION_DISCARD)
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
	HSL_ENTER(HSL_DBG_PKT, "");
	struct hsl_packet_port *port;
	struct hsl_packet_port fallback;
	struct hsl_pkt_meta meta;
	uint8_t cls;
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

	cls = pkt_classify(data, len, vlan, outer_vlan, ethertype, dst, l2_off);
	HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
		"packet RX port=%u ethertype=0x%04x vlan=%u class=%s", port_index,
		ethertype, vlan, hsl_packet_class_str(cls));
	if (cls == HSL_PKT_CLASS_UNKNOWN || cls >= HSL_PKT_CLASS_MAX) {
		pkt_stats.drop_invalid++;
		return;
	}

	/*
	 * LACP is not delivered to the ZAPI packet broker anymore.
	 *
	 * linux mode: the kernel bond owns LACP and the original per-port
	 *             AF_PACKET path in lacpd/kernel is used; this global
	 *             socket copy is simply dropped.
	 * asic mode : the chip trapped the frame; inject it into the kernel
	 *             TAP so the Linux bond LACP state machine sees it.
	 */
	if (cls == HSL_PKT_CLASS_LACP) {
		if (packet_switch_mode == HSL_PACKET_MODE_ASIC)
			(void)hsl_packet_kernel_send(data, len);
		else
			HSL_LOG(HSL_DBG_TRACE | HSL_DBG_PKT,
				"packet RX LACP dropped in linux mode (kernel owns LACP)");
		return;
	}

	port = hsl_packet_port_lookup(port_index);
	if (!port) {
		memset(&fallback, 0, sizeof(fallback));
		fallback.used = true;
		fallback.enabled = true;
		fallback.port_index = port_index;
		fallback.gport = port_index;
		for (uint8_t c = 0; c < HSL_PKT_CLASS_MAX; c++)
			fallback.action[c] = pkt_classes[c].action;
		port = &fallback;
	}

	if (!pkt_classes[cls].enabled || !port->enabled ||
	    port->action[cls] == HSL_PKT_ACTION_DISCARD) {
		HSL_LOG(HSL_DBG_PKT | HSL_DBG_ERROR,
			"packet RX drop class=%s enabled=%d port_enabled=%d action=%s",
			hsl_packet_class_str(cls), pkt_classes[cls].enabled,
			port->enabled, hsl_packet_action_str(port->action[cls]));
		pkt_stats.drop_disabled++;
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

int hsl_packet_send(uint32_t port_index, uint16_t vlan, const void *data,
		    size_t len)
{
	HSL_ENTER(HSL_DBG_PKT, "");
	int ret;

	if (!data || !len)
		return HSL_ERR_INVAL;

	if (pkt_tx_fn)
		ret = pkt_tx_fn(port_index, vlan, data, len);
	else
		ret = hsl_sdk_ctc_pkt_tx(port_index, vlan,
					 HSL_SDK_PKT_TX_F_DIRECT_PORT, data,
					 len);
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
	for (size_t i = 0; i < HSL_PACKET_MAX_PORTS; i++)
		if (pkt_ports[i].used)
			HSL_LOG(HSL_DBG_API | HSL_DBG_PKT,
				"  %s ifindex=%u gport=%u", pkt_ports[i].name,
				pkt_ports[i].port_index, pkt_ports[i].gport);
}
