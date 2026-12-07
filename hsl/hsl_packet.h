// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL packet object layer.
 *
 * This module is platform independent: it owns the packet class table,
 * per-port exception actions, consumer registration, L2 header parsing and
 * statistics.  The SDK/HSAI boundary is hsl_sdk_ctc.c; the Linux AF_PACKET
 * backend is hsl_packet_linux.c.
 *
 * Protocol daemons are not referenced here.  zebra_packet.c registers a
 * consumer for each class and forwards frames to mstpd/lacpd/dot1xd through
 * ZAPI.
 */

#ifndef HSL_PACKET_H
#define HSL_PACKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsl_if.h"
#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_PACKET_MAX_PORTS 256
#define HSL_PACKET_MAX_CONSUMERS 16
#define HSL_PACKET_MAX_FRAME 2048

enum hsl_pkt_class {
	HSL_PKT_CLASS_UNKNOWN = 0,
	HSL_PKT_CLASS_BPDU,
	HSL_PKT_CLASS_LACP,
	HSL_PKT_CLASS_EAPOL,
	HSL_PKT_CLASS_LLDP,
	HSL_PKT_CLASS_PTP,
	HSL_PKT_CLASS_ARP,
	HSL_PKT_CLASS_OTHER,
	HSL_PKT_CLASS_MAX
};

enum hsl_pkt_action {
	HSL_PKT_ACTION_FWD = 0,
	HSL_PKT_ACTION_REDIRECT,
	HSL_PKT_ACTION_COPY,
	HSL_PKT_ACTION_DISCARD,
};

enum hsl_pkt_flags {
	HSL_PKT_FLAG_TAGGED = (1U << 0),
	HSL_PKT_FLAG_TRUNCATED = (1U << 1),
};

struct hsl_pkt_meta {
	uint32_t port_index;
	uint32_t gport;
	uint16_t vlan;
	uint16_t outer_vlan;
	uint16_t ethertype;
	uint8_t reason;
	uint8_t cls;
	uint8_t flags;
	uint16_t len;
	uint64_t timestamp_ns;
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
};

typedef void (*hsl_pkt_rx_cb)(const struct hsl_pkt_meta *meta,
			      const uint8_t *data, size_t len, void *cookie);

typedef int (*hsl_pkt_tx_fn)(uint32_t port_index, uint16_t vlan,
			     const void *data, size_t len);

struct hsl_packet_stats {
	uint64_t rx_packets[HSL_PKT_CLASS_MAX];
	uint64_t rx_bytes[HSL_PKT_CLASS_MAX];
	uint64_t tx_packets;
	uint64_t tx_bytes;
	uint64_t drop_disabled;
	uint64_t drop_no_consumer;
	uint64_t drop_invalid;
	uint64_t drop_send;
};

struct hsl_packet_port {
	bool used;
	uint32_t port_index;
	uint32_t gport;
	char name[HSL_IFNAME_LEN];
	bool enabled;
	uint8_t action[HSL_PKT_CLASS_MAX];
};

struct hsl_packet_class_cfg {
	bool enabled;
	uint8_t action;
};

void hsl_packet_init(void);
void hsl_packet_fini(void);

/* Port registration.  port_index is the Linux ifindex on the host backend
 * and the HSAI port_index on a board. */
int hsl_packet_port_add(uint32_t port_index, uint32_t gport, const char *name);
int hsl_packet_port_del(uint32_t port_index);
struct hsl_packet_port *hsl_packet_port_lookup(uint32_t port_index);

/* Class / port policy. */
int hsl_packet_class_set(uint8_t cls, bool enable, uint8_t action);
int hsl_packet_class_get(uint8_t cls, struct hsl_packet_class_cfg *cfg);
int hsl_packet_port_action_set(uint32_t port_index, uint8_t cls,
			       uint8_t action);
int hsl_packet_port_action_get(uint32_t port_index, uint8_t cls,
			       uint8_t *action);

/* Consumer registration.  One consumer per class is the expected use. */
int hsl_packet_consumer_register(uint8_t cls, hsl_pkt_rx_cb cb, void *cookie);
int hsl_packet_consumer_unregister(uint8_t cls, hsl_pkt_rx_cb cb,
				   void *cookie);

/* Transmit.  The Linux backend installs its own TX function; otherwise the
 * HSAI/SDK boundary is used. */
void hsl_packet_set_tx_fn(hsl_pkt_tx_fn fn);
int hsl_packet_send(uint32_t port_index, uint16_t vlan, const void *data,
		    size_t len);

/*
 * Switch mode / kernel bridge.
 *
 * linux mode keeps the original Linux AF_PACKET + userspace TAP path.
 * asic mode bridges LACP frames between the switch chip (HSL packet) and the
 * Linux kernel through a kernel TAP; ZAPI packet-broker delivery is disabled.
 */
enum hsl_packet_switch_mode {
	HSL_PACKET_MODE_LINUX = 0,
	HSL_PACKET_MODE_ASIC = 1,
};

typedef int (*hsl_pkt_kernel_send_fn)(const void *data, size_t len);

void hsl_packet_set_switch_mode(uint8_t mode);
uint8_t hsl_packet_switch_mode(void);
void hsl_packet_set_kernel_send_fn(hsl_pkt_kernel_send_fn fn);
int hsl_packet_kernel_send(const void *data, size_t len);
int hsl_packet_send_class(uint8_t cls, uint32_t port_index, uint16_t vlan,
			  const void *data, size_t len);

/* RX entry used by the Linux/HSAI backend.  It classifies the frame and
 * invokes the registered consumer. */
void hsl_packet_rx(uint32_t port_index, const uint8_t *data, size_t len,
		   uint16_t vlan, uint16_t outer_vlan, uint8_t reason);

const struct hsl_packet_stats *hsl_packet_stats_get(void);
void hsl_packet_stats_clear(void);

/* Debug/show helpers. */
const char *hsl_packet_class_str(uint8_t cls);
const char *hsl_packet_action_str(uint8_t action);
void hsl_packet_dump(void);

#endif /* HSL_PACKET_H */
