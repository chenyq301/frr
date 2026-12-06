// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Packet broker ZAPI helpers.
 *
 * Zebra owns the packet broker.  Protocol daemons (mstpd/lacpd/dot1xd/...)
 * subscribe to a packet class, receive frames as ZEBRA_PACKET_RX and send
 * frames back with ZEBRA_PACKET_TX.  This file contains the wire format and
 * the small client-side helpers used by the daemons.
 */

#ifndef _FRR_PACKET_BROKER_H
#define _FRR_PACKET_BROKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct zclient;

#define ZAPI_PACKET_VERSION 1

/* Keep this in sync with hsl_packet.h / zebra_packet.h. */
enum zapi_packet_class {
	ZAPI_PKT_CLASS_BPDU = 1,
	ZAPI_PKT_CLASS_LACP,
	ZAPI_PKT_CLASS_EAPOL,
	ZAPI_PKT_CLASS_LLDP,
	ZAPI_PKT_CLASS_PTP,
	ZAPI_PKT_CLASS_ARP,
	ZAPI_PKT_CLASS_OTHER,
	ZAPI_PKT_CLASS_MAX
};

enum zapi_packet_rx_flags {
	ZAPI_PKT_RX_F_TAGGED = (1U << 0),
	ZAPI_PKT_RX_F_TRUNCATED = (1U << 1),
	ZAPI_PKT_RX_F_LAG = (1U << 2),
};

enum zapi_packet_tx_flags {
	ZAPI_PKT_TX_F_DIRECT_PORT = (1U << 0),
};

struct zapi_packet_sub {
	uint8_t version;
	uint8_t cls;
	uint32_t ifindex; /* 0 = any */
	uint16_t vid;	  /* 0 = any */
	uint16_t ethertype;
	uint8_t dmac[6];
	uint8_t dmac_mask[6];
	uint32_t flags;
};

struct zapi_packet_rx {
	uint8_t version;
	uint8_t cls;
	uint8_t reason;
	uint8_t flags;
	uint32_t ifindex;
	uint32_t gport;
	uint16_t vid;
	uint16_t outer_vid;
	uint16_t ethertype;
	uint8_t src_mac[6];
	uint8_t dst_mac[6];
	uint64_t timestamp_ns;
	uint16_t len;
	const uint8_t *data;
};

struct zapi_packet_tx {
	uint8_t version;
	uint8_t flags;
	uint16_t vid;
	uint32_t ifindex;
	uint16_t len;
	const uint8_t *data;
};

/* Daemon -> zebra. */
int zapi_packet_subscribe_send(struct zclient *zc,
			       const struct zapi_packet_sub *sub);
int zapi_packet_unsubscribe_send(struct zclient *zc, uint8_t cls,
				 uint32_t ifindex);
int zapi_packet_tx_send(struct zclient *zc, const struct zapi_packet_tx *tx);

/* Zebra / daemon decode helpers.  The frame is copied into buf. */
int zapi_packet_sub_decode(struct stream *s, struct zapi_packet_sub *sub);
int zapi_packet_rx_decode(struct stream *s, struct zapi_packet_rx *rx,
			  uint8_t *buf, size_t buflen);
int zapi_packet_tx_decode(struct stream *s, struct zapi_packet_tx *tx,
			  uint8_t *buf, size_t buflen);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_PACKET_BROKER_H */
