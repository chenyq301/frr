// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Packet broker ZAPI encoding/decoding.
 */

#include <zebra.h>

#include "lib/stream.h"
#include "lib/zclient.h"
#include "lib/packet_broker.h"

static int pkt_put_header(struct stream *s, uint16_t cmd)
{
	stream_reset(s);
	zclient_create_header(s, cmd, VRF_DEFAULT);
	return 0;
}

static int pkt_send(struct zclient *zc)
{
	if (!zc || zc->sock < 0)
		return -1;

	stream_putw_at(zc->obuf, 0, stream_get_endp(zc->obuf));
	if (zclient_send_message(zc) == ZCLIENT_SEND_FAILURE)
		return -1;
	return 0;
}

int zapi_packet_subscribe_send(struct zclient *zc,
			       const struct zapi_packet_sub *sub)
{
	struct stream *s;

	if (!zc || !sub)
		return -1;

	s = zc->obuf;
	pkt_put_header(s, ZEBRA_PACKET_SUBSCRIBE);
	stream_putc(s, ZAPI_PACKET_VERSION);
	stream_putc(s, sub->cls);
	stream_putl(s, sub->ifindex);
	stream_putw(s, sub->vid);
	stream_putw(s, sub->ethertype);
	stream_put(s, sub->dmac, sizeof(sub->dmac));
	stream_put(s, sub->dmac_mask, sizeof(sub->dmac_mask));
	stream_putl(s, sub->flags);

	return pkt_send(zc);
}

int zapi_packet_unsubscribe_send(struct zclient *zc, uint8_t cls,
				 uint32_t ifindex)
{
	struct stream *s;

	if (!zc)
		return -1;

	s = zc->obuf;
	pkt_put_header(s, ZEBRA_PACKET_UNSUBSCRIBE);
	stream_putc(s, ZAPI_PACKET_VERSION);
	stream_putc(s, cls);
	stream_putl(s, ifindex);

	return pkt_send(zc);
}

int zapi_packet_tx_send(struct zclient *zc, const struct zapi_packet_tx *tx)
{
	struct stream *s;

	if (!zc || !tx || !tx->data || tx->len == 0)
		return -1;

	s = zc->obuf;
	pkt_put_header(s, ZEBRA_PACKET_TX);
	stream_putc(s, ZAPI_PACKET_VERSION);
	stream_putc(s, tx->flags);
	stream_putw(s, tx->vid);
	stream_putl(s, tx->ifindex);
	stream_putw(s, tx->len);
	stream_put(s, tx->data, tx->len);

	return pkt_send(zc);
}

int zapi_packet_sub_decode(struct stream *s, struct zapi_packet_sub *sub)
{
	if (!s || !sub)
		return -1;

	memset(sub, 0, sizeof(*sub));

	STREAM_GETC(s, sub->version);
	if (sub->version != ZAPI_PACKET_VERSION)
		return -1;
	STREAM_GETC(s, sub->cls);
	STREAM_GETL(s, sub->ifindex);
	STREAM_GETW(s, sub->vid);
	STREAM_GETW(s, sub->ethertype);
	STREAM_GET(sub->dmac, s, sizeof(sub->dmac));
	STREAM_GET(sub->dmac_mask, s, sizeof(sub->dmac_mask));
	STREAM_GETL(s, sub->flags);

	return 0;

stream_failure:
	return -1;
}

int zapi_packet_rx_decode(struct stream *s, struct zapi_packet_rx *rx,
			  uint8_t *buf, size_t buflen)
{
	if (!s || !rx || !buf)
		return -1;

	memset(rx, 0, sizeof(*rx));

	STREAM_GETC(s, rx->version);
	if (rx->version != ZAPI_PACKET_VERSION)
		return -1;
	STREAM_GETC(s, rx->cls);
	STREAM_GETC(s, rx->reason);
	STREAM_GETC(s, rx->flags);
	STREAM_GETL(s, rx->ifindex);
	STREAM_GETL(s, rx->gport);
	STREAM_GETW(s, rx->vid);
	STREAM_GETW(s, rx->outer_vid);
	STREAM_GETW(s, rx->ethertype);
	STREAM_GET(rx->src_mac, s, sizeof(rx->src_mac));
	STREAM_GET(rx->dst_mac, s, sizeof(rx->dst_mac));
	STREAM_GETQ(s, rx->timestamp_ns);
	STREAM_GETW(s, rx->len);
	if (rx->len > buflen)
		return -1;
	STREAM_GET(buf, s, rx->len);
	rx->data = buf;

	return 0;

stream_failure:
	return -1;
}

int zapi_packet_tx_decode(struct stream *s, struct zapi_packet_tx *tx,
			  uint8_t *buf, size_t buflen)
{
	if (!s || !tx || !buf)
		return -1;

	memset(tx, 0, sizeof(*tx));

	STREAM_GETC(s, tx->version);
	if (tx->version != ZAPI_PACKET_VERSION)
		return -1;
	STREAM_GETC(s, tx->flags);
	STREAM_GETW(s, tx->vid);
	STREAM_GETL(s, tx->ifindex);
	STREAM_GETW(s, tx->len);
	if (tx->len > buflen)
		return -1;
	STREAM_GET(buf, s, tx->len);
	tx->data = buf;

	return 0;

stream_failure:
	return -1;
}
