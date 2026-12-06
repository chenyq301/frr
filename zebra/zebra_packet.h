// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra packet broker.
 *
 * The broker owns packet subscriptions and forwards trapped L2 protocol
 * frames to daemons over ZAPI.  The HSL packet layer classifies frames and
 * invokes one callback per class; this file turns that into per-daemon
 * subscriptions.
 */

#ifndef _ZEBRA_PACKET_H
#define _ZEBRA_PACKET_H

#ifdef __cplusplus
extern "C" {
#endif

struct stream;
struct zserv;
struct zmsghdr;
struct zebra_vrf;

void zebra_packet_init(void);
void zebra_packet_fini(void);

void zread_packet_subscribe(struct zserv *client, struct zmsghdr *hdr,
			    struct stream *msg, struct zebra_vrf *zvrf);
void zread_packet_unsubscribe(struct zserv *client, struct zmsghdr *hdr,
			      struct stream *msg, struct zebra_vrf *zvrf);
void zread_packet_tx(struct zserv *client, struct zmsghdr *hdr,
		     struct stream *msg, struct zebra_vrf *zvrf);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_PACKET_H */
