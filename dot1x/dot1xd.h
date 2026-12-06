// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * FRR 802.1X authenticator (dot1xd) - shared definitions.
 *
 * Port-based and MAC-based access control are both supported.
 */

#ifndef _FRR_DOT1XD_H
#define _FRR_DOT1XD_H

#include <stdbool.h>
#include <stdint.h>
#include <net/if.h>
#include <netinet/in.h>

#include "prefix.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DOT1XD_VTY_PORT 2627
#define DOT1X_MAX_EAP_LEN 4096
#define DOT1X_MAX_RADIUS_LEN 4096
#define DOT1X_MAX_STATE_LEN 256
#define DOT1X_MAX_IDENTITY 256

#define DOT1X_ETH_P_PAE 0x888E

enum dot1x_port_control {
	DOT1X_PORT_AUTO,
	DOT1X_PORT_FORCE_AUTH,
	DOT1X_PORT_FORCE_UNAUTH,
};

enum dot1x_port_mode {
	DOT1X_PORT_BASED,
	DOT1X_MAC_BASED,
	DOT1X_SINGLE_HOST,
};

enum dot1x_port_state {
	DOT1X_DISABLED,
	DOT1X_INITIALIZE,
	DOT1X_DISCONNECTED,
	DOT1X_CONNECTING,
	DOT1X_AUTHENTICATING,
	DOT1X_AUTHENTICATED,
	DOT1X_ABORTING,
	DOT1X_HELD,
	DOT1X_FORCE_AUTH,
	DOT1X_FORCE_UNAUTH,
};

enum dot1x_radius_result {
	DOT1X_RADIUS_ACCEPT,
	DOT1X_RADIUS_REJECT,
	DOT1X_RADIUS_CHALLENGE,
	DOT1X_RADIUS_TIMEOUT,
};

struct event;
struct event_loop;
struct zclient;
struct vty;

struct dot1x_radius_server {
	bool configured;
	struct in_addr addr;
	uint16_t auth_port;
	uint16_t acct_port;
	char key[128];
	uint32_t timeout;
	uint32_t deadtime;
	uint8_t retransmit;
};

struct dot1x_global {
	bool enabled;
	char nas_identifier[64];
	struct dot1x_radius_server radius;
	bool accounting;
	uint32_t quiet_period;
	uint32_t tx_period;
	uint32_t supp_timeout;
	uint32_t server_timeout;
	uint8_t max_req;
	bool reauth_keep_online;
};

struct dot1x_session {
	struct dot1x_session *next;
	struct dot1x_port *port;

	struct ethaddr mac;
	char identity[DOT1X_MAX_IDENTITY];

	uint8_t eap_id;
	uint8_t *eap_buf;
	size_t eap_len;

	uint8_t radius_state[DOT1X_MAX_STATE_LEN];
	size_t radius_state_len;
	uint8_t radius_id;
	uint8_t radius_retries;
	uint8_t radius_auth[16];
	uint8_t *radius_pkt;
	size_t radius_pkt_len;
	struct event *radius_timer;
	char acct_session_id[64];

	uint8_t retries;
	struct event *timer;

	uint32_t session_id;
	uint32_t session_timeout;
	uint16_t vlan;

	bool authorized;
	bool mab;
	bool handshake_pending;
	uint8_t handshake_retries;
	bool acct_started;

	enum dot1x_port_state state;
	time_t started;
	time_t last_seen;
};

struct dot1x_port {
	struct dot1x_port *next;
	char name[IFNAMSIZ];
	uint32_t ifindex;
	bool configured;
	bool enabled;

	enum dot1x_port_control control;
	enum dot1x_port_mode mode;
	enum dot1x_port_state state;

	bool reauth;
	uint32_t reauth_period;
	uint32_t quiet_period;
	uint32_t tx_period;
	uint32_t supp_timeout;
	uint32_t server_timeout;
	uint32_t held_period;
	uint8_t max_req;
	uint8_t protocol_version;

	bool handshake;
	uint32_t handshake_period;

	uint16_t guest_vlan;
	uint16_t max_user;
	bool mab;

	struct dot1x_session *sessions;
	uint16_t authorized_count;
	bool guest;

	uint64_t eapol_rx;
	uint64_t eapol_tx;
	uint64_t auth_success;
	uint64_t auth_fail;
	uint64_t radius_timeout;
	uint64_t radius_invalid;

	struct event *reauth_timer;
	struct event *handshake_timer;
	struct event *held_timer;
};

extern struct dot1x_global dot1x_global;
extern struct dot1x_port *dot1x_ports;
extern struct event_loop *master;
extern bool dot1xd_debug;

/* port/session */
struct dot1x_port *dot1x_port_find(const char *name);
struct dot1x_port *dot1x_port_get(const char *name);
void dot1x_port_delete(struct dot1x_port *port);
struct dot1x_session *dot1x_session_new(struct dot1x_port *port,
					const struct ethaddr *mac);
void dot1x_session_free(struct dot1x_session *sess);
struct dot1x_session *dot1x_session_find(struct dot1x_port *port,
					 const struct ethaddr *mac);
uint16_t dot1x_session_count(struct dot1x_port *port);
void dot1x_port_update_state(struct dot1x_port *port);

/* PAE / EAPOL / EAP */
extern bool dot1x_broker_active;
int dot1x_eapol_init(struct event_loop *loop);
void dot1x_eapol_rx_frame(uint32_t ifindex, const uint8_t *frame, size_t len);
void dot1x_eapol_fini(void);
int dot1x_eapol_send(struct dot1x_port *port, const struct ethaddr *dst,
		     const void *data, size_t len);
void dot1x_pae_rx(struct dot1x_port *port, const struct ethaddr *src,
		  const uint8_t *pkt, size_t len);
void dot1x_pae_link_up(struct dot1x_port *port);
void dot1x_pae_link_down(struct dot1x_port *port);
void dot1x_pae_admin_change(struct dot1x_port *port);
void dot1x_pae_radius_result(struct dot1x_port *port,
			     struct dot1x_session *sess,
			     enum dot1x_radius_result result,
			     const uint8_t *eap, size_t eap_len,
			     uint16_t vlan, uint32_t session_timeout);
void dot1x_pae_logoff(struct dot1x_port *port, const struct ethaddr *mac);

/* RADIUS */
int dot1x_radius_init(struct event_loop *master);
void dot1x_radius_fini(void);
int dot1x_radius_send_auth(struct dot1x_port *port,
			   struct dot1x_session *sess,
			   const uint8_t *eap, size_t eap_len);
int dot1x_radius_send_mab(struct dot1x_port *port,
			  struct dot1x_session *sess);
void dot1x_radius_cancel_session(struct dot1x_session *sess);
void dot1x_radius_acct_start(struct dot1x_session *sess);
void dot1x_radius_acct_stop(struct dot1x_session *sess, uint32_t cause);

/* zebra */
void dot1xd_zebra_init(void);
void dot1xd_zebra_stop(void);
int dot1xd_zebra_port_state(struct dot1x_port *port, bool authorized,
			    const char *reason);
int dot1xd_zebra_session(struct dot1x_port *port,
			 struct dot1x_session *sess, bool delete);
int dot1xd_zebra_vlan(struct dot1x_port *port, uint16_t vlan);

/* vty */
void dot1xd_vty_init(void);
int dot1xd_config_write(struct vty *vty);

/* helpers */
const char *dot1x_state_str(enum dot1x_port_state state);
const char *dot1x_mode_str(enum dot1x_port_mode mode);
const char *dot1x_control_str(enum dot1x_port_control control);
void dot1x_mac_str(const struct ethaddr *mac, char *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* _FRR_DOT1XD_H */
