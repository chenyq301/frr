// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra port mirroring (local SPAN) support.
 */

#ifndef _ZEBRA_MIRROR_H
#define _ZEBRA_MIRROR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <net/if.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZEBRA_MIRROR_MAX_SESSIONS 16
#define ZEBRA_MIRROR_MAX_SOURCES 64
#define ZEBRA_MIRROR_PREF_BASE 1000
#define ZEBRA_MIRROR_PREF_STRIDE 100
#define ZEBRA_MIRROR_PREF_MAX 2999

struct interface;
struct json_object;
struct lyd_node;
struct vty;
struct nb_cb_create_args;
struct nb_cb_destroy_args;
struct nb_cb_modify_args;
struct nb_cb_apply_finish_args;

enum zebra_mirror_dir {
	ZEBRA_MIRROR_DIR_RX = 0,
	ZEBRA_MIRROR_DIR_TX,
	ZEBRA_MIRROR_DIR_BOTH,
};

enum zebra_mirror_state {
	ZEBRA_MIRROR_STATE_DOWN = 0,
	ZEBRA_MIRROR_STATE_UP,
	ZEBRA_MIRROR_STATE_INCOMPLETE,
	ZEBRA_MIRROR_STATE_INACTIVE,
	ZEBRA_MIRROR_STATE_MISSING,
	ZEBRA_MIRROR_STATE_ERROR,
};

struct zebra_mirror_source {
	char ifname[IFNAMSIZ];
	enum zebra_mirror_dir dir;
	uint16_t pref;
	bool installed_rx;
	bool installed_tx;
};

struct zebra_mirror_dest {
	char ifname[IFNAMSIZ];
	bool present;
	bool clean;
	char clean_error[256];
	uint32_t mtu;
};

struct zebra_mirror_session {
	uint8_t id;
	bool configured;
	enum zebra_mirror_state state;
	struct zebra_mirror_source sources[ZEBRA_MIRROR_MAX_SOURCES];
	struct zebra_mirror_dest dest;
	char last_error[256];
};

extern struct zebra_mirror_session
	zebra_mirror_sessions[ZEBRA_MIRROR_MAX_SESSIONS + 1];

/* core */
void zebra_mirror_init(void);
void zebra_mirror_fini(void);
void zebra_mirror_show_init(void);
void zebra_mirror_cli_init(void);
int zebra_mirror_session_sync(uint8_t id);
void zebra_mirror_session_clear(uint8_t id);
int zebra_mirror_dest_check_clean(struct interface *ifp, char *errmsg,
				  size_t errmsg_len);
bool zebra_mirror_is_dest(const struct interface *ifp);
bool zebra_mirror_is_source(const struct interface *ifp);
const char *zebra_mirror_state_str(enum zebra_mirror_state state);
const char *zebra_mirror_dir_str(enum zebra_mirror_dir dir);

/* Dataplane backend selection.  Default is the Linux tc backend; the HSL
 * backend is selected with FRR_MIRROR_BACKEND=hsl (lab/board). */
enum zebra_mirror_backend {
	ZEBRA_MIRROR_BACKEND_LINUX_TC = 0,
	ZEBRA_MIRROR_BACKEND_HSL,
};

void zebra_mirror_backend_init(void);
enum zebra_mirror_backend zebra_mirror_backend_get(void);
const char *zebra_mirror_backend_name(void);
int zebra_mirror_backend_max_sessions(void);
bool zebra_mirror_backend_supports_stats(void);

/* HSL backend adapter (zebra_mirror_hsl.c). */
void zebra_mirror_hsl_init(void);
void zebra_mirror_hsl_fini(void);
int zebra_mirror_hsl_max_sessions(void);
bool zebra_mirror_hsl_supports_stats(void);
int zebra_mirror_hsl_session_sync(struct zebra_mirror_session *s);
int zebra_mirror_hsl_session_clear(uint8_t id);
int zebra_mirror_hsl_stats(const char *ifname, bool ingress, uint16_t pref,
			   uint64_t *packets, uint64_t *bytes);

/* HAL / dataplane */
int zebra_mirror_hal_filter_add(const char *ifname, bool ingress,
				uint16_t pref, const char *dest);
int zebra_mirror_hal_filter_del(const char *ifname, bool ingress,
				uint16_t pref);
int zebra_mirror_hal_clsact_ensure(const char *ifname);
int zebra_mirror_hal_nomaster(const char *ifname);
int zebra_mirror_hal_stats(const char *ifname, bool ingress, uint16_t pref,
			   uint64_t *packets, uint64_t *bytes);
void zebra_mirror_hal_startup_sweep(void);

/* CLI config write */
void zebra_mirror_cli_show_session(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults);

/* northbound callbacks */
int zebra_mirror_session_create(struct nb_cb_create_args *args);
int zebra_mirror_session_destroy(struct nb_cb_destroy_args *args);
int zebra_mirror_source_create(struct nb_cb_create_args *args);
int zebra_mirror_source_destroy(struct nb_cb_destroy_args *args);
int zebra_mirror_source_direction_modify(struct nb_cb_modify_args *args);
int zebra_mirror_destination_create(struct nb_cb_create_args *args);
int zebra_mirror_destination_destroy(struct nb_cb_destroy_args *args);
int zebra_mirror_destination_interface_modify(struct nb_cb_modify_args *args);
int zebra_mirror_destination_interface_destroy(struct nb_cb_destroy_args *args);
void zebra_mirror_session_apply_finish(struct nb_cb_apply_finish_args *args);

#ifdef __cplusplus
}
#endif

#endif /* _ZEBRA_MIRROR_H */
