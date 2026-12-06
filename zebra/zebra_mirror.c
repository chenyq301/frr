// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra port mirroring (local SPAN).
 *
 * Configuration is owned by zebra (YANG/NB).  The Linux tc HAL installs one
 * ingress/egress matchall+mirred filter per (session, source, direction).
 * The destination port is only checked and taken out of the bridge; it does
 * not need any tc programming.
 */

#include <zebra.h>

#include <ctype.h>

#include "hook.h"
#include "if.h"
#include "log.h"
#include "memory.h"
#include "northbound.h"
#include "prefix.h"
#include "vrf.h"
#include "yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"

struct zebra_mirror_session
	zebra_mirror_sessions[ZEBRA_MIRROR_MAX_SESSIONS + 1];

static enum zebra_mirror_backend mirror_backend =
	ZEBRA_MIRROR_BACKEND_LINUX_TC;

void zebra_mirror_backend_init(void)
{
	const char *env = getenv("FRR_MIRROR_BACKEND");

	if (env && (!strcmp(env, "hsl") || !strcmp(env, "hsai")))
		mirror_backend = ZEBRA_MIRROR_BACKEND_HSL;
	else
		mirror_backend = ZEBRA_MIRROR_BACKEND_LINUX_TC;

	zlog_info("MIRROR: dataplane backend %s",
		  zebra_mirror_backend_name());
}

enum zebra_mirror_backend zebra_mirror_backend_get(void)
{
	return mirror_backend;
}

const char *zebra_mirror_backend_name(void)
{
	return mirror_backend == ZEBRA_MIRROR_BACKEND_HSL ? "hsl"
							  : "linux-tc";
}

int zebra_mirror_backend_max_sessions(void)
{
	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL)
		return zebra_mirror_hsl_max_sessions();
	return ZEBRA_MIRROR_MAX_SESSIONS;
}

bool zebra_mirror_backend_supports_stats(void)
{
	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL)
		return zebra_mirror_hsl_supports_stats();
	return true;
}

const char *zebra_mirror_state_str(enum zebra_mirror_state state)
{
	switch (state) {
	case ZEBRA_MIRROR_STATE_DOWN:
		return "down";
	case ZEBRA_MIRROR_STATE_UP:
		return "up";
	case ZEBRA_MIRROR_STATE_INCOMPLETE:
		return "incomplete";
	case ZEBRA_MIRROR_STATE_INACTIVE:
		return "inactive";
	case ZEBRA_MIRROR_STATE_MISSING:
		return "missing";
	case ZEBRA_MIRROR_STATE_ERROR:
		return "error";
	}

	return "unknown";
}

const char *zebra_mirror_dir_str(enum zebra_mirror_dir dir)
{
	switch (dir) {
	case ZEBRA_MIRROR_DIR_RX:
		return "rx";
	case ZEBRA_MIRROR_DIR_TX:
		return "tx";
	case ZEBRA_MIRROR_DIR_BOTH:
		return "both";
	}

	return "unknown";
}

static bool mirror_ifname_ok(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return false;

	len = strlen(name);
	if (len >= IFNAMSIZ)
		return false;

	for (size_t i = 0; i < len; i++) {
		unsigned char c = name[i];

		if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			return false;
	}

	return true;
}

static struct interface *mirror_ifp_lookup(const char *ifname)
{
	if (!ifname || !ifname[0])
		return NULL;

	return zebra_switch_interface_lookup(ifname);
}

static struct zebra_mirror_source *
mirror_source_lookup(struct zebra_mirror_session *s, const char *ifname)
{
	if (!s || !ifname || !ifname[0])
		return NULL;

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct zebra_mirror_source *src = &s->sources[i];

		if (src->ifname[0] && !strcmp(src->ifname, ifname))
			return src;
	}

	return NULL;
}

static uint16_t mirror_pref(uint8_t id, uint16_t slot)
{
	return ZEBRA_MIRROR_PREF_BASE + (id - 1) * ZEBRA_MIRROR_PREF_STRIDE +
	       slot;
}

static int mirror_source_slot(struct zebra_mirror_session *s, uint16_t *slot)
{
	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		if (!s->sources[i].ifname[0]) {
			*slot = i;
			return 0;
		}
	}

	return -ENOSPC;
}

static void mirror_clear_filters(struct zebra_mirror_session *s)
{
	if (!s)
		return;

	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL) {
		(void)zebra_mirror_hsl_session_clear(s->id);
		for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
			s->sources[i].installed_rx = false;
			s->sources[i].installed_tx = false;
		}
		return;
	}

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct zebra_mirror_source *src = &s->sources[i];

		if (!src->ifname[0])
			continue;
		/* Delete both directions unconditionally so stale filters from
		 * a previous direction/daemon incarnation cannot survive. */
		(void)zebra_mirror_hal_filter_del(src->ifname, true, src->pref);
		(void)zebra_mirror_hal_filter_del(src->ifname, false, src->pref);
		src->installed_rx = false;
		src->installed_tx = false;
	}
}

bool zebra_mirror_is_dest(const struct interface *ifp)
{
	if (!ifp)
		return false;

	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++) {
		const struct zebra_mirror_session *s = &zebra_mirror_sessions[id];

		if (s->configured && s->dest.ifname[0] &&
		    !strcmp(s->dest.ifname, ifp->name))
			return true;
	}

	return false;
}

bool zebra_mirror_is_source(const struct interface *ifp)
{
	if (!ifp)
		return false;

	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++) {
		struct zebra_mirror_session *s = &zebra_mirror_sessions[id];

		if (mirror_source_lookup(s, ifp->name))
			return true;
	}

	return false;
}

static bool mirror_source_type_ok(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!ifp)
		return true; /* allow pre-configuration */

	if (!strcmp(ifp->name, "lo"))
		return false;

	zif = ifp->info;
	if (!zif)
		return true;

	if (zif->zif_type != ZEBRA_IF_OTHER && zif->zif_type != ZEBRA_IF_VETH)
		return false;

	return true;
}

int zebra_mirror_dest_check_clean(struct interface *ifp, char *errmsg,
				  size_t errmsg_len)
{
	struct zebra_if *zif;
	struct connected *c;
	struct vrf *vrf;
	struct interface *other;
	size_t len;

	if (errmsg && errmsg_len)
		errmsg[0] = '\0';

	if (!ifp) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "interface does not exist");
		return -ENODEV;
	}

	zif = ifp->info;
	if (!zif) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "interface is not initialized");
		return -EINVAL;
	}

	if (!strcmp(ifp->name, "lo")) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "loopback cannot be a SPAN destination");
		return -EINVAL;
	}

	if (zif->switchport.enabled) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "%% Interface %s has switchport configuration, run 'no switchport' first",
				 ifp->name);
		return -EINVAL;
	}

	if (zif->zif_slave_type != ZEBRA_IF_SLAVE_NONE) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "%% Interface %s is a VRF/bridge/bond member",
				 ifp->name);
		return -EINVAL;
	}

	if (zif->zif_type != ZEBRA_IF_OTHER && zif->zif_type != ZEBRA_IF_VETH) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "%% Interface %s is not a physical Ethernet port",
				 ifp->name);
		return -EINVAL;
	}

	if (ifp->vrf && ifp->vrf->vrf_id != VRF_DEFAULT) {
		if (errmsg && errmsg_len)
			snprintf(errmsg, errmsg_len,
				 "%% Interface %s is in VRF %s, move it to the default VRF first",
				 ifp->name, ifp->vrf->name);
		return -EINVAL;
	}

	frr_each (if_connected, ifp->connected, c) {
		if (!c->address)
			continue;
		if (c->address->family == AF_INET) {
			if (errmsg && errmsg_len)
				snprintf(errmsg, errmsg_len,
					 "%% Interface %s has L3 configuration (ip address), remove it first",
					 ifp->name);
			return -EINVAL;
		}
		if (c->address->family == AF_INET6 &&
		    !IN6_IS_ADDR_LINKLOCAL(&c->address->u.prefix6)) {
			if (errmsg && errmsg_len)
				snprintf(errmsg, errmsg_len,
					 "%% Interface %s has L3 configuration (ipv6 address), remove it first",
					 ifp->name);
			return -EINVAL;
		}
	}

	len = strlen(ifp->name);
	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (vrf) {
		FOR_ALL_INTERFACES (vrf, other) {
			if (other == ifp)
				continue;
			if (!strncmp(other->name, ifp->name, len) &&
			    other->name[len] == '.') {
				if (errmsg && errmsg_len)
					snprintf(errmsg, errmsg_len,
						 "%% Interface %s has subinterface %s, remove it first",
						 ifp->name, other->name);
				return -EINVAL;
			}
		}
	}

	return 0;
}

int zebra_mirror_session_sync(uint8_t id)
{
	struct zebra_mirror_session *s;
	struct zebra_mirror_source *src;
	struct interface *ifp;
	bool ok = true;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return -EINVAL;

	s = &zebra_mirror_sessions[id];
	s->last_error[0] = '\0';

	if (!s->configured) {
		mirror_clear_filters(s);
		s->state = ZEBRA_MIRROR_STATE_DOWN;
		return 0;
	}

	if (!s->dest.present || !s->dest.ifname[0]) {
		mirror_clear_filters(s);
		s->state = ZEBRA_MIRROR_STATE_INCOMPLETE;
		return 0;
	}

	ifp = mirror_ifp_lookup(s->dest.ifname);
	if (!ifp) {
		mirror_clear_filters(s);
		s->state = ZEBRA_MIRROR_STATE_MISSING;
		snprintf(s->last_error, sizeof(s->last_error),
			 "destination %s not found", s->dest.ifname);
		return -ENODEV;
	}

	if (zebra_mirror_dest_check_clean(ifp, s->dest.clean_error,
					  sizeof(s->dest.clean_error)) < 0) {
		mirror_clear_filters(s);
		s->dest.clean = false;
		s->state = ZEBRA_MIRROR_STATE_ERROR;
		snprintf(s->last_error, sizeof(s->last_error), "%s",
			 s->dest.clean_error);
		return -EINVAL;
	}
	s->dest.clean = true;
	s->dest.mtu = ifp->mtu;

	bool has_source = false;

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++)
		if (s->sources[i].ifname[0]) {
			has_source = true;
			break;
		}

	if (!has_source) {
		mirror_clear_filters(s);
		s->state = ZEBRA_MIRROR_STATE_INACTIVE;
		return 0;
	}

	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL)
		return zebra_mirror_hsl_session_sync(s);

	if (zebra_mirror_hal_nomaster(s->dest.ifname) != 0) {
		mirror_clear_filters(s);
		s->state = ZEBRA_MIRROR_STATE_ERROR;
		snprintf(s->last_error, sizeof(s->last_error),
			 "failed to remove %s from bridge", s->dest.ifname);
		return -EIO;
	}

	/* Full reinstall keeps destination changes and direction edits simple. */
	mirror_clear_filters(s);

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		src = &s->sources[i];
		if (!src->ifname[0])
			continue;
		struct interface *sifp = mirror_ifp_lookup(src->ifname);

		if (!sifp) {
			ok = false;
			snprintf(s->last_error, sizeof(s->last_error),
				 "source %s not found", src->ifname);
			continue;
		}

		if (zebra_mirror_is_dest(sifp)) {
			ok = false;
			snprintf(s->last_error, sizeof(s->last_error),
				 "source %s is a SPAN destination", src->ifname);
			continue;
		}

		(void)zebra_mirror_hal_clsact_ensure(src->ifname);

		if (src->dir == ZEBRA_MIRROR_DIR_RX ||
		    src->dir == ZEBRA_MIRROR_DIR_BOTH) {
			if (zebra_mirror_hal_filter_add(src->ifname, true,
							src->pref,
							s->dest.ifname) == 0)
				src->installed_rx = true;
			else
				ok = false;
		}

		if (src->dir == ZEBRA_MIRROR_DIR_TX ||
		    src->dir == ZEBRA_MIRROR_DIR_BOTH) {
			if (zebra_mirror_hal_filter_add(src->ifname, false,
							src->pref,
							s->dest.ifname) == 0)
				src->installed_tx = true;
			else
				ok = false;
		}

		if (!ok && !s->last_error[0])
			snprintf(s->last_error, sizeof(s->last_error),
				 "failed to install filter on %s", src->ifname);
	}

	s->state = ok ? ZEBRA_MIRROR_STATE_UP : ZEBRA_MIRROR_STATE_ERROR;
	if (IS_ZEBRA_DEBUG_MIRROR) {
		unsigned count = 0;

		for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++)
			if (s->sources[i].ifname[0])
				count++;
		zlog_debug("MIRROR: session %u state=%s sources=%u dest=%s",
			   id, zebra_mirror_state_str(s->state), count,
			   s->dest.ifname);
	}

	return ok ? 0 : -EIO;
}

void zebra_mirror_session_clear(uint8_t id)
{
	struct zebra_mirror_session *s;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return;

	s = &zebra_mirror_sessions[id];
	mirror_clear_filters(s);
	s->state = ZEBRA_MIRROR_STATE_DOWN;
}

static void mirror_session_destroy(uint8_t id)
{
	struct zebra_mirror_session *s;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return;

	s = &zebra_mirror_sessions[id];
	mirror_clear_filters(s);
	memset(s->sources, 0, sizeof(s->sources));
	s->configured = false;
	s->state = ZEBRA_MIRROR_STATE_DOWN;
	memset(&s->dest, 0, sizeof(s->dest));
	s->last_error[0] = '\0';
}

static int mirror_source_add(uint8_t id, const char *ifname,
			     enum zebra_mirror_dir dir)
{
	struct zebra_mirror_session *s;
	struct zebra_mirror_source *src;
	uint16_t slot;
	int ret;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return -EINVAL;

	s = &zebra_mirror_sessions[id];

	src = mirror_source_lookup(s, ifname);
	if (src) {
		src->dir = dir;
		return 0;
	}

	ret = mirror_source_slot(s, &slot);
	if (ret < 0)
		return ret;

	src = &s->sources[slot];
	memset(src, 0, sizeof(*src));
	snprintf(src->ifname, sizeof(src->ifname), "%s", ifname);
	src->dir = dir;
	src->pref = mirror_pref(id, slot);
	s->configured = true;

	return 0;
}

static void mirror_source_remove(uint8_t id, const char *ifname)
{
	struct zebra_mirror_session *s;
	struct zebra_mirror_source *src;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return;

	s = &zebra_mirror_sessions[id];
	src = mirror_source_lookup(s, ifname);
	if (!src)
		return;

	(void)zebra_mirror_hal_filter_del(src->ifname, true, src->pref);
	(void)zebra_mirror_hal_filter_del(src->ifname, false, src->pref);

	memset(src, 0, sizeof(*src));
}

/* -------------------------------------------------------------------------
 * Interface events / init
 * ------------------------------------------------------------------------- */

static bool mirror_session_has_source(const struct zebra_mirror_session *s)
{
	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++)
		if (s->sources[i].ifname[0])
			return true;
	return false;
}

static bool mirror_session_matches_if(const struct zebra_mirror_session *s,
				      const struct interface *ifp)
{
	if (!s->configured || !ifp)
		return false;
	if (s->dest.ifname[0] && !strcmp(s->dest.ifname, ifp->name))
		return true;
	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++)
		if (s->sources[i].ifname[0] &&
		    !strcmp(s->sources[i].ifname, ifp->name))
			return true;
	return false;
}

static void mirror_session_refresh_state(struct zebra_mirror_session *s)
{
	struct interface *ifp;
	bool any_down = false;
	bool installed = true;
	bool has_source = false;

	if (!s->configured) {
		s->state = ZEBRA_MIRROR_STATE_DOWN;
		return;
	}

	if (!s->dest.present || !s->dest.ifname[0]) {
		s->state = ZEBRA_MIRROR_STATE_INCOMPLETE;
		return;
	}

	ifp = mirror_ifp_lookup(s->dest.ifname);
	if (!ifp) {
		s->state = ZEBRA_MIRROR_STATE_MISSING;
		return;
	}
	if (!if_is_up(ifp))
		any_down = true;

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct zebra_mirror_source *src = &s->sources[i];
		struct interface *sifp;

		if (!src->ifname[0])
			continue;
		has_source = true;
		sifp = mirror_ifp_lookup(src->ifname);
		if (!sifp || !if_is_up(sifp))
			any_down = true;
		if ((src->dir == ZEBRA_MIRROR_DIR_RX ||
		     src->dir == ZEBRA_MIRROR_DIR_BOTH) &&
		    !src->installed_rx)
			installed = false;
		if ((src->dir == ZEBRA_MIRROR_DIR_TX ||
		     src->dir == ZEBRA_MIRROR_DIR_BOTH) &&
		    !src->installed_tx)
			installed = false;
	}

	if (!has_source) {
		s->state = ZEBRA_MIRROR_STATE_INACTIVE;
		zlog_debug("MIRROR: session %u state=inactive (no source)",
			   s->id);
		return;
	}

	if (any_down) {
		s->state = ZEBRA_MIRROR_STATE_INACTIVE;
		snprintf(s->last_error, sizeof(s->last_error),
			 "mirror port is down");
		zlog_debug("MIRROR: session %u state=inactive (port down)",
			   s->id);
		return;
	}

	s->state = installed ? ZEBRA_MIRROR_STATE_UP : ZEBRA_MIRROR_STATE_DOWN;
	zlog_debug("MIRROR: session %u state=%s", s->id,
		   zebra_mirror_state_str(s->state));
}

static void mirror_if_state_update(struct interface *ifp, bool up)
{
	(void)up;
	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++) {
		struct zebra_mirror_session *s = &zebra_mirror_sessions[id];

		if (mirror_session_matches_if(s, ifp))
			mirror_session_refresh_state(s);
	}
}

static int mirror_if_add_hook(struct interface *ifp)
{
	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++) {
		struct zebra_mirror_session *s = &zebra_mirror_sessions[id];

		if (!mirror_session_matches_if(s, ifp))
			continue;
		/* A session may predate the interface.  Install only this
		 * session; do not replay unrelated mirror sessions. */
		(void)zebra_mirror_session_sync(id);
	}
	return 0;
}

static int mirror_if_up_hook(struct interface *ifp)
{
	mirror_if_state_update(ifp, true);
	return 0;
}

static int mirror_if_down_hook(struct interface *ifp)
{
	mirror_if_state_update(ifp, false);
	return 0;
}

static int mirror_if_del_hook(struct interface *ifp)
{
	struct zebra_mirror_source *src;

	if (!ifp)
		return 0;

	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++) {
		struct zebra_mirror_session *s = &zebra_mirror_sessions[id];

		if (!s->configured)
			continue;

		for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
			src = &s->sources[i];
			if (src->ifname[0] &&
			    !strcmp(src->ifname, ifp->name)) {
				src->installed_rx = false;
				src->installed_tx = false;
			}
		}

		if (s->dest.ifname[0] && !strcmp(s->dest.ifname, ifp->name)) {
			s->dest.clean = false;
			s->state = ZEBRA_MIRROR_STATE_MISSING;
			snprintf(s->last_error, sizeof(s->last_error),
				 "destination %s removed", ifp->name);
		}
	}

	return 0;
}

void zebra_mirror_init(void)
{
	memset(zebra_mirror_sessions, 0, sizeof(zebra_mirror_sessions));

	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++)
		zebra_mirror_sessions[id].id = id;

	zebra_mirror_backend_init();

	hook_register_prio(if_add, 10, mirror_if_add_hook);
	hook_register_prio(if_del, -100, mirror_if_del_hook);
	hook_register_prio(if_up, 10, mirror_if_up_hook);
	hook_register_prio(if_down, 10, mirror_if_down_hook);

	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL)
		zebra_mirror_hsl_init();
	else
		zebra_mirror_hal_startup_sweep();
}

void zebra_mirror_fini(void)
{
	for (uint8_t id = 1; id <= ZEBRA_MIRROR_MAX_SESSIONS; id++)
		mirror_session_destroy(id);

	if (mirror_backend == ZEBRA_MIRROR_BACKEND_HSL)
		zebra_mirror_hsl_fini();
}

/* -------------------------------------------------------------------------
 * Northbound callbacks
 * ------------------------------------------------------------------------- */

static int mirror_nb_error(char *errmsg, size_t errmsg_len, const char *fmt,
			   ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, errmsg_len, fmt, ap);
	va_end(ap);

	return NB_ERR_VALIDATION;
}

static uint8_t mirror_session_id_from_dnode(const struct lyd_node *dnode)
{
	const struct lyd_node *p;

	p = yang_dnode_get_parent(dnode, "session");
	if (!p)
		return 0;

	return yang_dnode_get_uint8(p, "id");
}

static bool mirror_session_used_by_other(uint8_t id, const char *ifname,
					 bool check_source, bool check_dest)
{
	for (uint8_t i = 1; i <= ZEBRA_MIRROR_MAX_SESSIONS; i++) {
		struct zebra_mirror_session *s = &zebra_mirror_sessions[i];

		if (!s->configured || i == id)
			continue;

		if (check_dest && s->dest.ifname[0] &&
		    !strcmp(s->dest.ifname, ifname))
			return true;

		if (check_source && mirror_source_lookup(s, ifname))
			return true;
	}

	return false;
}

static int mirror_source_validate(uint8_t id, const char *ifname,
				  char *errmsg, size_t errmsg_len)
{
	struct zebra_mirror_session *s;
	struct interface *ifp;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return mirror_nb_error(errmsg, errmsg_len,
				       "session id must be in 1..%u",
				       ZEBRA_MIRROR_MAX_SESSIONS);

	if (!mirror_ifname_ok(ifname))
		return mirror_nb_error(errmsg, errmsg_len,
				       "invalid interface name");

	s = &zebra_mirror_sessions[id];
	if (s->dest.ifname[0] && !strcmp(s->dest.ifname, ifname))
		return mirror_nb_error(errmsg, errmsg_len,
				       "%% Interface %s is a SPAN destination",
				       ifname);

	ifp = mirror_ifp_lookup(ifname);
	if (ifp && !mirror_source_type_ok(ifp))
		return mirror_nb_error(errmsg, errmsg_len,
				       "%% Interface %s cannot be a SPAN source",
				       ifname);

	if (mirror_session_used_by_other(id, ifname, false, true))
		return mirror_nb_error(errmsg, errmsg_len,
				       "%% Interface %s is a SPAN destination",
				       ifname);

	return 0;
}

static int mirror_dest_validate(uint8_t id, const char *ifname, char *errmsg,
				size_t errmsg_len)
{
	struct zebra_mirror_session *s;
	struct interface *ifp;

	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return mirror_nb_error(errmsg, errmsg_len,
				       "session id must be in 1..%u",
				       ZEBRA_MIRROR_MAX_SESSIONS);

	if (!mirror_ifname_ok(ifname))
		return mirror_nb_error(errmsg, errmsg_len,
				       "invalid interface name");

	s = &zebra_mirror_sessions[id];
	if (mirror_source_lookup(s, ifname))
		return mirror_nb_error(errmsg, errmsg_len,
				       "%% Interface %s is a SPAN source",
				       ifname);

	if (mirror_session_used_by_other(id, ifname, true, true))
		return mirror_nb_error(errmsg, errmsg_len,
				       "%% Interface %s is already used by a SPAN session",
				       ifname);

	ifp = mirror_ifp_lookup(ifname);
	if (!ifp)
		return 0; /* allow pre-configuration; sync will report missing */

	return zebra_mirror_dest_check_clean(ifp, errmsg, errmsg_len);
}

int zebra_mirror_session_create(struct nb_cb_create_args *args)
{
	uint8_t id;
	int max_sessions;

	id = yang_dnode_get_uint8(args->dnode, "id");
	max_sessions = zebra_mirror_backend_max_sessions();
	if (id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS)
		return mirror_nb_error(args->errmsg, args->errmsg_len,
				       "session id must be in 1..%u",
				       ZEBRA_MIRROR_MAX_SESSIONS);

	if (id > max_sessions)
		return mirror_nb_error(
			args->errmsg, args->errmsg_len,
			"session id %u exceeds %s backend limit %d", id,
			zebra_mirror_backend_name(), max_sessions);

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	zebra_mirror_sessions[id].id = id;
	zebra_mirror_sessions[id].configured = true;
	return NB_OK;
}

int zebra_mirror_session_destroy(struct nb_cb_destroy_args *args)
{
	uint8_t id;

	id = yang_dnode_get_uint8(args->dnode, "id");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	mirror_session_destroy(id);
	return NB_OK;
}

int zebra_mirror_source_create(struct nb_cb_create_args *args)
{
	const char *ifname;
	uint8_t id;

	id = mirror_session_id_from_dnode(args->dnode);
	ifname = yang_dnode_get_string(args->dnode, "interface");

	if (mirror_source_validate(id, ifname, args->errmsg,
				   args->errmsg_len) < 0)
		return NB_ERR_VALIDATION;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (mirror_source_add(id, ifname, ZEBRA_MIRROR_DIR_BOTH) < 0)
		return mirror_nb_error(args->errmsg, args->errmsg_len,
				       "%% SPAN session %u has too many sources",
				       id);

	return NB_OK;
}

int zebra_mirror_source_destroy(struct nb_cb_destroy_args *args)
{
	const char *ifname;
	uint8_t id;

	id = mirror_session_id_from_dnode(args->dnode);
	ifname = yang_dnode_get_string(args->dnode, "interface");

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	mirror_source_remove(id, ifname);
	return NB_OK;
}

int zebra_mirror_source_direction_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *src;
	const char *ifname;
	uint8_t id;
	int dir;

	id = mirror_session_id_from_dnode(args->dnode);
	src = yang_dnode_get_parent(args->dnode, "source");
	ifname = src ? yang_dnode_get_string(src, "interface") : NULL;
	dir = yang_dnode_get_enum(args->dnode, NULL);

	if (!ifname || id < 1 || id > ZEBRA_MIRROR_MAX_SESSIONS ||
	    dir < ZEBRA_MIRROR_DIR_RX || dir > ZEBRA_MIRROR_DIR_BOTH)
		return mirror_nb_error(args->errmsg, args->errmsg_len,
				       "invalid mirror source direction");

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (mirror_source_add(id, ifname, dir) < 0)
		return mirror_nb_error(args->errmsg, args->errmsg_len,
				       "%% SPAN session %u has too many sources",
				       id);

	return NB_OK;
}


int zebra_mirror_destination_create(struct nb_cb_create_args *args)
{
	const char *ifname = NULL;
	uint8_t id;

	id = mirror_session_id_from_dnode(args->dnode);
	if (yang_dnode_exists(args->dnode, "interface"))
		ifname = yang_dnode_get_string(args->dnode, "interface");

	if (ifname && mirror_dest_validate(id, ifname, args->errmsg,
					   args->errmsg_len) < 0)
		return NB_ERR_VALIDATION;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	zebra_mirror_sessions[id].dest.present = true;
	if (ifname)
		snprintf(zebra_mirror_sessions[id].dest.ifname,
			 sizeof(zebra_mirror_sessions[id].dest.ifname), "%s",
			 ifname);

	return NB_OK;
}

int zebra_mirror_destination_destroy(struct nb_cb_destroy_args *args)
{
	uint8_t id = mirror_session_id_from_dnode(args->dnode);

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	mirror_clear_filters(&zebra_mirror_sessions[id]);
	memset(&zebra_mirror_sessions[id].dest, 0,
	       sizeof(zebra_mirror_sessions[id].dest));

	return NB_OK;
}

int zebra_mirror_destination_interface_modify(struct nb_cb_modify_args *args)
{
	const char *ifname;
	uint8_t id;

	id = mirror_session_id_from_dnode(args->dnode);
	ifname = yang_dnode_get_string(args->dnode, NULL);

	if (mirror_dest_validate(id, ifname, args->errmsg,
				 args->errmsg_len) < 0)
		return NB_ERR_VALIDATION;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	zebra_mirror_sessions[id].dest.present = true;
	snprintf(zebra_mirror_sessions[id].dest.ifname,
		 sizeof(zebra_mirror_sessions[id].dest.ifname), "%s", ifname);

	return NB_OK;
}

int zebra_mirror_destination_interface_destroy(struct nb_cb_destroy_args *args)
{
	uint8_t id = mirror_session_id_from_dnode(args->dnode);

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (id >= 1 && id <= ZEBRA_MIRROR_MAX_SESSIONS) {
		mirror_clear_filters(&zebra_mirror_sessions[id]);
		zebra_mirror_sessions[id].dest.present = false;
		zebra_mirror_sessions[id].dest.ifname[0] = '\0';
	}

	return NB_OK;
}

void zebra_mirror_session_apply_finish(struct nb_cb_apply_finish_args *args)
{
	uint8_t id = yang_dnode_get_uint8(args->dnode, "id");

	(void)zebra_mirror_session_sync(id);
}
