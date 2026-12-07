// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra mirror HSL backend adapter.
 *
 * zebra_mirror.c owns configuration, state and the destination clean check.
 * This file only translates the zebra session object into the HSL mirror
 * object and calls hsl_mirror_session_sync()/clear().
 */

#include <zebra.h>

#include "if.h"
#include "log.h"

#include "hsl/hsl_mirror.h"
#include "zebra/interface.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_debug.h"

static int mirror_hsl_errno(int ret)
{
	switch (ret) {
	case HSL_OK:
		return 0;
	case HSL_ERR_INVAL:
		return -EINVAL;
	case HSL_ERR_NOTSUP:
		return -EOPNOTSUPP;
	case HSL_ERR_NOENT:
		return -ENODEV;
	case HSL_ERR_NOMEM:
		return -ENOMEM;
	case HSL_ERR_EXIST:
		return -EEXIST;
	case HSL_ERR_BUSY:
		return -EBUSY;
	case HSL_ERR_SDK:
	default:
		return -EIO;
	}
}

static uint8_t mirror_hsl_dir(enum zebra_mirror_dir dir)
{
	switch (dir) {
	case ZEBRA_MIRROR_DIR_RX:
		return HSL_MIRROR_DIR_INGRESS;
	case ZEBRA_MIRROR_DIR_TX:
		return HSL_MIRROR_DIR_EGRESS;
	case ZEBRA_MIRROR_DIR_BOTH:
	default:
		return HSL_MIRROR_DIR_BOTH;
	}
}

void zebra_mirror_hsl_init(void)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MIRROR, "mirror HSL init");
	hsl_mirror_init();
}

void zebra_mirror_hsl_fini(void)
{
	hsl_mirror_fini();
}

int zebra_mirror_hsl_max_sessions(void)
{
	return hsl_mirror_max_sessions();
}

bool zebra_mirror_hsl_supports_stats(void)
{
	return hsl_mirror_supports_stats();
}

int zebra_mirror_hsl_session_sync(struct zebra_mirror_session *s)
{
	struct hsl_mirror_session hs;
	struct interface *dest_ifp;
	int ret;

	if (!s)
		return -EINVAL;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MIRROR,
		      "mirror sync id=%u dest=%s", s->id, s->dest.ifname);
	if (s->id == 0 || s->id > hsl_mirror_max_sessions()) {
		snprintf(s->last_error, sizeof(s->last_error),
			 "session %u exceeds HSL backend limit %d", s->id,
			 hsl_mirror_max_sessions());
		s->state = ZEBRA_MIRROR_STATE_ERROR;
		return -EOPNOTSUPP;
	}

	dest_ifp = zebra_switch_interface_lookup(s->dest.ifname);
	if (!dest_ifp || dest_ifp->ifindex == IFINDEX_INTERNAL) {
		snprintf(s->last_error, sizeof(s->last_error),
			 "destination %s has no usable ifindex",
			 s->dest.ifname);
		s->state = ZEBRA_MIRROR_STATE_MISSING;
		return -ENODEV;
	}

	/* Match the Linux tc path: tear down the old programming before a full
	 * reinstall.  hsl_mirror_session_sync() also does this, but clearing
	 * here ensures a validation failure cannot leave stale mirroring. */
	ret = hsl_mirror_session_clear(s->id);
	if (ret != HSL_OK && ret != HSL_ERR_NOENT) {
		snprintf(s->last_error, sizeof(s->last_error),
			 "HSL mirror session %u clear: %s", s->id,
			 hsl_status_str(ret));
		s->state = ZEBRA_MIRROR_STATE_ERROR;
		return mirror_hsl_errno(ret);
	}

	memset(&hs, 0, sizeof(hs));
	hs.used = true;
	hs.id = s->id;
	hs.type = HSL_MIRROR_SESSION_LOCAL_SPAN;
	snprintf(hs.dest_ifname, sizeof(hs.dest_ifname), "%s",
		 s->dest.ifname);
	hs.dest_ifindex = dest_ifp->ifindex;

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct zebra_mirror_source *src = &s->sources[i];
		struct hsl_mirror_source *hsrc;
		struct interface *sifp;

		if (!src->ifname[0])
			continue;

		if (hs.source_count >= HSL_MIRROR_MAX_SOURCES) {
			snprintf(s->last_error, sizeof(s->last_error),
				 "too many mirror sources");
			s->state = ZEBRA_MIRROR_STATE_ERROR;
			return -EINVAL;
		}

		sifp = zebra_switch_interface_lookup(src->ifname);
		if (!sifp || sifp->ifindex == IFINDEX_INTERNAL) {
			snprintf(s->last_error, sizeof(s->last_error),
				 "source %s has no usable ifindex",
				 src->ifname);
			s->state = ZEBRA_MIRROR_STATE_MISSING;
			return -ENODEV;
		}

		if (zebra_mirror_is_dest(sifp)) {
			snprintf(s->last_error, sizeof(s->last_error),
				 "source %s is a SPAN destination",
				 src->ifname);
			s->state = ZEBRA_MIRROR_STATE_ERROR;
			return -EINVAL;
		}

		hsrc = &hs.sources[hs.source_count++];
		hsrc->used = true;
		snprintf(hsrc->ifname, sizeof(hsrc->ifname), "%s",
			 src->ifname);
		hsrc->ifindex = sifp->ifindex;
		hsrc->dir = mirror_hsl_dir(src->dir);
	}

	ret = hsl_mirror_session_sync(&hs);
	if (ret != HSL_OK) {
		snprintf(s->last_error, sizeof(s->last_error),
			 "HSL mirror session %u: %s", s->id,
			 hsl_status_str(ret));
		s->state = ZEBRA_MIRROR_STATE_ERROR;
		return mirror_hsl_errno(ret);
	}

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct zebra_mirror_source *src = &s->sources[i];

		if (!src->ifname[0])
			continue;
		src->installed_rx = src->dir == ZEBRA_MIRROR_DIR_RX ||
				    src->dir == ZEBRA_MIRROR_DIR_BOTH;
		src->installed_tx = src->dir == ZEBRA_MIRROR_DIR_TX ||
				    src->dir == ZEBRA_MIRROR_DIR_BOTH;
	}

	s->state = ZEBRA_MIRROR_STATE_UP;
	s->last_error[0] = '\0';
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MIRROR,
		      "HSL session %u up dest=%s sources=%u", s->id,
		      s->dest.ifname, hs.source_count);
	return 0;
}

int zebra_mirror_hsl_session_clear(uint8_t id)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MIRROR, "mirror clear id=%u", id);
	int ret = hsl_mirror_session_clear(id);

	return mirror_hsl_errno(ret);
}

int zebra_mirror_hsl_stats(const char *ifname, bool ingress, uint16_t pref,
			   uint64_t *packets, uint64_t *bytes)
{
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_MIRROR,
		      "mirror stats if=%s ingress=%s pref=%u", ifname,
		      ingress ? "yes" : "no", pref);
	(void)ifname;
	(void)ingress;
	(void)pref;
	if (packets)
		*packets = 0;
	if (bytes)
		*bytes = 0;
	return -EOPNOTSUPP;
}
