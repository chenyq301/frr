// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL Mirror (local SPAN) object implementation.
 *
 * This module is intentionally independent of zebra.  zebra_mirror.c owns
 * configuration and the destination clean check; zebra_mirror_hsl.c is the
 * thin adapter.  The HSAI boundary is hsl_sdk_ctc_mirror_*.
 */

#include "hsl_mirror.h"

#include "hsl_if.h"

static struct hsl_mirror_session mirror_sessions[HSL_MIRROR_MAX_SESSIONS + 1];
static int mirror_max_sessions = HSL_SDK_MIRROR_MAX_SESSIONS;
static bool mirror_inited;

const char *hsl_mirror_dir_str(uint8_t dir)
{
	switch (dir) {
	case HSL_MIRROR_DIR_INGRESS:
		return "ingress";
	case HSL_MIRROR_DIR_EGRESS:
		return "egress";
	case HSL_MIRROR_DIR_BOTH:
		return "both";
	}
	return "unknown";
}

void hsl_mirror_init(void)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	int max;

	if (mirror_inited)
		return;

	memset(mirror_sessions, 0, sizeof(mirror_sessions));
	mirror_inited = true;

	/*
	 * hsl_if owns the ifindex -> port_index map.  It is also initialized by
	 * zebra_hal_if_init(); this call is idempotent.  Calling it here makes
	 * the standalone HSL mirror unit test and early mirror configuration
	 * work without depending on zebra init order.
	 */
	hsl_if_init();
	(void)hsl_sdk_ctc_mirror_init();

	max = hsl_sdk_ctc_mirror_max_sessions();
	if (max <= 0 || max > HSL_MIRROR_MAX_SESSIONS)
		max = HSL_MIRROR_MAX_SESSIONS;
	mirror_max_sessions = max;

	HSL_LOG(HSL_DBG_API | HSL_DBG_MIRROR,
		"Mirror init: max_sessions=%d stats=%s", mirror_max_sessions,
		hsl_mirror_supports_stats() ? "yes" : "no");
}

void hsl_mirror_fini(void)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	if (!mirror_inited)
		return;

	for (uint8_t id = 1; id <= HSL_MIRROR_MAX_SESSIONS; id++)
		if (mirror_sessions[id].used && mirror_sessions[id].installed)
			(void)hsl_mirror_session_clear(id);

	memset(mirror_sessions, 0, sizeof(mirror_sessions));
	mirror_inited = false;
	HSL_LOG(HSL_DBG_API | HSL_DBG_MIRROR, "Mirror fini");
}

int hsl_mirror_max_sessions(void)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	if (!mirror_inited)
		hsl_mirror_init();
	return mirror_max_sessions;
}

bool hsl_mirror_supports_stats(void)
{
	/* HSAI 2.0.21 has no structured mirror counters. */
	HSL_ENTER(HSL_DBG_MIRROR, "");
	return false;
}

static int mirror_resolve_port_index(uint32_t ifindex, uint32_t *port_index)
{
	uint32_t resolved = 0;

	if (!ifindex || !port_index)
		return HSL_ERR_INVAL;

	if (hsl_if_port_index_by_ifindex(ifindex, &resolved) == HSL_OK &&
	    resolved) {
		*port_index = resolved;
		return HSL_OK;
	}

	/*
	 * Lab/reference fallback only.  A board must populate the real
	 * ifindex -> HSAI port_index mapping during port bring-up; Linux
	 * ifindex is not guaranteed to be the HSAI port index.
	 */
	resolved = ifindex & 0xff;
	if (!resolved)
		resolved = 1;
	*port_index = resolved;
	HSL_LOG(HSL_DBG_MIRROR | HSL_DBG_ERROR,
		"Mirror: no port map for ifindex=%u, using lab fallback port_index=%u",
		ifindex, resolved);
	return HSL_OK;
}

static int mirror_validate_source(const struct hsl_mirror_session *s,
				  uint16_t idx)
{
	const struct hsl_mirror_source *src;

	if (!s || idx >= s->source_count)
		return HSL_ERR_INVAL;

	src = &s->sources[idx];
	if (!src->used || !src->ifname[0] || !src->ifindex)
		return HSL_ERR_INVAL;
	if (src->dir > HSL_MIRROR_DIR_BOTH)
		return HSL_ERR_INVAL;
	if (src->port_index && src->port_index == s->dest_port_index)
		return HSL_ERR_INVAL;

	for (uint16_t i = 0; i < idx; i++) {
		const struct hsl_mirror_source *prev = &s->sources[i];

		if (!prev->used || !prev->ifname[0])
			continue;
		if (!strcmp(prev->ifname, src->ifname))
			return HSL_ERR_EXIST;
	}

	return HSL_OK;
}

/*
 * SDK mirror binds a source port/direction to one session, and a destination
 * port can only belong to one session.  Keep the first version strict: a port
 * used as a source or destination by another installed session is rejected.
 */
static int mirror_check_conflicts(const struct hsl_mirror_session *cur)
{
	for (uint8_t id = 1; id <= mirror_max_sessions; id++) {
		const struct hsl_mirror_session *other = &mirror_sessions[id];

		if (!other->used || !other->installed || other->id == cur->id)
			continue;

		if (other->dest_port_index == cur->dest_port_index)
			return HSL_ERR_EXIST;

		for (uint16_t i = 0; i < cur->source_count; i++) {
			const struct hsl_mirror_source *s = &cur->sources[i];

			if (!s->used)
				continue;
			if (s->port_index == other->dest_port_index)
				return HSL_ERR_EXIST;
			for (uint16_t j = 0; j < other->source_count; j++) {
				const struct hsl_mirror_source *o =
					&other->sources[j];

				if (!o->used)
					continue;
				if (s->port_index == o->port_index)
					return HSL_ERR_EXIST;
			}
		}
	}

	return HSL_OK;
}

int hsl_mirror_session_sync(const struct hsl_mirror_session *s)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	struct hsl_mirror_session cur;
	struct hsl_ctc_mirror_session ha;
	int ret;

	if (!s)
		return HSL_ERR_INVAL;
	if (!mirror_inited)
		hsl_mirror_init();

	if (!s->used) {
		if (s->id == 0 || s->id > HSL_MIRROR_MAX_SESSIONS)
			return HSL_ERR_INVAL;
		return hsl_mirror_session_clear(s->id);
	}

	if (s->id == 0 || s->id > mirror_max_sessions)
		return HSL_ERR_NOTSUP;
	if (s->source_count > HSL_MIRROR_MAX_SOURCES)
		return HSL_ERR_INVAL;
	if (!s->dest_ifname[0] || !s->dest_ifindex)
		return HSL_ERR_INVAL;

	cur = *s;
	cur.used = true;
	if (!cur.type)
		cur.type = HSL_MIRROR_SESSION_LOCAL_SPAN;
	cur.installed = false;
	cur.last_error = 0;

	if (!cur.dest_port_index) {
		ret = mirror_resolve_port_index(cur.dest_ifindex,
						&cur.dest_port_index);
		if (ret != HSL_OK)
			return ret;
	}

	for (uint16_t i = 0; i < cur.source_count; i++) {
		struct hsl_mirror_source *src = &cur.sources[i];

		if (!src->port_index) {
			ret = mirror_resolve_port_index(src->ifindex,
							&src->port_index);
			if (ret != HSL_OK)
				return ret;
		}
		ret = mirror_validate_source(&cur, i);
		if (ret != HSL_OK)
			return ret;
	}

	ret = mirror_check_conflicts(&cur);
	if (ret != HSL_OK)
		return ret;

	/* Re-converge from a clean hardware state. */
	if (mirror_sessions[cur.id].used &&
	    mirror_sessions[cur.id].installed) {
		ret = hsl_mirror_session_clear(cur.id);
		if (ret != HSL_OK)
			return ret;
	}

	ha.session_id = (uint8_t)(cur.id - 1);
	ha.dest_port_index = cur.dest_port_index;
	ha.type = cur.type;

	/*
	 * Best-effort cleanup of a stale hardware session after a daemon
	 * restart or a previous incomplete rollback.  HSAI has no structured
	 * get, so HSL cannot know whether it exists; a failed delete is
	 * harmless and the following add is authoritative.
	 */
	(void)hsl_sdk_ctc_mirror_session_del(ha.session_id,
					     cur.dest_port_index);

	ret = hsl_sdk_ctc_mirror_session_add(&ha);
	if (ret != HSL_OK) {
		cur.last_error = ret;
		mirror_sessions[cur.id] = cur;
		HSL_LOG(HSL_DBG_MIRROR | HSL_DBG_ERROR,
			"Mirror session %u add failed: %s", cur.id,
			hsl_status_str(ret));
		return ret;
	}

	for (uint16_t i = 0; i < cur.source_count; i++) {
		struct hsl_mirror_source *src = &cur.sources[i];

		ret = hsl_sdk_ctc_mirror_source_add(ha.session_id,
						    src->port_index, src->dir);
		if (ret == HSL_OK)
			continue;

		/* Roll back the sources already installed, then the session. */
		{
			bool rollback_ok = true;

			for (uint16_t j = i; j > 0; j--) {
				struct hsl_mirror_source *done =
					&cur.sources[j - 1];

				if (hsl_sdk_ctc_mirror_source_del(
					    ha.session_id, done->port_index,
					    done->dir) != HSL_OK)
					rollback_ok = false;
			}
			if (hsl_sdk_ctc_mirror_session_del(
				    ha.session_id, cur.dest_port_index) !=
			    HSL_OK)
				rollback_ok = false;
			cur.installed = !rollback_ok;
		}

		cur.last_error = ret;
		mirror_sessions[cur.id] = cur;
		HSL_LOG(HSL_DBG_MIRROR | HSL_DBG_ERROR,
			"Mirror session %u source %s add failed: %s%s", cur.id,
			src->ifname, hsl_status_str(ret),
			cur.installed ? " (rollback incomplete)" : "");
		return ret;
	}

	cur.installed = true;
	cur.last_error = 0;
	mirror_sessions[cur.id] = cur;

	HSL_LOG(HSL_DBG_API | HSL_DBG_MIRROR,
		"Mirror session %u up: dest=%s port_index=%u sources=%u",
		cur.id, cur.dest_ifname, cur.dest_port_index,
		cur.source_count);
	return HSL_OK;
}

int hsl_mirror_session_clear(uint8_t id)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	struct hsl_mirror_session *s;
	uint8_t ha_id;
	int ret = HSL_OK;
	int sret;

	if (id == 0 || id > HSL_MIRROR_MAX_SESSIONS)
		return HSL_ERR_INVAL;
	if (!mirror_inited)
		return HSL_OK;

	s = &mirror_sessions[id];
	if (!s->used || !s->installed)
		return HSL_OK;

	ha_id = (uint8_t)(id - 1);

	for (uint16_t i = s->source_count; i > 0; i--) {
		struct hsl_mirror_source *src = &s->sources[i - 1];

		if (!src->used)
			continue;
		sret = hsl_sdk_ctc_mirror_source_del(ha_id, src->port_index,
						     src->dir);
		if (sret != HSL_OK && ret == HSL_OK)
			ret = sret;
	}

	sret = hsl_sdk_ctc_mirror_session_del(ha_id, s->dest_port_index);
	if (sret != HSL_OK && ret == HSL_OK)
		ret = sret;

	s->installed = sret == HSL_OK ? false : true;
	s->last_error = ret;

	HSL_LOG(HSL_DBG_API | HSL_DBG_MIRROR,
		"Mirror session %u clear: result=%s installed=%s", id,
		hsl_status_str(ret), s->installed ? "yes" : "no");
	return ret;
}

int hsl_mirror_stats(const struct hsl_mirror_source *src, uint64_t *packets_rx,
		     uint64_t *bytes_rx, uint64_t *packets_tx,
		     uint64_t *bytes_tx)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	if (packets_rx)
		*packets_rx = 0;
	if (bytes_rx)
		*bytes_rx = 0;
	if (packets_tx)
		*packets_tx = 0;
	if (bytes_tx)
		*bytes_tx = 0;

	HSL_LOG(HSL_DBG_MIRROR,
		"Mirror stats unsupported for %s", src ? src->ifname : "-");
	return HSL_ERR_NOTSUP;
}

struct hsl_mirror_session *hsl_mirror_lookup(uint8_t id)
{
	if (id == 0 || id > HSL_MIRROR_MAX_SESSIONS)
		return NULL;
	if (!mirror_sessions[id].used)
		return NULL;
	return &mirror_sessions[id];
}

void hsl_mirror_dump(void)
{
	HSL_ENTER(HSL_DBG_MIRROR, "");
	if (!mirror_inited) {
		HSL_LOG(HSL_DBG_MIRROR, "Mirror dump: not initialized");
		return;
	}

	for (uint8_t id = 1; id <= HSL_MIRROR_MAX_SESSIONS; id++) {
		struct hsl_mirror_session *s = &mirror_sessions[id];

		if (!s->used)
			continue;
		HSL_LOG(HSL_DBG_MIRROR,
			"Mirror dump id=%u installed=%s dest=%s ifindex=%u port_index=%u sources=%u err=%s",
			id, s->installed ? "yes" : "no", s->dest_ifname,
			s->dest_ifindex, s->dest_port_index, s->source_count,
			hsl_status_str(s->last_error));
		for (uint16_t i = 0; i < s->source_count; i++) {
			struct hsl_mirror_source *src = &s->sources[i];

			if (!src->used)
				continue;
			HSL_LOG(HSL_DBG_MIRROR,
				"  source %s ifindex=%u port_index=%u dir=%s",
				src->ifname, src->ifindex, src->port_index,
				hsl_mirror_dir_str(src->dir));
		}
	}
}
