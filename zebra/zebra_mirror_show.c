// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra port mirroring (local SPAN) show commands.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_mirror_show_clippy.c"

static const char *mirror_dest_state(const struct zebra_mirror_dest *dest)
{
	struct interface *ifp;

	if (!dest->present || !dest->ifname[0])
		return "not configured";

	ifp = zebra_switch_interface_lookup(dest->ifname);
	if (!ifp || ifp->ifindex == IFINDEX_INTERNAL)
		return "missing";

	if (!if_is_operative(ifp))
		return "down";

	return "up";
}

static void mirror_show_stats_line(struct vty *vty,
				   const struct zebra_mirror_source *src,
				   bool ingress)
{
	uint64_t pkts = 0, bytes = 0;
	int ret;

	if (!zebra_mirror_backend_supports_stats()) {
		vty_out(vty, "  %-18s %-11s %-14s %s\n", src->ifname,
			ingress ? "rx" : "tx", "-", "unsupported");
		return;
	}

	ret = zebra_mirror_hal_stats(src->ifname, ingress, src->pref, &pkts,
				     &bytes);
	vty_out(vty, "  %-18s %-11s %-14llu %llu\n", src->ifname,
		ingress ? "rx" : "tx", (unsigned long long)pkts,
		(unsigned long long)bytes);
	(void)ret;
}

static void mirror_show_stats_text(struct vty *vty,
				   const struct zebra_mirror_source *src)
{
	if (src->dir == ZEBRA_MIRROR_DIR_RX ||
	    src->dir == ZEBRA_MIRROR_DIR_BOTH)
		mirror_show_stats_line(vty, src, true);
	if (src->dir == ZEBRA_MIRROR_DIR_TX ||
	    src->dir == ZEBRA_MIRROR_DIR_BOTH)
		mirror_show_stats_line(vty, src, false);
}

static void mirror_show_stats_header(struct vty *vty)
{
	vty_out(vty, "  %-18s %-11s %-14s %s\n", "Source", "Direction",
		"Packets", "Bytes");
}

static unsigned mirror_source_count(const struct zebra_mirror_session *s)
{
	unsigned count = 0;

	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++)
		if (s->sources[i].ifname[0])
			count++;

	return count;
}

static void mirror_show_session_text(struct vty *vty, uint8_t id, bool detail,
				     bool stats)
{
	struct zebra_mirror_session *s = &zebra_mirror_sessions[id];
	struct zebra_mirror_source *src;

	if (!s->configured)
		return;

	vty_out(vty, "Session %u\n", id);
	vty_out(vty, "---------\n");
	vty_out(vty, "Type                     : Local Session\n");
	vty_out(vty, "State                    : %s\n",
		zebra_mirror_state_str(s->state));

	if (mirror_source_count(s)) {
		vty_out(vty, "Source Ports             :\n");
		for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
			const char *label = "Both";

			src = &s->sources[i];
			if (!src->ifname[0])
				continue;
			if (src->dir == ZEBRA_MIRROR_DIR_RX)
				label = "Rx Only";
			else if (src->dir == ZEBRA_MIRROR_DIR_TX)
				label = "Tx Only";
			vty_out(vty, "    %-20s : %s\n", label, src->ifname);
		}
	} else {
		vty_out(vty, "Source Ports             : none\n");
	}

	if (s->dest.present && s->dest.ifname[0]) {
		vty_out(vty, "Destination Ports        : %s\n",
			s->dest.ifname);
		vty_out(vty, "    Frame Copy           : Original (no VLAN rewrite)\n");
		vty_out(vty, "    Destination State    : %s\n",
			mirror_dest_state(&s->dest));
		vty_out(vty, "    Config Check         : %s\n",
			s->dest.clean ? "clean" : "failed");
		vty_out(vty, "    MTU                  : %u\n", s->dest.mtu);
	} else {
		vty_out(vty, "Destination Ports        : none\n");
	}

	if (s->last_error[0])
		vty_out(vty, "Last Error               : %s\n",
			s->last_error);

	if (detail) {
		if (zebra_mirror_backend_get() == ZEBRA_MIRROR_BACKEND_HSL) {
			vty_out(vty, "Programming              : HSL/HSAI\n");
			vty_out(vty, "HSL session id           : %u (HSAI %u)\n",
				s->id, s->id - 1);
		} else {
			vty_out(vty, "Filters                  :\n");
			if (!mirror_source_count(s)) {
				vty_out(vty, "    none\n");
			} else {
				for (uint16_t i = 0;
				     i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
					src = &s->sources[i];
					if (!src->ifname[0])
						continue;
					if (src->installed_rx ||
					    src->dir == ZEBRA_MIRROR_DIR_RX ||
					    src->dir == ZEBRA_MIRROR_DIR_BOTH)
						vty_out(vty,
							"    %-12s ingress  pref %-6u mirred -> %s %s\n",
							src->ifname, src->pref,
							s->dest.ifname,
							src->installed_rx
								? "installed"
								: "not installed");
					if (src->installed_tx ||
					    src->dir == ZEBRA_MIRROR_DIR_TX ||
					    src->dir == ZEBRA_MIRROR_DIR_BOTH)
						vty_out(vty,
							"    %-12s egress   pref %-6u mirred -> %s %s\n",
							src->ifname, src->pref,
							s->dest.ifname,
							src->installed_tx
								? "installed"
								: "not installed");
				}
			}
		}
		vty_out(vty, "Warnings                 :\n");
		vty_out(vty, "    %s\n",
			s->last_error[0] ? s->last_error : "none");
	}

	if (stats) {
		vty_out(vty, "\n");
		mirror_show_stats_header(vty);
		if (!mirror_source_count(s)) {
			vty_out(vty, "  none\n");
		} else {
			for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
				src = &s->sources[i];
				if (src->ifname[0])
					mirror_show_stats_text(vty, src);
			}
		}
	}

	vty_out(vty, "\n");
}

static struct json_object *mirror_show_stats_json(
	const struct zebra_mirror_source *src, bool ingress)
{
	struct json_object *stats = json_object_new_object();
	uint64_t pkts = 0, bytes = 0;
	int ret;

	if (!zebra_mirror_backend_supports_stats()) {
		json_object_boolean_add(stats, "available", false);
		json_object_string_add(stats, "reason",
				       "unsupported by backend");
		return stats;
	}

	ret = zebra_mirror_hal_stats(src->ifname, ingress, src->pref, &pkts,
				     &bytes);
	json_object_boolean_add(stats, "available", ret == 0);
	json_object_int_add(stats, "packets", (int64_t)pkts);
	json_object_int_add(stats, "bytes", (int64_t)bytes);

	return stats;
}

static struct json_object *mirror_show_session_json(uint8_t id, bool detail,
						    bool stats)
{
	struct zebra_mirror_session *s = &zebra_mirror_sessions[id];
	struct zebra_mirror_source *src;
	struct json_object *json, *sources, *dest;

	json = json_object_new_object();
	json_object_int_add(json, "id", id);
	json_object_string_add(json, "type", "local");
	json_object_string_add(json, "state",
			       zebra_mirror_state_str(s->state));

	sources = json_object_new_array();
	for (uint16_t i = 0; i < ZEBRA_MIRROR_MAX_SOURCES; i++) {
		struct json_object *jsrc;

		src = &s->sources[i];
		if (!src->ifname[0])
			continue;
		jsrc = json_object_new_object();

		json_object_string_add(jsrc, "interface", src->ifname);
		json_object_string_add(jsrc, "direction",
				       zebra_mirror_dir_str(src->dir));
		json_object_boolean_add(jsrc, "installed",
					src->installed_rx || src->installed_tx);
		if (stats) {
			json_object_object_add(
				jsrc, "statisticsRx",
				mirror_show_stats_json(src, true));
			json_object_object_add(
				jsrc, "statisticsTx",
				mirror_show_stats_json(src, false));
		}
		json_object_array_add(sources, jsrc);
	}
	json_object_object_add(json, "sources", sources);

	dest = json_object_new_object();
	json_object_string_add(dest, "interface", s->dest.ifname);
	json_object_string_add(dest, "state", mirror_dest_state(&s->dest));
	json_object_string_add(dest, "configCheck",
			       s->dest.clean ? "clean" : "failed");
	json_object_string_add(dest, "frameCopy",
			       "Original (no VLAN rewrite)");
	json_object_int_add(dest, "mtu", s->dest.mtu);
	json_object_object_add(json, "destination", dest);

	if (s->last_error[0])
		json_object_string_add(json, "lastError", s->last_error);

	(void)detail;

	return json;
}

static int mirror_show_common(struct vty *vty, uint8_t id, bool detail,
			      bool stats, bool json)
{
	struct json_object *root;
	bool found = false;

	if (json) {
		root = json_object_new_object();
		json_object_string_add(root, "backend",
				       zebra_mirror_backend_name());
		json_object_int_add(root, "maxSessions",
				    zebra_mirror_backend_max_sessions());
		json_object_boolean_add(
			root, "statisticsSupported",
			zebra_mirror_backend_supports_stats());
		json_object_object_add(root, "sessions",
				       json_object_new_array());
	} else {
		vty_out(vty, "Mirror backend: %s (max sessions %d, statistics %s)\n\n",
			zebra_mirror_backend_name(),
			zebra_mirror_backend_max_sessions(),
			zebra_mirror_backend_supports_stats() ? "supported"
							      : "unsupported");
	}

	for (uint8_t i = 1; i <= ZEBRA_MIRROR_MAX_SESSIONS; i++) {
		if (id && i != id)
			continue;
		if (!zebra_mirror_sessions[i].configured)
			continue;

		found = true;
		if (json) {
			struct json_object *sessions;

			json_object_object_get_ex(root, "sessions", &sessions);
			json_object_array_add(
				sessions,
				mirror_show_session_json(i, detail, stats));
		} else {
			mirror_show_session_text(vty, i, detail, stats);
		}
	}

	if (json) {
		if (!found)
			json_object_object_add(root, "sessions",
					       json_object_new_array());
		vty_json(vty, root);
	} else if (!found) {
		if (id)
			vty_out(vty, "No monitor session %u configured.\n", id);
		else
			vty_out(vty, "No monitor sessions configured.\n");
	}

	return CMD_SUCCESS;
}

DEFPY(show_monitor_session_all, show_monitor_session_all_cmd,
      "show monitor session all [detail$detail] [statistics$stats] [json$json]",
      SHOW_STR
      "Monitor configuration\n"
      "SPAN session\n"
      "All sessions\n"
      "Detailed output\n"
      "Traffic statistics\n"
      "JSON output\n")
{
	return mirror_show_common(vty, 0, detail, stats, json);
}

DEFPY(show_monitor_session_id, show_monitor_session_id_cmd,
      "show monitor session (1-16)$session [detail$detail] [statistics$stats] [json$json]",
      SHOW_STR
      "Monitor configuration\n"
      "SPAN session\n"
      "Session number\n"
      "Detailed output\n"
      "Traffic statistics\n"
      "JSON output\n")
{
	return mirror_show_common(vty, session, detail, stats, json);
}

DEFPY(show_monitor_session, show_monitor_session_cmd,
      "show monitor session",
      SHOW_STR
      "Monitor configuration\n"
      "SPAN session\n")
{
	return mirror_show_common(vty, 0, false, false, false);
}

void zebra_mirror_show_init(void)
{
	install_element(VIEW_NODE, &show_monitor_session_cmd);
	install_element(VIEW_NODE, &show_monitor_session_all_cmd);
	install_element(VIEW_NODE, &show_monitor_session_id_cmd);
}
