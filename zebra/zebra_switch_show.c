// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport / VLAN show commands.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "json.h"
#include "memory.h"
#include "prefix.h"
#include "vrf.h"
#include "vty.h"

#include "zebra/interface.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_ns.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_show_clippy.c"

static void switch_show_members_from_allowed(const struct zebra_switchport *cfg,
					     char *buf, size_t len)
{
	zebra_switchport_vlans_string(cfg, buf, len);
}

static void switch_show_port_detail(struct vty *vty, struct interface *ifp,
				    uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	char allowed[512];

	if (!zif) {
		vty_out(vty, "%% Interface %s is not a switchport\n", ifp->name);
		return;
	}

	if (svi_vlan) {
		char members[512];

		zebra_switch_vlan_members_string(svi_vlan, members,
						 sizeof(members));
		vty_out(vty, "Interface %s\n", ifp->name);
		vty_out(vty, "  Type: L3 VLAN interface\n");
		vty_out(vty, "  VLAN: %u\n", svi_vlan);
		vty_out(vty, "  Member ports: %s\n",
			members[0] ? members : "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		vty_out(vty, "%% Interface %s is not a switchport\n", ifp->name);
		return;
	}

	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	vty_out(vty, "Interface %s\n", ifp->name);
	vty_out(vty, "  Switchport: enabled\n");
	vty_out(vty, "  Mode: %s\n", zebra_switchport_mode_str(cfg->mode));
	vty_out(vty, "  Access VLAN: %u\n", cfg->access_vlan);
	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_TRUNK)
		vty_out(vty, "  Native VLAN: %u\n", cfg->native_vlan);
	else
		vty_out(vty, "  Native VLAN: -\n");
	vty_out(vty, "  Trunk allowed VLANs: %s\n",
		allowed[0] ? allowed : "-");
}

static void switch_show_port_table_row(struct vty *vty, const char *vrfname,
				       struct interface *ifp, uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	char allowed[512];

	if (svi_vlan) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "L3", "-", "-", "-", "-");
		return;
	}

	if (!zif) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "disabled", "-", "-", "-", "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		vty_out(vty, "%-10s%-16s%-12s%-8s%-13s%-13s%s\n", vrfname,
			ifp->name, "disabled", "-", "-", "-", "-");
		return;
	}

	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));
	vty_out(vty, "%-10s%-16s%-12s%-8s%-13u%-13u%s\n", vrfname, ifp->name,
		"enabled", zebra_switchport_mode_str(cfg->mode),
		cfg->access_vlan, cfg->native_vlan,
		allowed[0] ? allowed : "-");
}

static void switch_show_allowed_json(struct json_object *json_if,
				     const struct zebra_switchport *cfg)
{
	json_object *json_array = json_object_new_array();

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		if (bf_is_inited(cfg->trunk_allow) &&
		    bf_test_index(cfg->trunk_allow, vid))
			json_object_array_add(json_array,
					      json_object_new_int(vid));
	}

	json_object_object_add(json_if, "trunkAllowedVlans", json_array);
}

static void switch_show_port_json(struct json_object *json_parent,
				  struct interface *ifp, uint16_t svi_vlan)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	json_object *json_if = json_object_new_object();

	json_object_object_add(json_parent, ifp->name, json_if);
	json_object_string_add(json_if, "vrfName",
			       ifp->vrf ? ifp->vrf->name : "default");

	if (svi_vlan) {
		json_object_string_add(json_if, "type", "l3-vlan");
		json_object_int_add(json_if, "sviVlan", svi_vlan);
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	if (!zif) {
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	cfg = &zif->switchport;
	json_object_boolean_add(json_if, "switchport", cfg->enabled);
	json_object_string_add(json_if, "mode",
			       cfg->enabled ? zebra_switchport_mode_str(cfg->mode)
					    : "none");
	json_object_int_add(json_if, "accessVlan",
			    cfg->enabled ? cfg->access_vlan : 0);
	json_object_int_add(json_if, "nativeVlan",
			    cfg->enabled ? cfg->native_vlan : 0);
	switch_show_allowed_json(json_if, cfg);
}

void zebra_switch_if_brief_vty(const struct interface *ifp, char *mode,
			       size_t mode_len, char *detail,
			       size_t detail_len)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;
	char allowed[512];

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		snprintf(mode, mode_len, "L3");
		snprintf(detail, detail_len, "VLAN %u", svi_vlan);
		return;
	}

	if (!zif) {
		snprintf(mode, mode_len, "-");
		snprintf(detail, detail_len, "-");
		return;
	}

	cfg = &zif->switchport;
	if (!cfg->enabled) {
		snprintf(mode, mode_len, "-");
		snprintf(detail, detail_len, "-");
		return;
	}

	snprintf(mode, mode_len, "%s", zebra_switchport_mode_str(cfg->mode));
	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		snprintf(detail, detail_len, "VLAN %u", cfg->access_vlan);
	} else if (cfg->native_vlan && allowed[0]) {
		snprintf(detail, detail_len, "native %u, allow %s",
			 cfg->native_vlan, allowed);
	} else if (cfg->native_vlan) {
		snprintf(detail, detail_len, "native %u", cfg->native_vlan);
	} else if (allowed[0]) {
		snprintf(detail, detail_len, "allow %s", allowed);
	} else {
		snprintf(detail, detail_len, "-");
	}
}

void zebra_switch_if_brief_json(struct json_object *json_if,
				const struct interface *ifp)
{
	const struct zebra_if *zif = ifp->info;
	const struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		json_object_int_add(json_if, "sviVlan", svi_vlan);
		json_object_boolean_add(json_if, "switchport", false);
		return;
	}

	if (!zif)
		return;

	cfg = &zif->switchport;
	json_object_boolean_add(json_if, "switchport", cfg->enabled);
	if (!cfg->enabled)
		return;

	json_object_string_add(json_if, "switchportMode",
			       zebra_switchport_mode_str(cfg->mode));
	json_object_int_add(json_if, "accessVlan", cfg->access_vlan);
	json_object_int_add(json_if, "trunkNativeVlan", cfg->native_vlan);
	switch_show_allowed_json(json_if, cfg);
}

static int zebra_switch_if_extra_info(struct vty *vty,
				      json_object *json_if,
				      struct interface *ifp)
{
	struct zebra_if *zif = ifp->info;
	struct zebra_switchport *cfg;
	uint16_t svi_vlan = 0;
	char allowed[512];

	if (zebra_switch_svi_parse(ifp->name, &svi_vlan)) {
		char members[512];

		zebra_switch_vlan_members_string(svi_vlan, members,
						 sizeof(members));
		if (vty) {
			vty_out(vty, "  Type: L3 VLAN interface\n");
			vty_out(vty, "  VLAN: %u\n", svi_vlan);
			vty_out(vty, "  Member ports: %s\n",
				members[0] ? members : "-");
		} else if (json_if) {
			json_object_int_add(json_if, "sviVlan", svi_vlan);
			json_object_string_add(json_if, "sviMembers",
					       members[0] ? members : "");
		}
		return 0;
	}

	if (!zif || !zif->switchport.enabled)
		return 0;

	cfg = &zif->switchport;
	switch_show_members_from_allowed(cfg, allowed, sizeof(allowed));

	if (vty) {
		vty_out(vty, "  Switchport: enabled\n");
		vty_out(vty, "  Switchport mode: %s\n",
			zebra_switchport_mode_str(cfg->mode));
		vty_out(vty, "  Access VLAN: %u\n", cfg->access_vlan);
		vty_out(vty, "  Native VLAN: %u\n", cfg->native_vlan);
		vty_out(vty, "  Trunk allowed VLANs: %s\n",
			allowed[0] ? allowed : "-");
	} else if (json_if) {
		json_object_boolean_add(json_if, "switchport", true);
		json_object_string_add(json_if, "switchportMode",
				       zebra_switchport_mode_str(cfg->mode));
		json_object_int_add(json_if, "accessVlan", cfg->access_vlan);
		json_object_int_add(json_if, "trunkNativeVlan",
				    cfg->native_vlan);
		switch_show_allowed_json(json_if, cfg);
	}

	return 0;
}

DEFPY(show_switchport_interface, show_switchport_interface_cmd,
      "show switchport interface [IFNAME$ifname] [json$uj]",
      SHOW_STR
      "Switchport information\n"
      "Interface information\n"
      "Interface name\n"
      JSON_STR)
{
	struct interface *ifp;
	struct vrf *vrf;
	json_object *json = NULL;
	uint16_t svi_vlan = 0;
	bool found = false;

	if (uj)
		json = json_object_new_object();

	if (ifname) {
		ifp = zebra_switch_interface_lookup(ifname);
		if (!ifp) {
			if (json) {
				vty_json(vty, json);
			} else {
				vty_out(vty, "%% Interface %s not found\n",
					ifname);
			}
			return CMD_WARNING;
		}

		zebra_switch_svi_parse(ifp->name, &svi_vlan);
		if (json)
			switch_show_port_json(json, ifp, svi_vlan);
		else
			switch_show_port_detail(vty, ifp, svi_vlan);

		if (json)
			vty_json(vty, json);
		return CMD_SUCCESS;
	}

	if (!json) {
		vty_out(vty,
			"%-10s%-16s%-12s%-8s%-13s%-13s%s\n",
			"VRF", "Interface", "Switchport", "Mode",
			"Access VLAN", "Native VLAN", "Trunk Allowed VLANs");
		vty_out(vty,
			"%-10s%-16s%-12s%-8s%-13s%-13s%s\n",
			"----------", "----------------", "------------",
			"--------", "-------------", "-------------",
			"-------------------");
	}

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		FOR_ALL_INTERFACES (vrf, ifp) {
			zebra_switch_svi_parse(ifp->name, &svi_vlan);
			found = true;
			if (json)
				switch_show_port_json(json, ifp, svi_vlan);
			else
				switch_show_port_table_row(vty, vrf->name, ifp,
							   svi_vlan);
		}
	}

	if (!found && !json)
		vty_out(vty, "%% No interfaces found\n");

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

DEFPY(show_switch_vlan, show_switch_vlan_cmd,
      "show switch vlan [(1-4094)$vlan_id] [json$uj]",
      SHOW_STR
      "Switch configuration\n"
      "VLAN information\n"
      "VLAN ID\n"
      JSON_STR)
{
	json_object *json = NULL;
	bool first = true;
	uint16_t wanted_vlan = (uint16_t)vlan_id;

	if (wanted_vlan && !zebra_switch_vlan_exists(wanted_vlan)) {
		if (uj) {
			vty_out(vty, "{}\n");
		} else {
			vty_out(vty, "%% VLAN %u does not exist\n",
				wanted_vlan);
		}
		return CMD_WARNING;
	}

	if (uj)
		json = json_object_new_object();
	else
		vty_out(vty, "%-6s%-18s%s\n", "VLAN", "L3 Interface",
			"Member Ports");

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		char ifname[IFNAMSIZ];
		char members[512];
		json_object *json_vlan;
		char key[16];

		if (wanted_vlan && vid != wanted_vlan)
			continue;

		if (!zebra_switch_vlan_exists(vid))
			continue;

		zebra_switch_svi_name(vid, ifname, sizeof(ifname));
		zebra_switch_vlan_members_string(vid, members, sizeof(members));

		if (json) {
			snprintf(key, sizeof(key), "%u", vid);
			json_vlan = json_object_new_object();
			json_object_object_add(json, key, json_vlan);
			json_object_string_add(json_vlan, "l3Interface",
					       zebra_switch_svi_exists(vid)
						       ? ifname
						       : "");
			json_object_string_add(json_vlan, "members", members);
		} else {
			vty_out(vty, "%-6u%-18s%s\n", vid,
				zebra_switch_svi_exists(vid) ? ifname : "-",
				members[0] ? members : "-");
		}
		first = false;
	}

	if (!first && !json)
		vty_out(vty, "\n");

	if (json)
		vty_json(vty, json);

	return CMD_SUCCESS;
}

struct fdb_show_entry_ctx {
	struct zebra_fdb_entry **entries;
	size_t count;
	size_t size;
	const struct ethaddr *mac;
	ifindex_t ifindex;
	uint16_t vlan;
	enum zebra_fdb_type type;
	bool filter_type;
	bool show_system;
};

static int fdb_show_collect_cb(struct zebra_fdb_entry *entry, void *arg)
{
	struct fdb_show_entry_ctx *ctx = arg;

	if (!ctx->show_system && entry->type == ZEBRA_FDB_SYSTEM)
		return 0;
	if (ctx->filter_type && entry->type != ctx->type)
		return 0;
	if (ctx->mac && memcmp(&entry->key.mac, ctx->mac,
			       sizeof(*ctx->mac)) != 0)
		return 0;
	if (ctx->ifindex && entry->ifindex != ctx->ifindex)
		return 0;
	if (ctx->vlan && entry->key.vid != ctx->vlan)
		return 0;

	if (ctx->count == ctx->size) {
		ctx->size = ctx->size ? ctx->size * 2 : 64;
		ctx->entries = XREALLOC(MTYPE_TMP, ctx->entries,
					ctx->size * sizeof(*ctx->entries));
	}
	ctx->entries[ctx->count++] = entry;
	return 0;
}

static int fdb_show_cmp(const void *a, const void *b)
{
	const struct zebra_fdb_entry *ea = *(const struct zebra_fdb_entry **)a;
	const struct zebra_fdb_entry *eb = *(const struct zebra_fdb_entry **)b;

	if (ea->key.vid != eb->key.vid)
		return ea->key.vid < eb->key.vid ? -1 : 1;

	return memcmp(&ea->key.mac, &eb->key.mac, sizeof(ea->key.mac));
}

static const char *fdb_show_port(const struct zebra_fdb_entry *entry, char *buf,
				 size_t len)
{
	struct interface *ifp;

	if (entry->type == ZEBRA_FDB_SYSTEM) {
		snprintf(buf, len, "CPU");
		return buf;
	}

	if (entry->ifname[0]) {
		snprintf(buf, len, "%s", entry->ifname);
		return buf;
	}

	if (entry->ifindex) {
		ifp = if_lookup_by_index_per_ns(zebra_ns_lookup(entry->nsid),
						entry->ifindex);
		if (ifp) {
			snprintf(buf, len, "%s", ifp->name);
			return buf;
		}
	}

	snprintf(buf, len, "-");
	return buf;
}

static void fdb_show_json_entry(json_object *array,
				const struct zebra_fdb_entry *entry)
{
	json_object *obj = json_object_new_object();
	char macbuf[ETHER_ADDR_STRLEN];
	char portbuf[IFNAMSIZ];

	prefix_mac2str(&entry->key.mac, macbuf, sizeof(macbuf));
	fdb_show_port(entry, portbuf, sizeof(portbuf));

	json_object_int_add(obj, "vlan", entry->key.vid);
	json_object_string_add(obj, "mac", macbuf);
	json_object_string_add(obj, "type",
			       zebra_fdb_type_str(entry->type));
	json_object_string_add(obj, "port", portbuf);
	json_object_int_add(obj, "ifindex", entry->ifindex);
	json_object_boolean_add(obj, "configured", entry->configured);
	json_object_boolean_add(obj, "installed", entry->installed);
	json_object_int_add(obj, "moveCount", entry->move_count);
	json_object_array_add(array, obj);
}

static int fdb_show_filter_type(const char *type, bool *show_system,
				bool *filter, enum zebra_fdb_type *out)
{
	*show_system = false;
	*filter = false;

	if (!type || !strcmp(type, "all"))
		return 0;

	if (!strcmp(type, "system")) {
		*show_system = true;
		*filter = true;
		*out = ZEBRA_FDB_SYSTEM;
		return 0;
	}

	*filter = true;
	if (!strcmp(type, "dynamic"))
		*out = ZEBRA_FDB_DYNAMIC;
	else if (!strcmp(type, "static"))
		*out = ZEBRA_FDB_STATIC;
	else if (!strcmp(type, "sticky"))
		*out = ZEBRA_FDB_STICKY;
	else if (!strcmp(type, "secure"))
		return 1; /* no secure entries in this release */
	else
		return -1;

	return 0;
}

DEFPY(show_mac_address_table, show_mac_address_table_cmd,
      "show mac address-table [address WORD$mac] [interface IFNAME$ifname] [vlan (1-4094)$vlan] [<dynamic|static|system|sticky|secure|all>$type] [json$json]",
      SHOW_STR
      "MAC address table\n"
      "MAC address table\n"
      "MAC address\n"
      "MAC address (xxxx.xxxx.xxxx or xx:xx:xx:xx:xx:xx)\n"
      "Interface\n"
      "Interface name\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Dynamic entries\n"
      "Static entries\n"
      "System entries (CPU)\n"
      "Sticky entries\n"
      "Secure entries\n"
      "All entries\n"
      JSON_STR)
{
	struct fdb_show_entry_ctx ctx = {
		.vlan = (uint16_t)vlan,
	};
	struct interface *ifp = NULL;
	struct ethaddr addr;
	json_object *json_root = NULL;
	json_object *entries = NULL;
	size_t i;
	int filter_ret;

	if (mac && zebra_fdb_mac_parse(mac, &addr) < 0) {
		vty_out(vty, "%% Invalid MAC address: %s\n", mac);
		return CMD_WARNING;
	}
	if (mac)
		ctx.mac = &addr;

	if (ifname) {
		ifp = zebra_switch_interface_lookup(ifname);
		if (!ifp) {
			vty_out(vty, "%% Interface %s not found\n", ifname);
			return CMD_WARNING;
		}
		ctx.ifindex = ifp->ifindex;
	}

	filter_ret = fdb_show_filter_type(type, &ctx.show_system,
					  &ctx.filter_type, &ctx.type);
	if (filter_ret < 0) {
		vty_out(vty, "%% Unknown MAC address table type: %s\n",
			type);
		return CMD_WARNING;
	}
	if (filter_ret > 0) {
		/* secure: no entries in this release */
		ctx.count = 0;
	} else {
		zebra_fdb_walk(fdb_show_collect_cb, &ctx);
	}

	if (ctx.count > 1)
		qsort(ctx.entries, ctx.count, sizeof(*ctx.entries),
		      fdb_show_cmp);

	if (json) {
		json_root = json_object_new_object();
		json_object_int_add(json_root, "agingTime",
				    zebra_fdb_get_aging_time());
		json_object_int_add(json_root, "total", ctx.count);
		entries = json_object_new_array();
		json_object_object_add(json_root, "entries", entries);
		for (i = 0; i < ctx.count; i++)
			fdb_show_json_entry(entries, ctx.entries[i]);
		vty_json(vty, json_root);
	} else {
		vty_out(vty, "%-6s%-18s%-12s%s\n", "Vlan", "Mac Address",
			"Type", "Ports");
		vty_out(vty, "%-6s%-18s%-12s%s\n", "----", "-----------",
			"--------", "-----");
		for (i = 0; i < ctx.count; i++) {
			const struct zebra_fdb_entry *entry = ctx.entries[i];
			char macbuf[ZEBRA_FDB_MAC_STRLEN];
			char portbuf[IFNAMSIZ];

			zebra_fdb_mac_cisco(&entry->key.mac, macbuf,
					    sizeof(macbuf));
			fdb_show_port(entry, portbuf, sizeof(portbuf));
			vty_out(vty, "%-6u%-18s%-12s%s\n",
				entry->key.vid, macbuf,
				zebra_fdb_type_str(entry->type), portbuf);
		}
		vty_out(vty, "\nTotal Mac Addresses for this criterion: %zu\n",
			ctx.count);
	}

	XFREE(MTYPE_TMP, ctx.entries);
	return CMD_SUCCESS;
}

struct fdb_count_ctx {
	uint32_t dynamic;
	uint32_t static_;
	uint32_t sticky;
};

DEFPY(show_mac_address_table_count, show_mac_address_table_count_cmd,
      "show mac address-table count [vlan (1-4094)$vlan] [json$json]",
      SHOW_STR
      "MAC address table\n"
      "MAC address table\n"
      "Entry counts\n"
      "VLAN\n"
      "VLAN identifier\n"
      JSON_STR)
{
	struct fdb_count_ctx counts = {};
	json_object *json_obj;
	struct fdb_show_entry_ctx show = {
		.vlan = (uint16_t)vlan,
	};

	/* Use a filtered walk: collect only the requested VLAN. */
	zebra_fdb_walk(fdb_show_collect_cb, &show);
	for (size_t i = 0; i < show.count; i++) {
		switch (show.entries[i]->type) {
		case ZEBRA_FDB_DYNAMIC:
			counts.dynamic++;
			break;
		case ZEBRA_FDB_STATIC:
			counts.static_++;
			break;
		case ZEBRA_FDB_STICKY:
			counts.sticky++;
			break;
		case ZEBRA_FDB_SYSTEM:
			break;
		}
	}
	XFREE(MTYPE_TMP, show.entries);

	json_obj = json_object_new_object();
	json_object_int_add(json_obj, "agingTime",
			    zebra_fdb_get_aging_time());
	json_object_int_add(json_obj, "dynamic", counts.dynamic);
	json_object_int_add(json_obj, "static", counts.static_);
	json_object_int_add(json_obj, "sticky", counts.sticky);
	json_object_int_add(json_obj, "total",
			    counts.dynamic + counts.static_ + counts.sticky);

	if (json)
		vty_json(vty, json_obj);
	else {
		vty_out(vty, "Dynamic Address Count: %u\n", counts.dynamic);
		vty_out(vty, "Static Address Count: %u\n", counts.static_);
		vty_out(vty, "Sticky Address Count: %u\n", counts.sticky);
		vty_out(vty, "Total Mac Addresses: %u\n",
			counts.dynamic + counts.static_ + counts.sticky);
		json_object_free(json_obj);
	}

	return CMD_SUCCESS;
}

DEFPY(show_mac_address_table_aging_time,
      show_mac_address_table_aging_time_cmd,
      "show mac address-table aging-time [json$json]",
      SHOW_STR
      "MAC address table\n"
      "MAC address table\n"
      "Aging time\n"
      JSON_STR)
{
	json_object *json_obj;

	if (json) {
		json_obj = json_object_new_object();
		json_object_int_add(json_obj, "agingTime",
				    zebra_fdb_get_aging_time());
		vty_json(vty, json_obj);
	} else {
		vty_out(vty, "Mac Address Table Aging Time: %u seconds\n",
			zebra_fdb_get_aging_time());
	}

	return CMD_SUCCESS;
}

DEFPY(clear_mac_address_table_dynamic, clear_mac_address_table_dynamic_cmd,
      "clear mac address-table dynamic [address WORD$mac] [interface IFNAME$ifname] [vlan (1-4094)$vlan]",
      CLEAR_STR
      "MAC address table\n"
      "MAC address table\n"
      "Dynamic entries\n"
      "MAC address\n"
      "MAC address (xxxx.xxxx.xxxx or xx:xx:xx:xx:xx:xx)\n"
      "Interface\n"
      "Interface name\n"
      "VLAN\n"
      "VLAN identifier\n")
{
	struct interface *ifp = NULL;
	struct ethaddr addr;
	ifindex_t ifindex = 0;
	uint16_t vid = (uint16_t)vlan;
	int cleared;

	if (mac && zebra_fdb_mac_parse(mac, &addr) < 0) {
		vty_out(vty, "%% Invalid MAC address: %s\n", mac);
		return CMD_WARNING;
	}

	if (ifname) {
		ifp = zebra_switch_interface_lookup(ifname);
		if (!ifp) {
			vty_out(vty, "%% Interface %s not found\n", ifname);
			return CMD_WARNING;
		}
		ifindex = ifp->ifindex;
	}

	if (mac) {
		cleared = zebra_fdb_clear_dynamic_mac(&addr, ifindex, vid);
	} else {
		cleared = zebra_fdb_clear_dynamic_mac(NULL, ifindex, vid);
	}

	vty_out(vty, "Cleared %d dynamic MAC address entr%s\n", cleared,
		cleared == 1 ? "y" : "ies");
	return CMD_SUCCESS;
}


/* -------------------------------------------------------------------------
 * IGMP snooping show / clear
 * ------------------------------------------------------------------------- */

static const char *mcast_group_arg(struct in_addr group)
{
	static char buf[INET_ADDRSTRLEN];

	if (!group.s_addr)
		return NULL;
	inet_ntop(AF_INET, &group, buf, sizeof(buf));
	return buf;
}

DEFPY(show_igmp_snooping, show_igmp_snooping_cmd,
      "show ip igmp snooping [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      JSON_STR)
{
	zebra_mcast_show_global(vty, json);
	return CMD_SUCCESS;
}

DEFPY(show_igmp_snooping_vlan, show_igmp_snooping_vlan_cmd,
      "show ip igmp snooping vlan [(1-4094)$vid] [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "VLAN\n"
      "VLAN identifier\n"
      JSON_STR)
{
	zebra_mcast_show_vlans(vty, (int)vid, json);
	return CMD_SUCCESS;
}

DEFPY(show_igmp_snooping_groups, show_igmp_snooping_groups_cmd,
      "show ip igmp snooping groups [vlan (1-4094)$vid] [group A.B.C.D$group] [detail$detail] [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Multicast groups\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Group address\n"
      "IPv4 multicast group address\n"
      "Detailed output\n"
      JSON_STR)
{
	zebra_mcast_show_groups(vty, (int)vid, mcast_group_arg(group),
				!!detail, json);
	return CMD_SUCCESS;
}

DEFPY(show_igmp_snooping_join_groups,
      show_igmp_snooping_join_groups_cmd,
      "show ip igmp snooping join-groups [vlan (1-4094)$vid] [detail$detail] [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Host join groups\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Detailed output\n"
      JSON_STR)
{
	zebra_mcast_show_join_groups(vty, (int)vid, !!detail, json);
	return CMD_SUCCESS;
}

DEFPY(show_igmp_snooping_mrouter, show_igmp_snooping_mrouter_cmd,
      "show ip igmp snooping mrouter [vlan (1-4094)$vid] [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Multicast router ports\n"
      "VLAN\n"
      "VLAN identifier\n"
      JSON_STR)
{
	zebra_mcast_show_mrouter(vty, (int)vid, json);
	return CMD_SUCCESS;
}

DEFPY(show_igmp_snooping_querier, show_igmp_snooping_querier_cmd,
      "show ip igmp snooping querier [vlan (1-4094)$vid] [json$json]",
      SHOW_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "IGMP snooping querier\n"
      "VLAN\n"
      "VLAN identifier\n"
      JSON_STR)
{
	zebra_mcast_show_querier(vty, (int)vid, json);
	return CMD_SUCCESS;
}

DEFPY(clear_igmp_snooping_groups, clear_igmp_snooping_groups_cmd,
      "clear ip igmp snooping groups [vlan (1-4094)$vid] [group A.B.C.D$group] [interface IFNAME$ifname]",
      CLEAR_STR
      "IP information\n"
      "IGMP information\n"
      "IGMP snooping\n"
      "Multicast groups\n"
      "VLAN\n"
      "VLAN identifier\n"
      "Group address\n"
      "IPv4 multicast group address\n"
      "Interface\n"
      "Interface name\n")
{
	(void)zebra_mcast_clear_dynamic(vty, (int)vid,
					mcast_group_arg(group), ifname);
	return CMD_SUCCESS;
}

void zebra_switch_show_init(void)
{
	install_element(VIEW_NODE, &show_switchport_interface_cmd);
	install_element(VIEW_NODE, &show_switch_vlan_cmd);
	install_element(VIEW_NODE, &show_mac_address_table_cmd);
	install_element(VIEW_NODE, &show_mac_address_table_count_cmd);
	install_element(VIEW_NODE, &show_mac_address_table_aging_time_cmd);
	install_element(ENABLE_NODE, &clear_mac_address_table_dynamic_cmd);

	install_element(VIEW_NODE, &show_igmp_snooping_cmd);
	install_element(VIEW_NODE, &show_igmp_snooping_vlan_cmd);
	install_element(VIEW_NODE, &show_igmp_snooping_groups_cmd);
	install_element(VIEW_NODE, &show_igmp_snooping_join_groups_cmd);
	install_element(VIEW_NODE, &show_igmp_snooping_mrouter_cmd);
	install_element(VIEW_NODE, &show_igmp_snooping_querier_cmd);
	install_element(ENABLE_NODE, &clear_igmp_snooping_groups_cmd);

	zebra_mcast_cli_init();

	hook_register(zebra_if_extra_info, zebra_switch_if_extra_info);
}
