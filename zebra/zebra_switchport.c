// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switchport configuration and northbound callbacks.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "northbound.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/interface.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_mcast.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_lldp.h"

static struct zebra_switchport *
switchport_of(struct interface *ifp)
{
	struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return NULL;

	zif = ifp->info;
	return &zif->switchport;
}

static bool switchport_locked(struct interface *ifp)
{
	if (!zebra_if_is_lag_member(ifp))
		return false;

	zlog_warn("zebra: %s is a member of %s; L2 configuration is locked",
		  ifp->name,
		  ((struct zebra_if *)ifp->info)->lag_group);
	return true;
}

#define SWITCHPORT_NB_LAG_CHECK(args)                                          \
	do {                                                                   \
		if ((args)->event == NB_EV_VALIDATE) {                         \
			struct interface *ifp = nb_running_get_entry(          \
				(args)->dnode, NULL, false);                   \
			if (ifp && zebra_if_is_lag_member(ifp)) {              \
				snprintfrr(                                     \
					(args)->errmsg, (args)->errmsg_len,     \
					"%s is a member of %s; L2 configuration is not allowed", \
					ifp->name,                             \
					zebra_if_lag_group(ifp));              \
				return NB_ERR_VALIDATION;                      \
			}                                                      \
		}                                                              \
	} while (0)

void zebra_switchport_init(struct zebra_switchport *cfg)
{
	memset(cfg, 0, sizeof(*cfg));
	cfg->mode = ZEBRA_SWITCHPORT_MODE_ACCESS;
	cfg->access_vlan = ZEBRA_SWITCH_VLAN_MIN;
	bf_init(cfg->trunk_allow, ZEBRA_SWITCH_VLAN_MAX + 1);
}

void zebra_switchport_fini(struct zebra_switchport *cfg)
{
	if (bf_is_inited(cfg->trunk_allow))
		bf_free(cfg->trunk_allow);

	memset(cfg, 0, sizeof(*cfg));
}

const char *zebra_switchport_mode_str(enum zebra_switchport_mode mode)
{
	return mode == ZEBRA_SWITCHPORT_MODE_TRUNK ? "trunk" : "access";
}

bool zebra_switchport_vlan_contains(const struct zebra_switchport *cfg,
				    uint16_t vlan_id)
{
	if (!cfg || !cfg->enabled)
		return false;

	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return false;

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS)
		return cfg->access_vlan == vlan_id;

	if (cfg->native_vlan == vlan_id)
		return true;

	if (!bf_is_inited(cfg->trunk_allow))
		return false;

	return !!bf_test_index(cfg->trunk_allow, vlan_id);
}

void zebra_switchport_vlans_string(const struct zebra_switchport *cfg,
				   char *buf, size_t len)
{
	uint16_t start = 0, prev = 0;
	size_t used = 0;
	bool first = true;

	if (!buf || !len)
		return;
	buf[0] = '\0';

	if (!cfg || !cfg->enabled ||
	    !bf_is_inited(cfg->trunk_allow))
		return;

	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++) {
		if (!bf_test_index(cfg->trunk_allow, vid))
			continue;

		if (!start) {
			start = prev = vid;
			continue;
		}

		if (vid == prev + 1) {
			prev = vid;
			continue;
		}

		if (used < len) {
			int n;

			if (start == prev)
				n = snprintf(buf + used, len - used, "%s%u",
					     first ? "" : ",", start);
			else
				n = snprintf(buf + used, len - used,
					     "%s%u-%u", first ? "" : ",", start,
					     prev);
			if (n > 0)
				used += MIN((size_t)n, len - used);
		}
		first = false;
		start = prev = vid;
	}

	if (start && used < len) {
		int n;

		if (start == prev)
			n = snprintf(buf + used, len - used, "%s%u",
				     first ? "" : ",", start);
		else
			n = snprintf(buf + used, len - used, "%s%u-%u",
				     first ? "" : ",", start, prev);
		(void)n;
	}
}

static void switchport_reset_trunk(struct zebra_switchport *cfg)
{
	cfg->native_vlan = 0;
	if (bf_is_inited(cfg->trunk_allow))
		memset(cfg->trunk_allow.data, 0,
		       cfg->trunk_allow.m * sizeof(word_t));
}

static bool switchport_trunk_empty(const struct zebra_switchport *cfg)
{
	if (!cfg || !bf_is_inited(cfg->trunk_allow))
		return true;

	for (size_t i = 0; i < cfg->trunk_allow.m; i++)
		if (cfg->trunk_allow.data[i])
			return false;

	return true;
}

static void switchport_copy(struct zebra_switchport *dst,
			    const struct zebra_switchport *src)
{
	*dst = *src;
	dst->trunk_allow = bf_copy(src->trunk_allow);
}

static void switchport_vlan_map_set(uint8_t *map, uint16_t vid)
{
	if (vid >= ZEBRA_SWITCH_VLAN_MIN && vid <= ZEBRA_SWITCH_VLAN_MAX)
		map[vid / 8] |= (uint8_t)(1u << (vid % 8));
}

static void switchport_membership_map(const struct zebra_switchport *cfg,
				      uint8_t *map)
{
	memset(map, 0, ZEBRA_SWITCH_VLAN_MAP_BYTES);
	if (!cfg || !cfg->enabled)
		return;

	if (cfg->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		switchport_vlan_map_set(map, cfg->access_vlan);
		return;
	}

	switchport_vlan_map_set(map, cfg->native_vlan);
	if (bf_is_inited(cfg->trunk_allow)) {
		uint16_t vid;

		bf_for_each_set_bit(cfg->trunk_allow, vid,
				    ZEBRA_SWITCH_VLAN_MAX + 1)
			switchport_vlan_map_set(map, vid);
	}
}

static void switchport_changed_vlans(const struct zebra_switchport *old,
				     const struct zebra_switchport *new,
				     uint8_t *changed)
{
	uint8_t old_map[ZEBRA_SWITCH_VLAN_MAP_BYTES];
	uint8_t new_map[ZEBRA_SWITCH_VLAN_MAP_BYTES];

	switchport_membership_map(old, old_map);
	switchport_membership_map(new, new_map);
	for (size_t i = 0; i < ZEBRA_SWITCH_VLAN_MAP_BYTES; i++)
		changed[i] = old_map[i] ^ new_map[i];
}

static int switchport_commit(struct interface *ifp,
			     struct zebra_switchport *newcfg,
			     enum zebra_switch_hal_port_op op, uint16_t vlan_id)
{
	struct zebra_switchport *cfg;
	uint8_t changed[ZEBRA_SWITCH_VLAN_MAP_BYTES];
	int ret;

	ret = zebra_switch_hal_port_apply(ifp, newcfg, op, vlan_id);
	if (ret) {
		zebra_switchport_fini(newcfg);
		return ret;
	}

	cfg = switchport_of(ifp);

	/* Compare old/new membership before replacing the runtime config. */
	switchport_changed_vlans(cfg, newcfg, changed);
	zebra_switch_vlan_members_update_vlans(changed);
	zebra_mcast_apply_vlans(changed);

	zebra_switchport_fini(cfg);
	*cfg = *newcfg;
	zebra_lldp_port_update(ifp);

	return 0;
}

int zebra_switchport_enable(struct interface *ifp, bool enable)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;

	if (enable && zebra_mirror_is_dest(ifp))
		return -EBUSY;

	if (enable == cfg->enabled)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.enabled = enable;
	newcfg.mode = ZEBRA_SWITCHPORT_MODE_ACCESS;
	newcfg.access_vlan = ZEBRA_SWITCH_VLAN_MIN;
	switchport_reset_trunk(&newcfg);

	int ret = switchport_commit(ifp, &newcfg,
				    enable ? ZEBRA_SWITCH_HAL_PORT_ENABLE
					   : ZEBRA_SWITCH_HAL_PORT_DISABLE,
				    0);

	if (!ret) {
		if (enable)
			zebra_fdb_reconcile_if(ifp);
		else
			zebra_fdb_flush_port(ifp->ifindex);
	}

	return ret;
}

int zebra_switchport_set_mode(struct interface *ifp,
			      enum zebra_switchport_mode mode)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (mode != ZEBRA_SWITCHPORT_MODE_ACCESS &&
	    mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EINVAL;

	if (cfg->mode == mode) {
		/* Leaving trunk always clears trunk attributes. */
		if (mode == ZEBRA_SWITCHPORT_MODE_ACCESS)
			return zebra_switchport_clear_trunk(ifp);
		return 0;
	}

	switchport_copy(&newcfg, cfg);
	newcfg.mode = mode;
	if (mode == ZEBRA_SWITCHPORT_MODE_ACCESS)
		switchport_reset_trunk(&newcfg);

	int ret = switchport_commit(ifp, &newcfg, ZEBRA_SWITCH_HAL_PORT_MODE, 0);

	if (!ret)
		zebra_fdb_flush_port(ifp->ifindex);

	return ret;
}

int zebra_switchport_set_access_vlan(struct interface *ifp, uint16_t vlan_id)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return -EINVAL;
	if (cfg->access_vlan == vlan_id)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.access_vlan = vlan_id;

	{
		uint16_t old_vlan = cfg->access_vlan;
		int ret = switchport_commit(ifp, &newcfg,
					    ZEBRA_SWITCH_HAL_ACCESS_VLAN,
					    vlan_id);

		if (!ret) {
			if (old_vlan != vlan_id)
				zebra_fdb_flush_port_vlan(ifp->ifindex,
							  old_vlan);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

int zebra_switchport_set_trunk_allow(struct interface *ifp, uint16_t vlan_id,
				     bool add)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (cfg->mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EPERM;
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return -EINVAL;

	if (!!bf_test_index(cfg->trunk_allow, vlan_id) == add)
		return 0;

	switchport_copy(&newcfg, cfg);
	if (add)
		bf_set_bit(newcfg.trunk_allow, vlan_id);
	else
		bf_release_index(newcfg.trunk_allow, vlan_id);

	int ret = switchport_commit(ifp, &newcfg,
				    add ? ZEBRA_SWITCH_HAL_TRUNK_ALLOW_ADD
					: ZEBRA_SWITCH_HAL_TRUNK_ALLOW_DEL,
				    vlan_id);

	if (!ret && !add)
		zebra_fdb_flush_port_vlan(ifp->ifindex, vlan_id);
	else if (!ret && add)
		zebra_fdb_reconcile_if(ifp);

	return ret;
}

int zebra_switchport_set_trunk_native_vlan(struct interface *ifp,
					   uint16_t vlan_id, bool set)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg)
		return -ENODEV;
	if (switchport_locked(ifp))
		return -EBUSY;
	if (!cfg->enabled)
		return -EINVAL;
	if (cfg->mode != ZEBRA_SWITCHPORT_MODE_TRUNK)
		return -EPERM;
	if (set && (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
		    vlan_id > ZEBRA_SWITCH_VLAN_MAX))
		return -EINVAL;

	if ((set ? vlan_id : 0) == cfg->native_vlan)
		return 0;

	switchport_copy(&newcfg, cfg);
	newcfg.native_vlan = set ? vlan_id : 0;

	{
		uint16_t old_vlan = cfg->native_vlan;
		int ret = switchport_commit(
			ifp, &newcfg, ZEBRA_SWITCH_HAL_TRUNK_NATIVE_VLAN,
			vlan_id);

		if (!ret) {
			if (old_vlan && old_vlan != vlan_id)
				zebra_fdb_flush_port_vlan(ifp->ifindex,
							  old_vlan);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

int zebra_switchport_clear_trunk(struct interface *ifp)
{
	struct zebra_switchport *cfg = switchport_of(ifp);
	struct zebra_switchport newcfg;

	if (!cfg || !cfg->enabled)
		return 0;
	if (switchport_locked(ifp))
		return -EBUSY;

	if (!cfg->native_vlan && switchport_trunk_empty(cfg))
		return 0;

	switchport_copy(&newcfg, cfg);
	switchport_reset_trunk(&newcfg);

	{
		int ret = switchport_commit(
			ifp, &newcfg, ZEBRA_SWITCH_HAL_TRUNK_CLEAR, 0);

		if (!ret) {
			zebra_fdb_flush_port(ifp->ifindex);
			zebra_fdb_reconcile_if(ifp);
		}
		return ret;
	}
}

void zebra_switch_if_init(struct interface *ifp, struct zebra_if *zif)
{
	uint16_t vlan_id;
	char members[512];

	zebra_switchport_init(&zif->switchport);

	if (zebra_switch_svi_parse(ifp->name, &vlan_id)) {
		zebra_switch_vlan_members_string(vlan_id, members,
						 sizeof(members));
		(void)zebra_hal_if_svi_create(ifp, vlan_id);
		zebra_switch_hal_svi_apply(ZEBRA_SWITCH_HAL_SVI_CREATE, ifp,
					   vlan_id, members);
	}
}

void zebra_switch_if_fini(struct interface *ifp, struct zebra_if *zif)
{
	uint16_t vlan_id;

	if (zebra_switch_svi_parse(ifp->name, &vlan_id)) {
		(void)zebra_hal_if_svi_delete(ifp, vlan_id);
		zebra_switch_hal_svi_apply(ZEBRA_SWITCH_HAL_SVI_DELETE, ifp,
					   vlan_id, NULL);
	}

	zebra_switchport_fini(&zif->switchport);
}

/* -------------------------------------------------------------------------
 * Northbound callbacks
 * ------------------------------------------------------------------------- */

static int switchport_nb_error(char *errmsg, size_t errmsg_len,
			       const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, errmsg_len, fmt, ap);
	va_end(ap);

	return NB_ERR_VALIDATION;
}

int lib_interface_zebra_switchport_create(struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	ret = zebra_switchport_enable(ifp, true);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to enable switchport: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_destroy(struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_enable(ifp, false);
	return NB_OK;
}

int lib_interface_zebra_switchport_mode_modify(struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	enum zebra_switchport_mode mode;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	mode = yang_dnode_get_enum(args->dnode, NULL);
	ret = zebra_switchport_set_mode(ifp, mode);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set switchport mode: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_mode_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_mode(ifp, ZEBRA_SWITCHPORT_MODE_ACCESS);
	return NB_OK;
}

int lib_interface_zebra_switchport_access_vlan_modify(
	struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	vlan_id = yang_dnode_get_uint16(args->dnode, NULL);
	ret = zebra_switchport_set_access_vlan(ifp, vlan_id);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set access VLAN: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_access_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_access_vlan(ifp, ZEBRA_SWITCH_VLAN_MIN);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_create(struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_clear_trunk(ifp);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_native_vlan_modify(
	struct nb_cb_modify_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	vlan_id = yang_dnode_get_uint16(args->dnode, NULL);
	ret = zebra_switchport_set_trunk_native_vlan(ifp, vlan_id, true);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to set trunk native VLAN: %s",
					   strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_native_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	(void)zebra_switchport_set_trunk_native_vlan(ifp, 0, false);
	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_allow_vlan_create(
	struct nb_cb_create_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;
	int ret;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");
	ret = zebra_switchport_set_trunk_allow(ifp, vlan_id, true);
	if (ret)
		return switchport_nb_error(args->errmsg, args->errmsg_len,
					   "Failed to add trunk VLAN %u: %s",
					   vlan_id, strerror(-ret));

	return NB_OK;
}

int lib_interface_zebra_switchport_trunk_allow_vlan_destroy(
	struct nb_cb_destroy_args *args)
{
	SWITCHPORT_NB_LAG_CHECK(args);
	struct interface *ifp;
	uint16_t vlan_id;

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	ifp = nb_running_get_entry(args->dnode, NULL, true);
	if (!ifp)
		return NB_OK;

	vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");
	(void)zebra_switchport_set_trunk_allow(ifp, vlan_id, false);
	return NB_OK;
}
