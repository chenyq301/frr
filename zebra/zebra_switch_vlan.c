// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra switch VLAN database and VLAN interface helpers.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "northbound.h"
#include "vrf.h"
#include "yang.h"

#include "zebra/interface.h"
#include "zebra/zebra_fdb.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_switch.h"
#include "hsl/hsl_vlan.h"

static bitfield_t zebra_switch_vlans;
static bool zebra_switch_vlans_inited;

/*
 * 查询数据面 VLAN 归属。
 *
 * 说明：
 *   - 没有可用后端（host 模拟）时返回 HSL_ERR_NOTSUP，跳过校验；
 *   - BD 不存在时允许创建；
 *   - BD 存在但不是本 SDK 打的 tag：拒绝，避免接管外部对象。
 */
int zebra_switch_vlan_validate_owner(uint16_t vlan_id, char *errmsg,
				     size_t errmsg_len)
{
	bool exists = false, owned = false;
	int ret;

	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return NB_ERR_VALIDATION;

	ret = hsl_vlan_probe(vlan_id, &exists, &owned);
	if (ret == HSL_ERR_NOTSUP)
		return 0;
	if (ret == HSL_ERR_INVAL)
		return 0;
	if (ret != HSL_OK) {
		snprintf(errmsg, errmsg_len,
			 "Failed to query VLAN %u dataplane state", vlan_id);
		return NB_ERR_RESOURCE;
	}
	if (exists && !owned) {
		snprintf(errmsg, errmsg_len,
			 "VLAN %u exists in the dataplane but is not owned by FRR; refuse to modify it",
			 vlan_id);
		return NB_ERR_VALIDATION;
	}
	return 0;
}

void zebra_switch_vlan_init(void)
{
	if (zebra_switch_vlans_inited)
		return;

	bf_init(zebra_switch_vlans, ZEBRA_SWITCH_VLAN_MAX + 1);
	bf_set_bit(zebra_switch_vlans, ZEBRA_SWITCH_VLAN_MIN);
	zebra_switch_vlans_inited = true;
}

void zebra_switch_vlan_fini(void)
{
	if (!zebra_switch_vlans_inited)
		return;

	bf_free(zebra_switch_vlans);
	zebra_switch_vlans_inited = false;
}

bool zebra_switch_vlan_exists(uint16_t vlan_id)
{
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return false;

	/* VLAN 1 is always present and cannot be removed. */
	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN)
		return true;

	if (!zebra_switch_vlans_inited)
		return false;

	return !!bf_test_index(zebra_switch_vlans, vlan_id);
}

int zebra_switch_vlan_add(uint16_t vlan_id)
{
	if (vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return -EINVAL;

	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN)
		return 0;

	if (!zebra_switch_vlans_inited)
		return -ENODEV;

	if (bf_test_index(zebra_switch_vlans, vlan_id))
		return 0;

	/* P1-1：先下发 HAL，成功后再更新本地状态。 */
	int ret = zebra_switch_hal_vlan_apply(ZEBRA_SWITCH_HAL_VLAN_CREATE,
					      vlan_id);

	if (ret)
		return ret;

	bf_set_bit(zebra_switch_vlans, vlan_id);
	return 0;
}

int zebra_switch_vlan_del(uint16_t vlan_id)
{
	if (vlan_id == ZEBRA_SWITCH_VLAN_MIN)
		return -EPERM;

	if (!zebra_switch_vlan_exists(vlan_id))
		return 0;

	if (zebra_fdb_vlan_in_use(vlan_id))
		return -EBUSY;

	int ret = zebra_switch_hal_vlan_apply(ZEBRA_SWITCH_HAL_VLAN_DELETE,
					      vlan_id);

	if (ret)
		return ret;

	zebra_fdb_flush_vlan(vlan_id);
	bf_release_index(zebra_switch_vlans, vlan_id);
	return 0;
}

bool zebra_switch_svi_name(uint16_t vlan_id, char *buf, size_t len)
{
	if (!buf || !len || vlan_id < ZEBRA_SWITCH_VLAN_MIN ||
	    vlan_id > ZEBRA_SWITCH_VLAN_MAX)
		return false;

	snprintf(buf, len, "vlan%u", vlan_id);
	return true;
}

bool zebra_switch_svi_parse(const char *ifname, uint16_t *vlan_id)
{
	const char *p;
	uint32_t vid = 0;

	if (!ifname || strncmp(ifname, "vlan", 4) != 0)
		return false;

	p = ifname + 4;
	if (!*p)
		return false;

	for (; *p; p++) {
		if (!isdigit((unsigned char)*p))
			return false;

		vid = vid * 10 + (uint32_t)(*p - '0');
		if (vid > ZEBRA_SWITCH_VLAN_MAX)
			return false;
	}

	if (vid < ZEBRA_SWITCH_VLAN_MIN)
		return false;

	if (vlan_id)
		*vlan_id = (uint16_t)vid;

	return true;
}

bool zebra_switch_svi_exists(uint16_t vlan_id)
{
	char ifname[IFNAMSIZ];

	if (!zebra_switch_svi_name(vlan_id, ifname, sizeof(ifname)))
		return false;

	return zebra_switch_interface_lookup(ifname) != NULL;
}

struct interface *zebra_switch_interface_lookup(const char *ifname)
{
	struct interface *ifp;
	struct vrf *vrf;

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		ifp = if_lookup_by_name_vrf(ifname, vrf);
		if (ifp)
			return ifp;
	}

	return NULL;
}

static void members_append(char *buf, size_t len, const char *name)
{
	size_t used;

	if (!buf || !len)
		return;

	used = strlen(buf);
	if (used >= len - 1)
		return;

	if (used)
		strlcat(buf, ",", len);
	strlcat(buf, name, len);
}

void zebra_switch_vlan_members_string(uint16_t vlan_id, char *buf, size_t len)
{
	struct interface *ifp;
	struct vrf *vrf;

	if (!buf || !len)
		return;
	buf[0] = '\0';

	RB_FOREACH (vrf, vrf_name_head, &vrfs_by_name) {
		FOR_ALL_INTERFACES (vrf, ifp) {
			struct zebra_if *zif = ifp->info;

			if (!zif)
				continue;

			if (zebra_switchport_vlan_contains(&zif->switchport,
							   vlan_id))
				members_append(buf, len, ifp->name);
		}
	}
}

void zebra_switch_vlan_members_update(uint16_t vid)
{
	char members[512];
	char ifname[IFNAMSIZ];

	if (vid < ZEBRA_SWITCH_VLAN_MIN || vid > ZEBRA_SWITCH_VLAN_MAX)
		return;
	if (!zebra_switch_vlan_exists(vid))
		return;
	if (!zebra_switch_svi_name(vid, ifname, sizeof(ifname)))
		return;
	if (!zebra_switch_interface_lookup(ifname))
		return;

	zebra_switch_vlan_members_string(vid, members, sizeof(members));
	zebra_hal_if_svi_members_update(vid, members);
	zebra_switch_hal_svi_apply(ZEBRA_SWITCH_HAL_SVI_MEMBERS_UPDATE, NULL,
				   vid, members);
}

void zebra_switch_vlan_members_update_all(void)
{
	for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
	     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++)
		zebra_switch_vlan_members_update(vid);
}

void zebra_switch_vlan_members_update_vlans(const uint8_t *changed)
{
	if (!changed)
		return;

	for (size_t i = 0; i < ZEBRA_SWITCH_VLAN_MAP_BYTES; i++) {
		uint8_t bits = changed[i];

		while (bits) {
			uint8_t bit = __builtin_ctz(bits);
			uint16_t vid = (uint16_t)(i * 8 + bit);

			if (vid >= ZEBRA_SWITCH_VLAN_MIN &&
			    vid <= ZEBRA_SWITCH_VLAN_MAX)
				zebra_switch_vlan_members_update(vid);
			bits &= (uint8_t)(bits - 1);
		}
	}
}

/* -------------------------------------------------------------------------
 * Northbound callbacks
 * ------------------------------------------------------------------------- */

int zebra_switch_vlan_create(struct nb_cb_create_args *args)
{
	uint16_t vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");
	int vret;

	if (args->event == NB_EV_VALIDATE) {
		vret = zebra_switch_vlan_validate_owner(
			vlan_id, args->errmsg, args->errmsg_len);
		if (vret)
			return vret;
		return NB_OK;
	}
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	{
		int ret = zebra_switch_vlan_add(vlan_id);

		if (ret) {
			snprintf(args->errmsg, args->errmsg_len,
				 "Failed to add VLAN %u: %s", vlan_id,
				 strerror(-ret));
			return NB_ERR_RESOURCE;
		}
	}

	return NB_OK;
}

int zebra_switch_vlan_destroy(struct nb_cb_destroy_args *args)
{
	uint16_t vlan_id;

	vlan_id = yang_dnode_get_uint16(args->dnode, "vlan-id");

	if (args->event == NB_EV_VALIDATE) {
		int vret;

		if (vlan_id == ZEBRA_SWITCH_VLAN_MIN) {
			snprintf(args->errmsg, args->errmsg_len,
				 "VLAN %u is the default VLAN and cannot be deleted",
				 vlan_id);
			return NB_ERR_VALIDATION;
		}

		vret = zebra_switch_vlan_validate_owner(
			vlan_id, args->errmsg, args->errmsg_len);
		if (vret)
			return vret;

		if (zebra_switch_svi_exists(vlan_id)) {
			char ifname[IFNAMSIZ];

			zebra_switch_svi_name(vlan_id, ifname, sizeof(ifname));
			snprintf(args->errmsg, args->errmsg_len,
				 "VLAN %u is used by L3 interface %s; delete the VLAN interface first (no interface vlan %u)",
				 vlan_id, ifname, vlan_id);
			return NB_ERR_VALIDATION;
		}

		if (zebra_fdb_vlan_in_use(vlan_id)) {
			snprintf(args->errmsg, args->errmsg_len,
				 "VLAN %u has static MAC address-table entries; delete them first",
				 vlan_id);
			return NB_ERR_VALIDATION;
		}
	}

	if (args->event == NB_EV_APPLY) {
		int ret = zebra_switch_vlan_del(vlan_id);

		if (ret) {
			snprintf(args->errmsg, args->errmsg_len,
				 "Failed to delete VLAN %u: %s", vlan_id,
				 strerror(-ret));
			return NB_ERR_RESOURCE;
		}
	}

	return NB_OK;
}
