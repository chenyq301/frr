/*
 * vpp_sdk_vlan.c - VLAN (bridge-domain) and switchport programming.
 *
 * Mapping used in this milestone:
 *   VLAN             <-> bridge domain (bd_id == vid)
 *   access/untagged  <-> subinterface (sub_id=0, NO_TAGS|EXACT_MATCH)
 *   trunk tagged     <-> subinterface (sub_id=vid, ONE_TAG|EXACT_MATCH)
 *   port membership  <-> sw_interface_set_l2_bridge
 *
 * The code keeps a shadow state so repeated vtysh operations are idempotent.
 */
#include "vpp_sdk_internal.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <vapi/interface_types.api.vapi.h>

#define SUBIF_NO_TAGS  (SUB_IF_API_FLAG_NO_TAGS | SUB_IF_API_FLAG_EXACT_MATCH)
#define SUBIF_ONE_TAG  (SUB_IF_API_FLAG_ONE_TAG | SUB_IF_API_FLAG_EXACT_MATCH)

/* VPP vnet error values used by bridge-domain / subinterface APIs. */
#define VPP_ERR_SUBIF_EXISTS (-56)   /* VNET_API_ERROR_VLAN_ALREADY_EXISTS */
#define VPP_ERR_BD_EXISTS    (-119)  /* VNET_API_ERROR_BD_ALREADY_EXISTS */

#define BITMAP_TEST(map, v)                                                    \
	((map) && (((map)[(v) / 8] >> ((v) % 8)) & 1u))

static int is_ok_or_exists(int rv)
{
	return rv == 0 || rv == -EEXIST || rv == VPP_ERR_BD_EXISTS;
}

static int ensure_bd(uint16_t vid)
{
	int rv = vpp_sdk_bd_add_del(vid, true);

	if (is_ok_or_exists(rv))
		return 0;
	vpp_sdk_set_error("vlan %u: create bridge domain failed: %d", vid, rv);
	return rv;
}

static int ensure_untagged_subif(struct vpp_port *p)
{
	int rv;

	if (p->untagged_subif)
		return 0;

	rv = vpp_sdk_create_subif(p->sw_if_index, 0, SUBIF_NO_TAGS, 0,
				  &p->untagged_subif);
	if (rv) {
		uint32_t idx = 0;

		/* The request may have succeeded in VPP even if the reply
		 * was lost; recover the existing subinterface by dump. */
		if (vpp_sdk_lookup_subif(p->sw_if_index, 0, 0, &idx) == 0) {
			p->untagged_subif = idx;
			rv = 0;
		}
	}
	if (rv) {
		vpp_sdk_set_error("%s: create untagged subif failed: %d",
				  p->name, rv);
		return rv;
	}
	if (p->untagged_subif) {
		(void)vpp_sdk_if_set_mtu(p->untagged_subif, 1500);
		(void)vpp_sdk_if_set_up(p->untagged_subif);
		vpp_sdk_log("%s: untagged subif %u created", p->name,
			    p->untagged_subif);
	}
	return 0;
}

static int ensure_tagged_subif(struct vpp_port *p, uint16_t vid)
{
	int rv;

	if (p->tagged_subif[vid])
		return 0;

	rv = vpp_sdk_create_subif(p->sw_if_index, vid, SUBIF_ONE_TAG, vid,
				  &p->tagged_subif[vid]);
	if (rv) {
		uint32_t idx = 0;

		if (vpp_sdk_lookup_subif(p->sw_if_index, vid, vid, &idx) == 0) {
			p->tagged_subif[vid] = idx;
			rv = 0;
		}
	}
	if (rv) {
		vpp_sdk_set_error("%s: create tagged subif vid %u failed: %d",
				  p->name, vid, rv);
		p->tagged_subif[vid] = 0;
		return rv;
	}
	if (p->tagged_subif[vid]) {
		(void)vpp_sdk_if_set_mtu(p->tagged_subif[vid], 1500);
		(void)vpp_sdk_if_set_up(p->tagged_subif[vid]);
		vpp_sdk_log("%s: tagged subif %u for vid %u created", p->name,
			    p->tagged_subif[vid], vid);
	}
	return 0;
}

static int membership_add(uint32_t subif, uint16_t vid, uint16_t *current)
{
	int rv;

	if (!subif)
		return -EINVAL;
	if (*current == vid)
		return 0;

	rv = ensure_bd(vid);
	if (rv)
		return rv;

	if (*current) {
		rv = vpp_sdk_set_l2_bridge(subif, *current, false);
		if (rv && rv != -ENOENT)
			vpp_sdk_log("subif %u: leave bd %u failed: %d", subif,
				    *current, rv);
		*current = 0;
	}

	rv = vpp_sdk_set_l2_bridge(subif, vid, true);
	if (rv) {
		vpp_sdk_set_error("subif %u: join bd %u failed: %d", subif,
				  vid, rv);
		return rv;
	}
	*current = vid;
	return 0;
}

static int membership_del(uint32_t subif, uint16_t *current)
{
	int rv;

	if (!subif || !*current)
		return 0;

	rv = vpp_sdk_set_l2_bridge(subif, *current, false);
	if (rv && rv != -ENOENT)
		vpp_sdk_log("subif %u: leave bd %u failed: %d", subif, *current,
			    rv);
	*current = 0;
	return 0;
}

static void clear_tagged(struct vpp_port *p)
{
	for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++) {
		if (!p->tagged_bd[v])
			continue;
		(void)membership_del(p->tagged_subif[v], &p->tagged_bd[v]);
	}
}

static int port_clear_internal(struct vpp_port *p)
{
	clear_tagged(p);
	(void)membership_del(p->sw_if_index, &p->untagged_bd);
	return 0;
}

int vpp_sdk_vlan_create(uint16_t vid)
{
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	rv = ensure_bd(vid);
	if (rv == 0)
		vpp_sdk_log("vlan %u: bridge domain ready", vid);
	return rv;
}

int vpp_sdk_vlan_delete(uint16_t vid)
{
	int rv;

	if (vid < VPP_SDK_VLAN_MIN || vid > VPP_SDK_VLAN_MAX)
		return -EINVAL;
	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	/* Remove our memberships first, otherwise VPP may refuse to delete the
	 * bridge domain. */
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (p->untagged_bd == vid)
			(void)membership_del(p->sw_if_index,
					     &p->untagged_bd);
		if (vid <= VPP_SDK_VLAN_MAX && p->tagged_bd[vid] == vid)
			(void)membership_del(p->tagged_subif[vid],
					     &p->tagged_bd[vid]);
	}

	rv = vpp_sdk_bd_add_del(vid, false);
	if (rv == -ENOENT)
		rv = 0;
	if (rv == 0)
		vpp_sdk_log("vlan %u: bridge domain deleted", vid);
	else
		vpp_sdk_set_error("vlan %u: delete bridge domain failed: %d", vid,
				  rv);
	return rv;
}

int vpp_sdk_port_apply(const char *ifname, bool enabled, bool trunk,
		       uint16_t access_vlan, uint16_t native_vlan,
		       const uint8_t *allow_map)
{
	struct vpp_port *p = vpp_sdk_find_port(ifname);
	int rv = 0;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!p) {
		vpp_sdk_set_error("port %s not found in VPP interface dump",
				  ifname);
		return -ENODEV;
	}

	vpp_sdk_log("%s -> %s: enabled=%d mode=%s access=%u native=%u",
		    p->name, p->vpp_name, enabled, trunk ? "trunk" : "access",
		    access_vlan, native_vlan);

	if (!enabled) {
		(void)port_clear_internal(p);
		return 0;
	}

	if (!trunk) {
		/* access: one untagged subif in access VLAN, no tagged ones. */
		clear_tagged(p);
		rv = ensure_untagged_subif(p);
		if (rv)
			return rv;
		/* VPP untagged traffic keeps the parent sw_if_index in the
		 * buffer; the bridge membership must be on the parent. */
		return membership_add(p->sw_if_index, access_vlan,
				      &p->untagged_bd);
	}

	/* trunk: optional native/PVID untagged membership + tagged members. */
	if (native_vlan) {
		rv = ensure_untagged_subif(p);
		if (rv)
			return rv;
		rv = membership_add(p->sw_if_index, native_vlan,
				    &p->untagged_bd);
		if (rv)
			return rv;
	} else {
		(void)membership_del(p->sw_if_index, &p->untagged_bd);
	}

	for (uint16_t vid = VPP_SDK_VLAN_MIN; vid <= VPP_SDK_VLAN_MAX; vid++) {
		if (BITMAP_TEST(allow_map, vid)) {
			rv = ensure_tagged_subif(p, vid);
			if (rv)
				return rv;
			rv = membership_add(p->tagged_subif[vid], vid,
					    &p->tagged_bd[vid]);
			if (rv)
				return rv;
		} else if (p->tagged_bd[vid]) {
			(void)membership_del(p->tagged_subif[vid],
					     &p->tagged_bd[vid]);
		}
	}

	return 0;
}

int vpp_sdk_port_clear(const char *ifname)
{
	struct vpp_port *p = vpp_sdk_find_port(ifname);

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;
	if (!p)
		return -ENODEV;
	return port_clear_internal(p);
}

bool vpp_sdk_port_exists(const char *ifname)
{
	return vpp_sdk_is_ready() && vpp_sdk_find_port(ifname) != NULL;
}
