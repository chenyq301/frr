// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra HAL interface/SVI adapter.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "log.h"
#include "vty.h"

#include "hsl/hsl_if.h"
#include "hsl/hsl_route.h"
#include "zebra/interface.h"
#include "zebra/zebra_hal_if.h"
#include "zebra/zebra_switch_debug.h"

static bool zebra_hal_if_inited;

int zebra_hal_if_svi_create(struct interface *ifp, uint16_t vlan)
{
	uint32_t gport = 0;
	uint16_t l3if_id = 0;
	int ret;

	if (!ifp)
		return -EINVAL;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "SVI create if=%s vlan=%u",
		      ifp->name, vlan);
	if (!zebra_hal_if_inited)
		zebra_hal_if_init();

	ret = hsl_if_svi_create(vlan, ifp->ifindex, ifp->name, &gport,
				&l3if_id);
	if (ret != HSL_OK) {
		zlog_warn("HAL-IF: SVI %s vlan %u create failed: %s",
			  ifp->name, vlan, hsl_status_str(ret));
		return -EIO;
	}

	/* Wake HOSTs that were waiting for this SVI/gport. */
	(void)hsl_route_svi_ready(vlan, gport, l3if_id);

	{
		uint32_t svi_ifindex = 0;

		(void)hsl_if_svi_ifindex(vlan, &svi_ifindex);
		ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
			      "SVI %s ifindex=%u (zebra %u) vlan=%u gport=%u l3if=%u",
			      ifp->name, svi_ifindex, ifp->ifindex, vlan,
			      gport, l3if_id);
	}
	return 0;
}

int zebra_hal_if_svi_ifindex(uint16_t vlan, ifindex_t *ifindex)
{
	uint32_t idx = 0;
	int ret;

	if (!ifindex)
		return -EINVAL;
	ret = hsl_if_svi_ifindex(vlan, &idx);
	if (ret != HSL_OK)
		return -ENOENT;
	*ifindex = (ifindex_t)idx;
	return 0;
}

int zebra_hal_if_svi_delete(struct interface *ifp, uint16_t vlan)
{
	int ret;

	if (!ifp)
		return -EINVAL;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI, "SVI delete if=%s vlan=%u",
		      ifp->name, vlan);
	/* Withdraw HOST/ROUTE before the SVI/L3IF disappears. */
	(void)hsl_route_svi_down(vlan);
	ret = hsl_if_svi_delete(vlan);
	if (ret != HSL_OK && ret != HSL_ERR_NOENT) {
		zlog_warn("HAL-IF: SVI %s vlan %u delete failed: %s",
			  ifp->name, vlan, hsl_status_str(ret));
		return -EIO;
	}

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
		      "SVI %s ifindex=%u vlan=%u deleted", ifp->name,
		      ifp->ifindex, vlan);
	return 0;
}

void zebra_hal_if_svi_members_update(uint16_t vlan, const char *members)
{
	struct hsl_if_entry *e = hsl_if_svi_lookup(vlan);

	if (!e)
		return;

	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_SVI,
		      "SVI vlan %u gport %u members %s", vlan, e->gport,
		      members && members[0] ? members : "-");
}

int zebra_hal_if_gport_by_ifindex(ifindex_t ifindex, uint32_t *gport)
{
	int ret;

	if (!gport)
		return -EINVAL;
	ret = hsl_if_gport_by_ifindex((uint32_t)ifindex, gport);
	return ret == HSL_OK ? 0 : -ENOENT;
}

int zebra_hal_if_ifindex_by_gport(uint32_t gport, ifindex_t *ifindex)
{
	uint32_t idx = 0;
	int ret;

	if (!ifindex)
		return -EINVAL;
	ret = hsl_if_ifindex_by_gport(gport, &idx);
	if (ret != HSL_OK)
		return -ENOENT;
	*ifindex = (ifindex_t)idx;
	return 0;
}

struct hal_if_show_ctx {
	struct vty *vty;
	unsigned int count;
};

static void zebra_hal_if_show_cb(const struct hsl_if_entry *e, void *arg)
{
	struct hal_if_show_ctx *ctx = arg;

	if (!ctx || !ctx->vty)
		return;
	if (!ctx->count)
		vty_out(ctx->vty,
			     "%-8s %-10s %-8s %-6s %-8s %s\n", "Type",
			     "Interface", "ifindex", "VLAN", "gport", "L3IF");
	ctx->count++;
	vty_out(ctx->vty, "%-8s %-10s %-8u %-6u %-8u %u\n",
		     hsl_if_type_str(e->type), e->name, e->ifindex, e->vlan,
		     e->gport, e->l3if_id);
}

void zebra_hal_if_show(struct vty *vty)
{
	struct hal_if_show_ctx ctx = {.vty = vty};

	hsl_if_walk(zebra_hal_if_show_cb, &ctx);
	if (!ctx.count)
		vty_out(vty, "%% No HAL interface objects\n");
}

DEFUN(show_hal_if, show_hal_if_cmd, "show hal if",
      SHOW_STR
      "HAL\n"
      "Interface\n")
{
	zebra_hal_if_show(vty);
	return CMD_SUCCESS;
}

void zebra_hal_if_init(void)
{
	if (zebra_hal_if_inited)
		return;

	hsl_if_init();
	zebra_hal_if_inited = true;
	install_element(VIEW_NODE, &show_hal_if_cmd);
	ZEBRA_HAL_DBG(ZEBRA_HAL_DBG_IF, "HAL-IF initialized");
}

void zebra_hal_if_fini(void)
{
	if (!zebra_hal_if_inited)
		return;
	hsl_if_fini();
	zebra_hal_if_inited = false;
}

