// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra LACP aggregation state and HAL glue.
 */

#include <zebra.h>

#include "if.h"
#include "log.h"
#include "memory.h"
#include "stream.h"
#include "vrf.h"
#include "zclient.h"

#include "zebra/interface.h"
#include "zebra/zebra_lacp.h"
#include "zebra/zebra_switch.h"
#include "zebra/zserv.h"
#include "zebra/zapi_msg.h"
#include "hsl/hsl_packet_linux.h"

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_GROUP, "zebra LACP group");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_MEMBER, "zebra LACP member");

static struct zebra_lacp_group *zebra_lacp_groups;

static void zebra_lag_member_flag(struct interface *ifp, bool member,
				  const char *group);

static const char *zebra_lacp_op_str(uint8_t op)
{
	return op ? "DELETE" : "UPDATE";
}

static struct zebra_lacp_group *zebra_lacp_group_find(const char *name)
{
	struct zebra_lacp_group *group;

	for (group = zebra_lacp_groups; group; group = group->next)
		if (!strcmp(group->name, name))
			return group;

	return NULL;
}

static struct zebra_lacp_group *zebra_lacp_group_get(const char *name)
{
	struct zebra_lacp_group *group;

	group = zebra_lacp_group_find(name);
	if (group)
		return group;

	group = XCALLOC(MTYPE_ZEBRA_LACP_GROUP, sizeof(*group));
	snprintf(group->name, sizeof(group->name), "%s", name);
	group->next = zebra_lacp_groups;
	zebra_lacp_groups = group;
	return group;
}

static struct zebra_lacp_member *
zebra_lacp_member_find(struct zebra_lacp_group *group, const char *name)
{
	struct zebra_lacp_member *member;

	for (member = group->members; member; member = member->next)
		if (!strcmp(member->name, name))
			return member;

	return NULL;
}

static struct zebra_lacp_member *
zebra_lacp_member_get(struct zebra_lacp_group *group, const char *name)
{
	struct zebra_lacp_member *member;

	member = zebra_lacp_member_find(group, name);
	if (member)
		return member;

	member = XCALLOC(MTYPE_ZEBRA_LACP_MEMBER, sizeof(*member));
	snprintf(member->name, sizeof(member->name), "%s", name);
	member->next = group->members;
	group->members = member;
	return member;
}

static void zebra_lacp_member_remove(struct zebra_lacp_group *group,
				     struct zebra_lacp_member *member)
{
	struct zebra_lacp_member **prev;

	for (prev = &group->members; *prev; prev = &(*prev)->next) {
		if (*prev != member)
			continue;

		*prev = member->next;
		if (member->enslaved)
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->mode,
				group->name, member->name, member->ifindex,
				false, member->actor_state,
				member->partner_state, member->local_sysid,
				member->remote_sysid);
		zebra_lag_member_flag(
			if_lookup_by_name(member->name, VRF_DEFAULT), false,
			NULL);
		XFREE(MTYPE_ZEBRA_LACP_MEMBER, member);
		return;
	}
}

static void zebra_lacp_group_delete(struct zebra_lacp_group *group)
{
	struct zebra_lacp_member *member, *next;
	struct zebra_lacp_group **prev;

	if (!group)
		return;

	for (member = group->members; member; member = next) {
		next = member->next;
		if (member->enslaved)
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->mode,
				group->name, member->name, member->ifindex,
				false, member->actor_state,
				member->partner_state, member->local_sysid,
				member->remote_sysid);
		XFREE(MTYPE_ZEBRA_LACP_MEMBER, member);
	}

	if (group->created)
		(void)zebra_switch_hal_lag_apply(
			ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE, group->mode,
			group->name, NULL, 0, false, 0, 0, NULL, NULL);

	for (prev = &zebra_lacp_groups; *prev; prev = &(*prev)->next) {
		if (*prev != group)
			continue;
		*prev = group->next;
		XFREE(MTYPE_ZEBRA_LACP_GROUP, group);
		return;
	}
}

static bool lag_if_has_global_addr(const struct interface *ifp)
{
	struct connected *ifc;

	if (!ifp)
		return false;

	frr_each (if_connected, ifp->connected, ifc) {
		if (!ifc->address)
			continue;
		if (ifc->address->family == AF_INET)
			return true;
		if (ifc->address->family == AF_INET6 &&
		    !IN6_IS_ADDR_LINKLOCAL(&ifc->address->u.prefix6))
			return true;
	}

	return false;
}

static bool lag_group_profile_empty(struct interface *group)
{
	struct zebra_if *gzif;
	struct zebra_switchport *gsw;

	if (!group || !group->info)
		return false;

	gzif = group->info;
	gsw = &gzif->switchport;

	/* A freshly created Port-channel has no switchport and no L3
	 * address.  Its first member defines the profile. */
	return !gsw->enabled && !lag_if_has_global_addr(group);
}

static void lag_group_adopt_profile(struct interface *group,
				    struct interface *member)
{
	struct zebra_if *mzif;
	struct zebra_switchport *msw;

	if (!group || !member || !member->info)
		return;

	mzif = member->info;
	msw = &mzif->switchport;
	if (!msw->enabled)
		return;

	(void)zebra_switchport_enable(group, true);
	(void)zebra_switchport_set_mode(group, msw->mode);
	if (msw->mode == ZEBRA_SWITCHPORT_MODE_ACCESS) {
		(void)zebra_switchport_set_access_vlan(group,
						      msw->access_vlan);
		return;
	}

	(void)zebra_switchport_clear_trunk(group);
	(void)zebra_switchport_set_trunk_native_vlan(group,
						     msw->native_vlan, true);
	if (bf_is_inited(msw->trunk_allow)) {
		for (uint16_t vid = ZEBRA_SWITCH_VLAN_MIN;
		     vid <= ZEBRA_SWITCH_VLAN_MAX; vid++)
			if (bf_test_index(msw->trunk_allow, vid))
				(void)zebra_switchport_set_trunk_allow(group,
								      vid,
								      true);
	}
}

/*
 * Compare the member's L2/L3 configuration with the Port-channel.
 * Returns true when compatible; on mismatch fills reason.
 */
static bool lag_profile_match(struct interface *group,
			      struct interface *member, char *reason,
			      size_t reason_len)
{
	struct zebra_if *gzif, *mzif;
	struct zebra_switchport *gsw, *msw;

	if (!group || !member || !group->info || !member->info)
		return true;

	gzif = group->info;
	mzif = member->info;
	gsw = &gzif->switchport;
	msw = &mzif->switchport;

	if (gsw->enabled != msw->enabled) {
		snprintf(reason, reason_len, "switchport mode mismatch");
		return false;
	}

	if (gsw->enabled) {
		if (gsw->mode != msw->mode) {
			snprintf(reason, reason_len,
				 "switchport mode mismatch (%s vs %s)",
				 zebra_switchport_mode_str(gsw->mode),
				 zebra_switchport_mode_str(msw->mode));
			return false;
		}
		if (gsw->mode == ZEBRA_SWITCHPORT_MODE_ACCESS &&
		    gsw->access_vlan != msw->access_vlan) {
			snprintf(reason, reason_len,
				 "access VLAN mismatch (%u vs %u)",
				 gsw->access_vlan, msw->access_vlan);
			return false;
		}
		if (gsw->mode == ZEBRA_SWITCHPORT_MODE_TRUNK) {
			if (gsw->native_vlan != msw->native_vlan) {
				snprintf(reason, reason_len,
					 "native VLAN mismatch (%u vs %u)",
					 gsw->native_vlan, msw->native_vlan);
				return false;
			}
			if (bf_cmp(gsw->trunk_allow, msw->trunk_allow)) {
				snprintf(reason, reason_len,
					 "trunk allowed VLAN mismatch");
				return false;
			}
		}
	}

	/* TAP-backed LACP groups may not have an MTU populated yet; zero
	 * means unknown, not a mismatch. */
	if (group->mtu && member->mtu && group->mtu != member->mtu) {
		snprintf(reason, reason_len, "MTU mismatch (%u vs %u)",
			 group->mtu, member->mtu);
		return false;
	}

	if (group->vrf && member->vrf &&
	    group->vrf->vrf_id != member->vrf->vrf_id) {
		snprintf(reason, reason_len, "VRF mismatch");
		return false;
	}

	if (lag_if_has_global_addr(member)) {
		snprintf(reason, reason_len,
			 "member has IP address; configure it on %s",
			 group->name);
		return false;
	}

	return true;
}

static void zebra_lag_member_flag(struct interface *ifp, bool member,
				  const char *group)
{
	struct zebra_if *zif;

	if (!ifp || !ifp->info)
		return;

	zif = ifp->info;
	zif->lag_member = member;
	if (member && group) {
		strlcpy(zif->lag_group, group, sizeof(zif->lag_group));
		SET_FLAG(ifp->status, ZEBRA_INTERFACE_LAG_MEMBER);
	} else {
		zif->lag_group[0] = '\0';
		UNSET_FLAG(ifp->status, ZEBRA_INTERFACE_LAG_MEMBER);
	}
}

static void zebra_lag_reject(const char *group, const char *member,
			     const char *reason)
{
	struct zserv *client = zserv_find_client(ZEBRA_ROUTE_SYSTEM, 0);
	struct stream *s;
	uint16_t glen, mlen, rlen;

	if (!client)
		return;

	s = stream_new(256);
	zclient_create_header(s, ZEBRA_LAG_REJECT, VRF_DEFAULT);
	glen = strlen(group);
	mlen = strlen(member);
	rlen = strlen(reason);
	stream_putw(s, glen);
	stream_put(s, group, glen);
	stream_putw(s, mlen);
	stream_put(s, member, mlen);
	stream_putw(s, rlen);
	stream_put(s, reason, rlen);
	stream_putw_at(s, 0, stream_get_endp(s));
	(void)zserv_send_message(client, s);
}

void zebra_lacp_apply(const struct zebra_lacp_msg *msg)
{
	struct zebra_lacp_group *group;
	struct zebra_lacp_member *member, *next;
	bool any_enabled = false;
	uint32_t kernel_tx_ifindex = 0;
	uint16_t i;

	if (!msg)
		return;

	if (msg->op) {
		group = zebra_lacp_group_find(msg->group);
		if (group) {
			zlog_info("zebra: LACP aggregator %s deleted",
				  group->name);
			zebra_lacp_group_delete(group);
		}
		return;
	}

	group = zebra_lacp_group_get(msg->group);
	group->mode = msg->mode;

	if (msg->member_count && !group->created) {
		if (zebra_switch_hal_lag_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_CREATE, group->mode,
			    group->name, NULL, 0, false, 0, 0, NULL, NULL) == 0) {
			group->created = true;
			zlog_info("zebra: LACP aggregator %s created",
				  group->name);
		}
	}

	for (member = group->members; member; member = member->next)
		member->seen = false;

	for (i = 0; i < msg->member_count; i++) {
		const struct zebra_lacp_member_msg *m = &msg->members[i];
		struct interface *gifp, *mifp;
		char reason[128] = "";

		member = zebra_lacp_member_get(group, m->name);
		gifp = if_lookup_by_name(group->name, VRF_DEFAULT);
		mifp = if_lookup_by_name(m->name, VRF_DEFAULT);

		if (gifp && mifp && lag_group_profile_empty(gifp))
			lag_group_adopt_profile(gifp, mifp);

		if (gifp && mifp &&
		    !lag_profile_match(gifp, mifp, reason, sizeof(reason))) {
			zlog_err("zebra: LAG %s member %s rejected: %s",
				 group->name, m->name, reason);
			zebra_lag_member_flag(mifp, false, NULL);
			zebra_lag_reject(group->name, m->name, reason);
			member->seen = true;
			member->enabled = false;
			continue;
		}

		if (mifp)
			zebra_lag_member_flag(mifp, true, group->name);

		bool state_changed =
			member->enabled != m->enabled ||
			member->actor_state != m->actor_state ||
			member->partner_state != m->partner_state;

		member->seen = true;
		member->ifindex = m->ifindex;
		member->enabled = m->enabled;
		member->status = m->status;
		member->actor_state = m->actor_state;
		member->partner_state = m->partner_state;
		member->local_key = m->local_key;
		member->remote_key = m->remote_key;
		memcpy(member->local_sysid, m->local_sysid, 6);
		memcpy(member->remote_sysid, m->remote_sysid, 6);

		/* A configured member is enslaved early, while the bond is
		 * still administratively down.  This keeps the dataplane ready
		 * without a down/up transition after LACP has synchronized.
		 * Only the bond itself is brought up after negotiation. */
		if (!member->enslaved) {
			if (zebra_switch_hal_lag_apply(
				    ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD,
				    group->mode, group->name, member->name,
				    member->ifindex, member->enabled,
				    member->actor_state, member->partner_state,
				    member->local_sysid,
				    member->remote_sysid) == 0)
				member->enslaved = true;
		} else if (state_changed) {
			/* enabled=false is a real LACP state transition: the
			 * member must be removed from the hardware selected set. */
			(void)zebra_switch_hal_lag_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE,
				group->mode, group->name, member->name,
				member->ifindex, member->enabled,
				member->actor_state, member->partner_state,
				member->local_sysid, member->remote_sysid);
		}
		if (member->enabled) {
			any_enabled = true;
			if (!kernel_tx_ifindex && member->ifindex)
				kernel_tx_ifindex = member->ifindex;
		}
	}

	/* Kernel TAP TX uses the first selected member in this group. */
	hsl_packet_linux_set_kernel_tx_ifindex(kernel_tx_ifindex);

	if (any_enabled && !group->up) {
		if (zebra_switch_hal_lag_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_UP, group->mode,
			    group->name, NULL, 0, true, 0, 0, NULL, NULL) == 0)
			group->up = true;
	} else if (!any_enabled && group->up) {
		if (zebra_switch_hal_lag_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN, group->mode,
			    group->name, NULL, 0, false, 0, 0, NULL, NULL) == 0)
			group->up = false;
	}

	for (member = group->members; member; member = next) {
		next = member->next;
		if (!member->seen)
			zebra_lacp_member_remove(group, member);
	}

	if (!group->members) {
		zebra_lacp_group_delete(group);
		return;
	}

	if (zebra_lacp_groups) {
		for (member = group->members; member; member = member->next)
			zlog_debug("zebra: LACP %s member %s ifindex=%u enabled=%d enslaved=%d status=%u actor=0x%02x partner=0x%02x",
				   group->name, member->name, member->ifindex,
				   member->enabled, member->enslaved,
				   member->status, member->actor_state,
				   member->partner_state);
	}
}

int zebra_lacp_decode(struct stream *s, struct zebra_lacp_msg *msg)
{
	uint16_t group_len, count, i;
	uint8_t version;

	memset(msg, 0, sizeof(*msg));

	STREAM_GETC(s, version);
	STREAM_GETC(s, msg->op);
	if (version >= 2)
		STREAM_GETC(s, msg->mode);
	else
		msg->mode = 1;
	STREAM_GETW(s, group_len);
	STREAM_GETW(s, count);

	if ((version != 1 && version != 2) || group_len == 0 ||
	    group_len >= IFNAMSIZ || count > ZEBRA_LACP_MAX_MEMBERS)
		goto stream_failure;

	STREAM_GET(msg->group, s, group_len);
	msg->group[group_len] = '\0';
	msg->member_count = count;

	for (i = 0; i < count; i++) {
		struct zebra_lacp_member_msg *m = &msg->members[i];
		uint16_t name_len;

		STREAM_GETW(s, name_len);
		if (name_len == 0 || name_len >= IFNAMSIZ)
			goto stream_failure;
		STREAM_GET(m->name, s, name_len);
		m->name[name_len] = '\0';
		STREAM_GETL(s, m->ifindex);
		STREAM_GETC(s, m->enabled);
		STREAM_GETC(s, m->status);
		STREAM_GETC(s, m->actor_state);
		STREAM_GETC(s, m->partner_state);
		STREAM_GET(m->local_sysid, s, 6);
		STREAM_GETW(s, m->local_key);
		STREAM_GET(m->remote_sysid, s, 6);
		STREAM_GETW(s, m->remote_key);
	}

	return 0;

stream_failure:
	return -1;
}

void zread_lacp_update(ZAPI_HANDLER_ARGS)
{
	struct zebra_lacp_msg lacp_msg;

	(void)client;
	(void)hdr;
	(void)zvrf;

	if (zebra_lacp_decode(msg, &lacp_msg) < 0) {
		zlog_warn("zebra: malformed LACP update from lacpd");
		return;
	}

	zlog_debug("zebra: received LACP %s for aggregator %s (%u members)",
		   zebra_lacp_op_str(lacp_msg.op), lacp_msg.group,
		   lacp_msg.member_count);

	zebra_lacp_apply(&lacp_msg);
}

void zebra_lacp_init(void)
{
	zebra_lacp_groups = NULL;
}

void zebra_lacp_fini(void)
{
	while (zebra_lacp_groups)
		zebra_lacp_group_delete(zebra_lacp_groups);
}
