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

DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_GROUP, "zebra LACP group");
DEFINE_MTYPE_STATIC(ZEBRA, ZEBRA_LACP_MEMBER, "zebra LACP member");

static struct zebra_lacp_group *zebra_lacp_groups;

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
			(void)zebra_switch_hal_lacp_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->name,
				member->name, member->ifindex, false,
				member->actor_state, member->partner_state,
				member->local_sysid, member->remote_sysid);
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
			(void)zebra_switch_hal_lacp_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_DEL, group->name,
				member->name, member->ifindex, false,
				member->actor_state, member->partner_state,
				member->local_sysid, member->remote_sysid);
		XFREE(MTYPE_ZEBRA_LACP_MEMBER, member);
	}

	if (group->created)
		(void)zebra_switch_hal_lacp_apply(
			ZEBRA_SWITCH_HAL_LACP_GROUP_DELETE, group->name, NULL, 0,
			false, 0, 0, NULL, NULL);

	for (prev = &zebra_lacp_groups; *prev; prev = &(*prev)->next) {
		if (*prev != group)
			continue;
		*prev = group->next;
		XFREE(MTYPE_ZEBRA_LACP_GROUP, group);
		return;
	}
}

void zebra_lacp_apply(const struct zebra_lacp_msg *msg)
{
	struct zebra_lacp_group *group;
	struct zebra_lacp_member *member, *next;
	bool any_enabled = false;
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

	if (msg->member_count && !group->created) {
		if (zebra_switch_hal_lacp_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_CREATE, group->name,
			    NULL, 0, false, 0, 0, NULL, NULL) == 0) {
			group->created = true;
			zlog_info("zebra: LACP aggregator %s created",
				  group->name);
		}
	}

	for (member = group->members; member; member = member->next)
		member->seen = false;

	for (i = 0; i < msg->member_count; i++) {
		const struct zebra_lacp_member_msg *m = &msg->members[i];

		member = zebra_lacp_member_get(group, m->name);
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
			if (zebra_switch_hal_lacp_apply(
				    ZEBRA_SWITCH_HAL_LACP_MEMBER_ADD,
				    group->name, member->name, member->ifindex,
				    member->enabled, member->actor_state,
				    member->partner_state, member->local_sysid,
				    member->remote_sysid) == 0)
				member->enslaved = true;
		} else if (member->enabled && state_changed) {
			/* Let the HAL debug trace show the synchronized actor /
			 * partner state, exactly as a switch SDK would be told. */
			(void)zebra_switch_hal_lacp_apply(
				ZEBRA_SWITCH_HAL_LACP_MEMBER_UPDATE, group->name,
				member->name, member->ifindex, true,
				member->actor_state, member->partner_state,
				member->local_sysid, member->remote_sysid);
		}
		if (member->enabled)
			any_enabled = true;
	}

	if (any_enabled && !group->up) {
		if (zebra_switch_hal_lacp_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_UP, group->name, NULL,
			    0, true, 0, 0, NULL, NULL) == 0)
			group->up = true;
	} else if (!any_enabled && group->up) {
		if (zebra_switch_hal_lacp_apply(
			    ZEBRA_SWITCH_HAL_LACP_GROUP_DOWN, group->name, NULL,
			    0, false, 0, 0, NULL, NULL) == 0)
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
	STREAM_GETW(s, group_len);
	STREAM_GETW(s, count);

	if (version != 1 || group_len == 0 || group_len >= IFNAMSIZ ||
	    count > ZEBRA_LACP_MAX_MEMBERS)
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
