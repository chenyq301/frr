// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * IEEE 802.1AX / 802.3ad Link Aggregation Control Protocol state machine.
 *
 * Behaviour is derived from the OVS lib/lacp.c reference implementation:
 *   - actor/partner state machine (current / expired / defaulted)
 *   - aggregator selection and key consistency checks
 *   - fast (1s) and slow (30s) periodic transmission
 *   - collector/distributor and synchronization bits
 *
 * The code is intentionally independent from zebra and the socket layer.
 */

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "lacp_proto.h"

const uint8_t lacp_multicast_addr[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x02};

static uint64_t lacp_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint64_t lacp_tx_interval(const struct lacp_group *group)
{
	return group->fast ? LACP_FAST_TIME_TX : LACP_SLOW_TIME_TX;
}

static uint64_t lacp_rx_interval(const struct lacp_group *group)
{
	return LACP_RX_MULTIPLIER * lacp_tx_interval(group);
}

static void lacp_member_set_defaulted(struct lacp_member *member,
				      uint64_t now_ms)
{
	memset(&member->partner, 0, sizeof(member->partner));
	member->status = LACP_MEMBER_DEFAULTED;
	member->rx_deadline = 0;
	member->tx_deadline = 0;
	member->group->dirty = true;
	member->group->negotiated = false;

	(void)now_ms;
}

static void lacp_member_set_expired(struct lacp_member *member,
				    uint64_t now_ms)
{
	member->status = LACP_MEMBER_EXPIRED;
	member->partner.state |= LACP_STATE_TIME;
	member->partner.state &= ~LACP_STATE_SYNC;
	member->rx_deadline = now_ms + lacp_rx_interval(member->group);
	member->tx_deadline = 0;
	member->group->dirty = true;
}

static void lacp_member_get_actor(const struct lacp_member *member,
				  struct lacp_info *actor)
{
	const struct lacp_group *group = member->group;
	struct lacp_member *key_member = group->key_member;
	uint16_t key;
	uint8_t state = 0;
	size_t count = 0;
	struct lacp_member *iter;

	for (iter = group->members; iter; iter = iter->next)
		count++;

	if (group->active)
		state |= LACP_STATE_ACT;
	if (group->fast)
		state |= LACP_STATE_TIME;
	if (member->attached)
		state |= LACP_STATE_SYNC;
	if (member->status == LACP_MEMBER_DEFAULTED)
		state |= LACP_STATE_DEF;
	if (member->status == LACP_MEMBER_EXPIRED)
		state |= LACP_STATE_EXP;
	if (count > 1)
		state |= LACP_STATE_AGG;
	if (member->attached || !group->negotiated)
		state |= LACP_STATE_COL | LACP_STATE_DIST;

	key = key_member ? key_member->key : member->key;
	if (!key && key_member)
		key = key_member->port_id;
	if (!key)
		key = member->port_id;

	memset(actor, 0, sizeof(*actor));
	actor->state = state;
	actor->key = htons(key);
	actor->port_priority = htons(member->port_priority);
	actor->port_id = htons(member->port_id);
	actor->sys_priority = htons(group->sys_priority);
	memcpy(actor->sys_id, group->sys_id, sizeof(actor->sys_id));
}

/*
 * Populate 'priority' with the higher priority of the actor and partner.
 * memcmp() over the result sorts higher priority as lower.
 */
static void lacp_member_get_priority(const struct lacp_member *member,
				     struct lacp_info *priority)
{
	const struct lacp_group *group = member->group;
	uint16_t actor_priority = group->sys_priority;
	uint16_t partner_priority = ntohs(member->partner.sys_priority);

	if (actor_priority < partner_priority) {
		lacp_member_get_actor(member, priority);
	} else if (partner_priority < actor_priority) {
		*priority = member->partner;
	} else if (memcmp(group->sys_id, member->partner.sys_id,
			  sizeof(group->sys_id)) < 0) {
		lacp_member_get_actor(member, priority);
	} else {
		*priority = member->partner;
	}

	priority->key = 0;
	priority->state = 0;
}

bool lacp_member_may_enable(const struct lacp_member *member)
{
	if (!member)
		return false;

	/* Static groups have no negotiation: carrier up is enough. */
	if (member->group && member->group->static_mode)
		return member->carrier_up;

	/* A member may pass traffic only after it is attached to the
	 * aggregator and the partner has advertised synchronization. */
	return member->attached && (member->partner.state & LACP_STATE_SYNC);
}

static bool lacp_member_may_tx(const struct lacp_member *member)
{
	if (!member->carrier_up)
		return false;

	return member->group->active ||
	       member->status != LACP_MEMBER_DEFAULTED;
}

static bool lacp_info_tx_equal(const struct lacp_info *a,
			       const struct lacp_info *b)
{
	return !((a->state ^ b->state) &
		 (LACP_STATE_ACT | LACP_STATE_TIME | LACP_STATE_SYNC |
		  LACP_STATE_AGG)) &&
	       a->port_id == b->port_id &&
	       a->port_priority == b->port_priority && a->key == b->key &&
	       a->sys_priority == b->sys_priority &&
	       !memcmp(a->sys_id, b->sys_id, sizeof(a->sys_id));
}

static void lacp_compose_pdu(const struct lacp_info *actor,
			     const struct lacp_info *partner,
			     struct lacp_pdu *pdu)
{
	memset(pdu, 0, sizeof(*pdu));
	pdu->subtype = LACP_SUBTYPE;
	pdu->version = LACP_VERSION;

	pdu->actor_type = 1;
	pdu->actor_len = 20;
	pdu->actor = *actor;

	pdu->partner_type = 2;
	pdu->partner_len = 20;
	pdu->partner = *partner;

	pdu->collector_type = 3;
	pdu->collector_len = 16;
	pdu->collector_delay = 0;
}

/*
 * Recalculate the attached state of every member, exactly following the
 * OVS aggregator selection rules.
 */
static void lacp_group_update_attached(struct lacp_group *group)
{
	struct lacp_member *lead = NULL;
	struct lacp_member *lead_current = NULL;
	struct lacp_member *member;
	struct lacp_info lead_pri;
	bool lead_enable = false;

	memset(&lead_pri, 0, sizeof(lead_pri));
	group->dirty = true;
	group->changed = true;

	/* Prefer a member which already has current partner information. */
	for (member = group->members; member; member = member->next) {
		struct lacp_info pri;

		if (member->status != LACP_MEMBER_CURRENT || !member->attached)
			continue;

		lacp_member_get_priority(member, &pri);
		if (!lead_current || memcmp(&pri, &lead_pri, sizeof(pri)) < 0) {
			lead_current = member;
			lead = member;
			lead_pri = pri;
			lead_enable = true;
		}
	}

	for (member = group->members; member; member = member->next) {
		struct lacp_info pri;
		bool enable;

		member->attached = false;

		/* Never attach a member whose partner is our own system. */
		if (!memcmp(member->partner.sys_id, group->sys_id,
			    sizeof(group->sys_id)))
			continue;

		if (member->status == LACP_MEMBER_DEFAULTED)
			continue;

		lacp_member_get_priority(member, &pri);
		enable = lacp_member_may_enable(member);

		/* All members of one aggregator must agree on the partner
		 * system.  If there is already a working member, only attach
		 * members seeing the same partner system. */
		if (!lead_current ||
		    !memcmp(member->partner.sys_id, lead_current->partner.sys_id,
			    sizeof(member->partner.sys_id)))
			member->attached = true;

		if (member->attached &&
		    (!lead || enable > lead_enable ||
		     (enable == lead_enable &&
		      memcmp(&pri, &lead_pri, sizeof(pri)) < 0))) {
			lead = member;
			lead_enable = enable;
			lead_pri = pri;
		}
	}

	group->negotiated = lead != NULL;

	if (lead) {
		for (member = group->members; member; member = member->next) {
			if (lead->partner.key != member->partner.key ||
			    memcmp(lead->partner.sys_id, member->partner.sys_id,
				   sizeof(member->partner.sys_id)))
				member->attached = false;
		}
	}

	/* Anything that changes attached/may_enable must be reflected in the
	 * actor state; the next tick compares ntt_actor and transmits. */
	group->dirty = false;
}

struct lacp_group *lacp_group_new(const char *name, const uint8_t sys_id[6],
				  uint16_t sys_priority, bool active, bool fast,
				  bool static_mode)
{
	struct lacp_group *group;

	group = calloc(1, sizeof(*group));
	if (!group)
		return NULL;

	snprintf(group->name, sizeof(group->name), "%s", name);
	memcpy(group->sys_id, sys_id, sizeof(group->sys_id));
	group->sys_priority = sys_priority;
	group->active = active;
	group->fast = fast;
	group->static_mode = static_mode;
	group->dirty = true;

	return group;
}

void lacp_group_free(struct lacp_group *group)
{
	struct lacp_member *member;

	if (!group)
		return;

	while ((member = group->members) != NULL) {
		group->members = member->next;
		free(member);
	}

	free(group);
}

void lacp_group_set_system(struct lacp_group *group,
			   const uint8_t sys_id[6], uint16_t sys_priority)
{
	if (!group)
		return;

	if (memcmp(group->sys_id, sys_id, sizeof(group->sys_id)) ||
	    group->sys_priority != sys_priority) {
		memcpy(group->sys_id, sys_id, sizeof(group->sys_id));
		group->sys_priority = sys_priority;
		group->dirty = true;
	}
}

void lacp_group_set_mode(struct lacp_group *group, bool active, bool fast)
{
	if (!group)
		return;

	if (group->active != active || group->fast != fast) {
		group->active = active;
		group->fast = fast;
		group->dirty = true;
	}
}

struct lacp_member *lacp_member_lookup(struct lacp_group *group,
				       const void *aux)
{
	struct lacp_member *member;

	if (!group)
		return NULL;

	for (member = group->members; member; member = member->next)
		if (member->aux == aux)
			return member;

	return NULL;
}

struct lacp_member *lacp_member_add(struct lacp_group *group, void *aux,
				    const char *name, uint16_t port_id,
				    uint16_t port_priority, uint16_t key,
				    bool carrier_up)
{
	struct lacp_member *member;
	size_t count = 0;
	struct lacp_member *iter;

	member = lacp_member_lookup(group, aux);
	if (member) {
		lacp_member_set_params(member, port_id, port_priority, key);
		lacp_member_carrier_changed(member, carrier_up);
		return member;
	}

	member = calloc(1, sizeof(*member));
	if (!member)
		return NULL;

	member->group = group;
	member->aux = aux;
	snprintf(member->name, sizeof(member->name), "%s", name);
	member->port_id = port_id;
	member->port_priority = port_priority;
	member->key = key;
	member->carrier_up = carrier_up;
	member->status = LACP_MEMBER_DEFAULTED;
	member->rx_deadline = 0;
	member->tx_deadline = 0;

	member->next = group->members;
	group->members = member;

	for (iter = group->members; iter; iter = iter->next)
		count++;

	if (!group->key_member || count == 1)
		group->key_member = member;

	group->dirty = true;
	return member;
}

void lacp_member_del(struct lacp_group *group, const void *aux)
{
	struct lacp_member *member, **prev;

	if (!group)
		return;

	prev = &group->members;
	while ((member = *prev) != NULL) {
		if (member->aux == aux) {
			*prev = member->next;
			if (group->key_member == member)
				group->key_member = group->members;
			free(member);
			group->dirty = true;
			return;
		}
		prev = &member->next;
	}
}

void lacp_member_set_params(struct lacp_member *member, uint16_t port_id,
			    uint16_t port_priority, uint16_t key)
{
	if (!member)
		return;

	if (member->port_id == port_id &&
	    member->port_priority == port_priority && member->key == key)
		return;

	member->port_id = port_id;
	member->port_priority = port_priority;
	member->key = key;
	member->group->dirty = true;

	if (member->group->active || member->group->negotiated)
		lacp_member_set_expired(member, lacp_now_ms());
}

void lacp_member_carrier_changed(struct lacp_member *member, bool carrier_up)
{
	if (!member)
		return;

	/*
	 * 只有 carrier 状态真正变化时才重置协议状态。
	 *
	 * 调用方（lacpd_ifp_up / lacp_member_add）可能在 carrier 没变时重复
	 * 调用本函数（例如接口 RTM_NEWLINK/MAC 变化触发的 if_up 钩子）。
	 * 若无条件 set_expired：active 组里的 CURRENT 成员会被反复打回
	 * EXPIRED -> selected 翻转 -> bond 成员加了又删 -> 触发新的接口事件
	 * -> 死循环（联调 LACP 时表现为成员 selected 0/1 高频抖动）。
	 */
	if (member->carrier_up == carrier_up)
		return;

	if (member->status == LACP_MEMBER_CURRENT ||
	    member->group->active)
		lacp_member_set_expired(member, lacp_now_ms());

	member->carrier_up = carrier_up;
	member->carrier_changed++;
	member->group->dirty = true;
	member->group->changed = true;
}

bool lacp_member_rx(struct lacp_member *member, const struct lacp_pdu *pdu,
		    uint64_t now_ms)
{
	struct lacp_group *group;
	uint64_t interval;

	if (!member || !pdu)
		return false;

	group = member->group;
	member->rx_pdus++;

	if (!member->carrier_up) {
		member->rx_bad_pdus++;
		return false;
	}

	if (pdu->subtype != LACP_SUBTYPE || pdu->actor_type != 1 ||
	    pdu->actor_len != 20 || pdu->partner_type != 2 ||
	    pdu->partner_len != 20) {
		member->rx_bad_pdus++;
		return false;
	}

	member->status = LACP_MEMBER_CURRENT;
	interval = lacp_rx_interval(group);
	member->rx_deadline = now_ms + interval;

	/* Remember what the partner thinks our actor information is.  When
	 * this differs from what we are sending, information_tx_equal() will
	 * make us transmit immediately. */
	member->ntt_actor = pdu->partner;

	if (memcmp(&member->partner, &pdu->actor, sizeof(pdu->actor))) {
		member->partner = pdu->actor;
		group->dirty = true;
		lacp_group_update_attached(group);
	}

	member->tx_deadline = 0;

	return lacp_member_may_enable(member);
}

void lacp_group_tick(struct lacp_group *group, uint64_t now_ms,
		     lacp_send_cb send_cb, void *arg)
{
	struct lacp_member *member;

	(void)arg;
	if (!group)
		return;

	/* Static aggregation has no protocol timers. */
	if (group->static_mode)
		return;

	for (member = group->members; member; member = member->next) {
		if (!member->rx_deadline || now_ms < member->rx_deadline)
			continue;

		if (member->status == LACP_MEMBER_CURRENT) {
			lacp_member_set_expired(member, now_ms);
			member->link_expired++;
		} else if (member->status == LACP_MEMBER_EXPIRED) {
			lacp_member_set_defaulted(member, now_ms);
			member->link_defaulted++;
		}
	}

	if (group->dirty)
		lacp_group_update_attached(group);
	group->dirty = false;

	for (member = group->members; member; member = member->next) {
		struct lacp_info actor;
		struct lacp_pdu pdu;
		uint64_t duration;

		if (!lacp_member_may_tx(member))
			continue;

		lacp_member_get_actor(member, &actor);

		if (member->tx_deadline && now_ms < member->tx_deadline &&
		    lacp_info_tx_equal(&actor, &member->ntt_actor))
			continue;

		lacp_compose_pdu(&actor, &member->partner, &pdu);
		if (send_cb)
			send_cb(member->aux, &pdu, sizeof(pdu));
		member->ntt_actor = actor;
		member->tx_pdus++;

		/* Follow the partner's requested rate, like OVS does. */
		duration = (member->partner.state & LACP_STATE_TIME)
				   ? LACP_FAST_TIME_TX
				   : LACP_SLOW_TIME_TX;
		member->tx_deadline = now_ms + duration;
	}
}

bool lacp_member_is_current(const struct lacp_member *member)
{
	return member && member->status != LACP_MEMBER_DEFAULTED;
}

const char *lacp_status_str(enum lacp_member_status status)
{
	switch (status) {
	case LACP_MEMBER_CURRENT:
		return "current";
	case LACP_MEMBER_EXPIRED:
		return "expired";
	case LACP_MEMBER_DEFAULTED:
		return "defaulted";
	}

	return "unknown";
}

void lacp_state_str(uint8_t state, char *buf, size_t len)
{
	size_t used = 0;

	if (!buf || !len)
		return;
	buf[0] = '\0';

#define APPEND_STATE(bit, name)                                                \
	do {                                                                   \
		size_t _nlen = strlen(name);                                   \
		size_t _need = _nlen + (used ? 1 : 0);                         \
		if ((state & (bit)) && used + _need < len) {                   \
			if (used)                                              \
				buf[used++] = ' ';                             \
			memcpy(buf + used, (name), _nlen);                     \
			used += _nlen;                                         \
			buf[used] = '\0';                                       \
		}                                                              \
	} while (0)

	APPEND_STATE(LACP_STATE_ACT, "activity");
	APPEND_STATE(LACP_STATE_TIME, "timeout");
	APPEND_STATE(LACP_STATE_AGG, "aggregation");
	APPEND_STATE(LACP_STATE_SYNC, "synchronized");
	APPEND_STATE(LACP_STATE_COL, "collecting");
	APPEND_STATE(LACP_STATE_DIST, "distributing");
	APPEND_STATE(LACP_STATE_DEF, "defaulted");
	APPEND_STATE(LACP_STATE_EXP, "expired");
#undef APPEND_STATE
}

const char *lacp_may_tx_reason(const struct lacp_member *member)
{
	if (!member)
		return "invalid";
	if (!member->carrier_up)
		return "carrier-down";
	if (!member->group->active &&
	    member->status == LACP_MEMBER_DEFAULTED)
		return "passive-no-partner";
	return "ok";
}

void lacp_member_get_actor_info(const struct lacp_member *member,
				struct lacp_info *actor)
{
	if (member && actor)
		lacp_member_get_actor(member, actor);
}
