// SPDX-License-Identifier: GPL-2.0-or-later
#include "hsl_acl.h"

#include <arpa/inet.h>

static struct hsl_acl_table acl_tables[HSL_ACL_MAX_TABLES];
static struct hsl_acl_binding acl_bindings[HSL_ACL_MAX_BINDINGS];
static uint32_t next_table_id = 1;
static uint32_t next_group_id = 125;
static uint16_t next_class_id = 10;

/*
 * HSAI entry IDs are documented as 0..0xFFFF (uint32 in the API, but the
 * vendor recommendation and xnt_tl public wrapper both use 16-bit IDs).
 * Keep the HSL allocator inside that range so the HSAI boundary never has to
 * truncate an ID.  IDs are globally unique across groups because HSAI's
 * entry tree is global.
 */
#define HSL_ACL_ENTRY_ID_MAX 0xFFFFu
static bool acl_entry_ids[HSL_ACL_ENTRY_ID_MAX + 1];

static uint32_t acl_entry_id_alloc(void)
{
	for (uint32_t id = 1; id <= HSL_ACL_ENTRY_ID_MAX; id++)
		if (!acl_entry_ids[id]) {
			acl_entry_ids[id] = true;
			return id;
		}
	return 0;
}

static void acl_entry_id_free(uint32_t id)
{
	if (id && id <= HSL_ACL_ENTRY_ID_MAX)
		acl_entry_ids[id] = false;
}

static uint32_t alloc_group_id(void)
{
	for (uint32_t i = 0; i < 200; i++) {
		uint32_t id = next_group_id++;
		bool used = false;

		if (next_group_id > 255)
			next_group_id = 125;
		for (size_t t = 0; t < HSL_ACL_MAX_TABLES; t++)
			if (acl_tables[t].used && acl_tables[t].group_id == id)
				used = true;
		if (!used)
			return id;
	}
	return 0;
}

static uint16_t alloc_class_id(void)
{
	for (uint32_t i = 0; i < 200; i++) {
		uint16_t id = next_class_id++;
		bool used = false;

		if (next_class_id > 255)
			next_class_id = 10;
		for (size_t t = 0; t < HSL_ACL_MAX_TABLES; t++)
			if (acl_tables[t].used && acl_tables[t].class_id == id)
				used = true;
		if (!used)
			return id;
	}
	return 0;
}

void hsl_acl_init(void)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	memset(acl_tables, 0, sizeof(acl_tables));
	memset(acl_bindings, 0, sizeof(acl_bindings));
	memset(acl_entry_ids, 0, sizeof(acl_entry_ids));
	next_table_id = 1;
	next_group_id = 125;
	next_class_id = 10;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL, "ACL init");
	(void)hsl_sdk_ctc_init();
	(void)hsl_sdk_ctc_acl_init();
}

void hsl_acl_fini(void)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++)
		if (acl_tables[i].used)
			(void)hsl_acl_table_destroy(acl_tables[i].table_id);
	memset(acl_bindings, 0, sizeof(acl_bindings));
}

const char *hsl_acl_key_type_str(uint8_t key_type)
{
	switch (key_type) {
	case HSL_ACL_KEY_MAC:
		return "MAC";
	case HSL_ACL_KEY_IPV4:
		return "IPV4";
	case HSL_ACL_KEY_MAC_IPV4:
		return "MAC_IPV4";
	case HSL_ACL_KEY_IPV6:
		return "IPV6";
	case HSL_ACL_KEY_MAC_IPV6:
		return "MAC_IPV6";
	}
	return "UNKNOWN";
}

const char *hsl_acl_tcam_type_str(uint8_t tcam_type)
{
	switch (tcam_type) {
	case HSL_CTC_ACL_TCAM_L2:
		return "L2";
	case HSL_CTC_ACL_TCAM_L3:
		return "L3";
	case HSL_CTC_ACL_TCAM_L2_L3:
		return "L2_L3";
	case HSL_CTC_ACL_TCAM_L3_EXT:
		return "L3_EXT";
	case HSL_CTC_ACL_TCAM_L2_L3_EXT:
		return "L2_L3_EXT";
	}
	return "UNKNOWN";
}

struct hsl_acl_table *hsl_acl_table_lookup(uint32_t table_id)
{
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++)
		if (acl_tables[i].used && acl_tables[i].table_id == table_id)
			return &acl_tables[i];
	return NULL;
}

struct hsl_acl_table *hsl_acl_table_lookup_group(uint32_t group_id)
{
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++)
		if (acl_tables[i].used && acl_tables[i].group_id == group_id)
			return &acl_tables[i];
	return NULL;
}

struct hsl_acl_table *hsl_acl_table_find(const char *name)
{
	if (!name)
		return NULL;
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++)
		if (acl_tables[i].used && !strcmp(acl_tables[i].name, name))
			return &acl_tables[i];
	return NULL;
}

struct hsl_acl_binding *hsl_acl_binding_lookup(const char *ifname,
					       uint8_t direction)
{
	if (!ifname)
		return NULL;
	for (size_t i = 0; i < HSL_ACL_MAX_BINDINGS; i++)
		if (acl_bindings[i].used &&
		    acl_bindings[i].direction == direction &&
		    !strcmp(acl_bindings[i].ifname, ifname))
			return &acl_bindings[i];
	return NULL;
}

static uint8_t key_to_group_type(uint8_t key_type)
{
	switch (key_type) {
	case HSL_ACL_KEY_MAC:
	case HSL_ACL_KEY_IPV4:
	case HSL_ACL_KEY_MAC_IPV4:
	default:
		return HSL_CTC_ACL_GROUP_PORT_CLASS;
	}
}

static uint8_t key_to_tcam_type(uint8_t key_type)
{
	switch (key_type) {
	case HSL_ACL_KEY_MAC:
		return HSL_CTC_ACL_TCAM_L2;
	case HSL_ACL_KEY_IPV4:
	case HSL_ACL_KEY_IPV6:
		return HSL_CTC_ACL_TCAM_L3;
	case HSL_ACL_KEY_MAC_IPV4:
		return HSL_CTC_ACL_TCAM_L2_L3;
	case HSL_ACL_KEY_MAC_IPV6:
		return HSL_CTC_ACL_TCAM_L2_L3_EXT;
	}
	return HSL_CTC_ACL_TCAM_L3;
}

int hsl_acl_table_create(const char *name, uint8_t key_type, uint8_t direction,
			 uint8_t priority, uint16_t class_id,
			 uint32_t *table_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = NULL;
	struct hsl_ctc_acl_group g;

	if (!name || !name[0] || !table_id)
		return HSL_ERR_INVAL;
	if (hsl_acl_table_find(name))
		return HSL_ERR_EXIST;

	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++) {
		if (!acl_tables[i].used) {
			t = &acl_tables[i];
			break;
		}
	}
	if (!t)
		return HSL_ERR_NOMEM;

	memset(t, 0, sizeof(*t));
	t->used = true;
	t->table_id = next_table_id++;
	snprintf(t->name, sizeof(t->name), "%s", name);
	t->group_id = alloc_group_id();
	t->class_id = class_id ? class_id : alloc_class_id();
	t->direction = direction;
	t->priority = priority;
	t->key_type = key_type;
	t->group_type = key_to_group_type(key_type);
	t->tcam_type = key_to_tcam_type(key_type);
	t->state = HSL_ACL_GROUP_CREATED;
	if (!t->group_id || !t->class_id) {
		memset(t, 0, sizeof(*t));
		return HSL_ERR_NOMEM;
	}

	memset(&g, 0, sizeof(g));
	g.group_id = t->group_id;
	g.type = t->group_type;
	g.direction = t->direction;
	g.priority = t->priority;
	g.class_id = t->class_id;
	g.key_type = t->key_type;
	g.key_size = 0; /* SDK default: IP 160, MAC 80 */

	if (hsl_sdk_ctc_acl_create_group(&g) != 0) {
		t->state = HSL_ACL_GROUP_ERROR;
		HSL_LOG(HSL_DBG_ERROR, "ACL group create failed table=%s",
			name);
		return HSL_ERR_SDK;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL table create: name=%s table=%u group=%u class=%u key=%s tcam=%s dir=%u prio=%u",
		t->name, t->table_id, t->group_id, t->class_id,
		hsl_acl_key_type_str(t->key_type),
		hsl_acl_tcam_type_str(t->tcam_type), t->direction,
		t->priority);
	*table_id = t->table_id;
	return HSL_OK;
}

int hsl_acl_table_create_ex(const char *name, uint32_t table_id,
			    uint32_t group_id, uint16_t class_id,
			    uint8_t key_type, uint8_t direction,
			    uint8_t priority)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = NULL;
	struct hsl_ctc_acl_group g;

	if (!name || !name[0] || !table_id || !group_id || !class_id)
		return HSL_ERR_INVAL;
	if (hsl_acl_table_find(name) || hsl_acl_table_lookup(table_id) ||
	    hsl_acl_table_lookup_group(group_id))
		return HSL_ERR_EXIST;
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++)
		if (!acl_tables[i].used) {
			t = &acl_tables[i];
			break;
		}
	if (!t)
		return HSL_ERR_NOMEM;

	memset(t, 0, sizeof(*t));
	t->used = true;
	t->table_id = table_id;
	t->group_id = group_id;
	t->class_id = class_id;
	snprintf(t->name, sizeof(t->name), "%s", name);
	t->direction = direction;
	t->priority = priority;
	t->key_type = key_type;
	t->group_type = key_to_group_type(key_type);
	t->tcam_type = key_to_tcam_type(key_type);
	t->state = HSL_ACL_GROUP_CREATED;

	memset(&g, 0, sizeof(g));
	g.group_id = t->group_id;
	g.type = t->group_type;
	g.direction = t->direction;
	g.priority = t->priority;
	g.class_id = t->class_id;
	g.key_type = t->key_type;
	g.key_size = 0;

	if (hsl_sdk_ctc_acl_create_group(&g) != 0) {
		t->state = HSL_ACL_GROUP_ERROR;
		HSL_LOG(HSL_DBG_ERROR, "ACL imported group create failed %s",
			name);
		return HSL_ERR_SDK;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL table import: name=%s table=%u group=%u class=%u key=%s tcam=%s dir=%u prio=%u",
		t->name, t->table_id, t->group_id, t->class_id,
		hsl_acl_key_type_str(t->key_type),
		hsl_acl_tcam_type_str(t->tcam_type), t->direction,
		t->priority);
	return HSL_OK;
}

int hsl_acl_table_install(uint32_t table_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);
	struct hsl_ctc_acl_group g;

	if (!t)
		return HSL_ERR_NOENT;
	if (t->state == HSL_ACL_GROUP_INSTALLED)
		return HSL_OK;
	memset(&g, 0, sizeof(g));
	g.group_id = t->group_id;
	g.type = t->group_type;
	g.direction = t->direction;
	g.priority = t->priority;
	g.class_id = t->class_id;
	g.key_type = t->key_type;
	g.key_size = 0;

	if (hsl_sdk_ctc_acl_install_group(&g) != 0) {
		t->state = HSL_ACL_GROUP_ERROR;
		return HSL_ERR_SDK;
	}
	t->state = HSL_ACL_GROUP_INSTALLED;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL table install: table=%u group=%u", t->table_id,
		t->group_id);
	(void)hsl_sdk_ctc_acl_get_group_info(t->group_id);
	(void)hsl_sdk_ctc_acl_get_multi_entry(t->group_id);
	return HSL_OK;
}

static int acl_add_key_fields(uint32_t entry_id, const struct hsl_acl_match *m,
			      uint8_t key_type)
{
	struct hsl_ctc_field_key k;

	memset(&k, 0, sizeof(k));
	if (key_type == HSL_ACL_KEY_MAC || key_type == HSL_ACL_KEY_MAC_IPV4) {
		if (m->has_src_mac) {
			k.type = HSL_CTC_FIELD_KEY_MAC_SA;
			memcpy(&k.data, m->src_mac, 4);
			k.mask = 0xffffffff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_dst_mac) {
			k.type = HSL_CTC_FIELD_KEY_MAC_DA;
			memcpy(&k.data, m->dst_mac, 4);
			k.mask = 0xffffffff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_vlan) {
			k.type = HSL_CTC_FIELD_KEY_SVLAN_ID;
			k.data = m->vlan;
			k.mask = 0xfff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_ether_type) {
			k.type = HSL_CTC_FIELD_KEY_ETHER_TYPE;
			k.data = m->ether_type;
			k.mask = 0xffff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
	}
	if (key_type == HSL_ACL_KEY_IPV4 || key_type == HSL_ACL_KEY_MAC_IPV4) {
		if (m->has_src_ip) {
			k.type = HSL_CTC_FIELD_KEY_IP_SA;
			k.data = ntohl(m->src_ip);
			k.mask = m->src_ip_len ? (0xffffffffu << (32 - m->src_ip_len)) : 0;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_dst_ip) {
			k.type = HSL_CTC_FIELD_KEY_IP_DA;
			k.data = ntohl(m->dst_ip);
			k.mask = m->dst_ip_len ? (0xffffffffu << (32 - m->dst_ip_len)) : 0;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_protocol) {
			k.type = HSL_CTC_FIELD_KEY_IP_PROTOCOL;
			k.data = m->protocol;
			k.mask = 0xff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_src_port) {
			k.type = HSL_CTC_FIELD_KEY_L4_SRC_PORT;
			k.data = m->src_port;
			k.mask = 0xffff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
		if (m->has_dst_port) {
			k.type = HSL_CTC_FIELD_KEY_L4_DST_PORT;
			k.data = m->dst_port;
			k.mask = 0xffff;
			if (hsl_sdk_ctc_acl_add_key_field(entry_id, &k))
				return HSL_ERR_SDK;
		}
	}
	return HSL_OK;
}

static int acl_add_action_fields(uint32_t entry_id,
				 const struct hsl_acl_action *a)
{
	struct hsl_ctc_acl_action_field af;

	if (a->discard) {
		memset(&af, 0, sizeof(af));
		af.type = HSL_CTC_ACL_FIELD_ACTION_DISCARD;
		af.data0 = HSL_CTC_QOS_COLOR_NONE;
		if (hsl_sdk_ctc_acl_add_action_field(entry_id, &af))
			return HSL_ERR_SDK;
	}
	if (a->policer) {
		memset(&af, 0, sizeof(af));
		af.type = HSL_CTC_ACL_FIELD_ACTION_MACRO_FLOW_POLICER;
		af.data0 = a->policer_id;
		if (hsl_sdk_ctc_acl_add_action_field(entry_id, &af))
			return HSL_ERR_SDK;
	}
	if (a->redirect) {
		memset(&af, 0, sizeof(af));
		if (a->redirect_ifindex) {
			af.type = HSL_CTC_ACL_FIELD_ACTION_REDIRECT_PORT;
			af.data0 = a->redirect_ifindex;
		} else {
			af.type = HSL_CTC_ACL_FIELD_ACTION_REDIRECT;
			af.data0 = a->redirect_nh_id;
		}
		if (hsl_sdk_ctc_acl_add_action_field(entry_id, &af))
			return HSL_ERR_SDK;
	}
	if (a->stats) {
		memset(&af, 0, sizeof(af));
		af.type = HSL_CTC_ACL_FIELD_ACTION_STATS;
		af.data0 = a->stats_id;
		if (hsl_sdk_ctc_acl_add_action_field(entry_id, &af))
			return HSL_ERR_SDK;
	}
	return HSL_OK;
}

int hsl_acl_rule_add(uint32_t table_id, uint16_t seq,
		     const struct hsl_acl_match *match,
		     const struct hsl_acl_action *action,
		     uint32_t *entry_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);
	struct hsl_acl_rule *r = NULL;
	struct hsl_ctc_acl_entry e;

	if (!t || !match || !action || !seq)
		return HSL_ERR_INVAL;
	if (t->rule_count >= HSL_ACL_MAX_RULES)
		return HSL_ERR_NOMEM;

	for (size_t i = 0; i < HSL_ACL_MAX_RULES; i++) {
		if (t->rules[i].used && t->rules[i].seq == seq)
			return HSL_ERR_EXIST;
		if (!t->rules[i].used && !r)
			r = &t->rules[i];
	}
	if (!r)
		return HSL_ERR_NOMEM;

	memset(r, 0, sizeof(*r));
	r->used = true;
	r->seq = seq;
	r->entry_id = acl_entry_id_alloc();
	if (!r->entry_id) {
		memset(r, 0, sizeof(*r));
		return HSL_ERR_NOMEM;
	}
	r->hw_priority = 0x7fffffffU - seq;
	r->match = *match;
	r->action = *action;

	memset(&e, 0, sizeof(e));
	e.group_id = t->group_id;
	e.entry_id = r->entry_id;
	e.key_type = t->key_type;
	e.mode = 1;

	if (hsl_sdk_ctc_acl_add_entry(&e) != 0)
		goto err;
	if (acl_add_key_fields(r->entry_id, match, t->key_type) != HSL_OK)
		goto err;
	if (acl_add_action_fields(r->entry_id, action) != HSL_OK)
		goto err;
	if (hsl_sdk_ctc_acl_set_entry_priority(r->entry_id, r->hw_priority) != 0)
		goto err;
	if (hsl_sdk_ctc_acl_install_entry(r->entry_id) != 0)
		goto err;

	r->installed = true;
	t->rule_count++;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL rule add: table=%u group=%u entry=0x%08x seq=%u hw_prio=0x%08x discard=%d policer=%d redirect=%d stats=%d",
		t->table_id, t->group_id, r->entry_id, r->seq, r->hw_priority,
		action->discard, action->policer, action->redirect,
		action->stats);
	if (entry_id)
		*entry_id = r->entry_id;
	return HSL_OK;

err:
	HSL_LOG(HSL_DBG_ERROR, "ACL rule add failed table=%u seq=%u",
		t->table_id, seq);
	(void)hsl_sdk_ctc_acl_uninstall_entry(r->entry_id);
	(void)hsl_sdk_ctc_acl_remove_entry(r->entry_id);
	acl_entry_id_free(r->entry_id);
	memset(r, 0, sizeof(*r));
	return HSL_ERR_SDK;
}

int hsl_acl_rule_sync(uint32_t table_id, const struct hsl_acl_rule *rules,
		      uint16_t count)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);

	if (!t)
		return HSL_ERR_NOENT;
	for (size_t i = 0; i < HSL_ACL_MAX_RULES; i++)
		if (t->rules[i].used)
			(void)hsl_acl_rule_del(table_id, t->rules[i].entry_id);
	for (uint16_t i = 0; i < count; i++) {
		uint32_t entry_id;

		if (!rules[i].used)
			continue;
		if (hsl_acl_rule_add(table_id, rules[i].seq, &rules[i].match,
				     &rules[i].action, &entry_id) != HSL_OK)
			return HSL_ERR_SDK;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL rule sync: table=%u rules=%u", table_id, count);
	return HSL_OK;
}

int hsl_acl_rule_del(uint32_t table_id, uint32_t entry_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);

	if (!t)
		return HSL_ERR_NOENT;
	for (size_t i = 0; i < HSL_ACL_MAX_RULES; i++) {
		struct hsl_acl_rule *r = &t->rules[i];

		if (!r->used || r->entry_id != entry_id)
			continue;
		(void)hsl_sdk_ctc_acl_uninstall_entry(entry_id);
		(void)hsl_sdk_ctc_acl_remove_entry(entry_id);
		HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
			"ACL rule del: table=%u group=%u entry=0x%08x seq=%u",
			t->table_id, t->group_id, entry_id, r->seq);
		acl_entry_id_free(entry_id);
		memset(r, 0, sizeof(*r));
		if (t->rule_count)
			t->rule_count--;
		return HSL_OK;
	}
	return HSL_ERR_NOENT;
}

int hsl_acl_bind(const char *ifname, uint32_t gport, uint8_t direction,
		 uint32_t table_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);
	struct hsl_acl_binding *b;
	struct hsl_ctc_acl_property p;

	if (!ifname || !t)
		return HSL_ERR_INVAL;

	b = hsl_acl_binding_lookup(ifname, direction);
	if (b && b->table_id == table_id) {
		HSL_LOG(HSL_DBG_API | HSL_DBG_ACL,
			"ACL bind: if=%s dir=%u table=%u already bound",
			ifname, direction, table_id);
		return HSL_OK;
	}
	if (b && b->table_id != table_id)
		(void)hsl_acl_unbind(ifname, direction);
	if (!b)
		for (size_t i = 0; i < HSL_ACL_MAX_BINDINGS; i++)
			if (!acl_bindings[i].used) {
				b = &acl_bindings[i];
				break;
			}
	if (!b)
		return HSL_ERR_NOMEM;

	memset(b, 0, sizeof(*b));
	b->used = true;
	snprintf(b->ifname, sizeof(b->ifname), "%s", ifname);
	b->gport = gport;
	b->direction = direction;
	b->table_id = table_id;
	b->class_id = t->class_id;
	b->priority = t->priority;
	b->tcam_type = t->tcam_type;

	memset(&p, 0, sizeof(p));
	p.gport = gport;
	p.acl_en = 1;
	p.direction = direction;
	p.priority = t->priority;
	p.tcam_type = t->tcam_type;
	p.class_id = t->class_id;
	p.key_type = t->key_type;

	if (hsl_sdk_ctc_port_set_acl_property(&p) != 0) {
		memset(b, 0, sizeof(*b));
		return HSL_ERR_SDK;
	}
	b->bound = true;
	t->refcnt++;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL bind: if=%s gport=%u dir=%u table=%u group=%u class=%u refcnt=%u",
		ifname, gport, direction, table_id, t->group_id, t->class_id,
		t->refcnt);
	return HSL_OK;
}

int hsl_acl_unbind(const char *ifname, uint8_t direction)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_binding *b = hsl_acl_binding_lookup(ifname, direction);
	struct hsl_acl_table *t;
	struct hsl_ctc_acl_property p;

	if (!b)
		return HSL_ERR_NOENT;
	t = hsl_acl_table_lookup(b->table_id);
	memset(&p, 0, sizeof(p));
	p.gport = b->gport;
	p.acl_en = 0;
	p.direction = direction;
	p.class_id = b->class_id;
	p.key_type = t ? t->key_type : HSL_ACL_KEY_IPV4;
	(void)hsl_sdk_ctc_port_set_acl_property(&p);
	if (t && t->refcnt)
		t->refcnt--;
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL unbind: if=%s dir=%u table=%u refcnt=%u", ifname, direction,
		b->table_id, t ? t->refcnt : 0);
	memset(b, 0, sizeof(*b));
	return HSL_OK;
}

int hsl_acl_table_destroy(uint32_t table_id)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	struct hsl_acl_table *t = hsl_acl_table_lookup(table_id);

	if (!t)
		return HSL_ERR_NOENT;
	if (t->refcnt)
		return HSL_ERR_BUSY;
	for (size_t i = 0; i < HSL_ACL_MAX_RULES; i++)
		if (t->rules[i].used)
			(void)hsl_acl_rule_del(table_id, t->rules[i].entry_id);
	(void)hsl_sdk_ctc_acl_uninstall_group(t->group_id);
	(void)hsl_sdk_ctc_acl_remove_all_entry(t->group_id);
	(void)hsl_sdk_ctc_acl_destroy_group(t->group_id);
	HSL_LOG(HSL_DBG_API | HSL_DBG_ACL | HSL_DBG_STATE,
		"ACL table destroy: name=%s table=%u group=%u", t->name,
		t->table_id, t->group_id);
	memset(t, 0, sizeof(*t));
	return HSL_OK;
}

void hsl_acl_dump(void)
{
	HSL_ENTER(HSL_DBG_ACL, "");
	for (size_t i = 0; i < HSL_ACL_MAX_TABLES; i++) {
		struct hsl_acl_table *t = &acl_tables[i];

		if (!t->used)
			continue;
		HSL_LOG(HSL_DBG_STATE,
			"ACL table %u name=%s group=%u class=%u dir=%u key=%s tcam=%s refcnt=%u state=%d rules=%u",
			t->table_id, t->name, t->group_id, t->class_id,
			t->direction, hsl_acl_key_type_str(t->key_type),
			hsl_acl_tcam_type_str(t->tcam_type), t->refcnt,
			t->state, t->rule_count);
		for (size_t r = 0; r < HSL_ACL_MAX_RULES; r++)
			if (t->rules[r].used)
				HSL_LOG(HSL_DBG_STATE,
					"  rule entry=0x%08x seq=%u hw_prio=0x%08x installed=%d",
					t->rules[r].entry_id, t->rules[r].seq,
					t->rules[r].hw_priority,
					t->rules[r].installed);
	}
	for (size_t i = 0; i < HSL_ACL_MAX_BINDINGS; i++)
		if (acl_bindings[i].used)
			HSL_LOG(HSL_DBG_STATE,
				"ACL binding if=%s gport=%u dir=%u table=%u class=%u bound=%d",
				acl_bindings[i].ifname, acl_bindings[i].gport,
				acl_bindings[i].direction,
				acl_bindings[i].table_id,
				acl_bindings[i].class_id,
				acl_bindings[i].bound);
}
