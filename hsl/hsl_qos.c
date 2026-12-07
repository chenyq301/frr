// SPDX-License-Identifier: GPL-2.0-or-later
#include "hsl_qos.h"

static struct hsl_qos_policer policers[HSL_QOS_MAX_POLICERS];
static struct hsl_qos_shape shapes[HSL_QOS_MAX_SHAPES];
static struct hsl_qos_domain domains[HSL_QOS_MAX_DOMAINS];
static struct hsl_qos_sched scheds[HSL_QOS_MAX_SCHEDS];
static struct hsl_qos_drop drops[HSL_QOS_MAX_DROPS];
static struct hsl_qos_port ports[HSL_QOS_MAX_PORTS];
static uint32_t next_policer_id = 1;

static uint32_t qos_cbs_to_kb(uint32_t cbs)
{
	return (cbs + 1023) / 1024;
}

static uint32_t qos_bytes_to_cells(uint32_t bytes)
{
	return bytes / 288;
}

void hsl_qos_init(void)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	memset(policers, 0, sizeof(policers));
	memset(shapes, 0, sizeof(shapes));
	memset(domains, 0, sizeof(domains));
	memset(scheds, 0, sizeof(scheds));
	memset(drops, 0, sizeof(drops));
	memset(ports, 0, sizeof(ports));
	next_policer_id = 1;

	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS, "QoS init");
	(void)hsl_sdk_ctc_init();
	(void)hsl_sdk_ctc_qos_init();
	(void)hsl_sdk_ctc_qos_set_global_config(HSL_CTC_QOS_GLB_CFG_POLICER_EN, 1);
	(void)hsl_sdk_ctc_qos_set_global_config(HSL_CTC_QOS_GLB_CFG_PORT_SHAPE_EN, 1);
	(void)hsl_sdk_ctc_qos_set_global_config(HSL_CTC_QOS_GLB_CFG_QUE_SHAPE_EN, 1);
	(void)hsl_sdk_ctc_qos_set_global_config(HSL_CTC_QOS_GLB_CFG_QUE_STATS_EN, 1);
	(void)hsl_sdk_ctc_qos_set_global_config(HSL_CTC_QOS_GLB_CFG_SCH_WRR_EN, 1);
}

void hsl_qos_fini(void)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	for (size_t i = 0; i < HSL_QOS_MAX_PORTS; i++) {
		struct hsl_qos_port *p = &ports[i];

		if (p->used && p->sched_group_created)
			(void)hsl_sdk_ctc_qos_destroy_sched_group(p->gport);
	}
	memset(ports, 0, sizeof(ports));
	memset(policers, 0, sizeof(policers));
	memset(shapes, 0, sizeof(shapes));
	memset(domains, 0, sizeof(domains));
	memset(scheds, 0, sizeof(scheds));
	memset(drops, 0, sizeof(drops));
}

struct hsl_qos_policer *hsl_qos_policer_lookup(const char *name)
{
	if (!name)
		return NULL;
	for (size_t i = 0; i < HSL_QOS_MAX_POLICERS; i++)
		if (policers[i].used && !strcmp(policers[i].name, name))
			return &policers[i];
	return NULL;
}

struct hsl_qos_policer *hsl_qos_policer_lookup_id(uint32_t id)
{
	for (size_t i = 0; i < HSL_QOS_MAX_POLICERS; i++)
		if (policers[i].used && policers[i].policer_id == id)
			return &policers[i];
	return NULL;
}

struct hsl_qos_sched *hsl_qos_sched_lookup(const char *name)
{
	if (!name)
		return NULL;
	for (size_t i = 0; i < HSL_QOS_MAX_SCHEDS; i++)
		if (scheds[i].used && !strcmp(scheds[i].name, name))
			return &scheds[i];
	return NULL;
}

struct hsl_qos_drop *hsl_qos_drop_lookup(const char *name)
{
	if (!name)
		return NULL;
	for (size_t i = 0; i < HSL_QOS_MAX_DROPS; i++)
		if (drops[i].used && !strcmp(drops[i].name, name))
			return &drops[i];
	return NULL;
}

struct hsl_qos_port *hsl_qos_port_lookup(const char *ifname)
{
	if (!ifname)
		return NULL;
	for (size_t i = 0; i < HSL_QOS_MAX_PORTS; i++)
		if (ports[i].used && !strcmp(ports[i].ifname, ifname))
			return &ports[i];
	return NULL;
}

static struct hsl_qos_port *hsl_qos_port_get(const char *ifname, uint32_t gport)
{
	struct hsl_qos_port *p = hsl_qos_port_lookup(ifname);

	if (p)
		return p;
	for (size_t i = 0; i < HSL_QOS_MAX_PORTS; i++)
		if (!ports[i].used) {
			p = &ports[i];
			memset(p, 0, sizeof(*p));
			p->used = true;
			snprintf(p->ifname, sizeof(p->ifname), "%s", ifname);
			p->gport = gport;
			return p;
		}
	return NULL;
}

int hsl_qos_policer_create(const char *name, uint8_t type, uint8_t direction,
			   uint8_t mode, uint32_t cir, uint32_t cbs,
			   uint32_t pir, uint32_t pbs,
			   uint32_t *policer_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_policer *p = NULL;
	struct hsl_ctc_qos_policer sdk;

	if (!name || !name[0] || !policer_id)
		return HSL_ERR_INVAL;
	if (hsl_qos_policer_lookup(name))
		return HSL_ERR_EXIST;
	for (size_t i = 0; i < HSL_QOS_MAX_POLICERS; i++)
		if (!policers[i].used) {
			p = &policers[i];
			break;
		}
	if (!p)
		return HSL_ERR_NOMEM;

	memset(p, 0, sizeof(*p));
	p->used = true;
	snprintf(p->name, sizeof(p->name), "%s", name);
	p->policer_id = next_policer_id++;
	p->type = type;
	p->direction = direction;
	p->mode = mode;
	p->cir = cir;
	p->cbs = cbs;
	p->pir = pir;
	p->pbs = pbs;
	p->drop_color = HSL_CTC_QOS_COLOR_RED;

	memset(&sdk, 0, sizeof(sdk));
	sdk.policer_id = p->policer_id;
	sdk.type = p->type;
	sdk.direction = p->direction;
	sdk.enable = 1;
	sdk.mode = p->mode;
	sdk.cir = p->cir;
	sdk.cbs = qos_cbs_to_kb(p->cbs);
	sdk.pir = p->pir;
	sdk.pbs = p->pbs;
	sdk.drop_color = p->drop_color;
	if (hsl_sdk_ctc_qos_set_policer(&sdk) != 0) {
		memset(p, 0, sizeof(*p));
		return HSL_ERR_SDK;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS policer create: name=%s id=%u type=%u dir=%u mode=%u cir=%u cbs=%u->%uKB pir=%u pbs=%u",
		p->name, p->policer_id, p->type, p->direction, p->mode, p->cir,
		p->cbs, sdk.cbs, p->pir, p->pbs);
	*policer_id = p->policer_id;
	return HSL_OK;
}

int hsl_qos_policer_delete(uint32_t policer_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_policer *p = hsl_qos_policer_lookup_id(policer_id);

	if (!p)
		return HSL_ERR_NOENT;
	if (p->refcnt)
		return HSL_ERR_BUSY;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS policer delete: name=%s id=%u", p->name, p->policer_id);
	memset(p, 0, sizeof(*p));
	return HSL_OK;
}

int hsl_qos_shape_set(const char *name, uint8_t type, uint32_t gport,
		      uint16_t queue_id, uint32_t pir, uint32_t pbs)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_shape *s = NULL;
	struct hsl_ctc_qos_shape sdk;

	for (size_t i = 0; i < HSL_QOS_MAX_SHAPES; i++)
		if (!shapes[i].used) {
			s = &shapes[i];
			break;
		}
	if (!s)
		return HSL_ERR_NOMEM;
	memset(s, 0, sizeof(*s));
	s->used = true;
	snprintf(s->name, sizeof(s->name), "%s", name ? name : "-");
	s->type = type;
	s->gport = gport;
	s->queue_id = queue_id;
	s->enable = 1;
	s->pir = pir;
	s->pbs = pbs;

	memset(&sdk, 0, sizeof(sdk));
	sdk.type = type;
	sdk.gport = gport;
	sdk.queue_id = queue_id;
	sdk.enable = 1;
	sdk.pir = pir;
	sdk.pbs = pbs;
	if (hsl_sdk_ctc_qos_set_shape(&sdk) != 0) {
		memset(s, 0, sizeof(*s));
		return HSL_ERR_SDK;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS shape set: name=%s type=%u gport=%u queue=%u pir=%u pbs=%u",
		s->name, s->type, s->gport, s->queue_id, s->pir, s->pbs);
	return HSL_OK;
}

int hsl_qos_shape_del(uint8_t type, uint32_t gport, uint16_t queue_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	for (size_t i = 0; i < HSL_QOS_MAX_SHAPES; i++) {
		struct hsl_qos_shape *s = &shapes[i];

		if (!s->used)
			continue;
		if (s->type != type || s->gport != gport ||
		    s->queue_id != queue_id)
			continue;
		s->enable = 0;
		struct hsl_ctc_qos_shape sdk = {0};
		sdk.type = type;
		sdk.gport = gport;
		sdk.queue_id = queue_id;
		sdk.enable = 0;
		(void)hsl_sdk_ctc_qos_set_shape(&sdk);
		HSL_LOG(HSL_DBG_API | HSL_DBG_QOS, "QoS shape del: %s",
			s->name);
		memset(s, 0, sizeof(*s));
		return HSL_OK;
	}
	return HSL_ERR_NOENT;
}

int hsl_qos_domain_set(uint8_t domain_id, const struct hsl_qos_domain_map *map,
		       uint8_t count)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_domain *d;
	struct hsl_ctc_qos_domain_map sdk;
	bool force;

	if (domain_id >= HSL_QOS_MAX_DOMAINS || !map || count > 8)
		return HSL_ERR_INVAL;
	d = &domains[domain_id];
	/* Incremental HSAI programming: reprogram only entries whose cos/tc/
	 * color changed.  A different entry count forces a full refresh so a
	 * re-created domain does not keep stale mappings.
	 */
	force = !d->used || d->count != count;
	d->used = true;
	d->domain_id = domain_id;
	d->count = count;

	for (uint8_t i = 0; i < count; i++) {
		uint8_t cos = map[i].cos & 7;
		struct hsl_qos_domain_map m = map[i];

		m.cos = cos;
		if (!force && !memcmp(&d->map[cos], &m, sizeof(m)))
			continue;
		d->map[cos] = m;

		memset(&sdk, 0, sizeof(sdk));
		sdk.domain_id = domain_id;
		sdk.type = HSL_CTC_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR;
		sdk.cos = cos;
		sdk.dei = 0;
		sdk.priority = m.tc;
		sdk.color = m.color;
		if (hsl_sdk_ctc_qos_set_domain_map(&sdk) != 0)
			return HSL_ERR_SDK;
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS domain set: domain=%u maps=%u%s", domain_id, count,
		force ? " (full)" : " (incremental)");
	return HSL_OK;
}

int hsl_qos_domain_del(uint8_t domain_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	if (domain_id >= HSL_QOS_MAX_DOMAINS)
		return HSL_ERR_INVAL;
	memset(&domains[domain_id], 0, sizeof(domains[domain_id]));
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS, "QoS domain del: domain=%u",
		domain_id);
	return HSL_OK;
}

int hsl_qos_domain_bind(uint32_t gport, uint8_t direction, uint8_t domain_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	if (domain_id >= HSL_QOS_MAX_DOMAINS || !domains[domain_id].used)
		return HSL_ERR_NOENT;
	if (hsl_sdk_ctc_port_set_direction_property(
		    gport, HSL_CTC_PORT_DIR_PROP_QOS_DOMAIN, direction,
		    domain_id) != 0)
		return HSL_ERR_SDK;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS domain bind: gport=%u dir=%u domain=%u", gport, direction,
		domain_id);
	return HSL_OK;
}

int hsl_qos_sched_set(const char *name, uint8_t mode, uint16_t weight,
		      uint32_t pir)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_sched *s = NULL;

	if (!name || !name[0])
		return HSL_ERR_INVAL;
	if (hsl_qos_sched_lookup(name))
		return HSL_ERR_EXIST;
	for (size_t i = 0; i < HSL_QOS_MAX_SCHEDS; i++)
		if (!scheds[i].used) {
			s = &scheds[i];
			break;
		}
	if (!s)
		return HSL_ERR_NOMEM;
	memset(s, 0, sizeof(*s));
	s->used = true;
	snprintf(s->name, sizeof(s->name), "%s", name);
	s->mode = mode;
	s->weight = weight;
	s->pir = pir;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS sched profile: name=%s mode=%u weight=%u pir=%u", s->name,
		s->mode, s->weight, s->pir);
	return HSL_OK;
}

int hsl_qos_sched_del(const char *name)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_sched *s = hsl_qos_sched_lookup(name);

	if (!s)
		return HSL_ERR_NOENT;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS, "QoS sched del: %s", s->name);
	memset(s, 0, sizeof(*s));
	return HSL_OK;
}

int hsl_qos_drop_set(const char *name, uint8_t mode,
		     const uint32_t min_th[3], const uint32_t max_th[3],
		     const uint16_t prob[3])
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_drop *d = NULL;

	if (!name || !name[0])
		return HSL_ERR_INVAL;
	if (hsl_qos_drop_lookup(name))
		return HSL_ERR_EXIST;
	for (size_t i = 0; i < HSL_QOS_MAX_DROPS; i++)
		if (!drops[i].used) {
			d = &drops[i];
			break;
		}
	if (!d)
		return HSL_ERR_NOMEM;
	memset(d, 0, sizeof(*d));
	d->used = true;
	snprintf(d->name, sizeof(d->name), "%s", name);
	d->mode = mode;
	for (size_t i = 0; i < 3; i++) {
		d->min_th[i] = min_th[i];
		d->max_th[i] = max_th[i];
		d->drop_prob[i] = prob[i];
	}
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS drop profile: name=%s mode=%u green=%u/%u/%u yellow=%u/%u/%u red=%u/%u/%u",
		d->name, d->mode, d->min_th[0], d->max_th[0], d->drop_prob[0],
		d->min_th[1], d->max_th[1], d->drop_prob[1], d->min_th[2],
		d->max_th[2], d->drop_prob[2]);
	return HSL_OK;
}

int hsl_qos_drop_del(const char *name)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_drop *d = hsl_qos_drop_lookup(name);

	if (!d)
		return HSL_ERR_NOENT;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS, "QoS drop del: %s", d->name);
	memset(d, 0, sizeof(*d));
	return HSL_OK;
}

int hsl_qos_port_set_trust(const char *ifname, uint32_t gport, uint8_t trust)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);

	if (!p)
		return HSL_ERR_NOMEM;
	if (p->trust == trust)
		return HSL_OK;
	if (hsl_sdk_ctc_port_set_property(gport, HSL_CTC_PORT_PROP_QOS_POLICY,
					  trust) != 0)
		return HSL_ERR_SDK;
	p->trust = trust;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS port trust: if=%s gport=%u trust=%u", ifname, gport,
		trust);
	return HSL_OK;
}

int hsl_qos_port_set_cos(const char *ifname, uint32_t gport, uint8_t cos)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);

	if (!p)
		return HSL_ERR_NOMEM;
	if (p->set_cos == cos)
		return HSL_OK;
	if (hsl_sdk_ctc_port_set_property(gport,
					  HSL_CTC_PORT_PROP_REPLACE_STAG_COS,
					  1) != 0)
		return HSL_ERR_SDK;
	if (hsl_sdk_ctc_port_set_property(gport,
					  HSL_CTC_PORT_PROP_REPLACE_CTAG_COS,
					  1) != 0)
		return HSL_ERR_SDK;
	if (hsl_sdk_ctc_port_set_property(gport, HSL_CTC_PORT_PROP_DEFAULT_PCP,
					  cos) != 0)
		return HSL_ERR_SDK;
	p->set_cos = cos;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS port set-cos: if=%s gport=%u cos=%u", ifname, gport, cos);
	return HSL_OK;
}

int hsl_qos_port_set_policer(const char *ifname, uint32_t gport,
			     uint8_t direction, uint32_t policer_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);
	struct hsl_qos_policer *pol = hsl_qos_policer_lookup_id(policer_id);
	struct hsl_ctc_qos_policer sdk;

	if (!p || !pol)
		return HSL_ERR_NOENT;
	if ((direction == HSL_CTC_INGRESS && p->policer_in == policer_id) ||
	    (direction == HSL_CTC_EGRESS && p->policer_out == policer_id))
		return HSL_OK;
	memset(&sdk, 0, sizeof(sdk));
	sdk.type = HSL_CTC_QOS_POLICER_PORT;
	sdk.direction = direction;
	sdk.enable = 1;
	sdk.gport = gport;
	sdk.mode = pol->mode;
	sdk.cir = pol->cir;
	sdk.cbs = qos_cbs_to_kb(pol->cbs);
	sdk.pir = pol->pir;
	sdk.pbs = pol->pbs;
	sdk.drop_color = pol->drop_color;
	if (hsl_sdk_ctc_qos_set_policer(&sdk) != 0)
		return HSL_ERR_SDK;
	pol->refcnt++;
	if (direction == HSL_CTC_INGRESS)
		p->policer_in = policer_id;
	else
		p->policer_out = policer_id;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS port policer: if=%s gport=%u dir=%u profile=%s id=%u refcnt=%u",
		ifname, gport, direction, pol->name, pol->policer_id,
		pol->refcnt);
	return HSL_OK;
}

int hsl_qos_port_set_shape(const char *ifname, uint32_t gport, uint32_t pir)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);

	if (!p)
		return HSL_ERR_NOMEM;
	if (p->shape_pir == pir)
		return HSL_OK;
	if (hsl_qos_shape_set(ifname, HSL_CTC_QOS_SHAPE_PORT, gport, 0, pir,
			      0) != HSL_OK)
		return HSL_ERR_SDK;
	p->shape_pir = pir;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS port shape: if=%s gport=%u pir=%u", ifname, gport, pir);
	return HSL_OK;
}

int hsl_qos_port_set_domain(const char *ifname, uint32_t gport,
			    uint8_t direction, uint8_t domain_id)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);

	if (!p)
		return HSL_ERR_NOMEM;
	if (p->domain == domain_id)
		return HSL_OK;
	if (hsl_qos_domain_bind(gport, direction, domain_id) != HSL_OK)
		return HSL_ERR_SDK;
	p->domain = domain_id;
	return HSL_OK;
}

int hsl_qos_port_set_queue_sched(const char *ifname, uint32_t gport,
				 uint8_t queue_id, const char *sched_name)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);
	struct hsl_qos_sched *s = hsl_qos_sched_lookup(sched_name);
	struct hsl_ctc_qos_sched sdk;

	if (!p || !s || queue_id >= HSL_QOS_QUEUES)
		return HSL_ERR_INVAL;
	if (p->queue_sched[queue_id] &&
	    !strcmp(p->queue_sched_name[queue_id], sched_name))
		return HSL_OK;
	if (!p->sched_group_created) {
		if (hsl_sdk_ctc_qos_create_sched_group(gport) != 0)
			return HSL_ERR_SDK;
		p->sched_group_created = true;
	}
	memset(&sdk, 0, sizeof(sdk));
	sdk.type = HSL_CTC_QOS_SCHED_QUEUE;
	sdk.mode = s->mode;
	sdk.gport = gport;
	sdk.queue_id = queue_id;
	sdk.weight = s->weight;
	sdk.pir = s->pir;
	if (hsl_sdk_ctc_qos_set_sched(&sdk) != 0)
		return HSL_ERR_SDK;
	p->queue_sched[queue_id] = 1;
	snprintf(p->queue_sched_name[queue_id],
		 sizeof(p->queue_sched_name[queue_id]), "%s", sched_name);
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS queue sched: if=%s gport=%u queue=%u profile=%s mode=%u weight=%u",
		ifname, gport, queue_id, sched_name, s->mode, s->weight);
	return HSL_OK;
}

int hsl_qos_port_set_queue_drop(const char *ifname, uint32_t gport,
				uint8_t queue_id, const char *drop_name)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);
	struct hsl_qos_drop *d = hsl_qos_drop_lookup(drop_name);
	struct hsl_ctc_qos_drop sdk;

	if (!p || !d || queue_id >= HSL_QOS_QUEUES)
		return HSL_ERR_INVAL;
	if (p->queue_drop[queue_id] &&
	    !strcmp(p->queue_drop_name[queue_id], drop_name) &&
	    p->queue_red[queue_id])
		return HSL_OK;
	memset(&sdk, 0, sizeof(sdk));
	sdk.gport = gport;
	sdk.queue_id = queue_id;
	sdk.mode = p->queue_red[queue_id] ? HSL_CTC_QUEUE_DROP_WRED
					  : d->mode;
	/* HSAI references WRED by profile name; carry it to the boundary. */
	snprintf(sdk.name, sizeof(sdk.name), "%s", d->name);
	for (size_t i = 0; i < 3; i++) {
		sdk.min_th[i] = qos_bytes_to_cells(d->min_th[i]);
		sdk.max_th[i] = qos_bytes_to_cells(d->max_th[i]);
		sdk.drop_prob[i] = d->drop_prob[i];
	}
	if (hsl_sdk_ctc_qos_set_drop(&sdk) != 0)
		return HSL_ERR_SDK;
	p->queue_drop[queue_id] = 1;
	snprintf(p->queue_drop_name[queue_id],
		 sizeof(p->queue_drop_name[queue_id]), "%s", drop_name);
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS queue drop: if=%s gport=%u queue=%u profile=%s mode=%u",
		ifname, gport, queue_id, drop_name, sdk.mode);
	return HSL_OK;
}

int hsl_qos_port_set_queue_red(const char *ifname, uint32_t gport,
			       uint8_t queue_id, bool enable)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);

	if (!p || queue_id >= HSL_QOS_QUEUES)
		return HSL_ERR_INVAL;
	if (p->queue_red[queue_id] == enable)
		return HSL_OK;
	p->queue_red[queue_id] = enable;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS queue red: if=%s gport=%u queue=%u enable=%d", ifname,
		gport, queue_id, enable);
	return HSL_OK;
}

int hsl_qos_port_set_queue_map(const char *ifname, uint32_t gport,
			       uint8_t priority, uint8_t queue_id,
			       uint8_t color, uint8_t drop_prec)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	struct hsl_qos_port *p = hsl_qos_port_get(ifname, gport);
	struct hsl_ctc_qos_queue_map map;

	if (!p || queue_id >= HSL_QOS_QUEUES)
		return HSL_ERR_INVAL;
	/* Incremental HSAI programming: the zebra sync replays all 8 queues on
	 * every reconcile, so skip the queue whose priority/color/drop mapping
	 * did not change.
	 */
	if (p->queue_map_set[queue_id] &&
	    p->queue_map_pri[queue_id] == priority &&
	    p->queue_map_color[queue_id] == color &&
	    p->queue_map_drop[queue_id] == drop_prec)
		return HSL_OK;
	memset(&map, 0, sizeof(map));
	map.gport = gport;
	map.priority = priority;
	map.queue_select = queue_id;
	map.color = color;
	map.drop_precedence = drop_prec;
	if (hsl_sdk_ctc_qos_set_queue_map(&map) != 0)
		return HSL_ERR_SDK;
	p->queue_map_set[queue_id] = true;
	p->queue_map_pri[queue_id] = priority;
	p->queue_map_color[queue_id] = color;
	p->queue_map_drop[queue_id] = drop_prec;
	HSL_LOG(HSL_DBG_API | HSL_DBG_QOS | HSL_DBG_STATE,
		"QoS queue map: if=%s gport=%u prio=%u queue=%u color=%u drop_prec=%u",
		ifname, gport, priority, queue_id, color, drop_prec);
	return HSL_OK;
}

int hsl_qos_port_stats(const char *ifname, uint32_t gport, uint8_t queue_id,
		       struct hsl_ctc_qos_stats *st)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	if (!hsl_qos_port_lookup(ifname) || queue_id >= HSL_QOS_QUEUES)
		return HSL_ERR_NOENT;
	return hsl_sdk_ctc_qos_query_queue_stats(gport, queue_id, st);
}

int hsl_qos_policer_stats(uint32_t policer_id, struct hsl_ctc_qos_stats *st)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	if (!hsl_qos_policer_lookup_id(policer_id))
		return HSL_ERR_NOENT;
	return hsl_sdk_ctc_qos_query_policer_stats(policer_id, st);
}

void hsl_qos_dump(void)
{
	HSL_ENTER(HSL_DBG_QOS, "");
	for (size_t i = 0; i < HSL_QOS_MAX_POLICERS; i++)
		if (policers[i].used) {
			HSL_LOG(HSL_DBG_STATE,
				"QoS policer %s id=%u type=%u dir=%u mode=%u cir=%u cbs=%u pir=%u pbs=%u refcnt=%u",
				policers[i].name, policers[i].policer_id,
				policers[i].type, policers[i].direction,
				policers[i].mode, policers[i].cir,
				policers[i].cbs, policers[i].pir,
				policers[i].pbs, policers[i].refcnt);
			(void)hsl_sdk_ctc_qos_get_policer(policers[i].policer_id);
		}
	for (size_t i = 0; i < HSL_QOS_MAX_DOMAINS; i++)
		if (domains[i].used)
			(void)hsl_sdk_ctc_qos_get_domain_map(domains[i].domain_id);
	for (size_t i = 0; i < HSL_QOS_MAX_PORTS; i++) {
		struct hsl_qos_port *p = &ports[i];

		if (!p->used)
			continue;
		HSL_LOG(HSL_DBG_STATE,
			"QoS port %s gport=%u trust=%u cos=%u domain=%u shape=%u policer_in=%u policer_out=%u sched_group=%d",
			p->ifname, p->gport, p->trust, p->set_cos, p->domain,
			p->shape_pir, p->policer_in, p->policer_out,
			p->sched_group_created);
		(void)hsl_sdk_ctc_qos_get_shape(HSL_CTC_QOS_SHAPE_PORT, p->gport,
						0);
		(void)hsl_sdk_ctc_qos_get_queue_map(p->gport);
		for (uint8_t q = 0; q < HSL_QOS_QUEUES; q++)
			if (p->queue_sched[q] || p->queue_drop[q]) {
				HSL_LOG(HSL_DBG_STATE,
					"  queue %u sched=%s drop=%s red=%d",
					q, p->queue_sched_name[q],
					p->queue_drop_name[q], p->queue_red[q]);
				if (p->queue_sched[q])
					(void)hsl_sdk_ctc_qos_get_sched(p->gport, q);
				if (p->queue_drop[q])
					(void)hsl_sdk_ctc_qos_get_drop(p->gport, q);
			}
	}
}
