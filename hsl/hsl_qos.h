// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL QoS reference module.
 *
 * One scheduler group per network port; each group has 8 egress queues.
 * The HSL keeps profile objects (policer/shape/domain/sched/drop) and port
 * bindings, then calls the CTC SDK boundary in hsl_sdk_ctc.c.
 */

#ifndef HSL_QOS_H
#define HSL_QOS_H

#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_QOS_MAX_POLICERS 32
#define HSL_QOS_MAX_SHAPES 32
#define HSL_QOS_MAX_DOMAINS 8
#define HSL_QOS_MAX_SCHEDS 32
#define HSL_QOS_MAX_DROPS 32
#define HSL_QOS_MAX_PORTS 64
#define HSL_QOS_QUEUES 8

struct hsl_qos_policer {
	bool used;
	char name[HSL_ACL_QOS_NAME_LEN];
	uint32_t policer_id;
	uint8_t type;      /* PORT/FLOW */
	uint8_t direction;
	uint8_t mode;
	uint32_t cir;
	uint32_t cbs;
	uint32_t pir;
	uint32_t pbs;
	uint8_t drop_color;
	uint32_t refcnt;
};

struct hsl_qos_shape {
	bool used;
	char name[HSL_ACL_QOS_NAME_LEN];
	uint8_t type;
	uint32_t gport;
	uint16_t queue_id;
	uint8_t enable;
	uint32_t pir;
	uint32_t pbs;
};

struct hsl_qos_domain_map {
	uint8_t cos;
	uint8_t tc;
	uint8_t color;
};

struct hsl_qos_domain {
	bool used;
	uint8_t domain_id;
	uint8_t count;
	struct hsl_qos_domain_map map[8];
};

struct hsl_qos_sched {
	bool used;
	char name[HSL_ACL_QOS_NAME_LEN];
	uint8_t mode; /* SP/DWRR */
	uint16_t weight;
	uint32_t pir;
};

struct hsl_qos_drop {
	bool used;
	char name[HSL_ACL_QOS_NAME_LEN];
	uint8_t mode;
	uint32_t min_th[3];
	uint32_t max_th[3];
	uint16_t drop_prob[3];
};

struct hsl_qos_port {
	bool used;
	char ifname[HSL_IFNAME_LEN];
	uint32_t gport;
	uint8_t trust;
	uint8_t set_cos;
	uint8_t domain;
	uint32_t shape_pir;
	uint32_t policer_in;
	uint32_t policer_out;
	bool sched_group_created;
	uint32_t queue_sched[HSL_QOS_QUEUES];
	uint32_t queue_drop[HSL_QOS_QUEUES];
	bool queue_red[HSL_QOS_QUEUES];
	/* Incremental queue-map cache: skip HSAI when the mapping is unchanged. */
	bool queue_map_set[HSL_QOS_QUEUES];
	uint8_t queue_map_pri[HSL_QOS_QUEUES];
	uint8_t queue_map_color[HSL_QOS_QUEUES];
	uint8_t queue_map_drop[HSL_QOS_QUEUES];
	char queue_sched_name[HSL_QOS_QUEUES][HSL_ACL_QOS_NAME_LEN];
	char queue_drop_name[HSL_QOS_QUEUES][HSL_ACL_QOS_NAME_LEN];
};

void hsl_qos_init(void);
void hsl_qos_fini(void);

int hsl_qos_policer_create(const char *name, uint8_t type, uint8_t direction,
			   uint8_t mode, uint32_t cir, uint32_t cbs,
			   uint32_t pir, uint32_t pbs,
			   uint32_t *policer_id);
int hsl_qos_policer_delete(uint32_t policer_id);

int hsl_qos_shape_set(const char *name, uint8_t type, uint32_t gport,
		      uint16_t queue_id, uint32_t pir, uint32_t pbs);
int hsl_qos_shape_del(uint8_t type, uint32_t gport, uint16_t queue_id);

int hsl_qos_domain_set(uint8_t domain_id, const struct hsl_qos_domain_map *map,
		       uint8_t count);
int hsl_qos_domain_del(uint8_t domain_id);
int hsl_qos_domain_bind(uint32_t gport, uint8_t direction, uint8_t domain_id);

int hsl_qos_sched_set(const char *name, uint8_t mode, uint16_t weight,
		      uint32_t pir);
int hsl_qos_sched_del(const char *name);

int hsl_qos_drop_set(const char *name, uint8_t mode,
		     const uint32_t min_th[3], const uint32_t max_th[3],
		     const uint16_t prob[3]);
int hsl_qos_drop_del(const char *name);

int hsl_qos_port_set_trust(const char *ifname, uint32_t gport, uint8_t trust);
int hsl_qos_port_set_cos(const char *ifname, uint32_t gport, uint8_t cos);
int hsl_qos_port_set_policer(const char *ifname, uint32_t gport,
			     uint8_t direction, uint32_t policer_id);
int hsl_qos_port_set_shape(const char *ifname, uint32_t gport, uint32_t pir);
int hsl_qos_port_set_domain(const char *ifname, uint32_t gport,
			    uint8_t direction, uint8_t domain_id);
int hsl_qos_port_set_queue_sched(const char *ifname, uint32_t gport,
				 uint8_t queue_id, const char *sched_name);
int hsl_qos_port_set_queue_drop(const char *ifname, uint32_t gport,
				uint8_t queue_id, const char *drop_name);
int hsl_qos_port_set_queue_red(const char *ifname, uint32_t gport,
			       uint8_t queue_id, bool enable);
int hsl_qos_port_set_queue_map(const char *ifname, uint32_t gport,
			       uint8_t priority, uint8_t queue_id,
			       uint8_t color, uint8_t drop_prec);
int hsl_qos_port_stats(const char *ifname, uint32_t gport, uint8_t queue_id,
		       struct hsl_ctc_qos_stats *st);
int hsl_qos_policer_stats(uint32_t policer_id, struct hsl_ctc_qos_stats *st);

struct hsl_qos_policer *hsl_qos_policer_lookup(const char *name);
struct hsl_qos_policer *hsl_qos_policer_lookup_id(uint32_t id);
struct hsl_qos_sched *hsl_qos_sched_lookup(const char *name);
struct hsl_qos_drop *hsl_qos_drop_lookup(const char *name);
struct hsl_qos_port *hsl_qos_port_lookup(const char *ifname);
void hsl_qos_dump(void);

#endif /* HSL_QOS_H */
