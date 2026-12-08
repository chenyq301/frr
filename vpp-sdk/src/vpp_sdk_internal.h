#ifndef VPP_SDK_INTERNAL_H
#define VPP_SDK_INTERNAL_H

#include "vpp_sdk.h"

#include <net/if.h>
#include <time.h>

#include <vapi/vapi.h>

struct vpp_port {
	char name[IFNAMSIZ];	 /* name zebra uses, e.g. "to-h1" */
	char vpp_name[64];	 /* name in VPP, e.g. "host-to-h1" */
	uint32_t sw_if_index;

	uint32_t untagged_subif; /* sub_id=0 subinterface, 0 = none */
	uint16_t untagged_bd;	 /* current BD membership, 0 = none */

	uint32_t *tagged_subif;	 /* [VLAN_MAX+1], 0 = not created */
	uint16_t *tagged_bd;	 /* [VLAN_MAX+1], 0 = not in a BD */
};

struct vpp_sdk {
	vapi_ctx_t ctx;
	bool ready;
	char socket[128];
	char last_error[256];

	struct vpp_port ports[VPP_SDK_MAX_PORTS];
	int nports;
};

extern struct vpp_sdk vpp_sdk;

/* logging */
void vpp_sdk_log(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));
void vpp_sdk_set_error(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

/* port map */
int vpp_sdk_reload_ports(void);
struct vpp_port *vpp_sdk_find_port(const char *ifname);

/* vapi request helpers */
struct vpp_call_ctx {
	bool done;
	int retval;
	uint32_t sw_if_index;
};

int vpp_sdk_wait(struct vpp_call_ctx *call);

int vpp_sdk_bd_add_del(uint16_t vid, bool add);
int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index);
int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index);
int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable);
int vpp_sdk_if_set_up(uint32_t sw_if_index);
int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu);

#endif /* VPP_SDK_INTERNAL_H */
