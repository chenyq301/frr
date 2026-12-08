/*
 * vpp_sdk.c - connection, port map and VPP binary-API helpers.
 *
 * Uses libvapiclient (vapi_*) and the generated typed bindings.  The message
 * ID definition macros must live in exactly one translation unit, which is
 * this file.
 */
#include "vpp_sdk_internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <vapi/interface.api.vapi.h>
#include <vapi/l2.api.vapi.h>
#include <vapi/vpe.api.vapi.h>

DEFINE_VAPI_MSG_IDS_VPE_API_JSON;
DEFINE_VAPI_MSG_IDS_INTERFACE_API_JSON;
DEFINE_VAPI_MSG_IDS_L2_API_JSON;

struct vpp_sdk vpp_sdk;

static int vpp_sdk_init_state; /* 0 = not tried, 1 = ok, -1 = failed */
static time_t vpp_sdk_last_try;

void vpp_sdk_log(const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "[vpp-sdk] ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	fflush(stderr);
}

void vpp_sdk_set_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(vpp_sdk.last_error, sizeof(vpp_sdk.last_error), fmt, ap);
	va_end(ap);
	vpp_sdk_log("%s", vpp_sdk.last_error);
}

const char *vpp_sdk_last_error(void)
{
	return vpp_sdk.last_error[0] ? vpp_sdk.last_error : "no error";
}

bool vpp_sdk_is_ready(void)
{
	return vpp_sdk.ready && vpp_sdk.ctx;
}

/* ------------------------------------------------------------------ */
/* vapi helpers                                                       */
/* ------------------------------------------------------------------ */

int vpp_sdk_wait(struct vpp_call_ctx *call)
{
	while (!call->done) {
		vapi_error_e rv = vapi_wait(vpp_sdk.ctx);

		if (rv != VAPI_OK) {
			vpp_sdk_set_error("vapi_wait failed: %d", (int)rv);
			return VPP_SDK_ERR;
		}
	}
	return call->retval;
}

static vapi_error_e bd_add_del_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_bridge_domain_add_del_v2_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e create_subif_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_create_subif_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	if (rv == VAPI_OK) {
		call->retval = reply->retval;
		call->sw_if_index = reply->sw_if_index;
	} else {
		call->retval = VPP_SDK_ERR;
	}
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e l2_bridge_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_l2_bridge_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e set_flags_cb(struct vapi_ctx_s *ctx, void *arg,
				 vapi_error_e rv, bool is_last,
				 vapi_payload_sw_interface_set_flags_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

static vapi_error_e set_mtu_cb(struct vapi_ctx_s *ctx, void *arg,
			       vapi_error_e rv, bool is_last,
			       vapi_payload_sw_interface_set_mtu_reply *reply)
{
	struct vpp_call_ctx *call = arg;

	(void)ctx;
	(void)is_last;
	call->retval = (rv == VAPI_OK) ? reply->retval : VPP_SDK_ERR;
	call->done = true;
	return VAPI_OK;
}

int vpp_sdk_bd_add_del(uint16_t vid, bool add)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_bridge_domain_add_del_v2 *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_bridge_domain_add_del_v2(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc bridge_domain_add_del_v2 failed");
		return VPP_SDK_ERR;
	}

	msg->payload.bd_id = vid;
	msg->payload.flood = true;
	msg->payload.uu_flood = true;
	msg->payload.forward = true;
	msg->payload.learn = true;
	msg->payload.arp_term = false;
	msg->payload.arp_ufwd = false;
	msg->payload.mac_age = 0;
	snprintf((char *)msg->payload.bd_tag, sizeof(msg->payload.bd_tag),
		 "hsai:bd:%u", vid);
	msg->payload.is_add = add;

	rv = vapi_bridge_domain_add_del_v2(vpp_sdk.ctx, msg, bd_add_del_cb,
					   &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send bridge_domain_add_del_v2 failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

int vpp_sdk_create_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint32_t flags, uint16_t outer_vlan_id,
			 uint32_t *subif_sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_create_subif *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_create_subif(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc create_subif failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = parent_sw_if_index;
	msg->payload.sub_id = sub_id;
	msg->payload.sub_if_flags = (vapi_enum_sub_if_flags)flags;
	msg->payload.outer_vlan_id = outer_vlan_id;
	msg->payload.inner_vlan_id = 0;

	rv = vapi_create_subif(vpp_sdk.ctx, msg, create_subif_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send create_subif failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	rv = vpp_sdk_wait(&call);
	if (rv == 0 && subif_sw_if_index)
		*subif_sw_if_index = call.sw_if_index;
	return rv;
}

struct subif_lookup_ctx {
	struct vpp_call_ctx call;
	uint32_t parent;
	uint32_t sub_id;
	uint16_t outer_vlan_id;
	uint32_t found;
};

static vapi_error_e subif_lookup_cb(struct vapi_ctx_s *ctx, void *arg,
				    vapi_error_e rv, bool is_last,
				    vapi_payload_sw_interface_details *reply)
{
	struct subif_lookup_ctx *lookup = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		lookup->call.retval = VPP_SDK_ERR;
		lookup->call.done = true;
		return VAPI_OK;
	}

	if (reply && reply->sup_sw_if_index == lookup->parent &&
	    reply->sub_id == lookup->sub_id &&
	    reply->sub_outer_vlan_id == lookup->outer_vlan_id)
		lookup->found = reply->sw_if_index;

	if (is_last)
		lookup->call.done = true;
	return VAPI_OK;
}

int vpp_sdk_lookup_subif(uint32_t parent_sw_if_index, uint32_t sub_id,
			 uint16_t outer_vlan_id, uint32_t *subif_sw_if_index)
{
	struct subif_lookup_ctx lookup = {
		.parent = parent_sw_if_index,
		.sub_id = sub_id,
		.outer_vlan_id = outer_vlan_id,
	};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, subif_lookup_cb,
				    &lookup);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_dump failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	if (!lookup.call.done)
		(void)vpp_sdk_wait(&lookup.call);

	if (lookup.found) {
		if (subif_sw_if_index)
			*subif_sw_if_index = lookup.found;
		return 0;
	}
	return -ENOENT;
}

int vpp_sdk_set_l2_bridge(uint32_t sw_if_index, uint16_t bd_id, bool enable)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_l2_bridge *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_l2_bridge(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_l2_bridge failed");
		return VPP_SDK_ERR;
	}

	msg->payload.rx_sw_if_index = sw_if_index;
	msg->payload.bd_id = bd_id;
	msg->payload.port_type = L2_API_PORT_TYPE_NORMAL;
	msg->payload.shg = 0;
	msg->payload.enable = enable;

	rv = vapi_sw_interface_set_l2_bridge(vpp_sdk.ctx, msg, l2_bridge_cb,
					     &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_l2_bridge failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

int vpp_sdk_if_set_up(uint32_t sw_if_index)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_flags *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_flags(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_flags failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.flags = IF_STATUS_API_FLAG_ADMIN_UP;

	rv = vapi_sw_interface_set_flags(vpp_sdk.ctx, msg, set_flags_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_flags failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

int vpp_sdk_if_set_mtu(uint32_t sw_if_index, uint32_t mtu)
{
	struct vpp_call_ctx call = {0};
	vapi_msg_sw_interface_set_mtu *msg;
	vapi_error_e rv;

	if (!vpp_sdk_is_ready())
		return VPP_SDK_ERR;

	msg = vapi_alloc_sw_interface_set_mtu(vpp_sdk.ctx);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_set_mtu failed");
		return VPP_SDK_ERR;
	}

	msg->payload.sw_if_index = sw_if_index;
	msg->payload.mtu[0] = mtu;
	msg->payload.mtu[1] = mtu;
	msg->payload.mtu[2] = mtu;
	msg->payload.mtu[3] = mtu;

	rv = vapi_sw_interface_set_mtu(vpp_sdk.ctx, msg, set_mtu_cb, &call);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_set_mtu failed: %d",
				  (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&call);
}

/* ------------------------------------------------------------------ */
/* port map                                                           */
/* ------------------------------------------------------------------ */

static void port_free(struct vpp_port *p)
{
	free(p->tagged_subif);
	free(p->tagged_bd);
	memset(p, 0, sizeof(*p));
}

static struct vpp_port *port_add(const char *vpp_name, uint32_t sw_if_index)
{
	struct vpp_port *p;
	const char *name = vpp_name;

	if (vpp_sdk.nports >= VPP_SDK_MAX_PORTS)
		return NULL;
	if (!strcmp(vpp_name, "local0"))
		return NULL;

	/* af_packet host interfaces are exposed by VPP as "host-<linux>". */
	if (!strncmp(vpp_name, "host-", 5))
		name = vpp_name + 5;

	for (int i = 0; i < vpp_sdk.nports; i++) {
		p = &vpp_sdk.ports[i];
		if (!strcmp(p->vpp_name, vpp_name) ||
		    !strcmp(p->name, name)) {
			p->sw_if_index = sw_if_index;
			return p;
		}
	}

	p = &vpp_sdk.ports[vpp_sdk.nports++];
	memset(p, 0, sizeof(*p));
	snprintf(p->vpp_name, sizeof(p->vpp_name), "%.63s", vpp_name);
	snprintf(p->name, sizeof(p->name), "%.15s", name);
	p->sw_if_index = sw_if_index;
	p->tagged_subif = calloc(VPP_SDK_VLAN_MAX + 1,
				 sizeof(*p->tagged_subif));
	p->tagged_bd = calloc(VPP_SDK_VLAN_MAX + 1, sizeof(*p->tagged_bd));
	if (!p->tagged_subif || !p->tagged_bd) {
		port_free(p);
		vpp_sdk.nports--;
		return NULL;
	}
	return p;
}

struct dump_ctx {
	struct vpp_call_ctx call;
	int count;
};

static vapi_error_e sw_if_dump_cb(struct vapi_ctx_s *ctx, void *arg,
				  vapi_error_e rv, bool is_last,
				  vapi_payload_sw_interface_details *reply)
{
	struct dump_ctx *dump = arg;

	(void)ctx;
	if (rv != VAPI_OK) {
		dump->call.retval = VPP_SDK_ERR;
		dump->call.done = true;
		return VAPI_OK;
	}

	/* Only top-level interfaces: sup_sw_if_index == sw_if_index.
	 * Subinterfaces point at their parent. */
	if (reply && reply->sw_if_index &&
	    reply->sup_sw_if_index == reply->sw_if_index) {
		char name[65];

		memcpy(name, reply->interface_name, 64);
		name[64] = '\0';
		if (port_add(name, reply->sw_if_index))
			dump->count++;
	}

	if (is_last)
		dump->call.done = true;
	return VAPI_OK;
}

int vpp_sdk_reload_ports(void)
{
	struct dump_ctx dump = {0};
	vapi_msg_sw_interface_dump *msg;
	vapi_error_e rv;

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;

	msg = vapi_alloc_sw_interface_dump(vpp_sdk.ctx, 0);
	if (!msg) {
		vpp_sdk_set_error("alloc sw_interface_dump failed");
		return VPP_SDK_ERR;
	}
	msg->payload.name_filter_valid = false;
	msg->payload.name_filter.length = 0;

	rv = vapi_sw_interface_dump(vpp_sdk.ctx, msg, sw_if_dump_cb, &dump);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("send sw_interface_dump failed: %d", (int)rv);
		return VPP_SDK_ERR;
	}
	return vpp_sdk_wait(&dump.call);
}

struct vpp_port *vpp_sdk_find_port(const char *ifname)
{
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];

		if (!strcmp(p->name, ifname) || !strcmp(p->vpp_name, ifname))
			return p;
	}
	return NULL;
}

/* ------------------------------------------------------------------ */
/* lifecycle                                                          */
/* ------------------------------------------------------------------ */

int vpp_sdk_init(const char *api_socket)
{
	static const char *const candidates[] = {
		"/run/vpp/api.sock",
		"/run/vpp/vpp-api.sock",
		"/var/run/vpp/api.sock",
		"/var/run/vpp/vpp-api.sock",
	};
	const char *path = NULL;
	const char *env;
	vapi_error_e rv;

	if (vpp_sdk.ready)
		return 0;

	if (getenv("VPP_SDK_DISABLE"))
		return VPP_SDK_ERR;

	env = getenv("VPP_SDK_API_SOCKET");
	if (api_socket)
		path = api_socket;
	else if (env)
		path = env;
	else {
		for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]);
		     i++) {
			if (access(candidates[i], F_OK) == 0) {
				path = candidates[i];
				break;
			}
		}
		/* No VPP in this environment (non-VPP regression runs). */
		if (!path)
			return VPP_SDK_ERR;
	}

	memset(&vpp_sdk, 0, sizeof(vpp_sdk));
	snprintf(vpp_sdk.socket, sizeof(vpp_sdk.socket), "%s", path);

	if (vapi_ctx_alloc(&vpp_sdk.ctx) != VAPI_OK) {
		vpp_sdk_set_error("vapi_ctx_alloc failed");
		return VPP_SDK_ERR;
	}

	rv = vapi_connect(vpp_sdk.ctx, "zebra-vpp-sdk", path, 64, 64,
			  VAPI_MODE_BLOCKING, true);
	if (rv != VAPI_OK) {
		vpp_sdk_set_error("connect %s failed: %d", path, (int)rv);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	if (!vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_bridge_domain_add_del_v2) ||
	    !vapi_is_msg_available(vpp_sdk.ctx, vapi_msg_id_create_subif) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_set_l2_bridge) ||
	    !vapi_is_msg_available(vpp_sdk.ctx,
				   vapi_msg_id_sw_interface_dump)) {
		vpp_sdk_set_error("VPP API messages missing (version mismatch?)");
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	if (vpp_sdk_reload_ports() != 0) {
		vapi_disconnect(vpp_sdk.ctx);
		vapi_ctx_free(vpp_sdk.ctx);
		vpp_sdk.ctx = NULL;
		return VPP_SDK_ERR;
	}

	vpp_sdk.ready = true;
	vpp_sdk_log("connected to VPP at %s, %d top-level interface(s)",
		    path, vpp_sdk.nports);
	return 0;
}

int vpp_sdk_init_once(void)
{
	time_t now;

	if (vpp_sdk.ready)
		return 0;

	now = time(NULL);
	if (vpp_sdk_init_state < 0 && now - vpp_sdk_last_try < 5)
		return VPP_SDK_ERR;

	vpp_sdk_last_try = now;
	if (vpp_sdk_init(NULL) == 0) {
		vpp_sdk_init_state = 1;
		return 0;
	}
	vpp_sdk_init_state = -1;
	return VPP_SDK_ERR;
}

void vpp_sdk_fini(void)
{
	if (!vpp_sdk.ctx)
		return;

	if (vpp_sdk.ready)
		vapi_disconnect(vpp_sdk.ctx);
	vapi_ctx_free(vpp_sdk.ctx);
	vpp_sdk.ctx = NULL;
	vpp_sdk.ready = false;

	for (int i = 0; i < vpp_sdk.nports; i++)
		port_free(&vpp_sdk.ports[i]);
	vpp_sdk.nports = 0;
}

/* ------------------------------------------------------------------ */
/* debug                                                              */
/* ------------------------------------------------------------------ */

void vpp_sdk_dump(void)
{
	vpp_sdk_log("ports: %d", vpp_sdk.nports);
	for (int i = 0; i < vpp_sdk.nports; i++) {
		struct vpp_port *p = &vpp_sdk.ports[i];
		int ntagged = 0;

		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				ntagged++;

		vpp_sdk_log("  %s -> %s sw_if_index=%u untagged_subif=%u "
			    "untagged_bd=%u tagged_members=%d",
			    p->name, p->vpp_name, p->sw_if_index,
			    p->untagged_subif, p->untagged_bd, ntagged);
		for (uint16_t v = VPP_SDK_VLAN_MIN; v <= VPP_SDK_VLAN_MAX; v++)
			if (p->tagged_bd[v])
				vpp_sdk_log("    tagged vid=%u subif=%u bd=%u",
					    v, p->tagged_subif[v],
					    p->tagged_bd[v]);
	}
}
