/*
 * vpp_sdk.h - minimal VPP south-bound SDK for the zebra switch/VLAN path.
 *
 * This library is linked into the FRR zebra process (like libhsl) and talks
 * to the VPP binary API handler through libvapiclient (/run/vpp/api.sock).
 *
 * Only the VLAN/bridge-domain subset is implemented for the first milestone.
 */
#ifndef VPP_SDK_H
#define VPP_SDK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define VPP_SDK_DEFAULT_API_SOCKET "/run/vpp/api.sock"
#define VPP_SDK_VLAN_MIN 1
#define VPP_SDK_VLAN_MAX 4094
#define VPP_SDK_MAX_PORTS 128
#define VPP_SDK_ALLOW_MAP_BYTES ((VPP_SDK_VLAN_MAX + 8) / 8)

/* Return codes: 0 on success, negative errno/VPP retval on failure. */
#define VPP_SDK_OK 0
#define VPP_SDK_ERR (-1)

/*
 * Initialise the SDK and connect to the VPP binary API handler.
 *
 * api_socket may be NULL to use $VPP_SDK_API_SOCKET or
 * VPP_SDK_DEFAULT_API_SOCKET.  Set VPP_SDK_DISABLE=1 to force the legacy
 * (Linux bridge) path even when a VPP socket exists.
 *
 * Returns 0 on success, VPP_SDK_ERR on failure.
 */
int vpp_sdk_init(const char *api_socket);

/* Lazy init: retries at most every 5 seconds if VPP is not ready yet. */
int vpp_sdk_init_once(void);

bool vpp_sdk_is_ready(void);
void vpp_sdk_fini(void);

/* VLAN / bridge-domain lifecycle (bd_id == vid in this milestone). */
int vpp_sdk_vlan_create(uint16_t vid);
int vpp_sdk_vlan_delete(uint16_t vid);

/*
 * Apply the complete switchport state for one interface.
 *
 * ifname     : Linux netdev name used by zebra (e.g. "to-h1")
 * enabled    : switchport enabled
 * trunk      : false = access, true = trunk
 * access_vlan: access VLAN (used when trunk == false)
 * native_vlan: trunk native/PVID VLAN, 0 = none
 * allow_map  : 512-byte bitmap of trunk-allowed VLANs (may be NULL)
 *
 * The call is idempotent: it compares with the SDK shadow state and only
 * sends the necessary VPP messages.
 */
int vpp_sdk_port_apply(const char *ifname, bool enabled, bool trunk,
		       uint16_t access_vlan, uint16_t native_vlan,
		       const uint8_t *allow_map);

/* Remove all VLAN membership created for this port. */
int vpp_sdk_port_clear(const char *ifname);

/* True if the port is present in the VPP interface map. */
bool vpp_sdk_port_exists(const char *ifname);

/* Dump the shadow state (for `show`/debug logging). */
void vpp_sdk_dump(void);

/* Last formatted error string. */
const char *vpp_sdk_last_error(void);

#ifdef __cplusplus
}
#endif

#endif /* VPP_SDK_H */
