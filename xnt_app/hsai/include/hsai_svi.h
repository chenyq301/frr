#ifndef HSAI_SVI_H
#define HSAI_SVI_H

#include "sal.h"
#include "hsai.h"

/*
 * HSAI SVI object module.
 *
 * An SVI has two identities:
 *   - the Linux/FRR ifindex used by the control plane;
 *   - the SDK gport returned when the VLAN L3IF is created.
 *
 * This module owns the SVI lifecycle and the bidirectional
 * ifindex <-> gport mapping.  It is the SVI counterpart of the physical
 * port mapping kept in hsai_if.c.
 */

#define HSAI_SVI_MAX_ENTRIES 4096
/* FRR pseudo SVIs carry ifindex 0; keep a stable synthetic key. */
#define HSAI_SVI_SYNTHETIC_IFINDEX_BASE 0x80000000u

enum hsai_svi_flag_e
{
    HSAI_SVI_FLAG_L3_ENABLE = (1U << 0),
    HSAI_SVI_FLAG_BOUND     = (1U << 1),
};
typedef enum hsai_svi_flag_e hsai_svi_flag_t;

struct hsai_svi_info_s
{
    uint16 vlan;
    uint16 l3if;
    uint32 ifindex;
    uint32 gport;
    uint32 flags;
};
typedef struct hsai_svi_info_s hsai_svi_info_t;

struct hsai_svi_master_s
{
    uint32 create_count;
    uint32 delete_count;
    uint32 error_count;
};
typedef struct hsai_svi_master_s hsai_svi_master_t;

int hsai_svi_module_init(hsai_master_t *hsai_master);

/* Create the SVI for a VLAN and return the SDK gport + L3IF id. */
int hsai_svi_create(uint16 vlan_id, uint32 ifindex, uint16 *l3if_id, uint32 *gport);

/* Delete the SVI and release the ifindex <-> gport mapping. */
int hsai_svi_delete(uint16 vlan_id);

/* Lookups.  All return HSAI_E_NONE on success and fill the output. */
int hsai_svi_get(uint16 vlan_id, hsai_svi_info_t *info);
int hsai_svi_get_by_ifindex(uint32 ifindex, hsai_svi_info_t *info);
int hsai_svi_get_by_gport(uint32 gport, hsai_svi_info_t *info);

/* Exact mapping helpers used by arpd/HSL. */
int hsai_svi_ifindex_to_gport(uint32 ifindex, uint32 *gport);
int hsai_svi_gport_to_ifindex(uint32 gport, uint32 *ifindex);

int hsai_svi_dump(void (*cb)(const hsai_svi_info_t *info, void *userdata),
                  void *userdata);
int hsai_svi_debug_dump(void);

#endif /* HSAI_SVI_H */
