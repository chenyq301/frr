#ifndef HSAI_LIB_H
#define HSAI_LIB_H

#include "hsai.h"

#define HSAI_LIB_VRF_ILOOP_PORT_TREE p_lib_master->vrf_iloop_port_tree

struct hsai_lib_master_s
{
    struct ctc_avl_tree *vrf_iloop_port_tree;
};
typedef struct hsai_lib_master_s hsai_lib_master_t;

struct hsai_iloop_port_s
{
    uint16 vrf_id;

    uint32 iloop_port;
    uint16 iloop_port_l3if;
    uint32 iloop_port_iloop_nexthop;
    uint32 iloop_port_nh_eloop_port;

    uint32 iloop_port_ref_count;
};
typedef struct hsai_iloop_port_s hsai_iloop_port_t;


int hsai_lib_iloop_route_port_alloc(uint16 vrf_id, uint32 *iloop_port);
int hsai_lib_iloop_route_port_release(uint16 vrf_id, uint32 iloop_port);
hsai_iloop_port_t *hsai_lib_vrf_iloop_port_search(uint16 vrf_id);
hsai_iloop_port_t *hsai_lib_vrf_iloop_port_create(uint16 vrf_id);
int hsai_lib_vrf_iloop_port_destroy(uint16 vrf_id);
int hsai_lib_module_init(hsai_master_t *hsai_master);


#endif