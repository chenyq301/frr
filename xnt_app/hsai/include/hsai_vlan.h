#ifndef HSAI_VLAN_H
#define HSAI_VLAN_H

#include "hsai.h"

#define HSAI_VLAN_TREE p_vlan_master->vlan_tree

#define HSAI_MAX_VLAN_MEMBER 255

#define HSAI_VLAN_MODULE_LOG_DEBUG(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_VLAN_MODULE_LOG_INFO(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_VLAN_MODULE_LOG_WARN(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_VLAN_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_VLAN_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_VLAN_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_VLAN_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_VLAN_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_VLAN_ERROR_DO_NOTHING(op)                                                                                 \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_VLAN_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }

enum hsai_vlan_mode_e
{
    HSAI_VLAN_MODE_ACCESS,
    HSAI_VLAN_MODE_TRUNK
};
typedef enum hsai_vlan_mode_e hsai_vlan_mode_t;

enum hsai_vlan_flag_e
{
    HSAI_VLAN_FLAG_L3_ENABLE = (1U << 0),
    HSAI_VLAN_FLAG_STATS_ENABLE = (1U << 1),
};
typedef enum hsai_vlan_flag_e hsai_vlan_flag_t;

struct hsai_vlan_info_s
{
    uint16 vlan;

    uint16 fid;
    uint32 l2mc_grp_id;

    uint32 flags;

    uint16 l3if;

    uint32 gport; /* SVI gport returned by the SDK L3IF create path. */

    uint16 vrf;

    mac_addr_t route_mac;

    struct ctc_linklist *mem_port;

    uint32 igs_stats_id;
    uint32 egs_stats_id;
};
typedef struct hsai_vlan_info_s hsai_vlan_info_t;

struct hsai_vlan_master_s
{
    struct ctc_avl_tree *vlan_tree;
};
typedef struct hsai_vlan_master_s hsai_vlan_master_t;

int hsai_vlan_module_init(hsai_master_t *hsai_master);

bool hsai_if_check_vlan_l3_enable(uint16 vlan_id);

int hsai_vlan_add_port_config_set(uint16 vlan, uint32 gport);

int hsai_vlan_del_port_config_set(uint16 vlan, uint32 gport);

int hsai_vlan_l3_enable(uint16 vlan_id);

int hsai_vlan_l3_disabe(uint16 vlan_id);

/* Return the L3IF id and the SDK gport of an L3-enabled VLAN. */
int hsai_vlan_l3if_get(uint16 vlan_id, uint16 *l3if_id, uint32 *gport);

int hsai_vlan_set_vrf(uint16 vlan_id, uint16 vrf_id);

int hsai_vlan_set_route_mac(uint16 vlan_id, mac_addr_t route_mac);

hsai_vlan_info_t *hsai_vlan_info_search(uint16 vlan);

int hsai_vlan_dump_all(avl_traversal_fn fn, void *data);

#endif
