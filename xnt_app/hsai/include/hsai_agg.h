#ifndef HSAI_AGG_H
#define HSAI_AGG_H

#include "hsai.h"

#define HSAI_AGG_TREE (p_agg_master->agg_tree)

#define HSAI_AGG_MODULE_LOG_DEBUG(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_AGG, fmt, ##args)

#define HSAI_AGG_MODULE_LOG_INFO(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_AGG, fmt, ##args)

#define HSAI_AGG_MODULE_LOG_WARN(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_AGG, fmt, ##args)

#define HSAI_AGG_MODULE_LOG_ERROR(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_AGG, fmt, ##args)

#define HSAI_AGG_PTR_CHECK(ptr)                                                                                        \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_AGG_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                         \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_AGG_ERROR_RETURN(op)                                                                                      \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_AGG_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_AGG_ERROR_CONTINUE(op)                                                                                    \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_AGG_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            continue;                                                                                                  \
        }                                                                                                              \
    }

#define HSAI_AGG_TID_TO_GPORT(tid) HSAI_TRANS_TID_TO_AGGPORT(tid)

enum hsai_agg_load_balance_e
{
    HSAI_AGG_LOAD_BALANCE_DST_MAC = 0,
    HSAI_AGG_LOAD_BALANCE_SRC_MAC,
    //    HSAI_AGG_LOAD_BALANCE_IPV4_SRC_DST_IP,
    //    HSAI_AGG_LOAD_BALANCE_IPV6_SRC_DST_IP,
    HSAI_AGG_LOAD_BALANCE_SRC_DST_MAC,
    HSAI_AGG_LOAD_BALANCE_SRC_IP,
    HSAI_AGG_LOAD_BALANCE_DST_IP,
    HSAI_AGG_LOAD_BALANCE_SRC_DST_IP,
    HSAI_AGG_LOAD_BALANCE_IPv6_FLOW_LABEL,
    HSAI_AGG_LOAD_BALANCE_L3PROTOCOL,
    HSAI_AGG_LOAD_BALANCE_l4_SRC_PORT,
    HSAI_AGG_LOAD_BALANCE_l4_DST_PORT,
    HSAI_AGG_LOAD_BALANCE_TYPE_MAX
};
typedef enum hsai_agg_load_balance_e hsai_agg_load_balance_t;

struct hsai_linkagg_group_s
{
    uint8 tid;
    uint32 gport; /** linkagg group gport. */
};
typedef struct hsai_linkagg_group_s hsai_linkagg_group_t;

struct hsai_agg_info_s
{
    ctc_linklist_t *mem_port_list;
    hsai_linkagg_group_t agg_group;
    hsai_agg_load_balance_t load_balance_mode;
};
typedef struct hsai_agg_info_s hsai_agg_info_t;

struct hsai_agg_master_s
{
    struct ctc_avl_tree *agg_tree;
};
typedef struct hsai_agg_master_s hsai_agg_master_t;

int hsai_agg_module_init(hsai_master_t *hsai_master);

int hsai_agg_group_create(uint8 tid, uint8 *port_index);

/*
 * Extended create: return both the HSAI port_index and the LAG group gport
 * (logic_port).  The gport is the value carried in the IF tree and is the
 * forwarding-plane handle used by the HSL module.
 */
int hsai_agg_group_create_ex(uint8 tid, uint8 *port_index, uint32 *gport);

/* Read back the LAG group gport (logic_port). */
int hsai_agg_group_gport_get(uint8 tid, uint32 *gport);

int hsai_agg_group_destroy(uint8 tid);

int hsai_agg_group_member_port_add(uint8 tid, uint32 gport);

int hsai_agg_group_member_port_del(uint8 tid, uint32 gport);

int hsai_agg_group_mtu_set(uint8 tid, uint32 mtu);

int hsai_agg_group_load_balance_set(uint8 tid, hsai_agg_load_balance_t load_balance);

int hsai_agg_group_load_balance_get(uint8 tid, hsai_agg_load_balance_t *load_balance);

int hsai_agg_group_global_load_balance_set(hsai_agg_load_balance_t load_balance);

int hsai_agg_group_global_load_balance_get(hsai_agg_load_balance_t *load_balance);

hsai_agg_info_t *hsai_agg_info_search(uint8 tid);

int hsai_agg_group_l3_switch_enable(uint8 tid, uint16 vrf_id);

int hsai_agg_group_l3_switch_disable(uint8 tid);

int hsai_agg_group_set_link_type_access(uint8 tid, uint16 default_vlan);

int hsai_agg_group_set_link_type_trunk(uint8 tid, uint16 default_vlan);

int hsai_agg_group_bridge_disable(uint8 tid);

#endif
