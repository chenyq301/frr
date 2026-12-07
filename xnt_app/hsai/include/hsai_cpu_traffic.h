#ifndef HSAI_CPU_TRAFFIC_H
#define HSAI_CPU_TRAFFIC_H

#include "hsai.h"
#include "hsai_if.h"

#define HSAI_CPU_TRAFFIC_MAC_L2HDR_PROTO_COUNT 16

#define HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE p_cpu_traffic_master->l2hdr_proto_tree
#define HSAI_CPU_TRAFFIC_L2HDR_PROTO_INDEX_TREE p_cpu_traffic_master->l2hdr_proto_index_tree

#define HSAI_CPU_TRAFFIC_L2HDR_PROTO_INVALID_INDEX -1

#define HSAI_CPU_TRAFFIC_MODULE_LOG_DEBUG(fmt, args...)                                                                \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_CPU_TRAFFIC, fmt, ##args)

#define HSAI_CPU_TRAFFIC_MODULE_LOG_INFO(fmt, args...)                                                                 \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_CPU_TRAFFIC, fmt, ##args)

#define HSAI_CPU_TRAFFIC_MODULE_LOG_WARN(fmt, args...)                                                                 \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_CPU_TRAFFIC, fmt, ##args)

#define HSAI_CPU_TRAFFIC_MODULE_LOG_ERROR(fmt, args...)                                                                \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_CPU_TRAFFIC, fmt, ##args)

#define HSAI_CPU_TRAFFIC_PTR_CHECK(ptr)                                                                                \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_CPU_TRAFFIC_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                 \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_CPU_TRAFFIC_ERROR_RETURN(op)                                                                              \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_CPU_TRAFFIC_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);              \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_CPU_TRAFFIC_ERROR_DO_NOTHING(op)                                                                          \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_CPU_TRAFFIC_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);              \
        }                                                                                                              \
    }

#define HSAI_CPU_TRAFFIC_MAP_XNT_REASON_TO_CTC(reason)                                                                 \
    ((reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX1    ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX1                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX2  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX2                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX3  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX3                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX4  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX4                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX5  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX5                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX6  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX6                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX7  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX7                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX8  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX8                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX9  ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX9                \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX10 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX10               \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX11 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX11               \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX12 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX12               \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX13 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX13               \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX14 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX14               \
     : (reason) == XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX15 ? CTC_L2PDU_ACTION_INDEX_XNT_INDEX15               \
                                                                    : CTC_L2PDU_ACTION_INDEX_XNT_DEFAULT)

#define HSAI_CPU_TRAFFIC_MAP_CTC_REASON_TO_XNT(reason)                                                                 \
    ((reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX1    ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX1                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX2  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX2                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX3  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX3                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX4  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX4                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX5  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX5                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX6  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX6                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX7  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX7                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX8  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX8                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX9  ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX9                \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX10 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX10               \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX11 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX11               \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX12 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX12               \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX13 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX13               \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX14 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX14               \
     : (reason) == CTC_L2PDU_ACTION_INDEX_XNT_INDEX15 ? XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX15               \
                                                      : XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX_DEFAULT)

#define HSAI_CPU_TRAFFIC_MAC_ACTION_TO_CTC(action)                                                                     \
    ((action) == HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU ? CTC_PDU_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU                    \
     : (action) == HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU   ? CTC_PDU_L2PDU_ACTION_TYPE_COPY_TO_CPU                        \
     : (action) == HSAI_L2PDU_ACTION_TYPE_FWD           ? CTC_PDU_L2PDU_ACTION_TYPE_FWD                                \
                                                        : CTC_PDU_L2PDU_ACTION_TYPE_DISCARD)

#define HSAI_CPU_TRAFFIC_MAC_ACTION_TO_XNT(action)                                                                     \
    ((action) == CTC_PDU_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU ? HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU                    \
     : (action) == CTC_PDU_L2PDU_ACTION_TYPE_COPY_TO_CPU   ? HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU                        \
     : (action) == CTC_PDU_L2PDU_ACTION_TYPE_FWD           ? HSAI_L2PDU_ACTION_TYPE_FWD                                \
                                                           : HSAI_L2PDU_ACTION_TYPE_DISCARD)

enum hsai_cpu_traffic_port_l2pdu_action_e
{
    HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU,
    HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU,
    HSAI_L2PDU_ACTION_TYPE_FWD,
    HSAI_L2PDU_ACTION_TYPE_DISCARD,
    HSAI_L2PDU_ACTION_TYPE_MAX
};
typedef enum hsai_cpu_traffic_port_l2pdu_action_e hsai_cpu_traffic_port_l2pdu_action_t;

struct hsai_cpu_traffic_l2hdr_proto_entry_s
{
    uint8 port_index;
    uint32 l2hdr_proto;  /* pkt l2hdr proto (eth-type) */
    uint32 index;        /* alloc from HSAI_L2HDR_INDEX_OPF */
    uint32 action_index; /* refer to CTC_L2PDU_ACTION_INDEX_XNT_* */

    hsai_cpu_traffic_port_l2pdu_action_t action;
};
typedef struct hsai_cpu_traffic_l2hdr_proto_entry_s hsai_cpu_traffic_l2hdr_proto_entry_t;

struct hsai_cpu_traffic_l2hdr_proto_index_s
{
    uint32 l2hdr_proto;
    uint32 index;
    uint32 ref_cnt;
};
typedef struct hsai_cpu_traffic_l2hdr_proto_index_s hsai_cpu_traffic_l2hdr_proto_index_t;

struct hsai_cpu_traffic_master_s
{
    struct ctc_avl_tree *l2hdr_proto_tree;
    struct ctc_avl_tree *l2hdr_proto_index_tree;
};
typedef struct hsai_cpu_traffic_master_s hsai_cpu_traffic_master_t;

int hsai_cpu_traffic_module_init(hsai_master_t *hsai_master);

int hsai_cpu_traffic_port_action_add(uint8 port_index, uint32 l2hdr_proto, hsai_cpu_traffic_port_l2pdu_action_t action);
int hsai_cpu_traffic_port_action_del(uint8 port_index, uint32 l2hdr_proto);
int hsai_cpu_traffic_l2hdr_proto_cpu_reason_add(uint32 l2hdr_proto, ctc_l2pdu_action_index_t action_index);
int hsai_cpu_traffic_l2hdr_proto_cpu_reason_del(uint32 l2hdr_proto);

hsai_cpu_traffic_l2hdr_proto_entry_t *hsai_cpu_traffic_l2hdr_proto_search(uint8 port_index, uint32 l2hdr_proto);

#endif
