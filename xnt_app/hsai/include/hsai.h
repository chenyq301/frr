#ifndef HSAI_H
#define HSAI_H
#include "common/include/ctc_avl_tree.h"
#include "common/include/ctc_opf.h"
#include "ctc_api.h"
#include "include/hsai_debug.h"

#define HSAI_VERSION "2.0.21"

typedef struct hsai_master_s hsai_master_t;

extern const uint8 hsai_lchip_id;
extern hsai_master_t *p_hsai_master;

#define HSAI_MAX_STR_LEN 20

#define HSAI_IP_PROTO_IPV4 0X04
#define HSAI_IP_PROTO_IPV6 0X29
#define HSAI_IP_PROTO_UDP 0X11
#define HSAI_IP_PROTO_ETHERNET 143

#define HSAI_STATS_ID_START 10
#define HSAI_STATS_MAX_COUNT 1024

#define HSAI_L3IF_ID_START 10
#define HSAI_L3IF_ID_MAX_COUNT 1024

#define HSAI_ARP_ID_START 10
#define HSAI_ARP_ID_MAX_COUNT 10240

#define HSAI_NEXTHOP_ID_START 10
#define HSAI_NEXTHOP_ID_MAX_COUNT 10240

#define HSAI_ACL_ID_START 0x10000
#define HSAI_ACL_MAX_COUNT 1024

#define HSAI_SCL_ID_START 1
#define HSAI_SCL_MAX_COUNT 1024

#define HSAI_LOGIC_PORT_START 1
#define HSAI_LOGIC_PORT_MAX_COUNT 1024

#define HSAI_CID_START 1
#define HSAI_CID_MAX_COUNT 1024

#define HSAI_METADATA_START 1
#define HSAI_METADATA_MAX_COUNT 1024

#define HSAI_L2HDR_INDEX_START 0
#define HSAI_L2HDR_INDEX_MAX_COUNT 16

#define HSAI_MEP_ID_START 1
#define HSAI_MEP_ID_MAX   1000

#define HSAI_L3IF_ID_OPF (&(p_hsai_master->l3if_id_pool))
#define HSAI_STATS_ID_OPF (&(p_hsai_master->stats_id_pool))
#define HSAI_ACL_ID_OPF (&(p_hsai_master->acl_id_pool))
#define HSAI_SCL_ID_OPF (&(p_hsai_master->scl_id_pool))
#define HSAI_ARP_ID_OPF (&(p_hsai_master->arp_id_pool))
#define HSAI_NEXTHOP_ID_OPF (&(p_hsai_master->nexthop_id_pool))
#define HSAI_LOGIC_PORT_OPF (&(p_hsai_master->logic_port_pool))
#define HSAI_CID_OPF (&(p_hsai_master->cid_pool))
#define HSAI_METADATA_OPF (&(p_hsai_master->metadata_pool))
#define HSAI_L2HDR_INDEX_OPF (&(p_hsai_master->l2hdr_index_pool))
#define HSAI_MEP_ID_OPF (&(p_hsai_master->mep_id_pool))


#define HSAI_SR_POLICY_USE_DEFAULT_VRF                                                                                 \
    HSAI_FLAG_ISSET(p_hsai_master->glb_cfg_flag, HSAI_GLB_CFG_FLAG_SR_POLICY_USE_DEFAULT_VRF)

#define HSAI_INVALID_L3IF_ID 0
#define HSAI_VRF_DEFAULT 0

#define HSAI_SET_FLAG(VAL, FLAG) (VAL) |= (FLAG)
#define HSAI_UNSET_FLAG(VAL, FLAG) (VAL) &= ~(FLAG)
#define HSAI_FLAG_ISSET(VAL, FLAG) (((VAL) & (FLAG)) == (FLAG))

#define HSAI_LINKAGG_CHIPID 0x1F
#define HSAI_TRANS_TID_TO_AGGPORT(tid) ((tid) | (HSAI_LINKAGG_CHIPID << 8))
#define HSAI_IS_LINKAGG_PORT(gport) ((((gport) >> 8) & HSAI_LINKAGG_CHIPID) == HSAI_LINKAGG_CHIPID)
#define HSAI_TRANS_AGGPORT_TO_TID(gport) ((gport) & 0xFF)

#define HSAI_MODULE_LOG_DEBUG(fmt, args...) HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE, fmt, ##args)

#define HSAI_MODULE_LOG_WARN(fmt, args...) HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE, fmt, ##args)

#define HSAI_MODULE_LOG_ERROR(fmt, args...) HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE, fmt, ##args)

#define HSAI_MODULE_LOG_RAW(fmt, args...) HSAI_DEBUG_WRITE_FILE_RAW_PRINT(HSAI_DEBUG_MODULE, fmt, ##args)

#define HSAI_PTR_CHECK(ptr)                                                                                            \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                             \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_ERROR_RETURN(op)                                                                                          \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                          \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_ERROR_DO_NOTHING(op)                                                                                          \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                          \
        }                                                                                                              \
    }

#define HSAI_IPV4_MASK(ip, len)                                                                                        \
    {                                                                                                                  \
        uint32 mask = (len) ? ~((1 << (CTC_IPV4_ADDR_LEN_IN_BIT - (len))) - 1) : 0;                                    \
        (ip) &= mask;                                                                                                  \
    }

#define HSAI_IPV6_MASK(ip, len)                                                                                        \
    {                                                                                                                  \
        uint8 feedlen = (len);                                                                                         \
        uint8 sublen = feedlen % 32;                                                                                   \
        int8 index = feedlen / 32;                                                                                     \
        if (sublen)                                                                                                    \
        {                                                                                                              \
            uint32 mask = ~((1 << (32 - sublen)) - 1);                                                                 \
            (ip)[index] &= mask;                                                                                       \
        }                                                                                                              \
        index++;                                                                                                       \
        for (; index < 4; index++)                                                                                     \
        {                                                                                                              \
            (ip)[index] = 0;                                                                                           \
        }                                                                                                              \
    }

#define BOOL_TO_STR(v) v ? "TRUE" : "FALSE"

#define HSAI_MIN_VLAN_ID 1
#define HSAI_MAX_VLAN_ID 4095
#define HSAI_MIN_VRF_ID 0
#define HSAI_MAX_VRF_ID 255
#define HSAI_MIN_IPV4_MASK_LEN 0
#define HSAI_MAX_IPV4_MASK_LEN 32
#define HSAI_MIN_IPV6_MASK_LEN 0
#define HSAI_MAX_IPV6_MASK_LEN 128
#define HSAI_MIN_TWAMP_LIGHT_SESSION_ID 1
#define HSAI_MAX_TWAMP_LIGHT_SESSION_ID 4


#define HSAI_VALUE_RANGE_CHECK(var, min_value, max_value)                                                              \
    {                                                                                                                  \
        if ((var) < (min_value) || (var) > (max_value))                                                                \
        {                                                                                                              \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

enum hsai_err_e
{
    HSAI_E_NONE = 0,
    HSAI_E_INVALID_PTR = -32000,
    HSAI_E_INVALID_PORT,
    HSAI_E_INVALID_PARAM,
    HSAI_E_BADID,
    HSAI_E_INVALID_CHIP_ID,
    HSAI_E_INVALID_CONFIG,
    HSAI_E_EXIST,
    HSAI_E_NOT_EXIST,
    HSAI_E_NOT_READY,
    HSAI_E_IN_USE,
    HSAI_E_NOT_SUPPORT,
    HSAI_E_NO_RESOURCE,
    HSAI_E_PROFILE_NO_RESOURCE,
    HSAI_E_NO_MEMORY,
    HSAI_E_HASH_CONFLICT,
    HSAI_E_NOT_INIT,
    HSAI_E_INIT_FAIL,
    HSAI_E_DMA,
    HSAI_E_HW_TIME_OUT,
    HSAI_E_HW_BUSY,
    HSAI_E_HW_INVALID_INDEX,
    HSAI_E_HW_NOT_LOCK,
    HSAI_E_HW_FAIL,
    HSAI_E_VERSION_MISMATCH,
    HSAI_E_PARAM_CONFLICT,
    HSAI_E_TOO_MANY_FRAGMENT,
    HSAI_E_WB_BUSY,
    HSAI_E_PARTIAL_PARAM,
};
typedef enum hsai_err_e hsai_err_t;

enum hsai_module_id_e
{
    HSAI_MODULE_COMM = 0,
    HSAI_MODULE_INTERFACE,
    HSAI_MODULE_VLAN,
    HSAI_MODULE_LINKAGG,
    HSAI_MODULE_STATS,
    HSAI_MODULE_DEBUG,
    HSAI_MODULE_QOS,
    HSAI_MODULE_IPUC,
    HSAI_MODULE_BFD,
    HSAI_MODULE_SRV6,
    HSAI_MODULE_NOTIFY,
    HSAI_MODULE_PKT,
    HSAI_MODULE_CPU_TRAFFIC,
    HSAI_MODULE_ACL,
    HSAI_MODULE_TWAMP,
    HSAI_MODULE_FDB,
    HSAI_MODULE_SVI,
    HSAI_MODULE_MAX
};
typedef enum hsai_module_id_e hsai_module_id_t;

enum hsai_glb_cfg_flag_e
{
    HSAI_GLB_CFG_FLAG_SR_POLICY_USE_DEFAULT_VRF = 0x00001,
};
typedef enum hsai_glb_cfg_flag_e hsai_glb_cfg_flag_t;

enum hsai_ip_ver_e
{
    HSAI_IP_VER_4, /**< IP version 4 */
    HSAI_IP_VER_6, /**< IP version 6 */
    HSAI_MAX_IP_VER
};
typedef enum hsai_ip_ver_e hsai_ip_ver_t;

enum hsai_direction_e
{
    HSAI_INGRESS,       /**< Ingress direction */
    HSAI_EGRESS,        /**< Egress direction */
    HSAI_BOTH_DIRECTION /**< Both Ingress and Egress direction */
};
typedef enum hsai_direction_e hsai_direction_t;

struct hsai_master_info_s
{
    hsai_module_id_t module;
    void *data;
};
typedef struct hsai_master_info_s hsai_module_info_t;

struct hsai_master_s
{
    hsai_module_info_t *module_info[HSAI_MODULE_MAX];

    struct ctc_opf_s l3if_id_pool;

    struct ctc_opf_s arp_id_pool;
    struct ctc_opf_s nexthop_id_pool;

    struct ctc_opf_s scl_id_pool;
    struct ctc_opf_s acl_id_pool;

    struct ctc_opf_s stats_id_pool;

    struct ctc_opf_s logic_port_pool;
    struct ctc_opf_s cid_pool;
    struct ctc_opf_s metadata_pool;

    struct ctc_opf_s l2hdr_index_pool;

    struct ctc_opf_s mep_id_pool;

    uint32 glb_cfg_flag;

    sal_task_t *cli_task;
};

uint16 GICREN_CalcCRC16(unsigned char *data, unsigned char len);

void *hsai_get_moudle_master(hsai_module_id_t module);

int hsai_l3if_global_route_mac_set(mac_addr_t route_mac);

int hsai_l3if_global_route_mac_get(mac_addr_t route_mac);

int hsai_start_cli_server();

#endif
