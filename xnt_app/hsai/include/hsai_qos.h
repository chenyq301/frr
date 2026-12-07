#ifndef HSAI_QOS_H
#define HSAI_QOS_H

#include "hsai.h"

#define HSAI_QOS_DOMAIN_TREE (p_qos_master->domain_tree)
#define HSAI_QOS_PORT_TREE (p_qos_master->port_tree)
#define HSAI_QOS_WRED_PROFILE_TREE (p_qos_master->wred_profile_tree)
#define HSAI_QOS_QUEUE_PROFILE_TREE (p_qos_master->queue_profile_tree)
#define HSAI_QOS_PORT_QUEUE_TREE (p_qos_master->port_queue_tree)

#define HSAI_QOS_PROFILE_NAME_MAX_SIZE 32
#define HSAI_QOS_QUEUE_NUM 8
#define HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR 7
#define HSAI_QOS_QUEUE_SHAPE_RATE_MAX 4294967292
#define HSAI_QOS_QUEUE_SHAPE_BUCKET_MAX 267386

#define HSAI_QOS_CPU_TRAFFIC_DEFAULT_SHAPE_BURST  256
#define HSAI_QOS_CPU_TRAFFIC_DEFAULT_TOTAL_RATE 2048

#define HSAI_QOS_CPU_TRAFFIC_CPU_REASON_FWD_CPU_RATE_MAX     64
#define HSAI_QOS_CPU_TRAFFIC_CPU_REASON_L3_COPY_CPU_RATE_MAX 64


#define HSAI_QOS_MODULE_LOG_DEBUG(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_QOS, fmt, ##args)

#define HSAI_QOS_MODULE_LOG_INFO(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_QOS, fmt, ##args)

#define HSAI_QOS_MODULE_LOG_WARN(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_QOS, fmt, ##args)

#define HSAI_QOS_MODULE_LOG_ERROR(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_QOS, fmt, ##args)

#define HSAI_QOS_PTR_CHECK(ptr)                                                                                        \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_QOS_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                         \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_QOS_ERROR_RETURN(op)                                                                                      \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_QOS_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

enum hsai_qos_color_e
{
    HSAI_QOS_COLOR_RED = 1,    /** Red color: the lowest drop precedence */
    HSAI_QOS_COLOR_YELLOW, /** Yellow color: the mild drop precedence */
    HSAI_QOS_COLOR_GREEN,  /** Green color: the highest drop precedence */
};
typedef enum hsai_qos_color_e hsai_qos_color_t;

enum hsai_qos_domain_map_type_e
{
    HSAI_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR,  /** Mapping ingress cos +  dei to priority + color */
    HSAI_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR, /** Mapping ingress dscp + ecn to priority + color */
    HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS,  /** Mapping egress  priority + color to cos + cfi*/
    HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP, /** Mapping egress  priority + color to dscp*/
};
typedef enum hsai_qos_domain_map_type_e hsai_qos_domain_map_type_t;

#if 0
struct hsai_qos_domain_map_s
{
    uint8 domain_id;

    uint8 type; /** refer to hsai_qos_domain_map_type_t */

    uint8 priority; /** Qos priority: <0-15> */
    uint8 color;    /** Qos color, pls refer to hsai_qos_color_t*/

    union {
        uint8 cos;  /**< Vlan id cos <0-7>*/
        uint8 dscp; /**< Ip dscp <0-63>*/
    } hdr_pri;
};
typedef struct hsai_qos_domain_map_s hsai_qos_domain_map_t;
#endif
enum hsai_qos_trust_type_e
{
    HSAI_QOS_TRUST_NONE = 0,     /** disable */
    HSAI_QOS_TRUST_STAG_COS = 1, /** trust stag-cos */
    HSAI_QOS_TRUST_CTAG_COS = 2, /** trust ctag-cos */
    HSAI_QOS_TRUST_DSCP = 3,     /** trust DSCP , 指定的接口必须工作在 route模式下 */
};
typedef enum hsai_qos_trust_type_e hsai_qos_trust_type_t;

#if 0
struct hsai_qos_port_s
{
    uint32 gport;
    uint32 domain_id;
    hsai_qos_trust_type_t type;
};
typedef struct hsai_qos_port_s hsai_qos_port_t;
#endif

struct hsai_qos_drop_color_threshold_s
{
    uint16 discardpercentage;     /** red */
    uint16 highLimitPercentage;   /** yellow */
    uint16 lowLimitPercentage;    /** green */
    uint16 extendLimitPercentage; /** extend */
};
typedef struct hsai_qos_drop_color_threshold_s hsai_qos_drop_color_threshold_t;

struct hsai_qos_wred_profile_s
{
    char profile_name[HSAI_QOS_PROFILE_NAME_MAX_SIZE];
    hsai_qos_drop_color_threshold_t thresholds[3]; /** [0]: MaxThrd, [1]: MinThrd, [2]: DropProb */
    uint32 used_num;                               /** refer to hsai_qos_queue_info_t */
};
typedef struct hsai_qos_wred_profile_s hsai_qos_wred_profile_t;

struct hsai_qos_shape_param_s
{
    uint8_t enable;
    uint32 cir;
    uint32 cbs;
    uint32 pir;
    uint32 pbs;
};
typedef struct hsai_qos_shape_param_s hsai_qos_shape_param_t;

struct hsai_qos_queue_info_s
{
    uint8 pri;
    uint8 weight;
    hsai_qos_shape_param_t shape;
    char wred_profile_name[HSAI_QOS_PROFILE_NAME_MAX_SIZE];
};
typedef struct hsai_qos_queue_info_s hsai_qos_queue_info_t;

struct hsai_qos_flow_queue_profile_s
{
    char profile_name[HSAI_QOS_PROFILE_NAME_MAX_SIZE];
    hsai_qos_queue_info_t queue[HSAI_QOS_QUEUE_NUM]; /** HSAI_QOS_QUEUE_NUM 0-7 mapping to QUEUE 0-7 */
    struct ctc_avl_tree *port_queue_tree;            /** refer to hsai_qos_port_queue_t */
};
typedef struct hsai_qos_flow_queue_profile_s hsai_qos_flow_queue_profile_t;

struct hsai_qos_port_queue_s
{
    uint32 gport;
    char queue_profile_name[HSAI_QOS_PROFILE_NAME_MAX_SIZE];
};
typedef struct hsai_qos_port_queue_s hsai_qos_port_queue_t;

struct hsai_qos_port_shape_s
{
    uint8_t enable;
    uint32 gport;
    uint32 pir;
    uint32 pbs;
};
typedef struct hsai_qos_port_shape_s hsai_qos_port_shape_t;

struct hsai_qos_policer_s
{
    uint16_t policer_id;
    uint32 cir;
    uint32 cbs;
    uint32 pir;
    uint32 pbs;
};
typedef struct hsai_qos_policer_s hsai_qos_policer_t;

struct hsai_qos_master_s
{
    struct ctc_avl_tree *domain_tree;        /** refer to hsai_qos_domain_map_t */
    struct ctc_avl_tree *port_tree;          /** refer to hsai_qos_port_t */
    struct ctc_avl_tree *wred_profile_tree;  /** refer to hsai_qos_wred_profile_t */
    struct ctc_avl_tree *queue_profile_tree; /** refer to hsai_qos_flow_queue_profile_t */
    struct ctc_avl_tree *port_queue_tree;    /** refer to hsai_qos_port_queue_t */
};
typedef struct hsai_qos_master_s hsai_qos_master_t;

int hsai_qos_module_init(hsai_master_t *hsai_master);

int hsai_qos_domain_set(uint8 domain_id, hsai_qos_domain_map_type_t type, uint8 priority, hsai_qos_color_t color,
                        uint8 cos);

int hsai_qos_domain_set_default();

int hsai_qos_port_queuen_map_add(uint32 gport, uint32 domain_id, hsai_qos_trust_type_t type, uint8 dscp_select_map);

int hsai_qos_port_queuen_map_del(uint32 gport);

hsai_qos_wred_profile_t *hsai_qos_wred_profile_search(char *profile_name);

hsai_qos_flow_queue_profile_t *hsai_qos_queue_profile_search(char *profile_name);

hsai_qos_port_queue_t *hsai_qos_port_queue_search(uint32 gport);

int32 hsai_qos_wred_profile_add(hsai_qos_wred_profile_t *wred_profile);

int32 hsai_qos_wred_profile_del(char *profile_name);

int32 hsai_qos_queue_profile_add(char *profile_name);

int32 hsai_qos_queue_profile_set(char *profile_name, uint8 queue_id, hsai_qos_queue_info_t *queue_cfg);

int32 hsai_qos_queue_profile_del(char *profile_name);

int32 hsai_qos_port_queue_schedule_shape_set(uint32 gport, uint16 queue_id, hsai_qos_queue_info_t *queue_info);

int32 hsai_qos_port_queue_profile_apply(uint32 gport, char *profile_name);

int32 hsai_qos_port_queue_profile_unapply(uint32 gport);

int32 hsai_qos_port_shape_set(hsai_qos_port_shape_t *port_shape);

hsai_qos_port_shape_t *hsai_qos_port_shape_search(uint32 gport);

int32 hsai_qos_flow_policer_add(hsai_qos_policer_t *flow_policer);

int32 hsai_qos_flow_policer_del(hsai_qos_policer_t *flow_policer);

hsai_qos_policer_t *hsai_qos_flow_policer_search(uint16_t policer_id);

#endif
