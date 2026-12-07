#ifndef HSAI_ACL_H
#define HSAI_ACL_H

#include "hsai.h"

#define HSAI_ACL_GROUP_NODE_TREE p_acl_master->acl_group_node_tree
#define HSAI_ACL_ENTRY_NODE_TREE p_acl_master->acl_entry_node_tree

#define HSAI_ACL_ENTRY_RULE_PRIORITY_MAX 0xFFFFFFFF

#define HSAI_ACL_IPV4_GROUP_PRIORITY 1
#define HSAI_ACL_IPV6_GROUP_PRIORITY 2
#define HSAI_PBR_IPV4_GROUP_PRIORITY 3
#define HSAI_PBR_IPV6_GROUP_PRIORITY 4

#define HSAI_ACL_INVALID_CLASS_ID  0x100

#define HSAI_ACL_MODULE_LOG_DEBUG(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_ACL, fmt, ##args)

#define HSAI_ACL_MODULE_LOG_INFO(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_ACL, fmt, ##args)

#define HSAI_ACL_MODULE_LOG_WARN(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_ACL, fmt, ##args)

#define HSAI_ACL_MODULE_LOG_ERROR(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_ACL, fmt, ##args)

#define HSAI_ACL_PTR_CHECK(ptr)                                                                                        \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_ACL_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                         \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_ACL_ERROR_RETURN(op)                                                                                      \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_ACL_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_ACL_ERROR_DO_NOTHING(op)                                                                                  \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_ACL_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
        }                                                                                                              \
    }

#define HSAI_ACL_DIR_TO_CTC(dir)                                                                                       \
    ((dir) == HSAI_INGRESS ? CTC_INGRESS : (dir) == HSAI_EGRESS ? CTC_EGRESS : CTC_BOTH_DIRECTION)

enum hsai_acl_ipv4_key_flag_e
{
    HSAI_ACL_IPV4_KEY_FLAG_MAC_DA = 1U << 0,
    HSAI_ACL_IPV4_KEY_FLAG_MAC_SA = 1U << 1,
    HSAI_ACL_IPV4_KEY_FLAG_IP_SA = 1U << 2,
    HSAI_ACL_IPV4_KEY_FLAG_IP_DA = 1U << 3,
    HSAI_ACL_IPV4_KEY_FLAG_L4_PROTOCOL = 1U << 4,
    HSAI_ACL_IPV4_KEY_FLAG_L4_SRC_PORT = 1U << 5,
    HSAI_ACL_IPV4_KEY_FLAG_L4_DST_PORT = 1U << 6,
    HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE = 1U << 7,
    HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE = 1U << 8,
    HSAI_ACL_IPV4_KEY_FLAG_DSCP = 1U << 9,
};
typedef enum hsai_acl_ipv4_key_flag_e hsai_acl_ipv4_key_flag_t;

enum hsai_acl_ipv6_key_flag_e
{
    HSAI_ACL_IPV6_KEY_FLAG_MAC_DA = 1U << 0,
    HSAI_ACL_IPV6_KEY_FLAG_MAC_SA = 1U << 1,
    HSAI_ACL_IPV6_KEY_FLAG_IP_SA = 1U << 2,
    HSAI_ACL_IPV6_KEY_FLAG_IP_DA = 1U << 3,
    HSAI_ACL_IPV6_KEY_FLAG_L4_PROTOCOL = 1U << 4,
    HSAI_ACL_IPV6_KEY_FLAG_FLOW_LABEL = 1U << 5,
    HSAI_ACL_IPV6_KEY_FLAG_L4_SRC_PORT = 1U << 6,
    HSAI_ACL_IPV6_KEY_FLAG_L4_DST_PORT = 1U << 7,
    HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE = 1U << 8,
    HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE = 1U << 9,
    HSAI_ACL_IPV6_KEY_FLAG_DSCP = 1U << 10,
};
typedef enum hsai_acl_ipv6_key_flag_e hsai_acl_ipv6_key_flag_t;

enum hsai_pbr_ipv4_key_flag_e
{
    HSAI_PBR_IPV4_KEY_FLAG_IP_SA = 1U << 0,
    HSAI_PBR_IPV4_KEY_FLAG_IP_DA = 1U << 1,
    HSAI_PBR_IPV4_KEY_FLAG_L4_PROTOCOL = 1U << 2,
    HSAI_PBR_IPV4_KEY_FLAG_L4_SRC_PORT = 1U << 3,
    HSAI_PBR_IPV4_KEY_FLAG_L4_DST_PORT = 1U << 4,
    HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE = 1U << 5,
    HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE = 1U << 6,
	HSAI_PBR_IPV4_KEY_FLAG_DSCP = 1U << 7,
};
typedef enum hsai_pbr_ipv4_key_flag_e hsai_pbr_ipv4_key_flag_t;

enum hsai_pbr_ipv6_key_flag_e
{
    HSAI_PBR_IPV6_KEY_FLAG_MAC_DA = 1U << 0,
    HSAI_PBR_IPV6_KEY_FLAG_MAC_SA = 1U << 1,
    HSAI_PBR_IPV6_KEY_FLAG_IP_SA = 1U << 2,
    HSAI_PBR_IPV6_KEY_FLAG_IP_DA = 1U << 3,
    HSAI_PBR_IPV6_KEY_FLAG_FLOW_LABEL = 1U << 4,
    HSAI_PBR_IPV6_KEY_FLAG_L4_PROTOCOL = 1U << 5,
    HSAI_PBR_IPV6_KEY_FLAG_L4_SRC_PORT = 1U << 6,
    HSAI_PBR_IPV6_KEY_FLAG_L4_DST_PORT = 1U << 7,
    HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE = 1U << 8,
    HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE = 1U << 9,
    HSAI_PBR_IPV6_KEY_FLAG_DSCP = 1U << 10,
};
typedef enum hsai_pbr_ipv6_key_flag_e hsai_pbr_ipv6_key_flag_t;

struct hsai_acl_ipv4_key_s
{
    uint32 flag; /** refer to hsai_acl_ipv4_key_flag_t */

    uint32 ip_sa;
    uint32 ip_sa_mask;
    uint32 ip_da;
    uint32 ip_da_mask;

    uint16 l4_src_port_0;
    uint16 l4_src_port_1;
    uint8 l4_src_port_use_mask; /** Use mask instead of range*/

    uint16 l4_dst_port_0;
    uint16 l4_dst_port_1;
    uint8 l4_dst_port_use_mask; /** Use mask instead of range*/

    uint8 l4_protocol;
    uint8 l4_protocol_mask;

    mac_addr_t mac_sa;
    mac_addr_t mac_sa_mask;
    mac_addr_t mac_da;
    mac_addr_t mac_da_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;

    uint8 dscp;
    uint8 dscp_mask;
};
typedef struct hsai_acl_ipv4_key_s hsai_acl_ipv4_key_t;

struct hsai_acl_ipv6_key_s
{
    uint32 flag; /** refer to hsai_acl_ipv6_key_flag_t */

    ipv6_addr_t ip_sa;
    ipv6_addr_t ip_sa_mask;
    ipv6_addr_t ip_da;
    ipv6_addr_t ip_da_mask;

    uint16 l4_src_port_0;
    uint16 l4_src_port_1;
    uint8 l4_src_port_use_mask; /** Use mask instead of range*/

    uint16 l4_dst_port_0;
    uint16 l4_dst_port_1;
    uint8 l4_dst_port_use_mask; /** Use mask instead of range*/

    uint32 flow_label;
    uint32 flow_label_mask;

    uint8 l4_protocol;
    uint8 l4_protocol_mask;

    mac_addr_t mac_sa;
    mac_addr_t mac_sa_mask;
    mac_addr_t mac_da;
    mac_addr_t mac_da_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;

    uint8 dscp;
    uint8 dscp_mask;
};
typedef struct hsai_acl_ipv6_key_s hsai_acl_ipv6_key_t;

struct hsai_pbr_ipv4_key_s
{
    uint32 flag;

    uint32 ip_sa;
    uint32 ip_sa_mask;
    uint32 ip_da;
    uint32 ip_da_mask;

    uint16 l4_src_port_0;
    uint16 l4_src_port_1;
    uint8 l4_src_port_use_mask;

    uint16 l4_dst_port_0;
    uint16 l4_dst_port_1;
    uint8 l4_dst_port_use_mask;

    uint8 dscp;
    uint8 dscp_mask;

    uint8 l4_protocol;
    uint8 l4_protocol_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;
};
typedef struct hsai_pbr_ipv4_key_s hsai_pbr_ipv4_key_t;

struct hsai_pbr_ipv6_key_s
{
    uint32 flag;

    ipv6_addr_t ip_sa;
    ipv6_addr_t ip_sa_mask;
    ipv6_addr_t ip_da;
    ipv6_addr_t ip_da_mask;

    uint16 l4_src_port_0;
    uint16 l4_src_port_1;
    uint8 l4_src_port_use_mask;

    uint16 l4_dst_port_0;
    uint16 l4_dst_port_1;
    uint8 l4_dst_port_use_mask;

    uint32 flow_label;
    uint32 flow_label_mask;

    uint8 l4_protocol;
    uint8 l4_protocol_mask;

    mac_addr_t mac_sa;
    mac_addr_t mac_sa_mask;
    mac_addr_t mac_da;
    mac_addr_t mac_da_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;
	
    uint8 dscp;
    uint8 dscp_mask;
};
typedef struct hsai_pbr_ipv6_key_s hsai_pbr_ipv6_key_t;

enum hsai_acl_key_type_e
{
    HSAI_ACL_KEY_IPV4,
    HSAI_ACL_KEY_IPV6,
    HSAI_ACL_KEY_IPV4_PBR,
    HSAI_ACL_KEY_IPV6_PBR,
    HSAI_ACL_KEY_NUM
};
typedef enum hsai_acl_key_type_e hsai_acl_key_type_t;

struct hsai_acl_key_s
{
    hsai_acl_key_type_t type;

    union {
        hsai_acl_ipv4_key_t ipv4_key;
        hsai_acl_ipv6_key_t ipv6_key;
        hsai_pbr_ipv4_key_t ipv4_pbr_key;
        hsai_pbr_ipv6_key_t ipv6_pbr_key;
    } u;
};
typedef struct hsai_acl_key_s hsai_acl_key_t;

enum hsai_acl_action_flag_e
{
    HSAI_ACL_ACTION_FLAG_DISCARD = 1U << 0,
    HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH = 1U << 1,
    HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH = 1U << 2,
    HSAI_ACL_ACTION_FLAG_REDIRECT = 1U << 3,
    HSAI_ACL_ACTION_FLAG_MICRO_FLOW_POLICER = 1U << 4,
    HSAI_ACL_ACTION_FLAG_COLOR = 1U << 5,
    HSAI_ACL_ACTION_FLAG_PRIORITY = 1U << 6,
};
typedef enum hsai_acl_action_flag_e hsai_acl_action_flag_t;

struct hsai_acl_action_s
{
    uint64 flag; /** refer to hsai_acl_action_flag_t */

    uint16 vrf_id;
    ip_addr_t ipv4_nexthop;
    ipv6_addr_t ipv6_nexthop;
    uint32 fwdGport;
    uint16 micro_policer_id;
    uint16 color;
    uint16 priority;
};
typedef struct hsai_acl_action_s hsai_acl_action_t;

struct hsai_acl_entry_s
{
    uint32 entry_id;
    uint32 priority;

    hsai_acl_key_t key;
    hsai_acl_action_t action;
};
typedef struct hsai_acl_entry_s hsai_acl_entry_t;

enum hsai_acl_group_type_e
{
    HSAI_ACL_GROUP_TYPE_IPV4,
    HSAI_ACL_GROUP_TYPE_IPV6,
    HSAI_ACL_GROUP_TYPE_IPV4_PBR,
    HSAI_ACL_GROUP_TYPE_IPV6_PBR
};
typedef enum hsai_acl_group_type_e hsai_acl_group_type_t;

struct hsai_acl_group_info_s
{
    uint32 group_id;

    hsai_acl_group_type_t type;

    hsai_direction_t dir;
    uint8 class_id;
};
typedef struct hsai_acl_group_info_s hsai_acl_group_info_t;

struct hsai_acl_entry_node_s
{
    uint32 group_id;

    bool_t install;

    hsai_acl_entry_t entry_info;

    hsai_direction_t dir;

    uint32 redirect_nhid;

    uint32 fwdGport;
};
typedef struct hsai_acl_entry_node_s hsai_acl_entry_node_t;

struct hsai_acl_group_node_s
{
    hsai_acl_group_info_t group_info;

    bool_t install;

    struct ctc_linklist *acl_entry_node_list;
};
typedef struct hsai_acl_group_node_s hsai_acl_group_node_t;

struct hsai_acl_master_s
{
    struct ctc_avl_tree *acl_group_node_tree;
    struct ctc_avl_tree *acl_entry_node_tree;
    struct ctc_avl_tree *acl_port_property_tree;
};
typedef struct hsai_acl_master_s hsai_acl_master_t;

int hsai_acl_module_init(hsai_master_t *hsai_master);

int hsai_acl_entry_add(uint32 group_id, hsai_acl_entry_t *entry);
int hsai_acl_entry_del(uint32 entry_id);
int hsai_acl_entry_install(uint32 entry_id);
int hsai_acl_entry_uninstall(uint32 entry_id);
int hsai_acl_group_add(hsai_acl_group_info_t *group);
int hsai_acl_group_del(uint32 group_id);
int hsai_acl_group_install(uint32 group_id);
int hsai_acl_group_uninstall(uint32 group_id);
int hsai_acl_entry_action_field_flow_policer_add(uint32 entry_id, uint16_t policer_id);
int hsai_acl_entry_action_field_flow_policer_del(uint32 entry_id);
int hsai_acl_entry_action_field_color_priority_add(uint32 entry_id, uint16_t color, uint16_t priority);
int hsai_acl_entry_action_field_color_priority_del(uint32 entry_id);

int hsai_acl_port_ipv4_enable(uint32 gport, hsai_direction_t dir, uint8 class_id);
int hsai_acl_port_ipv4_disable(uint32 gport, hsai_direction_t dir);
int hsai_acl_port_ipv6_enable(uint32 gport, hsai_direction_t dir, uint8 class_id);
int hsai_acl_port_ipv6_disable(uint32 gport, hsai_direction_t dir);

int hsai_acl_port_ipv4_pbr_enable(uint32 gport, uint8 class_id);
int hsai_acl_port_ipv4_pbr_disable(uint32 gport);
int hsai_acl_port_ipv6_pbr_enable(uint32 gport, uint8 class_id);
int hsai_acl_port_ipv6_pbr_disable(uint32 gport);

hsai_acl_group_node_t *hsai_acl_group_node_search(uint32 group_id);
hsai_acl_entry_node_t *hsai_acl_entry_node_search(uint32 entry_id);

#endif
