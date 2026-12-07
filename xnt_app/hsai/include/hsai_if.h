#ifndef HSAI_IF_H
#define HSAI_IF_H

#include "hsai.h"
#include "hsai_vlan.h"
#include "hsai_svi.h"

#define HSAI_IF_TREE p_if_master->if_tree

#define HSAI_IF_INVALID_GPORT_ID 0xFFFFFFFF
#define HSAI_IF_INVALID_PORT_INDEX_ID 0xFF

#define HSAI_PORT_MODULE_LOG_DEBUG(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_PORT, fmt, ##args)

#define HSAI_PORT_MODULE_LOG_INFO(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_PORT, fmt, ##args)

#define HSAI_PORT_MODULE_LOG_WARN(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_PORT, fmt, ##args)

#define HSAI_PORT_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_PORT, fmt, ##args)

#define HSAI_PORT_MODULE_LOG_DIRECT(fmt, args...) HSAI_DEBUG_WRITE_FILE_DIRECT(HSAI_DEBUG_MODULE_PORT, fmt, ##args)

#define HSAI_PORT_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_PORT_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_PORT_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_PORT_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_PORT_ERROR_DO_NOTHING(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_PORT_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }

#define HSAI_PORT_ERROR_GOTO(op, label)                                                                                \
    {                                                                                                                  \
        int rv_e = (op);                                                                                               \
        if (rv_e < 0)                                                                                                  \
        {                                                                                                              \
            HSAI_PORT_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv_e), rv_e);                 \
            goto label;                                                                                                \
        }                                                                                                              \
    }

enum hsai_port_duplex_mode_e
{
    HSAI_PORT_DUPLEX_MODE_HALF = 0,
    HSAI_PORT_DUPLEX_MODE_FULL,
    HSAI_PORT_DUPLEX_MODE_AUTO
};
typedef enum hsai_port_duplex_mode_e hsai_port_duplex_mode_t;

enum hsai_port_speed_e
{
    HSAI_PORT_SPEED_10M = 0,
    HSAI_PORT_SPEED_100M,
    HSAI_PORT_SPEED_1G,
    HSAI_PORT_SPEED_2G5,
    HSAI_PORT_SPEED_5G,
    HSAI_PORT_SPEED_10G,
    HSAI_PORT_SPEED_DEFAULT
};
typedef enum hsai_port_speed_e hsai_port_speed_t;

enum hsai_port_link_mode_e
{
    HSAI_PORT_LINK_MODE_BRIDGE = 0,
    HSAI_PORT_LINK_MODE_ROUTE
};
typedef enum hsai_port_link_mode_e hsai_port_link_mode_t;

enum hsai_flow_ctl_direction_e
{
    HSAI_FLOW_CTL_INGRESS,        /**< Ingress direction */
    HSAI_FLOW_CTL_EGRESS,         /**< Egress direction */
    HSAI_FLOW_CTL_BOTH_DIRECTION    /**< Both Ingress and Egress direction */
};
typedef enum hsai_flow_ctl_direction_e hsai_flow_ctl_direction_t;

struct hsai_port_bridge_config_s
{
    hsai_vlan_mode_t vlan_mode;
    uint16 default_vlan;
};
typedef struct hsai_port_bridge_config_s hsai_port_bridge_config_t;

struct hsai_port_route_config_s
{
    uint16 vrf;
    mac_addr_t route_mac;
};
typedef struct hsai_port_route_config_s hsai_port_route_config_t;

enum hsai_port_link_state_e
{
    HSAI_PORT_LINK_STATE_DOWN = 0,
    HSAI_PORT_LINK_STATE_UP,
};
typedef enum hsai_port_link_state_e hsai_port_link_state_t;

struct hsai_port_stats_info_s
{
    uint64 rx_count;
    uint64 rx_byte;
    uint64 tx_count;
    uint64 tx_byte;
    uint64 rx_crc_count;
    uint64 rx_error_count;
    uint64 tx_error_count;
};
typedef struct hsai_port_stats_info_s hsai_port_stats_info_t;

struct hsai_port_config_s
{
    hsai_port_link_mode_t link_mode;

    bool admin_down;

    bool auto_negotiation;

    hsai_port_duplex_mode_t duplex_mode;

    hsai_port_speed_t speed;

    uint32 mtu;

    bool stats;

    union {
        hsai_port_bridge_config_t bridge_config;
        hsai_port_route_config_t route_config;
    } u;

    char description[HSAI_MAX_STR_LEN];

    uint8 flow_ctl_in;
    uint8 flow_ctl_eg;
};
typedef struct hsai_port_config_s hsai_port_config_t;

struct hsai_port_info_s
{
    hsai_port_config_t prot_config;
    hsai_port_stats_info_t stats_info;
    hsai_port_link_state_t link_state;
};
typedef struct hsai_port_info_s hsai_port_info_t;

enum hsai_if_flag_e
{
    HSAI_IF_FLAG_L3_ENABLE = (1U << 0),
    HSAI_IF_FLAG_STATS_ENABLE = (1U << 1),
    HSAI_IF_FLAG_AGG_MEMBER_PORT = (1U << 2),
    HSAI_IF_FLAG_ALREADY_CREATE = (1U << 3),
};
typedef enum hsai_if_flag_e hsai_if_flag_t;

enum hsai_if_type_e
{
    HSAI_IF_TYPE_NONE = 0,
    HSAI_IF_TYPE_PHY,
    HSAI_IF_TYPE_FIBER,
    HSAI_IF_TYPE_AGG,
    HSAI_IF_TYPE_SVI,
    HSAI_IF_TYPE_MAX
};
typedef enum hsai_if_type_e hsai_if_type_t;

struct hsai_if_info_s
{
    uint32 gport;

    uint32 ifindex;

    uint32 flags; /** refer to hsai_if_flag_t */

    uint16 l3if;

    hsai_if_type_t ifp_type;

    hsai_port_config_t config;

    uint32 igs_stats_id; /** l3if route pkt stats. */
    uint32 egs_stats_id;

    uint32 ipv4_lookup_class_id[HSAI_BOTH_DIRECTION];      /* range 0~0xFF, 0 is disable. */
    uint32 ipv6_lookup_class_id[HSAI_BOTH_DIRECTION];      /* range 0~0xFF, 0 is disable. */

    uint32 ipv4_pbr_lookup_class_id;      /* range 0~0xFF, 0 is disable. */
    uint32 ipv6_pbr_lookup_class_id;      /* range 0~0xFF, 0 is disable. */

    uint16 sub_l3if;
};
typedef struct hsai_if_info_s hsai_if_info_t;

struct hsai_if_master_s
{
    struct ctc_avl_tree *if_tree;
};
typedef struct hsai_if_master_s hsai_if_master_t;

struct hsai_subif_l3if_s
{
    uint8   l3if_type;
    uint32  gport;
    uint16  vlan_id;
    uint16 l3ifid;
};
typedef struct hsai_subif_l3if_s  hsai_subif_l3if_t;

struct hsai_subif_arp_ipuc_s
{
    hsai_ip_ver_t ip_ver;

    union {
        ip_addr_t ipv4_addr;
        ipv6_addr_t ipv6_addr;
    } ip;

    mac_addr_t mac;
    uint32 gport;
    uint16 vlan;
    uint16 vrf;
    uint32 nexthop_id;
    uint8 mask_len;
};
typedef struct hsai_subif_arp_ipuc_s hsai_subif_arp_ipuc_t;

enum hsai_subif_ip_masklen_e
{
    HSAI_IPV4_MASKLEN_32 = 32,
    HSAI_IPV6_MASKLEN_128 = 128,
    MAX_HSAI_IP_MASKLEN
};
typedef enum hsai_subif_ip_masklen_e hsai_subif_ip_masklen_t;

int hsai_if_module_init(hsai_master_t *hsai_master);

hsai_if_info_t *hsai_if_info_search(uint32 gport);

uint32 hsai_if_port_index_to_gport(uint8 port_index);

uint8 hsai_if_gport_to_port_index(uint32 gport);

int hsai_l3if_route_mac_set(uint16 l3if_id, mac_addr_t route_mac);

int hsai_l3if_mtu_set(uint16 l3if, uint32 mtu);

int hsai_l3if_vrf_set(uint16 l3if_id, uint16 vrf_id);

int hsai_l3if_ipv4_ucast_en(uint16 l3if_id);

int hsai_l3if_ipv6_ucast_en(uint16 l3if_id);

int hsai_l3if_phy_if_create(uint16 l3if_id, uint32 gport);

int hsai_iloop_l3if_phy_if_create(uint16 l3if_id, uint32 gport);

int hsai_iloop_l3if_phy_if_trust_dscp_enable(uint16 l3if_id, uint32 gport);

int hsai_l3if_phy_if_destroy(uint16 l3if_id, uint32 gport);

int hsai_if_duplex_set(uint32 gport, hsai_port_duplex_mode_t duplex_mode);

int hsai_if_speed_set(uint32 gport, hsai_port_speed_t speed);

int hsai_if_mtu_set(uint32 gport, uint32 mtu);

int hsai_if_auto_negotiation_set(uint32 gport, bool enable);

int hsai_if_admin_down_set(uint32 gport, bool enable);

int hsai_if_stats_set(uint32 gport, bool stats_en);

int hsai_if_description_set(uint32 gport, char *description);

int hsai_if_set_link_type_access(uint32 gport, uint16 default_vlan);

int hsai_if_set_link_type_trunk(uint32 gport, uint16 default_vlan);

int hsai_if_l3_switch_enable(uint32 gport);

int hsai_if_l3_switch_disable(uint32 gport);

int hsai_if_vrf_set(uint32 gport, uint16 vrf_id);

int hsai_if_route_mac_set(uint32 gport, mac_addr_t route_mac);

int hsai_gport_init(uint32 gport, uint32 ifindex, hsai_if_type_t type);

int hsai_gport_deinit(uint32 gport);

int hsai_gport_deinit_by_ifindex(uint32 ifindex);

hsai_if_info_t *hsai_if_info_search_by_ifindex(uint32 ifindex);

/* SVI gport registration: publish an SDK-returned SVI gport in the IF tree. */
int hsai_if_info_bind_svi(uint32 gport, uint32 ifindex, uint16 l3if_id);
int hsai_if_info_unbind_svi(uint32 gport);

bool hsai_if_check_port_l3_enable(uint32 gport);

int hsai_if_get_link_state(uint32 gport, hsai_port_link_state_t *link_state);

int hsai_if_get_stats(uint32 gport, hsai_port_stats_info_t *stats_info);

int hsai_if_clear_stats(uint32 gport);

int hsai_if_dump_all(avl_traversal_fn fn, void *data);


int hsai_subif_add_del(uint32 gport, uint16_t vlan, bool enable, uint8 vrf_id);

int hsai_subif_mtu_set (uint32 gport, uint16_t vlanid, uint32 mtu);

int hsai_subif_ip_add_del(uint32 gport, uint16_t vlan, uint8 vrf_id, ip_addr_t ip_addr, uint8 mask_len, bool enable);

int hsai_subif_ipv6_add_del(uint32 gport, uint16_t vlan, uint8 mask_len, uint8 vrf_id, ipv6_addr_t ip_addr, bool enable);

int hsai_subif_get(uint32 gport, uint16_t vlan, hsai_subif_l3if_t *subif_info);

int hsai_if_get_flow_ctl(uint32 gport, hsai_if_info_t *h_if_info);

int hsai_if_flow_ctl_set(uint32 gport);

int hsai_if_replace_stag_cos_set(uint32 gport);

#endif
