#ifndef XNT_TL_API_H
#define XNT_TL_API_H

#include "xnt_tl_common.h"

/* 规格 */
#define XNT_TL_MAX_SRV6_SEGMENT_LEN 8

#define XNT_TL_MAX_STR_LEN 20

#define XNT_TL_MAX_VLAN_MEMBER 255

#define XNT_TL_E_NONE 0

#define XNT_TL_MAX_PROFILE_NAME_STR_LEN 32
#define XNT_TL_MAX_QUEUE_NUM 8

#define XNT_TL_QUEUE_AND_PRI_PARAM_MAX 7
#define XNT_TL_QUEUE_WEIGHT_NUM_MAX 127

#define MAX_MD_NAME_LEN 24
#define MAX_MA_NAME_LEN 24

#define XNT_TL_TWAMP_LIGHT_SENDER_DSCP_DEFAULT 0
#define XNT_TL_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT 128
#define XNT_TL_TWAMP_LIGHT_DESCRIPTION_MAX_LEN 25

/* VLAN 模块 */
enum xnt_tl_vlan_mode_e
{
    XNT_TL_VLAN_MODE_ACCESS = 0,
    XNT_TL_VLAN_MODE_TRUNK
};
typedef enum xnt_tl_vlan_mode_e xnt_tl_vlan_mode_t;

struct xnt_tl_vlan_info_s
{
    bool l3_switch_en;                            /** vlan是否开启三层转发 */
    uint16_t vrf_id;                              /** vlan所属vrf */
    uint32_t member_port[XNT_TL_MAX_VLAN_MEMBER]; /** vlan成员口port-index */
    uint32_t member_port_cnt;                     /** vlan成员口数量 */
};
typedef struct xnt_tl_vlan_info_s xnt_tl_vlan_info_t;

/* 端口配置模块 */
enum xnt_tl_port_duplex_mode_e
{
    XNT_TL_PORT_DUPLEX_MODE_HALF = 0, /** 半双工*/
    XNT_TL_PORT_DUPLEX_MODE_FULL,     /** 全双工*/
    XNT_TL_PORT_DUPLEX_MODE_AUTO      /** 自动*/
};
typedef enum xnt_tl_port_duplex_mode_e xnt_tl_port_duplex_mode_t;

enum xnt_tl_port_speed_e
{
    XNT_TL_PORT_SPEED_10M = 0,
    XNT_TL_PORT_SPEED_100M,
    XNT_TL_PORT_SPEED_1G,
    XNT_TL_PORT_SPEED_2G5,
    XNT_TL_PORT_SPEED_5G,
    XNT_TL_PORT_SPEED_10G,
    XNT_TL_PORT_SPEED_DEFAULT,
};
typedef enum xnt_tl_port_speed_e xnt_tl_port_speed_t;

enum xnt_tl_port_link_mode_e
{
    XNT_TL_PORT_LINK_MODE_BRIDGE = 0, /** 桥接模式, 用于二层转发 */
    XNT_TL_PORT_LINK_MODE_ROUTE       /** 路由模式, 用于三层路由*/
};
typedef enum xnt_tl_port_link_mode_e xnt_tl_port_link_mode_t;

struct xnt_tl_port_bridge_config_s
{
    xnt_tl_vlan_mode_t vlan_mode; /** vlan模式  [access/trunk] */
    uint16_t default_vlan;        /**端口默认vlan*/
};
typedef struct xnt_tl_port_bridge_config_s xnt_tl_port_bridge_config_t;

struct xnt_tl_port_route_config_s
{
    uint8_t vrf;          /** 端口 vrf */
    mac_addr_t route_mac; /** 端口 route-mac */
};
typedef struct xnt_tl_port_route_config_s xnt_tl_port_route_config_t;

enum xnt_tl_port_link_state_e
{
    XNT_TL_PORT_LINK_STATE_DOWN = 0, /** 端口状态为down */
    XNT_TL_PORT_LINK_STATE_UP,       /** 端口状态为up */
};
typedef enum xnt_tl_port_link_state_e xnt_tl_port_link_state_t;

struct xnt_tl_port_stats_info_s
{
    uint64_t rx_count;    /** 端口接收报文数量 */
    uint64_t rx_byte;     /** 端口接收字报文节大小 */
    uint64_t tx_count;    /** 端口发送报文数量 */
    uint64_t tx_byte;     /** 端口发送字报文节大小 */
    uint64_t crc_count;   /** 端口接收crc错包数量 */
    uint64_t error_count; /** 端口接收error报文数量 */
};
typedef struct xnt_tl_port_stats_info_s xnt_tl_port_stats_info_t;

struct xnt_tl_port_config_s
{
    xnt_tl_port_link_mode_t link_mode; /** 端口模式 */

    bool admin_down; /** 管理员down*/

    bool auto_negotiation; /** 端口自协商 */

    xnt_tl_port_duplex_mode_t duplex_mode; /** 端口双工模式 */

    xnt_tl_port_speed_t speed; /** 端口速率 */

    uint16_t mtu; /** 端口 mtu */

    bool stats_en; /** 端口统计开关 */

    union {
        xnt_tl_port_bridge_config_t bridge_config; /** 端口二层配置 */
        xnt_tl_port_route_config_t route_config;   /** 端口三层配置 */
    } u;

    char description[XNT_TL_MAX_STR_LEN]; /** 端口描述信息 */
    
    uint8 flow_ctl_in; /** 端口入方向pause帧使能*/

    uint8 flow_ctl_eg; /** 端口出方向pause帧使能*/
};
typedef struct xnt_tl_port_config_s xnt_tl_port_config_t;

struct xnt_tl_port_info_s
{
    xnt_tl_port_config_t prot_config;    /** 端口配置信息 */
    xnt_tl_port_stats_info_t stats_info; /** 端口统计信息 */
    xnt_tl_port_link_state_t link_state; /** 端口状态信息 */
};
typedef struct xnt_tl_port_info_s xnt_tl_port_info_t;

/* Trunk链路聚合模块 */
enum xnt_tl_agg_load_balance_e
{
    XNT_TL_AGG_LOAD_BALANCE_DST_MAC = 0,
    XNT_TL_AGG_LOAD_BALANCE_SRC_MAC,
    XNT_TL_AGG_LOAD_BALANCE_SRC_DST_MAC,
    XNT_TL_AGG_LOAD_BALANCE_SRC_IP,
    XNT_TL_AGG_LOAD_BALANCE_DST_IP,
    XNT_TL_AGG_LOAD_BALANCE_SRC_DST_IP,
    XNT_TL_AGG_LOAD_BALANCE_IPv6_FLOW_LABEL,
    XNT_TL_AGG_LOAD_BALANCE_L3PROTOCOL,
    XNT_TL_AGG_LOAD_BALANCE_l4_SRC_PORT,
    XNT_TL_AGG_LOAD_BALANCE_l4_DST_PORT,
    XNT_TL_AGG_LOAD_BALANCE_TYPE_MAX
};
typedef enum xnt_tl_agg_load_balance_e xnt_tl_agg_load_balance_t;

struct xnt_tl_linkagg_group_s
{
    uint8_t tid;        /** [KEY] 链路聚合组索引*/
    uint8_t port_index; /** [返回值] 链路聚合组port-index */
};
typedef struct xnt_tl_linkagg_group_s xnt_tl_linkagg_group_t;

/* IPv4路由模块 */
enum xnt_tl_fib_entry_type_e
{
    XNT_TL_FIB_ENTRY_TYPE_DEFAULT = 0,    /** 普通路由 */
    XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY, /** sr policy隧道 路由 */
    XNT_TL_FIB_ENTRY_TYPE_ECMP,           /** ecmp 路由 */
};
typedef enum xnt_tl_fib_entry_type_e xnt_tl_fib_entry_type_t;

enum xnt_tl_fib_flag_e
{
    XNT_TL_FIB_FLAG_COPY_TO_CPU = (1U << 0),     /** 路由时将报文复制到CPU */
    XNT_TL_FIB_FLAG_REDIRECT_TO_CPU = (1U << 1), /** 路由时将报文重定向到CPU */
};
typedef enum xnt_tl_fib_flag_e xnt_tl_fib_flag_t;

struct xnt_tl_ipv4_arp_entry_s
{
    ip_addr_t ip_addr;  /** [KEY] ARP IP地址 */
    uint8_t vrf;        /** [KEY] ARP所属vrf */
    mac_addr_t mac;     /** 报文目的mac */
    uint8_t port_index; /** 指定端口, 如果不指定vlan, 端口必须为route模式 */
    uint16_t vlan;      /** 如果指定vlan, vlan必须使能三层转发功能 */
    uint8_t subif;  /** 如果指定subif，则绑定vlan子接口*/
    uint32_t ecmp_nhid;
};
typedef struct xnt_tl_ipv4_arp_entry_s xnt_tl_ipv4_arp_entry_t;

struct xnt_tl_ipv4_fib_entry_s
{
    ip_addr_t ip_da;              /** [KEY] IPv4 destination address */
    uint8_t masklen;              /** [KEY] Mask length of destination */
    uint8_t vrf;                  /** [KEY] ipv4路由所属vrf */
    uint32_t flag;                /** refer to xnt_tl_fib_flag_t */
    xnt_tl_fib_entry_type_t type; /** ipv4路由类型 */
    union {
        ip_addr_t nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;  /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } u;
    uint32_t nhid;/** nexthop id */
};
typedef struct xnt_tl_ipv4_fib_entry_s xnt_tl_ipv4_fib_entry_t;

/* IPv6路由模块 */
struct xnt_tl_ipv6_ndp_entry_s
{
    ipv6_addr_t ipv6_addr; /** [KEY] ipv6 ndp IP地址 */
    uint8_t vrf;           /** [KEY] NDP 所属 vrf */
    mac_addr_t mac;        /** ipv6 ndp mac地址 */
    uint8_t port_index;    /** ipv6 ndp 指定出端口, 如果不指定vlan, 端口必须为route 模式 */
    uint16_t vlan;         /** 如果指定vlan, vlan必须使能三层转发功能 */
    uint8_t subif;          /** 如果指定subif，则绑定vlan子接口*/
    uint32_t ecmp_nhid;
};
typedef struct xnt_tl_ipv6_ndp_entry_s xnt_tl_ipv6_ndp_entry_t;

struct xnt_tl_ipv6_fib_entry_s
{
    ipv6_addr_t ipv6_da;          /** [KEY] IPv6 destination address */
    uint8_t masklen;              /** [KEY] Mask length of destination */
    uint8_t vrf;                  /** [KEY] ipv6路由所属vrf */
    uint32_t flag;                /** refer to xnt_tl_fib_flag_t */
    xnt_tl_fib_entry_type_t type; /** ipv6路由类型 */

    union {
        ipv6_addr_t nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;    /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } u;
    uint32_t nhid;/** nexthop id */
};
typedef struct xnt_tl_ipv6_fib_entry_s xnt_tl_ipv6_fib_entry_t;

/* SRv6模块 */
// SID
enum xnt_tl_srv6_sid_type_e
{
    XNT_TL_SRV6_SID_TYPE_END_DT4 = 0,
    XNT_TL_SRV6_SID_TYPE_END_DX4,
    XNT_TL_SRV6_SID_TYPE_END_DT6,
    XNT_TL_SRV6_SID_TYPE_END_DX6,
    XNT_TL_SRV6_SID_TYPE_END_DX46,
    XNT_TL_SRV6_SID_TYPE_END_DT46,
    XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT,
};
typedef enum xnt_tl_srv6_sid_type_e xnt_tl_srv6_sid_type_t;

struct xnt_tl_srv6_sid_entry_s
{
    ipv6_addr_t sid;                  /** [KEY] sid */
    ipv6_addr_t sid_mask;             /** [KEY] sid mask */
    xnt_tl_srv6_sid_type_t type;      /** sid type */
    ip_addr_t assign_ipv4_adjacent;   /** 下一跳邻接*/
    ipv6_addr_t assign_ipv6_adjacent; /** 下一跳邻接*/
    uint8_t port_index;               /** redirect port */
    uint16_t edit_vlan;               /** redirect edit vlan */
    uint8_t vrf;                      /** output vrf */
    uint8_t strip_segment_len;        /** strip segment len */
};
typedef struct xnt_tl_srv6_sid_entry_s xnt_tl_srv6_sid_entry_t;

enum xnt_tl_srv6_dscp_select_mode_e
{
    XNT_TL_SRV6_DSCP_SELECT_NONE, /* do not change dscp */
    XNT_TL_SRV6_DSCP_SELECT_MAP,
};
typedef enum xnt_tl_srv6_dscp_select_mode_e xnt_tl_srv6_dscp_select_mode_t;

enum xnt_tl_srv6_flow_label_mode_e
{
    XNT_TL_SRV6_NH_FLOW_LABEL_NONE,
    XNT_TL_SRV6_NH_FLOW_LABEL_WITH_HASH, /* Use (user-define flow label + header hash) to outer header */
};
typedef enum xnt_tl_flow_label_mode_e xnt_tl_srv6_flow_label_mode_t;

// SR Policy
struct xnt_tl_srv6_sr_policy_entry_s
{
    ipv6_addr_t bsid;                                      /** [KEY] sr policy bsid */
    ipv6_addr_t segment_list[XNT_TL_MAX_SRV6_SEGMENT_LEN]; /** sr policy segment list */
    uint8_t segment_list_len;                              /** sr policy segment list len */
    ipv6_addr_t ip_da;                                     /** sr policy ip da */
    ipv6_addr_t ip_sa;                                     /** sr policy ip sa */
    uint32_t ecmp_nhid;
    uint8_t dscp_select;
    uint8_t flow_label_mode;
};
typedef struct xnt_tl_srv6_sr_policy_entry_s xnt_tl_srv6_sr_policy_entry_t;

/* QOS模块 */
enum xnt_tl_qos_color_e
{
    XNT_TL_QOS_COLOR_RED = 1, /** Red color: the lowest drop precedence */
    XNT_TL_QOS_COLOR_YELLOW,  /** Yellow color: the mild drop precedence */
    XNT_TL_QOS_COLOR_GREEN,   /** Green color: the highest drop precedence */
};
typedef enum xnt_tl_qos_color_e xnt_tl_qos_color_t;

enum xnt_tl_qos_domain_map_type_e
{
    XNT_TL_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR = 0, /** Mapping ingress cos +  dei to priority + color */
    XNT_TL_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR,    /** Mapping ingress dscp + ecn to priority + color */
    XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS,     /** Mapping egress  priority + color to cos + cfi*/
    XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP,    /** Mapping egress  priority + color to dscp*/
};
typedef enum xnt_tl_qos_domain_map_type_e xnt_tl_qos_domain_map_type_t;

struct xnt_tl_qos_domain_map_s
{
    uint8_t domain_id;

    uint8_t type; /** refer to xnt_tl_qos_domain_map_type_t */

    uint8_t priority; /** Qos priority: <0-15> */
    uint8_t color;    /** Qos color, pls refer to xnt_tl_qos_color_t*/

    union {
        uint8_t cos;  /**< Vlan id cos <0-7>*/
        uint8_t dscp; /**< Ip dscp <0-63>*/
    } hdr_pri;
};
typedef struct xnt_tl_qos_domain_map_s xnt_tl_qos_domain_map_t;

enum xnt_tl_qos_trust_type_e
{
    XNT_TL_QOS_TRUST_NONE = 0,     /** disable */
    XNT_TL_QOS_TRUST_STAG_COS = 1, /** trust stag-cos */
    XNT_TL_QOS_TRUST_CTAG_COS = 2, /** trust ctag-cos */
    XNT_TL_QOS_TRUST_DSCP = 3,     /** trust DSCP , 指定的接口必须工作在 route模式下 */
};
typedef enum xnt_tl_qos_trust_type_e xnt_tl_qos_trust_type_t;

struct xnt_tl_qos_drop_color_threshold_s
{
    uint16_t discardpercentage;     /** red */
    uint16_t highLimitPercentage;   /** yellow */
    uint16_t lowLimitPercentage;    /** green */
    uint16_t extendLimitPercentage; /** extend */
};
typedef struct xnt_tl_qos_drop_color_threshold_s xnt_tl_qos_drop_color_threshold_t;

struct xnt_tl_qos_wred_profile_s
{
    char profile_name[XNT_TL_MAX_PROFILE_NAME_STR_LEN];
    xnt_tl_qos_drop_color_threshold_t thresholds[3]; /** [0]: MaxThrd, [1]: MinThrd, [2]: DropProb */
};
typedef struct xnt_tl_qos_wred_profile_s xnt_tl_qos_wred_profile_t;

enum xnt_tl_qos_queue_priority_s
{
    XNT_TL_QOS_QUEUE_PRI_0 = 0,
    XNT_TL_QOS_QUEUE_PRI_1,
    XNT_TL_QOS_QUEUE_PRI_2,
    XNT_TL_QOS_QUEUE_PRI_3,
    XNT_TL_QOS_QUEUE_PRI_4,
    XNT_TL_QOS_QUEUE_PRI_5,
    XNT_TL_QOS_QUEUE_PRI_6,
    XNT_TL_QOS_QUEUE_PRI_7,
};
typedef enum xnt_tl_qos_queue_priority_s xnt_tl_qos_queue_priority_t;

struct xnt_tl_qos_shape_param_s
{
    uint8_t enable;
    uint32_t cir;
    uint32_t cbs;
    uint32_t pir;
    uint32_t pbs;
};
typedef struct xnt_tl_qos_shape_param_s xnt_tl_qos_shape_param_t;

struct xnt_tl_qos_queue_info_s
{
    xnt_tl_qos_queue_priority_t pri;
    uint8_t weight; /** qos queue weight <1-127> */
    xnt_tl_qos_shape_param_t shape;
    char wred_profile_name[XNT_TL_MAX_PROFILE_NAME_STR_LEN];
};
typedef struct xnt_tl_qos_queue_info_s xnt_tl_qos_queue_info_t;

struct xnt_tl_qos_flow_queue_profile_s
{
    char profile_name[XNT_TL_MAX_PROFILE_NAME_STR_LEN];
    xnt_tl_qos_queue_info_t queue[XNT_TL_MAX_QUEUE_NUM]; /** HSAI_QOS_QUEUE_NUM 0-7 mapping to QUEUE 0-7 */
};
typedef struct xnt_tl_qos_flow_queue_profile_s xnt_tl_qos_flow_queue_profile_t;

struct xnt_tl_qos_port_queue_s
{
    uint8_t port_index;
    char queue_profile_name[XNT_TL_MAX_PROFILE_NAME_STR_LEN];
};
typedef struct xnt_tl_qos_port_queue_s xnt_tl_qos_port_queue_t;

struct xnt_tl_qos_port_shape_s
{
    uint8_t port_index;
    uint8_t enable;
    uint32_t pir;
    uint32_t pbs;
};
typedef struct xnt_tl_qos_port_shape_s xnt_tl_qos_port_shape_t;

struct xnt_tl_qos_policer_s
{
    uint16_t policer_id;
    uint32_t cir;
    uint32_t cbs;
    uint32_t pir;
    uint32_t pbs;
};
typedef struct xnt_tl_qos_policer_s xnt_tl_qos_policer_t;

/* BFD 模块 */
enum xnt_tl_bfd_local_flag_e
{
    XNT_TL_BFD_LOCAL_FLAG_NONE = 0x00000000,
    XNT_TL_BFD_LOCAL_FLAG_SESSION_EN = 0x00000001,
    XNT_TL_BFD_LOCAL_FLAG_SESSION_ON_CPU = 0x00000002,
    XNT_TL_BFD_LOCAL_FLAG_IP_SINGLE_HOP = 0x00000004,
    XNT_TL_BFD_LOCAL_FLAG_BINDING_EN = 0x00000008,
    XNT_TL_BFD_LOCAL_FLAG_CC_EN = 0x00000010,
	XNT_TL_BFD_LOCAL_FLAG_SBFD_INITIATOR = 0x00000020,
	XNT_TL_BFD_LOCAL_FLAG_SBFD_REFLECT = 0x00000040,
	XNT_TL_BFD_LOCAL_FLAG_ALL = 0x00000080,
};
typedef enum xnt_tl_bfd_local_flag_e xnt_tl_bfd_local_flag_t;

enum xnt_tl_bfd_remote_flag_e
{
    XNT_TL_BFD_REMOTE_FLAG_NONE = 0x00000000,
    XNT_TL_BFD_REMOTE_FLAG_SESSION_EN = 0x00000001,
	XNT_TL_BFD_REMOTE_FLAG_SBFD_REFLECT = 0x00000002,
	XNT_TL_BFD_REMOTE_FLAG_ALL = 0x00000004
};
typedef enum xnt_tl_bfd_remote_flag_e xnt_tl_bfd_remote_flag_t;

enum xnt_tl_bfd_diag_e
{
    XNT_TL_BFD_DIAG_NONE = 0,                          /** BFD No Diagnostic */
    XNT_TL_BFD_DIAG_TIME_EXPIRED = 1,                  /** BFD Control Detection Time Expired */
    XNT_TL_BFD_DIAG_ECHO_FAIL = 2,                     /** BFD Echo Function Failed */
    XNT_TL_BFD_DIAG_NEIGHBOR_DOWN = 3,                 /** BFD Neighbor Signaled Session Down */
    XNT_TL_BFD_DIAG_FORWARDING_RESET = 4,              /** BFD Forwarding Plane Reset */
    XNT_TL_BFD_DIAG_PATH_DOWN = 5,                     /** BFD Path Down */
    XNT_TL_BFD_DIAG_CONCATENTED_PATH_DOWN = 6,         /** BFD Concatenated Path Down */
    XNT_TL_BFD_DIAG_ADMINISTRATIVELY_DOWN = 7,         /** BFD Administratively Down */
    XNT_TL_BFD_DIAG_REVERSE_CONCATENTED_PATH_DOWN = 8, /** BFD Reverse Concatenated Path Down */
    XNT_TL_BFD_DIAG_MIS_CONNECT = 9,                   /** BFD mis-connectivity defect */
    XNT_TL_BFD_DIAG_MAX = 31
};
typedef enum xnt_tl_bfd_diag_e xnt_tl_bfd_diag_t;

enum xnt_tl_bfd_state_e
{
    XNT_TL_BFD_STATE_ADMIN_DOWN = 0, /** BFD session state admin down */
    XNT_TL_BFD_STATE_DOWN = 1,       /** BFD session state down */
    XNT_TL_BFD_STATE_INIT = 2,       /** BFD session state init */
    XNT_TL_BFD_STATE_UP = 3          /** BFD session state up */
};
typedef enum xnt_tl_bfd_state_e xnt_tl_bfd_state_t;

enum xnt_tl_bfd_nh_type_e
{
    XNT_TL_BFD_NH_TYPE_ROUTE = 0, /** BFD nexthop lookup with fib */
	XNT_TL_BFD_NH_TYPE_SR_POLICY,  /** BFD nexhtop lookup with srv6 sr policy */
	XNT_TL_BFD_NH_TYPE_REFLECT,   /** SBFD nexthop lookup with iloop port */
};
typedef enum xnt_tl_bfd_nh_type_e xnt_tl_bfd_nh_type_t;

struct xnt_tl_ipv6_bfd_session_s
{
    uint32_t local_discr;             /** [KEY] My discriminator */
    uint32_t local_flag;              /** Refer to xnt_tl_bfd_local_flag_t */
    uint8_t local_diag;               /** Local diagnostic code, refer to xnt_tl_bfd_diag_t */
    uint8_t local_state;              /** Local session state, refer to xnt_tl_bfd_state_t */
    uint8_t local_detect_mult;        /** Local detection interval multiplier, require 1-15 */
    uint16_t desired_min_tx_interval; /** Desired local min tx interval, require 1-1023 */
    uint8_t ttl;                      /** ip ttl */
    uint8_t cos;                      /** cos/dscp, range 0~7 */
    uint16_t bfd_src_port;            /** Source UDP port, require 49152-65535 */

    uint32_t remote_flag;              /** Refer to xnt_tl_bfd_remote_flag_t */
    uint32_t remote_discr;             /** Your discriminator */
    uint16_t required_min_rx_interval; /** Required remote min rx interval, require 1-1023 */
    uint8_t remote_diag;               /** Remote diagnostic code, refer to xnt_tl_bfd_diag_t */
    uint8_t remote_state;              /** Remote session state, refer to xnt_tl_bfd_state_t */
    uint8_t remote_detect_mult;        /** Remote detection interval multiplier, require 1-15 */

    xnt_tl_bfd_nh_type_t nh_type; /** BFD ip da lookup type */
    uint8_t strip_seg_len;        /** SRv6 BFD use for strip remote pkt srh header. */

    ipv6_addr_t ipv6_sa; /** IPv6 source address */
    ipv6_addr_t ipv6_da; /** IPv6 destination address */
    uint8_t vrf_id;      /** ip vrf id*/

	struct ctc_avl_tree* frr_session_tree;      /** frr_session avl tree*/
};
typedef struct xnt_tl_ipv6_bfd_session_s xnt_tl_ipv6_bfd_session_t;

enum xnt_tl_bfd_local_update_type_e
{
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_NONE = 0,        /** Update local update type none */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_SESSION_EN,      /** session enable */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_CC_EN,           /** BFD CC tx enable */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_COS_EXP,      /** Transmit tos/exp/dscp value */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_TIMER,        /** Update desired min tx interval & detection interval multiplier */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_ACTUAL_TX_TIMER, /** acutal tx interval */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_DIAG,            /** local diagnostic code */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_STATE,           /** local state, refer to xnt_tl_bfd_state_t */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_RX_TIMER,     /** Update desired min tx interval and detection interval multiplier ,
                                                     update required min rx interval and remote detection interval
                                                     multiplier */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_SESSION_ON_CPU,  /** If set, indicate local session is proc by software not by asic */
	XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_ADD,		  /** Add session for switch while state update */
	XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_DEL,		  /** Delete session for switch while state update */
    XNT_TL_BFD_LOCAL_UPDATE_TYPE_MAX
};
typedef enum xnt_tl_bfd_local_update_type_e xnt_tl_bfd_local_update_type_t;

enum xnt_tl_bfd_remote_update_type_e
{
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_NONE = 0,   /** None */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_SESSION_EN, /** Remote session enable */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_RX_TIMER, /** Update required min rx interval, can't update remote detection interval
                                               multiplier */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_ACTUAL_RX_TIMER, /** Acutal rx interval */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_STATE,           /** Remote session state, refer to xnt_tl_bfd_state_t */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_DISCR,           /** Remote session discriminator */
    XNT_TL_BFD_REMOTE_UPDATE_TYPE_MAX
};
typedef enum xnt_tl_bfd_remote_update_type_e xnt_tl_bfd_remote_update_type_t;

struct xnt_tl_ipv6_bfd_session_update_s
{
    uint32_t local_discr; /** [KEY] BFD local discr */
    uint8_t is_local;     /** Update bfd session local info or remote info */

    uint32_t update_type;  /** Refer to xnt_tl_bfd_local_update_type_t & xnt_tl_bfd_remote_update_type_t */
    uint32_t update_value; /** Update value */

    uint16_t tx_min_interval; /** BFD local min tx interval */
    uint8_t tx_detect_mult;   /** BFD local detection time multiplier */

    uint16_t rx_min_interval; /** BFD remote min rx interval */
    uint8_t rx_detect_mult;   /** BFD remote detection time multiplier */
};
typedef struct xnt_tl_ipv6_bfd_session_update_s xnt_tl_ipv6_bfd_session_update_t;

/* TWAMP 模块 */
enum xnt_tl_xwamp_err_e
{
    XNT_TL_TWAMP_E_NONE,
    XNT_TL_TWAMP_E_NO_MEM = -100,
    XNT_TL_TWAMP_E_CLIENT_NO_FOUND,
    XNT_TL_TWAMP_E_CLIENT_ALREADY_EXIST,
    XNT_TL_TWAMP_E_RESPONDER_NOT_FOUND,
    XNT_TL_TWAMP_E_RESPONDER_ALREADY_EXIST,
    XNT_TL_TWAMP_E_SENDER_ALREADY_START,
    XNT_TL_TWAMP_E_SENDER_ALREADY_STOP,
    XNT_TL_TWAMP_E_SRV6_SRC_IP_NOT_CONFIG,
    XNT_TL_TWAMP_E_FEATURE_NOT_SUPPORT,
    XNT_TL_TWAMP_E_SRC_PORT_ALREADY_IN_USE,
};
typedef enum xnt_tl_xwamp_err_e xnt_tl_xwamp_err_t;

enum xnt_tl_twamp_light_sender_mode_e
{
    XNT_TL_TWAMP_LIGHT_SENDER_MODE_CONTINUE = 0,
    XNT_TL_TWAMP_LIGHT_SENDER_MODE_PKT_CNT,
    XNT_TL_TWAMP_LIGHT_SENDER_MODE_DURATION,
};

#define XNT_TWAMP_LIGHT_SENDER_SEND_RATE_DEFAULT        10000
#define XNT_TWAMP_LIGHT_SENDER_SEND_IPG_DEFAULT         20
#define XNT_TWAMP_LIGHT_SENDER_SEND_TIMEOUT_DEFAULT     0

#define XNT_TWAMP_LIGHT_SENDER_DSCP_DEFAULT         0
#define XNT_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT  128

typedef enum xnt_tl_twamp_light_sender_mode_e xnt_tl_twamp_light_sender_mode_t;

enum xnt_tl_twamp_client_status_e
{
    XNT_TL_TWMAP_CLIENT_TEST_SESSION_STARTED,
};
typedef enum xnt_tl_twamp_client_status_e xnt_tl_twamp_client_status_t;

enum xnt_tl_twamp_link_type_e
{
    XNT_TL_TWAMP_LINK_TYPE_IPV4,
    XNT_TL_TWAMP_LINK_TYPE_IPV6,
    XNT_TL_TWAMP_LINK_TYPE_SRV6,
};
typedef enum xnt_tl_twamp_link_type_e xnt_tl_twamp_link_type_t;

struct xnt_tl_twamp_light_sender_config_s
{
    uint32_t session_id;

    xnt_tl_twamp_light_sender_mode_t mode;
    uint32_t pkt_cnt;
    uint32_t period;
    uint32_t rate;
    uint32_t ipg;
    uint8_t timeout;
};
typedef struct xnt_tl_twamp_light_sender_config_s xnt_tl_twamp_light_sender_config_t;

struct xnt_tl_twamp_light_sender_stats_s
{
    uint32_t session_id;

    uint64_t total_delay;
    uint64_t delay_average;
    uint64_t first_timestamp;
    uint64_t last_timestamp;
    uint64_t time_duration;
    uint64_t tx_packets;
    uint64_t rx_packets;
    uint64_t tx_bytes;
    uint64_t rx_bytes;
    uint64_t max_delay;
    uint64_t min_delay;
    uint64_t max_jitter;
    uint64_t min_jitter;
    uint64_t total_jitter;
    uint64_t avera_jitter;
    uint64_t frame_lost;
    uint64_t frame_lost_ratio;
    uint32_t tx_en;
};
typedef struct xnt_tl_twamp_light_sender_stats_s xnt_tl_twamp_light_sender_stats_t;

union xnt_tl_twamp_light_ip_add_u
{
    ip_addr_t ipv4;
    ipv6_addr_t ipv6;
};
typedef union xnt_tl_twamp_light_ip_add_u xnt_tl_twamp_light_ip_add_t;

struct xnt_tl_twamp_light_client_s
{
    uint32_t session_id;
    xnt_tl_twamp_link_type_t link_type;

    xnt_tl_twamp_light_ip_add_t sender_ip;
    xnt_tl_twamp_light_ip_add_t responder_ip;

    uint16_t sender_port;
    uint16_t responder_port;

    uint32_t padding_len;
    uint32_t dscp;

    ipv6_addr_t srv6_source;

    xnt_tl_twamp_client_status_t session_status;
};
typedef struct xnt_tl_twamp_light_client_s xnt_tl_twamp_light_client_t;

struct xnt_tl_twamp_light_responder_s
{
    uint32_t session_id;
    xnt_tl_twamp_link_type_t link_type;

    xnt_tl_twamp_light_ip_add_t local_ip;
    xnt_tl_twamp_light_ip_add_t remote_ip;

    uint16_t local_port;
    uint16_t remote_port;

    ipv6_addr_t srv6_source;
};
typedef struct xnt_tl_twamp_light_responder_s xnt_tl_twamp_light_responder_t;

/* 通知告警模块 */
enum xnt_tl_notify_level_e
{
    XNT_TL_NOTIFY_LEVEL_DEBUG = 0,
    XNT_TL_NOTIFY_LEVEL_INFO,
    XNT_TL_NOTIFY_LEVEL_WARN,
    XNT_TL_NOTIFY_LEVEL_ERR,
};
typedef enum xnt_tl_notify_level_e xnt_tl_notify_level_t;

enum xnt_tl_notify_event_e
{
    XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED = 0,
    XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT,
    XNT_TL_NOTIFY_EVENT_BFD_STATE_CHANGED,
};
typedef enum xnt_tl_notify_event_e xnt_tl_notify_event_t;

struct xnt_tl_notify_link_state_s
{
    uint8_t port_index;

    xnt_tl_port_link_state_t link_state;
};
typedef struct xnt_tl_notify_link_state_s xnt_tl_notify_link_state_t;
struct xnt_tl_notify_port_info_report_s
{
    uint8_t port_index;
    xnt_tl_port_info_t port_info;
};
typedef struct xnt_tl_notify_port_info_report_s xnt_tl_notify_port_stats_report_t;
struct xnt_tl_notify_bfd_state_s
{
    uint32_t local_discr;
    uint32_t remote_discr;

    uint8_t local_session_en;
    uint8_t remote_session_en;
    uint8_t cc_en;

    uint8_t local_state;
    uint8_t local_diag;
    uint8_t local_detect_mult;

    uint8_t remote_state;
    uint8_t remote_diag;
    uint8_t remote_detect_mult;

    uint16_t actual_tx_interval;
    uint16_t desired_min_tx_interval;

    uint16_t actual_rx_interval;
    uint16_t required_min_rx_interval;

    uint8_t single_hop;

    uint8_t first_pkt_rx;
    uint8_t mis_connect;
};
typedef struct xnt_tl_notify_bfd_state_s xnt_tl_notify_bfd_state_t;

struct xnt_tl_notify_info_s
{
    xnt_tl_notify_event_t event;
    xnt_tl_notify_level_t level;

    union {
        xnt_tl_notify_link_state_t link_state_changed;
        xnt_tl_notify_port_stats_report_t port_stats_report;
        xnt_tl_notify_bfd_state_t bfd_state_changed;
    } u;
};
typedef struct xnt_tl_notify_info_s xnt_tl_notify_info_t;

/* 报文收发模块 */
enum xnt_tl_packet_to_cpu_reason_e
{
    XNT_TL_PACKET_TO_CPU_REASON_IP_COPY_TO_CPU = 0,
    XNT_TL_PACKET_TO_CPU_REASON_IP_REDIRECT_TO_CPU,
    XNT_TL_PACKET_TO_CPU_REASON_BFD_LEARNING,
    XNT_TL_PACKET_TO_CPU_REASON_L3_PDU_ARP,
    XNT_TL_PACKET_TO_CPU_REASON_L3_PDU_ICMPV6, /* all icmpv6 pkt, except pkt dst ip is route-mac. */
    XNT_TL_PACKET_TO_CPU_REASON_IPV6_LINK_LOCAL,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX_DEFAULT,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX1,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX2,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX3,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX4,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX5,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX6,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX7,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX8,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX9,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX10,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX11,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX12,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX13,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX14,
    XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX15,
    XNT_TL_PACKET_TO_CPU_REASON_UNKNOWN = 0xFF
};
typedef enum xnt_tl_packet_to_cpu_reason_e xnt_tl_packet_to_cpu_reason_t;

enum xnt_tl_pkt_type_e
{
    XNT_TL_PKT_TYPE_ETHERNET,
    XNT_TL_PKT_TYPE_IP_OR_IPV6,
    XNT_TL_PKT_TYPE_IPV6,
    XNT_TL_PKT_TYPE_UNKNOWN
};
typedef enum xnt_tl_pkt_type_e xnt_tl_pkt_type_t;

struct xnt_tl_packet_rx_s
{
    uint8_t port_index; /** receive packet port */
    uint8_t pkt_type;   /** pkt buffer payload type, refer to xnt_tl_pkt_type_t */

    xnt_tl_packet_to_cpu_reason_t reason; /** packet to cpu reason */
    uint32_t len;                         /** packet buffer len */
    uint8_t *pkt;                         /** packet buffer */
};
typedef struct xnt_tl_packet_rx_s xnt_tl_packet_rx_t;

struct xnt_tl_packet_tx_s
{
    uint8_t port_index; /** assign packet send port */
    uint16_t vlan;      /** assign packet send vlan */
    uint32_t len;       /** packet buffer len */
    uint8_t *pkt;       /** packet buffer */
};
typedef struct xnt_tl_packet_tx_s xnt_tl_packet_tx_t;

struct xnt_tl_init_config_s
{
    bool sr_policy_use_default_vrf;
};
typedef struct xnt_tl_init_config_s xnt_tl_init_config_t;

/* CPU Traffic 模块 */
enum xnt_tl_cpu_traffic_port_l2pdu_action_e
{
    XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU,
    XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU,
    XNT_TL_L2PDU_ACTION_TYPE_FWD,
    XNT_TL_L2PDU_ACTION_TYPE_DISCARD,
    XNT_TL_L2PDU_ACTION_TYPE_MAX
};
typedef enum xnt_tl_cpu_traffic_port_l2pdu_action_e xnt_tl_cpu_traffic_port_l2pdu_action_t;

struct xnt_tl_cpu_traffic_l2hdr_proto_config_s
{
    uint32_t l2hdr_proto;                     /* pkt l2hdr proto (eth-type) */
    xnt_tl_packet_to_cpu_reason_t cpu_reason; /* refer to XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX */
};
typedef struct xnt_tl_cpu_traffic_l2hdr_proto_config_s xnt_tl_cpu_traffic_l2hdr_proto_config_t;

struct xnt_tl_cpu_traffic_port_config_s
{
    uint8_t port_index;
    uint32_t l2hdr_proto;
    xnt_tl_cpu_traffic_port_l2pdu_action_t action;
};
typedef struct xnt_tl_cpu_traffic_port_config_s xnt_tl_cpu_traffic_port_config_t;

/* ACL 模块 */
enum xnt_tl_direction_e
{
    XNT_TL_INGRESS,       /**< Ingress direction */
    XNT_TL_EGRESS,        /**< Egress direction */
    XNT_TL_BOTH_DIRECTION /**< Both Ingress and Egress direction */
};
typedef enum xnt_tl_direction_e xnt_tl_direction_t;

enum xnt_tl_acl_ipv4_key_flag_e
{
    XNT_TL_ACL_IPV4_KEY_FLAG_MAC_DA = 1U << 0,
    XNT_TL_ACL_IPV4_KEY_FLAG_MAC_SA = 1U << 1,
    XNT_TL_ACL_IPV4_KEY_FLAG_IP_SA = 1U << 2,
    XNT_TL_ACL_IPV4_KEY_FLAG_IP_DA = 1U << 3,
    XNT_TL_ACL_IPV4_KEY_FLAG_L4_PROTOCOL = 1U << 4,
    XNT_TL_ACL_IPV4_KEY_FLAG_L4_SRC_PORT = 1U << 5,
    XNT_TL_ACL_IPV4_KEY_FLAG_L4_DST_PORT = 1U << 6,
    XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE = 1U << 7,
    XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE = 1U << 8,
    XNT_TL_ACL_IPV4_KEY_FLAG_DSCP = 1U << 9,
};
typedef enum xnt_tl_acl_ipv4_key_flag_e xnt_tl_acl_ipv4_key_flag_t;

enum xnt_tl_acl_ipv6_key_flag_e
{
    XNT_TL_ACL_IPV6_KEY_FLAG_MAC_DA = 1U << 0,
    XNT_TL_ACL_IPV6_KEY_FLAG_MAC_SA = 1U << 1,
    XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA = 1U << 2,
    XNT_TL_ACL_IPV6_KEY_FLAG_IP_DA = 1U << 3,
    XNT_TL_ACL_IPV6_KEY_FLAG_L4_PROTOCOL = 1U << 4,
    XNT_TL_ACL_IPV6_KEY_FLAG_FLOW_LABEL = 1U << 5,
    XNT_TL_ACL_IPV6_KEY_FLAG_L4_SRC_PORT = 1U << 6,
    XNT_TL_ACL_IPV6_KEY_FLAG_L4_DST_PORT = 1U << 7,
    XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE = 1U << 8,
    XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE = 1U << 9,
    XNT_TL_ACL_IPV6_KEY_FLAG_DSCP = 1U << 10,
};
typedef enum xnt_tl_acl_ipv6_key_flag_e xnt_tl_acl_ipv6_key_flag_t;

enum xnt_tl_pbr_ipv4_key_flag_e
{
    XNT_TL_PBR_IPV4_KEY_FLAG_IP_SA = 1U << 0,       /** Valid IP-SA in IPv4 key */
    XNT_TL_PBR_IPV4_KEY_FLAG_IP_DA = 1U << 1,       /** Valid IP-DA in IPv4 key */
    XNT_TL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL = 1U << 2, /** Valid L4-Proto in IPv4 key */
    XNT_TL_PBR_IPV4_KEY_FLAG_L4_SRC_PORT =
        1U << 3, /** Depend on L4_PROTOCOL = TCP|UDP  Valid L4 source port in IPv4 key */
    XNT_TL_PBR_IPV4_KEY_FLAG_L4_DST_PORT =
        1U << 4, /** Depend on L4_PROTOCOL = TCP|UDP  Valid L4 destination port in IPv4 key */
    XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE = 1U << 5,
    XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE = 1U << 6,
    XNT_TL_PBR_IPV4_KEY_FLAG_DSCP = 1U << 7,
};
typedef enum xnt_tl_pbr_ipv4_key_flag_e xnt_tl_pbr_ipv4_key_flag_t;

enum xnt_tl_pbr_ipv6_key_flag_e
{
    XNT_TL_PBR_IPV6_KEY_FLAG_MAC_DA = 1U << 0,      /** Valid MAC-DA in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_MAC_SA = 1U << 1,      /** Valid MAC-SA in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_IP_SA = 1U << 2,       /** Valid IPv6-SA in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_IP_DA = 1U << 3,       /** Valid IPv6-DA in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_FLOW_LABEL = 1U << 4,  /** Valid IPv6 flow label in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL = 1U << 5, /** Valid L4-Protocol in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_L4_SRC_PORT =
        1U << 6, /**  Depend on L4_PROTOCOL = TCP|UDP Valid L4 source port in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_L4_DST_PORT =
        1U << 7, /**  Depend on L4_PROTOCOL = TCP|UDP Valid L4 destination port in IPv6 key */
    XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE = 1U << 8,
    XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE = 1U << 9,
    XNT_TL_PBR_IPV6_KEY_FLAG_DSCP = 1U << 10,
};
typedef enum xnt_tl_pbr_ipv6_key_flag_e xnt_tl_pbr_ipv6_key_flag_t;

struct xnt_tl_acl_ipv4_key_s
{
    uint32_t flag; /** refer to xnt_tl_acl_ipv4_key_flag_t */

    uint32_t ip_sa;
    uint32_t ip_sa_mask;
    uint32_t ip_da;
    uint32_t ip_da_mask;

    uint16_t l4_src_port_0;
    uint16_t l4_src_port_1;
    uint8_t l4_src_port_use_mask; /** Use mask instead of range*/

    uint16_t l4_dst_port_0;
    uint16_t l4_dst_port_1;
    uint8_t l4_dst_port_use_mask; /** Use mask instead of range*/

    uint8_t l4_protocol;
    uint8_t l4_protocol_mask;

    mac_addr_t mac_sa;
    mac_addr_t mac_sa_mask;
    mac_addr_t mac_da;
    mac_addr_t mac_da_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;

    uint8_t dscp;      /** DSCP */
    uint8_t dscp_mask;  /** DSCP mask*/
};
typedef struct xnt_tl_acl_ipv4_key_s xnt_tl_acl_ipv4_key_t;

struct xnt_tl_acl_ipv6_key_s
{
    uint32_t flag; /** refer to xnt_tl_acl_ipv6_key_flag_t */

    ipv6_addr_t ip_sa;
    ipv6_addr_t ip_sa_mask;
    ipv6_addr_t ip_da;
    ipv6_addr_t ip_da_mask;

    uint16_t l4_src_port_0;
    uint16_t l4_src_port_1;
    uint8_t l4_src_port_use_mask; /** Use mask instead of range*/

    uint16_t l4_dst_port_0;
    uint16_t l4_dst_port_1;
    uint8_t l4_dst_port_use_mask; /** Use mask instead of range*/

    uint32_t flow_label;
    uint32_t flow_label_mask;

    uint8_t l4_protocol;
    uint8_t l4_protocol_mask;

    mac_addr_t mac_sa;
    mac_addr_t mac_sa_mask;
    mac_addr_t mac_da;
    mac_addr_t mac_da_mask;

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;

    uint8_t dscp;      /** DSCP */
    uint8_t dscp_mask;  /** DSCP mask*/
};
typedef struct xnt_tl_acl_ipv6_key_s xnt_tl_acl_ipv6_key_t;

struct xnt_tl_pbr_ipv4_key_s
{
    uint32_t flag; /** refer to xnt_tl_pbr_ipv4_key_flag_t */

    uint32_t ip_sa;      /** IP-SA */
    uint32_t ip_sa_mask; /** IP-SA mask */
    uint32_t ip_da;      /** IP-DA */
    uint32_t ip_da_mask; /** IP-DA mask */

    uint16_t l4_src_port_0;       /** Layer 4 source port.Min/Data */
    uint16_t l4_src_port_1;       /** Layer 4 source port.Max/Mask */
    uint8_t l4_src_port_use_mask; /** Use mask instead of range*/

    uint16_t l4_dst_port_0;       /** Layer 4 dest port */
    uint16_t l4_dst_port_1;       /** Layer 4 dest port */
    uint8_t l4_dst_port_use_mask; /** Use mask instead of range*/

    uint8_t dscp;      /** DSCP */
    uint8_t dscp_mask; /** DSCP mask*/

    uint8_t l4_protocol;      /** Layer 4 protocol */
    uint8_t l4_protocol_mask; /** Layer 4 protocol mask*/

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;
};
typedef struct xnt_tl_pbr_ipv4_key_s xnt_tl_pbr_ipv4_key_t;

struct xnt_tl_pbr_ipv6_key_s
{
    uint32_t flag; /** refer to xnt_tl_pbr_ipv6_key_flag_t */

    ipv6_addr_t ip_sa;      /** IPv6-SA */
    ipv6_addr_t ip_sa_mask; /** IPv6-SA mask */
    ipv6_addr_t ip_da;      /** IPv6-DA */
    ipv6_addr_t ip_da_mask; /** IPv6-DA mask */

    uint16_t l4_src_port_0;       /** Layer 4 source port.Min/Data */
    uint16_t l4_src_port_1;       /** Layer 4 source port.Max/Mask */
    uint8_t l4_src_port_use_mask; /** Use mask instead of range*/

    uint16_t l4_dst_port_0;       /** Layer 4 dest port */
    uint16_t l4_dst_port_1;       /** Layer 4 dest port */
    uint8_t l4_dst_port_use_mask; /** Use mask instead of range. */

    uint32_t flow_label;      /** Flow label */
    uint32_t flow_label_mask; /** Flow label */

    uint8_t l4_protocol;      /** Layer 4 protocol */
    uint8_t l4_protocol_mask; /** Layer 4 protocol mask*/

    mac_addr_t mac_sa;      /** MAC-SA */
    mac_addr_t mac_sa_mask; /** MAC-SA mask */
    mac_addr_t mac_da;      /** MAC-DA */
    mac_addr_t mac_da_mask; /** MAC-DA mask */

    uint8  icmp_type;
    uint8  icmp_type_mask;
    uint8  icmp_code;
    uint8  icmp_code_mask;

	uint8_t dscp;      /** DSCP */
    uint8_t dscp_mask;  /** DSCP mask*/
};
typedef struct xnt_tl_pbr_ipv6_key_s xnt_tl_pbr_ipv6_key_t;

enum xnt_tl_acl_key_type_e
{
    XNT_TL_ACL_KEY_IPV4,
    XNT_TL_ACL_KEY_IPV6,
    XNT_TL_ACL_KEY_IPV4_PBR,
    XNT_TL_ACL_KEY_IPV6_PBR,
    XNT_TL_ACL_KEY_NUM
};
typedef enum xnt_tl_acl_key_type_e xnt_tl_acl_key_type_t;

struct xnt_tl_acl_key_s
{
    xnt_tl_acl_key_type_t type;

    union {
        xnt_tl_acl_ipv4_key_t ipv4_key;
        xnt_tl_acl_ipv6_key_t ipv6_key;
        xnt_tl_pbr_ipv4_key_t ipv4_pbr_key;
        xnt_tl_pbr_ipv6_key_t ipv6_pbr_key;
    } u;
};
typedef struct xnt_tl_acl_key_s xnt_tl_acl_key_t;

enum xnt_tl_acl_action_flag_e
{
    XNT_TL_ACL_ACTION_FLAG_DISCARD = 1U << 0,           /** if not set mean permit */
    XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH = 1U << 1,    /** use for pbr assign output ipv4 address */
    XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH = 1U << 2,    /** use for pbr assign output ipv6 address */
    XNT_TL_ACL_ACTION_FLAG_REDIRECT = 1U << 3,
    XNT_TL_ACL_ACTION_FLAG_MICRO_FLOW_POLICER = 1U << 4,
};
typedef enum xnt_tl_acl_action_flag_e xnt_tl_acl_action_flag_t;

struct xnt_tl_acl_action_s
{
    uint64_t flag; /** refer to xnt_tl_acl_action_flag_t */

    uint16_t vrf_id;
    ip_addr_t ipv4_nexthop;
    ipv6_addr_t ipv6_nexthop;
    uint8 port;
    uint16 micro_policer_id;
};
typedef struct xnt_tl_acl_action_s xnt_tl_acl_action_t;

struct xnt_tl_acl_entry_s
{
    uint32_t entry_id; /** range 0 ~ 0xFFFF */

    xnt_tl_acl_key_t key;
    xnt_tl_acl_action_t action;

    uint32_t priority; /* 0 ~ 0xFFFFFFFF, 0 is max priority. */
};
typedef struct xnt_tl_acl_entry_s xnt_tl_acl_entry_t;

enum xnt_tl_acl_group_type_e
{
    XNT_TL_ACL_GROUP_TYPE_IPV4,
    XNT_TL_ACL_GROUP_TYPE_IPV6,
    XNT_TL_ACL_GROUP_TYPE_IPV4_PBR,
    XNT_TL_ACL_GROUP_TYPE_IPV6_PBR
};
typedef enum xnt_tl_acl_group_type_e xnt_tl_acl_group_type_t;

struct xnt_tl_acl_group_info_s
{
    uint32_t group_id; /** range 0 ~ 0xFFFF */

    xnt_tl_acl_group_type_t type;

    xnt_tl_direction_t dir;

    uint8_t class_id; /* range 0 ~ 0xFF */
};
typedef struct xnt_tl_acl_group_info_s xnt_tl_acl_group_info_t;


struct xnt_tl_subif_l3if_s
{
    uint8   l3if_type;
    uint32  gport;
    uint16  vlan_id;
    uint16 l3ifid;
};
typedef struct xnt_tl_subif_l3if_s  xnt_tl_subif_l3if_t;

enum xnt_tl_mirror_dir_e
{
    XNT_TL_MIRROR_DIR_INGRESS,        /**< Ingress direction */
    XNT_TL_MIRROR_DIR_EGRESS,         /**< Egress direction */
    XNT_TL_MIRROR_DIR_BOTH_DIRECTION  /**< Both Ingress and Egress direction */
};
typedef enum xnt_tl_mirror_dir_e xnt_tl_mirror_dir_t;


/* VLAN 模块 */
/*
    vlan成员口 配置
*/
int xnt_tl_vlan_member_add(uint16_t vlan, uint8_t port_index);
int xnt_tl_vlan_member_del(uint16_t vlan, uint8_t port_index);
int xnt_tl_vlan_member_get(uint16_t vlan, xnt_tl_vlan_info_t *vlan_info);

/*
    使能/关闭 vlan接口三层转发功能
*/
int xnt_tl_vlan_if_l3_enable(uint16_t vlan, uint8_t vrf);
int xnt_tl_vlan_if_l3_disable(uint16_t vlan);

/*
    vlan子接口sub_if配置
*/

int xnt_tl_subif_add (uint8_t port_index, uint16_t vlan, uint8_t vrf_id);
int xnt_tl_subif_del(uint8_t port_index, uint16_t vlan, uint8_t vrf_id);
int xnt_tl_subif_mtu_set(uint8 port_index, uint16_t vlan, uint32 mtu);
int xnt_tl_subif_ip_add_del(int8_t port_index, ip_addr_t ip_addr, uint8 mask_len, uint16_t vlan, uint8 vrf_id, bool enable);
int xnt_tl_subif_ipv6_add_del (int8_t port_index, ipv6_addr_t ip_addr, uint16_t vlan, uint8 mask_len,uint8 vrf_id, bool enable);
int xnt_tl_subif_get(uint8_t port_index, uint16_t vlan, xnt_tl_subif_l3if_t *subif);


/* 端口配置模块 */
/*
    配置端口属性
*/
int xnt_tl_port_config_set(uint8_t port_index, xnt_tl_port_config_t *config);
int xnt_tl_port_config_get(uint8_t port_index, xnt_tl_port_info_t *port_info);
int xnt_tl_port_stats_clear(uint8 port_index);
int xnt_tl_port_l3_switch_enable_set(uint8 port_index, bool enable);
int xnt_tl_port_vlan_mode_set(uint8 port_index, uint8 vlan_mode, uint32 vlan_id);
int xnt_tl_port_speed_set(uint8 port_index, uint8 speed_mode);
int xnt_tl_port_duplex_set(uint8 port_index, uint8 duplex);
int xnt_tl_port_l3_switch_enable_set(uint8 port_index, bool enable);
int xnt_tl_port_vlan_mode_set(uint8 port_index, uint8 vlan_mode, uint32 vlan_id);
int xnt_tl_port_speed_set(uint8 port_index, uint8 speed_mode);
int xnt_tl_port_duplex_set(uint8 port_index, uint8 duplex);
int xnt_tl_port_mtu_set(uint8 port_index, uint32 mtu);
int xnt_tl_port_auto_negotiation_set(uint8 port_index, bool enable);
int xnt_tl_port_admin_down_set(uint8 port_index, bool enable);
int xnt_tl_port_vrf_set(uint8 port_index, uint16 vrf_id);
int xnt_tl_port_route_mac_set(uint8 port_index, mac_addr_t route_mac);

/* Trunk链路聚合模块 */
/*
    创建trunk聚合组
*/
int xnt_tl_linkagg_group_create(xnt_tl_linkagg_group_t *linkagg_group);
int xnt_tl_linkagg_group_destroy(uint8_t tid);
int xnt_tl_linkagg_group_get(xnt_tl_linkagg_group_t *linkagg_group);

/*
    添加/删除 聚合组成员
*/
int xnt_tl_linkagg_group_add_port(uint8_t tid, uint8_t port_index);
int xnt_tl_linkagg_group_remove_port(uint8_t tid, uint8_t port_index);
int xnt_tl_linkagg_group_mtu_set(uint8 tid, uint32 mtu);
int xnt_tl_linkagg_group_get_ports(uint8_t tid, uint32_t *port_cnt, uint8_t *port_index);
int xnt_tl_linkagg_if_config_get(uint8 tid, xnt_tl_port_info_t *agg_if_info);

/*
    设置链路聚合负载分担类型
*/
int xnt_tl_linkagg_group_global_load_balance_set(xnt_tl_agg_load_balance_t load_balance);
int xnt_tl_linkagg_group_global_load_balance_get(xnt_tl_agg_load_balance_t *load_balance);

/* IPv4路由模块 */
/*
    配置进入非vrf0的路由
*/
void xnt_tl_iloop_vrfen_set(uint32 value);

/*
    配置 ipv4 arp
*/
int xnt_tl_ipv4_arp_add(xnt_tl_ipv4_arp_entry_t *arp);
int xnt_tl_ipv4_arp_del(ip_addr_t ip_addr, uint8_t vrf_id);
int xnt_tl_ipv4_arp_set(xnt_tl_ipv4_arp_entry_t *arp);
int xnt_tl_ipv4_arp_get(xnt_tl_ipv4_arp_entry_t *arp);
int xnt_tl_ipv4_arp_gets(xnt_tl_ipv4_arp_entry_t *arp, uint32_t *count);

/*
    配置 ipv4 fib
*/
int xnt_tl_ipv4_fib_add(xnt_tl_ipv4_fib_entry_t *fib);
int xnt_tl_ipv4_fib_del(uint8_t vrf, ip_addr_t ip_da, uint8_t mask_len);
int xnt_tl_ipv4_fib_set(xnt_tl_ipv4_fib_entry_t *fib);
int xnt_tl_ipv4_fib_get(xnt_tl_ipv4_fib_entry_t *fib);
int xnt_tl_ipv4_fib_gets(xnt_tl_ipv4_fib_entry_t *fib, uint32_t *count);

/* IPv6路由模块 */
/*
    配置 ipv6 NDP
*/
int xnt_tl_ipv6_ndp_add(xnt_tl_ipv6_ndp_entry_t *ndp);
int xnt_tl_ipv6_ndp_del(uint8_t vrf_id, ipv6_addr_t ip_addr);
int xnt_tl_ipv6_ndp_set(xnt_tl_ipv6_ndp_entry_t *ndp);
int xnt_tl_ipv6_ndp_get(xnt_tl_ipv6_ndp_entry_t *ndp);
int xnt_tl_ipv6_ndp_gets(xnt_tl_ipv6_ndp_entry_t *ndp, uint32_t *count);

/*
    配置 ipv6 fib
*/
int xnt_tl_ipv6_fib_add(xnt_tl_ipv6_fib_entry_t *fib);
int xnt_tl_ipv6_fib_del(uint8_t vrf, ipv6_addr_t ipv6_da, uint8_t mask_len);
int xnt_tl_ipv6_fib_set(xnt_tl_ipv6_fib_entry_t *fib);
int xnt_tl_ipv6_fib_get(xnt_tl_ipv6_fib_entry_t *fib);
int xnt_tl_ipv6_fib_gets(xnt_tl_ipv6_fib_entry_t *fib, uint32_t *count);


/* ECMP模块 */
/*
    配置 ecmp
*/
int xnt_tl_ecmp_add(uint32 ecmp_nhid, uint8_t type, ipv6_addr_t *bsid_arr, uint8_t count);
int xnt_tl_ecmp_del(uint32 ecmp_nhid);
int xnt_tl_ecmp_nh_addr_ipv4_add(uint32 ecmp_nhid, uint16_t vrfid, ip_addr_t *addr_arr, uint8_t count);
int xnt_tl_ecmp_nh_addr_ipv6_add(uint32 ecmp_nhid, uint16_t vrfid, ipv6_addr_t *addr_arr, uint8_t count);
int xnt_tl_ecmp_nh_addr_del(uint32 ecmp_nhid);

int xnt_tl_buffer_ipv4_fib_ecmp_add(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);
int xnt_tl_buffer_ipv4_fib_ecmp_del(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len);
int xnt_tl_buffer_ipv6_fib_ecmp_add(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);
int xnt_tl_buffer_ipv6_fib_ecmp_del(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len);

int xnt_tl_srv6_port_sid_forward_enable(uint8 port_index);
int xnt_tl_srv6_port_sid_forward_disable(uint8 port_index);

/* SRv6模块 */
/*
    配置 srv6 SID
*/
int xnt_tl_srv6_sid_entry_add(xnt_tl_srv6_sid_entry_t *sid_entry);
int xnt_tl_srv6_sid_entry_del(ipv6_addr_t sid, ipv6_addr_t sid_mask);
int xnt_tl_srv6_sid_entry_set(xnt_tl_srv6_sid_entry_t *sid_entry);
int xnt_tl_srv6_sid_entry_get(xnt_tl_srv6_sid_entry_t *sid_entry);
int xnt_tl_srv6_sid_entry_gets(xnt_tl_srv6_sid_entry_t *sid_entry, uint32_t *count);

/*
    配置 srv6 SR Policy
*/
int xnt_tl_srv6_sr_policy_entry_add(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
int xnt_tl_srv6_sr_policy_entry_del(ipv6_addr_t bsid);
int xnt_tl_srv6_sr_policy_entry_set(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
int xnt_tl_srv6_sr_policy_entry_get(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
int xnt_tl_srv6_sr_policy_entry_gets(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry, uint32_t *count);

/* QOS模块 */
/*
    qos domain 模板创建
*/
int xnt_tl_qos_domain_set(xnt_tl_qos_domain_map_t *domain);
int xnt_tl_qos_domain_set_default();


/*
    在接口 应用 qos domain 模板 和 qos 工作类型(cos/dscp)
*/
int xnt_tl_qos_port_priority_map_set(uint8 port_index, uint32 domain_id, xnt_tl_qos_trust_type_t type, uint8 dscp_select_map);


/*
    qos queue drop 模板创建
*/
int xnt_tl_qos_wred_profile_add(xnt_tl_qos_wred_profile_t *wred_profile);
int xnt_tl_qos_wred_profile_del(char *profile_name);
int xnt_tl_qos_wred_profile_get(xnt_tl_qos_wred_profile_t *wred_profile);

/*
    qos flow queue 模板创建
*/
int xnt_tl_qos_queue_profile_add(char *profile_name);
int xnt_tl_qos_queue_profile_set(char *profile_name, uint8_t queue_id, xnt_tl_qos_queue_info_t *queue_cfg);
int xnt_tl_qos_queue_profile_del(char *profile_name);
int xnt_tl_qos_queue_profile_get(xnt_tl_qos_flow_queue_profile_t *queue_profile);

/*
    在接口 应用 qos flow queue 模板
*/
int xnt_tl_qos_port_queue_apply_profile(uint8_t port_index, char *profile_name);
int xnt_tl_qos_port_queue_unapply_profile(uint8_t port_index);
int xnt_tl_qos_port_queue_apply_info_get(xnt_tl_qos_port_queue_t *port_queue);

/*
    在接口 应用 qos shape 模板
*/
int32 xnt_tl_qos_port_shape_set(xnt_tl_qos_port_shape_t *port_shape);
int32 xnt_tl_qos_port_shape_get(xnt_tl_qos_port_shape_t *port_shape);

/*
    qos flow policer 模板创建
*/
int32 xnt_tl_qos_flow_policer_add(xnt_tl_qos_policer_t *qos_policer);
int32 xnt_tl_qos_flow_policer_del(xnt_tl_qos_policer_t *qos_policer);
int32 xnt_tl_qos_flow_policer_get(xnt_tl_qos_policer_t *qos_policer);

/* BFD模块 */
int xnt_tl_bfd_ipv6_session_add(xnt_tl_ipv6_bfd_session_t *session_info);
int xnt_tl_bfd_ipv6_session_del(uint32_t local_discr);
int xnt_tl_bfd_ipv6_session_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info);
int xnt_tl_bfd_ipv6_session_frr_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info);
int xnt_tl_bfd_ipv6_session_get(xnt_tl_ipv6_bfd_session_t *session_info);
int xnt_tl_bfd_ipv6_session_gets(xnt_tl_ipv6_bfd_session_t *session_info, uint32_t *count);

/* TWAMP模块 */
#if 0
/** NO SUPPORT */
int xnt_tl_twamp_sender_add(xnt_tl_twamp_sender_t *twamp_sender);
int xnt_tl_twamp_sender_del(uint8_t session_num);
int xnt_tl_twamp_sender_get(xnt_tl_twamp_sender_t *twamp_sender);
int xnt_tl_twamp_sender_gets(xnt_tl_twamp_sender_t *twamp_sender, uint32_t *conut);
int xnt_tl_twamp_sender_stats_get(xnt_tl_twamp_sender_stats_t *twamp_stats);

int xnt_tl_twamp_sender_enable(uint8_t session_num);
int xnt_tl_twamp_sender_disable(uint8_t session_num);

int xnt_tl_twamp_receiver_add(xnt_tl_twamp_receiver_t *twamp_receiver);
int xnt_tl_twamp_receiver_del(uint8_t session_num);
int xnt_tl_twamp_receiver_get(xnt_tl_twamp_receiver_t *twamp_receiver);
int xnt_tl_twamp_receiver_gets(xnt_tl_twamp_receiver_t *twamp_receiver, uint32_t *count);
#endif

/*
    通知告警模块
*/

typedef int (*XNT_TL_NOTIFY_CALLBACK)(xnt_tl_notify_info_t *notify_info);
int xnt_tl_notify_receive_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb);
int xnt_tl_notify_port_stats_report_timer_set(uint32_t interval);

/*
    报文收发模块
*/
int xnt_tl_packet_tx(xnt_tl_packet_tx_t *tx);

typedef int (*XNT_TL_PKT_RX_CALLBACK)(xnt_tl_packet_rx_t *rx);

int xnt_tl_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb);

/*
    CPU Traffic 模块
*/
int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_add(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config);
int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_del(uint32_t l2hdr_proto);
int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_get(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config);
int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_gets(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config, uint32_t *count);

int xnt_tl_cpu_traffic_l2hdr_proto_port_action_add(xnt_tl_cpu_traffic_port_config_t *config);
int xnt_tl_cpu_traffic_l2hdr_proto_port_action_del(uint8_t port_index, uint32_t l2hdr_proto);
int xnt_tl_cpu_traffic_l2hdr_proto_port_action_get(xnt_tl_cpu_traffic_port_config_t *config);
int xnt_tl_cpu_traffic_l2hdr_proto_port_action_gets(xnt_tl_cpu_traffic_port_config_t *config, uint32_t *count);

/*
    ACL 模块
*/
int xnt_tl_acl_entry_add(uint32_t group_id, xnt_tl_acl_entry_t *entry);
int xnt_tl_acl_entry_del(uint32_t entry_id);
int xnt_tl_acl_entry_install(uint32_t entry_id);
int xnt_tl_acl_entry_uninstall(uint32_t entry_id);
int xnt_tl_acl_entry_entry_get(xnt_tl_acl_entry_t *entry);
int xnt_tl_acl_entry_entry_gets(xnt_tl_acl_entry_t *entry, uint32_t *count);
int xnt_tl_acl_group_add(xnt_tl_acl_group_info_t *group);
int xnt_tl_acl_group_del(uint32_t group_id);
int xnt_tl_acl_group_get(xnt_tl_acl_group_info_t *group);
int xnt_tl_acl_group_gets(xnt_tl_acl_group_info_t *group, uint32_t *count);
int xnt_tl_acl_group_entry_get(uint32_t group_id, xnt_tl_acl_entry_t *entry, uint32_t *count);
int xnt_tl_acl_group_install(uint32_t group_id);
int xnt_tl_acl_group_uninstall(uint32_t group_id);
int xnt_tl_acl_port_ipv4_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t class_id);
int xnt_tl_acl_port_ipv4_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir);
int xnt_tl_acl_port_ipv4_lookup_get(uint8_t port_index, xnt_tl_direction_t dir, bool *enable, uint8_t *class_id);
int xnt_tl_acl_port_ipv6_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t class_id);
int xnt_tl_acl_port_ipv6_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir);
int xnt_tl_acl_port_ipv6_lookup_get(uint8_t port_index, xnt_tl_direction_t dir, bool *enable, uint8_t *class_id);
int xnt_tl_acl_action_field_flow_policer_add(uint32 entry_id, uint16_t policer_id);
int xnt_tl_acl_action_field_flow_policer_del(uint32 entry_id);
int xnt_tl_acl_action_field_color_priority_add(uint32 entry_id, uint16_t color, uint16_t prioriry);
int xnt_tl_acl_action_field_color_priority_del(uint32 entry_id);

/*
    PBR 模块
*/
int xnt_tl_pbr_port_ipv4_lookup_enable(uint8_t port_index, uint8_t class_id);
int xnt_tl_pbr_port_ipv4_lookup_disable(uint8_t port_index);
int xnt_tl_pbr_port_ipv4_lookup_get(uint8_t port_index, bool *enable, uint8_t *class_id);
int xnt_tl_pbr_port_ipv6_lookup_enable(uint8_t port_index, uint8_t class_id);
int xnt_tl_pbr_port_ipv6_lookup_disable(uint8_t port_index);
int xnt_tl_pbr_port_ipv6_lookup_get(uint8_t port_index, bool *enable, uint8_t *class_id);

/* 镜像模块 */
/* 
    设置端口镜像1：1模式
*/
int xnt_tl_mirror_src_port_en_add(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);
int xnt_tl_mirror_src_port_en_del(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);
int xnt_tl_mirror_dst_port_en_add(uint8_t port_index, uint8 session_id);
int xnt_tl_mirror_dst_port_en_del(uint8 session_id);
int xnt_tl_mirror_info_getall(uint8 lchip);
/*
    配置设备route-mac
*/
int xnt_tl_device_route_mac_set(mac_addr_t route_mac);
int xnt_tl_device_route_mac_get(mac_addr_t route_mac);

int xnt_tl_replace_dscp_enable(bool enable);

/* 
    TWAMP
*/
    int xnt_tl_twamp_light_client_add(xnt_tl_twamp_light_client_t *twamp_client);
    int xnt_tl_twamp_light_client_del(uint32 session_id);
    int xnt_tl_twamp_light_sender_start(xnt_tl_twamp_light_sender_config_t *twamp_sender);
    int xnt_tl_twamp_light_sender_stop(uint32 session_id);
    int xnt_tl_twamp_light_responder_add(xnt_tl_twamp_light_responder_t *twamp_responder);
    int xnt_tl_twamp_light_responder_del(uint8 session_id);
    int xnt_tl_twamp_client_get(uint32 session_id, xnt_tl_twamp_light_client_t *client, xnt_tl_twamp_light_sender_config_t *sender_config);
    int xnt_tl_twamp_responder_get(uint32 session_id, xnt_tl_twamp_light_responder_t *responder);
    int xnt_tl_twamp_sender_stats_get(uint32 session_id, xnt_tl_twamp_light_sender_stats_t *sender_stats);
    int xnt_tl_twamp_sender_stats_clear(uint32 session_id);

int xnt_tl_sdk_init(xnt_tl_init_config_t *init_config);

#endif
