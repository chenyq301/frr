#ifndef XNT_TL_API_H
#define XNT_TL_API_H

/* 规格 */
#define XNT_TL_MAX_SRV6_SEGMENT_LEN 8

#define XNT_TL_MAX_STR_LEN 20

#define XNT_TL_MAX_VLAN_MEMBER 255

#define XNT_TL_E_NONE 0

/* VLAN 模块 */
enum xnt_tl_vlan_mode_e
{
    XNT_TL_VLAN_MODE_ACCESS,
    XNT_TL_VLAN_MODE_TRUNK
};
typedef enum xnt_tl_vlan_mode_e xnt_tl_vlan_mode_t;

struct xnt_tl_vlan_info_s
{
    bool l3_switch_en;
    uint32_t member_port[XNT_TL_MAX_VLAN_MEMBER];
    uint32_t member_port_cnt;
};
typedef struct xnt_tl_vlan_info_s xnt_tl_vlan_info_t;

/* 端口配置模块 */
enum xnt_tl_port_duplex_mode_e
{
    XNT_TL_PORT_DUPLEX_MODE_HALF,
    XNT_TL_PORT_DUPLEX_MODE_FULL
};
typedef enum xnt_tl_port_duplex_mode_e xnt_tl_port_duplex_mode_t;

enum xnt_tl_port_speed_e
{
    XNT_TL_PORT_SPEED_10M,
    XNT_TL_PORT_SPEED_100M,
    XNT_TL_PORT_SPEED_1G,
    XNT_TL_PORT_SPEED_2G5,
    XNT_TL_PORT_SPEED_5G,
    XNT_TL_PORT_SPEED_10G,
};
typedef enum xnt_tl_port_speed_e xnt_tl_port_speed_t;

enum xnt_tl_port_link_mode_e
{
    XNT_TL_PORT_LINK_MODE_BRIDGE,
    XNT_TL_PORT_LINK_MODE_ROUTE
};
typedef enum xnt_tl_port_link_mode_e xnt_tl_port_link_mode_t;

struct xnt_tl_port_bridge_config_s
{
    xnt_tl_vlan_mode_t vlan_mode;
    uint16_t default_vlan;
};
typedef struct xnt_tl_port_bridge_config_s xnt_tl_port_bridge_config_t;

struct xnt_tl_port_route_config_s
{
    uint8_t vrf;
    mac_addr_t route_mac;
};
typedef struct xnt_tl_port_route_config_s xnt_tl_port_route_config_t;

enum xnt_tl_port_link_state_e
{
    XNT_TL_PORT_LINK_STATE_DOWN,
    XNT_TL_PORT_LINK_STATE_UP,
};
typedef enum xnt_tl_port_link_state_e xnt_tl_port_link_state_t;

struct xnt_tl_port_stats_info_s
{
    uint64_t rx_count;
    uint64_t rx_byte;
    uint64_t tx_count;
    uint64_t tx_byte;
    uint64_t crc_count;
    uint64_t error_count;
};
typedef struct xnt_tl_port_stats_info_s xnt_tl_port_stats_info_t;

struct xnt_tl_port_config_s
{
    xnt_tl_port_link_mode_t link_mode;

    bool admin_down;

    bool auto_negotiation;

    xnt_tl_port_duplex_mode_t duplex_mode;

    xnt_tl_port_speed_t speed;

    uint16_t mtu;

    bool stats_en;

    union
    {
        xnt_tl_port_bridge_config_t bridge_config;
        xnt_tl_port_route_config_t route_config;
    } u;

    char description[XNT_TL_MAX_STR_LEN];
};
typedef struct xnt_tl_port_config_s xnt_tl_port_config_t;

struct xnt_tl_port_info_s
{
    xnt_tl_port_config_t prot_config;
    xnt_tl_port_stats_info_t stats_info;
    xnt_tl_port_link_state_t link_state;
};
typedef struct xnt_tl_port_info_s xnt_tl_port_info_t;

/* Trunk链路聚合模块 */
struct xnt_tl_linkagg_group_s
{
    uint8_t tid;
    uint8_t port_index;
};
typedef struct xnt_tl_linkagg_group_s xnt_tl_linkagg_group_t;

/* IPv4路由模块 */
enum xnt_tl_fib_entry_type_e
{
    XNT_TL_FIB_ENTRY_TYPE_DEFAULT,
    XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY,
};
typedef enum xnt_tl_fib_entry_type_e xnt_tl_fib_entry_type_t;

enum xnt_tl_fib_flag_e
{
    XNT_TL_FIB_FLAG_COPY_TO_CPU = (1U << 0),
    XNT_TL_FIB_FLAG_REDIRECT_TO_CPU = (1U << 1),

};
typedef enum xnt_tl_fib_flag_e xnt_tl_fib_flag_t;

struct xnt_tl_ipv4_arp_entry_s
{
    ip_addr_t ip_addr;

    mac_addr_t mac; // 报文目的mac
    uint8_t port_index;
    uint16_t vlan; // 如果指定vlan, vlan必须使能三层转发功能
    uint8_t vrf;
};
typedef struct xnt_tl_ipv4_arp_entry_s xnt_tl_ipv4_arp_entry_t;

struct xnt_tl_ipv4_fib_entry_s
{
    ip_addr_t ip_da; /** IPv4 destination address */
    uint8_t masklen;   /** Mask length of destination */

    uint32_t flag; /** refer to xnt_tl_fib_flag_t */

    uint8_t vrf;

    xnt_tl_fib_entry_type_t type;

    union
    {
        ip_addr_t nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;  /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } u;
};
typedef struct xnt_tl_ipv4_fib_entry_s xnt_tl_ipv4_fib_entry_t;

/* IPv6路由模块 */
struct xnt_tl_ipv6_ndp_entry_s
{
    ipv6_addr_t ipv6_addr;

    mac_addr_t mac;
    uint8_t port_index;
    uint16_t vlan;
    uint8_t vrf;
};
typedef struct xnt_tl_ipv6_ndp_entry_s xnt_tl_ipv6_ndp_entry_t;

struct xnt_tl_ipv6_fib_entry_s
{
    ipv6_addr_t ipv6_da; /** IPv4 destination address */
    uint8_t masklen;       /** Mask length of destination */

    uint32_t flag; /** refer to xnt_tl_fib_flag_t */

    uint8_t vrf;

    xnt_tl_fib_entry_type_t type;

    union
    {
        ipv6_addr_t nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;    /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } u;
};
typedef struct xnt_tl_ipv6_fib_entry_s xnt_tl_ipv6_fib_entry_t;

struct xnt_tl_arp_entry_s
{
    uint32_t afi;

    union
    {
        ip_addr_t ipv4_addr;
        ipv6_addr_t ipv6_addr;
    } u;

    mac_addr_t mac;
    uint8_t port_index;
    uint16_t vlan;
    uint8_t vrf;
};
typedef struct xnt_tl_arp_entry_s xnt_tl_arp_entry_t;

struct xnt_tl_fib_entry_s
{
    uint32_t afi;

    union
    {
        ip_addr_t ipv4_da;
        ipv6_addr_t ipv6_da;
    } ip_da;

    uint8_t masklen; /** Mask length of destination */

    uint32_t flag; /** refer to xnt_tl_fib_flag_t */

    uint8_t vrf;

    xnt_tl_fib_entry_type_t type;

    union
    {
        ipv6_addr_t nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;    /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } nh;
};
typedef struct xnt_tl_fib_entry_s xnt_tl_fib_entry_t;

/* SRv6模块 */
// SID
enum xnt_tl_srv6_sid_type_e
{
    XNT_TL_SRV6_SID_TYPE_END_DT4,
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
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;

    xnt_tl_srv6_sid_type_t type;

    ip_addr_t assign_ipv4_adjacent;   /** 下一跳邻接*/
    ipv6_addr_t assign_ipv6_adjacent; /** 下一跳邻接*/

    uint8_t port_index; /** redirect port */

    uint8_t vrf; /** output vrf */

    uint8_t strip_segment_len;
};
typedef struct xnt_tl_srv6_sid_entry_s xnt_tl_srv6_sid_entry_t;

// SR Policy
struct xnt_tl_srv6_sr_policy_entry_s
{
    ipv6_addr_t bsid;

    ipv6_addr_t segment_list[XNT_TL_MAX_SRV6_SEGMENT_LEN];
    uint8_t segment_list_len;

    ipv6_addr_t ip_da;
    ipv6_addr_t ip_sa;
};
typedef struct xnt_tl_srv6_sr_policy_entry_s xnt_tl_srv6_sr_policy_entry_t;

/* QOS模块 */
enum xnt_tl_qos_color_e
{
    XNT_TL_QOS_COLOR_RED = 1,    /** Red color: the lowest drop precedence */
    XNT_TL_QOS_COLOR_YELLOW, /** Yellow color: the mild drop precedence */
    XNT_TL_QOS_COLOR_GREEN,  /** Green color: the highest drop precedence */
};
typedef enum xnt_tl_qos_color_e xnt_tl_qos_color_t;

enum xnt_tl_qos_domain_map_type_e
{
    XNT_TL_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR,  /** Mapping ingress cos +  dei to priority + color */
    XNT_TL_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR, /** Mapping ingress dscp + ecn to priority + color */
    XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS,  /** Mapping egress  priority + color to cos + cfi*/
    XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP, /** Mapping egress  priority + color to dscp*/
};
typedef enum xnt_tl_qos_domain_map_type_e xnt_tl_qos_domain_map_type_t;

struct xnt_tl_qos_domain_map_s
{
    uint8_t domain_id;

    uint8_t type; /** refer to xnt_tl_qos_domain_map_type_t */

    uint8_t priority; /** Qos priority: <0-15> */
    uint8_t color;    /** Qos color, pls refer to xnt_tl_qos_color_t*/

    union
    {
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

/* 通知告警模块 */
enum xnt_tl_notify_level_e
{
    XNT_TL_NOTIFY_LEVEL_DEBUG,
    XNT_TL_NOTIFY_LEVEL_INFO,
    XNT_TL_NOTIFY_LEVEL_WARN,
    XNT_TL_NOTIFY_LEVEL_ERR,
};
typedef enum xnt_tl_notify_level_e xnt_tl_notify_level_t;

enum xnt_tl_notify_event_e
{
    XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED,
    XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT,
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

struct xnt_tl_notify_info_s
{
    xnt_tl_notify_event_t event;
    xnt_tl_notify_level_t level;

    union
    {
        xnt_tl_notify_link_state_t link_state_changed;
        xnt_tl_notify_port_stats_report_t port_stats_report;
    } u;
};
typedef struct xnt_tl_notify_info_s xnt_tl_notify_info_t;

/* 报文收发模块 */
enum xnt_tl_packet_to_cpu_reason_e
{
    XNT_TL_PACKET_TO_CPU_REASON_IPV4_COPY_TO_CPU,
    XNT_TL_PACKET_TO_CPU_REASON_IPV4_REDIRECT_TO_CPU,
    XNT_TL_PACKET_TO_CPU_REASON_IPV6_COPY_TO_CPU,
    XNT_TL_PACKET_TO_CPU_REASON_IPV6_REDIRECT_TO_CPU,
};
typedef enum xnt_tl_packet_to_cpu_reason_e xnt_tl_packet_to_cpu_reason_t;

struct xnt_tl_packet_rx_s
{
    uint8_t port_index;
    xnt_tl_packet_to_cpu_reason_t reason;
    uint32_t len;
    uint8_t *pkt;
};
typedef struct xnt_tl_packet_rx_s xnt_tl_packet_rx_t;

struct xnt_tl_packet_tx_s
{
    uint8_t port_index;
    uint16_t vlan;
    uint32_t len;
    uint8_t *pkt;
};
typedef struct xnt_tl_packet_tx_s xnt_tl_packet_tx_t;

struct xnt_tl_init_config_s
{


};
typedef struct xnt_tl_init_config_s xnt_tl_init_config_t;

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

/* 端口配置模块 */
/*
    配置端口属性
*/
int xnt_tl_port_config_set(uint8_t port_index, xnt_tl_port_config_t *config);
int xnt_tl_port_config_get(uint8_t port_index, xnt_tl_port_info_t *port_info);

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
int xnt_tl_linkagg_group_get_ports(uint8_t tid, uint32_t *port_cnt, uint8_t *port_index);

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
int xnt_tl_qos_domain_add(xnt_tl_qos_domain_map_t *domain);
int xnt_tl_qos_domain_del(uint8_t domain_id);

/*
    在接口 应用 qos domain 模板 和 qos 工作类型(cos/dscp)
*/
int xnt_tl_qos_port_set(uint8_t port_index, uint32_t domain_id, xnt_tl_qos_trust_type_t type);

/*
    通知告警模块
*/

typedef int (*XNT_TL_NOTIFY_CALLBACK)(xnt_tl_notify_info_t *notify_info);
int xnt_tl_notify_receive_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb);

/*
    报文收发模块
*/
int xnt_tl_packet_tx(xnt_tl_packet_tx_t *tx);

typedef int (*XNT_TL_PKT_RX_CALLBACK)(xnt_tl_packet_rx_t *rx);

int xnt_tl_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb);

/*
    配置设备route-mac
*/
int xnt_tl_device_route_mac_set(mac_addr_t route_mac);

int xnt_tl_sdk_init(xnt_tl_init_config_t *init_config);

#endif
