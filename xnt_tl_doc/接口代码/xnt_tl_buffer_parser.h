#ifndef XNT_TL_BUFFER_PARSER_H
#define XNT_TL_BUFFER_PARSER_H


#define XNT_TL_BUFFER_TYPE_VLAN_MEMBER_OP       0x1
#define XNT_TL_BUFFER_TYPE_IPV4_FIB_OP          0x2
#define XNT_TL_BUFFER_TYPE_IPV4_ARP_OP          0x3
#define XNT_TL_BUFFER_TYPE_IPV6_FIB_OP          0x4
#define XNT_TL_BUFFER_TYPE_IPV6_NDP_OP          0x5
#define XNT_TL_BUFFER_TYPE_SR_POLICY_OP         0x6
#define XNT_TL_BUFFER_TYPE_SID_OP               0x7
#define XNT_TL_BUFFER_TYPE_VLAN_L3_SWITCH_OP    0x10
#define XNT_TL_BUFFER_TYPE_PORT_OP              0X11


#define XNT_TL_BUFFER_OP_ADD    1
#define XNT_TL_BUFFER_OP_DEL    3

#define XNT_TL_BUFFER_SID_TYPE_END_DT4          0
#define XNT_TL_BUFFER_SID_TYPE_END_DX4          1
#define XNT_TL_BUFFER_SID_TYPE_END_DT6          2
#define XNT_TL_BUFFER_SID_TYPE_END_DX6          3
#define XNT_TL_BUFFER_SID_TYPE_END_DX46         4
#define XNT_TL_BUFFER_SID_TYPE_END_DT46         5
#define XNT_TL_BUFFER_SID_TYPE_REDIRECT_PORT    6


#define XNT_TL_BUFFER_MAX_COUNT     10


struct xnt_tl_buffer_vlan_mem_config_payload_s
{
    uint16_t vlan_id;     /* [key] */
    uint8_t port;
}__attribute__((packed));
typedef struct xnt_tl_buffer_vlan_mem_config_payload_s xnt_tl_buffer_vlan_mem_config_payload_t;

struct xnt_tl_buffer_vlan_l3_switch_payload_s
{
    uint16_t vlan_id; /* [key] */
    uint8_t vrf_id;
}__attribute__((packed));
typedef struct xnt_tl_buffer_vlan_l3_switch_payload_s xnt_tl_buffer_vlan_l3_switch_payload_t;

struct xnt_tl_buffer_ipv4_fib_payload_s
{
    uint8_t vrf_id;    /* [key] */
    ip_addr_t ip_da; /* [key] */
    uint8_t mask_len;  /* [key] */
    uint8_t type;
    union
    {
        ip_addr_t ip_addr;
        ipv6_addr_t bsid;
    } nh;
}__attribute__((packed));
typedef struct xnt_tl_buffer_ipv4_fib_payload_s xnt_tl_buffer_ipv4_fib_payload_t;

struct xnt_tl_buffer_ipv4_arp_payload_s
{
    ip_addr_t ip_addr;  /* [key] */
    mac_addr_t mac;
    uint8_t vrf_id;       /* [key] */
    uint16_t vlan_id;
    uint8_t port;
}__attribute__((packed));
typedef struct xnt_tl_buffer_ipv4_arp_payload_s xnt_tl_buffer_ipv4_arp_payload_t;

struct xnt_tl_buffer_ipv6_fib_payload_s
{
    uint8_t vrf_id;       /* [key] */
    ipv6_addr_t ip_da;  /* [key] */
    uint8_t mask_len;     /* [key] */
    uint8_t type;

    union
    {
        ipv6_addr_t ip_addr;
        ipv6_addr_t bsid;
    } nh;
}__attribute__((packed));
typedef struct xnt_tl_buffer_ipv6_fib_payload_s xnt_tl_buffer_ipv6_fib_payload_t;

struct xnt_tl_buffer_ipv6_ndp_payload_s
{
    ipv6_addr_t ip_addr;    /* [key] */
    mac_addr_t mac;
    uint8_t vrf_id;           /* [key] */
    uint16_t vlan_id;
    uint8_t port;
}__attribute__((packed));
typedef struct xnt_tl_buffer_ipv6_ndp_payload_s xnt_tl_buffer_ipv6_ndp_payload_t;

struct xnt_tl_buffer_sr_policy_payload_s
{
    ipv6_addr_t bsid;           /* [key] */
    uint8_t segment_list_len;
    ipv6_addr_t segment_list[8];
    ipv6_addr_t ip_da;
    ipv6_addr_t ip_sa;
}__attribute__((packed));
typedef struct xnt_tl_buffer_sr_policy_payload_s xnt_tl_buffer_sr_policy_payload_t;

struct xnt_tl_buffer_sid_payload_s
{
    ipv6_addr_t sid;        /* [key] */
    ipv6_addr_t sid_mask;   /* [key] */
    uint8_t type;
    uint8_t nh[20];
    uint8_t port;
    uint8_t vrf_id;
    uint8_t strip_segment_len;
}__attribute__((packed));
typedef struct xnt_tl_buffer_sid_payload_s xnt_tl_buffer_sid_payload_t;

struct xnt_tl_buffer_port_config_s
{
    union
    {
        struct buffer_bridge_config{
            uint8_t bridge_mode;
            uint16_t vlan_id;
            uint8_t rsv;
        } bridge_config;

        struct buffer_route_config{
            uint8_t vrf_id;
            uint8_t rsv[3];
        } route_config;

    }u;
}__attribute__((packed));
typedef struct xnt_tl_buffer_port_config_s xnt_tl_buffer_port_config_t;
struct xnt_tl_buffer_port_payload_s
{
    uint8_t port;             /* [key] */
    uint8_t speed;
    uint8_t admin_down;
    uint8_t auto_negotiation;
    uint8_t duplex;
    uint16_t mtu;
    uint8_t stats_en;
    uint8_t link_mode;
    union
    {
        struct {
            uint8_t link_type;
            uint16_t default_vlan;
            uint8_t rsv;
        } bridge_config;

        struct {
            uint8_t vrf_id;
            uint8_t rsv[3];
        } route_config;

    } config;
    uint8_t description[20];
}__attribute__((packed));
typedef struct xnt_tl_buffer_port_payload_s xnt_tl_buffer_port_payload_t;

struct xnt_tl_buffer_parser_s
{
    uint8_t sync_header[4];
    uint16_t frame_len;
    uint16_t fixed_unit;
    uint8_t type;
    uint8_t op;
    uint16_t payload_len;
    union
    {
        xnt_tl_buffer_vlan_mem_config_payload_t vlan_mem_config_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_vlan_l3_switch_payload_t vlan_l3_switch_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_ipv4_fib_payload_t ipv4_fib_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_ipv4_arp_payload_t ipv4_arp_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_ipv6_fib_payload_t ipv6_fib_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_ipv6_ndp_payload_t ipv6_ndp_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_sr_policy_payload_t sr_policy_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_sid_payload_t sid_payload[XNT_TL_BUFFER_MAX_COUNT];
        xnt_tl_buffer_port_payload_t port_payload[XNT_TL_BUFFER_MAX_COUNT];
    } payload;
}__attribute__((packed));
typedef struct xnt_tl_buffer_parser_s xnt_tl_buffer_parser_t;

int xnt_tl_write(uint8_t *buffer, uint32_t len);

#endif
