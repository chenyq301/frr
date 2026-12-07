#ifndef HSAI_TWAMP_H
#define HSAI_TWAMP_H

#include "hsai.h"

#define HSAI_TWAMP_SENDER_USE_REROUTE 1

#define HSAI_TWAMP_MD_NAME_LEN 13
#define HSAI_TWAMP_MA_NAME_LEN 13

#define HSAI_TWAMP_REROUTE_VRF 0

#define HSAI_TWAMP_ACL_PRIORITY         6
#define HSAI_TWAMP_ACL_GRP_ID           400

#define HSAI_TWAMP_ACL_ENTRY_HIGH_PRIORITY 0xFF
#define HSAI_TWAMP_ACL_ENTRY_LOW_PRIORITY  0XFE

#define HSAI_TWAMP_IPV4_PACKET_OFFSET   42

#define HSAI_TWAMP_IPV6_PACKET_OFFSET   62

#define HSAI_TWAMP_IPV4_TS_OFFSET       46
#define HSAI_TWAMP_IPV6_TS_OFFSET       66


#define HSAI_TWAMP_IPV4_SEQ_NUM_OFFSET 42
#define HSAI_TWAMP_IPV6_SEQ_NUM_OFFSET 62

#define HSAI_TWAMP_IPV4_CHECKSUM_OFFSET 40
#define HSAI_TWAMP_IPV6_CHECKSUM_OFFSET 60

#define HSAI_TWAMP_IPV4_PKT_HDR_LEN 42 // 14(ether) + 20(iph) + 8 (udp)
#define HSAI_TWAMP_IPV6_PKT_HDR_LEN 62

#define HSAI_TWAMP_CRC_LEN 4
#define HSAI_TWAMP_TRAILER_LEN 0

#define HSAI_TWAMP_DESCRIPT_MAX_LEN 25

#define HSAI_TWAMP_CLIENT_FLAG_NH_INVALID (1UL << 0)

#define HSAI_TWAMP_SENDER_OAM_LEVEL(session_id)         (session_id - 1)
#define HSAI_TWAMP_RECEIVER_OAM_LEVEL(session_id)       (8 - session_id)

#define HSAI_TWAMP_SENDER_NPM_SESSION_ID(session_id)    (session_id - 1)

#define HSAI_TWAMP_RESPONDER_OAM_LEVEL(session_id)      (8 - session_id)

#define HSAI_DEBUG_TWAMP_FUNC(fmt, args...)                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_TWAMP, fmt, ##args)

struct hsai_twamp_master_s
{
    struct ctc_avl_tree *twamp_light_client_tree;
    struct ctc_avl_tree *twamp_light_responder_tree;
    struct ctc_avl_tree *twamp_light_oam_mep_tree;
};
typedef struct hsai_twamp_master_s hsai_twamp_master_t;

#define HSAI_TWMAP_LIGHT_SENDER_SEND_PERIOD_DEFAULT    0
#define HSAI_TWMAP_LIGHT_SENDER_SEND_PKTCN_DEFAULT     0
#define HSAI_TWMAP_LIGHT_SENDER_SEND_RARE_DEFAULT      10000
#define HSAI_TWMAP_LIGHT_SENDER_SEND_IPG_DEFAULT       20
#define HSAI_TWMAP_LIGHT_SENDER_SEND_TIMEOUT_DEFAULT   0

enum hsai_twamp_light_err_e
{
    HSAI_TWAMP_E_NONE,
    HSAI_TWAMP_E_NO_MEMORY = -100,
    HSAI_TWAMP_E_CLIENT_NOT_FOUND,
    HSAI_TWAMP_E_CLIENT_ALREADY_EXIST,
    HSAI_TWAMP_E_RESPONDER_NOT_FOUND,
    HSAI_TWAMP_E_RESPONDER_ALREADY_EXIST,
    HSAI_TWAMP_E_SENDER_ALREADY_EXIST,
    HSAI_TWAMP_E_SENDER_ALREADY_START,
    HSAI_TWAMP_E_SENDER_ALREADY_STOP,
    HSAI_TWAMP_E_SRV6_SRC_IP_NOT_CONFIG,
    HSAI_TWAMP_E_FEATURE_NOT_SUPPORT,
    HSAI_TWAMP_E_SRC_PORT_ALREADY_IN_USE,
    HSAI_TWAMP_E_ENTRY_NOT_EXIST,
    HSAI_TWAMP_E_INVALID_PARAM,
};
typedef enum xnt_tl_xwamp_err_e hsai_twamp_light_err_t;

enum hsai_twamp_light_sender_mode_e
{
    HSAI_TWAMP_LIGHT_SENDER_MODE_CONTINUE = 0,
    HSAI_TWAMP_LIGHT_SENDER_MODE_PKT_CNT,
    HSAI_TWAMP_LIGHT_SENDER_MODE_PERIOD,
};
typedef enum hsai_twamp_light_sender_mode_e hsai_twamp_light_sender_mode_t;

enum hsai_twamp_light_client_status_e
{
    HSAI_TWMAP_CLIENT_TEST_SESSION_READY,
    HSAI_TWMAP_CLIENT_TEST_SESSION_STARTED = 1,       /* Sender has been started */
    HSAI_TWMAP_CLIENT_TEST_SESSION_ESTABLISHED,   /* Client has been created，but Sender hasn't been started */
    HSAI_TWMAP_CLIENT_TEST_SESSION_INVALID,
};
typedef enum hsai_twamp_light_client_status_e hsai_twamp_light_client_status_t;

enum hsai_twamp_link_type_e
{
    HSAI_TWAMP_LINK_TYPE_IPV4,
    HSAI_TWAMP_LINK_TYPE_IPV6,
    HSAI_TWAMP_LINK_TYPE_SRV6,
};
typedef enum hsai_twamp_link_type_e hsai_twamp_link_type_t;

struct hsai_twamp_light_sender_config_s
{
    hsai_twamp_light_sender_mode_t mode;
    uint32 pkt_cnt;
    uint32 period;
    uint32 rate;
    uint32 ipg;
    uint8 timeout;
};
typedef struct hsai_twamp_light_sender_config_s hsai_twamp_light_sender_config_t;

struct hsai_twamp_light_sender_stats_s
{
    uint64 total_delay;
    uint64 delay_average;
    uint64 first_timestamp;
    uint64 last_timestamp;
    uint64 time_duration;
    uint64 tx_packets;
    uint64 rx_packets;
    uint64 tx_bytes;
    uint64 rx_bytes;
    uint64 max_delay;
    uint64 min_delay;
    uint64 max_jitter;
    uint64 min_jitter;
    uint64 total_jitter;
    uint64 avera_jitter;
    uint64 frame_lost;
    uint64 frame_lost_ratio;
    uint32 tx_en;
};
typedef struct hsai_twamp_light_sender_stats_s hsai_twamp_light_sender_stats_t;

union hsai_twamp_light_ip_add_u
{
    ip_addr_t ipv4;
    ipv6_addr_t ipv6;
};
typedef union hsai_twamp_light_ip_add_u hsai_twamp_light_ip_add_t;

struct hsai_twamp_nh_addr_info_s
{
    uint8 ip_ver;
    uint8 rt_mask_len;

    uint32 gport;

    hsai_twamp_light_ip_add_t nh_ip;

    mac_addr_t nh_mac;   /* used during packet building process */
};
typedef struct hsai_twamp_nh_addr_info_s hsai_twamp_nh_addr_info_t;

struct hsai_twamp_oam_mep_s
{
    uint32 mep_id;
    uint32 mep_index;
};
typedef struct hsai_twamp_oam_mep_s hsai_twamp_oam_mep_t;

/* These private resources belong to client instead of sender, should be allocated or released when create or destroy the client */
/* These private resources have nothing to do with sender, only npm is relevant to sender */
struct hsai_twamp_light_client_private_s
{
    uint32 flag;
    //uint32 iloop_port_misc_nh;
    uint32 iloop_port;
    uint32 mep_id;           /* OAM MEP ID */
    uint32 oam_level;        /* Use for assignment of SDK OAM MEP level (= session id - 1) */
    uint32 npm_session_id;   /* Use for SDK NPM module session id (= session id - 1) */
    uint32 acl_id;
    char md_name[HSAI_TWAMP_MD_NAME_LEN];
    char ma_name[HSAI_TWAMP_MA_NAME_LEN];

    hsai_twamp_nh_addr_info_t nh_info;
};
typedef struct hsai_twamp_light_client_private_s hsai_twamp_light_client_private_t;

/*
struct hsai_twamp_light_sender_s
{
    uint32 session_id;
    hsai_twamp_link_type_t link_type;
    uint32 flag;

    hsai_twamp_light_ip_add_t sender_ip;
    hsai_twamp_light_ip_add_t responder_ip;

    uint16 sender_port;
    uint16 responder_port;

    ipv6_addr_t source,

    uint32 padding_len;
    uint32 dscp;

    hsai_twamp_light_sender_config_t sender_config;

    hsai_twamp_light_client_private_t client_private;
};
typedef struct hsai_twamp_light_sender_s hsai_twamp_light_sender_t;
*/

struct hsai_twamp_light_client_s
{
    uint32 session_id;
    hsai_twamp_link_type_t link_type;

    hsai_twamp_light_ip_add_t sender_ip;
    hsai_twamp_light_ip_add_t responder_ip;

    uint16 sender_port;
    uint16 responder_port;

    uint32 padding_len;
    uint32 dscp;

    ipv6_addr_t srv6_source;

    hsai_twamp_light_sender_config_t sender_config;     /* configuration related to sender，should be set when sender starts */
    hsai_twamp_light_client_status_t session_status;
    hsai_twamp_light_client_private_t client_private;   /* maintained internally, these resource should be allocated when client is created */
    hsai_twamp_light_sender_stats_t sender_stats;       /* internet quality statistic information */
};
typedef struct hsai_twamp_light_client_s hsai_twamp_light_client_t;

struct hsai_twamp_light_responder_private_s
{
    uint32 nhid;
    //uint32 nh_offset;

    uint32 srv6_second_stage_edit_nhid;
    //uint32 srv6_second_stage_edit_nh_offset;
    uint32 srv6_second_stage_edit_acl_id;

    //uint32 iloop_port_misc_nh;
    uint32 iloop_port;
    uint32 mep_id;           /* OAM MEP ID */
    uint32 oam_level;        /* Use for assignment of SDK OAM MEP level */

    uint32 acl_id;

    char md_name[HSAI_TWAMP_MD_NAME_LEN];
    char ma_name[HSAI_TWAMP_MA_NAME_LEN];

    hsai_twamp_nh_addr_info_t nh_info;
};
typedef struct hsai_twamp_light_responder_private_s hsai_twamp_light_responder_private_t;


struct hsai_twamp_light_responder_s
{
    uint32 session_id;
    hsai_twamp_link_type_t link_type;

    hsai_twamp_light_ip_add_t local_ip;
    hsai_twamp_light_ip_add_t remote_ip;

    uint16 local_port;
    uint16 remote_port;

    ipv6_addr_t srv6_source;

    hsai_twamp_light_responder_private_t responder_private;
};
typedef struct hsai_twamp_light_responder_s hsai_twamp_light_responder_t;

struct hsai_twamp_test_packet_eth_hdr_s
{
    mac_addr_t dst_mac;
    mac_addr_t src_mac;
    uint16 eth_type;
}__attribute__((packed));
typedef struct hsai_twamp_test_packet_eth_hdr_s hsai_twamp_test_packet_eth_hdr_t;

struct hsai_twamp_test_packet_twamp_header_s
{
    uint32 seq_num;
    uint32 timestamp[2];
    uint16 err_estimate;
    uint16 mbz_0;
    uint32 rcv_timestamp[2];
    uint32 sender_seq_num;
    uint32 sender_timerstamp[2];
    uint16 sender_err_estimate;
    uint16 mbz_1;
    uint8 sender_ttl;
}__attribute__((packed));
typedef struct hsai_twamp_test_packet_twamp_header_s hsai_twamp_test_packet_twamp_header_t;

struct hsai_twamp_udp_hdr_s
{
    uint16 uh_sport;
    uint16 uh_dport;
    uint16 uh_ulen;
    uint16 uh_sum;
};
typedef struct hsai_twamp_udp_hdr_s hsai_twamp_udp_hdr_t;

struct hsai_twamp_ipv4_hdr_s
{
    uint8 ip_hl: 4;         /* header length(4 bits) */
    uint8 ip_v: 4;          /* version(4 bits) */
    uint8 ip_tos;           /* type of service */
    uint16 ip_len;          /* total length */
    uint16 ip_id;           /* identification */
    uint16 ip_off;          /* flag(3 bits), fragment offset field(13 bits) */
#define IP_DF 0x4000        /* dont fragment flag */
#define IP_MF 0x2000        /* more fragment flag */
#define IP_OFFMASK 0x1fff   /* mask for fragmenting bits */
    uint8 ip_ttl;           /* time to live */
    uint8 ip_p;             /* protocol */
    uint16 ip_sum;          /* checksum */
    ip_addr_t ip_src;       /* source address */
    ip_addr_t ip_dst;       /* destination address */
}__attribute__((packed));
typedef struct hsai_twamp_ipv4_hdr_s hsai_twamp_ipv4_hdr_t;

struct hsai_twamp_ipv6_hdr_s
{
    union
    {
        struct Ip_ip6_hdrctl
        {
            uint32 ip6_un1_flow;     /* version(4 bits), TC(8 bits), flow-ID(20 bits) */
            uint16 ip6_un1_plen;     /* payload length */
            uint8 ip6_un1_nxt;       /* next header */
            uint8 ip6_un1_hlim;      /* hop limit */
        } ip6_un1;
        uint8 ip6_un2_vfc;           /* 4 bits version, top 4 bits traffic class */
    } ip6_ctlun;
    ipv6_addr_t ip6_src;      /* source address */
    ipv6_addr_t ip6_dst;      /* destination address */
};
typedef struct hsai_twamp_ipv6_hdr_s hsai_twamp_ipv6_hdr_t;

struct hsai_twamp_ipv4_test_packet_s
{
    hsai_twamp_test_packet_eth_hdr_t eth_hdr;
    hsai_twamp_ipv4_hdr_t ip_hdr;
    hsai_twamp_udp_hdr_t udp_hdr;
    hsai_twamp_test_packet_twamp_header_t twamp_hdr;
}__attribute__((packed));
typedef struct hsai_twamp_ipv4_test_packet_s hsai_twamp_ipv4_test_packet_t;

struct hsai_twamp_ipv6_test_packet_s
{
    hsai_twamp_test_packet_eth_hdr_t eth_hdr;
    hsai_twamp_ipv6_hdr_t ip_hdr;
    hsai_twamp_udp_hdr_t udp_hdr;
    hsai_twamp_test_packet_twamp_header_t twamp_hdr;
}__attribute__((packed));
typedef struct hsai_twamp_ipv6_test_packet_s hsai_twamp_ipv6_test_packet_t;

struct hsai_twamp_prefix_s
{
    uint8 family;
    uint8 prefixlen;
    uint8 pad1;
    uint8 pad2;
    union
    {
        uint8 prefix;
        ip_addr_t prefix4;
        ipv6_addr_t prefix6;
        struct
        {
            ip_addr_t id;
            ip_addr_t adv_router;
        } lp;
        uint8 val[9];
    } u;
};
typedef struct hsai_twamp_prefix_s hsai_twamp_prefix_t;

struct hsai_twamp_in6_pseudo_hdr_s
{
    ipv6_addr_t in6_src;
    ipv6_addr_t in6_dst;
    uint32 len;
    uint8 zero[3];
    uint8 nxt_hdr;
};
typedef struct hsai_twamp_in6_pseudo_hdr_s hsai_twamp_in6_pseudo_hdr_t;

#define HSAI_TWAMP_CLIENT_TREE      (p_twamp_master->twamp_light_client_tree)
#define HSAI_TWAMP_RESPONDER_TREE   (p_twamp_master->twamp_light_responder_tree)
#define HSAI_TWAMP_OAM_MEP_TREE     (p_twamp_master->twamp_light_oam_mep_tree)

#define HSAI_TWAMP_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_TWAMP, fmt, ##args)

#define HSAI_TWAMP_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_TWAMP_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_TWAMP_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_TWAMP_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_TWAMP_ERROR_GOTO(op, _label)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_TWAMP_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            goto _label;                                                                                               \
        }                                                                                                              \
    }

#define HSAI_TWAMP_ERROR_NOTHING(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_TWAMP_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }

#define HSAI_TWAMP_IPV6_ADDR_HTONL(V)\
{\
    ((uint32*)V)[0] = sal_htonl(((uint32*)V)[0]);\
    ((uint32*)V)[1] = sal_htonl(((uint32*)V)[1]);\
    ((uint32*)V)[2] = sal_htonl(((uint32*)V)[2]);\
    ((uint32*)V)[3] = sal_htonl(((uint32*)V)[3]);\
}

hsai_twamp_light_client_t *hsai_twamp_light_client_search(uint32 session_id);
//int hsai_twamp_light_udp_src_port_check(bool is_ipv4, uint16 sender_port);
hsai_twamp_light_client_t *hsai_twamp_light_client_create(uint32 session_id);
int hsai_twamp_light_client_destroy(uint32 session_id);
int hsai_twamp_light_client_add(hsai_twamp_light_client_t *client);
int hsai_twamp_light_client_del(uint32 session_id);
int hsai_twamp_light_sender_start(uint32 session_id, uint32 mode, uint32 pkt_cnt, uint32 period, uint32 rate, uint32 ipg, uint8 timeout);
int32 hsai_twamp_light_sender_stop(uint32 session_id);
hsai_twamp_light_responder_t *hsai_twamp_light_responder_search(uint32 session_id);
hsai_twamp_light_responder_t *hsai_twamp_light_responder_create(uint32 session_id);
int hsai_twamp_light_responder_add(uint32 session_id);
int hsai_twamp_light_responder_del(uint32 session_id);
int hsai_twamp_light_responder_destroy(uint32 session_id);

int hsai_twamp_light_sender_stats_get(uint32 session_id, hsai_twamp_light_sender_stats_t *twamp_sender_stats);
int hsai_twamp_light_sender_stats_clear(uint32 session_id);

int hsai_twamp_module_init(hsai_master_t *hsai_master);

#endif
