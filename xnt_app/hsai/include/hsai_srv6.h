#ifndef HSAI_SRV6_H
#define HSAI_SRV6_H

#include "hsai.h"

#define HSAI_SRV6_MAX_ILOOP_COUNT 4

#define HSAI_SRV6_MAX_SEGMENT_LEN (2 * HSAI_SRV6_MAX_ILOOP_COUNT)

#define HSAI_SRV6_ACL_GROUP_OFFSET      0xFFFF

#define HSAI_SRV6_SR_POLICY_ACL_GROUP (HSAI_SRV6_ACL_GROUP_OFFSET + 300)
#define HSAI_SRV6_SID_ACL_GROUP (HSAI_SRV6_ACL_GROUP_OFFSET + 301)
#define HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_GROUP (HSAI_SRV6_ACL_GROUP_OFFSET + 302)

#define HSAI_SRV6_SR_POLICY_SCL_GROUP 400
#define HSAI_SRV6_SID_SCL_GROUP 401

#define HSAI_SRV6_SR_POLICY_ACL_PRIORITY 0
#define HSAI_SRV6_SID_ACL_PRIORITY 0
#define HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_PRIORITY 3

#define HSAI_SRV6_SR_POLICY_HEADER_EDIT_UDF_PROFILE_ID 2

#define HSAI_SRV6_SID_ACL_UDF_ID 1000

#define HSAI_SRV6_HEADER_LEN_IPV6 40
#define HSAI_SRV6_HEADER_LEN_SRH_WITHOUT_SEGMENT_LIST 8
#define HSAI_SRV6_HEADER_LEN_ONE_SEGMENT 16

#define HSAI_SRV6_PROTO_IPV4 0x04
#define HSAI_SRV6_PROTO_IPV6 0x29
#define HSAI_SRV6_PROTO_SR_ROUTE 0x2B
#define HSAI_SRV6_PROTO_UDP 0x11

#define HSAI_SRV6_SID_TREE p_srv6_master->sid_tree
#define HSAI_SRV6_SR_POLICY_TREE p_srv6_master->sr_policy_tree
#define HSAI_SRV6_VRF_ILOOP_PORT_TREE p_srv6_master->vrf_iloop_port_tree

#if 0
#define HSAI_SRV6_ILOOP_PORT p_srv6_master->default_iloop_port.iloop_port
#define HSAI_SRV6_ILOOP_PORT_NEXTHOP p_srv6_master->default_iloop_port.iloop_port_misc_nexthop
#endif

#define HSAI_SRV6_METADATA_ILOOP_PORT p_srv6_master->metadata_iloop_port.iloop_port
#define HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP p_srv6_master->metadata_iloop_port.iloop_port_misc_nexthop

#define HSAI_SRV6_MODULE_LOG_DEBUG(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_SRV6, fmt, ##args)

#define HSAI_SRV6_MODULE_LOG_INFO(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_SRV6, fmt, ##args)

#define HSAI_SRV6_MODULE_LOG_WARN(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_SRV6, fmt, ##args)

#define HSAI_SRV6_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_SRV6, fmt, ##args)

#define HSAI_SRV6_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_SRV6_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_SRV6_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_SRV6_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_SRV6_ERROR_DO_NOTHING(op)                                                                                 \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_SRV6_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }

#define HSAI_SRV6_STRIP_HEADER_LEN(segment_len)                                                                        \
    (segment_len ? (HSAI_SRV6_HEADER_LEN_IPV6 + HSAI_SRV6_HEADER_LEN_SRH_WITHOUT_SEGMENT_LIST +                        \
                    (segment_len * HSAI_SRV6_HEADER_LEN_ONE_SEGMENT))                                                  \
                 : HSAI_SRV6_HEADER_LEN_IPV6)

enum hsai_srv6_sid_type_e
{
    HSAI_SRV6_SID_TYPE_END_DT4,
    HSAI_SRV6_SID_TYPE_END_DX4,
    HSAI_SRV6_SID_TYPE_END_DT6,
    HSAI_SRV6_SID_TYPE_END_DX6,
    HSAI_SRV6_SID_TYPE_END_DX46,
    HSAI_SRV6_SID_TYPE_END_DT46,
    HSAI_SRV6_SID_TYPE_REDIRECT_PORT,
};
typedef enum hsai_srv6_sid_type_e hsai_srv6_sid_type_t;

enum hsai_srv6_policy_related_proto_type_e
{
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_IPUC = 1,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_ACL,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_END_B6_INSERT,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_END_B6_ENCAPS,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_IPV4,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_IPV6,
    HSAI_SRV6_POLICY_RELATED_PROTO_TYPE_UDP,
};
typedef enum hsai_srv6_policy_related_proto_type_e hsai_srv6_policy_related_proto_type_t;

/** srv6 sid config */
struct hsai_srv6_sid_info_s
{
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;

    uint8 strip_segment_len;

    hsai_srv6_sid_type_t type;

    ip_addr_t assign_ipv4_adjacent;   /** 下一跳邻接*/
    ipv6_addr_t assign_ipv6_adjacent; /** 下一跳邻接*/

    uint32 gport;            /** redirect gport */
    uint16 assign_edit_vlan; /** redirect edit vlan */

    uint16 vrf; /** output vrf */
};
typedef struct hsai_srv6_sid_info_s hsai_srv6_sid_info_t;

enum hsai_srv6_sid_flag_e
{
    HSAI_SRV6_SID_FLAG_ALREADY_CREATE = (1U << 0),
};
typedef enum hsai_srv6_sid_flag_e hsai_srv6_sid_flag_t;

struct hsai_srv6_sid_entry_s
{
    uint32 internal_port;

    uint32 flags;

    uint32 scl_id;

    uint32 src_cid;
    uint32 metadata; /** use for two stage strip pkt. */

    uint32 ipv4_acl_id;
    uint32 ipv6_acl_id;
    uint32 second_stage_acl_id;

    uint32 output_ipv4_nexthop; /** use for END.DX* to assign output adjacent. */
    uint32 output_ipv6_nexthop; /** use for END.DX* to assign output adjacent. */

    hsai_srv6_sid_info_t sid_info;
};
typedef struct hsai_srv6_sid_entry_s hsai_srv6_sid_entry_t;

/** srv6 sr policy config */
struct hsai_srv6_srh_seg_edit_s
{
    uint32 nexthop_id;

    uint32 dest_logic_port;

    uint32 acl_id;

    ipv6_addr_t seg_1;
    ipv6_addr_t seg_2;

    bool only_one_seg_edit;
};
typedef struct hsai_srv6_srh_seg_edit_s hsai_srv6_srh_seg_edit_t;

struct hsai_srv6_srh_header_edit_s
{
    uint32 nexthop_id;

    ipv6_addr_t ip_da;
    ipv6_addr_t ip_sa;
};
typedef struct hsai_srv6_srh_header_edit_s hsai_srv6_srh_header_edit_t;

struct hsai_srv6_sr_proto_tunnel_s
{
    uint8 protocol;

    uint16 vrf_id;
    uint32 iloop_port;

    uint16 ref_count;

    uint8 seg_list_len;

    hsai_srv6_srh_header_edit_t header_edit;
    hsai_srv6_srh_seg_edit_t seg_list_edit[HSAI_SRV6_MAX_ILOOP_COUNT];

    uint8 dscp_select; /* refer to hsai_srv6_dscp_select_mode_t */
    uint8 flow_label_mode; /* refer to hsai_srv6_flow_label_mode_t */
};
typedef struct hsai_srv6_sr_proto_tunnel_s hsai_srv6_sr_proto_tunnel_t;

enum hsai_srv6_dscp_select_mode_e
{
    HSAI_SRV6_DSCP_SELECT_NONE, /* do not change dscp */
    HSAI_SRV6_DSCP_SELECT_MAP,
};
typedef enum hsai_srv6_dscp_select_mode_e hsai_srv6_dscp_select_mode_t;

enum hsai_srv6_flow_label_mode_e
{
    HSAI_SRV6_NH_FLOW_LABEL_NONE,
    HSAI_SRV6_NH_FLOW_LABEL_WITH_HASH, /* Use (user-define flow label + header hash) to outer header */
};
typedef enum hsai_srv6_flow_label_mode_e hsai_srv6_flow_label_mode_t;

struct hsai_srv6_sr_policy_info_s
{
    ipv6_addr_t bsid;

    ipv6_addr_t segment_list[HSAI_SRV6_MAX_SEGMENT_LEN];
    uint8 segment_list_len;

    ipv6_addr_t ip_da;
    ipv6_addr_t ip_sa;
    uint32_t ecmp_nhid;
    uint8 dscp_select; /* refer to hsai_srv6_dscp_select_mode_t */
    uint8 flow_label_mode; /* refer to hsai_srv6_flow_label_mode_t */
};
typedef struct hsai_srv6_sr_policy_info_s hsai_srv6_sr_policy_info_t;

enum hsai_srv6_sr_policy_flag_e
{
    HSAI_SRV6_SR_POLICY_FLAG_ALREADY_CREATE = (1U << 0),
};
typedef enum hsai_srv6_sr_policy_flag_e hsai_srv6_sr_policy_flag_t;

struct hsai_srv6_sr_policy_entry_s
{
    hsai_srv6_sr_policy_info_t sr_policy_info;

    uint32 flags;

    struct ctc_avl_tree *sr_proto_tunnel_tree; /** hsai_srv6_sr_proto_tunnel_t */
};
typedef struct hsai_srv6_sr_policy_entry_s hsai_srv6_sr_policy_entry_t;

struct hsai_srv6_iloop_port_s
{
    uint16 vrf_id;

    uint32 iloop_port;
    uint16 iloop_port_l3if;
    uint32 iloop_port_iloop_nexthop;
    uint32 iloop_port_misc_nexthop;
    uint32 iloop_port_nh_eloop_port;

    uint32 iloop_port_ref_count;
    uint32 iloop_misc_nh_ref_count;
};
typedef struct hsai_srv6_iloop_port_s hsai_srv6_iloop_port_t;

struct hsai_srv6_master_s
{
    struct ctc_avl_tree *sid_tree;
    struct ctc_avl_tree *sr_policy_tree;
    struct ctc_avl_tree *vrf_iloop_port_tree;

#if 0
    hsai_srv6_iloop_port_t default_iloop_port;
#endif
    hsai_srv6_iloop_port_t metadata_iloop_port;

    uint32 srv6_srh_udf_profile_nexthop_id;
    uint32 srv6_srh_next_header_udf_acl_id;
};
typedef struct hsai_srv6_master_s hsai_srv6_master_t;
int hsai_srv6_write_IpeLoopbackHeaderAdjustCtl_0_iloopvrfiden_1(uint32 value);

int hsai_srv6_module_init(hsai_master_t *hsai_master);

int hsai_srv6_sr_policy_proto_nexthop_alloc(uint16 vrf_id, ipv6_addr_t bsid, uint8 protocol, uint32 *nexthop_id);

int hsai_srv6_sr_policy_proto_nexthop_release(uint16 vrf_id, ipv6_addr_t bsid, uint8 protocol);

int hsai_srv6_sr_policy_add(ipv6_addr_t bsid, ipv6_addr_t ip_da, ipv6_addr_t ip_sa,
                            ipv6_addr_t *segment_list, uint8 segment_list_len, uint8 dscp_mode, uint8 flow_label_mode);

int hsai_srv6_sr_policy_del(ipv6_addr_t bsid);

int hsai_srv6_sid_add_end_dt4(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len);

int hsai_srv6_sid_add_end_dt6(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len);

int hsai_srv6_sid_add_end_dt46(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len);

int hsai_srv6_sid_add_end_dx4(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len,
                              ip_addr_t adjacent_ip_address);

int hsai_srv6_sid_add_end_dx6(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len,
                              ipv6_addr_t adjacent_ip_address);

int hsai_srv6_sid_add_redirect_to_port(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint32 gport, uint16 assign);

int hsai_srv6_sid_del(ipv6_addr_t sid, ipv6_addr_t sid_mask);

hsai_srv6_sr_policy_entry_t *hsai_srv6_sr_policy_entry_search(ipv6_addr_t bsid);

int hsai_srv6_sr_policy_be_add(uint32 nexthop_id, ipv6_addr_t ip_da, ipv6_addr_t ip_sa, uint8 protocol, uint8 dscp_select, uint8 flow_label_mode);

int hsai_srv6_sr_policy_be_del(uint32 nexthop_id);

int hsai_srv6_port_sid_forward_enable(uint32 gport);

int hsai_srv6_port_sid_forward_disable(uint32 gport);

int hsai_srv6_init_vrf_iloop_port(uint16 vrf_id);

int hsai_srv6_deinit_vrf_iloop_port(uint16 vrf_id);

int hsai_srv6_sr_proto_tunnel_add(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel);

int hsai_srv6_sr_proto_tunnel_del(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel);

int hsai_srv6_sr_proto_tunnel_resource_alloc(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel,
                                             hsai_srv6_sr_policy_info_t *sr_policy_info);

int hsai_srv6_sr_proto_tunnel_resource_free(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel);

int hsai_srv6_sr_policy_iloop_route_port_alloc(uint16 vrf_id, uint32 *iloop_port);

int hsai_srv6_sr_policy_iloop_route_port_release(uint16 vrf_id, uint32 iloop_port);

int hsai_srv6_sr_policy_iloop_port_misc_nh_alloc(uint16 vrf_id, uint32 *iloop_port_misc_nh);

int hsai_srv6_sr_policy_iloop_port_misc_nh_release(uint16 vrf_id, uint32 iloop_port_misc_nh);

hsai_srv6_sid_entry_t *hsai_srv6_sid_entry_search(ipv6_addr_t sid, ipv6_addr_t sid_mask);

int hsai_srv6_sr_policy_dump_all(avl_traversal_fn fn, void *data);

int hsai_srv6_sid_dump_all(avl_traversal_fn fn, void *data);

int hsai_srv6_iloop_port_dump_all(avl_traversal_fn fn, void *data);

int hsai_srv6_metadata_iloop_port_alloc(uint32 *metadata_iloop_port);

int hsai_srv6_metadata_iloop_port_release(uint32 metadata_iloop_port);

int hsai_srv6_metadata_iloop_port_nhid_alloc(uint32 *metadata_iloop_port_nhid);

int hsai_srv6_metadata_iloop_port_nhid_release(uint32 metadata_iloop_port_nhid);

hsai_srv6_iloop_port_t *hsai_srv6_vrf_iloop_port_search(uint16 vrf_id);

#endif
