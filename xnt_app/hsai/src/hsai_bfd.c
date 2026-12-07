#include "include/hsai_bfd.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_notify.h"
#include "include/hsai_srv6.h"
#include "include/hsai_lib.h"

hsai_bfd_master_t *p_bfd_master = NULL;

int hsai_bfd_session_avl_cmp(void *data1, void *data2)
{
    hsai_bfd_session_t *bfd_session1 = data1;
    hsai_bfd_session_t *bfd_session2 = data2;

    if (!bfd_session1 || !bfd_session2)
    {
        return 0;
    }

    return (bfd_session1->ipv6_session_info.local_discr - bfd_session2->ipv6_session_info.local_discr);
}

int hsai_bfd_vrf_iloop_port_avl_cmp(void *data1, void *data2)
{
    hsai_bfd_iloop_port_t *vrf_iloop_port1 = data1;
    hsai_bfd_iloop_port_t *vrf_iloop_port2 = data2;

    if (!vrf_iloop_port1 || !vrf_iloop_port2)
    {
        return 0;
    }

    return (vrf_iloop_port1->vrf_id - vrf_iloop_port2->vrf_id);
}

hsai_bfd_session_t *hsai_bfd_session_search(uint32 local_discr)
{
    hsai_bfd_session_t bfd_session;
    struct ctc_avl_node *node = NULL;

    bfd_session.ipv6_session_info.local_discr = local_discr;

    node = ctc_avl_search(HSAI_BFD_SESSION_TREE, &bfd_session);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_bfd_session_t *hsai_bfd_session_create(uint32 local_discr)
{
    hsai_bfd_session_t *bfd_session = NULL;

    bfd_session = hsai_bfd_session_search(local_discr);
    if (NULL == bfd_session)
    {
        bfd_session = (hsai_bfd_session_t *)sal_malloc(sizeof(hsai_bfd_session_t));
        if (NULL == bfd_session)
        {
            return NULL;
        }

        sal_memset(bfd_session, 0, sizeof(hsai_bfd_session_t));
        bfd_session->ipv6_session_info.local_discr = local_discr;

        ctc_avl_insert(HSAI_BFD_SESSION_TREE, bfd_session);
    }

    return bfd_session;
}

int hsai_bfd_session_destroy(uint32 local_discr)
{
    hsai_bfd_session_t *bfd_session = NULL;

    bfd_session = hsai_bfd_session_search(local_discr);
    if (NULL == bfd_session)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_BFD_SESSION_TREE, bfd_session);
    sal_free(bfd_session);

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_pkt_filter_scl_add(uint32 entry_id, uint32 src_cid, ipv6_addr_t sid, uint16 vrf_id,
                                            uint8 strip_seg_len)
{
    ctc_scl_entry_t scl_entry;
    ctc_field_key_t field_key;
    ctc_scl_field_action_t field_action;
    ipv6_addr_t ip_da_mask;

    HSAI_BFD_MODULE_LOG_DEBUG("endtry id: %d, sid: %08X:%08X:%08X:%08X,src cid: %d, vrf id: %d, strip seg len: %d",
                              entry_id, sid[0], sid[1], sid[2], sid[3], src_cid, vrf_id, strip_seg_len);

    sal_memset(&scl_entry, 0, sizeof(ctc_scl_entry_t));
    sal_memset(&ip_da_mask, 1, sizeof(ipv6_addr_t));

    /** add scl entry.*/
    scl_entry.entry_id = entry_id;
    scl_entry.key_type = CTC_SCL_KEY_TCAM_IPV6;
    scl_entry.action_type = CTC_SCL_ACTION_INGRESS;
    scl_entry.mode = 1;

    HSAI_BFD_ERROR_RETURN(ctc_scl_add_entry(HSAI_SRV6_SID_SCL_GROUP, &scl_entry));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_L3_TYPE;
    field_key.data = CTC_PARSER_L3_TYPE_IPV6;
    field_key.mask = 0xf;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_L4_SRC_PORT;
    field_key.data = 0x1100 + strip_seg_len * 2;
    field_key.mask = 0xffff;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_L4_DST_PORT;
    field_key.data = strip_seg_len - 1;    /* only parser finaly sr pkt */
    field_key.mask = 0xffff;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_IPV6_DA;
    field_key.ext_data = sid;
    field_key.ext_mask = ip_da_mask;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_action, 0, sizeof(ctc_scl_field_action_t));
    field_action.type = CTC_SCL_FIELD_ACTION_TYPE_SRC_CID;
    field_action.data0 = src_cid;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_action_field(entry_id, &field_action));

    sal_memset(&field_action, 0, sizeof(ctc_scl_field_action_t));
    field_action.type = CTC_SCL_FIELD_ACTION_TYPE_VRFID;
    field_action.data0 = vrf_id;
    HSAI_BFD_ERROR_RETURN(ctc_scl_add_action_field(entry_id, &field_action));

    HSAI_BFD_ERROR_RETURN(ctc_scl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_pkt_filter_scl_del(uint32 entry_id)
{
    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    HSAI_BFD_ERROR_DO_NOTHING(ctc_scl_uninstall_entry(entry_id));
    HSAI_BFD_ERROR_RETURN(ctc_scl_remove_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_acl_del(uint32 entry_id)
{
    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    HSAI_BFD_ERROR_DO_NOTHING(ctc_acl_uninstall_entry(entry_id));
    HSAI_BFD_ERROR_RETURN(ctc_acl_remove_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_first_stage_pkt_decap_acl_add(uint32 entry_id, uint32 src_cid, uint32 metadata,
                                                       uint32 nexthop_id, uint8 strip_seg_len)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_packet_strip_t packet_strip;

    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d, src cid: %d, metadata: %d, nexthop id: %d, strip seg len: %d", entry_id,
                              src_cid, metadata, nexthop_id, strip_seg_len);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_FWD_EXT;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_PRIORITY;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_SRC_CID;
    key_field.data = src_cid;
    key_field.mask = 0xff;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L4;
    action_field.ext_data = &packet_strip;
    packet_strip.strip_extra_len = HSAI_SRV6_HEADER_LEN_SRH_WITHOUT_SEGMENT_LIST + (HSAI_SRV6_HEADER_LEN_ONE_SEGMENT * strip_seg_len);
    packet_strip.packet_type = PKT_TYPE_IPV6;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nexthop_id;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    if (metadata)
    {
        sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
        action_field.type = CTC_ACL_FIELD_ACTION_METADATA;
        action_field.data0 = metadata;
        HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));
    }

    HSAI_BFD_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_first_stage_pkt_decap_acl_del(uint32 entry_id)
{
    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    return hsai_bfd_srv6_parser_acl_del(entry_id);
}

int hsai_bfd_srv6_parser_second_stage_pkt_decap_acl_add(uint32 entry_id, uint32 metadata, uint32 nexthop_id,
                                                        uint8 strip_seg_len)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_packet_strip_t packet_strip;

    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d, metadata id: %d, nexthop id: %d, strip seg len: %d", entry_id, metadata,
                              nexthop_id, strip_seg_len);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_MAC;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_PRIORITY;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_METADATA;
    key_field.data = metadata;
    key_field.mask = 0xffffffff;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L2;
    action_field.ext_data = &packet_strip;
    packet_strip.strip_extra_len = (HSAI_SRV6_HEADER_LEN_ONE_SEGMENT * strip_seg_len);
    packet_strip.packet_type = PKT_TYPE_IP;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nexthop_id;
    HSAI_BFD_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    HSAI_BFD_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_second_stage_pkt_decap_acl_del(uint32 entry_id)
{
    HSAI_BFD_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    return hsai_bfd_srv6_parser_acl_del(entry_id);
}

int hsai_bfd_srv6_parser_rencap_nexthop_add(uint32 nexthop_id, ipv6_addr_t ip_da, ipv6_addr_t ip_sa, uint32 iloop_port)
{
    ctc_ip_tunnel_nh_param_t p_nh_param;

    HSAI_BFD_MODULE_LOG_DEBUG("nexthop id: %d, iloop port: %d, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X",
                              nexthop_id, iloop_port, ip_da[0], ip_da[1], ip_da[2], ip_da[3], ip_sa[0], ip_sa[1],
                              ip_sa[2], ip_sa[3]);

    sal_memset(&p_nh_param, 0, sizeof(ctc_ip_tunnel_nh_param_t));

    p_nh_param.tunnel_info.tunnel_type = CTC_TUNNEL_TYPE_IPV4_IN6;
    p_nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_MAP;

    sal_memcpy(p_nh_param.tunnel_info.ip_da.ipv6, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(p_nh_param.tunnel_info.ip_sa.ipv6, ip_sa, sizeof(ipv6_addr_t));

    p_nh_param.tunnel_info.flag |= CTC_IP_NH_TUNNEL_FLAG_IP_BFD;
    p_nh_param.tunnel_info.ttl = 255;
    p_nh_param.oif.gport = iloop_port;

    HSAI_BFD_ERROR_RETURN(ctc_nh_add_ip_tunnel(nexthop_id, &p_nh_param));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_rencap_nexthop_del(uint32 nexthop_id)
{
    HSAI_BFD_ERROR_RETURN(ctc_nh_remove_ip_tunnel(nexthop_id));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_resource_alloc(hsai_bfd_session_t *bfd_session)
{
    HSAI_BFD_PTR_CHECK(bfd_session);

    HSAI_BFD_MODULE_LOG_DEBUG("local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &bfd_session->scl_id));
    HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &bfd_session->src_cid));
    HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &bfd_session->first_stage_acl_id));
    HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &bfd_session->rencap_nhid));

    if (bfd_session->ipv6_session_info.strip_seg_len > 4)
    {
        HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &bfd_session->metadata));
        HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &bfd_session->second_stage_acl_id));
    }

    HSAI_BFD_ERROR_RETURN(
        hsai_srv6_sr_policy_iloop_route_port_alloc(bfd_session->ipv6_session_info.vrf_id, &bfd_session->iloop_port));

    HSAI_BFD_ERROR_RETURN(hsai_srv6_metadata_iloop_port_nhid_alloc(&bfd_session->iloop_metadata_nhid));

    HSAI_BFD_MODULE_LOG_DEBUG("scl id: %d, cid: %d, first acl id: %d, rencap nhid: %d, metadata: %d, second acl id: "
                              "%d, iloop port: %d, iloop nexthop: %d",
                              bfd_session->scl_id, bfd_session->src_cid, bfd_session->first_stage_acl_id,
                              bfd_session->rencap_nhid, bfd_session->metadata, bfd_session->second_stage_acl_id,
                              bfd_session->iloop_port, bfd_session->iloop_metadata_nhid);

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_resource_free(hsai_bfd_session_t *bfd_session)
{
    HSAI_BFD_PTR_CHECK(bfd_session);

    HSAI_BFD_MODULE_LOG_DEBUG("local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_SCL_ID_OPF, 1, bfd_session->scl_id));
    HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, bfd_session->src_cid));
    HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, bfd_session->first_stage_acl_id));
    HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, bfd_session->rencap_nhid));

    if (bfd_session->ipv6_session_info.strip_seg_len > 4)
    {
        HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_METADATA_OPF, 1, bfd_session->metadata));
        HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, bfd_session->second_stage_acl_id));
    }

    HSAI_BFD_ERROR_DO_NOTHING(
        hsai_srv6_sr_policy_iloop_route_port_release(bfd_session->ipv6_session_info.vrf_id, bfd_session->iloop_port));
    HSAI_BFD_ERROR_DO_NOTHING(hsai_srv6_metadata_iloop_port_nhid_release(bfd_session->iloop_metadata_nhid));

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_add(hsai_bfd_session_t *bfd_session)
{
    uint8 first_stage_strip_seg_len = 0;
    uint32 first_stage_nexthop = 0;
    uint8 second_stage_strip_seg_len = 0;
    uint32 second_stage_nexthop = 0;

    HSAI_BFD_PTR_CHECK(bfd_session);

    HSAI_BFD_MODULE_LOG_DEBUG("local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    HSAI_BFD_ERROR_RETURN(hsai_bfd_srv6_parser_resource_alloc(bfd_session));

    HSAI_BFD_ERROR_RETURN(
        hsai_bfd_srv6_parser_rencap_nexthop_add(bfd_session->rencap_nhid, bfd_session->ipv6_session_info.ipv6_sa,
                                                bfd_session->ipv6_session_info.ipv6_da, bfd_session->iloop_port));

    HSAI_BFD_ERROR_RETURN(hsai_bfd_srv6_parser_pkt_filter_scl_add(
        bfd_session->scl_id, bfd_session->src_cid, bfd_session->ipv6_session_info.ipv6_sa,
        bfd_session->ipv6_session_info.vrf_id, bfd_session->ipv6_session_info.strip_seg_len));

    first_stage_strip_seg_len = bfd_session->ipv6_session_info.strip_seg_len;
    first_stage_nexthop = bfd_session->rencap_nhid;

    if (bfd_session->ipv6_session_info.strip_seg_len > 4)
    {
        first_stage_strip_seg_len = 4;
        first_stage_nexthop = bfd_session->iloop_metadata_nhid;
        second_stage_strip_seg_len = bfd_session->ipv6_session_info.strip_seg_len - 4;
        second_stage_nexthop = bfd_session->rencap_nhid;
    }

    HSAI_BFD_ERROR_RETURN(hsai_bfd_srv6_parser_first_stage_pkt_decap_acl_add(
        bfd_session->first_stage_acl_id, bfd_session->scl_id, bfd_session->metadata, first_stage_nexthop,
        first_stage_strip_seg_len));

    if (bfd_session->ipv6_session_info.strip_seg_len > 4)
    {
        HSAI_BFD_ERROR_RETURN(hsai_bfd_srv6_parser_second_stage_pkt_decap_acl_add(
            bfd_session->second_stage_acl_id, bfd_session->metadata, second_stage_nexthop, second_stage_strip_seg_len));
    }

    return HSAI_E_NONE;
}

int hsai_bfd_srv6_parser_del(hsai_bfd_session_t *bfd_session)
{
    HSAI_BFD_PTR_CHECK(bfd_session);

    HSAI_BFD_MODULE_LOG_DEBUG("local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    if (bfd_session->ipv6_session_info.strip_seg_len > 4)
    {
        HSAI_BFD_ERROR_DO_NOTHING(
            hsai_bfd_srv6_parser_second_stage_pkt_decap_acl_del(bfd_session->second_stage_acl_id));
    }

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_srv6_parser_first_stage_pkt_decap_acl_del(bfd_session->first_stage_acl_id));

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_srv6_parser_pkt_filter_scl_del(bfd_session->scl_id));

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_srv6_parser_rencap_nexthop_del(bfd_session->rencap_nhid));

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_srv6_parser_resource_free(bfd_session));

    return HSAI_E_NONE;
}

hsai_bfd_iloop_port_t *hsai_bfd_vrf_iloop_port_search(uint16 vrf_id)
{
    hsai_bfd_iloop_port_t vrf_iloop_port;
    struct ctc_avl_node *node = NULL;

    sal_memset(&vrf_iloop_port, 0, sizeof(hsai_bfd_iloop_port_t));

    vrf_iloop_port.vrf_id = vrf_id;

    node = ctc_avl_search(HSAI_BFD_VRF_ILOOP_PORT_TREE, &vrf_iloop_port);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}


hsai_bfd_iloop_port_t *hsai_bfd_vrf_iloop_port_create(uint16 vrf_id)
{
    hsai_bfd_iloop_port_t *vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        vrf_iloop_port = (hsai_bfd_iloop_port_t *)sal_malloc(sizeof(hsai_bfd_iloop_port_t));
        if (NULL == vrf_iloop_port)
        {
            return NULL;
        }

        sal_memset(vrf_iloop_port, 0, sizeof(hsai_bfd_iloop_port_t));

        vrf_iloop_port->vrf_id = vrf_id;

        ctc_avl_insert(HSAI_BFD_VRF_ILOOP_PORT_TREE, vrf_iloop_port);
    }

    return vrf_iloop_port;
}


int hsai_bfd_vrf_iloop_port_destroy(uint16 vrf_id)
{
    hsai_bfd_iloop_port_t *vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_BFD_VRF_ILOOP_PORT_TREE, vrf_iloop_port);

    sal_free(vrf_iloop_port);

    return HSAI_E_NONE;
}


int hsai_bfd_init_vrf_iloop_port(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;
    hsai_bfd_iloop_port_t *bfd_vrf_iloop_port = NULL;
    ctc_misc_nh_param_t misc_nh_param;
    uint32 iloop_port;

    HSAI_BFD_MODULE_LOG_DEBUG("sbfd vrf: %d internal iloop port create.", vrf_id);

    bfd_vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);
    if (bfd_vrf_iloop_port)
    {
        return HSAI_E_NONE;
    }

    HSAI_BFD_ERROR_RETURN(hsai_lib_iloop_route_port_alloc(vrf_id, &iloop_port));
    
    bfd_vrf_iloop_port = hsai_bfd_vrf_iloop_port_create(vrf_id);
    if (NULL == bfd_vrf_iloop_port)
    {
        return HSAI_E_NO_MEMORY;
    }

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    bfd_vrf_iloop_port->iloop_port = vrf_iloop_port->iloop_port;

    /* 5. alloc iloop port misc nexthop. */
    HSAI_BFD_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &bfd_vrf_iloop_port->iloop_port_misc_nexthop));
    sal_memset(&misc_nh_param, 0, sizeof(ctc_misc_nh_param_t));
    misc_nh_param.gport = vrf_iloop_port->iloop_port;
    misc_nh_param.dsnh_offset = bfd_vrf_iloop_port->iloop_port_misc_nexthop;
    misc_nh_param.type = CTC_MISC_NH_TYPE_FLEX_EDIT_HDR;

    misc_nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IP_HDR;
    misc_nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_IP;
    misc_nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_L4_HDR;
    misc_nh_param.misc_param.flex_edit.packet_type = CTC_MISC_NH_PACKET_TYPE_UDPORTCP;
    misc_nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_L4_PORT;
    misc_nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_UDP_PORT;

    HSAI_BFD_ERROR_RETURN(ctc_nh_add_misc(bfd_vrf_iloop_port->iloop_port_misc_nexthop, &misc_nh_param));

    HSAI_BFD_MODULE_LOG_DEBUG(
        "sbfd vrf: %d iloop port init finish, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
        vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
        vrf_iloop_port->iloop_port_nh_eloop_port);

    return HSAI_E_NONE;
}

int hsai_bfd_deinit_vrf_iloop_port(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;
    hsai_bfd_iloop_port_t *bfd_vrf_iloop_port = NULL;

    HSAI_BFD_MODULE_LOG_DEBUG("sbfd vrf: %d internal iloop port destroy.", vrf_id);

    bfd_vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);
    if (NULL == bfd_vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }


    HSAI_BFD_MODULE_LOG_DEBUG(
    "sbfd vrf: %d iloop port deinit, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
    vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
    vrf_iloop_port->iloop_port_nh_eloop_port);

    /* 1. remove iloop port misc nexthop. */
    HSAI_BFD_ERROR_DO_NOTHING(ctc_nh_remove_misc(bfd_vrf_iloop_port->iloop_port_misc_nexthop));
    HSAI_BFD_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, bfd_vrf_iloop_port->iloop_port_misc_nexthop));

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_vrf_iloop_port_destroy(vrf_id));

    HSAI_BFD_ERROR_DO_NOTHING(hsai_lib_iloop_route_port_release(vrf_id, vrf_iloop_port->iloop_port));


    return HSAI_E_NONE;
}

int hsai_bfd_sbfd_ipv6_reflect_iloop_port_misc_nh_alloc(uint16 vrf_id, uint32 *iloop_port_misc_nh)
{
    hsai_bfd_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_PTR_CHECK(iloop_port_misc_nh);

    HSAI_BFD_MODULE_LOG_DEBUG("vrf id: %d", vrf_id);

    vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_BFD_ERROR_RETURN(hsai_bfd_init_vrf_iloop_port(vrf_id));

        vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);
        if (NULL == vrf_iloop_port)
        {
            HSAI_BFD_MODULE_LOG_ERROR("sbfd vrf: %d iloop port init failed!", vrf_id);
            return HSAI_E_INIT_FAIL;
        }
    }

    vrf_iloop_port->iloop_misc_nh_ref_count++;

    *iloop_port_misc_nh = vrf_iloop_port->iloop_port_misc_nexthop;

    HSAI_BFD_MODULE_LOG_DEBUG("vrf id: %d, iloop port misc nh: %d", vrf_id, *iloop_port_misc_nh);

    return HSAI_E_NONE;
}

int hsai_bfd_sr_policy_iloop_port_misc_nh_release(uint16 vrf_id, uint32 iloop_port_misc_nh)
{
    hsai_bfd_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_BFD_MODULE_LOG_DEBUG("vrf id: %d, iloop port misc nh: %d", vrf_id, iloop_port_misc_nh);

    vrf_iloop_port = hsai_bfd_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_BFD_MODULE_LOG_WARN("bfd vrf: %d iloop port : %d not found!", vrf_id, iloop_port_misc_nh);
        return HSAI_E_NOT_EXIST;
    }

    if (iloop_port_misc_nh != vrf_iloop_port->iloop_port_misc_nexthop)
    {
        HSAI_BFD_MODULE_LOG_WARN(
            "inconsistent infomation for vrf id %d and user iloop port %d, actually iloop port is %d !", vrf_id,
            iloop_port_misc_nh, vrf_iloop_port->iloop_port_misc_nexthop);
    }

    vrf_iloop_port->iloop_misc_nh_ref_count--;

    if (vrf_iloop_port->iloop_misc_nh_ref_count <= 0)
    {
        HSAI_BFD_ERROR_RETURN(hsai_bfd_deinit_vrf_iloop_port(vrf_id));
    }

    return HSAI_E_NONE;
}


int hsai_bfd_create_ipv6_session(hsai_bfd_session_t *bfd_session)
{
    ctc_oam_lmep_t lmep;
    ctc_oam_bfd_lmep_t *b_lmep = NULL;
    ctc_oam_rmep_t rmep;
    ctc_oam_bfd_rmep_t *b_rmep = NULL;
    ctc_oam_update_t b_update;

    HSAI_BFD_PTR_CHECK(bfd_session);

    HSAI_BFD_MODULE_LOG_DEBUG("local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));
    sal_memset(&rmep, 0, sizeof(ctc_oam_rmep_t));
    sal_memset(&b_update, 0, sizeof(b_update));

    b_lmep = &lmep.u.bfd_lmep;
    b_rmep = &rmep.u.bfd_rmep;

    lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;

    lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    b_lmep->master_gchip = hsai_lchip_id;
    b_lmep->local_diag = bfd_session->ipv6_session_info.local_diag;
    b_lmep->local_state = bfd_session->ipv6_session_info.local_state;
    b_lmep->local_detect_mult = bfd_session->ipv6_session_info.local_detect_mult;
    b_lmep->desired_min_tx_interval = bfd_session->ipv6_session_info.desired_min_tx_interval;
    b_lmep->ttl = bfd_session->ipv6_session_info.ttl;
    b_lmep->bfd_src_port = bfd_session->ipv6_session_info.bfd_src_port;
    b_lmep->nhid = bfd_session->nexthop_id;

    if (HSAI_BFD_NH_TYPE_ROUTE == bfd_session->ipv6_session_info.nh_type
        || HSAI_BFD_NH_TYPE_SR_POLICY == bfd_session->ipv6_session_info.nh_type)
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_IPV6_ENCAP;
        sal_memcpy(b_lmep->ipv6_sa, bfd_session->ipv6_session_info.ipv6_sa, sizeof(ipv6_addr_t));
        sal_memcpy(b_lmep->ipv6_da, bfd_session->ipv6_session_info.ipv6_da, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_IP_SINGLE_HOP))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_IP_SINGLE_HOP;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_EN))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_MEP_EN;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_ON_CPU))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_MEP_ON_CPU;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_BINDING_EN))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_BINDING_EN;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_INITIATOR))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_SBFD_INITIATOR;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        b_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_SBFD_REFLECTOR;
        lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_add_lmep(&lmep));
    bfd_session->lmep_index = lmep.lmep_index;

    rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    b_rmep->remote_discr = bfd_session->ipv6_session_info.remote_discr;
    b_rmep->required_min_rx_interval = bfd_session->ipv6_session_info.required_min_rx_interval;
    b_rmep->remote_diag = bfd_session->ipv6_session_info.remote_diag;
    b_rmep->remote_state = bfd_session->ipv6_session_info.remote_state;
    b_rmep->remote_detect_mult = bfd_session->ipv6_session_info.remote_detect_mult;

    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.remote_flag, HSAI_BFD_REMOTE_FLAG_MEP_EN))
    {
        b_rmep->flag |= CTC_OAM_BFD_RMEP_FLAG_MEP_EN;
    }
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.remote_flag, HSAI_BFD_REMOTE_FLAG_SBFD_REFLECT))
    {
        rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_add_rmep(&rmep));
    bfd_session->rmep_index = rmep.rmep_index;

    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_CC_EN))
    {
        b_update.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
        b_update.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
        b_update.is_local = TRUE;
        b_update.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_CC_EN;
        b_update.update_value = TRUE;
        HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&b_update));
    }

    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, lmep index: %d, remote index: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              bfd_session->lmep_index, bfd_session->rmep_index);

    return HSAI_E_NONE;
}

int hsai_bfd_destory_ipv6_session(hsai_bfd_session_t *bfd_session)
{
    ctc_oam_lmep_t lmep;
    ctc_oam_rmep_t rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d", bfd_session->ipv6_session_info.local_discr,
                              bfd_session->ipv6_session_info.remote_discr);

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));
    sal_memset(&rmep, 0, sizeof(ctc_oam_rmep_t));

    rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.remote_flag, HSAI_BFD_REMOTE_FLAG_SBFD_REFLECT))
    {
        rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_DO_NOTHING(ctc_oam_remove_rmep(&rmep));
    HSAI_BFD_ERROR_DO_NOTHING(ctc_oam_remove_lmep(&lmep));

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_entry_add(hsai_ipv6_bfd_session_info_t *session_info)
{
    hsai_bfd_session_t *bfd_session = NULL;
    uint32 nexthop_id;

    HSAI_BFD_PTR_CHECK(session_info);

    HSAI_BFD_MODULE_LOG_DEBUG(
        " local discr: %d, flag:%d, state: %d, diag: %d, detect mult: %d, min tx interval: %d, "
        "ttl: %d, cos: %d, src port: %d, vrf: %d, ipv6 sa: %08X:%08X:%08X:%08X, ipv6 da: %08X:%08X:%08X:%08X",
        session_info->local_discr, session_info->local_flag, session_info->local_state, session_info->local_diag,
        session_info->local_detect_mult, session_info->desired_min_tx_interval, session_info->ttl, session_info->cos,
        session_info->bfd_src_port, session_info->vrf_id, session_info->ipv6_sa[0], session_info->ipv6_sa[1],
        session_info->ipv6_sa[2], session_info->ipv6_sa[3], session_info->ipv6_da[0], session_info->ipv6_da[1],
        session_info->ipv6_da[2], session_info->ipv6_da[3]);

    HSAI_BFD_MODULE_LOG_DEBUG(" remote discr: %d, flag:%d, state: %d, diag: %d, detect mult: %d, min tx interval: %d",
                              session_info->remote_discr, session_info->remote_flag, session_info->remote_state,
                              session_info->remote_diag, session_info->remote_detect_mult,
                              session_info->required_min_rx_interval);
    

    if (HSAI_BFD_NH_TYPE_SR_POLICY == session_info->nh_type)
    {
        HSAI_BFD_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(session_info->vrf_id, session_info->ipv6_da,
                                                                      HSAI_SRV6_PROTO_UDP, &nexthop_id));
    }
    else if (HSAI_BFD_NH_TYPE_REFLECT == session_info->nh_type)
    {
        HSAI_BFD_ERROR_RETURN(hsai_bfd_sbfd_ipv6_reflect_iloop_port_misc_nh_alloc(session_info->vrf_id, &nexthop_id));
    }
    else
    {
        HSAI_BFD_ERROR_RETURN(hsai_ipuc_ipv6_lpm_nexthop_get(session_info->vrf_id, session_info->ipv6_da, &nexthop_id));
    }

    bfd_session = hsai_bfd_session_create(session_info->local_discr);
    if (NULL == bfd_session)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(bfd_session->flag, HSAI_BFD_SESSION_FLAG_ALREADLY))
    {
        return HSAI_E_EXIST;
    }

    HSAI_SET_FLAG(bfd_session->flag, HSAI_BFD_SESSION_FLAG_ALREADLY);
    sal_memcpy(&bfd_session->ipv6_session_info, session_info, sizeof(hsai_ipv6_bfd_session_info_t));
    bfd_session->nexthop_id = nexthop_id;

    if (HSAI_BFD_NH_TYPE_SR_POLICY == session_info->nh_type)
    {
        HSAI_BFD_ERROR_RETURN(hsai_bfd_srv6_parser_add(bfd_session));
    }

    HSAI_BFD_ERROR_RETURN(hsai_bfd_create_ipv6_session(bfd_session));

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_entry_del(uint32 local_discr)
{

    hsai_bfd_session_t *bfd_session = NULL;

    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d", local_discr);

    bfd_session = hsai_bfd_session_search(local_discr);
    if (NULL == bfd_session)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_destory_ipv6_session(bfd_session));

    if (HSAI_BFD_NH_TYPE_SR_POLICY == bfd_session->ipv6_session_info.nh_type)
    {
        HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_srv6_parser_del(bfd_session));
        HSAI_BFD_ERROR_DO_NOTHING(hsai_srv6_sr_policy_proto_nexthop_release(
            bfd_session->ipv6_session_info.vrf_id, bfd_session->ipv6_session_info.ipv6_da, HSAI_SRV6_PROTO_UDP));
    }

    if (HSAI_BFD_NH_TYPE_REFLECT == bfd_session->ipv6_session_info.nh_type)
    {
        HSAI_BFD_ERROR_DO_NOTHING(hsai_bfd_sr_policy_iloop_port_misc_nh_release(
            bfd_session->ipv6_session_info.vrf_id, bfd_session->nexthop_id));
    }

    HSAI_BFD_ERROR_RETURN(hsai_bfd_session_destroy(local_discr));

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_mep_en(hsai_bfd_session_t *bfd_session, bool enable)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, enable: %s", bfd_session->ipv6_session_info.local_discr,
                              BOOL_TO_STR(enable));

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_MEP_EN;
    p_lmep.update_value = enable;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    if (enable)
    {
        HSAI_SET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_EN);
    }
    else
    {
        HSAI_UNSET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_EN);
    }

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_cc_en(hsai_bfd_session_t *bfd_session, bool enable)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, enable: %s", bfd_session->ipv6_session_info.local_discr,
                              BOOL_TO_STR(enable));

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_CC_EN;
    p_lmep.update_value = enable;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    if (enable)
    {
        HSAI_SET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_CC_EN);
    }
    else
    {
        HSAI_UNSET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_CC_EN);
    }

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_tx_cos(hsai_bfd_session_t *bfd_session, uint8 cos)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, cos: %d", bfd_session->ipv6_session_info.local_discr, cos);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_TX_COS_EXP;
    p_lmep.update_value = cos;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.cos = cos;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_tx_timer(hsai_bfd_session_t *bfd_session, uint16 min_interval, uint8 detect_mult)
{
    ctc_oam_update_t p_lmep;
    ctc_oam_bfd_timer_t bfd_timer;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, min interval: %d, detect mult: %d",
                              bfd_session->ipv6_session_info.local_discr, min_interval, detect_mult);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));
    sal_memset(&bfd_timer, 0, sizeof(ctc_oam_bfd_timer_t));

    p_lmep.p_update_value = &bfd_timer;

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_TX_TIMER;
    bfd_timer.min_interval = min_interval;
    bfd_timer.detect_mult = detect_mult;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.local_detect_mult = detect_mult;
    bfd_session->ipv6_session_info.desired_min_tx_interval = min_interval;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_actual_tx_timer(hsai_bfd_session_t *bfd_session, uint16 min_interval)
{
    ctc_oam_update_t p_lmep;
    ctc_oam_bfd_timer_t bfd_timer;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, min interval: %d", bfd_session->ipv6_session_info.local_discr,
                              min_interval);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));
    sal_memset(&bfd_timer, 0, sizeof(ctc_oam_bfd_timer_t));

    p_lmep.p_update_value = &bfd_timer;

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_ACTUAL_TX_TIMER;
    bfd_timer.min_interval = min_interval;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.desired_min_tx_interval = min_interval;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_diag(hsai_bfd_session_t *bfd_session, uint8 diag)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, diag: %d", bfd_session->ipv6_session_info.local_discr, diag);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_DIAG;
    p_lmep.update_value = diag;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.local_diag = diag;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_state(hsai_bfd_session_t *bfd_session, uint8 state)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, state: %d", bfd_session->ipv6_session_info.local_discr, state);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_STATE;
    p_lmep.update_value = state;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.local_state = state;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_discr(hsai_bfd_session_t *bfd_session, uint32 discr)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" old local discr: %d, new local discr: %d", bfd_session->ipv6_session_info.local_discr,
                              discr);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_DISCR;
    p_lmep.update_value = discr;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    HSAI_BFD_ERROR_RETURN(ctc_avl_remove(HSAI_BFD_SESSION_TREE, bfd_session));

    bfd_session->ipv6_session_info.local_discr = discr;

    HSAI_BFD_ERROR_RETURN(ctc_avl_insert(HSAI_BFD_SESSION_TREE, bfd_session));

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_tx_rx_timer(hsai_bfd_session_t *bfd_session, uint16 tx_min_interval,
                                                   uint8 tx_detect_mult, uint16 rx_min_interval, uint8 rx_detect_mult)
{
    ctc_oam_update_t p_lmep;
    ctc_oam_bfd_timer_t bfd_timer[2];

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(
        " local discr: %d, tx min interval: %d, tx detect mult: %d, rx min interval: %d, rx detect mult: %d",
        bfd_session->ipv6_session_info.local_discr, tx_min_interval, tx_detect_mult, rx_min_interval, rx_detect_mult);

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));
    sal_memset(&bfd_timer, 0, sizeof(ctc_oam_bfd_timer_t) * 2);

    p_lmep.p_update_value = &bfd_timer;

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_TX_RX_TIMER;
    bfd_timer[0].min_interval = tx_min_interval;
    bfd_timer[0].detect_mult = tx_detect_mult;
    bfd_timer[1].min_interval = rx_min_interval;
    bfd_timer[1].detect_mult = rx_detect_mult;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    bfd_session->ipv6_session_info.local_detect_mult = tx_detect_mult;
    bfd_session->ipv6_session_info.desired_min_tx_interval = tx_min_interval;
    bfd_session->ipv6_session_info.local_detect_mult = rx_detect_mult;
    bfd_session->ipv6_session_info.desired_min_tx_interval = rx_min_interval;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_local_mep_on_cpu(hsai_bfd_session_t *bfd_session, bool enable)
{
    ctc_oam_update_t p_lmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, enable: %s", bfd_session->ipv6_session_info.local_discr,
                              BOOL_TO_STR(enable));

    sal_memset(&p_lmep, 0, sizeof(ctc_oam_update_t));

    p_lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_lmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_lmep.is_local = TRUE;

    p_lmep.update_type = CTC_OAM_BFD_LMEP_UPDATE_TYPE_MEP_ON_CPU;
    p_lmep.update_value = enable;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_lmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_lmep(&p_lmep));

    if (enable)
    {
        HSAI_SET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_ON_CPU);
    }
    else
    {
        HSAI_UNSET_FLAG(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_MEP_ON_CPU);
    }

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_mep_en(hsai_bfd_session_t *bfd_session, bool enable)
{
    ctc_oam_update_t p_rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, enable: %s",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              BOOL_TO_STR(enable));

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_MEP_EN;
    p_rmep.update_value = enable;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    if (enable)
    {
        HSAI_SET_FLAG(bfd_session->ipv6_session_info.remote_flag, HSAI_BFD_REMOTE_FLAG_MEP_EN);
    }
    else
    {
        HSAI_UNSET_FLAG(bfd_session->ipv6_session_info.remote_flag, HSAI_BFD_REMOTE_FLAG_MEP_EN);
    }

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_rx_timer(hsai_bfd_session_t *bfd_session, uint16 min_interval,
                                                 uint8 detect_mult)
{
    ctc_oam_update_t p_rmep;
    ctc_oam_bfd_timer_t bfd_timer;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, min interval: %d, detect mult: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              min_interval, detect_mult);

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));
    sal_memset(&bfd_timer, 0, sizeof(ctc_oam_bfd_timer_t));

    p_rmep.p_update_value = &bfd_timer;

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_RX_TIMER;
    bfd_timer.min_interval = min_interval;
    bfd_timer.detect_mult = detect_mult;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    bfd_session->ipv6_session_info.remote_detect_mult = detect_mult;
    bfd_session->ipv6_session_info.required_min_rx_interval = min_interval;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_actual_tx_timer(hsai_bfd_session_t *bfd_session, uint16 min_interval)
{
    ctc_oam_update_t p_rmep;
    ctc_oam_bfd_timer_t bfd_timer;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, min interval: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              min_interval);

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));
    sal_memset(&bfd_timer, 0, sizeof(ctc_oam_bfd_timer_t));

    p_rmep.p_update_value = &bfd_timer;

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_ACTUAL_RX_TIMER;
    bfd_timer.min_interval = min_interval;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    bfd_session->ipv6_session_info.required_min_rx_interval = min_interval;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_diag(hsai_bfd_session_t *bfd_session, uint8 diag)
{
    ctc_oam_update_t p_rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, diag: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              diag);

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_DIAG;
    p_rmep.update_value = diag;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    bfd_session->ipv6_session_info.remote_diag = diag;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_state(hsai_bfd_session_t *bfd_session, uint8 state)
{
    ctc_oam_update_t p_rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, state: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              state);

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_STATE;
    p_rmep.update_value = state;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    bfd_session->ipv6_session_info.remote_state = state;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_discr(hsai_bfd_session_t *bfd_session, uint32 discr)
{
    ctc_oam_update_t p_rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, old remote discr: %d, new remote discr: %d",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              discr);

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_DISCR;
    p_rmep.update_value = discr;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    bfd_session->ipv6_session_info.remote_discr = discr;

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_update_remote_learn_en(hsai_bfd_session_t *bfd_session, bool enable)
{
    ctc_oam_update_t p_rmep;

    HSAI_BFD_PTR_CHECK(bfd_session);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, remote discr: %d, enable: %s",
                              bfd_session->ipv6_session_info.local_discr, bfd_session->ipv6_session_info.remote_discr,
                              BOOL_TO_STR(enable));

    sal_memset(&p_rmep, 0, sizeof(ctc_oam_update_t));

    p_rmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    p_rmep.key.u.bfd.discr = bfd_session->ipv6_session_info.local_discr;
    p_rmep.is_local = FALSE;

    p_rmep.update_type = CTC_OAM_BFD_RMEP_UPDATE_TYPE_LEARN_EN;
    p_rmep.update_value = enable;
	
    if (HSAI_FLAG_ISSET(bfd_session->ipv6_session_info.local_flag, HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        p_rmep.key.flag |= CTC_OAM_KEY_FLAG_SBFD_REFLECTOR;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_update_rmep(&p_rmep));

    return HSAI_E_NONE;
}

int hsai_bfd_ipv6_session_entry_update(hsai_ipv6_bfd_session_info_update_t *session_update_info)
{
    hsai_bfd_session_t *bfd_session = NULL;

    HSAI_BFD_PTR_CHECK(session_update_info);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, is local: %d, update type: %d, update vlaue: %d, tx min interval: %d, "
                              "tx detect mult: %d, rx min interval: %d, rx detect mult: %d",
                              session_update_info->local_discr, session_update_info->is_local,
                              session_update_info->update_type, session_update_info->update_value,
                              session_update_info->tx_min_interval, session_update_info->tx_detect_mult,
                              session_update_info->rx_min_interval, session_update_info->rx_detect_mult);

    bfd_session = hsai_bfd_session_search(session_update_info->local_discr);
    if (NULL == bfd_session)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (session_update_info->is_local)
    {
        if (HSAI_BFD_LOCAL_UPDATE_TYPE_SESSION_EN == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_mep_en(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_CC_EN == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_cc_en(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_TX_COS_EXP == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_tx_cos(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_TX_TIMER == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_tx_timer(bfd_session, session_update_info->tx_min_interval,
                                                               session_update_info->tx_detect_mult);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_ACTUAL_TX_TIMER == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_actual_tx_timer(bfd_session,
                                                                      session_update_info->tx_min_interval);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_DIAG == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_diag(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_STATE == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_state(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_TX_RX_TIMER == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_tx_rx_timer(
                bfd_session, session_update_info->tx_min_interval, session_update_info->tx_detect_mult,
                session_update_info->rx_min_interval, session_update_info->rx_detect_mult);
        }

        if (HSAI_BFD_LOCAL_UPDATE_TYPE_SESSION_ON_CPU == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_local_mep_on_cpu(bfd_session, session_update_info->update_value);
        }
    }
    else
    {
        if (HSAI_BFD_REMOTE_UPDATE_TYPE_SESSION_EN == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_remote_mep_en(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_REMOTE_UPDATE_TYPE_RX_TIMER == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_remote_rx_timer(bfd_session, session_update_info->rx_min_interval,
                                                                session_update_info->rx_detect_mult);
        }

        if (HSAI_BFD_REMOTE_UPDATE_TYPE_ACTUAL_RX_TIMER == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_remote_actual_tx_timer(bfd_session,
                                                                       session_update_info->rx_min_interval);
        }

        if (HSAI_BFD_REMOTE_UPDATE_TYPE_STATE == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_remote_state(bfd_session, session_update_info->update_value);
        }

        if (HSAI_BFD_REMOTE_UPDATE_TYPE_DISCR == session_update_info->update_type)
        {
            return hsai_bfd_ipv6_session_update_remote_discr(bfd_session, session_update_info->update_value);
        }
    }

    return HSAI_E_NONE;
}

int hsai_bfd_frr_session_avl_cmp(void *data1, void *data2)
{
    hsai_bfd_frr_session_t *frr_session1 = data1;
    hsai_bfd_frr_session_t *frr_session2 = data2;

    if (!frr_session1 || !frr_session2)
    {
        return 0;
    }

    return (frr_session1->frr_session_id - frr_session2->frr_session_id);
}


hsai_bfd_frr_session_t *hsai_bfd_frr_session_search(hsai_bfd_session_t *bfd_session, uint32 frr_session_id)
{
    hsai_bfd_frr_session_t frr_session;
    struct ctc_avl_node *node = NULL;

    sal_memset(&frr_session, 0, sizeof(hsai_bfd_frr_session_t));

    frr_session.frr_session_id = frr_session_id;

    if (NULL == bfd_session->frr_session_tree)
    {
        return NULL;
    }

    node = ctc_avl_search(bfd_session->frr_session_tree, &frr_session);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}


hsai_bfd_frr_session_t *hsai_bfd_frr_session_create(hsai_bfd_session_t *bfd_session, uint32 frr_session_id)
{
    hsai_bfd_frr_session_t * frr_session;

    if (NULL == bfd_session)
    {
        return NULL;
    }

    if (NULL == bfd_session->frr_session_tree)
    {
        ctc_avl_create(&bfd_session->frr_session_tree, 0, hsai_bfd_frr_session_avl_cmp);
    }
    
    if (NULL == bfd_session->frr_session_tree)
    {
        return NULL;
    }

    frr_session = hsai_bfd_frr_session_search(bfd_session, frr_session_id);

    if (NULL == frr_session)
    {
        frr_session = (hsai_bfd_frr_session_t *)sal_malloc(sizeof(hsai_bfd_frr_session_t));
        if (NULL == frr_session)
        {
            return NULL;
        }

        sal_memset(frr_session, 0, sizeof(hsai_bfd_frr_session_t));

        frr_session->frr_session_id = frr_session_id;

        ctc_avl_insert(bfd_session->frr_session_tree, frr_session);
    }

    return frr_session;
}


int hsai_bfd_frr_session_destroy(hsai_bfd_session_t *bfd_session, uint32 frr_session_id)
{
    hsai_bfd_frr_session_t * frr_session;
    
    if (NULL == bfd_session)
    {
        return HSAI_E_INVALID_PARAM;
    }

    frr_session = hsai_bfd_frr_session_search(bfd_session, frr_session_id);
    if (NULL == frr_session)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(bfd_session->frr_session_tree, frr_session);

    sal_free(frr_session);

    return HSAI_E_NONE;
}


int hsai_bfd_ipv6_session_entry_update_frr(hsai_ipv6_bfd_session_info_update_t *session_update_info)
{
    hsai_bfd_session_t *bfd_session = NULL;
    hsai_bfd_frr_session_t * frr_session;

    HSAI_BFD_PTR_CHECK(session_update_info);
    HSAI_BFD_MODULE_LOG_DEBUG(" local discr: %d, is local: %d, update type: %d, update vlaue: %d",
                              session_update_info->local_discr, session_update_info->is_local,
                              session_update_info->update_type, session_update_info->update_value);

    bfd_session = hsai_bfd_session_search(session_update_info->local_discr);
    if (NULL == bfd_session)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_BFD_LOCAL_UPDATE_TYPE_FRR_ADD == session_update_info->update_type)
    {
        frr_session = hsai_bfd_frr_session_search(bfd_session, session_update_info->update_value);
        if (NULL == frr_session)
        {
            frr_session = hsai_bfd_frr_session_create(bfd_session, session_update_info->update_value);
        }
    }
    else if (HSAI_BFD_LOCAL_UPDATE_TYPE_FRR_DEL == session_update_info->update_type)
    {
        frr_session = hsai_bfd_frr_session_search(bfd_session, session_update_info->update_value);
        if (frr_session)
        {
            hsai_bfd_frr_session_destroy(bfd_session, session_update_info->update_value);
        }
    }
    else
    {
        return HSAI_E_INVALID_PARAM;
    }

    return HSAI_E_NONE;
}

int hsai_bfd_learning_session_init()
{
    ctc_oam_lmep_t lmep;
    ctc_oam_bfd_lmep_t *bfd_lmep = NULL;

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));

    bfd_lmep = &lmep.u.bfd_lmep;
    lmep.key.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    lmep.key.u.bfd.discr = HSAI_BFD_SESSION_LEARNING_DISCR;
    bfd_lmep->flag |= CTC_OAM_BFD_LMEP_FLAG_MEP_ON_CPU;
    HSAI_BFD_ERROR_RETURN(ctc_oam_add_lmep(&lmep));

    HSAI_BFD_MODULE_LOG_DEBUG(" learning bfd session lmep index: %d", lmep.lmep_index);

    return HSAI_E_NONE;
}

int32 hsai_bfd_oam_isr_dump_example(ctc_oam_event_entry_t *mep_info)
{
    uint32 mep_defect_bitmap_cmp = 0;
    uint32 mep_defect_bitmap_temp = 0;
    uint32 mep_index = 0;
    uint8 index = 0;

    static uint32 mep_defect_bitmap_s[1024];

    if (!mep_info->is_remote)
    {
        mep_index = mep_info->lmep_index;
        HSAI_BFD_MODULE_LOG_DEBUG("  mep_index        : 0x%-4x\r\n", mep_index);

        mep_defect_bitmap_temp =
            ((mep_info->event_bmp & CTC_OAM_DEFECT_UNEXPECTED_LEVEL) | (mep_info->event_bmp & CTC_OAM_DEFECT_MISMERGE) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_UNEXPECTED_MEP) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_RDI_TX) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_DOWN) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_INIT) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_UP) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT) | (mep_info->event_bmp & CTC_OAM_DEFECT_CSF) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_SF));
    }
    else
    {
        mep_index = mep_info->rmep_index;
        HSAI_BFD_MODULE_LOG_DEBUG("  rmep_index       : 0x%-4x\r\n", mep_index);
        mep_defect_bitmap_temp =
            ((mep_info->event_bmp & CTC_OAM_DEFECT_DLOC) | (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_RX_FIRST_PKT) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_UNEXPECTED_PERIOD) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_MAC_STATUS_CHANGE) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_SRC_MAC_MISMATCH) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_RDI_RX) | (mep_info->event_bmp & CTC_OAM_DEFECT_CSF) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_DOWN) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_INIT) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_UP) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT) | (mep_info->event_bmp & CTC_OAM_DEFECT_SF) |
             (mep_info->event_bmp & CTC_OAM_DEFECT_EVENT_BFD_TIMER_NEG_SUCCESS));
    }

    if (NULL == mep_defect_bitmap_s)
    {
        return CTC_E_INVALID_PTR;
    }

    mep_defect_bitmap_cmp = mep_defect_bitmap_temp ^ (mep_defect_bitmap_s[mep_index]);

    if (0 == mep_defect_bitmap_cmp)
    {
        HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "Defect no name");
    }

    for (index = 0; index < 32; index++)
    {
        if (CTC_IS_BIT_SET(mep_defect_bitmap_cmp, index))
        {
            switch (1 << index)
            {
            case CTC_OAM_DEFECT_EVENT_BFD_DOWN:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_BFD_DOWN))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_DOWN);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_INIT);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_UP);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD state down");
                }
                break;

            case CTC_OAM_DEFECT_EVENT_BFD_INIT:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_BFD_INIT))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_INIT);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_DOWN);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_UP);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD state init");
                }
                break;

            case CTC_OAM_DEFECT_EVENT_BFD_UP:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_BFD_UP))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_UP);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_INIT);
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_DOWN);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD state up");
                }
                break;

            case CTC_OAM_DEFECT_EVENT_RX_FIRST_PKT:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_RX_FIRST_PKT))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_RX_FIRST_PKT);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "1st packet set");
                }
                else
                {
                }

                break;

            case CTC_OAM_DEFECT_CSF:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_CSF))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_CSF);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "CSFDefect set");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_CSF);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "CSFDefect: clear");
                }

                break;

            case CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD MIS CONNECT");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_MIS_CONNECT);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD MIS CONNECT clear");
                }

                break;

            case CTC_OAM_DEFECT_UNEXPECTED_LEVEL:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_UNEXPECTED_LEVEL))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_LEVEL);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "xconCCMdefect: low ccm");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_LEVEL);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "xconCCMdefect: low ccm clear");
                }

                break;

            case CTC_OAM_DEFECT_MISMERGE:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_MISMERGE))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_MISMERGE);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "xconCCMdefect: ma id mismatch");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_MISMERGE);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "xconCCMdefect: ma id mismatch clear");
                }

                break;

            case CTC_OAM_DEFECT_UNEXPECTED_PERIOD:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_UNEXPECTED_PERIOD))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_PERIOD);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "errorCCMdefect: ccm interval mismatch");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_PERIOD);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "errorCCMdefect: ccm interval mismatch clear");
                }

                break;

            case CTC_OAM_DEFECT_DLOC:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_DLOC))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_DLOC);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SomeRMEPCCMDefect: dloc defect");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_DLOC);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SomeRMEPCCMDefect: dloc defect clear");
                }

                break;

            case CTC_OAM_DEFECT_UNEXPECTED_MEP:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_UNEXPECTED_MEP))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_MEP);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "errorCCMdefect: rmep not found");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_UNEXPECTED_MEP);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "errorCCMdefect: rmep not found clear");
                }

                break;

            case CTC_OAM_DEFECT_EVENT_RDI_RX:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_RDI_RX))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_RDI_RX);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SomeRDIdefect: rdi defect");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_RDI_RX);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SomeRDIdefect: rdi defect clear");
                }

                break;

            case CTC_OAM_DEFECT_MAC_STATUS_CHANGE:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_MAC_STATUS_CHANGE))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_MAC_STATUS_CHANGE);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SomeMACstatusDefect");
                }

                break;

            case CTC_OAM_DEFECT_SRC_MAC_MISMATCH:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_SRC_MAC_MISMATCH))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_SRC_MAC_MISMATCH);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "RMEP SRC MAC Mismatch");
                }

                break;

            case CTC_OAM_DEFECT_EVENT_RDI_TX:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_RDI_TX))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_RDI_TX);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "TX RDI set");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_RDI_TX);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "TX RDI clear");
                }

                break;

            case CTC_OAM_DEFECT_SF:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_SF))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_SF);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SF defect");
                }
                else
                {
                    CTC_UNSET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_SF);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "SF defect clear");
                }
                break;
            case CTC_OAM_DEFECT_EVENT_BFD_TIMER_NEG_SUCCESS:
                if (CTC_FLAG_ISSET(mep_defect_bitmap_temp, CTC_OAM_DEFECT_EVENT_BFD_TIMER_NEG_SUCCESS))
                {
                    CTC_SET_FLAG(mep_defect_bitmap_s[mep_index], CTC_OAM_DEFECT_EVENT_BFD_TIMER_NEG_SUCCESS);
                    HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "BFD time negotiation done");
                }
                break;
            default:
                HSAI_BFD_MODULE_LOG_DEBUG("  defect name: %s\r\n", "Defect no name");
                break;
            }
        }
    }

    return CTC_E_NONE;
}

int32 hsai_bfd_frr_session_up(void* data, void* user_data)
{
    hsai_bfd_frr_session_t * frr_session = data;

    HSAI_BFD_MODULE_LOG_DEBUG(" set frr session: %d enable", frr_session->frr_session_id);
    /** API for frr switch up*/


    return HSAI_E_NONE;
}

int32 hsai_bfd_frr_session_down(void* data, void* user_data)
{
    hsai_bfd_frr_session_t * frr_session = data;

    HSAI_BFD_MODULE_LOG_DEBUG(" set frr session: %d disable", frr_session->frr_session_id);
    /** API for frr switch up*/


    return HSAI_E_NONE;
}

int hsai_bfd_status_update_isr(ctc_oam_event_entry_t *oam_event)
{
    ctc_oam_mep_info_t mep_info;
    ctc_oam_bfd_lmep_info_t *bfd_lmep = NULL;
    ctc_oam_bfd_rmep_info_t *bfd_rmep = NULL;
    hsai_bfd_session_t *bfd_session = NULL;

    sal_memset(&mep_info, 0, sizeof(ctc_oam_mep_info_t));

    bfd_lmep = &mep_info.lmep.bfd_lmep;
    bfd_rmep = &mep_info.rmep.bfd_rmep;

    HSAI_BFD_PTR_CHECK(oam_event);

    if (oam_event->mep_type != CTC_OAM_MEP_TYPE_IP_BFD)
    {
        return HSAI_E_NOT_SUPPORT;
    }

    mep_info.mep_type = CTC_OAM_MEP_TYPE_IP_BFD;
    mep_info.mep_index = oam_event->lmep_index;
    if (oam_event->is_remote)
    {
        mep_info.mep_index = oam_event->rmep_index;
        mep_info.is_rmep = TRUE;
    }

    HSAI_BFD_ERROR_RETURN(ctc_oam_get_mep_info(hsai_lchip_id, &mep_info));

    HSAI_BFD_MODULE_LOG_DEBUG("lmep index: %d, local discr: %d, local state: %d, local diag: %d, local detect mult: "
                              "%d, actual tx interval: %d, "
                              "desired min tx internal: %d, single hop: %d, mep en: %d, cc enable: %d",
                              oam_event->lmep_index, bfd_lmep->local_discr, bfd_lmep->loacl_state, bfd_lmep->local_diag,
                              bfd_lmep->local_detect_mult, bfd_lmep->actual_tx_interval,
                              bfd_lmep->desired_min_tx_interval, bfd_lmep->single_hop, bfd_lmep->mep_en,
                              bfd_lmep->cc_enable);
    HSAI_BFD_MODULE_LOG_DEBUG(
        "rmep index: %d, lmep index: %d, remove discr: %d, remote state: %d, remote diag: %d, remote detect mult: %d, "
        "actual rx interval: %d, required min rx interval: %d, dloc_time: %d",
        oam_event->rmep_index, bfd_rmep->lmep_index, bfd_rmep->remote_discr, bfd_rmep->remote_state,
        bfd_rmep->remote_diag, bfd_rmep->remote_detect_mult, bfd_rmep->actual_rx_interval,
        bfd_rmep->required_min_rx_interval, bfd_rmep->dloc_time);

    HSAI_BFD_ERROR_RETURN(hsai_bfd_oam_isr_dump_example(oam_event));

    bfd_session = hsai_bfd_session_search(bfd_lmep->local_discr);
    if (NULL == bfd_session)
    {
        HSAI_BFD_MODULE_LOG_ERROR("BFD session not found!");
        return HSAI_E_NONE;
    }
	
    if (bfd_session->frr_session_tree 
        && XNT_TL_BFD_STATE_DOWN == bfd_session->ipv6_session_info.local_state
        && XNT_TL_BFD_STATE_UP == bfd_lmep->loacl_state)
    {
        ctc_avl_traverse(bfd_session->frr_session_tree, 
            hsai_bfd_frr_session_up, NULL);
    }
    else if (bfd_session->frr_session_tree 
        && XNT_TL_BFD_STATE_UP == bfd_session->ipv6_session_info.local_state
        && XNT_TL_BFD_STATE_DOWN == bfd_lmep->loacl_state)
    {
        ctc_avl_traverse(bfd_session->frr_session_tree, 
            hsai_bfd_frr_session_down, NULL);
    }

    bfd_session->ipv6_session_info.local_state = bfd_lmep->loacl_state;
    bfd_session->ipv6_session_info.local_diag = bfd_lmep->local_diag;
    bfd_session->ipv6_session_info.local_detect_mult = bfd_lmep->local_detect_mult;
    bfd_session->ipv6_session_info.desired_min_tx_interval = bfd_lmep->desired_min_tx_interval;

    bfd_session->ipv6_session_info.remote_state = bfd_rmep->remote_state;
    bfd_session->ipv6_session_info.remote_diag = bfd_rmep->remote_diag;
    bfd_session->ipv6_session_info.remote_detect_mult = bfd_rmep->remote_detect_mult;
    bfd_session->ipv6_session_info.required_min_rx_interval = bfd_rmep->required_min_rx_interval;

    HSAI_BFD_ERROR_RETURN(hsai_notify_bfd_state_changed(bfd_lmep, bfd_rmep));

    return HSAI_E_NONE;
}

int hsai_bfd_session_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_BFD_SESSION_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_bfd_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *bfd_module_info = NULL;

    p_bfd_master = (hsai_bfd_master_t *)sal_malloc(sizeof(hsai_bfd_master_t));
    bfd_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_BFD_PTR_CHECK(p_bfd_master);
    HSAI_BFD_PTR_CHECK(bfd_module_info);

    sal_memset(p_bfd_master, 0, sizeof(hsai_bfd_master_t));
    sal_memset(bfd_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_BFD_ERROR_RETURN(ctc_avl_create(&HSAI_BFD_SESSION_TREE, 0, hsai_bfd_session_avl_cmp));
	HSAI_BFD_ERROR_RETURN(ctc_avl_create(&HSAI_BFD_VRF_ILOOP_PORT_TREE, 0, hsai_bfd_vrf_iloop_port_avl_cmp));

    bfd_module_info->module = HSAI_MODULE_BFD;
    bfd_module_info->data = p_bfd_master;
    hsai_master->module_info[HSAI_MODULE_BFD] = bfd_module_info;

    HSAI_BFD_ERROR_RETURN(hsai_bfd_learning_session_init());

    HSAI_MODULE_LOG_DEBUG("hsai bfd master init success!");

    return HSAI_E_NONE;
}
