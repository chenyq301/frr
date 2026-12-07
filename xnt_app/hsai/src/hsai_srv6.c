#include "include/hsai_srv6.h"
#include "ctc_dkit.h"
#include "ctc_usw_dkit_memory.h"
#include "include/hsai_if.h"
#include "include/hsai_ipuc.h"

hsai_srv6_master_t *p_srv6_master = NULL;

int hsai_srv6_ipv6_addr_mask(ipv6_addr_t ipv6_addr, ipv6_addr_t ipv6_addr_mask)
{
    ipv6_addr[0] = ipv6_addr[0] & ipv6_addr_mask[0];
    ipv6_addr[1] = ipv6_addr[1] & ipv6_addr_mask[1];
    ipv6_addr[2] = ipv6_addr[2] & ipv6_addr_mask[2];
    ipv6_addr[3] = ipv6_addr[3] & ipv6_addr_mask[3];

    return HSAI_E_NONE;
}

int hsai_srv6_sid_avl_cmp(void *data1, void *data2)
{
    hsai_srv6_sid_entry_t *sid1 = data1;
    hsai_srv6_sid_entry_t *sid2 = data2;

    if (!sid1 || !sid2)
    {
        return 0;
    }

    if (0 != sal_memcmp(sid1->sid_info.sid, sid2->sid_info.sid, sizeof(ipv6_addr_t)))
    {
        return sal_memcmp(sid1->sid_info.sid, sid2->sid_info.sid, sizeof(ipv6_addr_t));
    }

    return sal_memcmp(sid1->sid_info.sid_mask, sid2->sid_info.sid_mask, sizeof(ipv6_addr_t));
}

int hsai_srv6_sr_policy_avl_cmp(void *data1, void *data2)
{
    hsai_srv6_sr_policy_entry_t *sr_policy1 = data1;
    hsai_srv6_sr_policy_entry_t *sr_policy2 = data2;

    if (!sr_policy1 || !sr_policy2)
    {
        return 0;
    }

    return sal_memcmp(&sr_policy1->sr_policy_info.bsid, &sr_policy2->sr_policy_info.bsid, sizeof(ipv6_addr_t));
}

int hsai_srv6_sr_proto_tunnel_avl_cmp(void *data1, void *data2)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel1 = data1;
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel2 = data2;

    if (!sr_proto_tunnel1 || !sr_proto_tunnel2)
    {
        return 0;
    }

    if (sr_proto_tunnel1->vrf_id != sr_proto_tunnel2->vrf_id)
    {
        return (sr_proto_tunnel1->vrf_id - sr_proto_tunnel2->vrf_id);
    }

    return (sr_proto_tunnel1->protocol - sr_proto_tunnel2->protocol);
}

int hsai_srv6_vrf_iloop_port_avl_cmp(void *data1, void *data2)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port1 = data1;
    hsai_srv6_iloop_port_t *vrf_iloop_port2 = data2;

    if (!vrf_iloop_port1 || !vrf_iloop_port2)
    {
        return 0;
    }

    return (vrf_iloop_port1->vrf_id - vrf_iloop_port2->vrf_id);
}

void hsai_srv6_sr_proto_tunnel_free(void *data)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = data;

    if (NULL == sr_proto_tunnel)
    {
        return;
    }

    HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_del(sr_proto_tunnel));
    HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_resource_free(sr_proto_tunnel));
    HSAI_SRV6_ERROR_DO_NOTHING(
        hsai_srv6_sr_policy_iloop_route_port_release(sr_proto_tunnel->vrf_id, sr_proto_tunnel->iloop_port));

    sal_free(sr_proto_tunnel);

    return;
}

hsai_srv6_sid_entry_t *hsai_srv6_sid_entry_search(ipv6_addr_t sid, ipv6_addr_t sid_mask)
{
    hsai_srv6_sid_entry_t sid_entry;
    struct ctc_avl_node *node = NULL;

    sal_memset(&sid_entry, 0, sizeof(hsai_srv6_sid_entry_t));

    sal_memcpy(sid_entry.sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry.sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));

    node = ctc_avl_search(HSAI_SRV6_SID_TREE, &sid_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_srv6_sid_entry_t *hsai_srv6_sid_entry_create(ipv6_addr_t sid, ipv6_addr_t sid_mask)
{
    hsai_srv6_sid_entry_t *sid_entry = hsai_srv6_sid_entry_search(sid, sid_mask);

    if (NULL == sid_entry)
    {
        sid_entry = (hsai_srv6_sid_entry_t *)sal_malloc(sizeof(hsai_srv6_sid_entry_t));
        if (NULL == sid_entry)
        {
            return NULL;
        }

        sal_memset(sid_entry, 0, sizeof(hsai_srv6_sid_entry_t));

        sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
        sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));

        ctc_avl_insert(HSAI_SRV6_SID_TREE, sid_entry);
    }

    return sid_entry;
}

int hsai_srv6_sid_entry_destroy(ipv6_addr_t sid, ipv6_addr_t sid_mask)
{
    hsai_srv6_sid_entry_t *sid_entry = hsai_srv6_sid_entry_search(sid, sid_mask);

    if (NULL == sid_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_SRV6_SID_TREE, sid_entry);

    sal_free(sid_entry);

    return HSAI_E_NONE;
}

hsai_srv6_sr_policy_entry_t *hsai_srv6_sr_policy_entry_search(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_entry_t sr_policy;
    struct ctc_avl_node *node = NULL;

    sal_memset(&sr_policy, 0, sizeof(hsai_srv6_sr_policy_entry_t));

    sal_memcpy(sr_policy.sr_policy_info.bsid, bsid, sizeof(ipv6_addr_t));

    node = ctc_avl_search(HSAI_SRV6_SR_POLICY_TREE, &sr_policy);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_srv6_sr_policy_entry_t *hsai_srv6_sr_policy_entry_create(ipv6_addr_t bsid)
{
    int ret = 0;
    hsai_srv6_sr_policy_entry_t *sr_policy = hsai_srv6_sr_policy_entry_search(bsid);

    if (NULL == sr_policy)
    {
        sr_policy = (hsai_srv6_sr_policy_entry_t *)sal_malloc(sizeof(hsai_srv6_sr_policy_entry_t));
        if (NULL == sr_policy)
        {
            return NULL;
        }

        sal_memset(sr_policy, 0, sizeof(hsai_srv6_sr_policy_entry_t));

        sal_memcpy(sr_policy->sr_policy_info.bsid, bsid, sizeof(ipv6_addr_t));

        ret = ctc_avl_create(&sr_policy->sr_proto_tunnel_tree, 0, hsai_srv6_sr_proto_tunnel_avl_cmp);
        if (ret < 0)
        {
            sal_free(sr_policy);
            return NULL;
        }

        ctc_avl_insert(HSAI_SRV6_SR_POLICY_TREE, sr_policy);
    }

    return sr_policy;
}

int hsai_srv6_sr_policy_entry_destroy(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = hsai_srv6_sr_policy_entry_search(bsid);

    if (NULL == sr_policy)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_tree_free(&sr_policy->sr_proto_tunnel_tree, hsai_srv6_sr_proto_tunnel_free);

    ctc_avl_remove(HSAI_SRV6_SR_POLICY_TREE, sr_policy);

    sal_free(sr_policy);

    return HSAI_E_NONE;
}

hsai_srv6_sr_proto_tunnel_t *hsai_srv6_sr_proto_tunnel_entry_search(struct ctc_avl_tree *sr_proto_tunnel_tree,
                                                                    uint16 vrf_id, uint8 protocol)
{
    hsai_srv6_sr_proto_tunnel_t proto_sr_policy;
    struct ctc_avl_node *node = NULL;

    if (NULL == sr_proto_tunnel_tree)
    {
        return NULL;
    }

    sal_memset(&proto_sr_policy, 0, sizeof(hsai_srv6_sr_proto_tunnel_t));

    proto_sr_policy.vrf_id = vrf_id;
    proto_sr_policy.protocol = protocol;
    node = ctc_avl_search(sr_proto_tunnel_tree, &proto_sr_policy);

    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_srv6_sr_proto_tunnel_t *hsai_srv6_sr_proto_tunnel_entry_create(struct ctc_avl_tree *sr_proto_tunnel_tree,
                                                                    uint16 vrf_id, uint8 protocol)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;

    if (NULL == sr_proto_tunnel_tree)
    {
        return NULL;
    }

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        sr_proto_tunnel = (hsai_srv6_sr_proto_tunnel_t *)sal_malloc(sizeof(hsai_srv6_sr_proto_tunnel_t));
        if (NULL == sr_proto_tunnel)
        {
            return NULL;
        }

        sal_memset(sr_proto_tunnel, 0, sizeof(hsai_srv6_sr_proto_tunnel_t));

        sr_proto_tunnel->protocol = protocol;
        sr_proto_tunnel->vrf_id = vrf_id;

        ctc_avl_insert(sr_proto_tunnel_tree, sr_proto_tunnel);
    }

    return sr_proto_tunnel;
}

int hsai_srv6_sr_proto_tunnel_entry_destroy(struct ctc_avl_tree *sr_proto_tunnel_tree, uint16 vrf_id, uint8 protocol)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;

    HSAI_PTR_CHECK(sr_proto_tunnel_tree);

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(sr_proto_tunnel_tree, sr_proto_tunnel);

    sal_free(sr_proto_tunnel);

    return HSAI_E_NONE;
}

hsai_srv6_iloop_port_t *hsai_srv6_vrf_iloop_port_search(uint16 vrf_id)
{
    hsai_srv6_iloop_port_t vrf_iloop_port;
    struct ctc_avl_node *node = NULL;

    sal_memset(&vrf_iloop_port, 0, sizeof(hsai_srv6_iloop_port_t));

    vrf_iloop_port.vrf_id = vrf_id;

    node = ctc_avl_search(HSAI_SRV6_VRF_ILOOP_PORT_TREE, &vrf_iloop_port);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_srv6_iloop_port_t *hsai_srv6_vrf_iloop_port_create(uint16 vrf_id)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        vrf_iloop_port = (hsai_srv6_iloop_port_t *)sal_malloc(sizeof(hsai_srv6_iloop_port_t));
        if (NULL == vrf_iloop_port)
        {
            return NULL;
        }

        sal_memset(vrf_iloop_port, 0, sizeof(hsai_srv6_iloop_port_t));

        vrf_iloop_port->vrf_id = vrf_id;

        ctc_avl_insert(HSAI_SRV6_VRF_ILOOP_PORT_TREE, vrf_iloop_port);
    }

    return vrf_iloop_port;
}

int hsai_srv6_vrf_iloop_port_destroy(uint16 vrf_id)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_SRV6_VRF_ILOOP_PORT_TREE, vrf_iloop_port);

    sal_free(vrf_iloop_port);

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_srh_header_edit_nh_add(uint32 nexthop_id, ipv6_addr_t ip_da, ipv6_addr_t ip_sa,
                                                     uint8 proto, uint8 segment_len, uint32 iloop_port, uint8 dscp_select)
{
    ctc_ip_tunnel_nh_param_t nh_param;

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "nexthop id: %d, proto: %d, iloop port: %d, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X", nexthop_id,
        proto, iloop_port, ip_da[0], ip_da[1], ip_da[2], ip_da[3], ip_sa[0], ip_sa[1], ip_sa[2], ip_sa[3]);

    sal_memset(&nh_param, 0, sizeof(ctc_ip_tunnel_nh_param_t));

    if(HSAI_SRV6_DSCP_SELECT_MAP == dscp_select)
    {
        nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_MAP;
    }
    else
    {
        nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_NONE;
    }
    nh_param.tunnel_info.tunnel_type = CTC_TUNNEL_TYPE_IPV6_IN6;
    sal_memcpy(nh_param.tunnel_info.ip_sa.ipv6, ip_sa, sizeof(ipv6_addr_t));
    sal_memcpy(nh_param.tunnel_info.ip_da.ipv6, ip_da, sizeof(ipv6_addr_t));
    nh_param.tunnel_info.ttl = 255;
    nh_param.tunnel_info.flow_label_mode = CTC_NH_FLOW_LABEL_ASSIGN;
    nh_param.tunnel_info.flow_label = 0;
    nh_param.tunnel_info.udf_profile_id = HSAI_SRV6_SR_POLICY_HEADER_EDIT_UDF_PROFILE_ID;
    nh_param.tunnel_info.udf_replace_data[0] = (proto << 8) + segment_len * 2;
    nh_param.tunnel_info.udf_replace_data[1] = ((segment_len - 1) << 8) + (segment_len - 1);
    nh_param.tunnel_info.ip_protocol = 43;
    nh_param.tunnel_info.flag |= CTC_IP_NH_TUNNEL_FLAG_IP_PROTOCOL;
    nh_param.oif.gport = iloop_port;

    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_ip_tunnel(nexthop_id, &nh_param));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_srh_header_edit_nh_del(uint32 nexthop_id)
{
    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d", nexthop_id);

    HSAI_SRV6_ERROR_RETURN(ctc_nh_remove_ip_tunnel(nexthop_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_seg_edit_acl_add(uint32 acl_entry_id, uint32 logic_port, uint32 redirect_nexthop_id,
                                               bool strip_one_seg)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_field_port_t field_port;
    ctc_field_port_t field_port_mask;
    ctc_acl_packet_strip_t packet_strip;

    HSAI_SRV6_MODULE_LOG_DEBUG("acl id: %d, logic port: %d, redirect nexthop id: %d, strip one seg: %d", acl_entry_id,
                               logic_port, redirect_nexthop_id, strip_one_seg);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    sal_memset(&field_port, 0, sizeof(ctc_field_port_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));
    sal_memset(&field_port_mask, 0xFF, sizeof(ctc_field_port_t));

    acl_entry.entry_id = acl_entry_id;
    acl_entry.key_type = CTC_ACL_KEY_MAC;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SR_POLICY_ACL_PRIORITY;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SR_POLICY_ACL_GROUP, &acl_entry));

    key_field.type = CTC_FIELD_KEY_PORT;
    key_field.ext_data = &field_port;
    key_field.ext_mask = &field_port_mask;
    field_port.type = CTC_FIELD_PORT_TYPE_LOGIC_PORT;
    field_port.logic_port = logic_port;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(acl_entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(acl_entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    action_field.ext_data = &packet_strip;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L3;
    packet_strip.packet_type = PKT_TYPE_IPV6;
    packet_strip.strip_extra_len = strip_one_seg ? 8 + HSAI_SRV6_HEADER_LEN_ONE_SEGMENT : 8;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(acl_entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = redirect_nexthop_id;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(acl_entry_id, &action_field));

    HSAI_SRV6_ERROR_RETURN(ctc_acl_install_entry(acl_entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_seg_edit_acl_del(uint32 acl_entry_id)
{
    HSAI_SRV6_MODULE_LOG_DEBUG("acl id: %d", acl_entry_id);

    HSAI_SRV6_ERROR_DO_NOTHING(ctc_acl_uninstall_entry(acl_entry_id));

    HSAI_SRV6_ERROR_RETURN(ctc_acl_remove_entry(acl_entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_seg_edit_nexthop_add(uint32 nexthop_id, ipv6_addr_t segment_1, ipv6_addr_t segment_2,
                                                   uint32 logic_port, uint32 iloop_port, bool_t tail_segment_edit, uint8 dscp_select)
{
    ctc_ip_tunnel_nh_param_t p_nh_param;

    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d, iloop_port: %d, logic port: %d, segment1: %08X:%08X:%08X:%08X, "
                               "segment2: %08X:%08X:%08X:%08X, first header edit: %d",
                               nexthop_id, iloop_port, logic_port, segment_1[0], segment_1[1], segment_1[2],
                               segment_1[3], segment_2[0], segment_2[1], segment_2[2], segment_2[3], tail_segment_edit);

    sal_memset(&p_nh_param, 0, sizeof(ctc_ip_tunnel_nh_param_t));

    if(HSAI_SRV6_DSCP_SELECT_MAP == dscp_select)
    {
        p_nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_MAP;
    }
    else
    {
        p_nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_NONE;
    }
    p_nh_param.oif.gport = iloop_port;
    p_nh_param.tunnel_info.tunnel_type = CTC_TUNNEL_TYPE_IPV4_IN6;
    sal_memcpy(p_nh_param.tunnel_info.ip_sa.ipv6, segment_1, sizeof(ipv6_addr_t));
    sal_memcpy(p_nh_param.tunnel_info.ip_da.ipv6, segment_2, sizeof(ipv6_addr_t));
    p_nh_param.tunnel_info.ttl = 255;
    p_nh_param.tunnel_info.logic_port = logic_port;

    if (!tail_segment_edit)
    {
        p_nh_param.tunnel_info.ip_protocol = 43;
        p_nh_param.tunnel_info.flag |= CTC_IP_NH_TUNNEL_FLAG_IP_PROTOCOL;
    }

    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_ip_tunnel(nexthop_id, &p_nh_param));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_seg_edit_nh_del(uint32 nexthop_id)
{
    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d", nexthop_id);

    HSAI_SRV6_ERROR_RETURN(ctc_nh_remove_ip_tunnel(nexthop_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_srh_seg_list_edit_add(uint32 srh_header_nh, uint32 iloop_port,
                                            hsai_srv6_srh_seg_edit_t *srh_edit, uint8 seg_list_len, uint8 dscp_select)
{
    uint32 nh_id = srh_header_nh;
    int8 srh_edit_count = (seg_list_len + 1) / 2;
    uint8 srh_edit_index = 0;

    HSAI_SRV6_PTR_CHECK(srh_edit);

    HSAI_SRV6_MODULE_LOG_DEBUG("seg nh: %d, iloop port: %d, seg list len: %d", srh_header_nh, iloop_port, seg_list_len);

    for (; srh_edit_count > 0; srh_edit_count--)
    {
        srh_edit_index = srh_edit_count - 1;

        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_seg_edit_acl_add(
            srh_edit[srh_edit_index].acl_id, srh_edit[srh_edit_index].dest_logic_port, nh_id,
            srh_edit[srh_edit_index].only_one_seg_edit));

        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_seg_edit_nexthop_add(
            srh_edit[srh_edit_index].nexthop_id, srh_edit[srh_edit_index].seg_1, srh_edit[srh_edit_index].seg_2,
            srh_edit[srh_edit_index].dest_logic_port, iloop_port, 0 == srh_edit_index, dscp_select));

        nh_id = srh_edit[srh_edit_index].nexthop_id;
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_srh_seg_list_edit_del(hsai_srv6_srh_seg_edit_t *srh_edit, uint8 seg_list_len)
{
    uint8 srh_edit_conut = (seg_list_len + 1) / 2;

    HSAI_SRV6_PTR_CHECK(srh_edit);

    for (int i = 0; i < srh_edit_conut; i++)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_seg_edit_acl_del(srh_edit[i].acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_seg_edit_nh_del(srh_edit[i].nexthop_id));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_add(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel)
{
    hsai_srv6_srh_header_edit_t *header_edit = NULL;

    HSAI_SRV6_PTR_CHECK(sr_proto_tunnel);

    HSAI_SRV6_MODULE_LOG_DEBUG("proto: %d, vrf: %d, iloop port: %d, ref conut: %d, seg list len: %d",
                               sr_proto_tunnel->protocol, sr_proto_tunnel->vrf_id, sr_proto_tunnel->iloop_port,
                               sr_proto_tunnel->ref_count, sr_proto_tunnel->seg_list_len);

    header_edit = &sr_proto_tunnel->header_edit;

    if (0 == sr_proto_tunnel->seg_list_len)
    {
        return hsai_srv6_sr_policy_be_add(header_edit->nexthop_id, header_edit->ip_da, header_edit->ip_sa,
                                          sr_proto_tunnel->protocol, sr_proto_tunnel->dscp_select, sr_proto_tunnel->flow_label_mode);
    }

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_srh_header_edit_nh_add(
        header_edit->nexthop_id, header_edit->ip_da, header_edit->ip_sa, sr_proto_tunnel->protocol,
        sr_proto_tunnel->seg_list_len, sr_proto_tunnel->iloop_port, sr_proto_tunnel->dscp_select));

    HSAI_SRV6_ERROR_RETURN(
        hsai_srv6_sr_proto_tunnel_srh_seg_list_edit_add(header_edit->nexthop_id, sr_proto_tunnel->iloop_port,
            sr_proto_tunnel->seg_list_edit, sr_proto_tunnel->seg_list_len, sr_proto_tunnel->dscp_select));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_del(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel)
{
    HSAI_SRV6_PTR_CHECK(sr_proto_tunnel);

    HSAI_SRV6_MODULE_LOG_DEBUG(" ");

    HSAI_SRV6_ERROR_DO_NOTHING(
        hsai_srv6_sr_proto_tunnel_srh_seg_list_edit_del(sr_proto_tunnel->seg_list_edit, sr_proto_tunnel->seg_list_len));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_srh_header_edit_nh_del(sr_proto_tunnel->header_edit.nexthop_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_resource_alloc(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel,
                                             hsai_srv6_sr_policy_info_t *sr_policy_info)
{
    hsai_srv6_srh_header_edit_t *header_edit = NULL;
    hsai_srv6_srh_seg_edit_t *seg_list_edit = NULL;
    uint8 seg_index = 0;
    uint8 seg_edit_count = 0;

    HSAI_SRV6_PTR_CHECK(sr_proto_tunnel);
    HSAI_SRV6_PTR_CHECK(sr_policy_info);

    header_edit = &sr_proto_tunnel->header_edit;
    seg_list_edit = sr_proto_tunnel->seg_list_edit;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &header_edit->nexthop_id));

    HSAI_SRV6_MODULE_LOG_DEBUG("sr proto: %d tunnel header edit alloc nh: %d", sr_proto_tunnel->protocol,
                               header_edit->nexthop_id);

    sr_proto_tunnel->seg_list_len = sr_policy_info->segment_list_len;
    sr_proto_tunnel->dscp_select = sr_policy_info->dscp_select;
    sr_proto_tunnel->flow_label_mode = sr_policy_info->flow_label_mode;
    sal_memcpy(header_edit->ip_da, sr_policy_info->ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(header_edit->ip_sa, sr_policy_info->ip_sa, sizeof(ipv6_addr_t));

    seg_edit_count = (sr_policy_info->segment_list_len + 1) / 2;

    for (int i = 0; i < seg_edit_count; i++)
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &seg_list_edit[i].nexthop_id));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_LOGIC_PORT_OPF, 1, &seg_list_edit[i].dest_logic_port));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &seg_list_edit[i].acl_id));

        HSAI_SRV6_MODULE_LOG_DEBUG("seg list %d edit alloc nh id: %d, logic port: %d, acl id: %d", i,
                                   seg_list_edit[i].nexthop_id, seg_list_edit[i].dest_logic_port,
                                   seg_list_edit[i].acl_id);
    }

    for (int i = seg_edit_count - 1; i >= 0; i--)
    {
        sal_memcpy(seg_list_edit[i].seg_1, sr_policy_info->segment_list[seg_index++], sizeof(ipv6_addr_t));
        sal_memcpy(seg_list_edit[i].seg_2, sr_policy_info->segment_list[seg_index++], sizeof(ipv6_addr_t));

        /** if segment len is singular, outermost layer seg edit while strip one segment(localted at ip sa in pkt), and
         * set seg2 equal seg1 */
        if (0 == i && (sr_policy_info->segment_list_len % 2))
        {
            seg_list_edit[i].only_one_seg_edit = TRUE;
            sal_memcpy(seg_list_edit[i].seg_2, seg_list_edit[i].seg_1, sizeof(ipv6_addr_t));
        }
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_proto_tunnel_resource_free(hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel)
{
    hsai_srv6_srh_seg_edit_t *seg_list_edit = NULL;
    uint8 seg_edit_count = 0;

    HSAI_PTR_CHECK(sr_proto_tunnel);

    seg_list_edit = sr_proto_tunnel->seg_list_edit;
    seg_edit_count = (sr_proto_tunnel->seg_list_len + 1) / 2;

    HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, sr_proto_tunnel->header_edit.nexthop_id));

    for (int i = 0; i < seg_edit_count; i++)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, seg_list_edit[i].nexthop_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_LOGIC_PORT_OPF, 1, seg_list_edit[i].dest_logic_port));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, seg_list_edit[i].acl_id));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_be_add(uint32 nexthop_id, ipv6_addr_t ip_da, ipv6_addr_t ip_sa, uint8 protocol, uint8 dscp_select, uint8 flow_label_mode)
{
    ctc_ip_tunnel_nh_param_t p_nh_param;

    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d, protocol: %d, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X",
                               nexthop_id, protocol, ip_da[0], ip_da[1], ip_da[2], ip_da[3], ip_sa[0], ip_sa[1],
                               ip_sa[2], ip_sa[3]);

    sal_memset(&p_nh_param, 0, sizeof(ctc_ip_tunnel_nh_param_t));

    if (HSAI_SRV6_PROTO_IPV4 == protocol)
    {
        p_nh_param.tunnel_info.tunnel_type = CTC_TUNNEL_TYPE_IPV4_IN6;
    }
    else if (HSAI_SRV6_PROTO_IPV6 == protocol)
    {
        p_nh_param.tunnel_info.tunnel_type = CTC_TUNNEL_TYPE_IPV6_IN6;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }
    sal_memcpy(p_nh_param.tunnel_info.ip_da.ipv6, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(p_nh_param.tunnel_info.ip_sa.ipv6, ip_sa, sizeof(ipv6_addr_t));
    p_nh_param.tunnel_info.flag |= CTC_IP_NH_TUNNEL_FLAG_REROUTE_WITH_TUNNEL_HDR;
    p_nh_param.tunnel_info.ttl = 255;
    if(HSAI_SRV6_DSCP_SELECT_MAP == dscp_select)
    {
        p_nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_MAP;
    }
    else
    {
        p_nh_param.tunnel_info.dscp_select = CTC_NH_DSCP_SELECT_NONE;
    }
    if(HSAI_SRV6_NH_FLOW_LABEL_WITH_HASH == flow_label_mode)
    {
        p_nh_param.tunnel_info.flow_label_mode = CTC_NH_FLOW_LABEL_WITH_HASH;
    }

    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_ip_tunnel(nexthop_id, &p_nh_param));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_be_del(uint32 nexthop_id)
{

    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d", nexthop_id);

    HSAI_SRV6_ERROR_RETURN(ctc_nh_remove_ip_tunnel(nexthop_id));

    return HSAI_E_NONE;
}

bool_t hsai_srv6_sr_policy_check_bsid_in_use(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = NULL;
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;
    struct ctc_avl_node *node = NULL;

    sr_policy = hsai_srv6_sr_policy_entry_search(bsid);
    if (NULL == sr_policy)
    {
        return FALSE;
    }

    CTC_AVL_TREE_LOOP(sr_policy->sr_proto_tunnel_tree, sr_proto_tunnel, node)
    {
        if (sr_proto_tunnel->ref_count > 0)
        {
            HSAI_SRV6_MODULE_LOG_WARN("bsid: %08X:%08X:%08X:%08X protocol: %d in used!", bsid[0], bsid[1], bsid[2],
                                      bsid[3], sr_proto_tunnel->protocol);
            return TRUE;
        }
    }

    return FALSE;
}

int hsai_srv6_sr_policy_proto_tunnel_add(hsai_srv6_sr_policy_entry_t *sr_policy, uint16 vrf_id, uint8 protocol)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;
    uint32 iloop_port = 0;

    HSAI_PTR_CHECK(sr_policy);

    HSAI_SRV6_MODULE_LOG_DEBUG("bsid: %08X:%08X:%08X:%08X, vrf: %d, protocol: %d", sr_policy->sr_policy_info.bsid[0],
                               sr_policy->sr_policy_info.bsid[1], sr_policy->sr_policy_info.bsid[2],
                               sr_policy->sr_policy_info.bsid[3], vrf_id, protocol);

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_policy->sr_proto_tunnel_tree, vrf_id, protocol);
    if (sr_proto_tunnel)
    {
        HSAI_SRV6_MODULE_LOG_WARN("sr proto tunnel alreadly exist!");
        return HSAI_E_NONE;
    }

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_route_port_alloc(vrf_id, &iloop_port));

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_create(sr_policy->sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        return HSAI_E_NO_RESOURCE;
    }

    sr_proto_tunnel->vrf_id = vrf_id;
    sr_proto_tunnel->iloop_port = iloop_port;

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_resource_alloc(sr_proto_tunnel, &sr_policy->sr_policy_info));
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_proto_tunnel_add(sr_proto_tunnel));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_proto_tunnel_del(hsai_srv6_sr_policy_entry_t *sr_policy, uint16 vrf_id, uint8 protocol)
{
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;

    HSAI_PTR_CHECK(sr_policy);

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf: %d, protocol: %d", vrf_id, protocol);

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_policy->sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_del(sr_proto_tunnel));
    HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_proto_tunnel_resource_free(sr_proto_tunnel));
    HSAI_SRV6_ERROR_DO_NOTHING(
        hsai_srv6_sr_policy_iloop_route_port_release(sr_proto_tunnel->vrf_id, sr_proto_tunnel->iloop_port));

    HSAI_SRV6_ERROR_RETURN(
        hsai_srv6_sr_proto_tunnel_entry_destroy(sr_policy->sr_proto_tunnel_tree, sr_proto_tunnel->vrf_id, protocol));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_add(ipv6_addr_t bsid, ipv6_addr_t ip_da, ipv6_addr_t ip_sa, ipv6_addr_t *segment_list,
                            uint8 segment_list_len, uint8 dscp_mode, uint8 flow_label_mode)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = NULL;

    HSAI_SRV6_PTR_CHECK(segment_list);

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "bsid: %08X:%08X:%08X:%08X, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list "
        "len: %d, dscp_mode:%d, flow_label_mode:%d, segment list:["
        "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, "
        "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]",
        bsid[0], bsid[1], bsid[2], bsid[3], ip_da[0], ip_da[1], ip_da[2], ip_da[3], ip_sa[0], ip_sa[2], ip_sa[2],
        ip_sa[3], segment_list_len, dscp_mode, flow_label_mode, segment_list[0][0], segment_list[0][1], segment_list[0][2], segment_list[0][3],
        segment_list[1][0], segment_list[1][1], segment_list[1][2], segment_list[1][3], segment_list[2][0],
        segment_list[2][1], segment_list[2][2], segment_list[2][3], segment_list[3][0], segment_list[3][1],
        segment_list[3][2], segment_list[3][3], segment_list[4][0], segment_list[4][1], segment_list[4][2],
        segment_list[4][3], segment_list[5][0], segment_list[5][1], segment_list[5][2], segment_list[5][3],
        segment_list[6][0], segment_list[6][1], segment_list[6][2], segment_list[6][3], segment_list[7][0],
        segment_list[7][1], segment_list[7][2], segment_list[7][3]);

    sr_policy = hsai_srv6_sr_policy_entry_create(bsid);
    if (NULL == sr_policy)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sr_policy->flags, HSAI_SRV6_SR_POLICY_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    segment_list_len = (segment_list_len > HSAI_SRV6_MAX_SEGMENT_LEN) ? HSAI_SRV6_MAX_SEGMENT_LEN : segment_list_len;

    sal_memcpy(sr_policy->sr_policy_info.bsid, bsid, sizeof(ipv6_addr_t));
    sal_memcpy(sr_policy->sr_policy_info.ip_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(sr_policy->sr_policy_info.ip_sa, ip_sa, sizeof(ipv6_addr_t));
    sal_memcpy(&sr_policy->sr_policy_info.segment_list, segment_list, (segment_list_len * sizeof(ipv6_addr_t)));
    sr_policy->sr_policy_info.segment_list_len = segment_list_len;
    HSAI_SET_FLAG(sr_policy->flags, HSAI_SRV6_SR_POLICY_FLAG_ALREADY_CREATE);
    sr_policy->sr_policy_info.dscp_select = dscp_mode;
    sr_policy->sr_policy_info.flow_label_mode = flow_label_mode;

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_del(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("bsid: %08X:%08X:%08X:%08X", bsid[0], bsid[1], bsid[2], bsid[3]);

    sr_policy = hsai_srv6_sr_policy_entry_search(bsid);
    if (NULL == sr_policy)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (hsai_srv6_sr_policy_check_bsid_in_use(bsid))
    {
        return HSAI_E_IN_USE;
    }

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_entry_destroy(bsid));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_pkt_filter_scl_add(uint32 entry_id, ipv6_addr_t ip_da, ipv6_addr_t ip_da_mask, uint32 src_cid,
                                     uint16 vrf_id)
{
    ctc_scl_entry_t scl_entry;
    ctc_field_key_t field_key;
    ctc_scl_field_action_t field_action;

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "endtry id: %d, ip da: %08X:%08X:%08X:%08X, ip da mask: %08X:%08X:%08X:%08X, src cid: %d, vrf id: %d", entry_id,
        ip_da[0], ip_da[1], ip_da[2], ip_da[3], ip_da_mask[0], ip_da_mask[1], ip_da_mask[2], ip_da_mask[3], src_cid,
        vrf_id);

    sal_memset(&scl_entry, 0, sizeof(ctc_scl_entry_t));

    /** add scl entry.*/
    scl_entry.entry_id = entry_id;
    scl_entry.key_type = CTC_SCL_KEY_TCAM_IPV6;
    scl_entry.action_type = CTC_SCL_ACTION_INGRESS;
    scl_entry.mode = 1;

    HSAI_SRV6_ERROR_RETURN(ctc_scl_add_entry(HSAI_SRV6_SID_SCL_GROUP, &scl_entry));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_L3_TYPE;
    field_key.data = CTC_PARSER_L3_TYPE_IPV6;
    field_key.mask = 0xf;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_key, 0, sizeof(ctc_field_key_t));
    field_key.type = CTC_FIELD_KEY_IPV6_DA;
    field_key.ext_data = ip_da;
    field_key.ext_mask = ip_da_mask;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_add_key_field(entry_id, &field_key));

    sal_memset(&field_action, 0, sizeof(ctc_scl_field_action_t));
    field_action.type = CTC_SCL_FIELD_ACTION_TYPE_SRC_CID;
    field_action.data0 = src_cid;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_add_action_field(entry_id, &field_action));

    sal_memset(&field_action, 0, sizeof(ctc_scl_field_action_t));
    field_action.type = CTC_SCL_FIELD_ACTION_TYPE_VRFID;
    field_action.data0 = vrf_id;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_add_action_field(entry_id, &field_action));

    HSAI_SRV6_ERROR_RETURN(ctc_scl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_scl_del(uint32 entry_id)
{
    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    HSAI_SRV6_ERROR_DO_NOTHING(ctc_scl_uninstall_entry(entry_id));
    HSAI_SRV6_ERROR_RETURN(ctc_scl_remove_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_first_stage_pkt_decap_acl_add(uint32 entry_id, uint32 src_cid, hsai_ip_ver_t ip_ver, uint32 metadata,
                                                uint32 nexthop_id)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_packet_strip_t packet_strip;
    ctc_acl_udf_t acl_udf;
    ctc_acl_udf_t acl_udf_mask;

    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d, src cid: %d, ip ver: %d, metadata: %d, nexthop id: %d", entry_id, src_cid,
                               ip_ver, metadata, nexthop_id);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));
    sal_memset(&acl_udf, 0, sizeof(ctc_acl_udf_t));
    sal_memset(&acl_udf_mask, 0, sizeof(ctc_acl_udf_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_FWD_EXT;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_PRIORITY;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_SRC_CID;
    key_field.data = src_cid;
    key_field.mask = 0xff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_UDF;
    key_field.ext_data = &acl_udf;
    key_field.ext_mask = &acl_udf_mask;
    acl_udf.udf_id = HSAI_SRV6_SID_ACL_UDF_ID;
    acl_udf_mask.udf_id = HSAI_SRV6_SID_ACL_UDF_ID;
    if (HSAI_IP_VER_4 == ip_ver)
    {
        acl_udf.udf[12] = HSAI_IP_PROTO_IPV4;
    }
    else if (HSAI_IP_VER_6 == ip_ver)
    {
        acl_udf.udf[12] = HSAI_IP_PROTO_IPV6;
    }
    acl_udf_mask.udf[12] = 0xff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L3;
    action_field.ext_data = &packet_strip;
    packet_strip.strip_extra_len =
        HSAI_SRV6_HEADER_LEN_SRH_WITHOUT_SEGMENT_LIST + (HSAI_SRV6_HEADER_LEN_ONE_SEGMENT * 4);
    if (HSAI_IP_VER_4 == ip_ver)
    {
        packet_strip.packet_type = PKT_TYPE_IPV4;
    }
    else if (HSAI_IP_VER_6 == ip_ver)
    {
        packet_strip.packet_type = PKT_TYPE_IPV6;
    }
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nexthop_id;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_METADATA;
    action_field.data0 = metadata;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    HSAI_SRV6_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_second_stage_pkt_decap_acl_add(uint32 entry_id, uint32 metadata, uint8 segment_list_len,
                                                 uint32 nexthop_id)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_packet_strip_t packet_strip;

    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d, logic port: %d, metadata id: %d, nexthop id: %d", entry_id, metadata,
                               segment_list_len, nexthop_id);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_MAC;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_PRIORITY;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_METADATA;
    key_field.data = metadata;
    key_field.mask = 0xffffffff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L2;
    action_field.ext_data = &packet_strip;
    packet_strip.strip_extra_len = HSAI_SRV6_HEADER_LEN_IPV6 + (HSAI_SRV6_HEADER_LEN_ONE_SEGMENT * segment_list_len);
    packet_strip.packet_type = PKT_TYPE_IP;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nexthop_id;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    HSAI_SRV6_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_pkt_decap_acl_add(uint32 entry_id, uint32 src_cid, hsai_ip_ver_t ip_ver, uint8 segment_list_len,
                                    uint32 nexthop)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_packet_strip_t packet_strip;
    ctc_acl_udf_t acl_udf;
    ctc_acl_udf_t acl_udf_mask;
    uint8 acl_udf_offset = 0;

    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d, src cid: %d, ip ver: %d, segment list len: %d, nexthop id: %d", entry_id,
                               src_cid, ip_ver, segment_list_len, nexthop);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&packet_strip, 0, sizeof(ctc_acl_packet_strip_t));
    sal_memset(&acl_udf, 0, sizeof(ctc_acl_udf_t));
    sal_memset(&acl_udf_mask, 0, sizeof(ctc_acl_udf_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_FWD_EXT;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_PRIORITY;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_SRC_CID;
    key_field.data = src_cid;
    key_field.mask = 0xff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_UDF;
    key_field.ext_data = &acl_udf;
    key_field.ext_mask = &acl_udf_mask;
    acl_udf.udf_id = HSAI_SRV6_SID_ACL_UDF_ID;
    acl_udf_mask.udf_id = HSAI_SRV6_SID_ACL_UDF_ID;
    if (segment_list_len)
    {
        acl_udf_offset = 12;
    }
    else
    {
        acl_udf_offset = 2;
    }
    if (HSAI_IP_VER_4 == ip_ver)
    {
        acl_udf.udf[acl_udf_offset] = HSAI_IP_PROTO_IPV4;
    }
    else if (HSAI_IP_VER_6 == ip_ver)
    {
        acl_udf.udf[acl_udf_offset] = HSAI_IP_PROTO_IPV6;
    }
    acl_udf_mask.udf[acl_udf_offset] = 0xff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_STRIP_PACKET;
    packet_strip.start_packet_strip = CTC_ACL_STRIP_START_TO_L3;
    action_field.ext_data = &packet_strip;
    packet_strip.strip_extra_len = HSAI_SRV6_STRIP_HEADER_LEN(segment_list_len);
    if (HSAI_IP_VER_4 == ip_ver)
    {
        packet_strip.packet_type = PKT_TYPE_IPV4;
    }
    else if (HSAI_IP_VER_6 == ip_ver)
    {
        packet_strip.packet_type = PKT_TYPE_IPV6;
    }
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nexthop;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    HSAI_SRV6_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_pkt_redirect_acl_add(uint32 entry_id, uint32 src_cid, uint32 gport, uint16 edit_vlan)
{
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_vlan_edit_t vlan_edit;

    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d, src cid: %d, gport: %d", entry_id, src_cid, gport);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&vlan_edit, 0, sizeof(ctc_acl_vlan_edit_t));

    acl_entry.entry_id = entry_id;
    acl_entry.key_type = CTC_ACL_KEY_FWD_EXT;
    acl_entry.mode = 1;
    acl_entry.priority = HSAI_SRV6_SID_ACL_PRIORITY;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_entry(HSAI_SRV6_SID_ACL_GROUP, &acl_entry));

    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    key_field.type = CTC_FIELD_KEY_SRC_CID;
    key_field.data = src_cid;
    key_field.mask = 0xff;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_key_field(entry_id, &key_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT_PORT;
    action_field.data0 = gport;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));

    if (edit_vlan)
    {
        sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
        action_field.type = CTC_ACL_FIELD_ACTION_VLAN_EDIT;
        action_field.ext_data = &vlan_edit;
        vlan_edit.stag_op = CTC_ACL_VLAN_TAG_OP_ADD;
        vlan_edit.svid_sl = CTC_ACL_VLAN_TAG_SL_NEW;
        vlan_edit.svid_new = edit_vlan;
        HSAI_SRV6_ERROR_RETURN(ctc_acl_add_action_field(entry_id, &action_field));
    }

    HSAI_SRV6_ERROR_RETURN(ctc_acl_install_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_acl_del(uint32 entry_id)
{
    HSAI_SRV6_MODULE_LOG_DEBUG("entry id: %d", entry_id);

    HSAI_SRV6_ERROR_DO_NOTHING(ctc_acl_uninstall_entry(entry_id));
    HSAI_SRV6_ERROR_RETURN(ctc_acl_remove_entry(entry_id));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_end_dt4(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;
    uint32 iloop_port = 0;
    uint32 iloop_port_misc_nexthop = 0;

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, strip segment len: %d", sid[0], sid[1],
        sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3], vrfid, strip_segment_len);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_route_port_alloc(vrfid, &iloop_port));
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_port_misc_nh_alloc(vrfid, &iloop_port_misc_nexthop));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_END_DT4;
    sid_entry->sid_info.vrf = vrfid;
    sid_entry->sid_info.strip_segment_len = strip_segment_len;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = HSAI_IF_INVALID_GPORT_ID;
    sid_entry->internal_port = iloop_port;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv4_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));

    if (strip_segment_len <= 4)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_4, sid_entry->sid_info.strip_segment_len,
                                                               iloop_port_misc_nexthop));
    }
    else
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &sid_entry->metadata));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_4, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_second_stage_pkt_decap_acl_add(
            sid_entry->second_stage_acl_id, sid_entry->metadata, (strip_segment_len - 4), iloop_port_misc_nexthop));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_end_dt6(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;
    uint32 iloop_port = 0;
    uint32 iloop_port_misc_nexthop = 0;

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, strip segment len: %d", sid[0], sid[1],
        sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3], vrfid, strip_segment_len);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_route_port_alloc(vrfid, &iloop_port));
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_port_misc_nh_alloc(vrfid, &iloop_port_misc_nexthop));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_END_DT6;
    sid_entry->sid_info.vrf = vrfid;
    sid_entry->sid_info.strip_segment_len = strip_segment_len;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = HSAI_IF_INVALID_GPORT_ID;
    sid_entry->internal_port = iloop_port;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv6_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));

    if (strip_segment_len <= 4)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_6, sid_entry->sid_info.strip_segment_len,
                                                               iloop_port_misc_nexthop));
    }
    else
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &sid_entry->metadata));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_6, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_second_stage_pkt_decap_acl_add(
            sid_entry->second_stage_acl_id, sid_entry->metadata, (strip_segment_len - 4), iloop_port_misc_nexthop));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_end_dt46(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;
    uint32 iloop_port = 0;
    uint32 iloop_port_misc_nexthop = 0;

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, strip segment len: %d", sid[0], sid[1],
        sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3], vrfid, strip_segment_len);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_route_port_alloc(vrfid, &iloop_port));
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_iloop_port_misc_nh_alloc(vrfid, &iloop_port_misc_nexthop));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_END_DT46;
    sid_entry->sid_info.vrf = vrfid;
    sid_entry->sid_info.strip_segment_len = strip_segment_len;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = HSAI_IF_INVALID_GPORT_ID;
    sid_entry->internal_port = iloop_port;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv4_acl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv6_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));

    if (strip_segment_len <= 4)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_4, sid_entry->sid_info.strip_segment_len,
                                                               iloop_port_misc_nexthop));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_6, sid_entry->sid_info.strip_segment_len,
                                                               iloop_port_misc_nexthop));
    }
    else
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &sid_entry->metadata));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_4, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_6, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_second_stage_pkt_decap_acl_add(
            sid_entry->second_stage_acl_id, sid_entry->metadata, (strip_segment_len - 4), iloop_port_misc_nexthop));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_end_dx4(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len,
                              ip_addr_t adjacent_ip_address)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;
    uint32 output_nexthop;

    HSAI_SRV6_MODULE_LOG_DEBUG("sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, strip segment "
                               "len: %d, adjacent ip address: %d.%d.%d.%d",
                               sid[0], sid[1], sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3],
                               vrfid, strip_segment_len, ((uint8 *)&adjacent_ip_address)[0],
                               ((uint8 *)&adjacent_ip_address)[1], ((uint8 *)&adjacent_ip_address)[2],
                               ((uint8 *)&adjacent_ip_address)[3]);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    HSAI_SRV6_ERROR_RETURN(hsai_ipuc_ipv4_lpm_nexthop_get(vrfid, adjacent_ip_address, &output_nexthop));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry->sid_info.assign_ipv4_adjacent = adjacent_ip_address;
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_END_DX4;
    sid_entry->sid_info.vrf = vrfid;
    sid_entry->sid_info.strip_segment_len = strip_segment_len;
    sid_entry->output_ipv4_nexthop = output_nexthop;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = HSAI_IF_INVALID_GPORT_ID;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv4_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));

    if (strip_segment_len <= 4)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_4, sid_entry->sid_info.strip_segment_len,
                                                               sid_entry->output_ipv4_nexthop));
    }
    else
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &sid_entry->metadata));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_4, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(
            hsai_srv6_sid_second_stage_pkt_decap_acl_add(sid_entry->second_stage_acl_id, sid_entry->metadata,
                                                         (strip_segment_len - 4), sid_entry->output_ipv4_nexthop));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_end_dx6(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint16 vrfid, uint8 strip_segment_len,
                              ipv6_addr_t adjacent_ip_address)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;
    uint32 output_nexthop;

    HSAI_SRV6_MODULE_LOG_DEBUG("sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, strip segment "
                               "len: %d, adjacent ip address: %08X:%08X:%08X:%08X",
                               sid[0], sid[1], sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3],
                               vrfid, strip_segment_len, adjacent_ip_address[0], adjacent_ip_address[1],
                               adjacent_ip_address[2], adjacent_ip_address[3]);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    HSAI_SRV6_ERROR_RETURN(hsai_ipuc_ipv6_lpm_nexthop_get(vrfid, adjacent_ip_address, &output_nexthop));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.assign_ipv6_adjacent, adjacent_ip_address, sizeof(ipv6_addr_t));
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_END_DX6;
    sid_entry->sid_info.vrf = vrfid;
    sid_entry->sid_info.strip_segment_len = strip_segment_len;
    sid_entry->output_ipv6_nexthop = output_nexthop;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = HSAI_IF_INVALID_GPORT_ID;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv6_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));

    if (strip_segment_len <= 4)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                               HSAI_IP_VER_6, sid_entry->sid_info.strip_segment_len,
                                                               sid_entry->output_ipv6_nexthop));
    }
    else
    {
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_METADATA_OPF, 1, &sid_entry->metadata));
        HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_first_stage_pkt_decap_acl_add(sid_entry->ipv6_acl_id, sid_entry->src_cid,
                                                                           HSAI_IP_VER_6, sid_entry->metadata,
                                                                           HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP));
        HSAI_SRV6_ERROR_RETURN(
            hsai_srv6_sid_second_stage_pkt_decap_acl_add(sid_entry->second_stage_acl_id, sid_entry->metadata,
                                                         (strip_segment_len - 4), sid_entry->output_ipv6_nexthop));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sid_add_redirect_to_port(ipv6_addr_t sid, ipv6_addr_t sid_mask, uint32 gport, uint16 assign_edit_vlan)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, gport: %d, vlan: %d", sid[0],
                               sid[1], sid[2], sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3], gport,
                               assign_edit_vlan);

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_ipv6_addr_mask(sid, sid_mask));

    sid_entry = hsai_srv6_sid_entry_create(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    sal_memcpy(sid_entry->sid_info.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry->sid_info.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry->sid_info.type = HSAI_SRV6_SID_TYPE_REDIRECT_PORT;
    HSAI_SET_FLAG(sid_entry->flags, HSAI_SRV6_SID_FLAG_ALREADY_CREATE);
    sid_entry->sid_info.gport = gport;
    sid_entry->sid_info.assign_edit_vlan = assign_edit_vlan;

    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_SCL_ID_OPF, 1, &sid_entry->scl_id));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_CID_OPF, 1, &sid_entry->src_cid));
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &sid_entry->ipv4_acl_id));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_filter_scl_add(sid_entry->scl_id, sid_entry->sid_info.sid,
                                                            sid_entry->sid_info.sid_mask, sid_entry->src_cid,
                                                            sid_entry->sid_info.vrf));
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_pkt_redirect_acl_add(sid_entry->ipv4_acl_id, sid_entry->src_cid,
                                                              sid_entry->sid_info.gport, assign_edit_vlan));

    return HSAI_E_NONE;
}

int hsai_srv6_sid_del(ipv6_addr_t sid, ipv6_addr_t sid_mask)
{
    hsai_srv6_sid_entry_t *sid_entry = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X", sid[0], sid[1], sid[2],
                               sid[3], sid_mask[0], sid_mask[1], sid_mask[2], sid_mask[3]);

    hsai_srv6_ipv6_addr_mask(sid, sid_mask);

    sid_entry = hsai_srv6_sid_entry_search(sid, sid_mask);
    if (NULL == sid_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_SCL_ID_OPF, 1, sid_entry->scl_id));

    if (HSAI_SRV6_SID_TYPE_END_DT4 == sid_entry->sid_info.type)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_route_port_release(sid_entry->sid_info.vrf, 0));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_port_misc_nh_release(sid_entry->sid_info.vrf, 0));
    }
    else if (HSAI_SRV6_SID_TYPE_END_DX4 == sid_entry->sid_info.type)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv4_acl_id));
    }
    else if (HSAI_SRV6_SID_TYPE_END_DT6 == sid_entry->sid_info.type)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_route_port_release(sid_entry->sid_info.vrf, 0));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_port_misc_nh_release(sid_entry->sid_info.vrf, 0));
    }
    else if (HSAI_SRV6_SID_TYPE_END_DX6 == sid_entry->sid_info.type)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv6_acl_id));
    }
    else if (HSAI_SRV6_SID_TYPE_END_DX46)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv6_acl_id));
    }
    else if (HSAI_SRV6_SID_TYPE_END_DT46)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_scl_del(sid_entry->scl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_CID_OPF, 1, sid_entry->src_cid));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv4_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->ipv6_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_route_port_release(sid_entry->sid_info.vrf, 0));
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sr_policy_iloop_port_misc_nh_release(sid_entry->sid_info.vrf, 0));
    }
    else if (HSAI_SRV6_SID_TYPE_REDIRECT_PORT)
    {
        return HSAI_E_NOT_SUPPORT;
    }
    else
    {
        return HSAI_E_INVALID_PARAM;
    }

    if (sid_entry->sid_info.strip_segment_len > 4)
    {
        HSAI_SRV6_ERROR_DO_NOTHING(hsai_srv6_sid_acl_del(sid_entry->second_stage_acl_id));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_METADATA_OPF, 1, sid_entry->metadata));
        HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, sid_entry->second_stage_acl_id));
    }

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sid_entry_destroy(sid, sid_mask));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_proto_nexthop_alloc(uint16 vrf_id, ipv6_addr_t bsid, uint8 protocol, uint32 *nexthop_id)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = NULL;
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;

    HSAI_SRV6_PTR_CHECK(nexthop_id);

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, bsid: %08X:%08X:%08X:%08X, protocol: %d", vrf_id, bsid[0], bsid[1], bsid[2],
                               bsid[3], protocol);

    if (HSAI_SR_POLICY_USE_DEFAULT_VRF)
    {
        vrf_id = 0;
    }

    sr_policy = hsai_srv6_sr_policy_entry_search(bsid);
    if (NULL == sr_policy)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_proto_tunnel_add(sr_policy, vrf_id, protocol));

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_policy->sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        return HSAI_E_NO_RESOURCE;
    }

    sr_proto_tunnel->ref_count++;

    if (sr_proto_tunnel->seg_list_len)
    {
        *nexthop_id = sr_proto_tunnel->seg_list_edit[0].nexthop_id;
    }
    else
    {
        *nexthop_id = sr_proto_tunnel->header_edit.nexthop_id;
    }

    HSAI_SRV6_MODULE_LOG_DEBUG("nexthop id: %d, ref count: %d", *nexthop_id, sr_proto_tunnel->ref_count);

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_proto_nexthop_release(uint16 vrf_id, ipv6_addr_t bsid, uint8 protocol)
{
    hsai_srv6_sr_policy_entry_t *sr_policy = NULL;
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, bsid: %08X:%08X:%08X:%08X, protocol: %d", vrf_id, bsid[0], bsid[1], bsid[2],
                               bsid[3], protocol);

    if (HSAI_SR_POLICY_USE_DEFAULT_VRF)
    {
        vrf_id = 0;
    }

    sr_policy = hsai_srv6_sr_policy_entry_search(bsid);
    if (NULL == sr_policy)
    {
        return HSAI_E_NOT_EXIST;
    }

    sr_proto_tunnel = hsai_srv6_sr_proto_tunnel_entry_search(sr_policy->sr_proto_tunnel_tree, vrf_id, protocol);
    if (NULL == sr_proto_tunnel)
    {
        return HSAI_E_NOT_EXIST;
    }

    sr_proto_tunnel->ref_count--;

    HSAI_SRV6_MODULE_LOG_DEBUG("ref count: %d", sr_proto_tunnel->ref_count);

    if (sr_proto_tunnel->ref_count == 0)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_sr_policy_proto_tunnel_del(sr_policy, vrf_id, protocol));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_iloop_route_port_alloc(uint16 vrf_id, uint32 *iloop_port)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_PTR_CHECK(iloop_port);

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d", vrf_id);

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_vrf_iloop_port(vrf_id));

        vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
        if (NULL == vrf_iloop_port)
        {
            HSAI_SRV6_MODULE_LOG_ERROR("srv6 vrf: %d iloop port init failed!", vrf_id);
            return HSAI_E_INIT_FAIL;
        }
    }

    vrf_iloop_port->iloop_port_ref_count++;

    *iloop_port = vrf_iloop_port->iloop_port;

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, iloop port: %d", vrf_id, *iloop_port);

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_iloop_route_port_release(uint16 vrf_id, uint32 iloop_port)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, iloop port: %d", vrf_id, iloop_port);

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_SRV6_MODULE_LOG_WARN("srv6 vrf: %d iloop port : %d not found!", vrf_id, iloop_port);
        return HSAI_E_NOT_EXIST;
    }

    vrf_iloop_port->iloop_port_ref_count--;

    if (HSAI_VRF_DEFAULT == vrf_id)
    {
        return HSAI_E_NONE;
    }

    if (iloop_port != vrf_iloop_port->iloop_port)
    {
        HSAI_SRV6_MODULE_LOG_WARN(
            "inconsistent infomation for vrf id %d and user iloop port %d, actually iloop port is %d !", vrf_id,
            iloop_port, vrf_iloop_port->iloop_port);
    }

    if (vrf_iloop_port->iloop_misc_nh_ref_count <= 0 && vrf_iloop_port->iloop_port_ref_count <= 0)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_deinit_vrf_iloop_port(vrf_id));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_iloop_port_misc_nh_alloc(uint16 vrf_id, uint32 *iloop_port_misc_nh)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_PTR_CHECK(iloop_port_misc_nh);

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d", vrf_id);

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_vrf_iloop_port(vrf_id));

        vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
        if (NULL == vrf_iloop_port)
        {
            HSAI_SRV6_MODULE_LOG_ERROR("srv6 vrf: %d iloop port init failed!", vrf_id);
            return HSAI_E_INIT_FAIL;
        }
    }

    vrf_iloop_port->iloop_misc_nh_ref_count++;

    *iloop_port_misc_nh = vrf_iloop_port->iloop_port_misc_nexthop;

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, iloop port misc nh: %d", vrf_id, *iloop_port_misc_nh);

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_iloop_port_misc_nh_release(uint16 vrf_id, uint32 iloop_port_misc_nh)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_SRV6_MODULE_LOG_DEBUG("vrf id: %d, iloop port misc nh: %d", vrf_id, iloop_port_misc_nh);

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_SRV6_MODULE_LOG_WARN("srv6 vrf: %d iloop port : %d not found!", vrf_id, iloop_port_misc_nh);
        return HSAI_E_NOT_EXIST;
    }

    if (iloop_port_misc_nh != vrf_iloop_port->iloop_port_misc_nexthop)
    {
        HSAI_SRV6_MODULE_LOG_WARN(
            "inconsistent infomation for vrf id %d and user iloop port %d, actually iloop port is %d !", vrf_id,
            iloop_port_misc_nh, vrf_iloop_port->iloop_port_misc_nexthop);
    }

    vrf_iloop_port->iloop_misc_nh_ref_count--;

    if (HSAI_VRF_DEFAULT == vrf_id)
    {
        return HSAI_E_NONE;
    }

    if (vrf_iloop_port->iloop_misc_nh_ref_count <= 0 && vrf_iloop_port->iloop_port_ref_count <= 0)
    {
        HSAI_SRV6_ERROR_RETURN(hsai_srv6_deinit_vrf_iloop_port(vrf_id));
    }

    return HSAI_E_NONE;
}

int hsai_srv6_metadata_iloop_port_alloc(uint32 *metadata_iloop_port)
{
    *metadata_iloop_port = HSAI_SRV6_METADATA_ILOOP_PORT;
    return HSAI_E_NONE;
}

int hsai_srv6_metadata_iloop_port_release(uint32 metadata_iloop_port)
{
    return HSAI_E_NONE;
}

int hsai_srv6_metadata_iloop_port_nhid_alloc(uint32 *metadata_iloop_port_nhid)
{
    *metadata_iloop_port_nhid = HSAI_SRV6_METADATA_ILOOP_PORT_NEXTHOP;
    return HSAI_E_NONE;
}

int hsai_srv6_metadata_iloop_port_nhid_release(uint32 metadata_iloop_port_nhid)
{
    return HSAI_E_NONE;
}

int hsai_srv6_port_sid_forward_enable(uint32 gport)
{
    ctc_port_scl_property_t scl_prop;
    ctc_acl_property_t acl_prop;

    HSAI_SRV6_MODULE_LOG_DEBUG("gport: %d", gport);

    sal_memset(&scl_prop, 0, sizeof(ctc_port_scl_property_t));
    sal_memset(&acl_prop, 0, sizeof(ctc_acl_property_t));

    scl_prop.scl_id = 3;
    scl_prop.direction = CTC_INGRESS;
    scl_prop.hash_type = CTC_PORT_EGS_SCL_HASH_TYPE_DISABLE;
    scl_prop.tcam_type = CTC_PORT_IGS_SCL_TCAM_TYPE_IP;

    HSAI_SRV6_ERROR_RETURN(ctc_port_set_scl_property(gport, &scl_prop));

    acl_prop.flag |= CTC_ACL_PROP_FLAG_USE_METADATA;
    acl_prop.direction = CTC_INGRESS;
    acl_prop.acl_priority = HSAI_SRV6_SID_ACL_PRIORITY;
    acl_prop.acl_en = TRUE;
    acl_prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_FORWARD_EXT;

    HSAI_SRV6_ERROR_RETURN(ctc_port_set_acl_property(gport, &acl_prop));

    return HSAI_E_NONE;
}

int hsai_srv6_port_sid_forward_disable(uint32 gport)
{
    ctc_port_scl_property_t scl_prop;
    ctc_acl_property_t acl_prop;

    HSAI_SRV6_MODULE_LOG_DEBUG("gport: %d", gport);

    sal_memset(&scl_prop, 0, sizeof(ctc_port_scl_property_t));
    sal_memset(&acl_prop, 0, sizeof(ctc_acl_property_t));

    scl_prop.scl_id = 3;
    scl_prop.direction = CTC_INGRESS;
    scl_prop.hash_type = CTC_PORT_EGS_SCL_HASH_TYPE_DISABLE;
    scl_prop.tcam_type = CTC_PORT_IGS_SCL_TCAM_TYPE_DISABLE;

    HSAI_SRV6_ERROR_RETURN(ctc_port_set_scl_property(gport, &scl_prop));

    acl_prop.direction = CTC_INGRESS;
    acl_prop.acl_priority = HSAI_SRV6_SID_ACL_PRIORITY;
    acl_prop.acl_en = FALSE;

    HSAI_SRV6_ERROR_RETURN(ctc_port_set_acl_property(gport, &acl_prop));

    return HSAI_E_NONE;
}

int hsai_srv6_init_acl_group()
{
    ctc_acl_group_info_t sr_policy_group_info;
    ctc_acl_group_info_t sid_group_info;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 acl group.");

    sal_memset(&sr_policy_group_info, 0, sizeof(ctc_acl_group_info_t));
    sal_memset(&sid_group_info, 0, sizeof(ctc_acl_group_info_t));

    sr_policy_group_info.type = CTC_ACL_GROUP_TYPE_NONE;
    sr_policy_group_info.key_size = CTC_ACL_KEY_SIZE_NONE;
    sr_policy_group_info.priority = HSAI_SRV6_SR_POLICY_ACL_PRIORITY;
    sr_policy_group_info.dir = CTC_INGRESS;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_create_group(HSAI_SRV6_SR_POLICY_ACL_GROUP, &sr_policy_group_info));

    sid_group_info.type = CTC_ACL_GROUP_TYPE_NONE;
    sid_group_info.key_size = CTC_ACL_KEY_SIZE_NONE;
    sid_group_info.priority = HSAI_SRV6_SID_ACL_PRIORITY;
    sid_group_info.dir = CTC_INGRESS;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_create_group(HSAI_SRV6_SID_ACL_GROUP, &sid_group_info));

    sid_group_info.type = CTC_ACL_GROUP_TYPE_NONE;
    sid_group_info.key_size = CTC_ACL_KEY_SIZE_NONE;
    sid_group_info.priority = HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_PRIORITY;
    sid_group_info.dir = CTC_INGRESS;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_create_group(HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_GROUP, &sid_group_info));

    return HSAI_E_NONE;
}

int hsai_srv6_init_sid_acl_udf_entry()
{
    ctc_acl_classify_udf_t udf_entry;
    ctc_field_key_t key_field;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 te acl udf entry.");

    sal_memset(&udf_entry, 0, sizeof(ctc_acl_classify_udf_t));
    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));

    udf_entry.udf_id = HSAI_SRV6_SID_ACL_UDF_ID;
    udf_entry.priority = 7;
    udf_entry.offset_type = CTC_ACL_UDF_OFFSET_L3;
    udf_entry.offset[0] = 4;
    udf_entry.offset[1] = 8;
    udf_entry.offset[2] = 16;
    udf_entry.offset[3] = 40;

    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_udf_entry(&udf_entry));

    key_field.type = CTC_FIELD_KEY_UDF_ENTRY_VALID;
    key_field.data = 1;
    key_field.mask = 1;
    HSAI_SRV6_ERROR_RETURN(ctc_acl_add_udf_entry_key_field(HSAI_SRV6_SID_ACL_UDF_ID, &key_field));

    return HSAI_E_NONE;
}

int hsai_srv6_init_scl_group()
{
    ctc_scl_group_info_t sr_policy_group_info;
    ctc_scl_group_info_t sid_group_info;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 scl group.");

    sal_memset(&sr_policy_group_info, 0, sizeof(ctc_scl_group_info_t));
    sal_memset(&sid_group_info, 0, sizeof(ctc_scl_group_info_t));

    /* for l2vpn vpws.*/
    sr_policy_group_info.type = CTC_SCL_GROUP_TYPE_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_create_group(HSAI_SRV6_SR_POLICY_SCL_GROUP, &sr_policy_group_info));

    sid_group_info.priority = 3;
    sid_group_info.type = CTC_SCL_GROUP_TYPE_NONE;
    HSAI_SRV6_ERROR_RETURN(ctc_scl_create_group(HSAI_SRV6_SID_SCL_GROUP, &sid_group_info));

    return HSAI_E_NONE;
}

int hsai_srv6_init_vrf_iloop_port(uint16 vrf_id)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;
    ctc_internal_port_assign_para_t iloop_port_assign;
    ctc_internal_port_assign_para_t eloop_port_assign;
    ctc_loopback_nexthop_param_t iloop_nh_param;
    ctc_misc_nh_param_t misc_nh_param;
    ctc_acl_property_t acl_prop;

    HSAI_SRV6_MODULE_LOG_DEBUG("srv6 vrf: %d internal iloop port create.", vrf_id);

    sal_memset(&iloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&eloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&iloop_nh_param, 0, sizeof(ctc_loopback_nexthop_param_t));
    sal_memset(&misc_nh_param, 0, sizeof(ctc_misc_nh_param_t));
    sal_memset(&acl_prop, 0, sizeof(ctc_acl_property_t));

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (vrf_iloop_port)
    {
        return HSAI_E_NONE;
    }

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_create(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NO_MEMORY;
    }

    /* 1. alloc internal iloop port. */
    iloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ILOOP;
    HSAI_SRV6_ERROR_RETURN(ctc_alloc_internal_port(&iloop_port_assign));

    vrf_iloop_port->iloop_port = iloop_port_assign.inter_port;

    /* 2. alloc and create iloop port l3if. */
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&vrf_iloop_port->iloop_port_l3if));

    HSAI_SRV6_ERROR_RETURN(hsai_l3if_phy_if_create(vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));
    HSAI_SRV6_ERROR_RETURN(hsai_iloop_l3if_phy_if_trust_dscp_enable (vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));

    /* 2.1 set iloop port l3if ip property. */
    HSAI_SRV6_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_ROUTE_ALL_PKT, TRUE));
    HSAI_SRV6_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_IPV6_UCAST, TRUE));
    HSAI_SRV6_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_VRF_EN, TRUE));
    HSAI_SRV6_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_VRF_ID, vrf_id));

    /* 3. alloc and create iloop port nexthop.*/
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &vrf_iloop_port->iloop_port_iloop_nexthop));

    iloop_nh_param.lpbk_lport = vrf_iloop_port->iloop_port;
    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_iloop(vrf_iloop_port->iloop_port_iloop_nexthop, &iloop_nh_param));

    /* 4. alloc eloop port for iloop port nexthop. */
    eloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ELOOP;
    eloop_port_assign.nhid = vrf_iloop_port->iloop_port_iloop_nexthop;
    HSAI_SRV6_ERROR_RETURN(ctc_alloc_internal_port(&eloop_port_assign));

    vrf_iloop_port->iloop_port_nh_eloop_port = eloop_port_assign.inter_port;

    /* 5. alloc iloop port misc nexthop. */
    HSAI_SRV6_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &vrf_iloop_port->iloop_port_misc_nexthop));
    misc_nh_param.gport = vrf_iloop_port->iloop_port;
    misc_nh_param.type = CTC_MISC_NH_TYPE_REPLACE_L2HDR;
    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_misc(vrf_iloop_port->iloop_port_misc_nexthop, &misc_nh_param));

    acl_prop.acl_priority = HSAI_SRV6_SR_POLICY_ACL_PRIORITY;
    acl_prop.direction = CTC_INGRESS;
    acl_prop.acl_en = TRUE;
    acl_prop.flag |= CTC_ACL_PROP_FLAG_USE_LOGIC_PORT;
    acl_prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_L2;
    HSAI_SRV6_ERROR_RETURN(ctc_port_set_acl_property(vrf_iloop_port->iloop_port, &acl_prop));

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "srv6 vrf: %d iloop port init finish, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
        vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
        vrf_iloop_port->iloop_port_nh_eloop_port);

    return HSAI_E_NONE;
}

int hsai_srv6_init_default_iloop_port()
{
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_vrf_iloop_port(HSAI_VRF_DEFAULT));
    return HSAI_E_NONE;
}

int hsai_srv6_init_metadata_iloop_port()
{
    ctc_internal_port_assign_para_t iloop_port_assign;
    ctc_internal_port_assign_para_t eloop_port_assign;
    ctc_loopback_nexthop_param_t p_nh_param;
    ctc_misc_nh_param_t misc_nh_param;
    ctc_acl_property_t acl_prop;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 metadata internal iloop port.");

    sal_memset(&iloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&eloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&p_nh_param, 0, sizeof(ctc_loopback_nexthop_param_t));
    sal_memset(&misc_nh_param, 0, sizeof(ctc_misc_nh_param_t));
    sal_memset(&acl_prop, 0, sizeof(ctc_acl_property_t));

    /* 1. alloc internal iloop port. */
    iloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ILOOP;
    HSAI_SRV6_ERROR_RETURN(ctc_alloc_internal_port(&iloop_port_assign));

    p_srv6_master->metadata_iloop_port.iloop_port = iloop_port_assign.inter_port;

    /* 2. alloc and create iloop port l3if. */
    HSAI_SRV6_ERROR_RETURN(
        ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&p_srv6_master->metadata_iloop_port.iloop_port_l3if));

    HSAI_SRV6_ERROR_RETURN(hsai_l3if_phy_if_create(p_srv6_master->metadata_iloop_port.iloop_port_l3if,
                                                   p_srv6_master->metadata_iloop_port.iloop_port));

    /* 2.1 set iloop port l3if ip property. */
    HSAI_SRV6_ERROR_RETURN(
        ctc_l3if_set_property(p_srv6_master->metadata_iloop_port.iloop_port_l3if, CTC_L3IF_PROP_ROUTE_ALL_PKT, TRUE));
    HSAI_SRV6_ERROR_RETURN(
        ctc_l3if_set_property(p_srv6_master->metadata_iloop_port.iloop_port_l3if, CTC_L3IF_PROP_IPV6_UCAST, TRUE));

    /* 3. alloc and create iloop port nexthop.*/
    HSAI_SRV6_ERROR_RETURN(
        ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &p_srv6_master->metadata_iloop_port.iloop_port_iloop_nexthop));

    p_nh_param.lpbk_lport = p_srv6_master->metadata_iloop_port.iloop_port;
    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_iloop(p_srv6_master->metadata_iloop_port.iloop_port_iloop_nexthop, &p_nh_param));

    /* 4. alloc eloop port for iloop port nexthop. */
    eloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ELOOP;
    eloop_port_assign.nhid = p_srv6_master->metadata_iloop_port.iloop_port_iloop_nexthop;
    HSAI_SRV6_ERROR_RETURN(ctc_alloc_internal_port(&eloop_port_assign));

    p_srv6_master->metadata_iloop_port.iloop_port_nh_eloop_port = eloop_port_assign.inter_port;

    /* 5. alloc iloop port misc nexthop. */
    HSAI_SRV6_ERROR_RETURN(
        ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &p_srv6_master->metadata_iloop_port.iloop_port_misc_nexthop));
    misc_nh_param.gport = p_srv6_master->metadata_iloop_port.iloop_port;
    misc_nh_param.type = CTC_MISC_NH_TYPE_REPLACE_L2HDR;
    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_misc(p_srv6_master->metadata_iloop_port.iloop_port_misc_nexthop, &misc_nh_param));

    acl_prop.acl_priority = HSAI_SRV6_SID_ACL_SECOND_STAGE_DECAP_PRIORITY;
    acl_prop.direction = CTC_INGRESS;
    acl_prop.acl_en = TRUE;
    acl_prop.flag |= CTC_ACL_PROP_FLAG_USE_METADATA;
    acl_prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_L2;
    HSAI_SRV6_ERROR_RETURN(ctc_port_set_acl_property(p_srv6_master->metadata_iloop_port.iloop_port, &acl_prop));

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "hsai srv6 metadata iloop port init finish, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d",
        p_srv6_master->metadata_iloop_port.iloop_port, p_srv6_master->metadata_iloop_port.iloop_port_l3if,
        p_srv6_master->metadata_iloop_port.iloop_port_iloop_nexthop,
        p_srv6_master->metadata_iloop_port.iloop_port_nh_eloop_port);

    return HSAI_E_NONE;
}

int hsai_srv6_deinit_vrf_iloop_port(uint16 vrf_id)
{
    hsai_srv6_iloop_port_t *vrf_iloop_port = NULL;
    ctc_internal_port_assign_para_t iloop_port_assign;
    ctc_internal_port_assign_para_t eloop_port_assign;

    HSAI_SRV6_MODULE_LOG_DEBUG("srv6 vrf: %d internal iloop port destroy.", vrf_id);

    sal_memset(&iloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&eloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));

    vrf_iloop_port = hsai_srv6_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_SRV6_MODULE_LOG_DEBUG(
        "srv6 vrf: %d iloop port deinit, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
        vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
        vrf_iloop_port->iloop_port_nh_eloop_port);

    /* 1. remove iloop port misc nexthop. */
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_nh_remove_misc(vrf_iloop_port->iloop_port_misc_nexthop));
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, vrf_iloop_port->iloop_port_misc_nexthop));

    /* 2. remove eloop port for iloop port nexthop. */
    eloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ELOOP;
    eloop_port_assign.nhid = vrf_iloop_port->iloop_port_iloop_nexthop;
    eloop_port_assign.inter_port = vrf_iloop_port->iloop_port_nh_eloop_port;
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_free_internal_port(&eloop_port_assign));

    /* 3. remove iloop port nexthop.*/
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_nh_remove_iloop(vrf_iloop_port->iloop_port_iloop_nexthop));
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, vrf_iloop_port->iloop_port_iloop_nexthop));

    /* 4. remvoe iloop port l3if. */
    HSAI_SRV6_ERROR_DO_NOTHING(hsai_l3if_phy_if_destroy(vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, vrf_iloop_port->iloop_port_l3if));

    /* 1. alloc internal iloop port. */
    iloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ILOOP;
    iloop_port_assign.inter_port = vrf_iloop_port->iloop_port;
    HSAI_SRV6_ERROR_DO_NOTHING(ctc_free_internal_port(&iloop_port_assign));

    HSAI_SRV6_ERROR_RETURN(hsai_srv6_vrf_iloop_port_destroy(vrf_id));

    return HSAI_E_NONE;
}

int hsai_srv6_init_sr_policy_header_edit_udf_nexthop()
{
    ctc_nh_udf_profile_param_t p_edit;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 sr policy header edit udf nexthop.");

    sal_memset(&p_edit, 0, sizeof(ctc_nh_udf_profile_param_t));

    p_edit.profile_id = HSAI_SRV6_SR_POLICY_HEADER_EDIT_UDF_PROFILE_ID;
    p_edit.offset_type = CTC_NH_UDF_OFFSET_TYPE_IP;
    p_edit.edit_length = 8;
    p_edit.edit_data[0] = 0x400;
    p_edit.edit_data[1] = 0;
    p_edit.edit_data[2] = 0;
    p_edit.edit_data[3] = 0;
    p_edit.edit[0].type = 1;
    p_edit.edit[0].offset = 0;
    p_edit.edit[0].length = 16;
    p_edit.edit[1].type = 1;
    p_edit.edit[1].offset = 24;
    p_edit.edit[1].length = 16;

    HSAI_SRV6_ERROR_RETURN(ctc_nh_add_udf_profile(&p_edit));

    return HSAI_E_NONE;
}

int hsai_srv6_write_EpeHeaderEditCtl_0_logicPortInHeader_1()
{
    ctc_dkit_memory_para_t req;
    uint32 lchip = 0;
    uint32 field_id = 0xFFFFFFFF;
    uint32 index = 0;
    uint32 tbl_id = CTC_DKITS_INVALID_TBL_ID;
    uint32 value = 1;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 write EpeHeaderEditCtl 0 logicPortInHeader 1");

    sal_memset(&req, 0, sizeof(ctc_dkit_memory_para_t));

    req.type = CTC_DKIT_MEMORY_WRITE;
    req.value[0] = value;
    sal_strncpy((char *)req.buf, "EpeHeaderEditCtl", CTC_DKITS_RW_BUF_SIZE - 1);
    sal_strncpy((char *)req.buf2, "logicPortInHeader", (CTC_DKITS_RW_BUF_SIZE - 1));

    req.param[1] = lchip;
    req.param[2] = index;
    req.param[3] = tbl_id;
    req.param[4] = field_id;

#if 0
    CTC_DKIT_INIT_CHECK();
    if (g_dkit_api[lchip]->memory_process)
    {
        return g_dkit_api[lchip]->memory_process((void*)(&req));
    }
#endif

    HSAI_SRV6_ERROR_RETURN(ctc_usw_dkit_memory_process((void *)(&req)));

    return HSAI_E_NONE;
}

int hsai_srv6_write_IpeLoopbackHeaderAdjustCtl_0_iloopvrfiden_1(uint32 value)
{
    ctc_dkit_memory_para_t req;
    uint32 lchip = 0;
    uint32 field_id = 0xFFFFFFFF;
    uint32 index = 0;
    uint32 tbl_id = CTC_DKITS_INVALID_TBL_ID;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 write IpeLoopbackHeaderAdjustCtl 0 iloopvrfiden 1");

    sal_memset(&req, 0, sizeof(ctc_dkit_memory_para_t));

    req.type = CTC_DKIT_MEMORY_WRITE;
    req.value[0] = value;
    sal_strncpy((char *)req.buf, "IpeLoopbackHeaderAdjustCtl", CTC_DKITS_RW_BUF_SIZE - 1);
    sal_strncpy((char *)req.buf2, "iloopvrfiden", (CTC_DKITS_RW_BUF_SIZE - 1));

    req.param[1] = lchip;
    req.param[2] = index;
    req.param[3] = tbl_id;
    req.param[4] = field_id;

#if 0
    CTC_DKIT_INIT_CHECK();
    if (g_dkit_api[lchip]->memory_process)
    {
        return g_dkit_api[lchip]->memory_process((void*)(&req));
    }
#endif

    HSAI_SRV6_ERROR_RETURN(ctc_usw_dkit_memory_process((void *)(&req)));

    return HSAI_E_NONE;
}

int hsai_srv6_init_l3_l4_parser()
{
    ctc_parser_l3_protocol_entry_t entry;
    ctc_parser_l4flex_header_t l4flex_header;
    uint8 index = 0;

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 l3 l4 parser.");

    sal_memset(&entry, 0, sizeof(ctc_parser_l3_protocol_entry_t));
    sal_memset(&l4flex_header, 0, sizeof(ctc_parser_l4flex_header_t));

    entry.l3_header_protocol = 43;
    entry.l3_header_protocol_mask = 0xff;
    entry.l3_type = CTC_PARSER_L3_TYPE_IPV6;
    entry.l3_type_mask = 0xf;
    entry.l4_type = CTC_PARSER_L4_TYPE_ANY_PROTO;

    HSAI_SRV6_ERROR_RETURN(ctc_parser_map_l4_type(index, &entry));

    l4flex_header.dest_port_basic_offset = 3;
    l4flex_header.l4_min_len = 0;

    HSAI_SRV6_ERROR_RETURN(ctc_parser_set_l4_flex_header(&l4flex_header));

    return HSAI_E_NONE;
}

int hsai_srv6_acl_ingress_key_cid_enable()
{
    ctc_global_acl_property_t acl_property;

    sal_memset(&acl_property, 0, sizeof(ctc_global_acl_property_t));

    HSAI_SRV6_MODULE_LOG_DEBUG("start init srv6 acl ingress cid enable.");

    acl_property.dir = CTC_INGRESS;
    acl_property.lkup_level = 0; /** priority use 0 */

    HSAI_SRV6_ERROR_RETURN(ctc_global_ctl_get(CTC_GLOBAL_ACL_PROPERTY, &acl_property));

    acl_property.key_cid_en = 1;

    HSAI_SRV6_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_ACL_PROPERTY, &acl_property));

    return HSAI_E_NONE;
}

int hsai_srv6_sr_policy_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_SRV6_SR_POLICY_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_srv6_sid_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_SRV6_SID_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_srv6_iloop_port_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_SRV6_VRF_ILOOP_PORT_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_srv6_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *srv6_module_info = NULL;
    ctc_lb_hash_config_t hash_cfg;
    ctc_lb_hash_offset_t hash_offset;

    p_srv6_master = (hsai_srv6_master_t *)sal_malloc(sizeof(hsai_srv6_master_t));
    srv6_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_SRV6_PTR_CHECK(p_srv6_master);
    HSAI_SRV6_PTR_CHECK(srv6_module_info);

    sal_memset(p_srv6_master, 0, sizeof(hsai_srv6_master_t));
    sal_memset(srv6_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_SRV6_ERROR_RETURN(ctc_avl_create(&p_srv6_master->sid_tree, 0, hsai_srv6_sid_avl_cmp));
    HSAI_SRV6_ERROR_RETURN(ctc_avl_create(&p_srv6_master->sr_policy_tree, 0, hsai_srv6_sr_policy_avl_cmp));
    HSAI_SRV6_ERROR_RETURN(ctc_avl_create(&p_srv6_master->vrf_iloop_port_tree, 0, hsai_srv6_vrf_iloop_port_avl_cmp));
#ifdef TSINGMA
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_acl_group());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_scl_group());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_default_iloop_port());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_metadata_iloop_port());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_write_EpeHeaderEditCtl_0_logicPortInHeader_1());
    //HSAI_SRV6_ERROR_RETURN(hsai_srv6_write_IpeLoopbackHeaderAdjustCtl_0_iloopvrfiden_1());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_sr_policy_header_edit_udf_nexthop());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_sid_acl_udf_entry());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_init_l3_l4_parser());
    HSAI_SRV6_ERROR_RETURN(hsai_srv6_acl_ingress_key_cid_enable());
#endif
    srv6_module_info->module = HSAI_MODULE_SRV6;
    srv6_module_info->data = p_srv6_master;

    hsai_master->module_info[HSAI_MODULE_SRV6] = srv6_module_info;

    /* lb-hash select-id 1 hash-select 7 value 0x03081E00 */
    sal_memset(&hash_cfg,0,sizeof(hash_cfg));
    hash_cfg.sel_id = 1;
    hash_cfg.cfg_type = CTC_LB_HASH_CFG_HASH_SELECT;
    hash_cfg.hash_select = CTC_LB_HASH_SELECT_IPV6;
    hash_cfg.value = 0x03081E00;
    HSAI_IPUC_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_KEY, &hash_cfg));
    /* lb-hash select-id 1 hash-select 8 value 0x03081E00 */
    sal_memset(&hash_cfg,0,sizeof(hash_cfg));
    hash_cfg.sel_id = 1;
    hash_cfg.cfg_type = CTC_LB_HASH_CFG_HASH_SELECT;
    hash_cfg.hash_select = CTC_LB_HASH_SELECT_IPV6_TCP_UDP;
    hash_cfg.value = 0x03081E00;
    HSAI_IPUC_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_KEY, &hash_cfg));
    /* lb-hash select-id 1 hash-control 2 value 0 */
    sal_memset(&hash_cfg,0,sizeof(hash_cfg));
    hash_cfg.sel_id = 1;
    hash_cfg.cfg_type = CTC_LB_HASH_CFG_HASH_CONTROL;
    hash_cfg.hash_control = CTC_LB_HASH_CONTROL_DISABLE_IPV6;
    hash_cfg.value = 0;
    HSAI_IPUC_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_KEY, &hash_cfg));

    /* lb-hash select-offset profile-id 0 head-lag static unicast offset 48 */
    sal_memset(&hash_offset,0,sizeof(ctc_lb_hash_offset_t));
    hash_offset.profile_id = 0;
    hash_offset.hash_module = CTC_LB_HASH_MODULE_HEAD_LAG;
    hash_offset.hash_mode = CTC_LB_HASH_MODE_STATIC;
    hash_offset.fwd_type = CTC_LB_HASH_FWD_UC;
    hash_offset.offset = 48;
    HSAI_IPUC_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_OFFSET_PROFILE, &hash_offset));

    HSAI_MODULE_LOG_DEBUG("hsai srv6 master init success!");

    return HSAI_E_NONE;
}
