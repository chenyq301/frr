#include "include/hsai_agg.h"
#include "include/hsai_if.h"

hsai_agg_master_t *p_agg_master = NULL;

int hsai_agg_info_avl_cmp(void *data1, void *data2)
{
    hsai_agg_info_t *agg_info1 = data1;
    hsai_agg_info_t *agg_info2 = data2;

    return (agg_info1->agg_group.tid - agg_info2->agg_group.tid);
}

hsai_agg_info_t *hsai_agg_info_search(uint8 tid)
{
    hsai_agg_info_t agg_info;
    struct ctc_avl_node *node = NULL;

    agg_info.agg_group.tid = tid;

    node = ctc_avl_search(HSAI_AGG_TREE, &agg_info);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_agg_info_t *hsai_agg_info_create(uint8 tid)
{
    hsai_agg_info_t *agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        agg_info = (hsai_agg_info_t *)sal_malloc(sizeof(hsai_agg_info_t));
        if (NULL == agg_info)
        {
            return NULL;
        }

        sal_memset(agg_info, 0, sizeof(hsai_agg_info_t));
        agg_info->agg_group.tid = tid;
        agg_info->agg_group.gport = HSAI_AGG_TID_TO_GPORT(tid);
        agg_info->mem_port_list = ctc_list_new();

        ctc_avl_insert(HSAI_AGG_TREE, agg_info);
    }

    return agg_info;
}

int hsai_agg_info_destroy(uint8 tid)
{
    hsai_agg_info_t *agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_AGG_TREE, agg_info);

    ctc_list_free(agg_info->mem_port_list);
    sal_free(agg_info);

    return HSAI_E_NONE;
}

int hsai_agg_group_create(uint8 tid, uint8 *port_index)
{
    ctc_linkagg_group_t p_linkagg_grp;
    hsai_agg_info_t *agg_info = NULL;

    HSAI_AGG_PTR_CHECK(port_index);

    sal_memset(&p_linkagg_grp, 0, sizeof(ctc_linkagg_group_t));

    agg_info = hsai_agg_info_create(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    p_linkagg_grp.tid = tid;
    p_linkagg_grp.linkagg_mode = CTC_LINKAGG_MODE_STATIC;
    p_linkagg_grp.member_num = 16;

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_create(&p_linkagg_grp));

    HSAI_AGG_ERROR_RETURN(hsai_gport_init(HSAI_AGG_TID_TO_GPORT(tid), (0xF0 + tid), HSAI_IF_TYPE_AGG));

    *port_index = (0xF0 + tid);

    HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d port index: %d", tid, *port_index);

    return HSAI_E_NONE;
}

int hsai_agg_group_gport_get(uint8 tid, uint32 *gport)
{
    hsai_agg_info_t *agg_info = NULL;

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (gport)
    {
        *gport = agg_info->agg_group.gport;
    }

    return HSAI_E_NONE;
}

int hsai_agg_group_create_ex(uint8 tid, uint8 *port_index, uint32 *gport)
{
    int ret;

    ret = hsai_agg_group_create(tid, port_index);
    if (ret < 0)
    {
        return ret;
    }

    ret = hsai_agg_group_gport_get(tid, gport);
    if (ret < 0)
    {
        (void)hsai_agg_group_destroy(tid);
        return ret;
    }

    HSAI_AGG_MODULE_LOG_INFO("agg tid=%u port_index=%u gport=0x%x (logic_port)",
                             tid, port_index ? *port_index : 0,
                             gport ? *gport : 0);
    return HSAI_E_NONE;
}

int hsai_agg_group_destroy(uint8 tid)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;
    struct ctc_listnode *nn = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d", tid);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_ERROR_RETURN(hsai_agg_group_l3_switch_disable(tid));
    }
    else
    {
        HSAI_AGG_ERROR_RETURN(hsai_agg_group_bridge_disable(tid));
    }

    CTC_LIST_LOOP_DEL(agg_info->mem_port_list, mem_if_info, node, nn)
    {
        HSAI_AGG_ERROR_RETURN(ctc_linkagg_remove_port(tid, mem_if_info->gport));

        HSAI_UNSET_FLAG(mem_if_info->flags, HSAI_IF_FLAG_AGG_MEMBER_PORT);
        ctc_listnode_delete(agg_info->mem_port_list, mem_if_info);
    }

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_destroy(tid));

    HSAI_AGG_ERROR_RETURN(hsai_agg_info_destroy(tid));

    HSAI_AGG_ERROR_RETURN(hsai_gport_deinit(HSAI_AGG_TID_TO_GPORT(tid)));

    return HSAI_E_NONE;
}

int hsai_agg_group_member_port_add(uint8 tid, uint32 gport)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *if_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d, gport: %d", tid, gport);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_if_info = hsai_if_info_search(agg_info->agg_group.gport);
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_AGG_MEMBER_PORT))
    {
        HSAI_AGG_MODULE_LOG_ERROR(" gport %d is already configured for agg", gport);
        return HSAI_E_INVALID_CONFIG;
    }

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_add_port(tid, gport));

    HSAI_SET_FLAG(if_info->flags, HSAI_IF_FLAG_AGG_MEMBER_PORT);
    ctc_listnode_add(agg_info->mem_port_list, if_info);

    if(HSAI_PORT_LINK_MODE_BRIDGE == agg_if_info->config.link_mode && agg_if_info->config.u.bridge_config.default_vlan)
    {
        HSAI_AGG_ERROR_RETURN(hsai_if_l3_switch_disable(gport));
        if(HSAI_VLAN_MODE_TRUNK == agg_if_info->config.u.bridge_config.vlan_mode)
        {
            HSAI_AGG_ERROR_RETURN(hsai_vlan_add_port_config_set(agg_if_info->config.u.bridge_config.default_vlan, gport));
            HSAI_AGG_ERROR_RETURN(hsai_if_set_link_type_trunk(gport, agg_if_info->config.u.bridge_config.default_vlan));
        }
        if(HSAI_VLAN_MODE_ACCESS == agg_if_info->config.u.bridge_config.vlan_mode && agg_if_info->config.u.bridge_config.default_vlan)
        {
            HSAI_AGG_ERROR_RETURN(hsai_vlan_add_port_config_set(agg_if_info->config.u.bridge_config.default_vlan, gport));
            HSAI_AGG_ERROR_RETURN(hsai_if_set_link_type_access(gport, agg_if_info->config.u.bridge_config.default_vlan));
        }
    }
    if(HSAI_PORT_LINK_MODE_ROUTE == agg_if_info->config.link_mode)
    {
        HSAI_AGG_ERROR_RETURN(hsai_if_l3_switch_enable(gport));
        HSAI_AGG_ERROR_RETURN(hsai_if_vrf_set(gport, agg_if_info->config.u.route_config.vrf));
    }

    return HSAI_E_NONE;
}

int hsai_agg_group_member_port_del(uint8 tid, uint32 gport)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *if_info = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d, gport: %d", tid, gport);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_ERROR_RETURN(hsai_if_l3_switch_disable(if_info->gport));
    }
    else
    {
        if (if_info->config.u.bridge_config.default_vlan)
        {
            HSAI_AGG_ERROR_RETURN(
                hsai_vlan_del_port_config_set(if_info->config.u.bridge_config.default_vlan, if_info->gport));
            HSAI_AGG_ERROR_RETURN(
                hsai_if_set_link_type_access(if_info->gport, if_info->config.u.bridge_config.default_vlan));
        }
    }

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_remove_port(tid, gport));

    HSAI_UNSET_FLAG(if_info->flags, HSAI_IF_FLAG_AGG_MEMBER_PORT);
    ctc_listnode_delete(agg_info->mem_port_list, if_info);

    return HSAI_E_NONE;
}

int hsai_agg_group_set_link_type_access(uint8 tid, uint16 default_vlan)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG("tid: %d, default vlan: %d", tid, default_vlan);

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_ERROR_RETURN(hsai_agg_group_l3_switch_disable(tid));
    }

    agg_if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    agg_if_info->config.u.bridge_config.vlan_mode = HSAI_VLAN_MODE_ACCESS;
    agg_if_info->config.u.bridge_config.default_vlan = default_vlan;

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        HSAI_AGG_ERROR_RETURN(hsai_if_set_link_type_access(mem_if_info->gport, default_vlan));
        HSAI_AGG_ERROR_RETURN(hsai_vlan_add_port_config_set(default_vlan, mem_if_info->gport));
    }

    return HSAI_E_NONE;
}

int hsai_agg_group_set_link_type_trunk(uint8 tid, uint16 default_vlan)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG("tid: %d, default vlan: %d", tid, default_vlan);

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_ERROR_RETURN(hsai_agg_group_l3_switch_disable(tid));
    }

    agg_if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    agg_if_info->config.u.bridge_config.vlan_mode = HSAI_VLAN_MODE_TRUNK;
    agg_if_info->config.u.bridge_config.default_vlan = default_vlan;

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        HSAI_AGG_ERROR_RETURN(hsai_if_set_link_type_trunk(mem_if_info->gport, default_vlan));
        HSAI_AGG_ERROR_RETURN(hsai_vlan_add_port_config_set(default_vlan, mem_if_info->gport));
    }

    return HSAI_E_NONE;
}

int hsai_agg_group_bridge_disable(uint8 tid)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG("tid: %d", tid);

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        return HSAI_E_NONE;
    }

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        if (0 == mem_if_info->config.u.bridge_config.default_vlan)
        {
            continue;
        }

        HSAI_AGG_ERROR_RETURN(
            hsai_vlan_del_port_config_set(mem_if_info->config.u.bridge_config.default_vlan, mem_if_info->gport));
        HSAI_AGG_ERROR_RETURN(
            hsai_if_set_link_type_access(mem_if_info->gport, mem_if_info->config.u.bridge_config.default_vlan));
    }

    agg_if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    agg_if_info->config.u.bridge_config.vlan_mode = HSAI_VLAN_MODE_ACCESS;
    agg_if_info->config.u.bridge_config.default_vlan = 0;

    return HSAI_E_NONE;
}

int hsai_agg_group_l3_switch_enable(uint8 tid, uint16 vrf_id)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;
    ctc_l3if_t l3if;

    HSAI_AGG_MODULE_LOG_DEBUG("tid: %d, vrf id: %d", tid, vrf_id);

    sal_memset(&l3if, 0, sizeof(l3if));

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_MODULE_LOG_DEBUG(" port %d l3 alreadly enable, return success.", agg_if_info->gport);
        return HSAI_E_NONE;
    }

    HSAI_AGG_ERROR_RETURN(hsai_agg_group_bridge_disable(tid));

    HSAI_AGG_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&agg_if_info->l3if));

    HSAI_SET_FLAG(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE);
    agg_if_info->config.link_mode = HSAI_PORT_LINK_MODE_ROUTE;
    agg_if_info->config.u.route_config.vrf = vrf_id;

    l3if.l3if_type = CTC_L3IF_TYPE_PHY_IF;
    l3if.gport = agg_if_info->gport;

    HSAI_AGG_ERROR_RETURN(ctc_l3if_create(agg_if_info->l3if, &l3if));
    HSAI_AGG_ERROR_RETURN(hsai_l3if_ipv4_ucast_en(agg_if_info->l3if));
    HSAI_AGG_ERROR_RETURN(hsai_l3if_ipv6_ucast_en(agg_if_info->l3if));
    HSAI_AGG_ERROR_RETURN(ctc_l3if_set_property(agg_if_info->l3if, CTC_L3IF_PROP_VRF_EN, TRUE));
    HSAI_AGG_ERROR_RETURN(ctc_l3if_set_property(agg_if_info->l3if, CTC_L3IF_PROP_VRF_ID, vrf_id));

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        if (HSAI_FLAG_ISSET(mem_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
        {
            HSAI_AGG_ERROR_CONTINUE(ctc_port_set_phy_if_en(mem_if_info->gport, TRUE));
            HSAI_AGG_ERROR_CONTINUE(ctc_l3if_set_property(mem_if_info->l3if, CTC_L3IF_PROP_VRF_EN, TRUE));
            HSAI_AGG_ERROR_CONTINUE(ctc_l3if_set_property(mem_if_info->l3if, CTC_L3IF_PROP_VRF_ID, vrf_id));
            HSAI_AGG_MODULE_LOG_DEBUG(" port %d l3 alreadly enable, continue.", mem_if_info->gport);
            continue;
        }

        HSAI_AGG_ERROR_CONTINUE(hsai_if_l3_switch_enable(mem_if_info->gport));
        HSAI_AGG_ERROR_CONTINUE(hsai_if_vrf_set(mem_if_info->gport, vrf_id));
    }

    return HSAI_E_NONE;
}

int hsai_agg_group_l3_switch_disable(uint8 tid)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;
    ctc_l3if_t l3if = {0};

    HSAI_AGG_MODULE_LOG_DEBUG("tid: %d", tid);

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (FALSE == HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_AGG_MODULE_LOG_DEBUG(" port %d l3 alreadly disable, return success.", agg_if_info->gport);
        return HSAI_E_NONE;
    }

    /** disable linkagg l3 switch. */
    l3if.l3if_type = CTC_L3IF_TYPE_PHY_IF;
    l3if.gport = agg_if_info->gport;
    HSAI_AGG_ERROR_RETURN(ctc_l3if_destory(agg_if_info->l3if, &l3if));

    HSAI_UNSET_FLAG(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE);
    agg_if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;

    HSAI_AGG_ERROR_RETURN(ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, agg_if_info->l3if));
    agg_if_info->l3if = HSAI_INVALID_L3IF_ID;

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        HSAI_AGG_ERROR_CONTINUE(hsai_if_l3_switch_disable(mem_if_info->gport));
    }

    return HSAI_E_NONE;
}

static hsai_agg_load_balance_t g_load_balance;
int hsai_agg_group_global_load_balance_set(hsai_agg_load_balance_t load_balance)
{
    ctc_linkagg_psc_t linkagg_hash_ctl;

    HSAI_AGG_MODULE_LOG_DEBUG("type is  = %d", load_balance);

    sal_memset(&linkagg_hash_ctl, 0, sizeof(ctc_linkagg_psc_t));

    g_load_balance = load_balance;

    switch (load_balance)
    {
    case HSAI_AGG_LOAD_BALANCE_DST_MAC:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_L2;
        HSAI_SET_FLAG(linkagg_hash_ctl.l2_flag, CTC_LINKAGG_PSC_L2_MACDA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_SRC_MAC:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_L2;
        HSAI_SET_FLAG(linkagg_hash_ctl.l2_flag, CTC_LINKAGG_PSC_L2_MACSA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_SRC_DST_MAC:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_L2;
        HSAI_SET_FLAG(linkagg_hash_ctl.l2_flag, CTC_LINKAGG_PSC_L2_MACSA | CTC_LINKAGG_PSC_L2_MACDA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_SRC_IP:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_IP;
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_USE_IP);
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_IP_IPSA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_DST_IP:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_IP;
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_USE_IP);
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_IP_IPDA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_SRC_DST_IP:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_IP;
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_USE_IP);
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_IP_IPDA | CTC_LINKAGG_PSC_IP_IPSA);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_IPv6_FLOW_LABEL:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_IP;
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_IPV6_FLOW_LABEL);
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_USE_IP);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_L3PROTOCOL:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_IP;
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_IP_PROTOCOL);
        HSAI_SET_FLAG(linkagg_hash_ctl.ip_flag, CTC_LINKAGG_PSC_USE_IP);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_l4_SRC_PORT:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_L4;
        HSAI_SET_FLAG(linkagg_hash_ctl.l4_flag, CTC_LINKAGG_PSC_L4_SRC_PORT);
        HSAI_SET_FLAG(linkagg_hash_ctl.l4_flag, CTC_LINKAGG_PSC_USE_L4);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;

    case HSAI_AGG_LOAD_BALANCE_l4_DST_PORT:
        linkagg_hash_ctl.psc_type_bitmap |= CTC_LINKAGG_PSC_TYPE_L4;
        HSAI_SET_FLAG(linkagg_hash_ctl.l4_flag, CTC_LINKAGG_PSC_L4_DST_PORT);
        HSAI_SET_FLAG(linkagg_hash_ctl.l4_flag, CTC_LINKAGG_PSC_USE_L4);
        ctc_linkagg_set_psc(&linkagg_hash_ctl);
        break;


    default:
        return HSAI_E_NOT_SUPPORT;
    }
    return HSAI_E_NONE;

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_set_psc(&linkagg_hash_ctl));

    return HSAI_E_NONE;
}

int hsai_agg_group_global_load_balance_get(hsai_agg_load_balance_t *load_balance)
{

    *load_balance = g_load_balance;

    return HSAI_E_NONE;
}

int hsai_agg_group_load_balance_set(uint8 tid, hsai_agg_load_balance_t load_balance)
{
    hsai_agg_info_t *agg_info = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG("tid:%d, type is  = %d", tid, load_balance);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_info->load_balance_mode = load_balance;

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_set_property(tid, CTC_LINKAGG_PROP_LB_HASH_OFFSET, load_balance));

    return HSAI_E_NONE;
}

int hsai_agg_group_load_balance_get(uint8 tid, hsai_agg_load_balance_t *load_balance)
{

    HSAI_AGG_ERROR_RETURN(ctc_linkagg_get_property(tid, CTC_LINKAGG_PROP_LB_HASH_OFFSET, load_balance));

    return HSAI_E_NONE;
}

int hsai_agg_group_mtu_set(uint8 tid, uint32 mtu)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *agg_if_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d", tid);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_if_info = hsai_if_info_search(HSAI_TRANS_TID_TO_AGGPORT(tid));
    if (NULL == agg_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
    {
        HSAI_AGG_MODULE_LOG_DEBUG(" tid: %d, member ifindex: %d, l3if: %d", tid, mem_if_info->ifindex, mem_if_info->l3if);
        HSAI_AGG_ERROR_RETURN(hsai_if_mtu_set(mem_if_info->gport, mtu));
    }

    /* linkagg l3if mtu set */
    if (HSAI_FLAG_ISSET(agg_if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_ERROR_RETURN(hsai_l3if_mtu_set(agg_if_info->l3if, mtu));
        agg_if_info->config.mtu = mtu;
    }

    return HSAI_E_NONE;
}

int hsai_agg_lb_hash_init()
{
    ctc_lb_hash_fields_t lb_hash_fields;

    sal_memset(&lb_hash_fields, 0, sizeof(lb_hash_fields));

    lb_hash_fields.sel_grp_id = 0;
    lb_hash_fields.packet_type |= CTC_LB_HASH_PKT_TYPE_L2;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACDA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACDA_MI;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACDA_HI;

    HSAI_AGG_ERROR_RETURN(ctc_parser_set_lb_hash_field(&lb_hash_fields));

    sal_memset(&lb_hash_fields, 0, sizeof(lb_hash_fields));

    lb_hash_fields.sel_grp_id = 1;
    lb_hash_fields.packet_type |= CTC_LB_HASH_PKT_TYPE_L2;
    ;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACSA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACSA_MI;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_MACSA_HI;

    HSAI_AGG_ERROR_RETURN(ctc_parser_set_lb_hash_field(&lb_hash_fields));

    sal_memset(&lb_hash_fields, 0, sizeof(lb_hash_fields));

    lb_hash_fields.sel_grp_id = 2;
    lb_hash_fields.packet_type |= CTC_LB_HASH_PKT_TYPE_IPV4;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_DA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_DA_HI;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_SA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_SA_HI;

    HSAI_AGG_ERROR_RETURN(ctc_parser_set_lb_hash_field(&lb_hash_fields));

    sal_memset(&lb_hash_fields, 0, sizeof(lb_hash_fields));

    lb_hash_fields.sel_grp_id = 3;
    lb_hash_fields.packet_type |= CTC_LB_HASH_PKT_TYPE_IPV4;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_DA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_DA_HI;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_SA_LO;
    lb_hash_fields.fields0 |= CTC_LB_HASH_FIELD_IP_SA_HI;

    HSAI_AGG_ERROR_RETURN(ctc_parser_set_lb_hash_field(&lb_hash_fields));

    return HSAI_E_NONE;
}

int hsai_agg_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *agg_module_info = NULL;
    ctc_lb_hash_config_t hash_cfg;

    p_agg_master = (hsai_agg_master_t *)sal_malloc(sizeof(hsai_agg_master_t));
    agg_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_AGG_PTR_CHECK(p_agg_master);
    HSAI_AGG_PTR_CHECK(agg_module_info);

    sal_memset(p_agg_master, 0, sizeof(hsai_agg_master_t));
    sal_memset(agg_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_AGG_ERROR_RETURN(ctc_avl_create(&p_agg_master->agg_tree, 0, hsai_agg_info_avl_cmp));

    agg_module_info->module = HSAI_MODULE_LINKAGG;
    agg_module_info->data = p_agg_master;

    hsai_master->module_info[HSAI_MODULE_LINKAGG] = agg_module_info;

    HSAI_AGG_ERROR_RETURN(hsai_agg_lb_hash_init());

    sal_memset(&hash_cfg,0,sizeof(hash_cfg));
    hash_cfg.sel_id = 1;
    hash_cfg.cfg_type = CTC_LB_HASH_CFG_HASH_CONTROL;
    hash_cfg.hash_control = CTC_LB_HASH_CONTROL_IPV6_USE_FLOW_LABEL;
    hash_cfg.value = 1;
    HSAI_AGG_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_KEY, &hash_cfg));

    HSAI_MODULE_LOG_DEBUG("hsai qos master init success!");

    return HSAI_E_NONE;
}
