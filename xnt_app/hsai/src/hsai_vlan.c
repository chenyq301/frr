#include "include/hsai_vlan.h"
#include "ctc_api.h"
#include "include/hsai_if.h"

hsai_vlan_master_t *p_vlan_master = NULL;

int hsai_vlan_info_avl_cmp(void *data1, void *data2)
{
    hsai_vlan_info_t *vlan_info1 = data1;
    hsai_vlan_info_t *vlan_info2 = data2;

    return (vlan_info1->vlan - vlan_info2->vlan);
}

hsai_vlan_info_t *hsai_vlan_info_search(uint16 vlan)
{
    hsai_vlan_info_t vlan_info;
    struct ctc_avl_node *node = NULL;

    sal_memset(&vlan_info, 0, sizeof(hsai_vlan_info_t));

    vlan_info.vlan = vlan;

    node = ctc_avl_search(HSAI_VLAN_TREE, &vlan_info);

    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_vlan_info_t *hsai_vlan_info_create(uint16 vlan)
{
    ctc_vlan_uservlan_t user_vlan;
    hsai_vlan_info_t *vlan_info = NULL;
    ctc_l2dflt_addr_t l2dflt_addr;

    sal_memset(&user_vlan, 0, sizeof(ctc_vlan_uservlan_t));
    sal_memset(&l2dflt_addr, 0, sizeof(ctc_l2dflt_addr_t));

    vlan_info = hsai_vlan_info_search(vlan);

    if (NULL == vlan_info)
    {
        vlan_info = (hsai_vlan_info_t *)sal_malloc(sizeof(hsai_vlan_info_t));
        if (NULL == vlan_info)
        {
            return NULL;
        }

        sal_memset(vlan_info, 0, sizeof(hsai_vlan_info_t));

        vlan_info->vlan = vlan;
        vlan_info->mem_port = ctc_list_new();

        ctc_avl_insert(HSAI_VLAN_TREE, vlan_info);

        user_vlan.vlan_id = vlan;
        user_vlan.fid = user_vlan.vlan_id;
        user_vlan.user_vlanptr = user_vlan.vlan_id;
        ctc_vlan_create_uservlan(&user_vlan);

        ctc_vlan_get_fid(vlan_info->vlan, &vlan_info->fid);

        l2dflt_addr.fid = vlan_info->fid;
        ctc_l2_get_default_entry_features(&l2dflt_addr);

        vlan_info->l2mc_grp_id = l2dflt_addr.l2mc_grp_id;

        l2dflt_addr.flag |= CTC_L2_DFT_VLAN_FLAG_PROTOCOL_EXCP_TOCPU;
        ctc_l2_set_default_entry_features(&l2dflt_addr);
    }

    return vlan_info;
}

int hsai_vlan_info_remove(uint16 vlan)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_search(vlan);

    if (NULL == vlan_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_vlan_destroy_vlan(vlan);

    ctc_list_free(vlan_info->mem_port);
    vlan_info->mem_port = NULL;

    ctc_avl_remove(HSAI_VLAN_TREE, vlan_info);
    sal_free(vlan_info);

    return HSAI_E_NONE;
}

int hsai_vlan_add_port(uint16 vlan_id, uint32 gport)
{
    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, gport: %d", vlan_id, gport);

    HSAI_VLAN_ERROR_RETURN(ctc_vlan_add_port(vlan_id, gport));

    return HSAI_E_NONE;
}

int hsai_vlan_delete_port(uint16 vlan_id, uint32 gport)
{
    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, gport: %d", vlan_id, gport);

    HSAI_VLAN_ERROR_RETURN(ctc_vlan_remove_port(vlan_id, gport));

    return HSAI_E_NONE;
}

int hsai_l3if_vlan_if_create(uint16 l3if_id, uint16 vlan_id, uint32 *gport)
{
    ctc_l3if_t l3if;

    HSAI_VLAN_MODULE_LOG_DEBUG("l3if id: %d, vlan id: %d", l3if_id, vlan_id);

    sal_memset(&l3if, 0, sizeof(ctc_l3if_t));

    l3if.l3if_type = CTC_L3IF_TYPE_VLAN_IF;
    l3if.vlan_id = vlan_id;

    HSAI_VLAN_ERROR_RETURN(ctc_l3if_create(l3if_id, &l3if));

    /* ctc_l3if_create() fills the SDK-assigned gport for the VLAN L3IF. */
    if (gport)
    {
        *gport = l3if.gport;
    }
    HSAI_VLAN_MODULE_LOG_DEBUG("l3if id: %d, vlan id: %d, gport: 0x%x", l3if_id, vlan_id,
                               l3if.gport);

    return HSAI_E_NONE;
}

int hsai_l3if_vlan_if_destroy(uint16 l3if_id, uint16 vlan_id)
{
    ctc_l3if_t l3if;

    HSAI_VLAN_MODULE_LOG_DEBUG("l3if id: %d, vlan id: %d", l3if_id, vlan_id);

    sal_memset(&l3if, 0, sizeof(ctc_l3if_t));

    l3if.l3if_type = CTC_L3IF_TYPE_VLAN_IF;
    l3if.vlan_id = vlan_id;

    HSAI_VLAN_ERROR_RETURN(ctc_l3if_destory(l3if_id, &l3if));

    return HSAI_E_NONE;
}

int hsai_vlan_member_port_add(hsai_vlan_info_t *vlan_info, hsai_if_info_t *if_info)
{
    ctc_l2dflt_addr_t l2dflt_addr;
    hsai_if_info_t *if_info_tmp = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_VLAN_PTR_CHECK(vlan_info);
    HSAI_VLAN_PTR_CHECK(if_info);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, gport: %d", vlan_info->vlan, if_info->gport);

    sal_memset(&l2dflt_addr, 0, sizeof(ctc_l2dflt_addr_t));

    CTC_LIST_LOOP(vlan_info->mem_port, if_info_tmp, node)
    {
        if (if_info == if_info_tmp)
        {
            return HSAI_E_EXIST;
        }
    }

    ctc_listnode_add(vlan_info->mem_port, if_info);

    l2dflt_addr.fid = vlan_info->fid;
    l2dflt_addr.member.mem_port = if_info->gport;

    if (HSAI_IS_LINKAGG_PORT(if_info->gport))
    {
        HSAI_VLAN_ERROR_RETURN(ctc_l2_add_port_to_default_entry(&l2dflt_addr));
    }
    else
    {
        HSAI_VLAN_ERROR_RETURN(hsai_vlan_add_port(vlan_info->vlan, if_info->gport));
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_AGG_MEMBER_PORT))
    {
        HSAI_VLAN_ERROR_RETURN(ctc_l2_remove_port_from_default_entry(&l2dflt_addr));
    }

    return HSAI_E_NONE;
}

int hsai_vlan_member_port_del(hsai_vlan_info_t *vlan_info, hsai_if_info_t *if_info)
{
    ctc_l2dflt_addr_t l2dflt_addr;
    HSAI_VLAN_PTR_CHECK(vlan_info);
    HSAI_VLAN_PTR_CHECK(if_info);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, gport: %d", vlan_info->vlan, if_info->gport);

    sal_memset(&l2dflt_addr, 0, sizeof(ctc_l2dflt_addr_t));

    if (NULL == ctc_listnode_lookup(vlan_info->mem_port, if_info))
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_IS_LINKAGG_PORT(if_info->gport))
    {
        l2dflt_addr.fid = vlan_info->fid;
        l2dflt_addr.member.mem_port = if_info->gport;
        HSAI_VLAN_ERROR_DO_NOTHING(ctc_l2_remove_port_from_default_entry(&l2dflt_addr));
    }
    else
    {
        HSAI_VLAN_ERROR_DO_NOTHING(hsai_vlan_delete_port(vlan_info->vlan, if_info->gport));
    }

    ctc_listnode_delete(vlan_info->mem_port, if_info);

    return HSAI_E_NONE;
}

int hsai_vlan_add_port_config_set(uint16 vlan, uint32 gport)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_create(vlan);
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id:%d, gport: %d", vlan, gport);

    if (!vlan_info || !if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VLAN_ERROR_RETURN(hsai_vlan_member_port_add(vlan_info, if_info));

    return HSAI_E_NONE;
}

int hsai_vlan_del_port_config_set(uint16 vlan, uint32 gport)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_create(vlan);
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id:%d, gport: %d", vlan, gport);

    if (!vlan_info || !if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VLAN_ERROR_RETURN(hsai_vlan_member_port_del(vlan_info, if_info));

    return HSAI_E_NONE;
}

int hsai_vlan_l3_enable(uint16 vlan_id)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_create(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d", vlan_id);

    if (HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE))
    {
        HSAI_VLAN_MODULE_LOG_DEBUG(" vlan l3 alreadly enable, return success.");
        return HSAI_E_NONE;
    }

    HSAI_VLAN_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&vlan_info->l3if));

    HSAI_VLAN_ERROR_RETURN(hsai_l3if_vlan_if_create(vlan_info->l3if, vlan_info->vlan,
                                                    &vlan_info->gport));

    HSAI_VLAN_ERROR_RETURN(hsai_l3if_ipv4_ucast_en(vlan_info->l3if));
    HSAI_VLAN_ERROR_RETURN(hsai_l3if_ipv6_ucast_en(vlan_info->l3if));

    HSAI_SET_FLAG(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE);

    return HSAI_E_NONE;
}

int hsai_vlan_l3_disabe(uint16 vlan_id)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_search(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d", vlan_id);

    if (FALSE == HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE))
    {
        HSAI_VLAN_MODULE_LOG_DEBUG(" vlan l3 alreadly disable, return success.");
        return HSAI_E_NONE;
    }

    HSAI_VLAN_ERROR_RETURN(hsai_l3if_vlan_if_destroy(vlan_info->l3if, vlan_info->vlan));

    HSAI_VLAN_ERROR_RETURN(ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, vlan_info->l3if));

    HSAI_UNSET_FLAG(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE);
    sal_memset(&vlan_info->route_mac, 0, sizeof(mac_addr_t));
    vlan_info->l3if = HSAI_INVALID_L3IF_ID;
    vlan_info->gport = 0;
    vlan_info->vrf = 0;

    return HSAI_E_NONE;
}

int hsai_vlan_l3if_get(uint16 vlan_id, uint16 *l3if_id, uint32 *gport)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_search(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d", vlan_id);

    if (NULL == vlan_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (FALSE == HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE))
    {
        return HSAI_E_NOT_EXIST;
    }

    if (l3if_id)
    {
        *l3if_id = vlan_info->l3if;
    }
    if (gport)
    {
        *gport = vlan_info->gport;
    }

    return HSAI_E_NONE;
}

int hsai_vlan_set_vrf(uint16 vlan_id, uint16 vrf_id)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_create(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, vrf_id: %d", vlan_id, vrf_id);

    if (FALSE == HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE))
    {
        return HSAI_E_INVALID_CONFIG;
    }

    vlan_info->vrf = vrf_id;

    HSAI_VLAN_ERROR_RETURN(hsai_l3if_vrf_set(vlan_info->l3if, vrf_id));

    return HSAI_E_NONE;
}

int hsai_vlan_set_route_mac(uint16 vlan_id, mac_addr_t route_mac)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_create(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d, mac: %02X%02X.%02X%02X.%02X%02X", vlan_id, route_mac[0], route_mac[1],
                               route_mac[2], route_mac[3], route_mac[4], route_mac[5]);

    if (FALSE == HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE))
    {
        return HSAI_E_INVALID_CONFIG;
    }

    sal_memcpy(vlan_info->route_mac, route_mac, sizeof(mac_addr_t));

    HSAI_VLAN_ERROR_RETURN(hsai_l3if_route_mac_set(vlan_info->l3if, route_mac));

    return HSAI_E_NONE;
}

bool hsai_if_check_vlan_l3_enable(uint16 vlan_id)
{
    hsai_vlan_info_t *vlan_info = hsai_vlan_info_search(vlan_id);

    HSAI_VLAN_MODULE_LOG_DEBUG("vlan id: %d", vlan_id);

    if (NULL == vlan_info)
    {
        return FALSE;
    }

    return HSAI_FLAG_ISSET(vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE);
}

int hsai_vlan_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_VLAN_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_vlan_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *vlan_module_info = NULL;

    p_vlan_master = (hsai_vlan_master_t *)sal_malloc(sizeof(hsai_vlan_master_t));
    vlan_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_VLAN_PTR_CHECK(p_vlan_master);
    HSAI_VLAN_PTR_CHECK(vlan_module_info);

    sal_memset(p_vlan_master, 0, sizeof(hsai_vlan_master_t));
    sal_memset(vlan_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_VLAN_ERROR_RETURN(ctc_avl_create(&p_vlan_master->vlan_tree, 0, hsai_vlan_info_avl_cmp));

    vlan_module_info->module = HSAI_MODULE_VLAN;
    vlan_module_info->data = p_vlan_master;

    hsai_master->module_info[HSAI_MODULE_VLAN] = vlan_module_info;

    HSAI_MODULE_LOG_DEBUG("hsai vlan master init success!");

    return HSAI_E_NONE;
}
