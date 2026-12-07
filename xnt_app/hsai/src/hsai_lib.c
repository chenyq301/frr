#include "include/hsai_lib.h"
#include "include/hsai_if.h"


hsai_lib_master_t *p_lib_master = NULL;


hsai_iloop_port_t *hsai_lib_vrf_iloop_port_search(uint16 vrf_id)
{
    hsai_iloop_port_t vrf_iloop_port;
    struct ctc_avl_node *node = NULL;

    sal_memset(&vrf_iloop_port, 0, sizeof(hsai_iloop_port_t));

    vrf_iloop_port.vrf_id = vrf_id;

    node = ctc_avl_search(HSAI_LIB_VRF_ILOOP_PORT_TREE, &vrf_iloop_port);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}


hsai_iloop_port_t *hsai_lib_vrf_iloop_port_create(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        vrf_iloop_port = (hsai_iloop_port_t *)sal_malloc(sizeof(hsai_iloop_port_t));
        if (NULL == vrf_iloop_port)
        {
            return NULL;
        }

        sal_memset(vrf_iloop_port, 0, sizeof(hsai_iloop_port_t));

        vrf_iloop_port->vrf_id = vrf_id;

        ctc_avl_insert(HSAI_LIB_VRF_ILOOP_PORT_TREE, vrf_iloop_port);
    }

    return vrf_iloop_port;
}


int hsai_lib_vrf_iloop_port_destroy(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);

    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_LIB_VRF_ILOOP_PORT_TREE, vrf_iloop_port);

    sal_free(vrf_iloop_port);

    return HSAI_E_NONE;
}

int hsai_lib_init_vrf_iloop_port(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;
    ctc_internal_port_assign_para_t iloop_port_assign;
    ctc_internal_port_assign_para_t eloop_port_assign;
    ctc_loopback_nexthop_param_t iloop_nh_param;
    ctc_misc_nh_param_t misc_nh_param;
    ctc_acl_property_t acl_prop;

    HSAI_MODULE_LOG_DEBUG("vrf: %d internal iloop port create.", vrf_id);

    sal_memset(&iloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&eloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&iloop_nh_param, 0, sizeof(ctc_loopback_nexthop_param_t));
    sal_memset(&misc_nh_param, 0, sizeof(ctc_misc_nh_param_t));
    sal_memset(&acl_prop, 0, sizeof(ctc_acl_property_t));

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (vrf_iloop_port)
    {
        return HSAI_E_NONE;
    }

    vrf_iloop_port = hsai_lib_vrf_iloop_port_create(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NO_MEMORY;
    }

    /* 1. alloc internal iloop port. */
    iloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ILOOP;
    HSAI_ERROR_RETURN(ctc_alloc_internal_port(&iloop_port_assign));

    vrf_iloop_port->iloop_port = iloop_port_assign.inter_port;

    /* 2. alloc and create iloop port l3if. */
    HSAI_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&vrf_iloop_port->iloop_port_l3if));

    HSAI_ERROR_RETURN(hsai_l3if_phy_if_create(vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));
    HSAI_ERROR_RETURN(hsai_iloop_l3if_phy_if_trust_dscp_enable (vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));

    /* 2.1 set iloop port l3if ip property. */
    HSAI_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_ROUTE_ALL_PKT, TRUE));
    HSAI_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_IPV6_UCAST, TRUE));
    HSAI_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_VRF_EN, TRUE));
    HSAI_ERROR_RETURN(ctc_l3if_set_property(vrf_iloop_port->iloop_port_l3if, CTC_L3IF_PROP_VRF_ID, vrf_id));

    /* 3. alloc and create iloop port nexthop.*/
    HSAI_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &vrf_iloop_port->iloop_port_iloop_nexthop));

    iloop_nh_param.lpbk_lport = vrf_iloop_port->iloop_port;
    HSAI_ERROR_RETURN(ctc_nh_add_iloop(vrf_iloop_port->iloop_port_iloop_nexthop, &iloop_nh_param));

    /* 4. alloc eloop port for iloop port nexthop. */
    eloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ELOOP;
    eloop_port_assign.nhid = vrf_iloop_port->iloop_port_iloop_nexthop;
    HSAI_ERROR_RETURN(ctc_alloc_internal_port(&eloop_port_assign));

    vrf_iloop_port->iloop_port_nh_eloop_port = eloop_port_assign.inter_port;

#if 0
    acl_prop.acl_priority = HSAI_SRV6_SR_POLICY_ACL_PRIORITY;
    acl_prop.direction = CTC_INGRESS;
    acl_prop.acl_en = TRUE;
    acl_prop.flag |= CTC_ACL_PROP_FLAG_USE_LOGIC_PORT;
    acl_prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_L2;
    HSAI_ERROR_RETURN(ctc_port_set_acl_property(vrf_iloop_port->iloop_port, &acl_prop));
#endif

    HSAI_MODULE_LOG_DEBUG(
        "vrf: %d iloop port init finish, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
        vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
        vrf_iloop_port->iloop_port_nh_eloop_port);

    return HSAI_E_NONE;
}

int hsai_lib_deinit_vrf_iloop_port(uint16 vrf_id)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;
    ctc_internal_port_assign_para_t iloop_port_assign;
    ctc_internal_port_assign_para_t eloop_port_assign;

    HSAI_MODULE_LOG_DEBUG("vrf: %d internal iloop port destroy.", vrf_id);

    sal_memset(&iloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));
    sal_memset(&eloop_port_assign, 0, sizeof(ctc_internal_port_assign_para_t));

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_MODULE_LOG_DEBUG(
        "vrf: %d iloop port deinit, iloop port: %d, l3if id: %d, nexthop id: %d, eloop port: %d", vrf_id,
        vrf_iloop_port->iloop_port, vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port_iloop_nexthop,
        vrf_iloop_port->iloop_port_nh_eloop_port);

    /* 1. remove eloop port for iloop port nexthop. */
    eloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ELOOP;
    eloop_port_assign.nhid = vrf_iloop_port->iloop_port_iloop_nexthop;
    eloop_port_assign.inter_port = vrf_iloop_port->iloop_port_nh_eloop_port;
    HSAI_ERROR_DO_NOTHING(ctc_free_internal_port(&eloop_port_assign));

    /* 2. remove iloop port nexthop.*/
    HSAI_ERROR_DO_NOTHING(ctc_nh_remove_iloop(vrf_iloop_port->iloop_port_iloop_nexthop));
    HSAI_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, vrf_iloop_port->iloop_port_iloop_nexthop));

    /* 3. remvoe iloop port l3if. */
    HSAI_ERROR_DO_NOTHING(hsai_l3if_phy_if_destroy(vrf_iloop_port->iloop_port_l3if, vrf_iloop_port->iloop_port));
    HSAI_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, vrf_iloop_port->iloop_port_l3if));

    /* 4. alloc internal iloop port. */
    iloop_port_assign.type = CTC_INTERNAL_PORT_TYPE_ILOOP;
    iloop_port_assign.inter_port = vrf_iloop_port->iloop_port;
    HSAI_ERROR_DO_NOTHING(ctc_free_internal_port(&iloop_port_assign));

    HSAI_ERROR_RETURN(hsai_lib_vrf_iloop_port_destroy(vrf_id));

    return HSAI_E_NONE;
}

int hsai_lib_iloop_route_port_alloc(uint16 vrf_id, uint32 *iloop_port)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_PTR_CHECK(iloop_port);

    HSAI_MODULE_LOG_DEBUG("vrf id: %d", vrf_id);

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_ERROR_RETURN(hsai_lib_init_vrf_iloop_port(vrf_id));

        vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
        if (NULL == vrf_iloop_port)
        {
            HSAI_MODULE_LOG_ERROR("srv6 vrf: %d iloop port init failed!", vrf_id);
            return HSAI_E_INIT_FAIL;
        }
    }

    vrf_iloop_port->iloop_port_ref_count++;

    *iloop_port = vrf_iloop_port->iloop_port;

    HSAI_MODULE_LOG_DEBUG("vrf id: %d, iloop port: %d", vrf_id, *iloop_port);

    return HSAI_E_NONE;
}

int hsai_lib_iloop_route_port_release(uint16 vrf_id, uint32 iloop_port)
{
    hsai_iloop_port_t *vrf_iloop_port = NULL;

    HSAI_MODULE_LOG_DEBUG("vrf id: %d, iloop port: %d", vrf_id, iloop_port);

    vrf_iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (NULL == vrf_iloop_port)
    {
        HSAI_MODULE_LOG_WARN("vrf: %d iloop port : %d not found!", vrf_id, iloop_port);
        return HSAI_E_NOT_EXIST;
    }

    vrf_iloop_port->iloop_port_ref_count--;

    if (iloop_port != vrf_iloop_port->iloop_port)
    {
        HSAI_MODULE_LOG_WARN(
            "inconsistent infomation for vrf id %d and user iloop port %d, actually iloop port is %d !", vrf_id,
            iloop_port, vrf_iloop_port->iloop_port);
    }

    if (vrf_iloop_port->iloop_port_ref_count <= 0)
    {
        HSAI_ERROR_RETURN(hsai_lib_deinit_vrf_iloop_port(vrf_id));
    }

    return HSAI_E_NONE;
}


int hsai_lib_vrf_iloop_port_avl_cmp(void *data1, void *data2)
{
    hsai_iloop_port_t *vrf_iloop_port1 = data1;
    hsai_iloop_port_t *vrf_iloop_port2 = data2;

    if (!vrf_iloop_port1 || !vrf_iloop_port2)
    {
        return 0;
    }

    return (vrf_iloop_port1->vrf_id - vrf_iloop_port2->vrf_id);
}


int hsai_lib_module_init(hsai_master_t *hsai_master)
{
    p_lib_master = (hsai_lib_master_t *)sal_malloc(sizeof(hsai_lib_master_t));

    HSAI_PTR_CHECK(p_lib_master);

    sal_memset(p_lib_master, 0, sizeof(hsai_lib_master_t));

    HSAI_ERROR_RETURN(ctc_avl_create(&HSAI_LIB_VRF_ILOOP_PORT_TREE, 0, hsai_lib_vrf_iloop_port_avl_cmp));


    HSAI_MODULE_LOG_DEBUG("hsai lib master init success!");

    return HSAI_E_NONE;
}

