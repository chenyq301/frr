#include "include/hsai_if.h"
#include "ctc_api.h"
#include "include/hsai_notify.h"
#include "include/hsai_srv6.h"
#include "phy_drv_api.h"
#include "phy_drv_common.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_agg.h"

hsai_if_master_t *p_if_master = NULL;
extern hsai_ipuc_vrf_t *hsai_ipuc_vrf_entry_create(uint16 vrf_id);
extern hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv4_entry_create(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr);
extern int hsai_ipuc_arp_ipv4_entry_destroy(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr);

int hsai_if_info_avl_cmp(void *data1, void *data2)
{
    hsai_if_info_t *if_info1 = data1;
    hsai_if_info_t *if_info2 = data2;

    return (if_info1->gport - if_info2->gport);
}

hsai_if_info_t *hsai_if_info_search(uint32 gport)
{
    hsai_if_info_t if_info;
    struct ctc_avl_node *node = NULL;

    sal_memset(&if_info, 0, sizeof(hsai_if_info_t));

    if_info.gport = gport;

    node = ctc_avl_search(HSAI_IF_TREE, &if_info);

    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_if_info_t *hsai_if_info_create(uint32 gport)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        if_info = (hsai_if_info_t *)sal_malloc(sizeof(hsai_if_info_t));
        if (NULL == if_info)
        {
            return NULL;
        }
        sal_memset(if_info, 0, sizeof(hsai_if_info_t));

        if_info->gport = gport;
        if_info->ipv4_lookup_class_id[HSAI_INGRESS] = 0x100;
        if_info->ipv4_lookup_class_id[HSAI_EGRESS] = 0x100;
        if_info->ipv6_lookup_class_id[HSAI_INGRESS] = 0x100;
        if_info->ipv6_lookup_class_id[HSAI_EGRESS] = 0x100;
        if_info->ipv4_pbr_lookup_class_id = 0x100;
        if_info->ipv6_pbr_lookup_class_id = 0x100;
        ctc_avl_insert(HSAI_IF_TREE, if_info);
    }

    return if_info;
}

int hsai_if_info_remove(uint32 gport)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_IF_TREE, if_info);
    sal_free(if_info);

    return HSAI_E_NONE;
}

uint32 hsai_if_port_index_to_gport(uint8 port_index)
{
    hsai_if_info_t *if_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IF_TREE, if_info, node)
    {
        if (port_index == if_info->ifindex)
        {
            return if_info->gport;
        }
    }

    return HSAI_IF_INVALID_GPORT_ID;
}

uint8 hsai_if_gport_to_port_index(uint32 gport)
{
    hsai_if_info_t *if_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IF_TREE, if_info, node)
    {
        if (gport == if_info->gport)
        {
            return if_info->ifindex;
        }
    }

    return HSAI_IF_INVALID_PORT_INDEX_ID;
}

int hsai_l3if_route_mac_set(uint16 l3if_id, mac_addr_t route_mac)
{
    ctc_l3if_router_mac_t rtmac;

    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, route mac: %02X%02X.%02X%02X.%02X%02X", l3if_id, route_mac[0], route_mac[1],
                               route_mac[2], route_mac[3], route_mac[4], route_mac[5]);

    sal_memset(&rtmac, 0, sizeof(ctc_l3if_router_mac_t));

    sal_memcpy(rtmac.mac[0], route_mac, sizeof(mac_addr_t));

    rtmac.num = 1;
    rtmac.mode = CTC_L3IF_UPDATE_ROUTE_MAC;
    rtmac.dir = CTC_INGRESS;

    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_interface_router_mac(l3if_id, rtmac));

    return HSAI_E_NONE;
}

int hsai_l3if_mtu_set(uint16 l3if_id, uint32 mtu)
{
    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, mtu: %d", l3if_id, mtu);

    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_MTU_EN, TRUE));
    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_MTU_EXCEPTION_EN, FALSE));
    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_MTU_SIZE, mtu));

    return HSAI_E_NONE;
}

int hsai_l3if_vrf_set(uint16 l3if_id, uint16 vrf_id)
{
    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, vrf id: %d", l3if_id, vrf_id);

    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_VRF_EN, TRUE));
    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_VRF_ID, vrf_id));

    return HSAI_E_NONE;
}

int hsai_l3if_ipv4_ucast_en(uint16 l3if_id)
{
    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d", l3if_id);

    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_IPV4_UCAST, TRUE));

    return HSAI_E_NONE;
}

int hsai_l3if_ipv6_ucast_en(uint16 l3if_id)
{
    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d", l3if_id);

    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_IPV6_UCAST, TRUE));

    return HSAI_E_NONE;
}

int hsai_l3if_phy_if_create(uint16 l3if_id, uint32 gport)
{
    ctc_l3if_t l3if;

    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, gport: %d", l3if_id, gport);

    sal_memset(&l3if, 0, sizeof(l3if));

    l3if.l3if_type = CTC_L3IF_TYPE_PHY_IF;
    l3if.gport = gport;

    HSAI_PORT_ERROR_RETURN(ctc_l3if_create(l3if_id, &l3if));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_phy_if_en(gport, TRUE));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_bridge_en(gport, TRUE));

    return HSAI_E_NONE;
}

int hsai_iloop_l3if_phy_if_create(uint16 l3if_id, uint32 gport)
{
    ctc_l3if_t l3if;

    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, gport: %d", l3if_id, gport);

    sal_memset(&l3if, 0, sizeof(l3if));

    l3if.l3if_type = CTC_L3IF_TYPE_PHY_IF;
    l3if.gport = gport;

    HSAI_PORT_ERROR_RETURN(ctc_l3if_create(l3if_id, &l3if));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_phy_if_en(gport, TRUE));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_bridge_en(gport, TRUE));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_port_en(gport, TRUE));

    return HSAI_E_NONE;
}

int hsai_iloop_l3if_phy_if_trust_dscp_enable(uint16 l3if_id, uint32 gport)
{
    HSAI_PORT_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_OUTER));
    HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_TRUST_DSCP, TRUE));
    return HSAI_E_NONE;
}

int hsai_l3if_phy_if_destroy(uint16 l3if_id, uint32 gport)
{
    ctc_l3if_t l3if;

    HSAI_PORT_MODULE_LOG_DEBUG("l3if: %d, gport: %d", l3if_id, gport);

    sal_memset(&l3if, 0, sizeof(l3if));

    l3if.l3if_type = CTC_L3IF_TYPE_PHY_IF;
    l3if.gport = gport;

    HSAI_PORT_ERROR_RETURN(ctc_port_set_phy_if_en(gport, FALSE));
    HSAI_PORT_ERROR_RETURN(ctc_l3if_destory(l3if_id, &l3if));

    return HSAI_E_NONE;
}

int hsai_if_duplex_set(uint32 gport, hsai_port_duplex_mode_t duplex_mode)
{
    hsai_if_info_t *if_info = NULL;
    uint32 value = GLB_DUPLEX_MAX;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, duplex mode: %d", gport, duplex_mode);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_IF_TYPE_FIBER == if_info->ifp_type)
    {
        return HSAI_E_NONE;
    }

    if_info->config.duplex_mode = duplex_mode;

    if (HSAI_PORT_DUPLEX_MODE_FULL == duplex_mode)
    {
        value = GLB_DUPLEX_FULL;
    }
    else if (HSAI_PORT_DUPLEX_MODE_HALF == duplex_mode)
    {
        value = GLB_DUPLEX_HALF;
    }
    else if (HSAI_PORT_DUPLEX_MODE_AUTO == duplex_mode)
    {
        value = GLB_DUPLEX_MAX;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    HSAI_PORT_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_PHY_DUPLEX, value));

    return HSAI_E_NONE;
}

int hsai_if_speed_set(uint32 gport, hsai_port_speed_t speed)
{
    uint32 speed_mode = CTC_PORT_SPEED_MAX;
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, speed: %d", gport, speed);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_IF_TYPE_FIBER == if_info->ifp_type)
    {
        return HSAI_E_NONE;
    }

    if_info->config.speed = speed;

    if (HSAI_PORT_SPEED_10M == speed)
    {
        speed_mode = CTC_PORT_SPEED_10M;
    }
    else if (HSAI_PORT_SPEED_100M == speed)
    {
        speed_mode = CTC_PORT_SPEED_100M;
    }
    else if (HSAI_PORT_SPEED_1G == speed)
    {
        speed_mode = CTC_PORT_SPEED_1G;
    }
    else if (HSAI_PORT_SPEED_2G5 == speed)
    {
        speed_mode = CTC_PORT_SPEED_2G5;
    }
    else if (HSAI_PORT_SPEED_5G == speed)
    {
        speed_mode = CTC_PORT_SPEED_5G;
    }
    else if (HSAI_PORT_SPEED_10G == speed)
    {
        speed_mode = CTC_PORT_SPEED_10G;
    }
    else if (HSAI_PORT_SPEED_DEFAULT == speed)
    {
        //HSAI_PORT_ERROR_RETURN(ctc_phy_set_port_speed(hsai_lchip_id, gport, CTC_PORT_SPEED_MAX));
        return HSAI_E_NONE;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    HSAI_PORT_ERROR_RETURN(ctc_port_set_speed(gport, speed_mode));

    return HSAI_E_NONE;
}

int hsai_if_flow_ctl_set(uint32 gport)
{
    hsai_if_info_t *if_info = NULL;
    ctc_port_fc_prop_t fc;

    sal_memset(&fc, 0, sizeof(fc));
    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }
    if_info->config.flow_ctl_eg = TRUE;
    if_info->config.flow_ctl_in = TRUE;

    fc.dir = CTC_BOTH_DIRECTION;
    fc.gport = gport;
    fc.enable = 1;
    HSAI_PORT_ERROR_RETURN(ctc_port_set_flow_ctl_en(&fc));

    return HSAI_E_NONE;
}

int hsai_if_replace_stag_cos_set(uint32 gport)
{
    HSAI_PORT_ERROR_RETURN (ctc_port_set_property(gport, CTC_PORT_PROP_REPLACE_STAG_COS, TRUE));

    return HSAI_E_NONE;
}

int hsai_if_mtu_set(uint32 gport, uint32 mtu)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, mtu: %d", gport, mtu);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->config.mtu = mtu;

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_ERROR_RETURN(ctc_port_set_max_frame(gport, (mtu + 62)));
        HSAI_PORT_ERROR_RETURN(hsai_l3if_mtu_set(if_info->l3if, mtu));
    }
    else
    {
        HSAI_PORT_ERROR_RETURN(ctc_port_set_max_frame(gport, mtu));
    }

    return HSAI_E_NONE;
}

int hsai_if_stats_set(uint32 gport, bool stats_en)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, stats en: %d", gport, stats_en);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->config.stats = stats_en;

    return HSAI_E_NONE;
}

int hsai_if_auto_negotiation_set(uint32 gport, bool enable)
{
    hsai_if_info_t *if_info = NULL;
    //    uint32 value = CTC_PORT_AUTO_NEG_MODE_NONE;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, enable: %d", gport, enable);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_IF_TYPE_FIBER == if_info->ifp_type)
    {
        return HSAI_E_NONE;
    }

    if_info->config.auto_negotiation = enable;

#if 0
    HSAI_PORT_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_AUTO_NEG_MODE, value));
#endif

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, enable: %d", gport, enable);

    HSAI_PORT_ERROR_RETURN(ctc_port_set_auto_neg(gport, enable));

    return HSAI_E_NONE;
}

int hsai_if_admin_down_set(uint32 gport, bool enable)
{
    hsai_if_info_t *if_info = NULL;
    uint32 is_link = FALSE;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, admin down: %d", gport, enable);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->config.admin_down = enable;

    if(HSAI_IF_TYPE_PHY == if_info->ifp_type && FALSE == enable)
    {
        HSAI_PORT_ERROR_RETURN(ctc_phy_get_link_up_status(0, gport, &is_link));
        if(is_link)
        {
            HSAI_PORT_ERROR_RETURN(ctc_port_set_mac_en(gport, TRUE));
        }
        else
        {
            HSAI_PORT_ERROR_RETURN(ctc_port_set_mac_en(gport, FALSE));
        }
    }
    else
    {
        HSAI_PORT_ERROR_RETURN(ctc_port_set_mac_en(gport, (!enable)));
    }

    HSAI_PORT_ERROR_RETURN(ctc_port_set_port_en(gport, (!enable)));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_PHY_EN, (!enable)));

    return HSAI_E_NONE;
}

int hsai_if_set_link_type_access(uint32 gport, uint16 default_vlan)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, default vlan: %d", gport, default_vlan);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_ERROR_RETURN(hsai_if_l3_switch_disable(gport));
    }

    if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    if_info->config.u.bridge_config.vlan_mode = HSAI_VLAN_MODE_ACCESS;
    if_info->config.u.bridge_config.default_vlan = default_vlan;

    HSAI_PORT_ERROR_RETURN(ctc_port_set_vlan_ctl(gport, CTC_VLANCTL_DROP_ALL_TAGGED));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_default_vlan(gport, default_vlan));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_vlan_filter_en(gport, CTC_BOTH_DIRECTION, TRUE));

    return HSAI_E_NONE;
}

int hsai_if_set_link_type_trunk(uint32 gport, uint16 default_vlan)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, default vlan: %d", gport, default_vlan);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_ERROR_RETURN(hsai_if_l3_switch_disable(gport));
    }

    if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    if_info->config.u.bridge_config.vlan_mode = HSAI_VLAN_MODE_TRUNK;
    if_info->config.u.bridge_config.default_vlan = default_vlan;

    HSAI_PORT_ERROR_RETURN(ctc_port_set_vlan_ctl(gport, CTC_VLANCTL_ALLOW_ALL_PACKETS));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_default_vlan(gport, default_vlan));
    HSAI_PORT_ERROR_RETURN(ctc_port_set_vlan_filter_en(gport, CTC_BOTH_DIRECTION, TRUE));

    return HSAI_E_NONE;
}

int hsai_if_l3_switch_enable(uint32 gport)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_MODULE_LOG_WARN(" port l3 alreadly enable, return success.");
        return HSAI_E_NONE;
    }

    HSAI_PORT_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, (uint32 *)&if_info->l3if));

    HSAI_PORT_ERROR_RETURN(hsai_l3if_phy_if_create(if_info->l3if, gport));
    HSAI_PORT_ERROR_RETURN(hsai_l3if_ipv4_ucast_en(if_info->l3if));
    HSAI_PORT_ERROR_RETURN(hsai_l3if_ipv6_ucast_en(if_info->l3if));

    HSAI_PORT_ERROR_RETURN(ctc_port_set_vlan_ctl(gport, CTC_VLANCTL_ALLOW_ALL_PACKETS));

    HSAI_SET_FLAG(if_info->flags, HSAI_IF_FLAG_L3_ENABLE);
    if_info->config.link_mode = HSAI_PORT_LINK_MODE_ROUTE;

    return HSAI_E_NONE;
}

int hsai_if_l3_switch_disable(uint32 gport)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (FALSE == HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_PORT_MODULE_LOG_WARN(" port l3 alreadly disable, return success.");
        return HSAI_E_NONE;
    }

    HSAI_PORT_ERROR_RETURN(hsai_l3if_phy_if_destroy(if_info->l3if, gport));
    //    HSAI_PORT_ERROR_RETURN(hsai_srv6_port_sid_forward_disable(gport));

    HSAI_UNSET_FLAG(if_info->flags, HSAI_IF_FLAG_L3_ENABLE);
    if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;

    HSAI_PORT_ERROR_RETURN(ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, if_info->l3if));
    if_info->l3if = HSAI_INVALID_L3IF_ID;

    return HSAI_E_NONE;
}

int hsai_if_vrf_set(uint32 gport, uint16 vrf_id)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, vrf id: %d", gport, vrf_id);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (!HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        return HSAI_E_INVALID_CONFIG;
    }

    if_info->config.u.route_config.vrf = vrf_id;

    HSAI_PORT_ERROR_RETURN(hsai_l3if_vrf_set(if_info->l3if, vrf_id));

    return HSAI_E_NONE;
}

int hsai_if_route_mac_set(uint32 gport, mac_addr_t route_mac)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, route mac: %02X%02X.%02X%02X.%02X%02X", gport, route_mac[0], route_mac[1],
                               route_mac[2], route_mac[3], route_mac[4], route_mac[5]);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (!HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        return HSAI_E_INVALID_CONFIG;
    }

    sal_memcpy(if_info->config.u.route_config.route_mac, route_mac, sizeof(mac_addr_t));

    HSAI_PORT_ERROR_RETURN(hsai_l3if_route_mac_set(if_info->l3if, route_mac));

    return HSAI_E_NONE;
}

int hsai_if_description_set(uint32 gport, char *description)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PTR_CHECK(description);

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, description: %s", gport, description);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_strncpy(if_info->config.description, description, sizeof(char) * (HSAI_MAX_STR_LEN - 1));

    return HSAI_E_NONE;
}

int hsai_sub_l3if_set_attribute (uint16 l3ifid, ctc_l3if_t* p_l3_if, uint8 vrf_id)
{
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_ROUTE_EN, TRUE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_MTU_EN, TRUE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_MTU_EXCEPTION_EN, TRUE));
    if (vrf_id > 0)
    {
        HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_VRF_ID, vrf_id));
        HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_VRF_EN, TRUE));
    }
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_IPV6_UCAST, TRUE));

    if (CTC_L3IF_TYPE_PHY_IF == p_l3_if->l3if_type && !HSAI_IS_LINKAGG_PORT(p_l3_if->gport))
    {
        HSAI_PORT_ERROR_RETURN (ctc_port_set_property(p_l3_if->gport, CTC_PORT_PROP_L3PDU_ARP_ACTION, CTC_PORT_ARP_ACTION_TYPE_FW_EX));
        HSAI_PORT_ERROR_RETURN (ctc_port_set_property(p_l3_if->gport, CTC_PORT_PROP_L3PDU_DHCP_ACTION, CTC_PORT_DHCP_ACTION_TYPE_FW));
    }

    return HSAI_E_NONE;
}

int hsai_sub_l3if_clear_all_attribute (uint16 l3ifid, ctc_l3if_t* p_l3_if)
{
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_ROUTE_EN, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_ROUTE_ALL_PKT, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_MTU_EN, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_MPLS_EN, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_IPV4_UCAST, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_IPV4_MCAST, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_IPV6_UCAST, FALSE));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3ifid, CTC_L3IF_PROP_IPV6_MCAST, FALSE));

    if (CTC_L3IF_TYPE_PHY_IF == p_l3_if->l3if_type && !HSAI_IS_LINKAGG_PORT(p_l3_if->gport))
    {
        HSAI_PORT_ERROR_RETURN (ctc_port_set_property(p_l3_if->gport, CTC_PORT_PROP_L3PDU_ARP_ACTION, CTC_PORT_ARP_ACTION_TYPE_FW));
    }

    return HSAI_E_NONE;
}

int hsai_subif_add_del (uint32 gport, uint16_t vlanid, bool enable, uint8 vrf_id)
{
    hsai_if_info_t *if_info = NULL;
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *mem_if_info = NULL;
    struct ctc_listnode *node = NULL;
    ctc_l3if_t l3if = {0};
    uint16 l3if_id = 0;
    uint32 temp_l3if_id = 0;

    HSAI_PORT_MODULE_LOG_DEBUG ("gport: %d, vlan: %d, create subif: %d", gport, vlanid, enable);

    if_info = hsai_if_info_search (gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    l3if.gport = gport;
    l3if.l3if_type = CTC_L3IF_TYPE_SUB_IF;
    l3if.vlan_id = vlanid;
    if(enable)
    {
        HSAI_PORT_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_L3IF_ID_OPF, 1, &temp_l3if_id));
        l3if_id = (uint16)temp_l3if_id;
        HSAI_PORT_ERROR_RETURN(ctc_l3if_create(l3if_id, &l3if));
        HSAI_PORT_ERROR_RETURN(hsai_sub_l3if_set_attribute(l3if_id, &l3if, vrf_id));
        HSAI_PORT_ERROR_RETURN(ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_MTU_SIZE, if_info->config.mtu));
    }
    else
    {
        HSAI_PORT_ERROR_RETURN(ctc_l3if_get_l3if_id(&l3if, &l3if_id));

        HSAI_PORT_ERROR_RETURN (hsai_sub_l3if_clear_all_attribute(l3if_id, &l3if));
        HSAI_PORT_ERROR_RETURN (ctc_l3if_destory(l3if_id, &l3if));
        HSAI_PORT_ERROR_RETURN (ctc_opf_free_offset(HSAI_L3IF_ID_OPF, 1, l3if_id));
    }
    if(HSAI_IF_TYPE_AGG == if_info->ifp_type)
    {
        agg_info = hsai_agg_info_search(HSAI_TRANS_AGGPORT_TO_TID(gport));
        if (NULL == agg_info)
        {
            HSAI_PORT_MODULE_LOG_ERROR("gport %d type agg search for agg_info failed", gport);
            return HSAI_E_NOT_EXIST;
        }

        CTC_LIST_LOOP(agg_info->mem_port_list, mem_if_info, node)
        {
            if (enable)
            {
                HSAI_PORT_ERROR_RETURN(ctc_port_set_sub_if_en(mem_if_info->gport, TRUE));
                HSAI_PORT_ERROR_RETURN(ctc_port_set_dot1q_type(mem_if_info->gport, CTC_DOT1Q_TYPE_BOTH));
            }
            else
            {
                HSAI_PORT_ERROR_RETURN (ctc_port_set_sub_if_en(mem_if_info->gport, FALSE));
            }
            HSAI_PORT_ERROR_RETURN (ctc_port_set_bridge_en(mem_if_info->gport, TRUE));
        }
    }
    else
    {
        if (enable)
        {
            HSAI_PORT_ERROR_RETURN(ctc_port_set_sub_if_en(gport, TRUE));
            HSAI_PORT_ERROR_RETURN(ctc_port_set_dot1q_type(gport, CTC_DOT1Q_TYPE_BOTH));
        }
        else
        {
            HSAI_PORT_ERROR_RETURN (ctc_port_set_sub_if_en(gport, FALSE));
        }

        HSAI_PORT_ERROR_RETURN (ctc_port_set_bridge_en(gport, TRUE));
    }

    return HSAI_E_NONE;
}

int hsai_subif_mtu_set (uint32 gport, uint16_t vlanid, uint32 mtu)
{
    hsai_if_info_t *if_info = NULL;
    ctc_l3if_t l3if;
    uint16 l3if_id = 0;

    HSAI_PORT_MODULE_LOG_DEBUG ("gport: %d, vlan: %d, mtu: %d", gport, vlanid, mtu);

    if_info = hsai_if_info_search (gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }
    sal_memset(&l3if, 0, sizeof(l3if));

    l3if.gport = gport;
    l3if.l3if_type = CTC_L3IF_TYPE_SUB_IF;
    l3if.vlan_id = vlanid;

    HSAI_PORT_ERROR_RETURN(ctc_l3if_get_l3if_id(&l3if, &l3if_id));
    HSAI_PORT_ERROR_RETURN (ctc_l3if_set_property(l3if_id, CTC_L3IF_PROP_MTU_SIZE, mtu));

    return HSAI_E_NONE;
}


int hsai_subif_ip_add_del(uint32 gport, uint16_t vlan, uint8 vrf_id, ip_addr_t ip_addr, uint8 mask_len, bool enable)
{
    ip_addr_t ip_add;
    ip_addr_t ip_add_t;
    ctc_ipuc_param_t ipv4_param;
    ctc_ipuc_param_t ipv4_param_t;



    sal_memset(&ip_add, 0, sizeof(ip_addr_t));
    sal_memset(&ip_add_t, 0, sizeof(ip_addr_t));
    sal_memset(&ipv4_param, 0, sizeof(ctc_ipuc_param_t));
    sal_memset(&ipv4_param_t, 0, sizeof(ctc_ipuc_param_t));

    if(enable)
    {
        ipv4_param.ip_ver = CTC_IP_VER_4;
        ipv4_param.masklen = mask_len;
        ipv4_param.vrf_id = vrf_id;
        ip_add = sal_ntohl(ip_addr);
        HSAI_IPV4_MASK(ip_add, mask_len);
        ipv4_param.ip.ipv4 = ip_add;

        if(HSAI_IPV4_MASKLEN_32 == mask_len)
        {
            ipv4_param.nh_id = HSAI_FIB_INFO_FLAG_COPY_TO_CPU;
        }
        else
        {
            ipv4_param.nh_id = HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU;
        }
        HSAI_PORT_ERROR_RETURN (ctc_ipuc_add(&ipv4_param));
    }
    else
    {
        ipv4_param.ip_ver = CTC_IP_VER_4;
        ipv4_param.masklen = mask_len;
        ipv4_param.vrf_id = vrf_id;
        ip_add = sal_ntohl(ip_addr);
        HSAI_IPV4_MASK(ip_add, mask_len);
        ipv4_param.ip.ipv4 = ip_add;

        if(HSAI_IPV4_MASKLEN_32 == mask_len)
        {
            ipv4_param.nh_id = HSAI_FIB_INFO_FLAG_COPY_TO_CPU;
        }
        else
        {
            ipv4_param.nh_id = HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU;
        }
        HSAI_PORT_ERROR_RETURN (ctc_ipuc_remove(&ipv4_param));
    }
    return HSAI_E_NONE;
}

int hsai_subif_ipv6_add_del(uint32 gport, uint16_t vlan, uint8 mask_len, uint8 vrf_id, ipv6_addr_t ip_addr, bool enable)
{
    ctc_ipuc_param_t ipv6_param_t;


    sal_memset(&ipv6_param_t, 0, sizeof(ctc_ipuc_param_t));

    if(enable)
    {
        ipv6_param_t.ip_ver = CTC_IP_VER_6;
        ipv6_param_t.masklen = mask_len;
        ipv6_param_t.vrf_id = vrf_id;
        HSAI_IPV6_MASK(ip_addr, mask_len);
        sal_memcpy(ipv6_param_t.ip.ipv6, ip_addr, sizeof(ipv6_addr_t));
        if(HSAI_IPV6_MASKLEN_128 == mask_len)
        {
            ipv6_param_t.nh_id = HSAI_FIB_INFO_FLAG_COPY_TO_CPU;
        }
        else
        {
            ipv6_param_t.nh_id = HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU;
        }
        HSAI_PORT_ERROR_RETURN (ctc_ipuc_add(&ipv6_param_t));

    }
    else
    {
        ipv6_param_t.ip_ver = CTC_IP_VER_6;
        ipv6_param_t.masklen = mask_len;
        ipv6_param_t.vrf_id = vrf_id;
        HSAI_IPV6_MASK(ip_addr, mask_len);
        sal_memcpy(ipv6_param_t.ip.ipv6, ip_addr, sizeof(ipv6_addr_t));
        if(HSAI_IPV6_MASKLEN_128 == mask_len)
        {
            ipv6_param_t.nh_id = HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU;
        }
        else
        {
            ipv6_param_t.nh_id = HSAI_FIB_INFO_FLAG_COPY_TO_CPU;
        }
        HSAI_PORT_ERROR_RETURN (ctc_ipuc_remove(&ipv6_param_t));
    }
    return HSAI_E_NONE;
}

int hsai_subif_get(uint32 gport, uint16_t vlanid, hsai_subif_l3if_t *subif_info)
{
    hsai_if_info_t *if_info = NULL;
    uint16 l3if_id = 0;
    ctc_l3if_t l3if;

    sal_memset(&l3if, 0, sizeof(ctc_l3if_t));

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, vlan: %d in get subif info", gport, vlanid);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    l3if.l3if_type = CTC_L3IF_TYPE_SUB_IF;
    l3if.vlan_id = vlanid;
    l3if.gport = gport;

    HSAI_PORT_ERROR_RETURN (ctc_l3if_get_l3if_id(&l3if, &l3if_id));

    l3if.l3if_type = 0xFF;
    HSAI_PORT_ERROR_RETURN (ctc_l3if_get_l3if_id(&l3if, &l3if_id));
    
    subif_info->gport = l3if.gport;
    subif_info->l3if_type = l3if.l3if_type;
    subif_info->vlan_id = l3if.vlan_id;
    subif_info->l3ifid = l3if_id;
    return HSAI_E_NONE;
}

int hsai_gport_init(uint32 gport, uint32 ifindex, hsai_if_type_t type)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d, ifindex: %d", gport, ifindex);

    if_info = hsai_if_info_create(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    if_info->gport = gport;
    if_info->ifindex = ifindex;
    if_info->ifp_type = type;
    if_info->config.link_mode = HSAI_PORT_LINK_MODE_BRIDGE;
    if_info->config.auto_negotiation = TRUE;
    if_info->config.mtu = 1556;
    if_info->config.admin_down = FALSE;
    if_info->config.speed = HSAI_PORT_SPEED_DEFAULT;
    HSAI_SET_FLAG(if_info->flags, HSAI_IF_FLAG_ALREADY_CREATE);

    if (HSAI_IS_LINKAGG_PORT(gport))
    {
        return HSAI_E_NONE;
    }

    HSAI_PORT_ERROR_RETURN(hsai_if_mtu_set(gport, if_info->config.mtu));
#if 0
    HSAI_PORT_ERROR_DO_NOTHING(hsai_if_auto_negotiation_set(gport, if_info->config.auto_negotiation));
    HSAI_PORT_ERROR_DO_NOTHING(hsai_if_speed_set(gport, if_info->config.speed));

	if(type == HSAI_IF_TYPE_PHY)
	{
		HSAI_PORT_ERROR_DO_NOTHING(hsai_if_duplex_set(gport, HSAI_PORT_DUPLEX_MODE_FULL));
	}
#endif
    HSAI_PORT_ERROR_DO_NOTHING(hsai_if_admin_down_set(gport, if_info->config.admin_down));
    HSAI_PORT_ERROR_DO_NOTHING(hsai_srv6_port_sid_forward_enable(gport));
    HSAI_PORT_ERROR_DO_NOTHING(hsai_if_flow_ctl_set(gport));
    HSAI_PORT_ERROR_DO_NOTHING(hsai_if_replace_stag_cos_set(gport));

    return HSAI_E_NONE;
}

int hsai_gport_deinit(uint32 gport)
{
    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    return hsai_if_info_remove(gport);
}

int hsai_gport_deinit_by_ifindex(uint32 ifindex)
{
    hsai_if_info_t *if_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IF_TREE, if_info, node)
    {
        if (ifindex == if_info->ifindex)
        {
            return hsai_if_info_remove(if_info->gport);
        }
    }

    return HSAI_E_NOT_EXIST;
}

hsai_if_info_t *hsai_if_info_search_by_ifindex(uint32 ifindex)
{
    hsai_if_info_t *if_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IF_TREE, if_info, node)
    {
        if (ifindex == if_info->ifindex)
        {
            return if_info;
        }
    }

    return NULL;
}

int hsai_if_info_bind_svi(uint32 gport, uint32 ifindex, uint16 l3if_id)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("SVI bind gport: 0x%x, ifindex: %u, l3if: %u", gport, ifindex,
                               l3if_id);

    if (gport == HSAI_IF_INVALID_GPORT_ID || ifindex == 0)
    {
        return HSAI_E_INVALID_PARAM;
    }

    if_info = hsai_if_info_create(gport);
    if (NULL == if_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_ALREADY_CREATE))
    {
        if (if_info->ifindex == ifindex && if_info->l3if == l3if_id &&
            if_info->ifp_type == HSAI_IF_TYPE_SVI)
        {
            return HSAI_E_NONE;
        }
        return HSAI_E_EXIST;
    }

    if_info->gport = gport;
    if_info->ifindex = ifindex;
    if_info->l3if = l3if_id;
    if_info->ifp_type = HSAI_IF_TYPE_SVI;
    HSAI_SET_FLAG(if_info->flags, HSAI_IF_FLAG_ALREADY_CREATE);

    return HSAI_E_NONE;
}

int hsai_if_info_unbind_svi(uint32 gport)
{
    HSAI_PORT_MODULE_LOG_DEBUG("SVI unbind gport: 0x%x", gport);

    if (gport == HSAI_IF_INVALID_GPORT_ID)
    {
        return HSAI_E_INVALID_PARAM;
    }

    return hsai_gport_deinit(gport);
}

bool hsai_if_check_port_l3_enable(uint32 gport)
{
    hsai_if_info_t *if_info = NULL;

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    if_info = hsai_if_info_search(gport);
    if (NULL == if_info)
    {
        return FALSE;
    }

    return HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE);
}

int hsai_if_get_link_state(uint32 gport, hsai_port_link_state_t *link_state)
{
    bool p_is_up;

    HSAI_PORT_PTR_CHECK(link_state);

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    HSAI_PORT_ERROR_RETURN(ctc_port_get_mac_link_up(gport, &p_is_up));

    if (p_is_up)
    {
        *link_state = HSAI_PORT_LINK_STATE_UP;
    }
    else
    {
        *link_state = HSAI_PORT_LINK_STATE_DOWN;
    }

    return HSAI_E_NONE;
}

int hsai_if_clear_stats(uint32 gport)
{
    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    HSAI_PORT_ERROR_RETURN(ctc_stats_clear_mac_stats(gport, 0));
    HSAI_PORT_ERROR_RETURN(ctc_stats_clear_mac_stats(gport, 1));

    return HSAI_E_NONE;
}

int hsai_if_get_stats(uint32 gport, hsai_port_stats_info_t *stats_info)
{
    ctc_mac_stats_t p_stats;

    HSAI_PTR_CHECK(stats_info);

    HSAI_PORT_MODULE_LOG_DEBUG("gport: %d", gport);

    p_stats.stats_mode = CTC_STATS_MODE_PLUS;

    HSAI_PORT_ERROR_RETURN(ctc_stats_get_mac_stats(gport, CTC_STATS_MAC_STATS_RX, &p_stats));

    stats_info->rx_count = p_stats.u.stats_plus.stats.rx_stats_plus.all_pkts;
    stats_info->rx_byte = p_stats.u.stats_plus.stats.rx_stats_plus.all_octets;
    stats_info->rx_crc_count = p_stats.u.stats_plus.stats.rx_stats_plus.crc_pkts;
    stats_info->rx_error_count = p_stats.u.stats_plus.stats.rx_stats_plus.error_pkts;

    HSAI_PORT_ERROR_RETURN(ctc_stats_get_mac_stats(gport, CTC_STATS_MAC_STATS_TX, &p_stats));

    stats_info->tx_count = p_stats.u.stats_plus.stats.tx_stats_plus.all_pkts;
    stats_info->tx_byte = p_stats.u.stats_plus.stats.tx_stats_plus.all_octets;
    stats_info->tx_error_count = p_stats.u.stats_plus.stats.tx_stats_plus.error_pkts;

    return HSAI_E_NONE;
}

int hsai_if_get_flow_ctl(uint32 gport, hsai_if_info_t *h_if_info)
{
    ctc_port_fc_prop_t fc;

    sal_memset(&fc, 0, sizeof(fc));
    HSAI_PORT_MODULE_LOG_DEBUG("Get flow ctl gport: %d", gport);


    fc.dir = CTC_INGRESS;
    fc.gport = gport;
    HSAI_PORT_ERROR_RETURN(ctc_port_get_flow_ctl_en(&fc));
    h_if_info->config.flow_ctl_in = fc.enable;

    fc.dir = CTC_EGRESS;
    fc.gport = gport;
    HSAI_PORT_ERROR_RETURN(ctc_port_get_flow_ctl_en(&fc));
    h_if_info->config.flow_ctl_eg = fc.enable;

    return HSAI_E_NONE;
}

int hsai_if_alloc_file_buff(const char *file_name, void **mem_addr)
{
    sal_file_t fp = NULL;
    uint64 len = 0;

    CTC_PTR_VALID_CHECK(file_name);

    fp = sal_fopen(file_name, "r");

    if (NULL == fp)
    {
        return HSAI_E_INVALID_PARAM;
    }

    sal_fseek(fp, 0, SEEK_END);
    len = sal_ftell(fp);
    sal_fseek(fp, 0, SEEK_SET);
    if (-1 == len)
    {
        return HSAI_E_INVALID_PARAM;
    }

    *mem_addr = sal_malloc(len);
    if (NULL == *mem_addr)
    {
        sal_fclose(fp);
        return HSAI_E_NO_MEMORY;
    }
    sal_memset(*mem_addr, 0, len);
    sal_fread(*mem_addr, len, 1, fp);

    sal_fclose(fp);

    return HSAI_E_NONE;
}

int hsai_if_free_file_buff(void *mem_addr)
{
    sal_free(mem_addr);

    return HSAI_E_NONE;
}

hsai_if_type_t hsai_if_get_ifp_type(char *type_string)
{
    if (0 == sal_strcmp(type_string, "PHY"))
    {
        return HSAI_IF_TYPE_PHY;
    }

    if (0 == sal_strcmp(type_string, "FIBER") || 0 == sal_strcmp(type_string, "CG"))
    {
        return HSAI_IF_TYPE_FIBER;
    }

    return HSAI_IF_TYPE_NONE;
}

int hsai_if_init(const char *port_json_path)
{
    void *port_json_buff = NULL;
    cJSON *pJson = NULL;
    cJSON *port_array_json = NULL;

    if (NULL == port_json_path)
    {
        return HSAI_E_INVALID_PARAM;
    }

    HSAI_PORT_MODULE_LOG_DEBUG("file path %s", port_json_path);

    HSAI_PORT_ERROR_RETURN(hsai_if_alloc_file_buff(port_json_path, &port_json_buff));

    HSAI_PORT_ERROR_GOTO(ctc_json_parse((const char *)port_json_buff, &pJson), error);

    port_array_json = ctc_json_get_object(pJson, "ports");
    if (port_array_json && port_array_json->type == APP_JSON_TYPE_ARRAY)
    {
        for (int i = 0; i < port_array_json->array_len; i++)
        {
            uint32 gport = 0;
            uint32 ifindex = 0;
            hsai_if_type_t type = HSAI_IF_TYPE_NONE;

            cJSON *port_json = ctc_json_get_array_item(port_array_json, i);
            cJSON *port_gport_json = ctc_json_get_object(port_json, "logic_port");
            cJSON *port_ifindex_json = ctc_json_get_object(port_json, "ifindex");
            cJSON *port_type_json = ctc_json_get_object(port_json, "type");

            if (NULL == port_gport_json || APP_JSON_TYPE_STRING != port_gport_json->type)
            {
                goto error;
            }

            if (NULL == port_ifindex_json || APP_JSON_TYPE_NUMBER != port_ifindex_json->type)
            {
                goto error;
            }

            if (NULL == port_type_json || APP_JSON_TYPE_STRING != port_type_json->type)
            {
                goto error;
            }

            gport = sal_strtou32(port_gport_json->value.string, NULL, 16);
            ifindex = port_ifindex_json->value.number;
            type = hsai_if_get_ifp_type(port_type_json->value.string);

            HSAI_PORT_MODULE_LOG_DEBUG("port %d ifindex is %d type: %s", gport, ifindex, port_type_json->value.string);

            HSAI_PORT_ERROR_GOTO(hsai_gport_init(gport, ifindex, type), error);
        }
    }

error:
    HSAI_PORT_ERROR_RETURN(hsai_if_free_file_buff(port_json_buff));
    ctc_json_free(pJson);

    return HSAI_E_NONE;
}

int32 hsai_port_link_change_isr(uint8 gchip, void *p_data)
{
    ctc_port_link_status_t *p_link = NULL;
    hsai_if_info_t *if_info = NULL;
    uint16 gport = 0;
    bool is_link = FALSE;

    p_link = (ctc_port_link_status_t *)p_data;
    gport = p_link->gport;

    if_info = hsai_if_info_search(gport);
    if(NULL == if_info)
    {
        HSAI_PORT_MODULE_LOG_ERROR("gport 0x%04X Link Up, Port is enabled, but port not registry!", gport);
        return HSAI_E_NONE;
    }

    ctc_port_get_mac_link_up(gport, &is_link);
    if (is_link)
    {
        if(if_info->config.admin_down)
        {
            hsai_if_admin_down_set(gport, if_info->config.admin_down);
            HSAI_PORT_MODULE_LOG_DEBUG("gport 0x%04X Link Up, but port status is admindown, shutdown it!", gport);
        }
        HSAI_PORT_MODULE_LOG_DEBUG("gport 0x%04X Link Up, Port is enabled!", gport);
    }
    else
    {
        HSAI_PORT_MODULE_LOG_DEBUG("gport 0x%04X Link Down, Port is disabled, please do port enable when linkup again!",
                                   gport);
    }

    // 产生事件上报
    hsai_notify_port_state_changed(gport, is_link);

    return HSAI_E_NONE;
}

int32 hsai_phy_link_change_isr(uint8 gchip, void *p_data)
{
    ctc_port_phy_status_t *phy_link_status = p_data;
    link_status_t link_status_details;

    HSAI_PORT_PTR_CHECK(phy_link_status);

    sal_memset(&link_status_details, 0, sizeof(link_status_t));

    HSAI_PORT_MODULE_LOG_DEBUG("port %d phy status changed, bus: %d, phy_addr: %d.", phy_link_status->gport,
                               phy_link_status->bus, phy_link_status->phy_addr);
#if 0
    HSAI_PORT_ERROR_RETURN(ctc_phy_get_port_ext_attr(hsai_lchip_id, phy_link_status->gport,PHY_GET_LINK_STATUS_DETAILS,(void*)&link_status_details));

    HSAI_PORT_MODULE_LOG_DEBUG("port %d phy link status:", phy_link_status->gport);

    HSAI_PORT_MODULE_LOG_DIRECT("--------------------------");
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "speed status", link_status_details.speed_status);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "duplex status",link_status_details.duplex_status);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "auto neg status",link_status_details.auto_neg_status);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "link up",link_status_details.link_up);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "medium",link_status_details.medium);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "qsg link up",link_status_details.qsg_link_up);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "qsg speed status",link_status_details.qsg_speed_status);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "sg link_up",link_status_details.sg_link_up);
    HSAI_PORT_MODULE_LOG_DIRECT("|%-17s|%-3d|", "sg speed_status",link_status_details.sg_speed_status);
    HSAI_PORT_MODULE_LOG_DIRECT("--------------------------");
#endif
    return HSAI_E_NONE;
}

int hsai_if_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_IF_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_if_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *if_module_info = NULL;

    p_if_master = (hsai_if_master_t *)sal_malloc(sizeof(hsai_if_master_t));
    if_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_PORT_PTR_CHECK(p_if_master);
    HSAI_PORT_PTR_CHECK(if_module_info);

    sal_memset(p_if_master, 0, sizeof(hsai_if_master_t));
    sal_memset(if_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_PORT_ERROR_RETURN(ctc_avl_create(&p_if_master->if_tree, 0, hsai_if_info_avl_cmp));

    if_module_info->module = HSAI_MODULE_INTERFACE;
    if_module_info->data = p_if_master;

    hsai_master->module_info[HSAI_MODULE_INTERFACE] = if_module_info;

    HSAI_PORT_ERROR_RETURN(hsai_if_init("/etc/port-mapping.json"));

    ctc_interrupt_register_event_cb(CTC_EVENT_PORT_LINK_CHANGE, hsai_port_link_change_isr);
    ctc_interrupt_register_event_cb(CTC_EVENT_PHY_STATUS_CHANGE, hsai_phy_link_change_isr);

    HSAI_MODULE_LOG_DEBUG("hsai if master init success!");

    return HSAI_E_NONE;
}
