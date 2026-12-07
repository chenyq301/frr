#include "xnt_tl_api.h"
#include "include/hsai_agg.h"
#include "include/hsai_bfd.h"
#include "include/hsai_cpu_traffic.h"
#include "include/hsai_if.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_notify.h"
#include "include/hsai_pkt.h"
#include "include/hsai_qos.h"
#include "include/hsai_srv6.h"
#include "include/hsai_vlan.h"
#include "include/hsai_acl.h"
#include "include/hsai_mirror.h"
#include "include/hsai_twamp.h"


extern void xnt_tl_tapif_packet_rx(xnt_tl_packet_rx_t *rx);

void xnt_tl_iloop_vrfen_set(uint32 value)
{
    hsai_srv6_write_IpeLoopbackHeaderAdjustCtl_0_iloopvrfiden_1(value);
}

int xnt_tl_vlan_member_add(uint16 vlan, uint8 port_index)
{
    HSAI_VALUE_RANGE_CHECK(vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    return hsai_vlan_add_port_config_set(vlan, hsai_if_port_index_to_gport(port_index));
}

int xnt_tl_vlan_member_del(uint16 vlan, uint8 port_index)
{
    HSAI_VALUE_RANGE_CHECK(vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    return hsai_vlan_del_port_config_set(vlan, hsai_if_port_index_to_gport(port_index));
}

int xnt_tl_vlan_member_get(uint16 vlan, xnt_tl_vlan_info_t *vlan_info)
{
    hsai_vlan_info_t *h_vlan_info = NULL;
    struct ctc_listnode *node = NULL;
    hsai_if_info_t *if_info = NULL;

    HSAI_PTR_CHECK(vlan_info);
    HSAI_VALUE_RANGE_CHECK(vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    h_vlan_info = hsai_vlan_info_search(vlan);
    if (NULL == h_vlan_info)
    {
        return HSAI_E_EXIST;
    }

    vlan_info->l3_switch_en = HSAI_FLAG_ISSET(h_vlan_info->flags, HSAI_VLAN_FLAG_L3_ENABLE);
    vlan_info->vrf_id = h_vlan_info->vrf;

    vlan_info->member_port_cnt = 0;

    CTC_LIST_LOOP(h_vlan_info->mem_port, if_info, node)
    {
        vlan_info->member_port[vlan_info->member_port_cnt++] = if_info->ifindex;
    }

    return HSAI_E_NONE;
}

int xnt_tl_vlan_if_l3_enable(uint16 vlan, uint8 vrf)
{
    HSAI_VALUE_RANGE_CHECK(vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);
    HSAI_VALUE_RANGE_CHECK(vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_vlan_l3_enable(vlan));
    HSAI_ERROR_RETURN(hsai_vlan_set_vrf(vlan, vrf));
    return HSAI_E_NONE;
}

int xnt_tl_vlan_if_l3_disable(uint16 vlan)
{
    HSAI_VALUE_RANGE_CHECK(vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    HSAI_ERROR_RETURN(hsai_vlan_l3_disabe(vlan));
    return HSAI_E_NONE;
}

int xnt_tl_subif_add (uint8_t port_index, uint16_t vlan, uint8_t vrf_id)
{
    uint32 gport = hsai_if_port_index_to_gport (port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VALUE_RANGE_CHECK (vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    HSAI_ERROR_RETURN (hsai_subif_add_del(gport, vlan, TRUE, vrf_id));

    return HSAI_E_NONE;
}

int xnt_tl_subif_del (uint8_t port_index, uint16_t vlan, uint8_t vrf_id)
{
    uint32 gport = hsai_if_port_index_to_gport (port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VALUE_RANGE_CHECK (vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    HSAI_ERROR_RETURN (hsai_subif_add_del(gport, vlan, FALSE, vrf_id));

    return HSAI_E_NONE;
}

int xnt_tl_subif_mtu_set(uint8 port_index, uint16_t vlan, uint32 mtu)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VALUE_RANGE_CHECK (vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    HSAI_ERROR_RETURN(hsai_subif_mtu_set(gport, vlan, mtu));

    return HSAI_E_NONE;
}

int xnt_tl_subif_ip_add_del (int8_t port_index, ip_addr_t ip_addr, uint8 mask_len, uint16_t vlan, uint8 vrf_id, bool enable)
{
    HSAI_VALUE_RANGE_CHECK(mask_len, HSAI_MIN_IPV4_MASK_LEN, HSAI_MAX_IPV4_MASK_LEN);
    uint32 gport = hsai_if_port_index_to_gport (port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN (hsai_subif_ip_add_del(gport, vlan, vrf_id, ip_addr, mask_len, enable));

    return HSAI_E_NONE;
}

int xnt_tl_subif_ipv6_add_del (int8_t port_index, ipv6_addr_t ip_addr, uint16_t vlan, uint8 mask_len,uint8 vrf_id, bool enable)
{
    HSAI_VALUE_RANGE_CHECK(mask_len, HSAI_MIN_IPV6_MASK_LEN, HSAI_MAX_IPV6_MASK_LEN);
    uint32 gport = hsai_if_port_index_to_gport (port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN (hsai_subif_ipv6_add_del(gport, vlan, mask_len, vrf_id, ip_addr, enable));

    return HSAI_E_NONE;
}

int xnt_tl_subif_get (uint8_t port_index, uint16_t vlan, xnt_tl_subif_l3if_t *subif)
{
    uint32 gport = hsai_if_port_index_to_gport (port_index);
    hsai_subif_l3if_t subif_info;

    sal_memset(&subif_info, 0, sizeof(hsai_subif_l3if_t));

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_VALUE_RANGE_CHECK (vlan, HSAI_MIN_VLAN_ID, HSAI_MAX_VLAN_ID);

    HSAI_ERROR_RETURN (hsai_subif_get(gport, vlan, &subif_info));
    subif->gport = subif_info.gport;
    subif->l3if_type = subif_info.l3if_type;
    subif->vlan_id = subif_info.vlan_id;
    subif->l3ifid = subif_info.l3ifid;

    return HSAI_E_NONE;
}

int xnt_tl_port_config_set(uint8 port_index, xnt_tl_port_config_t *config)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);
    hsai_if_info_t *if_info= NULL;

    HSAI_PTR_CHECK(config);

    if (HSAI_IS_LINKAGG_PORT(gport))
    {
        if (XNT_TL_PORT_LINK_MODE_ROUTE == config->link_mode)
        {
            HSAI_ERROR_RETURN(
                hsai_agg_group_l3_switch_enable(HSAI_TRANS_AGGPORT_TO_TID(gport), config->u.route_config.vrf));
        }

        if (XNT_TL_PORT_LINK_MODE_BRIDGE == config->link_mode)
        {
            HSAI_ERROR_RETURN(hsai_agg_group_l3_switch_disable(HSAI_TRANS_AGGPORT_TO_TID(gport)));
            if (XNT_TL_VLAN_MODE_TRUNK == config->u.bridge_config.vlan_mode)
            {
                HSAI_ERROR_RETURN(hsai_agg_group_set_link_type_trunk(HSAI_TRANS_AGGPORT_TO_TID(gport),
                                                                     config->u.bridge_config.default_vlan));
            }

            if (XNT_TL_VLAN_MODE_ACCESS == config->u.bridge_config.vlan_mode)
            {
                HSAI_ERROR_RETURN(hsai_agg_group_set_link_type_access(HSAI_TRANS_AGGPORT_TO_TID(gport),
                                                                      config->u.bridge_config.default_vlan));
            }
        }
        HSAI_ERROR_RETURN(hsai_agg_group_mtu_set(HSAI_TRANS_AGGPORT_TO_TID(gport), config->mtu));

        return HSAI_E_NONE;
    }

    HSAI_ERROR_DO_NOTHING(hsai_if_auto_negotiation_set(gport, config->auto_negotiation));
    HSAI_ERROR_DO_NOTHING(hsai_if_speed_set(gport, config->speed));

    if_info = hsai_if_info_search(gport);
    if(if_info && (if_info->ifp_type == HSAI_IF_TYPE_PHY))
    {
		HSAI_ERROR_DO_NOTHING(hsai_if_duplex_set(gport, config->duplex_mode));
    }    

    if (XNT_TL_PORT_LINK_MODE_ROUTE == config->link_mode)
    {
        HSAI_ERROR_RETURN(hsai_if_l3_switch_enable(gport));
        HSAI_ERROR_RETURN(hsai_if_vrf_set(gport, config->u.route_config.vrf));
    }

    if (XNT_TL_PORT_LINK_MODE_BRIDGE == config->link_mode)
    {
        HSAI_ERROR_RETURN(hsai_if_l3_switch_disable(gport));
        if (XNT_TL_VLAN_MODE_TRUNK == config->u.bridge_config.vlan_mode)
        {
            HSAI_ERROR_RETURN(hsai_if_set_link_type_trunk(gport, config->u.bridge_config.default_vlan));
        }

        if (XNT_TL_VLAN_MODE_ACCESS == config->u.bridge_config.vlan_mode)
        {
            HSAI_ERROR_RETURN(hsai_if_set_link_type_access(gport, config->u.bridge_config.default_vlan));
        }
    }

    HSAI_ERROR_RETURN(hsai_if_mtu_set(gport, config->mtu));
    HSAI_ERROR_RETURN(hsai_if_admin_down_set(gport, config->admin_down));
    HSAI_ERROR_RETURN(hsai_if_stats_set(gport, config->stats_en));
    HSAI_ERROR_RETURN(hsai_if_description_set(gport, config->description));

    return HSAI_E_NONE;
}

int xnt_tl_port_config_get(uint8 port_index, xnt_tl_port_info_t *port_info)
{
    hsai_if_info_t *h_if_info = NULL;
    hsai_port_stats_info_t stats_info;
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_PTR_CHECK(port_info);

    sal_memset(&stats_info, 0, sizeof(hsai_port_stats_info_t));

    h_if_info = hsai_if_info_search(gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    port_info->prot_config.link_mode = h_if_info->config.link_mode;
    port_info->prot_config.admin_down = h_if_info->config.admin_down;
    port_info->prot_config.auto_negotiation = h_if_info->config.auto_negotiation;
    port_info->prot_config.duplex_mode = h_if_info->config.duplex_mode;
    port_info->prot_config.speed = h_if_info->config.speed;
    port_info->prot_config.mtu = h_if_info->config.mtu;
    port_info->prot_config.stats_en = h_if_info->config.stats;
    if (HSAI_PORT_LINK_MODE_BRIDGE == h_if_info->config.link_mode)
    {
        port_info->prot_config.u.bridge_config.default_vlan = h_if_info->config.u.bridge_config.default_vlan;
        port_info->prot_config.u.bridge_config.vlan_mode = h_if_info->config.u.bridge_config.vlan_mode;
    }
    else
    {
        port_info->prot_config.u.route_config.vrf = h_if_info->config.u.route_config.vrf;
        sal_memcpy(port_info->prot_config.u.route_config.route_mac, h_if_info->config.u.route_config.route_mac,
                   sizeof(mac_addr_t));
    }

    sal_strncpy(port_info->prot_config.description, h_if_info->config.description,
                sizeof(char) * (XNT_TL_MAX_STR_LEN - 1));

    HSAI_ERROR_RETURN(hsai_if_get_link_state(gport, (hsai_port_link_state_t *)&port_info->link_state));

    HSAI_ERROR_RETURN(hsai_if_get_stats(gport, &stats_info));

    port_info->stats_info.rx_byte = stats_info.rx_byte;
    port_info->stats_info.rx_count = stats_info.rx_count;
    port_info->stats_info.tx_byte = stats_info.tx_byte;
    port_info->stats_info.tx_count = stats_info.tx_count;
    port_info->stats_info.crc_count = stats_info.rx_crc_count;
    port_info->stats_info.error_count = stats_info.rx_error_count + stats_info.tx_error_count;

    HSAI_ERROR_RETURN(hsai_if_get_flow_ctl(gport, h_if_info));
    port_info->prot_config.flow_ctl_in = h_if_info->config.flow_ctl_in;
    port_info->prot_config.flow_ctl_eg = h_if_info->config.flow_ctl_eg;

    return HSAI_E_NONE;
}

int xnt_tl_port_stats_clear(uint8 port_index)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_ERROR_RETURN(hsai_if_clear_stats(gport));

    return HSAI_E_NONE;
}

int xnt_tl_port_l3_switch_enable_set(uint8 port_index, bool enable)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(enable)
    {
        HSAI_ERROR_RETURN(hsai_if_l3_switch_enable(gport));
    }
    else
    {
        HSAI_ERROR_RETURN(hsai_if_l3_switch_disable(gport));
    }

    return HSAI_E_NONE;
}

int xnt_tl_port_vlan_mode_set(uint8 port_index, uint8 vlan_mode, uint32 vlan_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(vlan_mode == XNT_TL_VLAN_MODE_ACCESS)
    {
        HSAI_ERROR_RETURN(hsai_if_set_link_type_access(gport, vlan_id));
    }
    else if(vlan_mode == XNT_TL_VLAN_MODE_TRUNK)
    {
        HSAI_ERROR_RETURN(hsai_if_set_link_type_trunk(gport, vlan_id));
    }

    return HSAI_E_NONE;
}

int xnt_tl_port_speed_set(uint8 port_index, uint8 speed_mode)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_speed_set(gport, speed_mode));

    return HSAI_E_NONE;
}

int xnt_tl_port_duplex_set(uint8 port_index, uint8 duplex)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_duplex_set(gport, duplex));

    return HSAI_E_NONE;
}


int xnt_tl_port_mtu_set(uint8 port_index, uint32 mtu)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_mtu_set(gport, mtu));

    return HSAI_E_NONE;
}

int xnt_tl_port_auto_negotiation_set(uint8 port_index, bool enable)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_auto_negotiation_set(gport, enable));

    return HSAI_E_NONE;
}

int xnt_tl_port_admin_down_set(uint8 port_index, bool enable)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_admin_down_set(gport, enable));

    return HSAI_E_NONE;
}

int xnt_tl_port_vrf_set(uint8 port_index, uint16 vrf_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_vrf_set(gport, vrf_id));

    return HSAI_E_NONE;
}

int xnt_tl_port_route_mac_set(uint8 port_index, mac_addr_t route_mac)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_if_route_mac_set(gport, route_mac));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_create(xnt_tl_linkagg_group_t *linkagg_group)
{
    HSAI_PTR_CHECK(linkagg_group);

    HSAI_ERROR_RETURN(hsai_agg_group_create(linkagg_group->tid, &(linkagg_group->port_index)));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_get(xnt_tl_linkagg_group_t *linkagg_group)
{
    hsai_agg_info_t *agg_info = NULL;

    HSAI_PTR_CHECK(linkagg_group);

    agg_info = hsai_agg_info_search(linkagg_group->tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    linkagg_group->port_index = hsai_if_gport_to_port_index(agg_info->agg_group.gport);

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_destroy(uint8 tid)
{
    HSAI_ERROR_RETURN(hsai_agg_group_destroy(tid));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_add_port(uint8 tid, uint8 port_index)
{
    HSAI_ERROR_RETURN(hsai_agg_group_member_port_add(tid, hsai_if_port_index_to_gport(port_index)));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_remove_port(uint8 tid, uint8 port_index)
{
    HSAI_ERROR_RETURN(hsai_agg_group_member_port_del(tid, hsai_if_port_index_to_gport(port_index)));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_mtu_set(uint8 tid, uint32 mtu)
{
    HSAI_ERROR_RETURN(hsai_agg_group_mtu_set(tid, mtu));

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_get_ports(uint8 tid, uint32 *port_cnt, uint8 *port_index)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *if_info = NULL;
    struct ctc_listnode *node = NULL;
    int port_count = 0;

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    CTC_LIST_LOOP(agg_info->mem_port_list, if_info, node)
    {
        if (port_count >= *port_cnt)
        {
            return HSAI_E_NONE;
        }

        port_index[port_count] = if_info->ifindex;

        port_count++;
    }

    *port_cnt = port_count;

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_if_config_get(uint8 tid, xnt_tl_port_info_t *agg_if_info)
{
    hsai_agg_info_t *agg_info = NULL;
    hsai_if_info_t *h_if_info = NULL;

    HSAI_PTR_CHECK(agg_if_info);

    agg_info = hsai_agg_info_search(tid);
    if (NULL == agg_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    h_if_info = hsai_if_info_search(agg_info->agg_group.gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    agg_if_info->prot_config.link_mode = h_if_info->config.link_mode;
    if (HSAI_PORT_LINK_MODE_BRIDGE == h_if_info->config.link_mode)
    {
        agg_if_info->prot_config.u.bridge_config.default_vlan = h_if_info->config.u.bridge_config.default_vlan;
        agg_if_info->prot_config.u.bridge_config.vlan_mode = h_if_info->config.u.bridge_config.vlan_mode;
    }
    else
    {
        agg_if_info->prot_config.u.route_config.vrf = h_if_info->config.u.route_config.vrf;
        agg_if_info->prot_config.mtu = h_if_info->config.mtu;
    }

    return HSAI_E_NONE;
}

int xnt_tl_linkagg_group_load_balance_set(uint8 tid, xnt_tl_agg_load_balance_t load_balance)
{
    return hsai_agg_group_load_balance_set(tid, load_balance);
}

int xnt_tl_linkagg_group_load_balance_get(uint8 tid, xnt_tl_agg_load_balance_t *load_balance)
{
    return hsai_agg_group_load_balance_get(tid, (hsai_agg_load_balance_t *)load_balance);
}

int xnt_tl_linkagg_group_global_load_balance_set(xnt_tl_agg_load_balance_t load_balance)
{
    return hsai_agg_group_global_load_balance_set(load_balance);
}

int xnt_tl_linkagg_group_global_load_balance_get(xnt_tl_agg_load_balance_t *load_balance)
{
    return hsai_agg_group_global_load_balance_get((hsai_agg_load_balance_t *)load_balance);
}

int xnt_tl_ipv4_arp_add(xnt_tl_ipv4_arp_entry_t *arp)
{
    HSAI_PTR_CHECK(arp);

    HSAI_VALUE_RANGE_CHECK(arp->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv4_add(arp->vrf, arp->ip_addr, arp->mac, arp->vlan,
                                             hsai_if_port_index_to_gport(arp->port_index), arp->subif));

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_arp_del(ip_addr_t ip_addr, uint8 vrf_id)
{
    HSAI_VALUE_RANGE_CHECK(vrf_id, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv4_del(vrf_id, ip_addr));

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_arp_set(xnt_tl_ipv4_arp_entry_t *arp)
{
    HSAI_PTR_CHECK(arp);

    HSAI_VALUE_RANGE_CHECK(arp->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv4_update(arp->vrf, arp->ip_addr, arp->mac, arp->vlan,
                                                hsai_if_port_index_to_gport(arp->port_index)));

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_arp_get(xnt_tl_ipv4_arp_entry_t *arp)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_PTR_CHECK(arp);
    HSAI_VALUE_RANGE_CHECK(arp->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    vrf_info = hsai_ipuc_vrf_entry_search(arp->vrf);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(vrf_info->arp_tree, arp->ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memcpy(arp->mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));
    arp->port_index = hsai_if_gport_to_port_index(arp_entry->arp_info.gport);
    arp->vlan = arp_entry->arp_info.vlan;
    arp->ecmp_nhid = arp_entry->ecmp_nhid;

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_arp_gets(xnt_tl_ipv4_arp_entry_t *arp, uint32 *count)
{
    hsai_ipuc_master_t *ipuc_master = NULL;
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    struct ctc_avl_node *vrf_node = NULL;
    struct ctc_avl_node *arp_node = NULL;
    uint32 arp_count = 0;

    HSAI_PTR_CHECK(arp);
    HSAI_PTR_CHECK(count);

    ipuc_master = (hsai_ipuc_master_t *)hsai_get_moudle_master(HSAI_MODULE_IPUC);
    if (NULL == ipuc_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(ipuc_master->vrf_tree, vrf_info, vrf_node)
    {
        CTC_AVL_TREE_LOOP(vrf_info->arp_tree, arp_entry, arp_node)
        {
            if (arp_count >= *count)
            {
                return HSAI_E_NONE;
            }

            if (HSAI_IP_VER_6 == arp_entry->arp_info.ip_ver)
            {
                continue;
            }
            arp[arp_count].ip_addr = arp_entry->arp_info.ip.ipv4_addr;
            sal_memcpy(arp[arp_count].mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));
            arp[arp_count].port_index = hsai_if_gport_to_port_index(arp_entry->arp_info.gport);
            arp[arp_count].vlan = arp_entry->arp_info.vlan;
            arp[arp_count].vrf = arp_entry->arp_info.vrf;
            arp[arp_count].ecmp_nhid = arp_entry->ecmp_nhid;
            arp_count++;
        };
    }

    *count = arp_count;

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_fib_add(xnt_tl_ipv4_fib_entry_t *fib)
{
    uint32 flags = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_VALUE_RANGE_CHECK(fib->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(fib->masklen, HSAI_MIN_IPV4_MASK_LEN, HSAI_MAX_IPV4_MASK_LEN);

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU);
    }

    if (XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv4_default_add(fib->vrf, fib->ip_da, fib->masklen, fib->u.nh_addr, flags));
    }

    if (XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv4_sr_policy_add(fib->vrf, fib->ip_da, fib->masklen, fib->u.bsid, flags));
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_fib_del(uint8 vrf, ip_addr_t ip_da, uint8 mask_len)
{
    HSAI_VALUE_RANGE_CHECK(vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(mask_len, HSAI_MIN_IPV4_MASK_LEN, HSAI_MAX_IPV4_MASK_LEN);

    HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv4_del(vrf, ip_da, mask_len));

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_fib_set(xnt_tl_ipv4_fib_entry_t *fib)
{
    uint32 flags = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_VALUE_RANGE_CHECK(fib->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(fib->masklen, HSAI_MIN_IPV4_MASK_LEN, HSAI_MAX_IPV4_MASK_LEN);

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU);
    }

    if (XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv4_default_set(fib->vrf, fib->ip_da, fib->masklen, fib->u.nh_addr, flags));
    }

    if (XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv4_sr_policy_set(fib->vrf, fib->ip_da, fib->masklen, fib->u.bsid, flags));
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_fib_get(xnt_tl_ipv4_fib_entry_t *fib)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_PTR_CHECK(fib);

    vrf_info = hsai_ipuc_vrf_entry_search(fib->vrf);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, fib->ip_da, fib->masklen);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib->flag = fib_entry->fib_info.flag;

    if (HSAI_FIB_TYPE_DEFAULT == fib_entry->fib_info.type)
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
        fib->u.nh_addr = fib_entry->fib_info.nh.ipv4_nh_addr;
    }
    else if(HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type)
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
        sal_memcpy(fib->u.bsid, fib_entry->fib_info.nh.bsid, sizeof(ipv6_addr_t));
    }
    else
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_ECMP;
        fib->nhid = fib_entry->nexthop_id;
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv4_fib_gets(xnt_tl_ipv4_fib_entry_t *fib, uint32 *count)
{
    hsai_ipuc_master_t *ipuc_master = NULL;
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    struct ctc_avl_node *vrf_node = NULL;
    struct ctc_avl_node *fib_node = NULL;
    uint32 fib_count = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_PTR_CHECK(count);

    ipuc_master = (hsai_ipuc_master_t *)hsai_get_moudle_master(HSAI_MODULE_IPUC);
    if (NULL == ipuc_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(ipuc_master->vrf_tree, vrf_info, vrf_node)
    {
        CTC_AVL_TREE_LOOP(vrf_info->fib_tree, fib_entry, fib_node)
        {
            if (fib_count >= *count)
            {
                return HSAI_E_NONE;
            }

            if (HSAI_IP_VER_6 == fib_entry->fib_info.ip_ver)
            {
                continue;
            }

            fib[fib_count].ip_da = fib_entry->fib_info.ip_da.ipv4_da;
            fib[fib_count].masklen = fib_entry->fib_info.mask_len;
            fib[fib_count].flag = fib_entry->fib_info.flag;
            fib[fib_count].vrf = fib_entry->fib_info.vrf;
            fib[fib_count].type = fib_entry->fib_info.type;

            if (HSAI_FIB_TYPE_DEFAULT == fib_entry->fib_info.type)
            {
                fib[fib_count].type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
                fib[fib_count].u.nh_addr = fib_entry->fib_info.nh.ipv4_nh_addr;
            }
            else if(HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type)
            {
                fib[fib_count].type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
                sal_memcpy(fib[fib_count].u.bsid, fib_entry->fib_info.nh.bsid, sizeof(ipv6_addr_t));
            }
            else
            {
                fib->type = XNT_TL_FIB_ENTRY_TYPE_ECMP;
                fib[fib_count].nhid = fib_entry->nexthop_id;
            }

            fib_count++;
        };
    }

    *count = fib_count;

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_ndp_add(xnt_tl_ipv6_ndp_entry_t *ndp)
{
    HSAI_PTR_CHECK(ndp);
    HSAI_VALUE_RANGE_CHECK(ndp->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv6_add(ndp->vrf, ndp->ipv6_addr, ndp->mac, ndp->vlan,
                                             hsai_if_port_index_to_gport(ndp->port_index), ndp->subif));

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_ndp_del(uint8 vrf_id, ipv6_addr_t ip_addr)
{
    HSAI_VALUE_RANGE_CHECK(vrf_id, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv6_del(vrf_id, ip_addr));

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_ndp_set(xnt_tl_ipv6_ndp_entry_t *ndp)
{

    HSAI_PTR_CHECK(ndp);
    HSAI_VALUE_RANGE_CHECK(ndp->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);

    HSAI_ERROR_RETURN(hsai_ipuc_arp_ipv6_update(ndp->vrf, ndp->ipv6_addr, ndp->mac, ndp->vlan,
                                                hsai_if_port_index_to_gport(ndp->port_index)));

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_ndp_get(xnt_tl_ipv6_ndp_entry_t *ndp)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_PTR_CHECK(ndp);

    vrf_info = hsai_ipuc_vrf_entry_search(ndp->vrf);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(vrf_info->arp_tree, ndp->ipv6_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memcpy(ndp->mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));
    ndp->port_index = hsai_if_gport_to_port_index(arp_entry->arp_info.gport);
    ndp->vlan = arp_entry->arp_info.vlan;
    ndp->ecmp_nhid = arp_entry->ecmp_nhid;

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_ndp_gets(xnt_tl_ipv6_ndp_entry_t *ndp, uint32 *count)
{
    hsai_ipuc_master_t *ipuc_master = NULL;
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    struct ctc_avl_node *vrf_node = NULL;
    struct ctc_avl_node *arp_node = NULL;
    uint32 ndp_count = 0;

    HSAI_PTR_CHECK(ndp);
    HSAI_PTR_CHECK(count);

    ipuc_master = (hsai_ipuc_master_t *)hsai_get_moudle_master(HSAI_MODULE_IPUC);
    if (NULL == ipuc_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(ipuc_master->vrf_tree, vrf_info, vrf_node)
    {
        CTC_AVL_TREE_LOOP(vrf_info->arp_tree, arp_entry, arp_node)
        {
            if (ndp_count >= *count)
            {
                return HSAI_E_NONE;
            }

            if (HSAI_IP_VER_4 == arp_entry->arp_info.ip_ver)
            {
                continue;
            }
            sal_memcpy(ndp[ndp_count].ipv6_addr, arp_entry->arp_info.ip.ipv6_addr, sizeof(ipv6_addr_t));
            sal_memcpy(ndp[ndp_count].mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));
            ndp[ndp_count].port_index = hsai_if_gport_to_port_index(arp_entry->arp_info.gport);
            ndp[ndp_count].vlan = arp_entry->arp_info.vlan;
            ndp[ndp_count].vrf = arp_entry->arp_info.vrf;
            ndp[ndp_count].ecmp_nhid = arp_entry->ecmp_nhid;
            ndp_count++;
        };
    }

    *count = ndp_count;

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_fib_add(xnt_tl_ipv6_fib_entry_t *fib)
{
    uint32 flags = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_VALUE_RANGE_CHECK(fib->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(fib->masklen, HSAI_MIN_IPV6_MASK_LEN, HSAI_MAX_IPV6_MASK_LEN);

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU);
    }

    if (XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv6_default_add(fib->vrf, fib->ipv6_da, fib->masklen, fib->u.nh_addr, flags));
    }

    if (XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv6_sr_policy_add(fib->vrf, fib->ipv6_da, fib->masklen, fib->u.bsid, flags));
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_fib_del(uint8 vrf, ipv6_addr_t ipv6_da, uint8 mask_len)
{
    HSAI_VALUE_RANGE_CHECK(vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(mask_len, HSAI_MIN_IPV6_MASK_LEN, HSAI_MAX_IPV6_MASK_LEN);

    HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv6_del(vrf, ipv6_da, mask_len));

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_fib_set(xnt_tl_ipv6_fib_entry_t *fib)
{
    uint32 flags = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_VALUE_RANGE_CHECK(fib->vrf, HSAI_MIN_VRF_ID, HSAI_MAX_VRF_ID);
    HSAI_VALUE_RANGE_CHECK(fib->masklen, HSAI_MIN_IPV6_MASK_LEN, HSAI_MAX_IPV6_MASK_LEN);

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(fib->flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU);
    }

    if (XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv6_default_set(fib->vrf, fib->ipv6_da, fib->masklen, fib->u.nh_addr, flags));
    }

    if (XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib->type)
    {
        HSAI_ERROR_RETURN(hsai_ipuc_fib_ipv6_sr_policy_set(fib->vrf, fib->ipv6_da, fib->masklen, fib->u.bsid, flags));
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_fib_get(xnt_tl_ipv6_fib_entry_t *fib)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_PTR_CHECK(fib);

    vrf_info = hsai_ipuc_vrf_entry_search(fib->vrf);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, fib->ipv6_da, fib->masklen);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib->flag = fib_entry->fib_info.flag;

    if (HSAI_FIB_TYPE_DEFAULT == fib_entry->fib_info.type)
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
        sal_memcpy(fib->u.nh_addr, fib_entry->fib_info.nh.ipv6_nh_addr, sizeof(ipv6_addr_t));
    }
    else if(HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type)
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
        sal_memcpy(fib->u.bsid, fib_entry->fib_info.nh.bsid, sizeof(ipv6_addr_t));
    }
    else
    {
        fib->type = XNT_TL_FIB_ENTRY_TYPE_ECMP;
        fib->nhid = fib_entry->nexthop_id;
    }

    return HSAI_E_NONE;
}

int xnt_tl_ipv6_fib_gets(xnt_tl_ipv6_fib_entry_t *fib, uint32 *count)
{
    hsai_ipuc_master_t *ipuc_master = NULL;
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    struct ctc_avl_node *vrf_node = NULL;
    struct ctc_avl_node *fib_node = NULL;
    uint32 fib_count = 0;

    HSAI_PTR_CHECK(fib);
    HSAI_PTR_CHECK(count);

    ipuc_master = (hsai_ipuc_master_t *)hsai_get_moudle_master(HSAI_MODULE_IPUC);
    if (NULL == ipuc_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(ipuc_master->vrf_tree, vrf_info, vrf_node)
    {
        CTC_AVL_TREE_LOOP(vrf_info->fib_tree, fib_entry, fib_node)
        {
            if (fib_count >= *count)
            {
                return HSAI_E_NONE;
            }

            if (HSAI_IP_VER_4 == fib_entry->fib_info.ip_ver)
            {
                continue;
            }

            sal_memcpy(fib[fib_count].ipv6_da, fib_entry->fib_info.ip_da.ipv6_da, sizeof(ipv6_addr_t));
            fib[fib_count].masklen = fib_entry->fib_info.mask_len;
            fib[fib_count].flag = fib_entry->fib_info.flag;
            fib[fib_count].vrf = fib_entry->fib_info.vrf;
            fib[fib_count].type = fib_entry->fib_info.type;

            if (HSAI_FIB_TYPE_DEFAULT == fib_entry->fib_info.type)
            {
                fib[fib_count].type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
                sal_memcpy(fib[fib_count].u.nh_addr, fib_entry->fib_info.nh.ipv6_nh_addr, sizeof(ipv6_addr_t));
            }
            else if(HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type)
            {
                fib[fib_count].type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
                sal_memcpy(fib[fib_count].u.bsid, fib_entry->fib_info.nh.bsid, sizeof(ipv6_addr_t));
            }
            else
            {
                fib[fib_count].type = XNT_TL_FIB_ENTRY_TYPE_ECMP;
                fib[fib_count].nhid = fib_entry->nexthop_id;
            }

            fib_count++;
        };
    }

    *count = fib_count;

    return HSAI_E_NONE;
}

int xnt_tl_ecmp_add(uint32 ecmp_nhid, uint8_t type, ipv6_addr_t *bsid_arr, uint8_t count)
{
    hsai_srv6_sr_policy_entry_t *h_sr_policy_entry[count];
    xnt_tl_srv6_sr_policy_entry_t sr_policy_entry;
    int32_t i, ret;
    uint32_t nexthop_id = 0;

    HSAI_PTR_CHECK(bsid_arr);
    sal_memset(&sr_policy_entry, 0, sizeof(xnt_tl_srv6_sr_policy_entry_t));

    hsai_ecmp_add(ecmp_nhid);

    for(i = 0; i < count; i++)
    {
        sr_policy_entry.bsid[0] = bsid_arr[i][0];
        sr_policy_entry.bsid[1] = bsid_arr[i][1];
        sr_policy_entry.bsid[2] = bsid_arr[i][2];
        sr_policy_entry.bsid[3] = bsid_arr[i][3];
        ret = xnt_tl_srv6_sr_policy_entry_get(&sr_policy_entry);
        if(ret)
        {
            ctc_cli_out("%% xnt api sr policy entry get failed! %s\n", ctc_get_error_desc(ret));
            return HSAI_E_INVALID_PTR;
        }
        if(0 == type)
        {
            HSAI_ERROR_RETURN(hsai_ip4in6_ip_tunnel_add(sr_policy_entry.bsid, &nexthop_id));
        }
        else
        {
            HSAI_ERROR_RETURN(hsai_ip6in6_ip_tunnel_add(sr_policy_entry.bsid, &nexthop_id));
        }
        h_sr_policy_entry[i] = hsai_srv6_sr_policy_entry_search(sr_policy_entry.bsid);
        if (NULL == h_sr_policy_entry[i])
        {
            return HSAI_E_NOT_EXIST;
        }
        h_sr_policy_entry[i]->sr_policy_info.ecmp_nhid = ecmp_nhid;
        
        HSAI_ERROR_RETURN(hsai_ecmp_update(ecmp_nhid, nexthop_id));
    }

    return HSAI_E_NONE;
}

int xnt_tl_ecmp_del(uint32 ecmp_nhid)
{
    xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry = NULL;
    uint32 count = 255;
    int32_t i, ret;

    HSAI_ERROR_RETURN(hsai_ecmp_del(ecmp_nhid));

    sr_policy_entry = (xnt_tl_srv6_sr_policy_entry_t*)sal_malloc(sizeof(xnt_tl_srv6_sr_policy_entry_t) * count);
    ret = xnt_tl_srv6_sr_policy_entry_gets(sr_policy_entry, &count);
    if(ret)
    {
        count = 0;
    }
    for(i = 0; i < count; i++)
    {
        if(sr_policy_entry[i].ecmp_nhid == ecmp_nhid)
        {
            HSAI_ERROR_RETURN(hsai_ip4in6_ip_tunnel_del(sr_policy_entry[i].bsid));
            HSAI_ERROR_RETURN(hsai_ip6in6_ip_tunnel_del(sr_policy_entry[i].bsid));
        }
    }
    
    if(sr_policy_entry)
    {
        sal_free(sr_policy_entry);
    }
    
    return HSAI_E_NONE;
}

int xnt_tl_ecmp_nh_addr_ipv4_add(uint32 ecmp_nhid, uint16_t vrfid, ip_addr_t *addr_arr, uint8_t count)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    int32 i;

    HSAI_PTR_CHECK(addr_arr);
    
    vrf_info = hsai_ipuc_vrf_entry_search(vrfid);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    hsai_ecmp_add(ecmp_nhid);

    for(i = 0; i < count; i++)
    {
        arp_entry = hsai_ipuc_arp_ipv4_entry_search(vrf_info->arp_tree, addr_arr[i]);
        if (NULL == arp_entry)
        {
            return HSAI_E_NOT_EXIST;
        }

        HSAI_ERROR_RETURN(hsai_ecmp_update(ecmp_nhid, arp_entry->nexthop_id));

        arp_entry->ecmp_nhid = ecmp_nhid;
    }
    return HSAI_E_NONE;
}

int xnt_tl_ecmp_nh_addr_ipv6_add(uint32 ecmp_nhid, uint16_t vrfid, ipv6_addr_t *addr_arr, uint8_t count)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    int32 i;

    HSAI_PTR_CHECK(addr_arr);
    
    vrf_info = hsai_ipuc_vrf_entry_search(vrfid);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    hsai_ecmp_add(ecmp_nhid);

    for(i = 0; i < count; i++)
    {
        arp_entry = hsai_ipuc_arp_ipv6_entry_search(vrf_info->arp_tree, addr_arr[i]);
        if (NULL == arp_entry)
        {
            return HSAI_E_NOT_EXIST;
        }

        HSAI_ERROR_RETURN(hsai_ecmp_update(ecmp_nhid, arp_entry->nexthop_id));

        arp_entry->ecmp_nhid = ecmp_nhid;
    }
    
    return HSAI_E_NONE;
}

int xnt_tl_ecmp_nh_addr_del(uint32 ecmp_nhid)
{
    HSAI_ERROR_RETURN(hsai_ecmp_del(ecmp_nhid));

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv4_fib_ecmp_add(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid)
{
    HSAI_ERROR_RETURN(hsai_ipv4_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid));
    
    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv4_fib_ecmp_del(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len)
{
    HSAI_ERROR_RETURN(hsai_ipv4_fib_ecmp_del(vrf_id, ip_da, mask_len));
    
    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv6_fib_ecmp_add(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid)
{
    HSAI_ERROR_RETURN(hsai_ipv6_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid));

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv6_fib_ecmp_del(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len)
{
    HSAI_ERROR_RETURN(hsai_ipv6_fib_ecmp_del(vrf_id, ip_da, mask_len));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_port_sid_forward_enable(uint8 port_index)
{
	uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_INVALID_PORT;
    }

    HSAI_ERROR_RETURN(hsai_srv6_port_sid_forward_enable(gport));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_port_sid_forward_disable(uint8 port_index)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_INVALID_PORT;
    }

    HSAI_ERROR_RETURN(hsai_srv6_port_sid_forward_disable(gport));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sid_entry_add(xnt_tl_srv6_sid_entry_t *sid_entry)
{
    HSAI_PTR_CHECK(sid_entry);

    if (XNT_TL_SRV6_SID_TYPE_END_DT4 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_END_DX4 != sid_entry->type &&
        XNT_TL_SRV6_SID_TYPE_END_DT6 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_END_DX6 != sid_entry->type &&
        XNT_TL_SRV6_SID_TYPE_END_DT46 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT != sid_entry->type)
    {
        return HSAI_E_NOT_SUPPORT;
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT4 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt4(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DX4 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dx4(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len, sid_entry->assign_ipv4_adjacent));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT6 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt6(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DX6 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dx6(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len, sid_entry->assign_ipv6_adjacent));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT46 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt46(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                     sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_redirect_to_port(sid_entry->sid, sid_entry->sid_mask,
                                                             hsai_if_port_index_to_gport(sid_entry->port_index),
                                                             sid_entry->edit_vlan));
    }

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sid_entry_del(ipv6_addr_t sid, ipv6_addr_t sid_mask)
{
    HSAI_ERROR_RETURN(hsai_srv6_sid_del(sid, sid_mask));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sid_entry_set(xnt_tl_srv6_sid_entry_t *sid_entry)
{
    HSAI_PTR_CHECK(sid_entry);

    HSAI_ERROR_RETURN(hsai_srv6_sid_del(sid_entry->sid, sid_entry->sid_mask));

    if (XNT_TL_SRV6_SID_TYPE_END_DT4 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_END_DX4 != sid_entry->type &&
        XNT_TL_SRV6_SID_TYPE_END_DT6 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_END_DX6 != sid_entry->type &&
        XNT_TL_SRV6_SID_TYPE_END_DT46 != sid_entry->type && XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT != sid_entry->type)
    {
        return HSAI_E_NOT_SUPPORT;
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT4 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt4(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DX4 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dx4(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len, sid_entry->assign_ipv4_adjacent));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT6 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt6(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DX6 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dx6(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                    sid_entry->strip_segment_len, sid_entry->assign_ipv6_adjacent));
    }

    if (XNT_TL_SRV6_SID_TYPE_END_DT46 == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_end_dt46(sid_entry->sid, sid_entry->sid_mask, sid_entry->vrf,
                                                     sid_entry->strip_segment_len));
    }

    if (XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT == sid_entry->type)
    {
        HSAI_ERROR_RETURN(hsai_srv6_sid_add_redirect_to_port(sid_entry->sid, sid_entry->sid_mask,
                                                             hsai_if_port_index_to_gport(sid_entry->port_index),
                                                             sid_entry->edit_vlan));
    }

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sid_entry_get(xnt_tl_srv6_sid_entry_t *sid_entry)
{
    hsai_srv6_sid_entry_t *h_sid_entry = NULL;

    HSAI_PTR_CHECK(sid_entry);

    h_sid_entry = hsai_srv6_sid_entry_search(sid_entry->sid, sid_entry->sid_mask);
    if (NULL == h_sid_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    sid_entry->type = h_sid_entry->sid_info.type;
    sid_entry->assign_ipv4_adjacent = h_sid_entry->sid_info.assign_ipv4_adjacent;
    sal_memcpy(sid_entry->assign_ipv6_adjacent, h_sid_entry->sid_info.assign_ipv6_adjacent, sizeof(ipv6_addr_t));
    sid_entry->port_index = hsai_if_gport_to_port_index(h_sid_entry->sid_info.gport);
    sid_entry->edit_vlan = h_sid_entry->sid_info.assign_edit_vlan;
    sid_entry->vrf = h_sid_entry->sid_info.vrf;
    sid_entry->strip_segment_len = h_sid_entry->sid_info.strip_segment_len;

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sid_entry_gets(xnt_tl_srv6_sid_entry_t *sid_entry, uint32 *count)
{
    hsai_srv6_master_t *srv6_master = NULL;
    hsai_srv6_sid_entry_t *h_sid_entry = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 sid_count = 0;

    HSAI_PTR_CHECK(sid_entry);
    HSAI_PTR_CHECK(count);

    srv6_master = (hsai_srv6_master_t *)hsai_get_moudle_master(HSAI_MODULE_SRV6);
    if (NULL == srv6_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(srv6_master->sid_tree, h_sid_entry, node)
    {
        if (sid_count >= *count)
        {
            return HSAI_E_NONE;
        }

        sal_memcpy(sid_entry[sid_count].sid, h_sid_entry->sid_info.sid, sizeof(ipv6_addr_t));
        sal_memcpy(sid_entry[sid_count].sid_mask, h_sid_entry->sid_info.sid_mask, sizeof(ipv6_addr_t));
        sid_entry[sid_count].type = h_sid_entry->sid_info.type;
        sid_entry[sid_count].assign_ipv4_adjacent = h_sid_entry->sid_info.assign_ipv4_adjacent;
        sal_memcpy(sid_entry[sid_count].assign_ipv6_adjacent, h_sid_entry->sid_info.assign_ipv6_adjacent,
                   sizeof(ipv6_addr_t));
        sid_entry[sid_count].port_index = hsai_if_gport_to_port_index(h_sid_entry->sid_info.gport);
        sid_entry[sid_count].edit_vlan = h_sid_entry->sid_info.assign_edit_vlan;
        sid_entry[sid_count].vrf = h_sid_entry->sid_info.vrf;
        sid_entry[sid_count].strip_segment_len = h_sid_entry->sid_info.strip_segment_len;

        sid_count++;
    }

    *count = sid_count;

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sr_policy_entry_add(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry)
{
    HSAI_PTR_CHECK(sr_policy_entry);

    HSAI_ERROR_RETURN(hsai_srv6_sr_policy_add(sr_policy_entry->bsid, sr_policy_entry->ip_da, sr_policy_entry->ip_sa,
                                              sr_policy_entry->segment_list, sr_policy_entry->segment_list_len,
                                              sr_policy_entry->dscp_select, sr_policy_entry->flow_label_mode));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sr_policy_entry_del(ipv6_addr_t bsid)
{
    HSAI_ERROR_RETURN(hsai_srv6_sr_policy_del(bsid));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sr_policy_entry_set(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry)
{
    HSAI_PTR_CHECK(sr_policy_entry);

    HSAI_ERROR_RETURN(hsai_srv6_sr_policy_del(sr_policy_entry->bsid));

    HSAI_ERROR_RETURN(hsai_srv6_sr_policy_add(sr_policy_entry->bsid, sr_policy_entry->ip_da, sr_policy_entry->ip_sa,
                                              sr_policy_entry->segment_list, sr_policy_entry->segment_list_len,
                                              sr_policy_entry->dscp_select, sr_policy_entry->flow_label_mode));

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sr_policy_entry_get(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry)
{
    hsai_srv6_sr_policy_entry_t *h_sr_policy_entry = NULL;

    HSAI_PTR_CHECK(sr_policy_entry);

    h_sr_policy_entry = hsai_srv6_sr_policy_entry_search(sr_policy_entry->bsid);
    if (NULL == h_sr_policy_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memcpy(sr_policy_entry->segment_list, h_sr_policy_entry->sr_policy_info.segment_list,
               sizeof(ipv6_addr_t) * XNT_TL_MAX_SRV6_SEGMENT_LEN);
    sr_policy_entry->segment_list_len = h_sr_policy_entry->sr_policy_info.segment_list_len;
    sal_memcpy(sr_policy_entry->ip_da, h_sr_policy_entry->sr_policy_info.ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(sr_policy_entry->ip_sa, h_sr_policy_entry->sr_policy_info.ip_sa, sizeof(ipv6_addr_t));
    sr_policy_entry->ecmp_nhid = h_sr_policy_entry->sr_policy_info.ecmp_nhid;
    sr_policy_entry->dscp_select = h_sr_policy_entry->sr_policy_info.dscp_select;
    sr_policy_entry->flow_label_mode = h_sr_policy_entry->sr_policy_info.flow_label_mode;

    return HSAI_E_NONE;
}

int xnt_tl_srv6_sr_policy_entry_gets(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry, uint32 *count)
{
    hsai_srv6_master_t *srv6_master = NULL;
    hsai_srv6_sr_policy_entry_t *h_sr_policy_entry = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 sr_policy_count = 0;

    HSAI_PTR_CHECK(sr_policy_entry);
    HSAI_PTR_CHECK(count);

    srv6_master = (hsai_srv6_master_t *)hsai_get_moudle_master(HSAI_MODULE_SRV6);
    if (NULL == srv6_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(srv6_master->sr_policy_tree, h_sr_policy_entry, node)
    {
        if (sr_policy_count >= *count)
        {
            return HSAI_E_NONE;
        }

        sal_memcpy(sr_policy_entry[sr_policy_count].bsid, h_sr_policy_entry->sr_policy_info.bsid, sizeof(ipv6_addr_t));
        sal_memcpy(sr_policy_entry[sr_policy_count].segment_list, h_sr_policy_entry->sr_policy_info.segment_list,
                   sizeof(ipv6_addr_t) * XNT_TL_MAX_SRV6_SEGMENT_LEN);
        sr_policy_entry[sr_policy_count].segment_list_len = h_sr_policy_entry->sr_policy_info.segment_list_len;
        sal_memcpy(sr_policy_entry[sr_policy_count].ip_da, h_sr_policy_entry->sr_policy_info.ip_da,
                   sizeof(ipv6_addr_t));
        sal_memcpy(sr_policy_entry[sr_policy_count].ip_sa, h_sr_policy_entry->sr_policy_info.ip_sa,
                   sizeof(ipv6_addr_t));
        sr_policy_entry[sr_policy_count].ecmp_nhid = h_sr_policy_entry->sr_policy_info.ecmp_nhid;
        sr_policy_entry[sr_policy_count].dscp_select = h_sr_policy_entry->sr_policy_info.dscp_select;
        sr_policy_entry[sr_policy_count].flow_label_mode = h_sr_policy_entry->sr_policy_info.flow_label_mode;

        sr_policy_count++;
    }

    *count = sr_policy_count;

    return HSAI_E_NONE;
}

int xnt_tl_qos_domain_set(xnt_tl_qos_domain_map_t *domain)
{
    hsai_qos_domain_map_type_t type;
    hsai_qos_color_t color;

    HSAI_PTR_CHECK(domain);

    if(XNT_TL_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR == domain->type)
    {
        type = HSAI_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR;
    }
    else if(XNT_TL_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR == domain->type)
    {
        type = HSAI_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR;
    }
    else if(XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS == domain->type)
    {
        type = HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS;
    }
    else if(XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP == domain->type)
    {
        type = HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    if(XNT_TL_QOS_COLOR_RED == domain->color)
    {
        color = HSAI_QOS_COLOR_RED;
    }
    else if(XNT_TL_QOS_COLOR_YELLOW == domain->color)
    {
        color = HSAI_QOS_COLOR_YELLOW;
    }
    else if(XNT_TL_QOS_COLOR_GREEN == domain->color)
    {
        color = HSAI_QOS_COLOR_GREEN;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    HSAI_ERROR_RETURN(hsai_qos_domain_set(domain->domain_id, type, domain->priority, color, domain->hdr_pri.cos));

    return HSAI_E_NONE;
}

int xnt_tl_qos_domain_set_default()
{
    HSAI_ERROR_RETURN(hsai_qos_domain_set_default());
    return HSAI_E_NONE;
}

int xnt_tl_qos_domain_get(xnt_tl_qos_domain_map_t *domain)
{


    return HSAI_E_NONE;
}


int xnt_tl_qos_port_priority_map_set(uint8 port_index, uint32 domain_id, xnt_tl_qos_trust_type_t type, uint8 dscp_select_map)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_INVALID_PORT;
    }

    HSAI_ERROR_RETURN(hsai_qos_port_queuen_map_add(gport, domain_id, type, dscp_select_map));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_wred_profile_add(xnt_tl_qos_wred_profile_t *wred_profile)
{
    hsai_qos_wred_profile_t profile;
    uint8_t i = 0;

    HSAI_PTR_CHECK(wred_profile);

    sal_memset(&profile, 0, sizeof(hsai_qos_wred_profile_t));
    sal_strncpy(profile.profile_name, wred_profile->profile_name, XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    for (i = 0; i < 3; i++)
    {
        profile.thresholds[i].discardpercentage = wred_profile->thresholds[i].discardpercentage;
        profile.thresholds[i].highLimitPercentage = wred_profile->thresholds[i].highLimitPercentage;
        profile.thresholds[i].lowLimitPercentage = wred_profile->thresholds[i].lowLimitPercentage;
        profile.thresholds[i].extendLimitPercentage = wred_profile->thresholds[i].extendLimitPercentage;
    }

    HSAI_ERROR_RETURN(hsai_qos_wred_profile_add(&profile));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_wred_profile_del(char *profile_name)
{
    HSAI_PTR_CHECK(profile_name);
    HSAI_ERROR_RETURN(hsai_qos_wred_profile_del(profile_name));
    return HSAI_E_NONE;
}

int32 xnt_tl_qos_wred_profile_get(xnt_tl_qos_wred_profile_t *wred_profile)
{
    hsai_qos_wred_profile_t *profile = NULL;
    uint8_t i = 0;

    HSAI_PTR_CHECK(wred_profile);

    profile = hsai_qos_wred_profile_search(wred_profile->profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    for (i = 0; i < 3; i++)
    {
        wred_profile->thresholds[i].discardpercentage = profile->thresholds[i].discardpercentage;
        wred_profile->thresholds[i].highLimitPercentage = profile->thresholds[i].highLimitPercentage;
        wred_profile->thresholds[i].lowLimitPercentage = profile->thresholds[i].lowLimitPercentage;
        wred_profile->thresholds[i].extendLimitPercentage = profile->thresholds[i].extendLimitPercentage;
    }

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_queue_profile_add(char *profile_name)
{
    HSAI_ERROR_RETURN(hsai_qos_queue_profile_add(profile_name));
    return HSAI_E_NONE;
}

int32 xnt_tl_qos_queue_profile_set(char *profile_name, uint8_t queue_id, xnt_tl_qos_queue_info_t *queue_cfg)
{
    hsai_qos_queue_info_t queue;

    HSAI_PTR_CHECK(profile_name);
    HSAI_PTR_CHECK(queue_cfg);

    sal_memset(&queue, 0, sizeof(hsai_qos_queue_info_t));

    queue.pri = queue_cfg->pri;
    queue.weight = queue_cfg->weight;
    queue.shape.enable = queue_cfg->shape.enable;
    queue.shape.cir = queue_cfg->shape.cir;
    queue.shape.cbs = queue_cfg->shape.cbs;
    queue.shape.pir = queue_cfg->shape.pir;
    queue.shape.pbs = queue_cfg->shape.pbs;
    sal_strncpy(queue.wred_profile_name, queue_cfg->wred_profile_name, XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    HSAI_ERROR_RETURN(hsai_qos_queue_profile_set(profile_name, queue_id, &queue));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_queue_profile_del(char *profile_name)
{
    HSAI_PTR_CHECK(profile_name);
    HSAI_ERROR_RETURN(hsai_qos_queue_profile_del(profile_name));
    return HSAI_E_NONE;
}

int32 xnt_tl_qos_queue_profile_get(xnt_tl_qos_flow_queue_profile_t *queue_profile)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;
    uint8_t i = 0;

    profile = hsai_qos_queue_profile_search(queue_profile->profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    for (i = 0; i < XNT_TL_MAX_QUEUE_NUM; i++)
    {
        queue_profile->queue[i].pri = profile->queue[i].pri;
        queue_profile->queue[i].weight = profile->queue[i].weight;
        queue_profile->queue[i].shape.enable = profile->queue[i].shape.enable;
        queue_profile->queue[i].shape.cir = profile->queue[i].shape.cir;
        queue_profile->queue[i].shape.cbs = profile->queue[i].shape.cbs;
        queue_profile->queue[i].shape.pir = profile->queue[i].shape.pir;
        queue_profile->queue[i].shape.pbs = profile->queue[i].shape.pbs;
        sal_strncpy(queue_profile->queue[i].wred_profile_name, profile->queue[i].wred_profile_name,
                    XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);
    }

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_port_queue_apply_profile(uint8_t port_index, char *profile_name)
{
    uint32_t gport = 0;

    gport = hsai_if_port_index_to_gport(port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_qos_port_queue_profile_apply(gport, profile_name));
    return HSAI_E_NONE;
}

int32 xnt_tl_qos_port_queue_unapply_profile(uint8_t port_index)
{
    uint32_t gport = 0;

    gport = hsai_if_port_index_to_gport(port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_qos_port_queue_profile_unapply(gport));
    return HSAI_E_NONE;
}

int32 xnt_tl_qos_port_queue_apply_info_get(xnt_tl_qos_port_queue_t *port_queue)
{
    hsai_qos_port_queue_t *port_queue_info = NULL;
    uint32_t gport = 0;

    gport = hsai_if_port_index_to_gport(port_queue->port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    port_queue_info = hsai_qos_port_queue_search(gport);
    if (NULL == port_queue_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    port_queue->port_index = hsai_if_gport_to_port_index(port_queue_info->gport);
    sal_strncpy(port_queue->queue_profile_name, port_queue_info->queue_profile_name,
                XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_port_shape_set(xnt_tl_qos_port_shape_t *port_shape)
{
    hsai_qos_port_shape_t h_port_shape;
    uint32_t gport = 0;

    HSAI_PTR_CHECK(port_shape);
    gport = hsai_if_port_index_to_gport(port_shape->port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }
    h_port_shape.gport = gport;
    h_port_shape.enable = port_shape->enable;
    h_port_shape.pir = port_shape->pir;
    h_port_shape.pbs = port_shape->pbs;

    HSAI_ERROR_RETURN(hsai_qos_port_shape_set(&h_port_shape));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_port_shape_get(xnt_tl_qos_port_shape_t *port_shape)
{
    hsai_qos_port_shape_t *h_port_shape;
    uint32_t gport = 0;

    HSAI_PTR_CHECK(port_shape);
    gport = hsai_if_port_index_to_gport(port_shape->port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    h_port_shape = hsai_qos_port_shape_search(gport);
    if (NULL == h_port_shape)
    {
        return HSAI_E_NOT_EXIST;
    }
    port_shape->enable = h_port_shape->enable;
    port_shape->pir = h_port_shape->pir;
    port_shape->pbs = h_port_shape->pbs;
    sal_free(h_port_shape);

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_flow_policer_add(xnt_tl_qos_policer_t *qos_policer)
{
    hsai_qos_policer_t h_flow_policer;

    HSAI_PTR_CHECK(qos_policer);
    h_flow_policer.policer_id = qos_policer->policer_id;
    h_flow_policer.cir = qos_policer->cir;
    h_flow_policer.pir = qos_policer->pir;
    h_flow_policer.cbs = qos_policer->cbs;
    h_flow_policer.pbs = qos_policer->pbs;

    HSAI_ERROR_RETURN(hsai_qos_flow_policer_add(&h_flow_policer));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_flow_policer_del(xnt_tl_qos_policer_t *qos_policer)
{
    hsai_qos_policer_t h_flow_policer;

    HSAI_PTR_CHECK(qos_policer);
    h_flow_policer.policer_id = qos_policer->policer_id;

    HSAI_ERROR_RETURN(hsai_qos_flow_policer_del(&h_flow_policer));

    return HSAI_E_NONE;
}

int32 xnt_tl_qos_flow_policer_get(xnt_tl_qos_policer_t *qos_policer)
{
    hsai_qos_policer_t *h_flow_policer;

    HSAI_PTR_CHECK(qos_policer);
    h_flow_policer = hsai_qos_flow_policer_search(qos_policer->policer_id);
    if (NULL == h_flow_policer)
    {
        return HSAI_E_NOT_EXIST;
    }
    qos_policer->cir = h_flow_policer->cir;
    qos_policer->pir = h_flow_policer->pir;
    qos_policer->cbs = h_flow_policer->cbs;
    qos_policer->pbs = h_flow_policer->pbs;
    sal_free(h_flow_policer);

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_add(xnt_tl_ipv6_bfd_session_t *session_info)
{
    hsai_ipv6_bfd_session_info_t h_session_info;

    HSAI_PTR_CHECK(session_info);

    sal_memset(&h_session_info, 0, sizeof(hsai_ipv6_bfd_session_info_t));

    h_session_info.nh_type = session_info->nh_type;
    h_session_info.local_flag = session_info->local_flag;
    h_session_info.local_diag = session_info->local_diag;
    h_session_info.local_state = session_info->local_state;
    h_session_info.local_detect_mult = session_info->local_detect_mult;
    h_session_info.local_discr = session_info->local_discr;
    h_session_info.desired_min_tx_interval = session_info->desired_min_tx_interval;
    h_session_info.ttl = session_info->ttl;
    h_session_info.cos = session_info->cos;
    h_session_info.bfd_src_port = session_info->bfd_src_port;
    h_session_info.remote_flag = session_info->remote_flag;
    h_session_info.remote_discr = session_info->remote_discr;
    h_session_info.required_min_rx_interval = session_info->required_min_rx_interval;
    h_session_info.remote_diag = session_info->remote_diag;
    h_session_info.remote_state = session_info->remote_state;
    h_session_info.remote_detect_mult = session_info->remote_detect_mult;
    h_session_info.strip_seg_len = session_info->strip_seg_len;

    sal_memcpy(h_session_info.ipv6_da, session_info->ipv6_da, sizeof(ipv6_addr_t));
    sal_memcpy(h_session_info.ipv6_sa, session_info->ipv6_sa, sizeof(ipv6_addr_t));

    h_session_info.vrf_id = session_info->vrf_id;

    HSAI_ERROR_RETURN(hsai_bfd_ipv6_session_entry_add(&h_session_info));

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_del(uint32 local_discr)
{
    HSAI_ERROR_RETURN(hsai_bfd_ipv6_session_entry_del(local_discr));

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info)
{
    hsai_ipv6_bfd_session_info_update_t h_session_update_info;

    sal_memset(&h_session_update_info, 0, sizeof(hsai_ipv6_bfd_session_info_update_t));

    h_session_update_info.local_discr = session_update_info->local_discr;
    h_session_update_info.update_type = session_update_info->update_type;
    h_session_update_info.update_value = session_update_info->update_value;
    h_session_update_info.is_local = session_update_info->is_local;

    h_session_update_info.tx_min_interval = session_update_info->tx_min_interval;
    h_session_update_info.tx_detect_mult = session_update_info->tx_detect_mult;
    h_session_update_info.rx_min_interval = session_update_info->rx_min_interval;
    h_session_update_info.rx_detect_mult = session_update_info->rx_detect_mult;

    HSAI_ERROR_RETURN(hsai_bfd_ipv6_session_entry_update(&h_session_update_info));

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_frr_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info)
{
    hsai_ipv6_bfd_session_info_update_t h_session_update_info;

    sal_memset(&h_session_update_info, 0, sizeof(hsai_ipv6_bfd_session_info_update_t));

    h_session_update_info.local_discr = session_update_info->local_discr;
    h_session_update_info.update_type = session_update_info->update_type;
    h_session_update_info.update_value = session_update_info->update_value;

    HSAI_ERROR_RETURN(hsai_bfd_ipv6_session_entry_update_frr(&h_session_update_info));

    return HSAI_E_NONE;
}

int32 xnt_tl_bfd_frr_session_avl_traversal_copy(void* data, void* user_data)
{
    struct ctc_avl_tree* frr_session_tree = user_data;
    hsai_bfd_frr_session_t * frr_session = data;
    hsai_bfd_frr_session_t * new_frr_session;

    if (NULL == frr_session_tree)
    {
        return HSAI_E_INVALID_PARAM;
    }

    new_frr_session = (hsai_bfd_frr_session_t *)sal_malloc(sizeof(hsai_bfd_frr_session_t));
    if (NULL == new_frr_session)
    {
        return HSAI_E_INVALID_PARAM;
    }

    sal_memset(new_frr_session, 0, sizeof(hsai_bfd_frr_session_t));

    new_frr_session->frr_session_id = frr_session->frr_session_id;

    ctc_avl_insert(frr_session_tree, new_frr_session);

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_get(xnt_tl_ipv6_bfd_session_t *session_info)
{
    hsai_bfd_session_t *h_session_info = NULL;

    HSAI_PTR_CHECK(session_info);

    h_session_info = hsai_bfd_session_search(session_info->local_discr);
    if (NULL == h_session_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    session_info->local_discr = h_session_info->ipv6_session_info.local_discr;
    session_info->local_flag = h_session_info->ipv6_session_info.local_flag;
    session_info->local_diag = h_session_info->ipv6_session_info.local_diag;
    session_info->local_state = h_session_info->ipv6_session_info.local_state;
    session_info->local_detect_mult = h_session_info->ipv6_session_info.local_detect_mult;
    session_info->desired_min_tx_interval = h_session_info->ipv6_session_info.desired_min_tx_interval;
    session_info->ttl = h_session_info->ipv6_session_info.ttl;
    session_info->cos = h_session_info->ipv6_session_info.cos;
    session_info->bfd_src_port = h_session_info->ipv6_session_info.bfd_src_port;
    session_info->remote_flag = h_session_info->ipv6_session_info.remote_flag;
    session_info->remote_discr = h_session_info->ipv6_session_info.remote_discr;
    session_info->required_min_rx_interval = h_session_info->ipv6_session_info.required_min_rx_interval;
    session_info->remote_diag = h_session_info->ipv6_session_info.remote_diag;
    session_info->remote_state = h_session_info->ipv6_session_info.remote_state;
    session_info->remote_detect_mult = h_session_info->ipv6_session_info.remote_detect_mult;
    session_info->nh_type = h_session_info->ipv6_session_info.nh_type;
    sal_memcpy(session_info->ipv6_da, h_session_info->ipv6_session_info.ipv6_da, sizeof(ipv6_addr_t));
    sal_memcpy(session_info->ipv6_sa, h_session_info->ipv6_session_info.ipv6_sa, sizeof(ipv6_addr_t));
    session_info->vrf_id = h_session_info->ipv6_session_info.vrf_id;

    if (h_session_info->frr_session_tree)
    {
        ctc_avl_create(&session_info->frr_session_tree, 0, hsai_bfd_frr_session_avl_cmp);
        ctc_avl_traverse(h_session_info->frr_session_tree, xnt_tl_bfd_frr_session_avl_traversal_copy, session_info->frr_session_tree);
    }
    else
        session_info->frr_session_tree = NULL;

    return HSAI_E_NONE;
}

int xnt_tl_bfd_ipv6_session_gets(xnt_tl_ipv6_bfd_session_t *session_info, uint32_t *count)
{
    hsai_bfd_master_t *bfd_master = NULL;
    hsai_bfd_session_t *h_session_info = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 session_count = 0;

    HSAI_PTR_CHECK(session_info);
    HSAI_PTR_CHECK(count);

    bfd_master = (hsai_bfd_master_t *)hsai_get_moudle_master(HSAI_MODULE_BFD);

    CTC_AVL_TREE_LOOP(bfd_master->bfd_session_tree, h_session_info, node)
    {
        if (session_count >= *count)
        {
            return HSAI_E_NONE;
        }

        session_info[session_count].local_discr = h_session_info->ipv6_session_info.local_discr;
        session_info[session_count].local_flag = h_session_info->ipv6_session_info.local_flag;
        session_info[session_count].local_diag = h_session_info->ipv6_session_info.local_diag;
        session_info[session_count].local_state = h_session_info->ipv6_session_info.local_state;
        session_info[session_count].local_detect_mult = h_session_info->ipv6_session_info.local_detect_mult;
        session_info[session_count].desired_min_tx_interval = h_session_info->ipv6_session_info.desired_min_tx_interval;
        session_info[session_count].ttl = h_session_info->ipv6_session_info.ttl;
        session_info[session_count].cos = h_session_info->ipv6_session_info.cos;
        session_info[session_count].bfd_src_port = h_session_info->ipv6_session_info.bfd_src_port;
        session_info[session_count].remote_flag = h_session_info->ipv6_session_info.remote_flag;
        session_info[session_count].remote_discr = h_session_info->ipv6_session_info.remote_discr;
        session_info[session_count].required_min_rx_interval =
            h_session_info->ipv6_session_info.required_min_rx_interval;
        session_info[session_count].remote_diag = h_session_info->ipv6_session_info.remote_diag;
        session_info[session_count].remote_state = h_session_info->ipv6_session_info.remote_state;
        session_info[session_count].remote_detect_mult = h_session_info->ipv6_session_info.remote_detect_mult;
        session_info[session_count].nh_type = h_session_info->ipv6_session_info.nh_type;
        sal_memcpy(session_info[session_count].ipv6_da, h_session_info->ipv6_session_info.ipv6_da, sizeof(ipv6_addr_t));
        sal_memcpy(session_info[session_count].ipv6_sa, h_session_info->ipv6_session_info.ipv6_sa, sizeof(ipv6_addr_t));
        session_info[session_count].vrf_id = h_session_info->ipv6_session_info.vrf_id;

        if (h_session_info->frr_session_tree)
        {
            ctc_avl_create(&session_info[session_count].frr_session_tree, 0, hsai_bfd_frr_session_avl_cmp);
            ctc_avl_traverse(h_session_info->frr_session_tree, xnt_tl_bfd_frr_session_avl_traversal_copy,
                    session_info[session_count].frr_session_tree);
        }
        else
            session_info->frr_session_tree = NULL;

        session_count++;
    }

    *count = session_count;

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_add(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config)
{
    HSAI_PTR_CHECK(config);

    HSAI_ERROR_RETURN(hsai_cpu_traffic_l2hdr_proto_cpu_reason_add(
        config->l2hdr_proto, HSAI_CPU_TRAFFIC_MAP_XNT_REASON_TO_CTC(config->cpu_reason)));

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_del(uint32 l2hdr_proto)
{

    HSAI_ERROR_RETURN(hsai_cpu_traffic_l2hdr_proto_cpu_reason_del(l2hdr_proto));

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_get(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    hsai_cpu_traffic_master_t *cpu_traffic_master = NULL;
    struct ctc_avl_node *node = NULL;

    HSAI_PTR_CHECK(config);

    cpu_traffic_master = (hsai_cpu_traffic_master_t *)hsai_get_moudle_master(HSAI_MODULE_CPU_TRAFFIC);
    if (NULL == cpu_traffic_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(cpu_traffic_master->l2hdr_proto_tree, l2hdr_proto_entry, node)
    {
        if(l2hdr_proto_entry->l2hdr_proto == config->l2hdr_proto)
        {
            config->cpu_reason = HSAI_CPU_TRAFFIC_MAP_CTC_REASON_TO_XNT(l2hdr_proto_entry->action_index);
            return HSAI_E_NONE;
        }
    }

    return HSAI_E_NOT_EXIST;
}

int xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_gets(xnt_tl_cpu_traffic_l2hdr_proto_config_t *config, uint32 *count)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    hsai_cpu_traffic_master_t *cpu_traffic_master = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 l2hdr_proto_cnt = 0;

    HSAI_PTR_CHECK(config);
    HSAI_PTR_CHECK(count);

    cpu_traffic_master = (hsai_cpu_traffic_master_t *)hsai_get_moudle_master(HSAI_MODULE_CPU_TRAFFIC);
    if (NULL == cpu_traffic_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(cpu_traffic_master->l2hdr_proto_tree, l2hdr_proto_entry, node)
    {
        if(l2hdr_proto_cnt >= *count)
        {
            return HSAI_E_NONE;
        }

        config[l2hdr_proto_cnt].l2hdr_proto = l2hdr_proto_entry->l2hdr_proto;
        config[l2hdr_proto_cnt].cpu_reason = HSAI_CPU_TRAFFIC_MAP_CTC_REASON_TO_XNT(l2hdr_proto_entry->action_index);
        l2hdr_proto_cnt++;
    }

    *count = l2hdr_proto_cnt;

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_port_action_add(xnt_tl_cpu_traffic_port_config_t *config)
{
    hsai_cpu_traffic_port_l2pdu_action_t action;

    HSAI_PTR_CHECK(config);

    if (XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU == config->action)
    {
        action = HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU;
    }
    else if (XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU == config->action)
    {
        action = HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU;
    }
    else if (XNT_TL_L2PDU_ACTION_TYPE_FWD == config->action)
    {
        action = HSAI_L2PDU_ACTION_TYPE_FWD;
    }
    else
    {
        action = HSAI_L2PDU_ACTION_TYPE_DISCARD;
    }

    HSAI_ERROR_RETURN(hsai_cpu_traffic_port_action_add(config->port_index, config->l2hdr_proto, action));

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_port_action_del(uint8 port_index, uint32 l2hdr_proto)
{
    HSAI_ERROR_RETURN(hsai_cpu_traffic_port_action_del(port_index, l2hdr_proto));

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_port_action_get(xnt_tl_cpu_traffic_port_config_t *config)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;

    HSAI_PTR_CHECK(config);

    l2hdr_proto_entry = hsai_cpu_traffic_l2hdr_proto_search(config->port_index, config->l2hdr_proto);
    if(NULL == l2hdr_proto_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU == l2hdr_proto_entry->action)
    {
        config->action = XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU;
    }
    else if(HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU == l2hdr_proto_entry->action)
    {
        config->action = XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU;
    }
    else if(HSAI_L2PDU_ACTION_TYPE_FWD == l2hdr_proto_entry->action)
    {
        config->action = XNT_TL_L2PDU_ACTION_TYPE_FWD;
    }
    else
    {
        config->action = XNT_TL_L2PDU_ACTION_TYPE_DISCARD;
    }

    return HSAI_E_NONE;
}

int xnt_tl_cpu_traffic_l2hdr_proto_port_action_gets(xnt_tl_cpu_traffic_port_config_t *config, uint32 *count)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    hsai_cpu_traffic_master_t *cpu_traffic_master = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 port_action_cnt = 0;

    HSAI_PTR_CHECK(config);
    HSAI_PTR_CHECK(count);

    cpu_traffic_master = (hsai_cpu_traffic_master_t *)hsai_get_moudle_master(HSAI_MODULE_CPU_TRAFFIC);
    if (NULL == cpu_traffic_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(cpu_traffic_master->l2hdr_proto_tree, l2hdr_proto_entry, node)
    {
        if(port_action_cnt >= *count)
        {
            return HSAI_E_NONE;
        }

        config[port_action_cnt].port_index = l2hdr_proto_entry->port_index;
        config[port_action_cnt].l2hdr_proto = l2hdr_proto_entry->l2hdr_proto;

        if(HSAI_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU == l2hdr_proto_entry->action)
        {
            config[port_action_cnt].action = XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU;
        }
        else if(HSAI_L2PDU_ACTION_TYPE_COPY_TO_CPU == l2hdr_proto_entry->action)
        {
            config[port_action_cnt].action = XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU;
        }
        else if(HSAI_L2PDU_ACTION_TYPE_FWD == l2hdr_proto_entry->action)
        {
            config[port_action_cnt].action = XNT_TL_L2PDU_ACTION_TYPE_FWD;
        }
        else
        {
            config[port_action_cnt].action = XNT_TL_L2PDU_ACTION_TYPE_DISCARD;
        }

        port_action_cnt++;

    }

    *count = port_action_cnt;

    return HSAI_E_NONE;
}


int xnt_tl_acl_entry_add(uint32_t group_id, xnt_tl_acl_entry_t *u_entry)
{
    hsai_acl_entry_t entry;
    uint32 gport;
    HSAI_PTR_CHECK(u_entry);

    sal_memset(&entry, 0, sizeof(hsai_acl_entry_t));

    if(HSAI_FLAG_ISSET(u_entry->action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT))
    {
        gport = hsai_if_port_index_to_gport(u_entry->action.port);
        if (HSAI_IF_INVALID_GPORT_ID == gport)
        {
            return HSAI_E_NOT_EXIST;
        }
    }

    entry.entry_id = u_entry->entry_id;
    entry.priority = u_entry->priority;

    if(XNT_TL_ACL_KEY_IPV4 == u_entry->key.type)
    {
        entry.key.type = HSAI_ACL_KEY_IPV4;
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_DA);
            sal_memcpy(entry.key.u.ipv4_key.mac_da, u_entry->key.u.ipv4_key.mac_da, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv4_key.mac_da_mask, u_entry->key.u.ipv4_key.mac_da_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_SA);
            sal_memcpy(entry.key.u.ipv4_key.mac_sa, u_entry->key.u.ipv4_key.mac_sa, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv4_key.mac_sa_mask, u_entry->key.u.ipv4_key.mac_sa_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_IP_SA);
            entry.key.u.ipv4_key.ip_sa = u_entry->key.u.ipv4_key.ip_sa;
            entry.key.u.ipv4_key.ip_sa_mask = u_entry->key.u.ipv4_key.ip_sa_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_IP_DA);
            entry.key.u.ipv4_key.ip_da = u_entry->key.u.ipv4_key.ip_da;
            entry.key.u.ipv4_key.ip_da_mask = u_entry->key.u.ipv4_key.ip_da_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_PROTOCOL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_L4_PROTOCOL);
            entry.key.u.ipv4_key.l4_protocol = u_entry->key.u.ipv4_key.l4_protocol;
            entry.key.u.ipv4_key.l4_protocol_mask = u_entry->key.u.ipv4_key.l4_protocol_mask;

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE))
            {
                HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE);
                entry.key.u.ipv4_key.icmp_type = u_entry->key.u.ipv4_key.icmp_type;
                entry.key.u.ipv4_key.icmp_type_mask = u_entry->key.u.ipv4_key.icmp_type_mask;
            }

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE))
            {
                HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE);
                entry.key.u.ipv4_key.icmp_code = u_entry->key.u.ipv4_key.icmp_code;
                entry.key.u.ipv4_key.icmp_code_mask = u_entry->key.u.ipv4_key.icmp_code_mask;
            }

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_SRC_PORT))
            {
                HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_L4_SRC_PORT);
                entry.key.u.ipv4_key.l4_src_port_0 = u_entry->key.u.ipv4_key.l4_src_port_0;
                entry.key.u.ipv4_key.l4_src_port_1 = u_entry->key.u.ipv4_key.l4_src_port_1;
                entry.key.u.ipv4_key.l4_src_port_use_mask = u_entry->key.u.ipv4_key.l4_src_port_use_mask;
            }
            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_DST_PORT))
            {
                HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_L4_DST_PORT);
                entry.key.u.ipv4_key.l4_dst_port_0 = u_entry->key.u.ipv4_key.l4_dst_port_0;
                entry.key.u.ipv4_key.l4_dst_port_1 = u_entry->key.u.ipv4_key.l4_dst_port_1;
                entry.key.u.ipv4_key.l4_dst_port_use_mask = u_entry->key.u.ipv4_key.l4_dst_port_use_mask;
            }
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, HSAI_ACL_IPV4_KEY_FLAG_DSCP);
            entry.key.u.ipv4_key.dscp = u_entry->key.u.ipv4_key.dscp;
            entry.key.u.ipv4_key.dscp_mask = u_entry->key.u.ipv4_key.dscp_mask;
        }
    }
    else if(XNT_TL_ACL_KEY_IPV6 == u_entry->key.type)
    {
        entry.key.type = HSAI_ACL_KEY_IPV6;
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_DA);
            sal_memcpy(entry.key.u.ipv6_key.mac_da, u_entry->key.u.ipv6_key.mac_da, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv6_key.mac_da_mask, u_entry->key.u.ipv6_key.mac_da_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_SA);
            sal_memcpy(entry.key.u.ipv6_key.mac_sa, u_entry->key.u.ipv6_key.mac_sa, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv6_key.mac_sa_mask, u_entry->key.u.ipv6_key.mac_sa_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_IP_SA);
            sal_memcpy(entry.key.u.ipv6_key.ip_sa, u_entry->key.u.ipv6_key.ip_sa, sizeof(ipv6_addr_t));
            sal_memcpy(entry.key.u.ipv6_key.ip_sa_mask, u_entry->key.u.ipv6_key.ip_sa_mask, sizeof(ipv6_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_IP_DA);
            sal_memcpy(entry.key.u.ipv6_key.ip_da, u_entry->key.u.ipv6_key.ip_da, sizeof(ipv6_addr_t));
            sal_memcpy(entry.key.u.ipv6_key.ip_da_mask, u_entry->key.u.ipv6_key.ip_da_mask, sizeof(ipv6_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_FLOW_LABEL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_FLOW_LABEL);
            entry.key.u.ipv6_key.flow_label = u_entry->key.u.ipv6_key.flow_label;
            entry.key.u.ipv6_key.flow_label_mask = u_entry->key.u.ipv6_key.flow_label_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_PROTOCOL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_L4_PROTOCOL);
            entry.key.u.ipv6_key.l4_protocol = u_entry->key.u.ipv6_key.l4_protocol;
            entry.key.u.ipv6_key.l4_protocol_mask = u_entry->key.u.ipv6_key.l4_protocol_mask;

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE))
            {
                HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE);
                entry.key.u.ipv6_key.icmp_type = u_entry->key.u.ipv6_key.icmp_type;
                entry.key.u.ipv6_key.icmp_type_mask = u_entry->key.u.ipv6_key.icmp_type_mask;
            }

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE))
            {
                HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE);
                entry.key.u.ipv6_key.icmp_code = u_entry->key.u.ipv6_key.icmp_code;
                entry.key.u.ipv6_key.icmp_code_mask = u_entry->key.u.ipv6_key.icmp_code_mask;
            }

            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_SRC_PORT))
            {
                HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_L4_SRC_PORT);
                entry.key.u.ipv6_key.l4_src_port_0 = u_entry->key.u.ipv6_key.l4_src_port_0;
                entry.key.u.ipv6_key.l4_src_port_1 = u_entry->key.u.ipv6_key.l4_src_port_1;
                entry.key.u.ipv6_key.l4_src_port_use_mask = u_entry->key.u.ipv6_key.l4_src_port_use_mask;
            }
            if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_DST_PORT))
            {
                HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_L4_DST_PORT);
                entry.key.u.ipv6_key.l4_dst_port_0 = u_entry->key.u.ipv6_key.l4_dst_port_0;
                entry.key.u.ipv6_key.l4_dst_port_1 = u_entry->key.u.ipv6_key.l4_dst_port_1;
                entry.key.u.ipv6_key.l4_dst_port_use_mask = u_entry->key.u.ipv6_key.l4_dst_port_use_mask;
            }
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, HSAI_ACL_IPV6_KEY_FLAG_DSCP);
            entry.key.u.ipv6_key.dscp = u_entry->key.u.ipv6_key.dscp;
            entry.key.u.ipv6_key.dscp_mask = u_entry->key.u.ipv6_key.dscp_mask;
        }
    }
    else if(XNT_TL_ACL_KEY_IPV4_PBR == u_entry->key.type)
    {
        entry.key.type = HSAI_ACL_KEY_IPV4_PBR;
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_IP_SA);
            entry.key.u.ipv4_pbr_key.ip_sa = u_entry->key.u.ipv4_pbr_key.ip_sa;
            entry.key.u.ipv4_pbr_key.ip_sa_mask = u_entry->key.u.ipv4_pbr_key.ip_sa_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_IP_DA);
            entry.key.u.ipv4_pbr_key.ip_da = u_entry->key.u.ipv4_pbr_key.ip_da;
            entry.key.u.ipv4_pbr_key.ip_da_mask = u_entry->key.u.ipv4_pbr_key.ip_da_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_L4_PROTOCOL);
            entry.key.u.ipv4_pbr_key.l4_protocol = u_entry->key.u.ipv4_pbr_key.l4_protocol;
            entry.key.u.ipv4_pbr_key.l4_protocol_mask = u_entry->key.u.ipv4_pbr_key.l4_protocol_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE);
            entry.key.u.ipv4_pbr_key.icmp_type = u_entry->key.u.ipv4_pbr_key.icmp_type;
            entry.key.u.ipv4_pbr_key.icmp_type_mask = u_entry->key.u.ipv4_pbr_key.icmp_type_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE);
            entry.key.u.ipv4_pbr_key.icmp_code = u_entry->key.u.ipv4_pbr_key.icmp_code;
            entry.key.u.ipv4_pbr_key.icmp_code_mask = u_entry->key.u.ipv4_pbr_key.icmp_code_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_L4_SRC_PORT);
            entry.key.u.ipv4_pbr_key.l4_src_port_0 = u_entry->key.u.ipv4_pbr_key.l4_src_port_0;
            entry.key.u.ipv4_pbr_key.l4_src_port_1 = u_entry->key.u.ipv4_pbr_key.l4_src_port_1;
            entry.key.u.ipv4_pbr_key.l4_src_port_use_mask = u_entry->key.u.ipv4_pbr_key.l4_src_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_L4_DST_PORT);
            entry.key.u.ipv4_pbr_key.l4_dst_port_0 = u_entry->key.u.ipv4_pbr_key.l4_dst_port_0;
            entry.key.u.ipv4_pbr_key.l4_dst_port_1 = u_entry->key.u.ipv4_pbr_key.l4_dst_port_1;
            entry.key.u.ipv4_pbr_key.l4_dst_port_use_mask = u_entry->key.u.ipv4_pbr_key.l4_dst_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, HSAI_PBR_IPV4_KEY_FLAG_DSCP);
            entry.key.u.ipv4_pbr_key.dscp = u_entry->key.u.ipv4_pbr_key.dscp;
			entry.key.u.ipv4_pbr_key.dscp_mask = u_entry->key.u.ipv4_pbr_key.dscp_mask;
        }
    }
    else if(XNT_TL_ACL_KEY_IPV6_PBR == u_entry->key.type)
    {
        entry.key.type = HSAI_ACL_KEY_IPV6_PBR;
        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_SA);
            sal_memcpy(entry.key.u.ipv6_pbr_key.mac_sa, u_entry->key.u.ipv6_pbr_key.mac_sa, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv6_pbr_key.mac_sa_mask, u_entry->key.u.ipv6_pbr_key.mac_sa_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_DA);
            sal_memcpy(entry.key.u.ipv6_pbr_key.mac_da, u_entry->key.u.ipv6_pbr_key.mac_da, sizeof(mac_addr_t));
            sal_memcpy(entry.key.u.ipv6_pbr_key.mac_da_mask, u_entry->key.u.ipv6_pbr_key.mac_da_mask, sizeof(mac_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_SA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_IP_SA);
            sal_memcpy(entry.key.u.ipv6_pbr_key.ip_sa, u_entry->key.u.ipv6_pbr_key.ip_sa, sizeof(ipv6_addr_t));
            sal_memcpy(entry.key.u.ipv6_pbr_key.ip_sa_mask, u_entry->key.u.ipv6_pbr_key.ip_sa_mask, sizeof(ipv6_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_DA))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_IP_DA);
            sal_memcpy(entry.key.u.ipv6_pbr_key.ip_da, u_entry->key.u.ipv6_pbr_key.ip_da, sizeof(ipv6_addr_t));
            sal_memcpy(entry.key.u.ipv6_pbr_key.ip_da_mask, u_entry->key.u.ipv6_pbr_key.ip_da_mask, sizeof(ipv6_addr_t));
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_FLOW_LABEL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_FLOW_LABEL);
            entry.key.u.ipv6_pbr_key.flow_label = u_entry->key.u.ipv6_pbr_key.flow_label;
            entry.key.u.ipv6_pbr_key.flow_label_mask = u_entry->key.u.ipv6_pbr_key.flow_label_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_L4_PROTOCOL);
            entry.key.u.ipv6_pbr_key.l4_protocol = u_entry->key.u.ipv6_pbr_key.l4_protocol;
            entry.key.u.ipv6_pbr_key.l4_protocol_mask = u_entry->key.u.ipv6_pbr_key.l4_protocol_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE);
            entry.key.u.ipv6_pbr_key.icmp_type = u_entry->key.u.ipv6_pbr_key.icmp_type;
            entry.key.u.ipv6_pbr_key.icmp_type_mask = u_entry->key.u.ipv6_pbr_key.icmp_type_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE);
            entry.key.u.ipv6_pbr_key.icmp_code = u_entry->key.u.ipv6_pbr_key.icmp_code;
            entry.key.u.ipv6_pbr_key.icmp_code_mask = u_entry->key.u.ipv6_pbr_key.icmp_code_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_L4_SRC_PORT);
            entry.key.u.ipv6_pbr_key.l4_src_port_0 = u_entry->key.u.ipv6_pbr_key.l4_src_port_0;
            entry.key.u.ipv6_pbr_key.l4_src_port_1 = u_entry->key.u.ipv6_pbr_key.l4_src_port_1;
            entry.key.u.ipv6_pbr_key.l4_src_port_use_mask = u_entry->key.u.ipv6_pbr_key.l4_src_port_use_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_L4_DST_PORT);
            entry.key.u.ipv6_pbr_key.l4_dst_port_0 = u_entry->key.u.ipv6_pbr_key.l4_dst_port_0;
            entry.key.u.ipv6_pbr_key.l4_dst_port_1 = u_entry->key.u.ipv6_pbr_key.l4_dst_port_1;
            entry.key.u.ipv6_pbr_key.l4_dst_port_use_mask = u_entry->key.u.ipv6_pbr_key.l4_dst_port_use_mask;
        }

        if(HSAI_FLAG_ISSET(u_entry->key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, HSAI_PBR_IPV6_KEY_FLAG_DSCP);
            entry.key.u.ipv6_pbr_key.dscp = u_entry->key.u.ipv6_pbr_key.dscp;
			entry.key.u.ipv6_pbr_key.dscp_mask = u_entry->key.u.ipv6_pbr_key.dscp_mask;
        }
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    if(HSAI_FLAG_ISSET(u_entry->action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD))
    {
        HSAI_SET_FLAG(entry.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD);
    }

    if(HSAI_FLAG_ISSET(u_entry->action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT))
    {
        HSAI_SET_FLAG(entry.action.flag, HSAI_ACL_ACTION_FLAG_REDIRECT);
        entry.action.fwdGport = gport;
    }

    if(HSAI_FLAG_ISSET(u_entry->action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH))
    {
        HSAI_SET_FLAG(entry.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH);
        entry.action.vrf_id = u_entry->action.vrf_id;
        entry.action.ipv4_nexthop = u_entry->action.ipv4_nexthop;
    }
    if(HSAI_FLAG_ISSET(u_entry->action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
    {
        HSAI_SET_FLAG(entry.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH);
        entry.action.vrf_id = u_entry->action.vrf_id;
        sal_memcpy(entry.action.ipv6_nexthop, u_entry->action.ipv6_nexthop, sizeof(ipv6_addr_t));
    }

    HSAI_ERROR_RETURN(hsai_acl_entry_add(group_id, &entry));

    return HSAI_E_NONE;
}

int xnt_tl_acl_entry_del(uint32 entry_id)
{

    HSAI_ERROR_RETURN(hsai_acl_entry_del(entry_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_action_field_color_priority_add(uint32 entry_id, uint16_t color, uint16_t prioriry)
{
    HSAI_ERROR_RETURN(hsai_acl_entry_action_field_color_priority_add(entry_id, color, prioriry));

    return HSAI_E_NONE;
}

int xnt_tl_acl_action_field_color_priority_del(uint32 entry_id)
{
    HSAI_ERROR_RETURN(hsai_acl_entry_action_field_color_priority_del(entry_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_action_field_flow_policer_add(uint32 entry_id, uint16_t policer_id)
{
    HSAI_ERROR_RETURN(hsai_acl_entry_action_field_flow_policer_add(entry_id, policer_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_action_field_flow_policer_del(uint32 entry_id)
{
    HSAI_ERROR_RETURN(hsai_acl_entry_action_field_flow_policer_del(entry_id));
    
    return HSAI_E_NONE;
}

static int xnt_tl_acl_map_hsai_ipv4_key_to_xnt(xnt_tl_acl_ipv4_key_t *xnt_ipv4_key, hsai_acl_ipv4_key_t *ipv4_key)
{
    HSAI_PTR_CHECK(xnt_ipv4_key);
    HSAI_PTR_CHECK(ipv4_key);

    sal_memset(xnt_ipv4_key, 0, sizeof(xnt_tl_acl_ipv4_key_t));

    if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_DA);
        sal_memcpy(xnt_ipv4_key->mac_da, ipv4_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv4_key->mac_da_mask, ipv4_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_SA);
        sal_memcpy(xnt_ipv4_key->mac_sa, ipv4_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv4_key->mac_sa_mask, ipv4_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_SA);
        xnt_ipv4_key->ip_sa = ipv4_key->ip_sa;
        xnt_ipv4_key->ip_sa_mask = ipv4_key->ip_sa_mask;
    }

    if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_DA);
        xnt_ipv4_key->ip_da = ipv4_key->ip_da;
        xnt_ipv4_key->ip_da_mask = ipv4_key->ip_da_mask;
    }

    if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_PROTOCOL);
        xnt_ipv4_key->l4_protocol = ipv4_key->l4_protocol;
        xnt_ipv4_key->l4_protocol_mask = ipv4_key->l4_protocol_mask;

        if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE);
            xnt_ipv4_key->icmp_type = ipv4_key->icmp_type;
            xnt_ipv4_key->icmp_type_mask = ipv4_key->icmp_type_mask;
        }

        if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE);
            xnt_ipv4_key->icmp_code = ipv4_key->icmp_code;
            xnt_ipv4_key->icmp_code_mask = ipv4_key->icmp_code_mask;
        }

        if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_SRC_PORT);
            xnt_ipv4_key->l4_src_port_0 = ipv4_key->l4_src_port_0;
            xnt_ipv4_key->l4_src_port_1 = ipv4_key->l4_src_port_1;
            xnt_ipv4_key->l4_src_port_use_mask = ipv4_key->l4_src_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_DST_PORT);
            xnt_ipv4_key->l4_dst_port_0 = ipv4_key->l4_dst_port_0;
            xnt_ipv4_key->l4_dst_port_1 = ipv4_key->l4_dst_port_1;
            xnt_ipv4_key->l4_dst_port_use_mask = ipv4_key->l4_dst_port_use_mask;
        }

        if(HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(xnt_ipv4_key->flag, XNT_TL_ACL_IPV4_KEY_FLAG_DSCP);
            xnt_ipv4_key->dscp = ipv4_key->dscp;
            xnt_ipv4_key->dscp_mask = ipv4_key->dscp_mask;
        }
    }

    return HSAI_E_NONE;
}

static int xnt_tl_acl_map_hsai_ipv6_key_to_xnt(xnt_tl_acl_ipv6_key_t *xnt_ipv6_key, hsai_acl_ipv6_key_t *ipv6_key)
{
    HSAI_PTR_CHECK(xnt_ipv6_key);
    HSAI_PTR_CHECK(ipv6_key);

    sal_memset(xnt_ipv6_key, 0, sizeof(xnt_tl_acl_ipv6_key_t));

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_DA);
        sal_memcpy(xnt_ipv6_key->mac_da, ipv6_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv6_key->mac_da_mask, ipv6_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_SA);
        sal_memcpy(xnt_ipv6_key->mac_sa, ipv6_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv6_key->mac_sa_mask, ipv6_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA);
        sal_memcpy(xnt_ipv6_key->ip_sa, ipv6_key->ip_sa, sizeof(ipv6_addr_t));
        sal_memcpy(xnt_ipv6_key->ip_sa_mask, ipv6_key->ip_sa_mask, sizeof(ipv6_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_DA);
        sal_memcpy(xnt_ipv6_key->ip_da, ipv6_key->ip_da, sizeof(ipv6_addr_t));
        sal_memcpy(xnt_ipv6_key->ip_da_mask, ipv6_key->ip_da_mask, sizeof(ipv6_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_FLOW_LABEL))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_FLOW_LABEL);
        xnt_ipv6_key->flow_label = ipv6_key->flow_label;
        xnt_ipv6_key->flow_label_mask = ipv6_key->flow_label_mask;
    }

    if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_PROTOCOL);
        xnt_ipv6_key->l4_protocol = ipv6_key->l4_protocol;
        xnt_ipv6_key->l4_protocol_mask = ipv6_key->l4_protocol_mask;

        if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE);
            xnt_ipv6_key->icmp_type = ipv6_key->icmp_type;
            xnt_ipv6_key->icmp_type_mask = ipv6_key->icmp_type_mask;
        }

        if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE);
            xnt_ipv6_key->icmp_code = ipv6_key->icmp_code;
            xnt_ipv6_key->icmp_code_mask = ipv6_key->icmp_code_mask;
        }

        if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_SRC_PORT);
            xnt_ipv6_key->l4_src_port_0 = ipv6_key->l4_src_port_0;
            xnt_ipv6_key->l4_src_port_1 = ipv6_key->l4_src_port_1;
            xnt_ipv6_key->l4_src_port_use_mask = ipv6_key->l4_src_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_DST_PORT);
            xnt_ipv6_key->l4_dst_port_0 = ipv6_key->l4_dst_port_0;
            xnt_ipv6_key->l4_dst_port_1 = ipv6_key->l4_dst_port_1;
            xnt_ipv6_key->l4_dst_port_use_mask = ipv6_key->l4_dst_port_use_mask;
        }

        if(HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_DSCP))
        {
            HSAI_SET_FLAG(xnt_ipv6_key->flag, XNT_TL_ACL_IPV6_KEY_FLAG_DSCP);
            xnt_ipv6_key->dscp = ipv6_key->dscp;
            xnt_ipv6_key->dscp_mask = ipv6_key->dscp_mask;
        }
    }

    return HSAI_E_NONE;
}

static int xnt_tl_acl_map_hsai_ipv4_pbr_key_to_xnt(xnt_tl_pbr_ipv4_key_t *xnt_ipv4_pbr_key, hsai_pbr_ipv4_key_t *ipv4_pbr_key)
{
    HSAI_PTR_CHECK(xnt_ipv4_pbr_key);
    HSAI_PTR_CHECK(ipv4_pbr_key);

    sal_memset(xnt_ipv4_pbr_key, 0, sizeof(xnt_tl_pbr_ipv4_key_t));

    if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_SA);
        xnt_ipv4_pbr_key->ip_sa = ipv4_pbr_key->ip_sa;
        xnt_ipv4_pbr_key->ip_sa_mask = ipv4_pbr_key->ip_sa_mask;
    }

    if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_DA);
        xnt_ipv4_pbr_key->ip_da = ipv4_pbr_key->ip_da;
        xnt_ipv4_pbr_key->ip_da_mask = ipv4_pbr_key->ip_da_mask;
    }
	
    if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_DSCP);
        xnt_ipv4_pbr_key->dscp = ipv4_pbr_key->dscp;
        xnt_ipv4_pbr_key->dscp_mask = ipv4_pbr_key->dscp_mask;
    }

    if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL);
        xnt_ipv4_pbr_key->l4_protocol = ipv4_pbr_key->l4_protocol;
        xnt_ipv4_pbr_key->l4_protocol_mask = ipv4_pbr_key->l4_protocol_mask;

        if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE);
            xnt_ipv4_pbr_key->icmp_type = ipv4_pbr_key->icmp_type;
            xnt_ipv4_pbr_key->icmp_type_mask = ipv4_pbr_key->icmp_type_mask;
        }

        if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE);
            xnt_ipv4_pbr_key->icmp_code = ipv4_pbr_key->icmp_code;
            xnt_ipv4_pbr_key->icmp_code_mask = ipv4_pbr_key->icmp_code_mask;
        }
        
        if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_SRC_PORT);
            xnt_ipv4_pbr_key->l4_src_port_0 = ipv4_pbr_key->l4_src_port_0;
            xnt_ipv4_pbr_key->l4_src_port_1 = ipv4_pbr_key->l4_src_port_1;
            xnt_ipv4_pbr_key->l4_src_port_use_mask = ipv4_pbr_key->l4_src_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv4_pbr_key->flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_DST_PORT);
            xnt_ipv4_pbr_key->l4_dst_port_0 = ipv4_pbr_key->l4_dst_port_0;
            xnt_ipv4_pbr_key->l4_dst_port_1 = ipv4_pbr_key->l4_dst_port_1;
            xnt_ipv4_pbr_key->l4_dst_port_use_mask = ipv4_pbr_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

static int xnt_tl_acl_map_hsai_ipv6_pbr_key_to_xnt(xnt_tl_pbr_ipv6_key_t *xnt_ipv6_pbr_key, hsai_pbr_ipv6_key_t *ipv6_pbr_key)
{
    HSAI_PTR_CHECK(xnt_ipv6_pbr_key);
    HSAI_PTR_CHECK(ipv6_pbr_key);

    sal_memset(xnt_ipv6_pbr_key, 0, sizeof(xnt_tl_pbr_ipv6_key_t));

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_DA);
        sal_memcpy(xnt_ipv6_pbr_key->mac_da, ipv6_pbr_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv6_pbr_key->mac_da_mask, ipv6_pbr_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_SA);
        sal_memcpy(xnt_ipv6_pbr_key->mac_sa, ipv6_pbr_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(xnt_ipv6_pbr_key->mac_sa_mask, ipv6_pbr_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_SA);
        sal_memcpy(xnt_ipv6_pbr_key->ip_sa, ipv6_pbr_key->ip_sa, sizeof(ipv6_addr_t));
        sal_memcpy(xnt_ipv6_pbr_key->ip_sa_mask, ipv6_pbr_key->ip_sa_mask, sizeof(ipv6_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_DA);
        sal_memcpy(xnt_ipv6_pbr_key->ip_da, ipv6_pbr_key->ip_da, sizeof(ipv6_addr_t));
        sal_memcpy(xnt_ipv6_pbr_key->ip_da_mask, ipv6_pbr_key->ip_da_mask, sizeof(ipv6_addr_t));
    }

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_FLOW_LABEL))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_FLOW_LABEL);
        xnt_ipv6_pbr_key->flow_label = ipv6_pbr_key->flow_label;
        xnt_ipv6_pbr_key->flow_label_mask = ipv6_pbr_key->flow_label_mask;
    }
	
    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_DSCP);
        xnt_ipv6_pbr_key->dscp = ipv6_pbr_key->dscp;
        xnt_ipv6_pbr_key->dscp_mask = ipv6_pbr_key->dscp_mask;
    }

    if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL);
        xnt_ipv6_pbr_key->l4_protocol = ipv6_pbr_key->l4_protocol;
        xnt_ipv6_pbr_key->l4_protocol_mask = ipv6_pbr_key->l4_protocol_mask;

        if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE);
            xnt_ipv6_pbr_key->icmp_type = ipv6_pbr_key->icmp_type;
            xnt_ipv6_pbr_key->icmp_type_mask = ipv6_pbr_key->icmp_type_mask;
        }

        if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE);
            xnt_ipv6_pbr_key->icmp_code = ipv6_pbr_key->icmp_code;
            xnt_ipv6_pbr_key->icmp_code_mask = ipv6_pbr_key->icmp_code_mask;
        }

        if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_SRC_PORT);
            xnt_ipv6_pbr_key->l4_src_port_0 = ipv6_pbr_key->l4_src_port_0;
            xnt_ipv6_pbr_key->l4_src_port_1 = ipv6_pbr_key->l4_src_port_1;
            xnt_ipv6_pbr_key->l4_src_port_use_mask = ipv6_pbr_key->l4_src_port_use_mask;
        }
        if(HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(xnt_ipv6_pbr_key->flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_DST_PORT);
            xnt_ipv6_pbr_key->l4_dst_port_0 = ipv6_pbr_key->l4_dst_port_0;
            xnt_ipv6_pbr_key->l4_dst_port_1 = ipv6_pbr_key->l4_dst_port_1;
            xnt_ipv6_pbr_key->l4_dst_port_use_mask = ipv6_pbr_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_acl_entry_entry_get(xnt_tl_acl_entry_t *entry)
{
    hsai_acl_entry_node_t *entry_node = NULL;

    HSAI_PTR_CHECK(entry);

    entry_node = hsai_acl_entry_node_search(entry->entry_id);
    if(NULL == entry_node)
    {
        return HSAI_E_NOT_EXIST;
    }

    entry->priority = entry_node->entry_info.priority;
    entry->action.ipv4_nexthop = entry_node->entry_info.action.ipv4_nexthop;
    entry->action.vrf_id = entry_node->entry_info.action.vrf_id;
    sal_memcpy(entry->action.ipv6_nexthop, entry_node->entry_info.action.ipv6_nexthop, sizeof(ipv6_addr_t));

    if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD))
    {
        HSAI_SET_FLAG(entry->action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
    }
    if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH))
    {
        HSAI_SET_FLAG(entry->action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH);
    }
    if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
    {
        HSAI_SET_FLAG(entry->action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH);
    }
    if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_REDIRECT))
    {
        HSAI_SET_FLAG(entry->action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT);
        entry->action.port = entry_node->fwdGport;
    }
    if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_MICRO_FLOW_POLICER))
    {
        HSAI_SET_FLAG(entry->action.flag, XNT_TL_ACL_ACTION_FLAG_MICRO_FLOW_POLICER);
        entry->action.micro_policer_id = entry_node->entry_info.action.micro_policer_id;
    }

    if(HSAI_ACL_KEY_IPV4 == entry_node->entry_info.key.type)
    {
        entry->key.type = XNT_TL_ACL_KEY_IPV4;
        xnt_tl_acl_map_hsai_ipv4_key_to_xnt(&entry->key.u.ipv4_key, &entry_node->entry_info.key.u.ipv4_key);
    }
    else if(HSAI_ACL_KEY_IPV6 == entry_node->entry_info.key.type)
    {
        entry->key.type = XNT_TL_ACL_KEY_IPV6;
        xnt_tl_acl_map_hsai_ipv6_key_to_xnt(&entry->key.u.ipv6_key, &entry_node->entry_info.key.u.ipv6_key);
    }
    else if(HSAI_ACL_KEY_IPV4_PBR == entry_node->entry_info.key.type)
    {
        entry->key.type = XNT_TL_ACL_KEY_IPV4_PBR;
        xnt_tl_acl_map_hsai_ipv4_pbr_key_to_xnt(&entry->key.u.ipv4_pbr_key, &entry_node->entry_info.key.u.ipv4_pbr_key);
    }
    else if(HSAI_ACL_KEY_IPV6_PBR == entry_node->entry_info.key.type)
    {
        entry->key.type = XNT_TL_ACL_KEY_IPV6_PBR;
        xnt_tl_acl_map_hsai_ipv6_pbr_key_to_xnt(&entry->key.u.ipv6_pbr_key, &entry_node->entry_info.key.u.ipv6_pbr_key);
    }
    else
    {
        return HSAI_E_NOT_EXIST;
    }

    return HSAI_E_NONE;
}

int xnt_tl_acl_entry_entry_gets(xnt_tl_acl_entry_t *entry, uint32_t *count)
{
    hsai_acl_entry_node_t *entry_node = NULL;
    hsai_acl_master_t *acl_master = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 entry_node_cnt = 0;

    HSAI_PTR_CHECK(entry);
    HSAI_PTR_CHECK(count);

    acl_master = (hsai_acl_master_t *)hsai_get_moudle_master(HSAI_MODULE_ACL);
    if (NULL == acl_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(acl_master->acl_entry_node_tree, entry_node, node)
    {
        if(entry_node_cnt >= *count)
        {
            return HSAI_E_NONE;
        }

        entry[entry_node_cnt].entry_id = entry_node->entry_info.entry_id;
        entry[entry_node_cnt].priority = entry_node->entry_info.priority;
        entry[entry_node_cnt].action.ipv4_nexthop = entry_node->entry_info.action.ipv4_nexthop;
        entry[entry_node_cnt].action.vrf_id = entry_node->entry_info.action.vrf_id;
        sal_memcpy(entry[entry_node_cnt].action.ipv6_nexthop, entry_node->entry_info.action.ipv6_nexthop, sizeof(ipv6_addr_t));

        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_REDIRECT))
        {
            HSAI_SET_FLAG(entry->action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT);
        }

        if(HSAI_ACL_KEY_IPV4 == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV4;
            xnt_tl_acl_map_hsai_ipv4_key_to_xnt(&entry[entry_node_cnt].key.u.ipv4_key, &entry_node->entry_info.key.u.ipv4_key);
        }
        else if(HSAI_ACL_KEY_IPV6 == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV6;
            xnt_tl_acl_map_hsai_ipv6_key_to_xnt(&entry[entry_node_cnt].key.u.ipv6_key, &entry_node->entry_info.key.u.ipv6_key);
        }
        else if(HSAI_ACL_KEY_IPV4_PBR == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV4_PBR;
            xnt_tl_acl_map_hsai_ipv4_pbr_key_to_xnt(&entry[entry_node_cnt].key.u.ipv4_pbr_key, &entry_node->entry_info.key.u.ipv4_pbr_key);
        }
        else if(HSAI_ACL_KEY_IPV6_PBR == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV6_PBR;
            xnt_tl_acl_map_hsai_ipv6_pbr_key_to_xnt(&entry[entry_node_cnt].key.u.ipv6_pbr_key, &entry_node->entry_info.key.u.ipv6_pbr_key);
        }

        entry_node_cnt++;
    }

    *count = entry_node_cnt;

    return HSAI_E_NONE;
}

int xnt_tl_acl_entry_install(uint32_t entry_id)
{

    HSAI_ERROR_RETURN(hsai_acl_entry_install(entry_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_entry_uninstall(uint32_t entry_id)
{

    HSAI_ERROR_RETURN(hsai_acl_entry_uninstall(entry_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_group_add(xnt_tl_acl_group_info_t *u_group)
{
    hsai_acl_group_info_t group;

    HSAI_PTR_CHECK(u_group);

    sal_memset(&group, 0, sizeof(hsai_acl_group_info_t));

    if(XNT_TL_INGRESS == u_group->dir)
    {
        group.dir = HSAI_INGRESS;
    }
    else if(XNT_TL_EGRESS == u_group->dir)
    {
        group.dir = HSAI_EGRESS;
    }
    else
    {
        group.dir = HSAI_BOTH_DIRECTION;
    }

    if(XNT_TL_ACL_GROUP_TYPE_IPV4 == u_group->type)
    {
        group.type = HSAI_ACL_GROUP_TYPE_IPV4;
    }
    else if(XNT_TL_ACL_GROUP_TYPE_IPV6 == u_group->type)
    {
        group.type = HSAI_ACL_GROUP_TYPE_IPV6;
    }
    else if(XNT_TL_ACL_GROUP_TYPE_IPV4_PBR == u_group->type)
    {
        group.type = HSAI_ACL_GROUP_TYPE_IPV4_PBR;
        group.dir = HSAI_INGRESS;
    }
    else if(XNT_TL_ACL_GROUP_TYPE_IPV6_PBR == u_group->type)
    {
        group.type = HSAI_ACL_GROUP_TYPE_IPV6_PBR;
        group.dir = HSAI_INGRESS;
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    group.group_id = u_group->group_id;
    group.class_id = u_group->class_id;

    HSAI_ERROR_RETURN(hsai_acl_group_add(&group));

    return HSAI_E_NONE;
}

int xnt_tl_acl_group_del(uint32_t group_id)
{

    HSAI_ERROR_RETURN(hsai_acl_group_del(group_id));

    return HSAI_E_NONE;
}

#define HSAI_TL_ACL_DIR_TO_XNT(dir)                                                                                       \
    ((dir) == HSAI_INGRESS ? XNT_TL_INGRESS : (dir) == HSAI_EGRESS ? XNT_TL_EGRESS : XNT_TL_BOTH_DIRECTION)

int xnt_tl_acl_group_get(xnt_tl_acl_group_info_t *group)
{
    hsai_acl_group_node_t *group_node = NULL;

    group_node = hsai_acl_group_node_search(group->group_id);
    if(NULL == group_node)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_ACL_GROUP_TYPE_IPV4 == group_node->group_info.type)
    {
        group->type = XNT_TL_ACL_GROUP_TYPE_IPV4;
    }
    else if(HSAI_ACL_GROUP_TYPE_IPV6 == group_node->group_info.type)
    {
        group->type = XNT_TL_ACL_GROUP_TYPE_IPV6;
    }
    else if(HSAI_ACL_GROUP_TYPE_IPV4_PBR == group_node->group_info.type)
    {
        group->type = XNT_TL_ACL_GROUP_TYPE_IPV4_PBR;
    }
    else if(HSAI_ACL_GROUP_TYPE_IPV6_PBR == group_node->group_info.type)
    {
        group->type = XNT_TL_ACL_GROUP_TYPE_IPV6_PBR;
    }

    group->class_id = group_node->group_info.class_id;
    group->dir = HSAI_TL_ACL_DIR_TO_XNT(group_node->group_info.dir);

    return HSAI_E_NONE;
}

int xnt_tl_acl_group_gets(xnt_tl_acl_group_info_t *group, uint32_t *count)
{
    hsai_acl_group_node_t *group_node = NULL;
    hsai_acl_master_t *acl_master = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 group_node_cnt = 0;

    HSAI_PTR_CHECK(group);
    HSAI_PTR_CHECK(count);

    acl_master = (hsai_acl_master_t *)hsai_get_moudle_master(HSAI_MODULE_ACL);
    if (NULL == acl_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(acl_master->acl_group_node_tree, group_node, node)
    {
        if(group_node_cnt >= *count)
        {
            return HSAI_E_NONE;
        }

        group[group_node_cnt].group_id = group_node->group_info.group_id;

        if(HSAI_ACL_GROUP_TYPE_IPV4 == group_node->group_info.type)
        {
            group[group_node_cnt].type = XNT_TL_ACL_GROUP_TYPE_IPV4;
        }
        else if(HSAI_ACL_GROUP_TYPE_IPV6 == group_node->group_info.type)
        {
            group[group_node_cnt].type = XNT_TL_ACL_GROUP_TYPE_IPV6;
        }
        else if(HSAI_ACL_GROUP_TYPE_IPV4_PBR == group_node->group_info.type)
        {
            group[group_node_cnt].type = XNT_TL_ACL_GROUP_TYPE_IPV4_PBR;
        }
        else if(HSAI_ACL_GROUP_TYPE_IPV6_PBR == group_node->group_info.type)
        {
            group[group_node_cnt].type = XNT_TL_ACL_GROUP_TYPE_IPV6_PBR;
        }

        group[group_node_cnt].class_id = group_node->group_info.class_id;
        group[group_node_cnt].dir = HSAI_TL_ACL_DIR_TO_XNT(group_node->group_info.dir);

        group_node_cnt++;
    }

    *count = group_node_cnt;

    return HSAI_E_NONE;
}


int xnt_tl_acl_group_entry_get(uint32_t group_id, xnt_tl_acl_entry_t *entry, uint32_t *count)
{
    hsai_acl_group_node_t *group_node = NULL;
    hsai_acl_entry_node_t *entry_node = NULL;
    uint32 entry_node_cnt = 0;
    struct ctc_listnode *node = NULL; 

    HSAI_PTR_CHECK(entry);
    HSAI_PTR_CHECK(count);

    group_node = hsai_acl_group_node_search(group_id);
    if(NULL == group_node)
    {
        return HSAI_E_NOT_EXIST;
    }

    CTC_LIST_LOOP(group_node->acl_entry_node_list, entry_node, node)
    {
        if(entry_node_cnt >= *count)
        {
            return HSAI_E_NONE;
        }

        entry[entry_node_cnt].entry_id = entry_node->entry_info.entry_id;
        entry[entry_node_cnt].priority = entry_node->entry_info.priority;
        entry[entry_node_cnt].action.ipv4_nexthop = entry_node->entry_info.action.ipv4_nexthop;
        entry[entry_node_cnt].action.vrf_id = entry_node->entry_info.action.vrf_id;
        sal_memcpy(entry[entry_node_cnt].action.ipv6_nexthop, entry_node->entry_info.action.ipv6_nexthop, sizeof(ipv6_addr_t));

        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
        {
            HSAI_SET_FLAG(entry[entry_node_cnt].action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH);
        }
        if(HSAI_FLAG_ISSET(entry_node->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_REDIRECT))
        {
            HSAI_SET_FLAG(entry->action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT);
        }

        if(HSAI_ACL_KEY_IPV4 == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV4;
            xnt_tl_acl_map_hsai_ipv4_key_to_xnt(&entry[entry_node_cnt].key.u.ipv4_key, &entry_node->entry_info.key.u.ipv4_key);
        }
        else if(HSAI_ACL_KEY_IPV6 == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV6;
            xnt_tl_acl_map_hsai_ipv6_key_to_xnt(&entry[entry_node_cnt].key.u.ipv6_key, &entry_node->entry_info.key.u.ipv6_key);
        }
        else if(HSAI_ACL_KEY_IPV4_PBR == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV4_PBR;
            xnt_tl_acl_map_hsai_ipv4_pbr_key_to_xnt(&entry[entry_node_cnt].key.u.ipv4_pbr_key, &entry_node->entry_info.key.u.ipv4_pbr_key);
        }
        else if(HSAI_ACL_KEY_IPV6_PBR == entry_node->entry_info.key.type)
        {
            entry[entry_node_cnt].key.type = XNT_TL_ACL_KEY_IPV6_PBR;
            xnt_tl_acl_map_hsai_ipv6_pbr_key_to_xnt(&entry[entry_node_cnt].key.u.ipv6_pbr_key, &entry_node->entry_info.key.u.ipv6_pbr_key);
        }

        entry_node_cnt++;
    }

    *count = entry_node_cnt;

    return HSAI_E_NONE;
}


int xnt_tl_acl_group_install(uint32_t group_id)
{

    HSAI_ERROR_RETURN(hsai_acl_group_install(group_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_group_uninstall(uint32_t group_id)
{

    HSAI_ERROR_RETURN(hsai_acl_group_uninstall(group_id));

    return HSAI_E_NONE;
}

#define XNT_TL_ACL_DIR_TO_HSAI(dir)                                                                                       \
    ((dir) == XNT_TL_INGRESS ? HSAI_INGRESS : (dir) == XNT_TL_EGRESS ? HSAI_EGRESS : HSAI_BOTH_DIRECTION)

int xnt_tl_acl_port_ipv4_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t class_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv4_enable(gport, XNT_TL_ACL_DIR_TO_HSAI(dir), class_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_port_ipv4_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv4_disable(gport, XNT_TL_ACL_DIR_TO_HSAI(dir)));

    return HSAI_E_NONE;
}

int xnt_tl_acl_port_ipv4_lookup_get(uint8_t port_index, xnt_tl_direction_t dir, bool *enable, uint8_t *class_id)
{
    hsai_if_info_t *h_if_info = NULL;
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_PTR_CHECK(enable);
    HSAI_PTR_CHECK(class_id);

    h_if_info = hsai_if_info_search(gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_ACL_INVALID_CLASS_ID == h_if_info->ipv4_lookup_class_id[XNT_TL_ACL_DIR_TO_HSAI(dir)])
    {
        *enable = FALSE;
    }
    else
    {
        *enable = TRUE;
        *class_id = h_if_info->ipv4_lookup_class_id[XNT_TL_ACL_DIR_TO_HSAI(dir)];
    }

    return HSAI_E_NONE;
}

int xnt_tl_acl_port_ipv6_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t class_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv6_enable(gport, XNT_TL_ACL_DIR_TO_HSAI(dir), class_id));

    return HSAI_E_NONE;
}

int xnt_tl_acl_port_ipv6_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv6_disable(gport, XNT_TL_ACL_DIR_TO_HSAI(dir)));

    return HSAI_E_NONE;
}

int xnt_tl_acl_port_ipv6_lookup_get(uint8_t port_index, xnt_tl_direction_t dir, bool *enable, uint8_t *class_id)
{
    hsai_if_info_t *h_if_info = NULL;
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_PTR_CHECK(enable);
    HSAI_PTR_CHECK(class_id);

    h_if_info = hsai_if_info_search(gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_ACL_INVALID_CLASS_ID == h_if_info->ipv6_lookup_class_id[XNT_TL_ACL_DIR_TO_HSAI(dir)])
    {
        *enable = FALSE;
    }
    else
    {
        *enable = TRUE;
        *class_id = h_if_info->ipv6_lookup_class_id[XNT_TL_ACL_DIR_TO_HSAI(dir)];
    }

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv4_lookup_enable(uint8_t port_index, uint8_t class_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv4_pbr_enable(gport, class_id));

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv4_lookup_disable(uint8_t port_index)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv4_pbr_disable(gport));

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv4_lookup_get(uint8_t port_index, bool *enable, uint8_t *class_id)
{
    hsai_if_info_t *h_if_info = NULL;
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_PTR_CHECK(enable);
    HSAI_PTR_CHECK(class_id);

    h_if_info = hsai_if_info_search(gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_ACL_INVALID_CLASS_ID == h_if_info->ipv4_pbr_lookup_class_id)
    {
        *enable = FALSE;
    }
    else
    {
        *enable = TRUE;
        *class_id = h_if_info->ipv4_pbr_lookup_class_id;
    }

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv6_lookup_enable(uint8_t port_index, uint8_t class_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv6_pbr_enable(gport, class_id));

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv6_lookup_disable(uint8_t port_index)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_acl_port_ipv6_pbr_disable(gport));

    return HSAI_E_NONE;
}

int xnt_tl_pbr_port_ipv6_lookup_get(uint8_t port_index, bool *enable, uint8_t *class_id)
{
    hsai_if_info_t *h_if_info = NULL;
    uint32 gport = hsai_if_port_index_to_gport(port_index);

    HSAI_PTR_CHECK(enable);
    HSAI_PTR_CHECK(class_id);

    h_if_info = hsai_if_info_search(gport);
    if (NULL == h_if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_ACL_INVALID_CLASS_ID == h_if_info->ipv6_pbr_lookup_class_id)
    {
        *enable = FALSE;
    }
    else
    {
        *enable = TRUE;
        *class_id = h_if_info->ipv6_pbr_lookup_class_id;
    }

    return HSAI_E_NONE;
}

int xnt_tl_mirror_src_port_en_add(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);


    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_mirror_src_port_add(gport, dir, session_id));

    return HSAI_E_NONE;
}

int xnt_tl_mirror_src_port_en_del(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);


    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_mirror_src_port_del(gport, dir, session_id));

    return HSAI_E_NONE;
}

int xnt_tl_mirror_dst_port_en_add(uint8_t port_index, uint8 session_id)
{
    uint32 gport = hsai_if_port_index_to_gport(port_index);


    if(HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_ERROR_RETURN(hsai_mirror_dst_port_add(gport, session_id));

    return HSAI_E_NONE;
}

int xnt_tl_mirror_dst_port_en_del(uint8 session_id)
{
    HSAI_ERROR_RETURN(hsai_mirror_dst_port_del(session_id));

    return HSAI_E_NONE;
}

int xnt_tl_mirror_info_getall(uint8 lchip)
{
    HSAI_ERROR_RETURN(hsai_mirror_info_getall(lchip));

    return HSAI_E_NONE;
}

int xnt_tl_twamp_light_client_add(xnt_tl_twamp_light_client_t *twamp_client)
{
    hsai_twamp_light_client_t *client = NULL;
    int ret = XNT_TL_TWAMP_E_NONE;

    HSAI_PTR_CHECK(twamp_client);
    HSAI_VALUE_RANGE_CHECK(twamp_client->session_id, HSAI_MIN_TWAMP_LIGHT_SESSION_ID, HSAI_MAX_TWAMP_LIGHT_SESSION_ID);

    /* Check if the session already exists */
    if (NULL != hsai_twamp_light_client_search(twamp_client->session_id))
    {
        return HSAI_TWAMP_E_CLIENT_ALREADY_EXIST;
    }

#if 0
    /* Check if the UDP port already has been used */
    is_ipv4 = (twamp_client->link_type == XNT_TL_TWAMP_LINK_TYPE_IPV4) ? TRUE : FALSE;
    if (hsai_twamp_light_udp_src_port_check(is_ipv4, twamp_client->sender_port) < 0)
    {
        return HSAI_TWAMP_E_SRC_PORT_ALREADY_IN_USE;
    }
#endif

    client = hsai_twamp_light_client_create(twamp_client->session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_NO_MEMORY;
    }

    client->session_id = twamp_client->session_id;
    client->link_type = twamp_client->link_type;
    if (HSAI_TWAMP_LINK_TYPE_IPV4 == client->link_type)
    {
        client->sender_ip.ipv4 = twamp_client->sender_ip.ipv4;
        client->responder_ip.ipv4 = twamp_client->responder_ip.ipv4;
    }
    else
    {
        sal_memcpy(&client->sender_ip.ipv6, &twamp_client->sender_ip.ipv6, sizeof(ipv6_addr_t));
        sal_memcpy(&client->responder_ip.ipv6, &twamp_client->responder_ip.ipv6, sizeof(ipv6_addr_t));
        sal_memcpy(&client->srv6_source, &twamp_client->srv6_source, sizeof(ipv6_addr_t));
    }
    client->sender_port = twamp_client->sender_port;
    client->responder_port = twamp_client->responder_port;
    client->padding_len = twamp_client->padding_len;
    if (client->padding_len == 0)
    {
        client->padding_len = XNT_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT;
    }
    client->dscp = twamp_client->dscp;

    /* Save the configuration of session */
    ret = hsai_twamp_light_client_add(client);
    if (ret)
    {
        hsai_twamp_light_client_destroy(twamp_client->session_id);
    }
    return ret;
}

int xnt_tl_twamp_light_client_del(uint32 session_id)
{
    hsai_twamp_light_client_t *client = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    hsai_twamp_light_client_del(session_id);

    return XNT_TL_TWAMP_E_NONE;
}


int xnt_tl_twamp_light_sender_stop(uint32 session_id)
{
    hsai_twamp_light_sender_stop(session_id);

    return XNT_TL_TWAMP_E_NONE;
}

int xnt_tl_twamp_light_sender_start(xnt_tl_twamp_light_sender_config_t *twamp_sender)
{
    hsai_twamp_light_client_t *client = NULL;

    client = hsai_twamp_light_client_search(twamp_sender->session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    if (HSAI_TWMAP_CLIENT_TEST_SESSION_STARTED == client->session_status)
    {
        xnt_tl_twamp_light_sender_stop(twamp_sender->session_id);
    }

    /* Clear statistic information */
    sal_memset(&client->sender_stats, 0, sizeof(hsai_twamp_light_sender_stats_t));

    /* update sender configuration, start sending test-request packets */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_sender_start(twamp_sender->session_id,
                                  twamp_sender->mode,
                                  twamp_sender->pkt_cnt,
                                  twamp_sender->period,
                                  twamp_sender->rate,
                                  twamp_sender->ipg,
                                  twamp_sender->timeout));

    return XNT_TL_TWAMP_E_NONE;
}


int xnt_tl_twamp_light_responder_add(xnt_tl_twamp_light_responder_t *twamp_responder)
{
    hsai_twamp_light_responder_t *responder = NULL;
    mac_addr_t mac;
    //bool is_ipv4 = TRUE;
    int ret = XNT_TL_TWAMP_E_NONE;

    if (NULL != hsai_twamp_light_responder_search(twamp_responder->session_id))
    {
        return XNT_TL_TWAMP_E_CLIENT_ALREADY_EXIST;
    }

    sal_memset(mac, 0, sizeof(mac_addr_t));

#if 0
    /* Check if the UDP port already has been used */
    is_ipv4 = (twamp_responder->link_type == XNT_TL_TWAMP_LINK_TYPE_IPV4) ? TRUE : FALSE;
    if (hsai_twamp_light_udp_src_port_check(is_ipv4, twamp_responder->local_port) < 0)
    {
        return HSAI_TWAMP_E_SRC_PORT_ALREADY_IN_USE;
    }
#endif

    responder = hsai_twamp_light_responder_create(twamp_responder->session_id);
    if (NULL == responder)
    {
        return XNT_TL_TWAMP_E_NO_MEM;
    }

    responder->link_type = twamp_responder->link_type;
    responder->local_port = twamp_responder->local_port;
    responder->remote_port = twamp_responder->remote_port;
    sal_memcpy(&responder->local_ip, &twamp_responder->local_ip, sizeof(responder->local_ip));
    sal_memcpy(&responder->remote_ip, &twamp_responder->remote_ip, sizeof(responder->remote_ip));
    sal_memcpy(&responder->srv6_source, &twamp_responder->srv6_source, sizeof(ipv6_addr_t));

    ret = hsai_twamp_light_responder_add(twamp_responder->session_id);
    if (ret)
    {
        hsai_twamp_light_responder_destroy(twamp_responder->session_id);
    }

    return XNT_TL_TWAMP_E_NONE;
}

int xnt_tl_twamp_light_responder_del(uint8 session_id)
{
    hsai_twamp_light_responder_t *responder = NULL;

    responder = hsai_twamp_light_responder_search(session_id);
    if (NULL == responder)
    {
        return HSAI_TWAMP_E_RESPONDER_NOT_FOUND;
    }

    hsai_twamp_light_responder_del(session_id);

    return XNT_TL_TWAMP_E_NONE;
}

int xnt_tl_twamp_client_get(uint32 session_id, xnt_tl_twamp_light_client_t *client, xnt_tl_twamp_light_sender_config_t *sender_config)
{
    hsai_twamp_light_client_t *twamp_client = NULL;

    twamp_client = hsai_twamp_light_client_search(session_id);
    if (NULL == twamp_client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    client->session_id = session_id;
    client->link_type = twamp_client->link_type;
    sal_memcpy(&client->sender_ip, &twamp_client->sender_ip, sizeof(client->sender_ip));
    sal_memcpy(&client->responder_ip, &twamp_client->responder_ip, sizeof(client->responder_ip));
    client->sender_port = twamp_client->sender_port;
    client->responder_port = twamp_client->responder_port;
    client->padding_len = twamp_client->padding_len;
    client->dscp = twamp_client->dscp;
    sal_memcpy(client->srv6_source, twamp_client->srv6_source, sizeof(ipv6_addr_t));

    sender_config->mode = twamp_client->sender_config.mode;
    sender_config->pkt_cnt = twamp_client->sender_config.pkt_cnt;
    sender_config->period = twamp_client->sender_config.period;
    sender_config->rate = twamp_client->sender_config.rate;
    sender_config->ipg = twamp_client->sender_config.ipg;
    sender_config->timeout = twamp_client->sender_config.timeout;

    return XNT_TL_TWAMP_E_NONE;
    
}

int xnt_tl_twamp_responder_get(uint32 session_id, xnt_tl_twamp_light_responder_t *responder)
{
    hsai_twamp_light_responder_t *twamp_resp;

    twamp_resp = hsai_twamp_light_responder_search(session_id);
    if (!twamp_resp)
        return XNT_TL_TWAMP_E_RESPONDER_NOT_FOUND;

    responder->session_id = session_id;
    responder->link_type = twamp_resp->link_type;
    sal_memcpy(&responder->local_ip, &twamp_resp->local_ip, sizeof(responder->local_ip));
    sal_memcpy(&responder->remote_ip, &twamp_resp->remote_ip, sizeof(responder->remote_ip));
    responder->local_port = twamp_resp->local_port;
    responder->remote_port = twamp_resp->remote_port;
    sal_memcpy(&responder->srv6_source, &twamp_resp->srv6_source, sizeof(ipv6_addr_t));

    return XNT_TL_TWAMP_E_NONE;
}

int xnt_tl_twamp_sender_stats_get(uint32 session_id, xnt_tl_twamp_light_sender_stats_t *sender_stats)
{
    hsai_twamp_light_sender_stats_t hsai_sender_stats;
    int ret;
    sal_memset(&hsai_sender_stats, 0, sizeof(hsai_sender_stats));

    ret = hsai_twamp_light_sender_stats_get(session_id, &hsai_sender_stats);
    if (ret != 0)
        return ret;

    sender_stats->total_delay = hsai_sender_stats.total_delay;
    sender_stats->delay_average = hsai_sender_stats.delay_average;
    sender_stats->first_timestamp = hsai_sender_stats.first_timestamp;
    sender_stats->last_timestamp = hsai_sender_stats.last_timestamp;
    sender_stats->time_duration = hsai_sender_stats.time_duration;
    sender_stats->tx_packets = hsai_sender_stats.tx_packets;
    sender_stats->rx_packets = hsai_sender_stats.rx_packets;
    sender_stats->tx_bytes = hsai_sender_stats.tx_bytes;
    sender_stats->rx_bytes = hsai_sender_stats.rx_bytes;
    sender_stats->max_delay = hsai_sender_stats.max_delay;
    sender_stats->min_delay = hsai_sender_stats.min_delay;
    sender_stats->max_jitter = hsai_sender_stats.max_jitter;
    sender_stats->min_jitter = hsai_sender_stats.min_jitter;
    sender_stats->total_jitter = hsai_sender_stats.total_jitter;
    sender_stats->avera_jitter = hsai_sender_stats.avera_jitter;
    sender_stats->frame_lost = hsai_sender_stats.frame_lost;
    sender_stats->frame_lost_ratio = hsai_sender_stats.frame_lost_ratio;
    sender_stats->tx_en = hsai_sender_stats.tx_en;

    return HSAI_TWAMP_E_NONE;
}

int xnt_tl_twamp_sender_stats_clear(uint32 session_id)
{
    hsai_twamp_light_sender_stats_clear(session_id);

    return HSAI_TWAMP_E_NONE;
}

int xnt_tl_device_route_mac_set(mac_addr_t route_mac)
{
    return hsai_l3if_global_route_mac_set(route_mac);
}

int xnt_tl_device_route_mac_get(mac_addr_t route_mac)
{
    return hsai_l3if_global_route_mac_get(route_mac);
}

int xnt_tl_replace_dscp_enable(bool enable)
{
	if(enable)
	{
		HSAI_ERROR_RETURN(ctc_port_set_property(0x00fa, CTC_PORT_PROP_REPLACE_DSCP_EN, TRUE));
	}
	else
	{
		HSAI_ERROR_RETURN(ctc_port_set_property(0x00fa, CTC_PORT_PROP_REPLACE_DSCP_EN, FALSE));
	}

	return HSAI_E_NONE;
}

int xnt_tl_notify_receive_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb)
{
    return hsai_notify_callback_registry(notify_cb);
}

int xnt_tl_notify_port_stats_report_timer_set(uint32 interval)
{
    return hsai_notify_set_port_stats_report_timer(interval);
}

int xnt_tl_packet_rx_example(xnt_tl_packet_rx_t *rx)
{
    printf("port index: %d, pkt type: %d, reason: %d, len: %d\n", rx->port_index, rx->pkt_type, rx->reason, rx->len);

    xnt_tl_tapif_packet_rx(rx);

    return HSAI_E_NONE;
}

int xnt_tl_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb)
{
    return hsai_packet_rx_callback_registry(rx_cb);
}

int xnt_tl_packet_tx(xnt_tl_packet_tx_t *tx)
{
    HSAI_PTR_CHECK(tx);
    HSAI_PTR_CHECK(tx->pkt);

    return hsai_packet_tx(tx->pkt, tx->len, tx->vlan, hsai_if_port_index_to_gport(tx->port_index));
}

int xnt_tl_notify_receive_cb_example(xnt_tl_notify_info_t *notify_info)
{
    switch (notify_info->event)
    {
    case XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED:
        printf("----------\n");
        printf("|%-3d|%-4s|\n", notify_info->u.link_state_changed.port_index,
               (XNT_TL_PORT_LINK_STATE_UP == notify_info->u.link_state_changed.link_state) ? "up" : "down");
        break;
    case XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT:
        printf("-----------------------------------\n");
        printf("|%-12s|%-20u|\n", "port-index", notify_info->u.port_stats_report.port_index);
        printf("|%-12s|%-20lu|\n", "rx count", notify_info->u.port_stats_report.port_info.stats_info.rx_count);
        printf("|%-12s|%-20lu|\n", "rx byte", notify_info->u.port_stats_report.port_info.stats_info.rx_byte);
        printf("|%-12s|%-20lu|\n", "tx count", notify_info->u.port_stats_report.port_info.stats_info.tx_count);
        printf("|%-12s|%-20lu|\n", "tx byte", notify_info->u.port_stats_report.port_info.stats_info.tx_byte);
        printf("|%-12s|%-20lu|\n", "crc count", notify_info->u.port_stats_report.port_info.stats_info.crc_count);
        printf("|%-12s|%-20lu|\n", "error count", notify_info->u.port_stats_report.port_info.stats_info.error_count);
        break;

    case XNT_TL_NOTIFY_EVENT_BFD_STATE_CHANGED:
        printf("xnt tl notify event bfd state changed!\n");
        printf("-------------------------\n");
        printf("|%-12s|%-10d|\n", "local discr", notify_info->u.bfd_state_changed.local_discr);
        printf("|%-12s|%-10d|\n", "state", notify_info->u.bfd_state_changed.local_state);
        printf("|%-12s|%-10d|\n", "diag", notify_info->u.bfd_state_changed.local_diag);
        printf("|%-12s|%-10d|\n", "detect mult", notify_info->u.bfd_state_changed.local_detect_mult);
        printf("|%-12s|%-10d|\n", "actual tx", notify_info->u.bfd_state_changed.actual_tx_interval);
        printf("|%-12s|%-10d|\n", "desired tx", notify_info->u.bfd_state_changed.desired_min_tx_interval);
        printf("|%-12s|%-10d|\n", "cc en", notify_info->u.bfd_state_changed.cc_en);
        printf("|%-12s|%-10d|\n", "session en", notify_info->u.bfd_state_changed.local_session_en);
        printf("|%-12s|%-10d|\n", "single hop", notify_info->u.bfd_state_changed.single_hop);
        printf("--------------\n");
        printf("|%-12s|%-10d|\n", "remote discr", notify_info->u.bfd_state_changed.remote_discr);
        printf("|%-12s|%-10d|\n", "state", notify_info->u.bfd_state_changed.remote_state);
        printf("|%-12s|%-10d|\n", "diag", notify_info->u.bfd_state_changed.remote_diag);
        printf("|%-12s|%-10d|\n", "detect mult", notify_info->u.bfd_state_changed.remote_detect_mult);
        printf("|%-12s|%-10d|\n", "actual rx", notify_info->u.bfd_state_changed.actual_rx_interval);
        printf("|%-12s|%-10d|\n", "required rx", notify_info->u.bfd_state_changed.required_min_rx_interval);
        printf("|%-12s|%-10d|\n", "session en", notify_info->u.bfd_state_changed.remote_session_en);
        printf("|%-12s|%-10d|\n", "first pkt rx", notify_info->u.bfd_state_changed.first_pkt_rx);
        printf("|%-12s|%-10d|\n", "mis connect", notify_info->u.bfd_state_changed.mis_connect);
        printf("-------------------------\n");
    default:
        break;
    }

    return 0;
}

extern int32 userinit(uint8 ctc_shell_mode, uint8 ctcs_api_en, void *p_init_config);
extern int32 ctc_cli_start(int32 ctc_shell_mode);

int xnt_tl_sdk_init(xnt_tl_init_config_t *init_config)
{
    int ret = 0;

    HSAI_ERROR_RETURN(userinit(1, 0, NULL));

    xnt_tl_notify_receive_callback_registry(xnt_tl_notify_receive_cb_example);
    xnt_tl_packet_rx_callback_registry(xnt_tl_packet_rx_example);

    if (init_config)
    {
        if (init_config->sr_policy_use_default_vrf)
        {
            HSAI_SET_FLAG(p_hsai_master->glb_cfg_flag, HSAI_GLB_CFG_FLAG_SR_POLICY_USE_DEFAULT_VRF);
        }
    }

    ret = ctc_cli_start(1);

    return ret;
}
