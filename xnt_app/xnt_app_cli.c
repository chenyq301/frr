/**
 @file ctc_app_packet_cli.c

 @author  Copyright (C) 2012 Centec Networks Inc.  All rights reserved.

 @date 2012-11-25

 @version v2.0

 This file define packet sample CLI functions

*/

#include "api/include/ctc_api.h"
#include "ctc_cli.h"
#include "ctc_app_packet.h"
#include "ctc_cli_common.h"
#include "../ctc_app.h"
#include "ctc_app_warmboot.h"
#include "ctc_app_flow_recorder.h"
#include "common/include/ctc_pmem.h"

#include "../hsai/include/hsai.h"
#include "../hsai/include/hsai_ipuc.h"
#include "../hsai/include/hsai_if.h"
#include "../hsai/include/hsai_srv6.h"
#include "../hsai/include/hsai_bfd.h"
#include "../hsai/include/hsai_vlan.h"
#include "../hsai/include/hsai_qos.h"
#include "../hsai/xnt_tl_buffer_parser.h"
#include "../hsai/xnt_tl_api.h"
#include "../hsai/xnt_tl_tapif.h"

#define NIP4FMT  "%u.%u.%u.%u"
#define NIP4(_ip)  (_ip) >> 24, ((_ip) >> 16)&0xff, ((_ip) >> 8) & 0xff, (_ip) & 0xff

#define NIP6FMT  "%08X:%08X:%08X:%08X"
#define NIP6(_ip6)  _ip6[0], _ip6[1], _ip6[2], _ip6[3]

#define CTC_CLI_GET_IPV4_ADDRESS_NO_HTON(NAME, V, STR)               \
    {                                                      \
        int32 retv;                                          \
        CTC_CLI_CHK_ARGV(STR);                          \
        retv = sal_inet_pton(AF_INET, (STR), &(V));         \
        if (!retv)                                           \
        {                                                  \
            ctc_cli_out("%% Invalid %s value\n", NAME);     \
            return CLI_ERROR;                                \
        }                                                  \
        if (g_cli_parser_param_en)                                                                            \
        {                                                                                                       \
            ctc_cli_out("Param %s:%d.%d.%d.%d\n",NAME,(V >> 24 & 0xFF),(V >> 16 & 0xFF),(V >> 8 & 0xFF),(V & 0xFF));  \
        }                                                                                                        \
    }

#define CTC_CLI_GET_IPV6_ADDRESS_HTONL(NAME, V, STR)           \
    {                                                  \
        int32 retv;                                      \
        CTC_CLI_CHK_ARGV(STR);                          \
        retv = sal_inet_pton(AF_INET6, (STR), &(V));    \
        if (g_cli_parser_param_en)                                                                            \
        {                                                       \
            ctc_cli_out("Param %s:%s\n",NAME,STR);  \
        }                                                   \
        if (!retv)                                       \
        {                                              \
            ctc_cli_out("%% Invalid %s value\n", NAME); \
            return CLI_ERROR;                            \
        }                                              \
        V[0] = sal_ntohl(V[0]);\
        V[1] = sal_ntohl(V[1]);\
        V[2] = sal_ntohl(V[2]);\
        V[3] = sal_ntohl(V[3]);\
    }




CTC_CLI(hsai_cli_version_show,
    hsai_cli_version_show_cmd,
    "show hsai version",
    "Show",
    "hsai",
    "version")
{
    ctc_cli_out("hsai version %s\n", HSAI_VERSION);

    return CTC_E_NONE;
}

#ifndef HSAI_IF_CLI
#define HSAI_IF_CLI
CTC_CLI(hsai_cli_if_set_port_l3,
    hsai_cli_if_set_port_l3_cmd,
    "hsai if port-index GPORT (l3-enable|l3-disable)",
    "hsai",
    "if",
    "port-index",
    "port id",
    "enable",
    "disable")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    bool enable = TRUE;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("l3-disable", argv[1], 9))
    {
        enable = FALSE;
    }

    ret = xnt_tl_port_l3_switch_enable_set(port_id, enable);
    if(ret)
    {
        ctc_cli_out("%% port_id %s set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_sid_forward,
    hsai_cli_if_set_port_sid_forward_cmd,
    "hsai if srv6 (sid-forward-enable|sid-forward-disable) port-index GPHYPORT_ID",
    "hsai",
    "if",
    "srv6",
    "sid forward enable",
    "sid forward disable",
    "port index",
    "port index id")
{
    int ret = HSAI_E_NONE;
    uint8 port_index = 0;

    CTC_CLI_GET_UINT32("port-index", port_index, argv[1]);

    if(0 == sal_strcmp("sid-forward-enable", argv[0]))
    {
        ret = xnt_tl_srv6_port_sid_forward_enable(port_index);
    }
    else if(0 == sal_strcmp("sid-forward-disable", argv[0]))
    {
        ret = xnt_tl_srv6_port_sid_forward_disable(port_index);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
        ctc_cli_out("%% gport %s set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_link_type,
    hsai_cli_if_set_port_link_type_cmd,
    "hsai if port-index GPORT link-type (access|trunk) default-vlan VLAN_ID",
    "hsai",
    "if",
    "port-index",
    "port id",
    "link type",
    "access",
    "trunk",
    "default vlan",
    "vlan id")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    uint8 vlan_mode = XNT_TL_VLAN_MODE_ACCESS;
    uint16 vlan_id = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT32("vlan", vlan_id, argv[2]);

    if(0 == sal_strncmp("trunk", argv[1], 5))
    {
        vlan_mode = XNT_TL_VLAN_MODE_TRUNK;
    }

    ret = xnt_tl_port_vlan_mode_set(port_id, vlan_mode, vlan_id);
    if(ret)
    {
        ctc_cli_out("%% port_id %s link-type set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_speed,
    hsai_cli_if_set_port_speed_cmd,
    "hsai if port-index GPORT speed VALUE",
    "hsai",
    "if",
    "port-index",
    "port id",
    "speed",
    "value (refer to hsai_port_speed_t)")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    uint8 speed_mode = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT8("speed", speed_mode, argv[1]);

    ret = xnt_tl_port_speed_set(port_id, speed_mode);
    if(ret)
    {
        ctc_cli_out("%% port_id %s speed set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_duplex,
    hsai_cli_if_set_port_duplex_cmd,
    "hsai if port-index GPORT duplex VALUE",
    "hsai",
    "if",
    "port-index",
    "port id",
    "duplex",
    "value (refer to hsai_port_duplex_mode_t)")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    uint8 duplex = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT8("duplex", duplex, argv[1]);

    ret = xnt_tl_port_duplex_set(port_id, duplex);
    if(ret)
    {
        ctc_cli_out("%% port_id %s duplex set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_mtu,
    hsai_cli_if_set_port_mtu_cmd,
    "hsai if port-index GPORT mtu VALUE",
    "hsai",
    "if",
    "port-index",
    "port id",
    "mtu",
    "mtu value")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    uint32 mtu = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT32("mtu", mtu, argv[1]);

    ret = xnt_tl_port_mtu_set(port_id, mtu);
    if(ret)
    {
        ctc_cli_out("%% port_id %s mtu set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_auto_negotiation,
    hsai_cli_if_set_port_auto_negotiation_cmd,
    "hsai if port-index GPORT auto-negotiation (enable|disable)",
    "hsai",
    "if",
    "port-index",
    "port id",
    "auto-negotiation",
    "enable",
    "disable")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("enable", argv[1], 6))
    {
        ret = xnt_tl_port_auto_negotiation_set(port_id, TRUE);
    }
    else if(0 == sal_strncmp("disable", argv[1], 7))
    {
        ret = xnt_tl_port_auto_negotiation_set(port_id, FALSE);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
        ctc_cli_out("%% port_id %s auto negotiation set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_admin_down,
    hsai_cli_if_set_port_admin_down_cmd,
    "hsai if port-index GPORT admin-down (enable|disable)",
    "hsai",
    "if",
    "port-index",
    "port id",
    "admin down",
    "enable",
    "disable")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("enable", argv[1], 6))
    {
        ret = xnt_tl_port_admin_down_set(port_id, TRUE);
    }
    else if(0 == sal_strncmp("disable", argv[1], 7))
    {
        ret = xnt_tl_port_admin_down_set(port_id, FALSE);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
        ctc_cli_out("%% port_id %s admin down set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_vrf,
    hsai_cli_if_set_port_vrf_cmd,
    "hsai if port-index GPORT vrf VRFID",
    "hsai",
    "if",
    "port-index",
    "port id",
    "vrf",
    "vrf id")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    uint16 vrf_id;

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT16("vrf id", vrf_id, argv[1]);

    ret = xnt_tl_port_vrf_set(port_id, vrf_id);
    if(ret)
    {
        ctc_cli_out("%% port_id %s vrf set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_if_set_port_route_mac,
    hsai_cli_if_set_port_route_mac_cmd,
    "hsai if port-index GPORT route-mac MAC",
    "hsai",
    "if",
    "port-index",
    "port id",
    "route mac",
    "mac address")
{
    int ret = HSAI_E_NONE;
    uint8 port_id = 0;
    mac_addr_t route_mac;

    sal_memset(route_mac, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_UINT8_RANGE("port index", port_id, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_MAC_ADDRESS("mac address", route_mac, argv[1]);

    ret = xnt_tl_port_route_mac_set(port_id, route_mac);
    if(ret)
    {
        ctc_cli_out("%% port_id %s route mac set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#endif

#ifndef HSAI_VLAN_CLI
#define HSAI_VLAN_CLI
CTC_CLI(hsai_cli_add_vlan_member_port,
    hsai_cli_add_vlan_member_port_cmd,
    "hsai vlan VLAN_ID add port GPHYPORT_ID",
    "hsai",
    "vlan",
    "vlan id",
    "add",
    "port",
    "port id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    uint32 gport = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_UINT32("gport", gport, argv[1]);

    ret = hsai_vlan_add_port_config_set(vlan_id, gport);
    if(ret)
    {
        ctc_cli_out("%% vlan member add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_del_vlan_member_port,
    hsai_cli_del_vlan_member_port_cmd,
    "hsai vlan VLAN_ID del port GPHYPORT_ID",
    "hsai",
    "vlan",
    "vlan id",
    "del",
    "port",
    "port id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    uint32 gport = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_UINT32("gport", gport, argv[1]);

    ret = hsai_vlan_del_port_config_set(vlan_id, gport);
    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}


CTC_CLI(hsai_cli_enable_vlan_l3_switch,
    hsai_cli_enable_vlan_l3_switch_cmd,
    "hsai vlan VLAN_ID l3-switch enable",
    "hsai",
    "vlan",
    "vlan id",
    "l3-switch",
    "enable")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);

    ret = hsai_vlan_l3_enable(vlan_id);
    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_disable_vlan_l3_switch,
    hsai_cli_disable_vlan_l3_switch_cmd,
    "hsai vlan VLAN_ID l3-switch disable",
    "hsai",
    "vlan",
    "vlan id",
    "l3-switch",
    "disable")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);

    ret = hsai_vlan_l3_disabe(vlan_id);
    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_vlan_vrf_id_set,
    hsai_cli_vlan_vrf_id_set_cmd,
    "hsai vlan VLAN_ID vrfid VRF_ID",
    "hsai",
    "vlan",
    "vlan id",
    "vrfid",
    "vrfid")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    uint16 vrf_id = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_UINT16("vrf id", vrf_id, argv[1]);

    ret = hsai_vlan_set_vrf(vlan_id, vrf_id);
    if(ret)
    {
        ctc_cli_out("%% vlan vrf id set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_vlan_route_mac_set,
    hsai_cli_vlan_route_mac_set_cmd,
    "hsai vlan VLAN_ID route-mac MAC",
    "hsai",
    "vlan",
    "vlan id",
    "route-mac",
    "mac address")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    mac_addr_t mac_addr;

    sal_memset(&mac_addr, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_MAC_ADDRESS("mac address", mac_addr, argv[1]);

    ret = hsai_vlan_set_route_mac(vlan_id, mac_addr);
    if(ret)
    {
        ctc_cli_out("%% vlan route mac set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_vlan_info_show,
    hsai_cli_vlan_info_show_cmd,
    "show hsai vlan VLAN_ID",
    "show",
    "hsai",
    "vlan")
{
//    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);

    return CLI_SUCCESS;
}

#endif

#ifndef HSAI_SRV6_CLI
#define HSAI_SRV6_CLI

CTC_CLI(hsai_cli_iloop_vrf_set,
    hsai_cli_iloop_vrf_set_cmd,
    "hsai xnt-api iloop vrf (enable|disable)",
    "hsai",
    "xnt-api",
    "ingress loopback",
    "vrf-en",
    "enable",
    "disable")
{
    uint32 value;

    if (0 == sal_strcmp(argv[0], "enable"))
    {
        value = 1;
    }
    else
    {
        value = 0;
    }

    xnt_tl_iloop_vrfen_set(value);

    return CLI_SUCCESS;
}


CTC_CLI(hsai_cli_srv6_sr_policy_add,
    hsai_cli_srv6_sr_policy_add_cmd,
    "hsai srv6 sr-policy add bsid SID ip-da X:X::X:X ip-sa X:X::X:X (dscp-select-map |) (flow-label-hash |) (segment-list SID (SID (SID (SID (SID (SID (SID (SID |)|)|)|)|)|)|)|)",
    "hsai",
    "srv6",
    "sr-policy",
    "add",
    "bsid",
    "bsid",
    "ip-da",
    "ip-da address",
    "ip-sa",
    "ip-sa address",
    "dscp select map",
    "flow-label mode hash",
    "segment-list",
    "segment 0",
    "segment 1",
    "segment 2",
    "segment 3",
    "segment 4",
    "segment 5",
    "segment 6",
    "segment 7")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t bsid;
    ipv6_addr_t ip_da, ip_sa;
    ipv6_addr_t segment_list[HSAI_SRV6_MAX_SEGMENT_LEN];
    uint8 segment_list_len = 0;
    uint16 index = 0;
    uint8 dscp_mode = XNT_TL_SRV6_DSCP_SELECT_NONE;
    uint8 flow_label_mode = XNT_TL_SRV6_NH_FLOW_LABEL_NONE;
    uint8 seg_max = 4;

    sal_memset(&bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_sa, 0, sizeof(ipv6_addr_t));
    sal_memset(&segment_list, 0, (HSAI_SRV6_MAX_SEGMENT_LEN * sizeof(ipv6_addr_t)));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", bsid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip-da", ip_da, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip-sa", ip_sa, argv[2]);

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("dscp-select-map");
	if (0xFF != index)
	{
		dscp_mode = XNT_TL_SRV6_DSCP_SELECT_MAP;
		seg_max = seg_max + 1;
	}

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("flow-label-hash");
    if (0xFF != index)
    {
        flow_label_mode = XNT_TL_SRV6_NH_FLOW_LABEL_WITH_HASH;
        seg_max = seg_max + 1;
    }

    if(argc > seg_max)
    {
        segment_list_len = argc - seg_max;
    }

    for(int i = 0; i < segment_list_len; i ++)
    {
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("segment", segment_list[i], argv[i + seg_max]);
    }

    ret = hsai_srv6_sr_policy_add(bsid, ip_da, ip_sa, segment_list, segment_list_len, dscp_mode, flow_label_mode);
    if(ret)
    {
         ctc_cli_out("%% srv6 sr policy add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_srv6_sr_policy_del,
    hsai_cli_srv6_sr_policy_del_cmd,
    "hsai srv6 sr-policy del bsid SID",
    "hsai",
    "srv6",
    "sr-policy",
    "del",
    "bsid",
    "bsid")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t bsid;

    sal_memset(&bsid, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", bsid, argv[0]);

    ret = hsai_srv6_sr_policy_del(bsid);
    if(ret)
    {
        ctc_cli_out("%% srv6 sr policy del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_srv6_sid_end_dt_add,
    hsai_cli_srv6_sid_end_dt_add_cmd,
    "hsai srv6 sid add type (end.dt4|end.dt6|end.dt46) my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE",
    "hsai",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dt4",
    "end.dt6",
    "end.dt46",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;

    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_mask, argv[2]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[3], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[4]);

    if(0 == sal_strcmp("end.dt46", argv[0]))
    {
        ret = hsai_srv6_sid_add_end_dt46(sid, sid_mask, vrfid, strip_segment_len);
    }
    else if(0 == sal_strcmp("end.dt6", argv[0]))
    {
        ret = hsai_srv6_sid_add_end_dt6(sid, sid_mask, vrfid, strip_segment_len);
    }
    else if(0 == sal_strcmp("end.dt4", argv[0]))
    {
        ret = hsai_srv6_sid_add_end_dt4(sid, sid_mask, vrfid, strip_segment_len);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_srv6_sid_end_dx4_add,
    hsai_cli_srv6_sid_end_dx4_add_cmd,
    "hsai srv6 sid add type end.dx4 my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE adjacent-ip-address A.B.C.D",
    "hsai",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dx4",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len",
    "adjacent-ip-address",
    "address")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;
    ip_addr_t adjacent_ip_address;

    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[2], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[3]);
    CTC_CLI_GET_IPV4_ADDRESS("adjacent-ip-address", adjacent_ip_address, argv[4]);

    ret = hsai_srv6_sid_add_end_dx4(sid, sid_mask, vrfid, strip_segment_len, adjacent_ip_address);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_srv6_sid_end_dx6_add,
    hsai_cli_srv6_sid_end_dx6_add_cmd,
    "hsai srv6 sid add type end.dx6 my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE adjacent-ip-address X:X::X:X",
    "hsai",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dx6",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len",
    "adjacent-ip-address",
    "address")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;
    ipv6_addr_t adjacent_ip_address;

    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));
    sal_memset(&adjacent_ip_address, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[2], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[3]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("adjacent-ip-address", adjacent_ip_address, argv[4]);

    ret = hsai_srv6_sid_add_end_dx6(sid, sid_mask, vrfid, strip_segment_len, adjacent_ip_address);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_srv6_sid_del,
    hsai_cli_srv6_sid_del_cmd,
    "hsai srv6 sid del my-sid SID sid-mask SID",
    "hsai",
    "srv6",
    "sid",
    "del",
    "my-sid",
    "sid",
    "sid-mask",
    "mask")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_mask, argv[1]);

    ret = hsai_srv6_sid_del(sid, sid_mask);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}
#endif

#ifndef HSAI_IPUC_CLI
#define HSAI_IPUC_CLI
CTC_CLI(hsai_cli_ipuc_ipv4_arp_add,
    hsai_cli_ipuc_ipv4_arp_add_cmd,
    "hsai ipuc ipv4 add arp vrf VRFID ip-da A.B.C.D mac MAC (vlan VLAN_ID gport GPORT_ID | gport GPORT_ID)",
    "hsai",
    "ipuc",
    "ipv4",
    "add",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address",
    "mac",
    "mac address",
    "vlan",
    "vlan id",
    "gport",
    "gport id",
    "gport",
    "gport id")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ip_addr_t ip_addr;
    mac_addr_t mac;
    uint16 vlan_id = 0;
    uint32 gport = 0;
    uint8_t subif = FALSE;

    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));
    sal_memset(&mac, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_addr, argv[1]);
    CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[2]);
    if(0 == sal_strncmp("vlan", argv[3], 4))
    {
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
        CTC_CLI_GET_UINT32("gport", gport, argv[6]);
    }
    else if(0 == sal_strncmp("gport", argv[3], 5))
    {
        CTC_CLI_GET_UINT32("gport", gport, argv[4]);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    ret = hsai_ipuc_arp_ipv4_add(vrfid, ip_addr, mac, vlan_id, gport, subif);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv4_arp_del,
    hsai_cli_ipuc_ipv4_arp_del_cmd,
    "hsai ipuc ipv4 del arp vrf VRFID ip-da A.B.C.D",
    "hsai",
    "ipuc",
    "ipv4",
    "del",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ip_addr_t ip_addr;

    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_addr, argv[1]);

    ret = hsai_ipuc_arp_ipv4_del(vrfid, ip_addr);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 arp del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}


CTC_CLI(hsai_cli_ipuc_ipv4_fib_add,
    hsai_cli_ipuc_ipv4_fib_add_cmd,
    "hsai ipuc ipv4 add fib vrf VRFID A.B.C.D MASK_LEN (nh-addr A.B.C.D | nh-bsid SID)",
    "hsai",
    "ipuc",
    "ipv4",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ip_addr_t ip_da;
    uint8 mask_len = 0;
    ipv6_addr_t nh_bsid;
    ip_addr_t nh_ip_addr;

    sal_memset(&ip_da, 0, sizeof(ip_addr_t));
    sal_memset(&nh_bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_ip_addr, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        CTC_CLI_GET_IPV4_ADDRESS("nh-addr", nh_ip_addr, argv[4]);
        ret = hsai_ipuc_fib_ipv4_default_add(vrfid, ip_da, mask_len, nh_ip_addr, 0);
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-addr", nh_bsid, argv[4]);
        ret = hsai_ipuc_fib_ipv4_sr_policy_add(vrfid, ip_da, mask_len, nh_bsid, 0);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv4_fib_del,
    hsai_cli_ipuc_ipv4_fib_del_cmd,
    "hsai ipuc ipv4 del fib vrf VRFID A.B.C.D MASK_LEN",
    "hsai",
    "ipuc",
    "ipv4",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ip_addr_t ip_da;
    uint8 mask_len = 0;

    sal_memset(&ip_da, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);


    ret = hsai_ipuc_fib_ipv4_del(vrfid, ip_da, mask_len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 fib del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv6_arp_add,
    hsai_cli_ipuc_ipv6_arp_add_cmd,
    "hsai ipuc ipv6 add arp vrf VRFID ip-da X:X::X:X mac MAC (vlan VLAN_ID gport GPORT_ID | gport GPORT_ID)",
    "hsai",
    "ipuc",
    "ipv6",
    "add",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address",
    "mac",
    "mac address",
    "vlan",
    "vlan id",
    "gport",
    "gport id",
    "gport",
    "gport id")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ipv6_addr_t ip_addr;
    mac_addr_t mac;
    uint16 vlan_id = 0;
    uint32 gport = 0;

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));
    sal_memset(&mac, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ip_addr, argv[1]);
    CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[2]);
    if(0 == sal_strncmp("vlan", argv[3], 4))
    {
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
        CTC_CLI_GET_UINT32("gport", gport, argv[6]);
    }
    else if(0 == sal_strncmp("gport", argv[3], 5))
    {
        CTC_CLI_GET_UINT32("gport", gport, argv[4]);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    ret = hsai_ipuc_arp_ipv6_add(vrfid, ip_addr, mac, vlan_id, gport, FALSE);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv6_arp_del,
    hsai_cli_ipuc_ipv6_arp_del_cmd,
    "hsai ipuc ipv6 del arp vrf VRFID ip-da X:X::X:X",
    "hsai",
    "ipuc",
    "ipv6",
    "del",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ipv6_addr_t ip_addr;

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ip_addr, argv[1]);

    ret = hsai_ipuc_arp_ipv6_del(vrfid, ip_addr);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv6_fib_add,
    hsai_cli_ipuc_ipv6_fib_add_cmd,
    "hsai ipuc ipv6 add fib vrf VRFID X:X::X:X MASK_LEN (nh-addr X:X::X:X | nh-bsid SID)",
    "hsai",
    "ipuc",
    "ipv6",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ipv6_addr_t ip_da;
    uint8 mask_len = 0;
    ipv6_addr_t nh_bsid;
    ipv6_addr_t nh_ip_addr;

    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_ip_addr, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_ip_addr, argv[4]);
        ret = hsai_ipuc_fib_ipv6_default_add(vrfid, ip_da, mask_len, nh_ip_addr, 0);
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-addr", nh_bsid, argv[4]);
        ret = hsai_ipuc_fib_ipv6_sr_policy_add(vrfid, ip_da, mask_len, nh_bsid, 0);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_cli_ipuc_ipv6_fib_del,
    hsai_cli_ipuc_ipv6_fib_del_cmd,
    "hsai ipuc ipv6 del fib vrf VRFID X:X::X:X MASK_LEN",
    "hsai",
    "ipuc",
    "ipv6",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ipv6_addr_t ip_da;
    uint8 mask_len = 0;

    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    ret = hsai_ipuc_fib_ipv6_del(vrfid, ip_da, mask_len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}
#endif

#ifndef HSAI_BUFFER_CLI
#define HSAI_BUFFER_CLI

CTC_CLI(hsai_cli_buffer_config_example,
    hsai_cli_buffer_config_example_cmd,
    "hsai buffer test example (vlan-member-add | vlan-l3-switch-en | ipv4-fib-add | ipv4-arp-add | ipv6-fib-add | ipv6-ndp-add | srv6-sr-policy-add | srv6-sid-add | port-config)",
    "hsai",
    "buffer",
    "test",
    "example")
{
    int ret = HSAI_E_NONE;
    uint8 *buffer = NULL;
    uint32 len = 0;

    uint8 vlan_mem[]            = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x0b, 0x30, 0xc1, 
                                   0x01, 0x01, 0x00, 0x01, 0x00, 0x04, 0x01, 0x09, 
                                   0x0d};

    uint8 vlan_l3_switch[]      = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x0b, 0x30, 0xc1, 
                                   0x10, 0x01, 0x00, 0x01, 0x00, 0x04, 0x00, 0x1c, 
                                   0x9d};

    uint8 ipv4_fib_add[]        = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x1f, 0x30, 0xc1, 
                                   0x02, 0x01, 0x00, 0x01, 0x00, 0x01, 0x02, 0x03, 
                                   0x04, 0x20, 0x00, 0x11, 0x11, 0x22, 0x22, 0x33, 
                                   0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 0x77, 
                                   0x77, 0x88, 0x88, 0xf6, 0x89};

    uint8 ipv4_arp_add[]        = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x16, 0x30, 0xc1, 
                                   0x03, 0x01, 0x00, 0x01, 0x01, 0x02, 0x03, 0x04, 
                                   0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 
                                   0x04, 0x01, 0xaa, 0x1b};

    uint8 ipv6_fib_add[]        = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x2b, 0x30, 0xc1, 
                                   0x04, 0x01, 0x00, 0x01, 0x00, 0x00, 0x11, 0x00, 
                                   0x22, 0x00, 0x33, 0x00, 0x44, 0x00, 0x55, 0x00, 
                                   0x66, 0x00, 0x77, 0x00, 0x88, 0x80, 0x00, 0x11, 
                                   0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 
                                   0x55, 0x66, 0x66, 0x77, 0x77, 0x88, 0x89, 0xce, 
                                   0xce};

    uint8 ipv6_ndp_add[]        = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x22, 0x30, 0xc1, 
                                   0x05, 0x01, 0x00, 0x01, 0x11, 0x11, 0x22, 0x22, 
                                   0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 
                                   0x77, 0x77, 0x88, 0x88, 0xaa, 0xbb, 0xcc, 0xdd, 
                                   0xee, 0xff, 0x00, 0x00, 0x04, 0x01, 0xa8, 0x8e};

    uint8 srv6_sr_policy_add[]  = {0x49, 0x96, 0x02, 0xd2, 0x00, 0xb9, 0x30, 0xc1, 
                                   0x06, 0x01, 0x00, 0x01, 0x11, 0x11, 0x22, 0x22, 
                                   0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 
                                   0x77, 0x77, 0x88, 0x88, 0x08, 0x11, 0x11, 0x11, 
                                   0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 
                                   0x11, 0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x22, 
                                   0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 
                                   0x22, 0x22, 0x22, 0x22, 0x22, 0x33, 0x33, 0x33, 
                                   0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 
                                   0x33, 0x33, 0x33, 0x33, 0x33, 0x44, 0x44, 0x44, 
                                   0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 
                                   0x44, 0x44, 0x44, 0x44, 0x44, 0x55, 0x55, 0x55, 
                                   0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 
                                   0x55, 0x55, 0x55, 0x55, 0x55, 0x66, 0x66, 0x66, 
                                   0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 
                                   0x66, 0x66, 0x66, 0x66, 0x66, 0x77, 0x77, 0x77, 
                                   0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 
                                   0x77, 0x77, 0x77, 0x77, 0x77, 0x88, 0x88, 0x88, 
                                   0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 
                                   0x88, 0x88, 0x88, 0x88, 0x88, 0xdd, 0xdd, 0xdd, 
                                   0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 
                                   0xdd, 0xdd, 0xdd, 0xdd, 0xdd, 0xcc, 0xcc, 0xcc, 
                                   0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 
                                   0xcc, 0xcc, 0xcc, 0xcc, 0xcc, 0xaa, 0x3e};

    uint8 srv6_sid_add[]        = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x3f, 0x30, 0xc1, 
                                   0x07, 0x01, 0x00, 0x01, 0x11, 0x11, 0x22, 0x22, 
                                   0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x66, 0x66, 
                                   0x77, 0x77, 0x88, 0x88, 0xff, 0xff, 0xff, 0xff, 
                                   0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 
                                   0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                                   0x00, 0x01, 0x00, 0x59, 0x40};

    uint8 port_config[]         = {0x49, 0x96, 0x02, 0xd2, 0x00, 0x29, 0x30, 0xc1, 
                                   0x11, 0x01, 0x00, 0x01, 0x01, 0x02, 0x00, 0x01, 
                                   0x01, 0x05, 0xdc, 0x01, 0x00, 0x01, 0x00, 0x04, 
                                   0x00, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x57, 0x6f, 
                                   0x72, 0x6c, 0x64, 0x21, 0x00, 0x00, 0x00, 0x00, 
                                   0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0xff};

    if(0 == sal_strcmp(argv[0], "vlan-member-add"))
    {
        buffer = vlan_mem;
        len = 17;
    }
    else if(0 == sal_strcmp(argv[0], "vlan-l3-switch-en"))
    {
        buffer = vlan_l3_switch;
        len = 17;
    }
    else if(0 == sal_strcmp(argv[0], "ipv4-fib-add"))
    {
        buffer = ipv4_fib_add;
        len = (0x1f + 6); // 37
    }
    else if(0 == sal_strcmp(argv[0], "ipv4-arp-add"))
    {
        buffer = ipv4_arp_add;
        len = (0x15 + 6); // 27
    }
    else if(0 == sal_strcmp(argv[0], "ipv6-fib-add"))
    {
        buffer = ipv6_fib_add;
        len = (0x2b + 6); // 49
    }
    else if(0 == sal_strcmp(argv[0], "ipv6-ndp-add"))
    {
        buffer = ipv6_ndp_add;
        len = (0x22 + 6); // 40
    }
    else if(0 == sal_strcmp(argv[0], "srv6-sr-policy-add"))
    {
        buffer = srv6_sr_policy_add;
        len = (0xb9 + 6); // 191
    }
    else if(0 == sal_strcmp(argv[0], "srv6-sid-add"))
    {
        buffer = srv6_sid_add;
        len = (0x3f + 6); // 69
    }
    else if(0 == sal_strcmp(argv[0], "port-config"))
    {
        buffer = port_config;
        len = (0x29 + 6); // 47
    }

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% buffer example config failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_enable_vlan_l3_switch,
    hsai_buffer_cli_enable_vlan_l3_switch_cmd,
    "hsai buffer vlan VLAN_ID vrf-id VRFID l3-switch-enable",
    "hsai",
    "vlan",
    "vlan id",
    "l3-switch enable")
{
    int ret = HSAI_E_NONE;
    uint16 vlan = 0;
    uint16 vrfid = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_vlan_l3_switch_payload_t) + 8;

    CTC_CLI_GET_UINT16("vlan", vlan, argv[0]);
    CTC_CLI_GET_UINT16("vrf_id", vrfid, argv[1]);

    if(vrfid > 255)
    {
        ctc_cli_out("%% vrf should in 0~255!\n");
        return CLI_ERROR;
    
}

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_VLAN_L3_SWITCH_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.vlan_l3_switch_payload[0].vlan_id = sal_htons(vlan);
    parser.payload.vlan_l3_switch_payload[0].vrf_id = (uint8)vrfid;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_disable_vlan_l3_switch,
    hsai_buffer_cli_disable_vlan_l3_switch_cmd,
    "hsai buffer vlan VLAN_ID l3-switch-disable",
    "hsai",
    "buffer",
    "vlan",
    "vlan id",
    "l3-switch disable")
{
    int ret = HSAI_E_NONE;
    uint16 vlan = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_vlan_l3_switch_payload_t) + 8;

    CTC_CLI_GET_UINT16("vlan", vlan, argv[0]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_VLAN_L3_SWITCH_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.vlan_l3_switch_payload[0].vlan_id = sal_htons(vlan);

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);

    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_add_vlan_member_port,
    hsai_buffer_cli_add_vlan_member_port_cmd,
    "hsai buffer vlan VLAN_ID add port-index GPHYPORT_ID",
    "hsai",
    "buffer",
    "vlan",
    "vlan id",
    "add",
    "port index",
    "port index id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    uint32 port = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_vlan_mem_config_payload_t) + 8;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_UINT32("port", port, argv[1]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_VLAN_MEMBER_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.vlan_mem_config_payload[0].vlan_id = sal_htons(vlan_id);
    parser.payload.vlan_mem_config_payload[0].port = port;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% vlan member add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_del_vlan_member_port,
    hsai_buffer_cli_del_vlan_member_port_cmd,
    "hsai buffer vlan VLAN_ID del port-index GPHYPORT_ID",
    "hsai",
    "buffer",
    "vlan",
    "vlan id",
    "del",
    "port index",
    "port index id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan_id = 0;
    uint32 port = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_vlan_mem_config_payload_t) + 8;

    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
    CTC_CLI_GET_UINT32("port", port, argv[1]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_VLAN_MEMBER_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.vlan_mem_config_payload[0].vlan_id = sal_htons(vlan_id);
    parser.payload.vlan_mem_config_payload[0].port = port;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% vlan member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_arp_add,
    hsai_buffer_cli_ipuc_ipv4_arp_add_cmd,
    "hsai buffer ipuc ipv4 add arp vrf VRFID ip-da A.B.C.D mac MAC (vlan VLAN_ID port-index GPORT_ID | port-index GPORT_ID | sub-if port-index GPORT_ID vlan VLAN_ID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "add",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address",
    "mac",
    "mac address",
    "vlan",
    "vlan id",
    "port-index",
    "port id",
    "port-index",
    "port id",
    "subif",
    "port-index",
    "port id",
    "vlan",
    "vlan id")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ip_addr_t ip_addr;
    mac_addr_t mac;
    uint16 vlan_id = 0;
    uint32 port = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;
    uint8_t subif = FALSE;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));
    sal_memset(&mac, 0, sizeof(mac_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv4_arp_payload_t) + 8;


    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_addr, argv[1]);
    CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[2]);
    if(0 == sal_strncmp("vlan", argv[3], 4))
    {
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
        CTC_CLI_GET_UINT32("gport", port, argv[6]);
    }
    else if(0 == sal_strncmp("port", argv[3], 4))
    {
        CTC_CLI_GET_UINT32("port", port, argv[4]);
    }
    else if(0 == sal_strncmp("sub-if", argv[3], 6))
    {
        CTC_CLI_GET_UINT32("gport", port, argv[5]);
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[7]);
        subif = TRUE;
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV4_ARP_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.ipv4_arp_payload[0].vrf_id = vrfid;
    parser.payload.ipv4_arp_payload[0].ip_addr = ip_addr;
    sal_memcpy(parser.payload.ipv4_arp_payload[0].mac, mac, sizeof(mac_addr_t));
    parser.payload.ipv4_arp_payload[0].vlan_id = sal_htons(vlan_id);
    parser.payload.ipv4_arp_payload[0].port = port;
    parser.payload.ipv4_arp_payload[0].subif = subif;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_arp_del,
    hsai_buffer_cli_ipuc_ipv4_arp_del_cmd,
    "hsai buffer ipuc ipv4 del arp vrf VRFID ip-da A.B.C.D",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "del",
    "arp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ip_addr_t ip_addr;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv4_arp_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_addr, argv[1]);


    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV4_ARP_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.ipv4_arp_payload[0].vrf_id = vrfid;
    parser.payload.ipv4_arp_payload[0].ip_addr = ip_addr;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 arp del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_fib_add,
    hsai_buffer_cli_ipuc_ipv4_fib_add_cmd,
    "hsai buffer ipuc ipv4 add fib vrf VRFID A.B.C.D MASK_LEN (nh-addr A.B.C.D | nh-bsid SID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ip_addr_t ip_da;
    uint8 mask_len = 0;
    ipv6_addr_t nh_bsid;
    ip_addr_t nh_ip_addr;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_da, 0, sizeof(ip_addr_t));
    sal_memset(&nh_bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_ip_addr, 0, sizeof(ip_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv4_fib_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_ip_addr, argv[4]);
        parser.payload.ipv4_fib_payload[0].type = 0;
        parser.payload.ipv4_fib_payload[0].nh.ip_addr = nh_ip_addr;
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_bsid, argv[4]);
        parser.payload.ipv4_fib_payload[0].type = 1;
        sal_memcpy(parser.payload.ipv4_fib_payload[0].nh.bsid, nh_bsid, sizeof(ipv6_addr_t));
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% ipuc ipv4 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV4_FIB_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.ipv4_fib_payload[0].vrf_id = vrfid;
    parser.payload.ipv4_fib_payload[0].ip_da = ip_da;
    parser.payload.ipv4_fib_payload[0].mask_len = mask_len;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% ipuc ipv4 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_fib_del,
    hsai_buffer_cli_ipuc_ipv4_fib_del_cmd,
    "hsai buffer ipuc ipv4 del fib vrf VRFID A.B.C.D MASK_LEN",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ip_addr_t ip_da;
    uint8 mask_len = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_da, 0, sizeof(ip_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv4_fib_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV4_FIB_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.ipv4_fib_payload[0].vrf_id = vrfid;
    parser.payload.ipv4_fib_payload[0].ip_da = ip_da;
    parser.payload.ipv4_fib_payload[0].mask_len = mask_len;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv4 fib del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_fib_set,
    hsai_buffer_cli_ipuc_ipv4_fib_set_cmd,
    "hsai buffer ipuc ipv4 update fib vrf VRFID A.B.C.D MASK_LEN (nh-addr A.B.C.D | nh-bsid SID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "update",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    xnt_tl_ipv4_fib_entry_t fib = {0};

    CTC_CLI_GET_UINT8("vrfid", fib.vrf, argv[0]);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", fib.ip_da, argv[1]);
    CTC_CLI_GET_UINT8("mask", fib.masklen, argv[2]);
    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
        CTC_CLI_GET_IPV4_ADDRESS("nh-addr", fib.u.nh_addr, argv[4]);
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        fib.type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-bsid", fib.u.bsid, argv[4]);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    ret = xnt_tl_ipv4_fib_set(&fib);
    if (ret)
    {
        ctc_cli_out ("%% ipuc ipv4 fib update Failed!%s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_arp_add,
    hsai_buffer_cli_ipuc_ipv6_arp_add_cmd,
    "hsai buffer ipuc ipv6 add ndp vrf VRFID ip-da X:X::X:X mac MAC (vlan VLAN_ID port-index GPORT_ID | port-index GPORT_ID | sub-if port-index GPORT_ID vlan VLAN_ID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "add",
    "ndp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address",
    "mac",
    "mac address",
    "vlan",
    "vlan id",
    "port index",
    "port index id",
    "port index",
    "port index id",
    "subif",
    "port-index",
    "port id",
    "vlan",
    "vlan id")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ipv6_addr_t ip_addr;
    mac_addr_t mac;
    uint16 vlan_id = 0;
    uint32 port = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;
    uint8_t subif = FALSE;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));
    sal_memset(&mac, 0, sizeof(mac_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv6_ndp_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_addr, argv[1]);
    CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[2]);
    if(0 == sal_strncmp("vlan", argv[3], 4))
    {
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
        CTC_CLI_GET_UINT32("port", port, argv[6]);
    }
    else if(0 == sal_strncmp("port", argv[3], 4))
    {
        CTC_CLI_GET_UINT32("port", port, argv[4]);
    }
    else if(0 == sal_strncmp("sub-if", argv[3], 6))
    {
        CTC_CLI_GET_UINT32("gport", port, argv[5]);
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[7]);
        subif = TRUE;
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% ipuc ipv6 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV6_NDP_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.ipv6_ndp_payload[0].vrf_id = vrfid;
    sal_memcpy(parser.payload.ipv6_ndp_payload[0].ip_addr, ip_addr, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.ipv6_ndp_payload[0].mac, mac, sizeof(mac_addr_t));
    parser.payload.ipv6_ndp_payload[0].vlan_id = sal_htons(vlan_id);
    parser.payload.ipv6_ndp_payload[0].port = port;
    parser.payload.ipv6_ndp_payload[0].subif = subif;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% ipuc ipv6 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_arp_del,
    hsai_buffer_cli_ipuc_ipv6_arp_del_cmd,
    "hsai buffer ipuc ipv6 del ndp vrf VRFID ip-da X:X::X:X",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "del",
    "ndp",
    "vrf",
    "vrfid",
    "ip da",
    "ip address")
{
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ipv6_addr_t ip_addr;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv6_ndp_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_addr, argv[1]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV6_NDP_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.ipv6_ndp_payload[0].vrf_id = vrfid;
    sal_memcpy(parser.payload.ipv6_ndp_payload[0].ip_addr, ip_addr, sizeof(ipv6_addr_t));
    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 arp add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_fib_add,
    hsai_buffer_cli_ipuc_ipv6_fib_add_cmd,
    "hsai buffer ipuc ipv6 add fib vrf VRFID X:X::X:X MASK_LEN (nh-addr X:X::X:X | nh-bsid SID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ipv6_addr_t ip_da;
    uint8 mask_len = 0;
    ipv6_addr_t nh_bsid;
    ipv6_addr_t nh_ip_addr;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&nh_ip_addr, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv6_fib_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_ip_addr, argv[4]);
        parser.payload.ipv6_fib_payload[0].type = 0;
        sal_memcpy(parser.payload.ipv6_fib_payload[0].nh.ip_addr, nh_ip_addr, sizeof(ipv6_addr_t));
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_bsid, argv[4]);
        parser.payload.ipv6_fib_payload[0].type = 1;
        sal_memcpy(parser.payload.ipv6_fib_payload[0].nh.bsid, nh_bsid, sizeof(ipv6_addr_t));
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV6_FIB_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.ipv6_fib_payload[0].vrf_id = vrfid;
    sal_memcpy(parser.payload.ipv6_fib_payload[0].ip_da, ip_da, sizeof(ipv6_addr_t));
    parser.payload.ipv6_fib_payload[0].mask_len = mask_len;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_fib_set,
    hsai_buffer_cli_ipuc_ipv6_fib_set_cmd,
    "hsai buffer ipuc ipv6 update fib vrf VRFID X:X::X:X MASK_LEN (nh-addr X:X::X:X | nh-bsid SID)",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "update",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "nexthop address",
    "ip address",
    "nexthop bsid",
    "sid")
{
    int ret = HSAI_E_NONE;
    xnt_tl_ipv6_fib_entry_t fib = {0};

    CTC_CLI_GET_UINT8("vrfid", fib.vrf, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", fib.ipv6_da, argv[1]);
    CTC_CLI_GET_UINT8("mask", fib.masklen, argv[2]);

    if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-addr", fib.u.nh_addr, argv[4]);
    }
    else if(0 == sal_strncmp("nh-bsid", argv[3], 7))
    {
        fib.type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-bsid", fib.u.bsid, argv[4]);
    }
    {
        ret = HSAI_E_NOT_SUPPORT;
    }

    ret = xnt_tl_ipv6_fib_set(&fib);
    if (ret)
    {
        ctc_cli_out ("%% ipuc ipv6 fib update Failed!%s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_fib_del,
    hsai_buffer_cli_ipuc_ipv6_fib_del_cmd,
    "hsai buffer ipuc ipv6 del fib vrf VRFID X:X::X:X MASK_LEN",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len")
{
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ipv6_addr_t ip_da;
    uint8 mask_len = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_ipv6_fib_payload_t) + 8;

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_IPV6_FIB_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.ipv6_fib_payload[0].vrf_id = vrfid;
    sal_memcpy(parser.payload.ipv6_fib_payload[0].ip_da, ip_da, sizeof(ipv6_addr_t));
    parser.payload.ipv6_fib_payload[0].mask_len = mask_len;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ecmp_add,
    hsai_buffer_cli_ipuc_ecmp_add_cmd,
    "hsai buffer ecmp add ECMPID type (ip4in6|ip6in6) (nh-bsid SID (nh-bsid SID (nh-bsid SID |) |) |)",
    "hsai",
    "buffer",
    "ecmp",
    "add",
    "ecmp ID",
    "ip-tunnel type",
    "ip4in6",
    "ip6in6",
    "nexthop bsid",
    "sid 0",
    "nexthop bsid",
    "sid 1",
    "nexthop bsid",
    "sid 2")
{
    int ret = HSAI_E_NONE;
    uint32 ecmp_nhid;
    ipv6_addr_t nh_bsid, bsid_arr[3];
    uint8_t count = 0, type = 0;

    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);

    if(0 == sal_strncmp("ip4", argv[1], 3))
    {
        type = 0;
    }
    else
    {
        type = 1;
    }

    sal_memset(&nh_bsid, 0, sizeof(ipv6_addr_t));
    if(argc > 2)
    {
        if(0 == sal_strncmp("nh-bsid", argv[2], 7))
        {
            CTC_CLI_GET_IPV6_ADDRESS("nh-bsid", nh_bsid, argv[3]);
            bsid_arr[0][0] = sal_ntohl(nh_bsid[0]);
            bsid_arr[0][1] = sal_ntohl(nh_bsid[1]);
            bsid_arr[0][2] = sal_ntohl(nh_bsid[2]);
            bsid_arr[0][3] = sal_ntohl(nh_bsid[3]);
        }
        count++;
    }
    if(argc > 4)
    {
        if(0 == sal_strncmp("nh-bsid", argv[4], 7))
        {
            CTC_CLI_GET_IPV6_ADDRESS("nh-bsid", nh_bsid, argv[5]);
            bsid_arr[1][0] = sal_ntohl(nh_bsid[0]);
            bsid_arr[1][1] = sal_ntohl(nh_bsid[1]);
            bsid_arr[1][2] = sal_ntohl(nh_bsid[2]);
            bsid_arr[1][3] = sal_ntohl(nh_bsid[3]);
        }
        count++;
    }
    if(argc > 6)
    {
        if(0 == sal_strncmp("nh-bsid", argv[6], 7))
        {
            CTC_CLI_GET_IPV6_ADDRESS("nh-bsid", nh_bsid, argv[7]);
            bsid_arr[2][0] = sal_ntohl(nh_bsid[0]);
            bsid_arr[2][1] = sal_ntohl(nh_bsid[1]);
            bsid_arr[2][2] = sal_ntohl(nh_bsid[2]);
            bsid_arr[2][3] = sal_ntohl(nh_bsid[3]);
        }
        count++;
    }

    ret = xnt_tl_ecmp_add(ecmp_nhid, type, bsid_arr, count);
    if (ret)
    {
        ctc_cli_out ("%% add ecmp Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ecmp_del,
    hsai_buffer_cli_ipuc_ecmp_del_cmd,
    "hsai buffer ecmp del ECMPID",
    "hsai",
    "buffer",
    "ecmp",
    "del",
    "ecmp ID")
{
    int ret = HSAI_E_NONE;
    uint32 ecmp_nhid;

    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);

    ret = xnt_tl_ecmp_del(ecmp_nhid);
    if (ret)
    {
        ctc_cli_out ("%% del ecmp Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_ecmp_nh_addr_add,
    hsai_buffer_cli_ipuc_ipv4_ecmp_nh_addr_add_cmd,
    "hsai buffer ecmp add ECMPID vrf VRFID nh-addr ipv4 A.B.C.D (A.B.C.D (A.B.C.D |) |)",
    "hsai",
    "buffer",
    "ecmp",
    "add",
    "ecmp ID",
    "vrf",
    "vrfid",
    "nexthop address",
    "ipv4",
    "ip address 0",
    "ip address 1",
    "ip address 2")
{
    int ret = HSAI_E_NONE;
    uint32 ecmp_nhid;
    ip_addr_t nh_addr, addr_arr[3];
    uint8_t count = 0;
    uint16_t vrfid = 0;

    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[1], 0, CTC_MAX_UINT16_VALUE);

    sal_memset(&nh_addr, 0, sizeof(ip_addr_t));
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[2]);
    addr_arr[0] = sal_ntohl(nh_addr);
    count++;

    if(argc > 3)
    {
        CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[3]);
        addr_arr[1] = sal_ntohl(nh_addr);
        count++;
    }

    if(argc > 4)
    {
        CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[4]);
        addr_arr[2] = sal_ntohl(nh_addr);
        count++;
    }

    ret = xnt_tl_ecmp_nh_addr_ipv4_add(ecmp_nhid, vrfid, addr_arr, count);
    if (ret)
    {
        ctc_cli_out ("%% add ecmp nh_addr ipv4 Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_ecmp_nh_addr_add,
    hsai_buffer_cli_ipuc_ipv6_ecmp_nh_addr_add_cmd,
    "hsai buffer ecmp add ECMPID vrf VRFID nh-addr ipv6 X:X::X:X (X:X::X:X (X:X::X:X |) |)",
    "hsai",
    "buffer",
    "ecmp",
    "add",
    "ecmp ID",
    "vrf",
    "vrfid",
    "nexthop address",
    "ipv6",
    "ip address 0",
    "ip address 1",
    "ip address 2")
{
    int ret = HSAI_E_NONE;
    uint32 ecmp_nhid;
    ipv6_addr_t nh_addr, addr_arr[3];
    uint8_t count = 0;
    uint16_t vrfid = 0;

    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[1], 0, CTC_MAX_UINT16_VALUE);

    sal_memset(&nh_addr, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[2]);
    addr_arr[0][0] = sal_ntohl(nh_addr[0]);
    addr_arr[0][1] = sal_ntohl(nh_addr[1]);
    addr_arr[0][2] = sal_ntohl(nh_addr[2]);
    addr_arr[0][3] = sal_ntohl(nh_addr[3]);
    count++;

    if(argc > 3)
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[3]);
        addr_arr[1][0] = sal_ntohl(nh_addr[0]);
        addr_arr[1][1] = sal_ntohl(nh_addr[1]);
        addr_arr[1][2] = sal_ntohl(nh_addr[2]);
        addr_arr[1][3] = sal_ntohl(nh_addr[3]);
        count++;
    }

    if(argc > 4)
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[4]);
        addr_arr[2][0] = sal_ntohl(nh_addr[0]);
        addr_arr[2][1] = sal_ntohl(nh_addr[1]);
        addr_arr[2][2] = sal_ntohl(nh_addr[2]);
        addr_arr[2][3] = sal_ntohl(nh_addr[3]);
        count++;
    }

    ret = xnt_tl_ecmp_nh_addr_ipv6_add(ecmp_nhid, vrfid, addr_arr, count);
    if (ret)
    {
        ctc_cli_out ("%% add ecmp nh_addr ipv6 Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ecmp_nh_addr_del,
    hsai_buffer_cli_ipuc_ecmp_nh_addr_del_cmd,
    "hsai buffer ecmp del ECMPID nh-addr",
    "hsai",
    "buffer",
    "ecmp",
    "del",
    "ecmp ID",
    "nexthop address")
{
    int ret = HSAI_E_NONE;
    uint32 ecmp_nhid;

    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);

    ret = xnt_tl_ecmp_nh_addr_del(ecmp_nhid);
    if (ret)
    {
        ctc_cli_out ("%% del ecmp nh_addr Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_fib_ecmp_add,
    hsai_buffer_cli_ipuc_ipv4_fib_ecmp_add_cmd,
    "hsai buffer ipuc ipv4 add fib vrf VRFID A.B.C.D MASK_LEN ecmp ECMPID",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "ecmp",
    "ecmp ID")
{
    int ret = HSAI_E_NONE;
    ip_addr_t ip_da, ip_da_tmp;
    uint8_t vrf_id = 0;
    uint8_t mask_len = 0;
    uint32 ecmp_nhid = 0;

    sal_memset(&ip_da, 0, sizeof(ip_addr_t));
    sal_memset(&ip_da_tmp, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da_tmp, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[3]);

    ip_da = sal_ntohl(ip_da_tmp);

    ret = xnt_tl_buffer_ipv4_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid);
    if (ret)
    {
        ctc_cli_out ("%% add ipuc ipv4 fib ecmp Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv4_fib_ecmp_del,
    hsai_buffer_cli_ipuc_ipv4_fib_ecmp_del_cmd,
    "hsai buffer ipuc ipv4 del fib vrf VRFID A.B.C.D MASK_LEN ecmp",
    "hsai",
    "buffer",
    "ipuc",
    "ipv4",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "ecmp")
{
    int ret = HSAI_E_NONE;
    ip_addr_t ip_da, ip_da_tmp;
    uint8_t vrf_id = 0;
    uint8_t mask_len = 0;
    
    sal_memset(&ip_da, 0, sizeof(ip_addr_t));
    sal_memset(&ip_da_tmp, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da_tmp, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    ip_da = sal_ntohl(ip_da_tmp);

    ret = xnt_tl_buffer_ipv4_fib_ecmp_del(vrf_id, ip_da, mask_len);
    if (ret)
    {
        ctc_cli_out ("%% del ipuc ipv4 fib ecmp Failed!\n");
        return CLI_ERROR;
    }
    
    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_ecmp_fib_add,
    hsai_buffer_cli_ipuc_ipv6_fib_ecmp_add_cmd,
    "hsai buffer ipuc ipv6 add fib vrf VRFID X:X::X:X MASK_LEN ecmp ECMPID",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "ecmp",
    "ecmp ID")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t ip_da, ip_da_tmp;
    uint8_t vrf_id = 0;
    uint8_t mask_len = 0;
    uint32 ecmp_nhid = 0;

    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_da_tmp, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da_tmp, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[3]);

    ip_da[0] = sal_ntohl(ip_da_tmp[0]);
    ip_da[1] = sal_ntohl(ip_da_tmp[1]);
    ip_da[2] = sal_ntohl(ip_da_tmp[2]);
    ip_da[3] = sal_ntohl(ip_da_tmp[3]);

    ret = xnt_tl_buffer_ipv6_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid);
    if (ret)
    {
        ctc_cli_out ("%% add ipuc ipv6 fib ecmp Failed!\n");
        return CLI_ERROR;
    }
    
    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_ipuc_ipv6_ecmp_fib_del,
    hsai_buffer_cli_ipuc_ipv6_fib_ecmp_del_cmd,
    "hsai buffer ipuc ipv6 del fib vrf VRFID X:X::X:X MASK_LEN ecmp",
    "hsai",
    "buffer",
    "ipuc",
    "ipv6",
    "del",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "ecmp")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t ip_da, ip_da_tmp;
    uint8_t vrf_id = 0;
    uint8_t mask_len = 0;

    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_da_tmp, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da_tmp, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    ip_da[0] = sal_ntohl(ip_da_tmp[0]);
    ip_da[1] = sal_ntohl(ip_da_tmp[1]);
    ip_da[2] = sal_ntohl(ip_da_tmp[2]);
    ip_da[3] = sal_ntohl(ip_da_tmp[3]);

    ret = xnt_tl_buffer_ipv6_fib_ecmp_del(vrf_id, ip_da, mask_len);
    if (ret)
    {
        ctc_cli_out ("%% del ipuc ipv6 fib ecmp Failed!\n");
        return CLI_ERROR;
    }
    
    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sr_policy_add,
    hsai_buffer_cli_srv6_sr_policy_add_cmd,
    "hsai buffer srv6 sr-policy add bsid SID ip-da X:X::X:X ip-sa X:X::X:X (dscp-select-map |) (flow-label-hash |) (segment-list SID (SID (SID (SID (SID (SID (SID (SID |)|)|)|)|)|)|)|)",
    "hsai",
    "buffer",
    "srv6",
    "sr-policy",
    "add",
    "bsid",
    "bsid",
    "ip-da",
    "ip-da address",
    "ip-sa",
    "ip-sa address",
    "dscp select map",
    "flow-label mode hash",
    "segment-list",
    "segment 0",
    "segment 1",
    "segment 2",
    "segment 3",
    "segment 4",
    "segment 5",
    "segment 6",
    "segment 7"
    )
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t bsid;
    ipv6_addr_t ip_da, ip_sa;
    ipv6_addr_t segment_list[HSAI_SRV6_MAX_SEGMENT_LEN];
    uint8 segment_list_len = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;
    uint16 index = 0;
    uint8 dscp_mode = XNT_TL_SRV6_DSCP_SELECT_NONE;
    uint8 flow_label_mode = XNT_TL_SRV6_NH_FLOW_LABEL_NONE;
    uint8 seg_max = 4;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&bsid, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_sa, 0, sizeof(ipv6_addr_t));
    sal_memset(&segment_list, 0, (HSAI_SRV6_MAX_SEGMENT_LEN * sizeof(ipv6_addr_t)));

    frame_len = sizeof(xnt_tl_buffer_sr_policy_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("bsid", bsid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS("ip-da", ip_da, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS("ip-sa", ip_sa, argv[2]);

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("dscp-select-map");
	if (0xFF != index)
	{
		dscp_mode = XNT_TL_SRV6_DSCP_SELECT_MAP;
		seg_max = seg_max + 1;
	}

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("flow-label-hash");
    if (0xFF != index)
    {
        flow_label_mode = XNT_TL_SRV6_NH_FLOW_LABEL_WITH_HASH;
        seg_max = seg_max + 1;
    }

    if(argc > seg_max)
    {
        segment_list_len = argc - seg_max;
    }

    for(int i = 0; i < segment_list_len; i ++)
    {
        CTC_CLI_GET_IPV6_ADDRESS("segment", segment_list[i], argv[i + seg_max]);
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SR_POLICY_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    sal_memcpy(parser.payload.sr_policy_payload[0].bsid, bsid, sizeof(ipv6_addr_t));
    parser.payload.sr_policy_payload[0].segment_list_len = segment_list_len;
    sal_memcpy(parser.payload.sr_policy_payload[0].segment_list, segment_list, (sizeof(ipv6_addr_t) * segment_list_len));
    sal_memcpy(parser.payload.sr_policy_payload[0].ip_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sr_policy_payload[0].ip_sa, ip_sa, sizeof(ipv6_addr_t));
    parser.payload.sr_policy_payload[0].dscp_select = dscp_mode;
    parser.payload.sr_policy_payload[0].flow_label_mode = flow_label_mode;
    
    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sr policy add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sr_policy_del,
    hsai_buffer_cli_srv6_sr_policy_del_cmd,
    "hsai buffer srv6 sr-policy del bsid SID",
    "hsai",
    "buffer",
    "srv6",
    "sr-policy",
    "del",
    "bsid",
    "bsid")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t bsid;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&bsid, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sr_policy_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("bsid", bsid, argv[0]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SR_POLICY_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    sal_memcpy(parser.payload.sr_policy_payload[0].bsid, bsid, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sr policy del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sid_end_dt_add,
    hsai_buffer_cli_srv6_sid_end_dt_add_cmd,
    "hsai buffer srv6 sid add type (end.dt4|end.dt6|end.dt46) my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dt4",
    "end.dt6",
    "end.dt46",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[2]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[3], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[4]);

    if(0 == sal_strcmp("end.dt46", argv[0]))
    {
        parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT46;
    }
    else if(0 == sal_strcmp("end.dt6", argv[0]))
    {
        parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT6;
    }
    else if(0 == sal_strcmp("end.dt4", argv[0]))
    {
        parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT4;
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.sid_payload[0].vrf_id = vrfid;
    parser.payload.sid_payload[0].strip_segment_len = strip_segment_len;
    sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sid_end_dx4_add,
    hsai_buffer_cli_srv6_sid_end_dx4_add_cmd,
    "hsai buffer srv6 sid add type end.dx4 my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE adjacent-ip-address A.B.C.D",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dx4",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len",
    "adjacent-ip-address",
    "address")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;
    ip_addr_t adjacent_ip_address;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[2], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[3]);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("adjacent-ip-address", adjacent_ip_address, argv[4]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DX4;
    sal_memcpy(parser.payload.sid_payload[0].nh, &adjacent_ip_address, sizeof(ip_addr_t));
    parser.payload.sid_payload[0].vrf_id = vrfid;
    parser.payload.sid_payload[0].strip_segment_len = strip_segment_len;
    sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sid_end_dx6_add,
    hsai_buffer_cli_srv6_sid_end_dx6_add_cmd,
    "hsai buffer srv6 sid add type end.dx6 my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE adjacent-ip-address X:X::X:X",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "add",
    "type",
    "end.dx6",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "vrfid",
    "vrfid",
    "strip segment len",
    "len",
    "adjacent-ip-address",
    "address")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 vrfid = 0;
    uint8 strip_segment_len;
    ipv6_addr_t adjacent_ip_address;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));
    sal_memset(&adjacent_ip_address, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[2], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[3]);
    CTC_CLI_GET_IPV6_ADDRESS("adjacent-ip-address", adjacent_ip_address, argv[4]);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DX6;
    sal_memcpy(parser.payload.sid_payload[0].nh, adjacent_ip_address, sizeof(ipv6_addr_t));
    parser.payload.sid_payload[0].vrf_id = vrfid;
    parser.payload.sid_payload[0].strip_segment_len = strip_segment_len;
    sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sid_redirect_add,
    hsai_buffer_cli_srv6_sid_redirect_add_cmd,
    "hsai buffer srv6 sid add type redirect my-sid SID sid-mask SID port-index GPORT_ID",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "add",
    "type",
    "redirect",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "port index",
    "port")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 port_index = 0;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("port_index", port_index, argv[2], 0, CTC_MAX_UINT8_VALUE);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;
    parser.payload.sid_payload[0].port = port_index;
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_REDIRECT_PORT;
    sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_srv6_sid_del,
    hsai_buffer_cli_srv6_sid_del_cmd,
    "hsai buffer srv6 sid del my-sid SID sid-mask SID",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "del",
    "my-sid",
    "sid",
    "sid-mask",
    "mask")
{
    int ret = HSAI_E_NONE;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;
    
    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

    CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[1]);
    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_DEL;
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DX6;
    sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_if_set_port_bridge,
    hsai_buffer_cli_if_set_port_bridge_cmd,
    "hsai buffer if add port-index GPORT speed VALUE admin-down VALUE auto-negotiation VALUE duplex VALUE "
    "mtu VALUE stats-en VALUE link-mode bridge link-type (access|trunk) default-vlan VLAN_ID description STRING",
    "hsai",
    "buffer",
    "if",
    "add",
    "port-index",
    "port-index id",
    "speed",
    "speed value",
    "admin-down",
    "admin-down value",
    "auto-negotiation",
    "auto-negotiation value",
    "duplex",
    "duplex value",
    "mtu",
    "mtu value",
    "stats-en",
    "stats-en value",
    "link-mode",
    "link-mode bridge",
    "link-type",
    "access",
    "trunk",
    "default vlan",
    "vlan value",
    "description",
    "string")
{
    int ret = HSAI_E_NONE;
    uint16 port = 0;
    uint8 speed = 0;
    uint8 admin_down = 0;
    uint8 auto_negotiation = 0;
    uint8 duplex = 0;
    uint16 mtu = 0;
    uint8 stats_en = 0;
    uint8 link_type = 0;
    uint16 default_vlan;

    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_port_payload_t) + 8;

    CTC_CLI_GET_UINT16("port", port, argv[0]);
    CTC_CLI_GET_UINT8("speed", speed, argv[1]);
    CTC_CLI_GET_UINT8("admin down", admin_down, argv[2]);
    CTC_CLI_GET_UINT8("auto negotiation", auto_negotiation, argv[3]);
    CTC_CLI_GET_UINT8("duplex", duplex, argv[4]);
    CTC_CLI_GET_UINT16("mtu", mtu, argv[5]);
    CTC_CLI_GET_UINT8("stats en", stats_en, argv[6]);
    if(0 == sal_strcmp("access", argv[7]))
    {
        link_type = 0;
    }
    else if(0 == sal_strcmp("trunk", argv[7]))
    {
        link_type = 1;
    }
    CTC_CLI_GET_UINT16("default vlan", default_vlan, argv[8]);

    sal_memcpy(parser.payload.port_payload[0].description, argv[9], sizeof(parser.payload.port_payload[0].description) - 1);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_PORT_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;

    parser.payload.port_payload[0].port = port;
    parser.payload.port_payload[0].speed = speed;
    parser.payload.port_payload[0].admin_down = admin_down;
    parser.payload.port_payload[0].auto_negotiation = auto_negotiation;
    parser.payload.port_payload[0].duplex = duplex;
    parser.payload.port_payload[0].mtu = sal_htons(mtu);
    parser.payload.port_payload[0].stats_en = stats_en;
    parser.payload.port_payload[0].link_mode = 0;
    parser.payload.port_payload[0].config.bridge_config.link_type = link_type;
    parser.payload.port_payload[0].config.bridge_config.default_vlan = sal_htons(default_vlan);

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% gport %s set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    // set to bridge, destroy tapif
    xnt_tl_tapif_destroy(port, 0);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_buffer_cli_if_set_port_route,
    hsai_buffer_cli_if_set_port_route_cmd,
    "hsai buffer if add port-index GPORT speed VALUE admin-down VALUE auto-negotiation VALUE duplex VALUE "
    "mtu VALUE stats-en VALUE link-mode route vrf-id VRFID description STRING",
    "hsai",
    "buffer",
    "if",
    "add",
    "port-index",
    "port-index id",
    "speed",
    "speed value",
    "admin-down",
    "admin-down value",
    "auto-negotiation",
    "auto-negotiation value",
    "duplex",
    "duplex value",
    "mtu",
    "mtu value",
    "stats-en",
    "stats-en value",
    "link-mode",
    "link-mode route",
    "vrf id",
    "vrf id value",
    "description",
    "string")
{
    int ret = HSAI_E_NONE;
    uint16 port = 0;
    uint8 speed = 0;
    uint8 admin_down = 0;
    uint8 auto_negotiation = 0;
    uint8 duplex = 0;
    uint16 mtu = 0;
    uint8 stats_en = 0;
    uint8 vrf_id = 0;

    xnt_tl_buffer_parser_t parser;
    uint8 *buffer = (uint8 *)&parser;
    uint32 len = 0;
    uint16 crc = 0;
    uint16 frame_len = 0;

    sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

    frame_len = sizeof(xnt_tl_buffer_port_payload_t) + 8;

    CTC_CLI_GET_UINT16("port", port, argv[0]);
    CTC_CLI_GET_UINT8("speed", speed, argv[1]);
    CTC_CLI_GET_UINT8("admin down", admin_down, argv[2]);
    CTC_CLI_GET_UINT8("auto negotiation", auto_negotiation, argv[3]);
    CTC_CLI_GET_UINT8("duplex", duplex, argv[4]);
    CTC_CLI_GET_UINT16("mtu", mtu, argv[5]);
    CTC_CLI_GET_UINT8("stats en", stats_en, argv[6]);
    CTC_CLI_GET_UINT8("vrf id", vrf_id, argv[7]);

    sal_memcpy(parser.payload.port_payload[0].description, argv[8], sizeof(parser.payload.port_payload[0].description) - 1);

    parser.sync_header[0] = 0x49;
    parser.sync_header[1] = 0x96;
    parser.sync_header[2] = 0x02;
    parser.sync_header[3] = 0xd2;
    parser.fixed_unit = sal_htons(0x30c1);
    parser.frame_len = sal_htons(frame_len);
    parser.type = XNT_TL_BUFFER_TYPE_PORT_OP;
    parser.payload_len = sal_htons(1);
    parser.op = XNT_TL_BUFFER_OP_ADD;

    parser.payload.port_payload[0].port = port;
    parser.payload.port_payload[0].speed = speed;
    parser.payload.port_payload[0].admin_down = admin_down;
    parser.payload.port_payload[0].auto_negotiation = auto_negotiation;
    parser.payload.port_payload[0].duplex = duplex;
    parser.payload.port_payload[0].mtu = sal_ntohs(mtu);
    parser.payload.port_payload[0].stats_en = stats_en;
    parser.payload.port_payload[0].link_mode = 1;
    parser.payload.port_payload[0].config.route_config.vrf_id = vrf_id;

    crc = GICREN_CalcCRC16((buffer + 4), frame_len);

    len = frame_len + 6;
    buffer[len - 2] = ((uint8*)&crc)[0];
    buffer[len - 1] = ((uint8*)&crc)[1];

    ret = xnt_tl_write(buffer, len);
    if(ret)
    {
        ctc_cli_out("%% gport %s set failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    // create interface for handling packet to cpu
    if (!admin_down && xnt_tl_tapif_create(port, 0))
    {
        ctc_cli_out("%%  tapif create failed! %s\n");
        return CLI_ERROR;
    }

    if (admin_down)
        xnt_tl_tapif_destroy(port, 0);

    return CLI_SUCCESS;
}
#endif

#ifndef HSAI_XNT_API_CLI
#define HSAI_XNT_API_CLI

#define HSAI_XNT_API_CLI_IF

CTC_CLI(hsai_tapif_cli_set_mac_addr,
        hsai_tapif_cli_set_mac_addr_cmd,
        "hsai tapif port-index VALUE (vlan VLAN_ID|) mac MAC",
        "hsai",
        "tapif",
        "port index",
        "value",
        "subif vlan",
        "vlan id",
        "set mac address",
        "mac address a.g.HHHH.HHHH.HHHH")
{
    uint32 port_index;
    mac_addr_t mac;
    uint16 vlan = 0;
    int ret;

    sal_memset(&mac, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_UINT32_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    if(0 == sal_strncmp("vlan", argv[1], 4))
    {
        CTC_CLI_GET_UINT16_RANGE("vlan_id", vlan, argv[2], 0, CTC_MAX_UINT16_VALUE);
        CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[3]);
    }
    else
    {
        CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[1]);
    }

    ret = xnt_tl_tapif_set_mac_address(port_index, vlan, mac);
    if(ret)
    {
        ctc_cli_out("%% tapif set mac address failed!\n");
        return CLI_ERROR;
    }
    return CLI_SUCCESS;
}

CTC_CLI(hsai_tapif_cli_l3if_set_ipv4,
        hsai_tapif_cli_l3if_set_ipv4_cmd,
        "hsai tapif port-index VALUE ipv4 (add| del) A.B.C.D MASK_LEN",
        "hsai",
        "tapif",
        "port index",
        "value",
        "ipv4",
        "create ipv4",
        "destroy ipv4",
        "ip address, not network segment databse",
        "mask len")
{
    uint32 port_index;
    uint8 mask_len = 0;
    ip_addr_t ip_addr;

    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT32_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON ("ipv4", ip_addr, argv[2]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[3], 0, CTC_MAX_UINT8_VALUE);
    if (0 == sal_strncmp("add", argv[1], 3) && xnt_tl_tapif_add_ip_address(port_index, 0, ip_addr, mask_len))
    {
        ctc_cli_out("%% tapif add ip address failed!\n");
        return CLI_ERROR;
    }

    if (0 == sal_strncmp("del", argv[1], 3))
        xnt_tl_tapif_del_ip_address(port_index, 0, ip_addr, mask_len);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_tapif_cli_l3if_subif_set_ipv4,
        hsai_tapif_cli_l3if_subif_set_ipv4_cmd,
        "hsai tapif port-index VALUE vlan VLAN_ID ipv4 (add| del) A.B.C.D MASK_LEN",
        "hsai",
        "tapif",
        "port index",
        "value",
        "subif vlan",
        "vlan id",
        "ipv4",
        "create ipv4",
        "destroy ipv4",
        "ip address, not network segment databse",
        "mask len")
{
    uint32 port_index;
    uint8 mask_len = 0;
    ip_addr_t ip_addr;
    uint16 vlan;

    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT32_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_UINT16_RANGE("vlan_id", vlan, argv[1], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON ("ipv4", ip_addr, argv[3]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[4], 0, CTC_MAX_UINT8_VALUE);
    if (0 == sal_strncmp("add", argv[2], 3) && xnt_tl_tapif_add_ip_address(port_index, vlan, ip_addr, mask_len))
    {
        ctc_cli_out("%% tapif add subif ip address failed!\n");
        return CLI_ERROR;
    }

    if (0 == sal_strncmp("del", argv[2], 3))
        xnt_tl_tapif_del_ip_address(port_index, vlan, ip_addr, mask_len);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_tapif_cli_l3if_set_ipv6,
        hsai_tapif_cli_l3if_set_ipv6_cmd,
        "hsai tapif port-index VALUE ipv6 (add| del) X:X::X:X MASK_LEN",
        "hsai",
        "tapif",
        "port index",
        "value",
        "ipv6",
        "create ipv6",
        "destroy ipv6",
        "ipv6",
        "mask len")
{
    uint32 port_index;
    ipv6_addr_t ip_addr;
    ipv6_addr_t ip_addr_t;
    uint8 mask_len = 0;

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_addr_t, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT32_RANGE ("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS ("ipv6", ip_addr, argv[2]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[3], 0, CTC_MAX_UINT8_VALUE);
    ip_addr_t[0] = sal_htonl(ip_addr[0]);
    ip_addr_t[1] = sal_htonl(ip_addr[1]);
    ip_addr_t[2] = sal_htonl(ip_addr[2]);
    ip_addr_t[3] = sal_htonl(ip_addr[3]);
    if (0 == sal_strncmp("add", argv[1], 3) && xnt_tl_tapif_add_ipv6_address(port_index, 0, ip_addr_t, mask_len))
    {
        ctc_cli_out("%% tapif add ipv6 address failed!\n");
        return CLI_ERROR;
    }

    if (0 == sal_strncmp("del", argv[1], 3))
        xnt_tl_tapif_del_ipv6_address(port_index, 0, ip_addr_t, mask_len);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_tapif_cli_l3if_subif_set_ipv6,
        hsai_tapif_cli_l3if_subif_set_ipv6_cmd,
        "hsai tapif port-index VALUE vlan VLAN_ID ipv6 (add| del) X:X::X:X MASK_LEN",
        "hsai",
        "tapif",
        "port index",
        "value",
        "subif vlan",
        "vlan id",
        "ipv6",
        "create ipv6",
        "destroy ipv6",
        "ipv6",
        "mask len")
{
    uint32 port_index;
    ipv6_addr_t ip_addr;
    ipv6_addr_t ip_addr_t;
    uint8 mask_len = 0;
    uint16 vlan;

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_addr_t, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT32_RANGE ("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_UINT16_RANGE("vlan_id", vlan, argv[1], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS ("ipv6", ip_addr, argv[3]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[4], 0, CTC_MAX_UINT8_VALUE);
    ip_addr_t[0] = sal_htonl(ip_addr[0]);
    ip_addr_t[1] = sal_htonl(ip_addr[1]);
    ip_addr_t[2] = sal_htonl(ip_addr[2]);
    ip_addr_t[3] = sal_htonl(ip_addr[3]);
    if (0 == sal_strncmp("add", argv[2], 3) && xnt_tl_tapif_add_ipv6_address(port_index, vlan, ip_addr_t, mask_len))
    {
        ctc_cli_out("%% tapif add ipv6 address failed!\n");
        return CLI_ERROR;
    }

    if (0 == sal_strncmp("del", argv[2], 3))
        xnt_tl_tapif_del_ipv6_address(port_index, vlan, ip_addr_t, mask_len);

    return CLI_SUCCESS;
}


#define HSAI_XNT_API_CLI_IF

CTC_CLI(hsai_xnt_api_cli_l3if_create_or_destroy_l3_sub_if,
        hsai_xnt_api_cli_l3if_create_or_destroy_l3_sub_if_cmd,
        "hsai xnt-api sub-if port-index VALUE (create | destroy) vlan VLAN_ID vrf VRFID",
        "hsai",
        "xnt-api",
        "sub interface",
        "interface",
        "port index",
        "create subif",
        "destroy subif",
        "vlan",
        "vlan id",
        "vrf",
        "vrf id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan;
    uint32 port_index;
    uint8 vrf_id;
    xnt_tl_port_info_t port_info;

    sal_memset(&port_info, 0, sizeof(xnt_tl_port_info_t));

    CTC_CLI_GET_UINT32_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_UINT16_RANGE("vlan_id", vlan, argv[2], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT8_RANGE("vrf", vrf_id, argv[3], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("create", argv[1], 6))
    {
        ret = xnt_tl_subif_add(port_index, vlan, vrf_id);
    }
    else if(0 == sal_strncmp("destroy", argv[1], 7))
    {
        ret = xnt_tl_subif_del(port_index, vlan, vrf_id);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% subif add/del failed, no support! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    if(ret)
    {
        ctc_cli_out("%% subif add/del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    // create subif for handling packet to cpu
    if (0 == sal_strncmp("create", argv[1], 6) && xnt_tl_tapif_create(port_index, vlan))
    {
        ctc_cli_out("%% tapif create subif failed!\n");
        return CLI_ERROR;
    }

    if (0 == sal_strncmp("destroy", argv[1], 7))
        xnt_tl_tapif_destroy(port_index, vlan);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_l3if_subif_set_ip_prop,
        hsai_xnt_api_cli_l3if_subif_set_ip_prop_cmd,
        "hsai xnt-api sub-if port-index VALUE vlan VLAN_ID ipv4 (add| del) A.B.C.D MASK_LEN vrf VRFID",
        "hsai",
        "xnt-api",
        "sub interface",
        "interface",
        "port index",
        "vlan",
        "vlan id",
        "ipv4",
        "create ipv4",
        "destroy ipv4",
        "ip address, not network segment databse",
        "mask len",
        "vrf",
        "vrf id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan;
    uint32 port_index;
    ip_addr_t ip_da;
    uint8 vrf_id;
    uint8 mask_len = 0;

    sal_memset(&ip_da, 0, sizeof(ip_addr_t));


    CTC_CLI_GET_UINT32_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_UINT16_RANGE ("vlan_id", vlan, argv[1], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON ("ipv4", ip_da, argv[3]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[4], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT8 ("vrf id", vrf_id, argv[5]);

    if(0 == sal_strncmp("add", argv[2], 3))
    {
        ret = xnt_tl_subif_ip_add_del(port_index, ip_da, mask_len, vlan, vrf_id, TRUE);
    }
    else if(0 == sal_strncmp("del", argv[2], 3))
    {
        ret = xnt_tl_subif_ip_add_del(port_index, ip_da, mask_len, vlan, vrf_id, FALSE);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% subif add/del ip failed, no support! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    if(ret)
    {
        ctc_cli_out("%% subif add/del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_l3if_subif_set_ipv6,
        hsai_xnt_api_cli_l3if_subif_set_ipv6_cmd,
        "hsai xnt-api sub-if port-index VALUE vlan VLAN_ID ipv6 (add| del) X:X::X:X MASK_LEN vrf VRFID",
        "hsai",
        "xnt-api",
        "sub interface",
        "interface",
        "port index",
        "vlan",
        "vlan id",
        "ipv6",
        "create ipv6",
        "destroy ipv6",
        "ipv6",
        "mask len",
        "vrf",
        "vrf id")
{
    int ret = HSAI_E_NONE;
    uint16 vlan;
    uint32 port_index;
    uint8 vrf_id;
    ipv6_addr_t ip_addr;
    ipv6_addr_t ip_addr_t;
    uint8 mask_len = 0;

    sal_memset(&ip_addr, 0, sizeof(ipv6_addr_t));
    sal_memset(&ip_addr_t, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_UINT32_RANGE ("port-index", port_index, argv[0], 0, CTC_MAX_UINT32_VALUE);
    CTC_CLI_GET_UINT16_RANGE ("vlan_id", vlan, argv[1], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS ("ipv6", ip_addr, argv[3]);
    CTC_CLI_GET_UINT8_RANGE ("mask", mask_len, argv[4], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT16_RANGE ("vrfid", vrf_id, argv[5], 0, CTC_MAX_UINT16_VALUE);

    ip_addr_t[0] = sal_ntohl(ip_addr[0]);
    ip_addr_t[1] = sal_ntohl(ip_addr[1]);
    ip_addr_t[2] = sal_ntohl(ip_addr[2]);
    ip_addr_t[3] = sal_ntohl(ip_addr[3]);

    if(0 == sal_strncmp("add", argv[2], 3))
    {
        ret = xnt_tl_subif_ipv6_add_del(port_index, ip_addr_t, vlan, mask_len, vrf_id, TRUE);
    }
    else if(0 == sal_strncmp("del", argv[2], 3))
    {
        ret = xnt_tl_subif_ipv6_add_del(port_index, ip_addr_t, vlan, mask_len, vrf_id, FALSE);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% subif add/del ipv6 failed, no support! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    if(ret)
    {
        ctc_cli_out("%% subif add/del ipv6 failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_l3if_subif_set_mtu,
    hsai_xnt_api_cli_l3if_subif_set_mtu_cmd,
    "hsai xnt-api sub-if port-index VALUE vlan VLAN_ID mtu VALUE",
    "hsai",
    "xnt-api",
    "sub interface",
    "interface",
    "port index",
    "vlan",
    "vlan id",
    "mtu",
    "mtu value")
{
    int ret = HSAI_E_NONE;
    uint16 vlan;
    uint8 port_index;
    uint32 mtu = 0;

    CTC_CLI_GET_UINT8_RANGE("port-index", port_index, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_UINT16_RANGE ("vlan_id", vlan, argv[1], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_UINT32("mtu", mtu, argv[2]);

    ret = xnt_tl_subif_mtu_set(port_index, vlan, mtu);
    if(ret)
    {
        ctc_cli_out("%% subport(port: %d, vlan: %d) mtu(%d) set failed! %s\n", port_index, vlan, mtu, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_l3if_id,
        hsai_xnt_api_cli_show_l3if_id_cmd,
        "hsai xnt-api show sub-if port-index VALUE vlan VLAN_ID",
        "hsai",
        "xnt-api",
        "show",
        "sub interface",
        "port-index",
        "port-index id"
        "vlan",
        "vlan id")
{
    xnt_tl_subif_l3if_t subif_info;
    uint16 vlan;
    uint32 port_index;
    int ret = HSAI_E_NONE;

    sal_memset(&subif_info, 0, sizeof(xnt_tl_subif_l3if_t));

    CTC_CLI_GET_UINT8("port_index", port_index, argv[0]);
    CTC_CLI_GET_UINT16("vlan", vlan, argv[1]);

    ret = xnt_tl_subif_get(port_index, vlan, &subif_info);

    if(CTC_E_NOT_EXIST == ret)
    {
        ctc_cli_out("Subif member: 0\n");
        return CLI_SUCCESS;
    }
    else if(ret)
    {
        ctc_cli_out("%% subif show failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("L3if type:  Sub interface \n");
    ctc_cli_out("Vlan:   %d \n", subif_info.vlan_id);
    ctc_cli_out("Gport:  0x%x \n", subif_info.gport);
    ctc_cli_out("Get l3if id:  %d \n", subif_info.l3ifid);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_replace_dscp_enable,
	hsai_xnt_api_cli_replace_dscp_enable_cmd,
	"hsai xnt-api replace-dscp (enable|disable)",
	"hsai",
	"xnt-api",
	"replace dscp",
	"enable",
	"disable")
{
	int ret = HSAI_E_NONE;
	bool enable = FALSE;

	if (0 == sal_strcmp(argv[0], "enable"))
    {
        enable = TRUE;
    }
    else
    {
        enable = FALSE;
    }

    ret = xnt_tl_replace_dscp_enable(enable);
    if(ret)
    {
        ctc_cli_out("%% replace_dscp_enable failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

	return CLI_SUCCESS;
}


#define HSAI_XNT_API_CLI_SRV6

CTC_CLI(hsai_xnt_api_cli_srv6_sid_redirect_add,
    hsai_xnt_api_cli_srv6_sid_redirect_add_cmd,
    "hsai xnt-api srv6 sid add type redirect my-sid SID sid-mask SID port-index GPORT_ID (vlan VLAN_ID|)",
    "hsai",
    "buffer",
    "srv6",
    "sid",
    "add",
    "type",
    "redirect",
    "my-sid",
    "sid",
    "sid-mask",
    "mask",
    "port index",
    "port",
    "vlan", 
    "vlan id")
{
    int ret = HSAI_E_NONE;
    xnt_tl_srv6_sid_entry_t sid_entry;
    ipv6_addr_t sid;
    ipv6_addr_t sid_mask;
    uint32 port_index = 0;
    uint16 vlan_id = 0;

    sal_memset(&sid_entry, 0, sizeof(xnt_tl_srv6_sid_entry_t));
    sal_memset(&sid, 0, sizeof(ipv6_addr_t));
    sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_mask, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("port_index", port_index, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(5 == argc)
    {
        CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
    }

    sid_entry.type = XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT;
    sal_memcpy(sid_entry.sid, sid, sizeof(ipv6_addr_t));
    sal_memcpy(sid_entry.sid_mask, sid_mask, sizeof(ipv6_addr_t));
    sid_entry.port_index = port_index;
    sid_entry.edit_vlan = vlan_id;

    ret = xnt_tl_srv6_sid_entry_add(&sid_entry);
    if(ret)
    {
         ctc_cli_out("%% srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#define HSAI_XNT_API_CLI_AGG

CTC_CLI(hsai_xnt_api_cli_agg_create,
    hsai_xnt_api_cli_agg_create_cmd,
    "hsai xnt-api agg create tid <1-8>",
    "hsai",
    "xnt-api",
    "link agg",
    "create",
    "tid",
    "1-8")
{
    int ret = HSAI_E_NONE;
    xnt_tl_linkagg_group_t linkagg_group;

    sal_memset(&linkagg_group, 0, sizeof(xnt_tl_linkagg_group_t));

    CTC_CLI_GET_UINT8("tid", linkagg_group.tid, argv[0]);

    ret = xnt_tl_linkagg_group_create(&linkagg_group);
    if(ret)
    {
        ctc_cli_out("%% xnt api linkagg create set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("tid: %d port-index is %d\n", linkagg_group.tid, linkagg_group.port_index);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_agg_destroy,
    hsai_xnt_api_cli_agg_destroy_cmd,
    "hsai xnt-api agg destroy tid <1-8>",
    "hsai",
    "xnt-api",
    "link agg",
    "destroy",
    "tid",
    "1-8")
{
    int ret = HSAI_E_NONE;
    uint8 tid;
    CTC_CLI_GET_UINT8("tid", tid, argv[0]);

    ret = xnt_tl_linkagg_group_destroy(tid);
    if(ret)
    {
        ctc_cli_out("%% xnt api linkagg destroy set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_agg_member_add,
    hsai_xnt_api_cli_agg_member_add_cmd,
    "hsai xnt-api agg tid <1-8> member add port-index GPORT",
    "hsai",
    "xnt-api",
    "link agg",
    "tid",
    "1-8",
    "member",
    "add",
    "port-index",
    "port id")
{
    int ret = HSAI_E_NONE;
    uint8 tid;
    uint8 port_index;

    CTC_CLI_GET_UINT8("tid", tid, argv[0]);
    CTC_CLI_GET_UINT8("port index", port_index, argv[1]);

    ret = xnt_tl_linkagg_group_add_port(tid, port_index);
    if(ret)
    {
        ctc_cli_out("%% xnt api linkagg member add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_agg_member_del,
    hsai_xnt_api_cli_agg_member_del_cmd,
    "hsai xnt-api agg tid <1-8> member del port-index GPORT",
    "hsai",
    "xnt-api",
    "link agg",
    "tid",
    "1-8",
    "member",
    "del",
    "port-index",
    "port id")
{
    int ret = HSAI_E_NONE;
    uint8 tid;
    uint8 port_index;

    CTC_CLI_GET_UINT8("tid", tid, argv[0]);
    CTC_CLI_GET_UINT8("port index", port_index, argv[1]);

    ret = xnt_tl_linkagg_group_remove_port(tid, port_index);
    if(ret)
    {
        ctc_cli_out("%% xnt api linkagg member del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_agg_load_balance_set,
    hsai_xnt_api_cli_agg_load_balance_set_cmd,
//    "hsai xnt-api agg tid <1-8> load-balance-mode (dst-mac|src-mac|ipv4-ip|ipv6-ip)",
    "hsai xnt-api agg load-balance-mode (dst-mac|src-mac|src-dst-mac|ipsa|ipda|ip-sa-da|ipv6-flow-label|l3protocol|l4 (src-port|dst-port))",
    "hsai",
    "xnt-api",
    "link agg",
//    "tid",
//    "1-8",
    "load balance",
    "dst mac",
    "src mac",
    "src dst mac",
    "ipsa",
    "ipda",
    "ip-sa and ip-da",
    "add ipv6 flow label into linkagg hash",
    "Add l3protocol into linkagg hash",
    "Layer4",
    "Add layer4 src port into linkagghash",
    "Add dst port into linkagg hash")
{
    int ret = HSAI_E_NONE;
    xnt_tl_agg_load_balance_t load_balance;

//    CTC_CLI_GET_UINT8("tid", tid, argv[0]);

    if(0 == sal_strcmp(argv[0], "dst-mac"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_DST_MAC;
    }
    else if(0 == sal_strcmp(argv[0], "src-mac"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_SRC_MAC;
    }
    else if(0 == sal_strcmp(argv[0], "src-dst-mac"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_SRC_DST_MAC;
    }
    else if(0 == sal_strcmp(argv[0], "ipsa"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_SRC_IP;
    }
    else if(0 == sal_strcmp(argv[0], "ipda"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_DST_IP;
    }
    else if(0 == sal_strcmp(argv[0], "ip-sa-da"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_SRC_DST_IP;
    }
    else if(0 == sal_strcmp(argv[0], "ipv6-flow-label"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_IPv6_FLOW_LABEL;
    }
    else if(0 == sal_strcmp(argv[0], "l3protocol"))
    {
        load_balance = XNT_TL_AGG_LOAD_BALANCE_L3PROTOCOL;
    }
    else if(0 == sal_strncmp("l4", argv[0], 2))
    {
        if(0 == sal_strncmp("src-port", argv[1], 8))
        {
            load_balance = XNT_TL_AGG_LOAD_BALANCE_l4_SRC_PORT;
        }
        else if(0 == sal_strncmp("dst-port", argv[1], 8))
        {
            load_balance = XNT_TL_AGG_LOAD_BALANCE_l4_DST_PORT;
        }
    }

    ret = xnt_tl_linkagg_group_global_load_balance_set(load_balance);
    if(ret)
    {
        ctc_cli_out("%% xnt api agg load balance set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_agg_mtu_set,
    hsai_xnt_api_cli_agg_mtu_set_cmd,
    "hsai xnt-api agg tid <1-8> mtu VALUE",
    "hsai",
    "xnt-api",
    "link agg",
    "tid",
    "1-8",
    "mtu",
    "mtu value")
{
    int ret = HSAI_E_NONE;
    uint8 tid = 0;
    uint32 mtu = 0;

    CTC_CLI_GET_UINT8("tid", tid, argv[0]);
    CTC_CLI_GET_UINT32("mtu", mtu, argv[1]);

    ret = xnt_tl_linkagg_group_mtu_set(tid, mtu);
    if(ret)
    {
        ctc_cli_out("%% xnt api agg(%d) mtu(%d) set failed! %s\n", tid, mtu, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#define HSAI_XNT_API_CLI_FIB

CTC_CLI(hsai_xnt_api_cli_ipuc_ipv4_fib_to_cpu_add,
    hsai_xnt_api_cli_ipuc_ipv4_fib_to_cpu_add_cmd,
    "hsai xnt-api ipuc ipv4 add fib vrf VRFID A.B.C.D MASK_LEN (redirct-to-cpu | nh-addr A.B.C.D copy-to-cpu)",
    "hsai",
    "xnt api",
    "ipuc",
    "ipv4",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "redirct to cpu",
    "nexthop address",
    "copy to cpu")
{
    int ret = HSAI_E_NONE;
    xnt_tl_ipv4_fib_entry_t fib_entry;

    sal_memset(&fib_entry, 0, sizeof(xnt_tl_ipv4_fib_entry_t));

    fib_entry.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
    CTC_CLI_GET_UINT16_RANGE("vrfid", fib_entry.vrf, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", fib_entry.ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", fib_entry.masklen, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strcmp("redirct-to-cpu", argv[3]))
    {
        HSAI_SET_FLAG(fib_entry.flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU);
    }
    else if(0 == sal_strcmp("nh-addr", argv[3]))
    {
        CTC_CLI_GET_IPV4_ADDRESS("nh-addr", fib_entry.u.nh_addr, argv[4]);
        HSAI_SET_FLAG(fib_entry.flag, XNT_TL_FIB_FLAG_COPY_TO_CPU);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% ipuc ipv4 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv4_fib_add(&fib_entry);
    if(ret)
    {
        ctc_cli_out("%% ipuc ipv4 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_ipuc_ipv6_fib_to_cpu_add,
    hsai_xnt_api_cli_ipuc_ipv6_fib_to_cpu_add_cmd,
    "hsai xnt-api ipuc ipv6 add fib vrf VRFID X:X::X:X MASK_LEN (redirct-to-cpu | nh-addr X:X::X:X copy-to-cpu)",
    "hsai",
    "xnt api",
    "ipuc",
    "ipv6",
    "add",
    "fib",
    "vrf",
    "vrfid",
    "ip da",
    "mask len",
    "redirct to cpu",
    "nh address",
    "ipv6 address",
    "copy to cpu")
{
    int ret = HSAI_E_NONE;
    xnt_tl_ipv6_fib_entry_t fib_entry;

    sal_memset(&fib_entry, 0 , sizeof(xnt_tl_ipv6_fib_entry_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", fib_entry.vrf, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", fib_entry.ipv6_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", fib_entry.masklen, argv[2], 0, CTC_MAX_UINT8_VALUE);

    if(0 == sal_strncmp("redirct-to-cpu", argv[3], 7))
    {
        HSAI_SET_FLAG(fib_entry.flag, XNT_TL_FIB_FLAG_REDIRECT_TO_CPU);
    }
    else if(0 == sal_strncmp("nh-addr", argv[3], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS_HTONL("nh-addr", fib_entry.u.nh_addr, argv[4]);
        HSAI_SET_FLAG(fib_entry.flag, XNT_TL_FIB_FLAG_COPY_TO_CPU);
    }
    else
    {
        ret = HSAI_E_NOT_SUPPORT;
        ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv6_fib_add(&fib_entry);
    if(ret)
    {
        ctc_cli_out("%% ipuc ipv6 fib add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#define HSAI_XNT_API_CLI_IPV6_BFD

int hsai_bfd_cli_ipv6_bfd_session_add(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv, uint32_t local_flag)
{
    int ret = HSAI_E_NONE;
    uint8 index = 0;
    xnt_tl_ipv6_bfd_session_t session_info;

    sal_memset(&session_info, 0, sizeof(xnt_tl_ipv6_bfd_session_t));

    /* add defult value. */
    session_info.desired_min_tx_interval = 20;
    session_info.local_detect_mult = 3;
    session_info.required_min_rx_interval = 20;
    session_info.remote_detect_mult = 3;

    session_info.local_state = XNT_TL_BFD_STATE_DOWN;
    session_info.remote_state = XNT_TL_BFD_STATE_DOWN;
    session_info.ttl = 255;

    if (HSAI_FLAG_ISSET(local_flag, XNT_TL_BFD_LOCAL_FLAG_SBFD_INITIATOR))
    {
        HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_SBFD_INITIATOR);
        CTC_CLI_GET_UINT16_RANGE("bfd src port", session_info.bfd_src_port, argv[5], 49152, 65535);
    }
    else if (HSAI_FLAG_ISSET(local_flag, XNT_TL_BFD_LOCAL_FLAG_SBFD_REFLECT))
    {
        HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_SBFD_REFLECT);
        HSAI_SET_FLAG(session_info.remote_flag, XNT_TL_BFD_REMOTE_FLAG_SBFD_REFLECT);
        session_info.nh_type = XNT_TL_BFD_NH_TYPE_REFLECT;
    }
    else
    {
        CTC_CLI_GET_UINT16_RANGE("bfd src port", session_info.bfd_src_port, argv[5], 49152, 65535);
    }

    CTC_CLI_GET_UINT32("local discr", session_info.local_discr, argv[0]);
    CTC_CLI_GET_UINT32("remote discr", session_info.remote_discr, argv[1]);

    CTC_CLI_GET_UINT8("vrf id", session_info.vrf_id, argv[2]);

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip sa", session_info.ipv6_sa, argv[3]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", session_info.ipv6_da, argv[4]);

    index = CTC_CLI_GET_ARGC_INDEX("desired-tx-interval");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT16("desired tx interval", session_info.desired_min_tx_interval, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("local-detect-mult");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("local-detect-mult", session_info.local_detect_mult, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("local-diag");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("local-diag", session_info.local_diag, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("local-state");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("local-state", session_info.local_state, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("required-rx-interval");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT16("required-rx-interval", session_info.required_min_rx_interval, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("remote-detect-mult");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("remote-detect-mult", session_info.remote_detect_mult, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("remote-diag");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("remote-diag", session_info.remote_diag, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("remote-state");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("remote-state", session_info.remote_state, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ttl");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("ttl", session_info.ttl, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("cos");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8_RANGE("cos", session_info.cos, argv[index + 1], 0, 7);
    }

    index = CTC_CLI_GET_ARGC_INDEX("local-en");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_SESSION_EN);
    }

    index = CTC_CLI_GET_ARGC_INDEX("remote-en");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(session_info.remote_flag, XNT_TL_BFD_REMOTE_FLAG_SESSION_EN);
    }

    index = CTC_CLI_GET_ARGC_INDEX("cc-en");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_CC_EN);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ip-da-is-bsid");
    if (0xFF != index)
    {
        session_info.nh_type = XNT_TL_BFD_NH_TYPE_SR_POLICY;
        index = CTC_CLI_GET_ARGC_INDEX("strip-seg-len");
        if (0xFF != index)
        {
            CTC_CLI_GET_UINT8_RANGE("strip-seg-len", session_info.strip_seg_len, argv[index + 1], 0, 8);
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("single-hop");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_IP_SINGLE_HOP);
    }

    ret = xnt_tl_bfd_ipv6_session_add(&session_info);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

int hsai_bfd_cli_ipv6_bfd_session_update(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv)
{
    uint32 ret = HSAI_E_NONE;
    uint8 index = 0;
    xnt_tl_ipv6_bfd_session_update_t session_update_info;

    sal_memset(&session_update_info, 0, sizeof(xnt_tl_ipv6_bfd_session_update_t));

    session_update_info.is_local = TRUE;

    CTC_CLI_GET_UINT32("local-discr", session_update_info.local_discr, argv[0]);

    index = CTC_CLI_GET_ARGC_INDEX("session-en");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_SESSION_EN;
        if (0 == sal_strcmp(argv[index + 1], "enable"))
        {
            session_update_info.update_value = 1;
        }
        else
        {
            session_update_info.update_value = 0;
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("cc-en");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_CC_EN;
        if (0 == sal_strcmp(argv[index + 1], "enable"))
        {
            session_update_info.update_value = 1;
        }
        else
        {
            session_update_info.update_value = 0;
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("session-on-cpu");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_SESSION_ON_CPU;
        if (0 == sal_strcmp(argv[index + 1], "enable"))
        {
            session_update_info.update_value = 1;
        }
        else
        {
            session_update_info.update_value = 0;
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("tx-cos");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_COS_EXP;
        CTC_CLI_GET_UINT8("tx-cos", session_update_info.update_value, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("diag");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_DIAG;
        CTC_CLI_GET_UINT8("diag", session_update_info.update_value, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("state");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_STATE;
        CTC_CLI_GET_UINT8("state", session_update_info.update_value, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("actual-tx-timer");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_ACTUAL_TX_TIMER;
        CTC_CLI_GET_UINT16_RANGE("actual-tx-timer", session_update_info.tx_min_interval, argv[index + 1], 1, 1023);
    }

    ret = xnt_tl_bfd_ipv6_session_set(&session_update_info);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

int hsai_bfd_cli_ipv6_bfd_session_update_interval(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv)
{
    uint32 ret = HSAI_E_NONE;
    uint8 index = 0;
    xnt_tl_ipv6_bfd_session_update_t session_update_info;

    sal_memset(&session_update_info, 0, sizeof(xnt_tl_ipv6_bfd_session_update_t));

    session_update_info.is_local = TRUE;

    CTC_CLI_GET_UINT32("local-discr", session_update_info.local_discr, argv[0]);

    index = CTC_CLI_GET_ARGC_INDEX("tx-timer");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_TIMER;
        CTC_CLI_GET_UINT16_RANGE("Min Tx Interval", session_update_info.tx_min_interval, argv[index + 1], 0, CTC_MAX_UINT16_VALUE);
        CTC_CLI_GET_UINT8_RANGE("Detect mul", session_update_info.tx_detect_mult, argv[index + 2], 0, CTC_MAX_UINT8_VALUE);
    }

    index = CTC_CLI_GET_ARGC_INDEX("tx-rx-timer");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_TX_RX_TIMER;
        CTC_CLI_GET_UINT16_RANGE("Min Tx Interval", session_update_info.tx_min_interval, argv[index + 1], 0, CTC_MAX_UINT16_VALUE);
        CTC_CLI_GET_UINT8_RANGE("Detect mul", session_update_info.tx_detect_mult, argv[index + 2], 0, CTC_MAX_UINT8_VALUE);
        CTC_CLI_GET_UINT16_RANGE("Min Rx Interval", session_update_info.rx_min_interval, argv[index + 3], 0, CTC_MAX_UINT16_VALUE);
        CTC_CLI_GET_UINT8_RANGE("Detect mul", session_update_info.rx_detect_mult, argv[index + 4], 0, CTC_MAX_UINT8_VALUE);
    }

    ret = xnt_tl_bfd_ipv6_session_set(&session_update_info);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

int hsai_bfd_cli_ipv6_bfd_session_update_remote(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv)
{
    uint32 ret = HSAI_E_NONE;
    uint8 index = 0;
    xnt_tl_ipv6_bfd_session_update_t session_update_info;

    sal_memset(&session_update_info, 0, sizeof(xnt_tl_ipv6_bfd_session_update_t));

    session_update_info.is_local = FALSE;

    CTC_CLI_GET_UINT32("local-discr", session_update_info.local_discr, argv[0]);

    index = CTC_CLI_GET_ARGC_INDEX("session-en");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_REMOTE_UPDATE_TYPE_SESSION_EN;
        if (0 == sal_strcmp(argv[index + 1], "enable"))
        {
            session_update_info.update_value = 1;
        }
        else
        {
            session_update_info.update_value = 0;
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("state");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_REMOTE_UPDATE_TYPE_STATE;
        CTC_CLI_GET_UINT8("state", session_update_info.update_value, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("discr");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_REMOTE_UPDATE_TYPE_DISCR;
        CTC_CLI_GET_UINT32("discr", session_update_info.update_value, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("actual-rx-timer");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_REMOTE_UPDATE_TYPE_ACTUAL_RX_TIMER;
        CTC_CLI_GET_UINT16_RANGE("actual-rx-timer", session_update_info.rx_min_interval, argv[index + 1], 1, 1023);
    }

    index = CTC_CLI_GET_ARGC_INDEX("rx-timer");
    if (0xFF != index)
    {
        session_update_info.update_type = XNT_TL_BFD_REMOTE_UPDATE_TYPE_RX_TIMER;
        CTC_CLI_GET_UINT16_RANGE("Min Rx Interval", session_update_info.rx_min_interval, argv[index + 1], 0, CTC_MAX_UINT16_VALUE);
        CTC_CLI_GET_UINT8_RANGE("Detect mul", session_update_info.rx_detect_mult, argv[index + 2], 0, CTC_MAX_UINT8_VALUE);
    }

    ret = xnt_tl_bfd_ipv6_session_set(&session_update_info);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

int hsai_bfd_cli_ipv6_bfd_session_update_frr(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv, uint32_t update_type)
{
    uint32 ret = HSAI_E_NONE;
    xnt_tl_ipv6_bfd_session_update_t session_update_info;

    sal_memset(&session_update_info, 0, sizeof(xnt_tl_ipv6_bfd_session_update_t));

    session_update_info.update_type = update_type;

    CTC_CLI_GET_UINT32("local discr", session_update_info.local_discr, argv[0]);
    CTC_CLI_GET_UINT32("frr-session", session_update_info.update_value, argv[1]);

    ret = xnt_tl_bfd_ipv6_session_frr_set(&session_update_info);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_add,
    hsai_xnt_api_cli_bfd_ipv6_session_add_cmd,
    "hsai xnt-api bfd add ipv6 local-discr MY_DISCR remote-discr YOUR_DISCR vrf-id VRF_ID ipv6-sa X:X::X:X ipv6-da X:X::X:X bfd-src-port SRC_PORT "
    "(desired-tx-interval <1-1023>|) (local-detect-mult <1-15>|) (local-diag value|) (local-state value|) "
    "(required-rx-interval <1-1023>|) (remote-detect-mult <1-15>|) (remote-diag value|) (remote-state value|) (local-en|) (remote-en|) (cc-en|)"
    "(cos <0-7>|) (ttl <1-255>|) (single-hop |) "
    "(ip-da-is-bsid strip-seg-len <0-8>|)"
    ,
    "hsai",
    "xnt api",
    "bfd",
    "add",
    "ipv6",
    "local discr",
    "my discr",
    "remote discr",
    "your discr",
    "vrf id",
    "vrf id",
    "ipv6 sa",
    "ipv6 sa address",
    "ipv6 da",
    "ipv6 da address",
    "bfd src port",
    "<49152-65535>",
    "descried tx interval",
    "value",
    "local detect mult",
    "value",
    "local diag",
    "value",
    "local state",
    "value",
    "required rx interval",
    "value",
    "remote detect mult",
    "value",
    "remote diag",
    "value",
    "remote state",
    "value",
    "local en",
    "remote en",
    "cc en",
    "cos",
    "cos value",
    "ttl",
    "ttl value",
    "single hop bfd",
    "ip da is bsid",
    "strip-seg-len",
    "strip seg len"
    )
{
    return hsai_bfd_cli_ipv6_bfd_session_add(self, vty, argc, argv, 0);
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_local_set,
    hsai_xnt_api_cli_bfd_ipv6_session_local_set_cmd,
    "hsai xnt-api bfd update local-discr MY_DISCR update-local ((session-en|cc-en|session-on-cpu) (enable|disable) | "
    "tx-cos <0-7> | diag <0-9> | state <0-3> | actual-tx-timer MIN_INTERVAL)",
    "hsai",
    "xnt-api",
    "bfd",
    "update",
    "local-discr",
    "local discr value",
    "update local",
    "session enable",
    "continue check enable",
    "match session to cpu",
    "enable",
    "disable",
    "tx cos",
    "cos value",
    "diag",
    "diag value (refer to xnt_tl_bfd_diag_t)",
    "bfd session state",
    "0:admin down, 1:down, 2:init, 3:up",
    "actual tx timer",
    "tx min interval")
{
    return hsai_bfd_cli_ipv6_bfd_session_update(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_local_tx_timer_set,
    hsai_xnt_api_cli_bfd_ipv6_session_local_tx_timer_set_cmd,
    "hsai xnt-api bfd update local-discr MY_DISCR update-local (tx-timer MIN_INTERVAL DETECT_MULT | tx-rx-timer TX_INTERVAL DETECT_MULT RX_INTERVAL DETECT_MULT)",
    "hsai",
    "xnt-api",
    "bfd",
    "update",
    "local-discr",
    "local discr value",
    "update local",
    "tx timer",
    "tx min interval",
    "tx detect mult",
    "tx rx timer",
    "tx interval",
    "tx detect mult",
    "tx interval",
    "detect mult")
{
    return hsai_bfd_cli_ipv6_bfd_session_update_interval(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_frr_session_add,
    hsai_xnt_api_cli_bfd_ipv6_session_frr_session_add_cmd,
    "hsai xnt-api bfd update local-discr MY_DISCR add frr-session SESSION",
    "hsai",
    "xnt-api",
    "bfd",
    "update",
    "local-discr",
    "local discr value",
    "add",
    "frr-session",
    "frr-session value")
{
    return hsai_bfd_cli_ipv6_bfd_session_update_frr(self, vty, argc, argv, XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_ADD);
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_frr_session_del,
    hsai_xnt_api_cli_bfd_ipv6_session_frr_session_del_cmd,
    "hsai xnt-api bfd update local-discr MY_DISCR del frr-session SESSION",
    "hsai",
    "xnt-api",
    "bfd",
    "update",
    "local-discr",
    "local discr value",
    "del",
    "frr-session",
    "frr-session value")
{
    return hsai_bfd_cli_ipv6_bfd_session_update_frr(self, vty, argc, argv, XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_DEL);
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_remote_set,
    hsai_xnt_api_cli_bfd_ipv6_session_remote_set_cmd,
    "hsai xnt-api bfd update local-discr MY_DISCR update-remote (session-en (enable|disable) | state <0-3> | discr MY_DISCR | actual-rx-timer MIN_INTERVAL | rx-timer MIN_INTERVAL DETECT_MULT)",
    "hsai",
    "xnt-api",
    "bfd",
    "update",
    "local-discr",
    "local discr value",
    "update local",
    "session enable",
    "enable",
    "disable",
    "bfd session state",
    "0:admin down, 1:down, 2:init, 3:up",
    "remote discr",
    "remote discr value",
    "actual rx timer",
    "rx min interval",
    "rx timer",
    "rx min interval",
    "rx detect mult")
{
    return hsai_bfd_cli_ipv6_bfd_session_update_remote(self, vty, argc, argv);
}


int hsai_bfd_cli_ipv6_bfd_session_del(ctc_cmd_element_t * self, ctc_vti_t * vty, int argc, char ** argv)
{
    uint32 local_discr;
    uint32 ret = HSAI_E_NONE;

    CTC_CLI_GET_UINT32("local discr", local_discr, argv[0]);

    ret = xnt_tl_bfd_ipv6_session_del(local_discr);
    if(ret)
    {
         ctc_cli_out("%% bfd ipv6 session del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_bfd_ipv6_session_del,
    hsai_xnt_api_cli_bfd_ipv6_session_del_cmd,
    "hsai xnt-api bfd del ipv6 local-discr MY_DISCR",
    "hsai",
    "xnt api",
    "bfd",
    "del",
    "ipv6",
    "local discr",
    "my discr")
{
    return hsai_bfd_cli_ipv6_bfd_session_del(self, vty, argc, argv);
}

#define HSAI_XNT_API_CLI_IPV6_SBFD

CTC_CLI(hsai_xnt_api_cli_sbfd_session_add,
    hsai_xnt_api_cli_sbfd_session_add_cmd,
    "hsai sbfd initiator add ipv6 local-discr MY_DISCR remote-discr YOUR_DISCR vrf-id VRF_ID ipv6-sa X:X::X:X ipv6-da X:X::X:X bfd-src-port SRC_PORT "
    "(desired-tx-interval <1-1023>|) (local-detect-mult <1-15>|) (local-diag VALUE|) (local-state VALUE|) "
    "(required-rx-interval <1-1023>|) (remote-detect-mult <1-15>|) (remote-diag VALUE|) (remote-state VALUE|) (local-en|) (remote-en|) (cc-en|)"
    "(cos <0-7>|) (ttl <1-255>|) (single-hop |) "
    "(ip-da-is-bsid strip-seg-len <0-8>|)"
    ,
    "hsai",
    "sbfd",
    "initiator",
    "add",
    "ipv6",
    "local discr",
    "my discr",
    "remote discr",
    "your discr",
    "vrf id",
    "vrf id",
    "ipv6 sa",
    "ipv6 sa address",
    "ipv6 da",
    "ipv6 da address",
    "bfd src port",
    "<49152-65535>",
    "descried tx interval",
    "value",
    "local detect mult",
    "value",
    "local diag",
    "value",
    "local state",
    "value",
    "required rx interval",
    "value",
    "remote detect mult",
    "value",
    "remote diag",
    "value",
    "remote state",
    "value",
    "local en",
    "remote en",
    "cc en",
    "cos",
    "cos value",
    "ttl",
    "ttl value",
    "single hop bfd",
    "ip da is bsid",
    "strip-seg-len",
    "strip seg len"
    )
{
    return hsai_bfd_cli_ipv6_bfd_session_add(self, vty, argc, argv, XNT_TL_BFD_LOCAL_FLAG_SBFD_INITIATOR);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_reflect_session_add,
    hsai_xnt_api_cli_sbfd_reflect_session_add_cmd,
    "hsai sbfd reflect add ipv6 local-discr MY_DISCR remote-discr YOUR_DISCR vrf-id VRF_ID ipv6-sa X:X::X:X ipv6-da X:X::X:X "
    "(desired-tx-interval <1-1023>|) (local-detect-mult <1-15>|) (local-diag VALUE|) (local-state VALUE|) "
    "(required-rx-interval <1-1023>|) (remote-detect-mult <1-15>|) (remote-diag VALUE|) (remote-state VALUE|) (local-en|) (remote-en|)"
    "(cos <0-7>|) (ttl <1-255>|) (single-hop |) "
    "(ip-da-is-bsid strip-seg-len <0-8>|)"
     ,
    "hsai",
    "sbfd",
    "reflect",
    "add",
    "ipv6",
    "local discr",
    "my discr",
    "remote discr",
    "your discr",
    "vrf id",
    "vrf id",
    "ipv6 sa",
    "ipv6 sa address",
    "ipv6 da",
    "ipv6 da address",
    "descried tx interval",
    "value",
    "local detect mult",
    "value",
    "local diag",
    "value",
    "local state",
    "value",
    "required rx interval",
    "value",
    "remote detect mult",
    "value",
    "remote diag",
    "value",
    "remote state",
    "value",
    "local en",
    "remote en",
    "cos",
    "cos value",
    "ttl",
    "ttl value",
    "single hop bfd",
    "ip da is bsid",
    "strip-seg-len",
    "strip seg len"
    )
{
    return hsai_bfd_cli_ipv6_bfd_session_add(self, vty, argc, argv, XNT_TL_BFD_LOCAL_FLAG_SBFD_REFLECT);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_ipv6_session_local_set,
	hsai_xnt_api_cli_sbfd_ipv6_session_local_set_cmd,
	"hsai sbfd update local-discr MY_DISCR update-local ((session-en|cc-en) (enable|disable) | "
	"tx-cos <0-7> | diag <0-9> | state <0-3> | actual-tx-timer MIN_INTERVAL)",
	"hsai",
	"sbfd",
	"update",
	"local-discr",
	"local discr value",
	"update local",
	"session enable",
	"continue check enable",
	"enable",
	"disable",
	"tx cos",
	"cos value",
	"diag",
	"diag value (refer to xnt_tl_bfd_diag_t)",
	"bfd session state",
	"0:admin down, 1:down, 2:init, 3:up",
	"actual tx timer",
	"tx min interval")
{
	return hsai_bfd_cli_ipv6_bfd_session_update(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_ipv6_session_local_tx_timer_set,
	hsai_xnt_api_cli_sbfd_ipv6_session_local_tx_timer_set_cmd,
	"hsai sbfd update local-discr MY_DISCR update-local (tx-timer MIN_INTERVAL DETECT_MULT | tx-rx-timer TX_INTERVAL DETECT_MULT RX_INTERVAL DETECT_MULT)",
	"hsai",
	"sbfd",
	"update",
	"local-discr",
	"local discr value",
	"update local",
	"tx timer",
	"tx min interval",
	"tx detect mult",
	"tx rx timer",
	"tx interval",
	"tx detect mult",
	"tx interval",
	"detect mult")
{
	return hsai_bfd_cli_ipv6_bfd_session_update_interval(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_ipv6_session_remote_set,
	hsai_xnt_api_cli_sbfd_ipv6_session_remote_set_cmd,
	"hsai sbfd update local-discr MY_DISCR update-remote (session-en (enable|disable) | state <0-3> | discr MY_DISCR | actual-rx-timer MIN_INTERVAL | rx-timer MIN_INTERVAL DETECT_MULT)",
	"hsai",
	"sbfd",
	"update",
	"local-discr",
	"local discr value",
	"update local",
	"session enable",
	"enable",
	"disable",
	"bfd session state",
	"0:admin down, 1:down, 2:init, 3:up",
	"remote discr",
	"remote discr value",
	"actual rx timer",
	"rx min interval",
	"rx timer",
	"rx min interval",
	"rx detect mult")
{
	return hsai_bfd_cli_ipv6_bfd_session_update_remote(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_add,
	hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_add_cmd,
	"hsai sbfd update local-discr MY_DISCR add frr-session SESSION",
	"hsai",
	"sbfd",
	"update",
	"local-discr",
	"local discr value",
	"add",
	"frr-session",
	"frr-session value")
{
	return hsai_bfd_cli_ipv6_bfd_session_update_frr(self, vty, argc, argv, XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_ADD);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_del,
	hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_del_cmd,
	"hsai sbfd update local-discr MY_DISCR del frr-session SESSION",
	"hsai",
	"sbfd",
	"update",
	"local-discr",
	"local discr value",
	"del",
	"frr-session",
	"frr-session value")
{
	return hsai_bfd_cli_ipv6_bfd_session_update_frr(self, vty, argc, argv, XNT_TL_BFD_LOCAL_UPDATE_TYPE_FRR_DEL);
}

CTC_CLI(hsai_xnt_api_cli_sbfd_session_del,
	hsai_xnt_api_cli_sbfd_session_del_cmd,
	"hsai sbfd del ipv6 local-discr MY_DISCR",
	"hsai",
	"sbfd",
	"del",
	"ipv6",
	"local discr",
	"my discr")
{
	return hsai_bfd_cli_ipv6_bfd_session_del(self, vty, argc, argv);
}


#define HSAI_XNT_API_CLI_CPU_TRAFFIC

CTC_CLI(hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_add,
    hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_add_cmd,
    "hsai xnt-api cpu-traffic add l2hdr-proto port-index GPORT eth-type L2_HDR_PROTO "
    "action-type (forward|copy-to-cpu|redirect-to-cpu|discard)",
    "hsai",
    "xnt-api",
    "cpu-traffic",
    "add",
    "l2hdr-proto",
    "port-index",
    "port index value",
    "eth-type",
    "eth-type value",
    "action type",
    "forward",
    "copy to cpu",
    "redirect to cpu",
    "discart")
{
    int ret = HSAI_E_NONE;
    xnt_tl_cpu_traffic_port_config_t config;
    uint32 index = 0xFF;

    sal_memset(&config, 0, sizeof(xnt_tl_cpu_traffic_port_config_t));

    CTC_CLI_GET_UINT32("port-index", config.port_index, argv[0]);
    CTC_CLI_GET_UINT32("l2hdr-proto", config.l2hdr_proto, argv[1]);

    index = CTC_CLI_GET_ARGC_INDEX("forward");
    if (0xFF != index)
    {
        config.action = XNT_TL_L2PDU_ACTION_TYPE_FWD;
    }

    index = CTC_CLI_GET_ARGC_INDEX("copy-to-cpu");
    if (0xFF != index)
    {
        config.action = XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU;
    }

    index = CTC_CLI_GET_ARGC_INDEX("redirect-to-cpu");
    if (0xFF != index)
    {
        config.action = XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU;
    }

    index = CTC_CLI_GET_ARGC_INDEX("discard");
    if (0xFF != index)
    {
        config.action = XNT_TL_L2PDU_ACTION_TYPE_DISCARD;
    }

    ret = xnt_tl_cpu_traffic_l2hdr_proto_port_action_add(&config);
    if(ret)
    {
        ctc_cli_out("%% xnt api cpu-traffic l2hdr-proto add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_del,
    hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_del_cmd,
    "hsai xnt-api cpu-traffic del l2hdr-proto port-index GPORT eth-type L2_HDR_PROTO",
    "hsai",
    "xnt-api",
    "cpu-traffic",
    "del",
    "l2hdr-proto",
    "port-index",
    "port index value",
    "eth-type",
    "eth-type value")
{
    int ret = HSAI_E_NONE;
    uint8 port_index;
    uint32 l2hdr_proto;

    CTC_CLI_GET_UINT32("port-index", port_index, argv[0]);
    CTC_CLI_GET_UINT32("l2hdr-proto", l2hdr_proto, argv[1]);

    ret = xnt_tl_cpu_traffic_l2hdr_proto_port_action_del(port_index, l2hdr_proto);
    if(ret)
    {
        ctc_cli_out("%% xnt api cpu-traffic l2hdr-proto del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_add,
    hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_add_cmd,
    "hsai xnt-api cpu-traffic add l2hdr-proto L2_HDR_PROTO reasson <0-15>",
    "hsai",
    "xnt-api",
    "cpu-traffic",
    "add",
    "l2hdr-proto",
    "l2hdr proto value",
    "reason",
    "reason value")
{
    xnt_tl_cpu_traffic_l2hdr_proto_config_t config;
    uint32 cpu_reason;
    uint32 ret = HSAI_E_NONE;

    sal_memset(&config, 0, sizeof(xnt_tl_cpu_traffic_l2hdr_proto_config_t));

    CTC_CLI_GET_UINT32("l2hdr-proto", config.l2hdr_proto, argv[0]);
    CTC_CLI_GET_UINT32("reasson", cpu_reason, argv[1]);

    config.cpu_reason = XNT_TL_PACKET_TO_CPU_REASON_USER_DEFINED_INDEX_DEFAULT + cpu_reason;

    ret = xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_add(&config);
    if(ret)
    {
        ctc_cli_out("%% xnt api cpu-traffic l2hdr-proto cpu-reason add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_del,
    hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_del_cmd,
    "hsai xnt-api cpu-traffic del l2hdr-proto L2_HDR_PROTO",
    "hsai",
    "xnt-api",
    "cpu-traffic",
    "del",
    "l2hdr-proto",
    "l2hdr proto value")
{
    uint32 l2hdr_proto;
    uint32 ret = HSAI_E_NONE;

    CTC_CLI_GET_UINT32("l2hdr-proto", l2hdr_proto, argv[0]);

    ret = xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_del(l2hdr_proto);
    if(ret)
    {
        ctc_cli_out("%% xnt api cpu-traffic l2hdr-proto cpu-reason del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}


#define HSAI_XNT_API_CLI_ACL

CTC_CLI(hsai_xnt_api_cli_acl_entry_ipv4_add,
    hsai_xnt_api_cli_acl_entry_ipv4_add_cmd,
    "hsai xnt-api acl add ipv4-entry group-id GROUP_ID entry-id ENTRY_ID "
    "(priority PRIORITY|) (mac-da MAC MASK|) (mac-sa MAC MASK|) "
    "(ip-da A.B.C.D A.B.C.D|) (ip-sa A.B.C.D A.B.C.D|) (dscp DSCP MASK|)"
    "(l4-protocol L4_PROTOCOL_VALUE L4_PROTOCOL_MASK (icmp-type ICMP_TYPE MASK|) (icmp-code ICMP_CODE MASK|)"
    "(l4-src-port (use-mask|use-range) port0 PORT port1 PORT |) "
    "(l4-dst-port (use-mask|use-range) port0 PORT port1 PORT |) |)"
    "action (permit|discard|redirect port-index GPORT)",
    "hsai",
    "xnt-api",
    "",
    "")
{
    xnt_tl_acl_entry_t entry;
    uint32 group_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;
    uint8 port_index;
    uint8 dscp;
    uint8 dscp_mask;

    sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));

    entry.key.type = XNT_TL_ACL_KEY_IPV4;

    CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
    CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if(0xFF != index)
    {
        CTC_CLI_GET_INTEGER("priority", entry.priority, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-da");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-da", entry.key.u.ipv4_key.mac_da, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-da-mask", entry.key.u.ipv4_key.mac_da_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-sa");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-sa", entry.key.u.ipv4_key.mac_sa, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-sa-mask", entry.key.u.ipv4_key.mac_sa_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_SA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ip-da");
    if (0xFF != index)
    {
        CTC_CLI_GET_IPV4_ADDRESS("ip-da", entry.key.u.ipv4_key.ip_da, argv[index + 1]);
        CTC_CLI_GET_IPV4_ADDRESS("ip-da-mask", entry.key.u.ipv4_key.ip_da_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ip-sa");
    if (0xFF != index)
    {
        CTC_CLI_GET_IPV4_ADDRESS("ip-sa", entry.key.u.ipv4_key.ip_sa, argv[index + 1]);
        CTC_CLI_GET_IPV4_ADDRESS("ip-sa-mask", entry.key.u.ipv4_key.ip_sa_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_SA);
    }
	
    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
    	CTC_CLI_GET_UINT8("dscp", dscp, argv[index + 1]);
 		entry.key.u.ipv4_key.dscp = dscp;
        CTC_CLI_GET_UINT8("dscp_mask", dscp_mask, argv[index + 2]);
        entry.key.u.ipv4_key.dscp_mask = dscp_mask;
		HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_DSCP);		
    }

    index = CTC_CLI_GET_ARGC_INDEX("l4-protocol");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("l4-protocol", entry.key.u.ipv4_key.l4_protocol, argv[index + 1]);
        CTC_CLI_GET_UINT8("l4-protocol mask", entry.key.u.ipv4_key.l4_protocol_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_PROTOCOL);

        index = CTC_CLI_GET_ARGC_INDEX("icmp-type");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-type", entry.key.u.ipv4_key.icmp_type, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-type-mask", entry.key.u.ipv4_key.icmp_type_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("icmp-code");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-code", entry.key.u.ipv4_key.icmp_code, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-code-mask", entry.key.u.ipv4_key.icmp_code_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("l4-src-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv4_key.l4_src_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("src port0", entry.key.u.ipv4_key.l4_src_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("src port1", entry.key.u.ipv4_key.l4_src_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_SRC_PORT);      \
        }
        index = CTC_CLI_GET_ARGC_INDEX("l4-dst-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv4_key.l4_dst_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("dst port0", entry.key.u.ipv4_key.l4_dst_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("dst port1", entry.key.u.ipv4_key.l4_dst_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_DST_PORT);
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("discard");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
    }

    index = CTC_CLI_GET_ARGC_INDEX("redirect");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT);
        CTC_CLI_GET_UINT32("port-index", port_index, argv[index + 2]);
        entry.action.port = port_index;
    }

    ret = xnt_tl_acl_entry_add(group_id, &entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_entry_ipv6_add,
    hsai_xnt_api_cli_acl_entry_ipv6_add_cmd,
    "hsai xnt-api acl add ipv6-entry group-id GROUP_ID entry-id ENTRY_ID "
    "(priority PRIORITY|) (mac-da MAC MASK|) (mac-sa MAC MASK|) "
    "(ipv6-da X:X::X:X (host|X:X::X:X)|) (ipv6-sa X:X::X:X (host|X:X::X:X)|) (dscp DSCP MASK|) (flow-label FLOW_LABEL MASK|) "
    "(l4-protocol L4_PROTOCOL_VALUE L4_PROTOCOL_MASK (icmp-type ICMP_TYPE MASK|) (icmp-code ICMP_CODE MASK|) "
    " (l4-src-port (use-mask|use-range) port0 PORT port1 PORT |) "
    "(l4-dst-port (use-mask|use-range) port0 PORT port1 PORT |) |) "
    "action (permit|discard|redirect port-index GPORT)",
    "hsai",
    "xnt-api",
    "",
    "")
{
    xnt_tl_acl_entry_t entry;
    uint32 group_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;
    ipv6_addr_t ipv6_address;
    uint8 port_index;
	uint8 dscp;
	uint8 dscp_mask;

    sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));
    sal_memset(&ipv6_address, 0, sizeof(ipv6_addr_t));

    entry.key.type = XNT_TL_ACL_KEY_IPV6;

    CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
    CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if(0xFF != index)
    {
        CTC_CLI_GET_INTEGER("priority", entry.priority, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-da");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-da", entry.key.u.ipv6_key.mac_da, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-da-mask", entry.key.u.ipv6_key.mac_da_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-sa");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-sa", entry.key.u.ipv6_key.mac_sa, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-sa-mask", entry.key.u.ipv6_key.mac_sa_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_SA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ipv6-sa");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_IPV6_ADDRESS("ip-sa", ipv6_address, argv[index + 1]);
        entry.key.u.ipv6_key.ip_sa[0] = sal_htonl(ipv6_address[0]);
        entry.key.u.ipv6_key.ip_sa[1] = sal_htonl(ipv6_address[1]);
        entry.key.u.ipv6_key.ip_sa[2] = sal_htonl(ipv6_address[2]);
        entry.key.u.ipv6_key.ip_sa[3] = sal_htonl(ipv6_address[3]);
        if CLI_CLI_STR_EQUAL("host", index + 2)
        {
            entry.key.u.ipv6_key.ip_sa_mask[0] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_sa_mask[1] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_sa_mask[2] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_sa_mask[3] = 0xFFFFFFFF;
        }
        else
        {
            CTC_CLI_GET_IPV6_ADDRESS("ip-sa-mask", ipv6_address, argv[index + 2]);
            entry.key.u.ipv6_key.ip_sa_mask[0] = sal_htonl(ipv6_address[0]);
            entry.key.u.ipv6_key.ip_sa_mask[1] = sal_htonl(ipv6_address[1]);
            entry.key.u.ipv6_key.ip_sa_mask[2] = sal_htonl(ipv6_address[2]);
            entry.key.u.ipv6_key.ip_sa_mask[3] = sal_htonl(ipv6_address[3]);
        }
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA);
    }
    index = CTC_CLI_GET_ARGC_INDEX("ipv6-da");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_IPV6_ADDRESS("ip-da", ipv6_address, argv[index + 1]);
        entry.key.u.ipv6_key.ip_da[0] = sal_htonl(ipv6_address[0]);
        entry.key.u.ipv6_key.ip_da[1] = sal_htonl(ipv6_address[1]);
        entry.key.u.ipv6_key.ip_da[2] = sal_htonl(ipv6_address[2]);
        entry.key.u.ipv6_key.ip_da[3] = sal_htonl(ipv6_address[3]);
        if CLI_CLI_STR_EQUAL("host", index + 2)
        {
            entry.key.u.ipv6_key.ip_da_mask[0] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_da_mask[1] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_da_mask[2] = 0xFFFFFFFF;
            entry.key.u.ipv6_key.ip_da_mask[3] = 0xFFFFFFFF;
        }
        else
        {
            CTC_CLI_GET_IPV6_ADDRESS("ip-da-mask", ipv6_address, argv[index + 2]);
            entry.key.u.ipv6_key.ip_da_mask[0] = sal_htonl(ipv6_address[0]);
            entry.key.u.ipv6_key.ip_da_mask[1] = sal_htonl(ipv6_address[1]);
            entry.key.u.ipv6_key.ip_da_mask[2] = sal_htonl(ipv6_address[2]);
            entry.key.u.ipv6_key.ip_da_mask[3] = sal_htonl(ipv6_address[3]);
        }
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("flow-label");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_UINT32("flow-label", entry.key.u.ipv6_key.flow_label, argv[index + 1]);
        CTC_CLI_GET_UINT32("flow-label mask", entry.key.u.ipv6_key.flow_label_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_FLOW_LABEL);
    }
	
    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
		CTC_CLI_GET_UINT32("dscp", dscp, argv[index + 1]);
        entry.key.u.ipv6_key.dscp = dscp;
		CTC_CLI_GET_UINT8("dscp_mask", dscp_mask, argv[index + 2]);
		entry.key.u.ipv6_key.dscp_mask = dscp_mask;
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_DSCP);
    }

    index = CTC_CLI_GET_ARGC_INDEX("l4-protocol");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("l4-protocol", entry.key.u.ipv6_key.l4_protocol, argv[index + 1]);
        CTC_CLI_GET_UINT8("l4-protocol mask", entry.key.u.ipv6_key.l4_protocol_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_PROTOCOL);

        index = CTC_CLI_GET_ARGC_INDEX("icmp-type");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-type", entry.key.u.ipv6_key.icmp_type, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-type-mask", entry.key.u.ipv6_key.icmp_type_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("icmp-code");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-code", entry.key.u.ipv6_key.icmp_code, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-code-mask", entry.key.u.ipv6_key.icmp_code_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("l4-src-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv6_key.l4_src_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("src port0", entry.key.u.ipv6_key.l4_src_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("src port1", entry.key.u.ipv6_key.l4_src_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_SRC_PORT);      \
        }
        index = CTC_CLI_GET_ARGC_INDEX("l4-dst-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv6_key.l4_dst_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("dst port0", entry.key.u.ipv6_key.l4_dst_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("dst port1", entry.key.u.ipv6_key.l4_dst_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_DST_PORT);
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("discard");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
    }

    index = CTC_CLI_GET_ARGC_INDEX("redirect");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT);
        CTC_CLI_GET_UINT32("port-index", port_index, argv[index + 2]);
        entry.action.port = port_index;
    }

    ret = xnt_tl_acl_entry_add(group_id, &entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_entry_del,
    hsai_xnt_api_cli_acl_entry_del_cmd,
    "hsai xnt-api acl del entry-id ENTRY_ID",
    "hsai",
    "xnt-api",
    "",
    "")
{
    uint32 entry_id;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("entry-id", entry_id, argv[0]);

    ret = xnt_tl_acl_entry_del(entry_id);
    if(ret)
    {
        ctc_cli_out("%% xnt api acl del failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_entry_install,
    hsai_xnt_api_cli_acl_entry_install_cmd,
    "hsai xnt-api acl ((install|uninstall) entry-id ENTRY_ID)",
    "")
{
    uint32 entry_id;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("entry-id", entry_id, argv[2]);

    if(0 == sal_strcmp("install", argv[0]))
    {
        ret = xnt_tl_acl_entry_install(entry_id);
    }
    else
    {
        ret = xnt_tl_acl_entry_uninstall(entry_id);
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl entry %s failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_group_add,
    hsai_xnt_api_cli_acl_group_add_cmd,
    "hsai xnt-api acl add group-id GROUP_ID (ipv4|ipv6) direction (ingress|egress|both) class-id CLASS_ID",
    "")
{
    xnt_tl_acl_group_info_t group;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group-id", group.group_id, argv[0]);
    CTC_CLI_GET_INTEGER("class-id", group.class_id, argv[3]);

    if(0 == sal_strcmp("ingress", argv[2]))
    {
        group.dir = XNT_TL_INGRESS;
    }
    else if(0 == sal_strcmp("egress", argv[2]))
    {
        group.dir = XNT_TL_EGRESS;
    }
    else
    {
        group.dir = XNT_TL_BOTH_DIRECTION;
    }

    if(0 == sal_strcmp("ipv4", argv[1]))
    {
        group.type = XNT_TL_ACL_GROUP_TYPE_IPV4;
    }
    else
    {
        group.type = XNT_TL_ACL_GROUP_TYPE_IPV6;
    }

    ret = xnt_tl_acl_group_add(&group);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl add group failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_group_del,
    hsai_xnt_api_cli_acl_group_del_cmd,
    "hsai xnt-api acl del group-id GROUP_ID",
    "")
{
    uint32 group_id;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group-id", group_id, argv[0]);

    ret = xnt_tl_acl_group_del(group_id);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl del group failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_group_install,
    hsai_xnt_api_cli_acl_group_install_cmd,
    "hsai xnt-api acl ((install|uninstall) group-id ENTRY_ID)",
    "")
{
    uint32 entry_id;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group-id", entry_id, argv[2]);

    if(0 == sal_strcmp("install", argv[0]))
    {
        ret = xnt_tl_acl_group_install(entry_id);
    }
    else
    {
        ret = xnt_tl_acl_group_uninstall(entry_id);
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl group %s failed! %s\n", argv[0], ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_port_property_set,
    hsai_xnt_api_cli_acl_port_property_set_cmd,
    "hsai xnt-api acl port-index GPORT_ID (ipv4|ipv6) dir (in|out) (enable class-id VALUE |disable)",
    "")
{
    uint32 port_index;
    xnt_tl_direction_t dir;
    uint8 class_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("port-index", port_index, argv[0]);

    if(0 == sal_strcmp("in", argv[2]))
    {
        dir = XNT_TL_INGRESS;
    }
    else
    {
        dir = XNT_TL_EGRESS;
    }

    index = CTC_CLI_GET_ARGC_INDEX("class-id");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("class-id", class_id, argv[index + 1]);
    }

    if(0 == sal_strcmp("ipv4", argv[1]))
    {
        index = CTC_CLI_GET_ARGC_INDEX("enable");
        if (0xFF != index)
        {
            ret = xnt_tl_acl_port_ipv4_lookup_enable(port_index, dir, class_id);
        }
        else
        {
            ret = xnt_tl_acl_port_ipv4_lookup_disable(port_index, dir);
        }
    }
    else
    {
        index = CTC_CLI_GET_ARGC_INDEX("enable");
        if (0xFF != index)
        {
            ret = xnt_tl_acl_port_ipv6_lookup_enable(port_index, dir, class_id);
        }
        else
        {
            ret = xnt_tl_acl_port_ipv6_lookup_disable(port_index, dir);
        }
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl port property set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_action_field_color_priority_add,
    hsai_xnt_api_cli_acl_action_field_color_priority_add_cmd,
    "hsai xnt-api acl entry-id ENTRY_ID add action-field color COLOR_ID prioriry <0-15>",
    "hsai",
    "xnt-api",
    "acl",
    "entry-id",
    "ENTRY_ID",
    "add",
    "action-field",
    "color",
    "1-red 2-yellow 3-green",
    "priority",
    "priority <0-15>")
{
    int32 ret = CLI_SUCCESS;
    uint32 entry_id = 0;
    uint16_t color = 0;
    uint16_t priority = 0;

    CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);
    CTC_CLI_GET_UINT16("color", color, argv[1]);
    CTC_CLI_GET_UINT16("prioriry", priority, argv[2]);
    
    ret = xnt_tl_acl_action_field_color_priority_add(entry_id, color, priority);
    if (ret)
    {
        ctc_cli_out ("%% add acl entry action field color and priority Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_action_field_color_priority_del,
    hsai_xnt_api_cli_acl_action_field_color_priority_del_cmd,
    "hsai xnt-api acl entry-id ENTRY_ID del action-field color prioriry",
    "hsai",
    "xnt-api",
    "acl",
    "entry-id",
    "ENTRY_ID",
    "add",
    "action-field",
    "color",
    "priority")
{
    int32 ret = CLI_SUCCESS;
    uint32 entry_id = 0;

    CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);
    
    ret = xnt_tl_acl_action_field_color_priority_del(entry_id);
    if (ret)
    {
        ctc_cli_out ("%% del acl entry action field color and priority Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_action_field_flow_policer_add,
    hsai_xnt_api_cli_acl_action_field_flow_policer_add_cmd,
    "hsai xnt-api acl entry-id ENTRY_ID add action-field flow-policer POLICER_ID",
    "hsai",
    "xnt-api",
    "acl",
    "entry-id",
    "ENTRY_ID",
    "add",
    "action-field",
    "qos flow-policer",
    "POLICER_ID")
{
    int32 ret = CLI_SUCCESS;
    uint32 entry_id = 0;
    uint16_t policer_id = 0;

    CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);
    CTC_CLI_GET_UINT16("flow-policer", policer_id, argv[1]);
    
    ret = xnt_tl_acl_action_field_flow_policer_add(entry_id, policer_id);
    if (ret)
    {
        ctc_cli_out ("%% add acl entry action field flow policer Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_action_field_flow_policer_del,
    hsai_xnt_api_cli_acl_action_field_flow_policer_del_cmd,
    "hsai xnt-api acl entry-id ENTRY_ID del action-field flow-policer",
    "hsai",
    "xnt-api",
    "acl",
    "entry-id",
    "ENTRY_ID",
    "del",
    "action-field",
    "qos flow-policer",
    "POLICER_ID")
{
    int32 ret = CLI_SUCCESS;
    uint32 entry_id = 0;

    CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);

    ret = xnt_tl_acl_action_field_flow_policer_del(entry_id);
    if (ret)
    {
        ctc_cli_out ("%% del flow policer acl entry action field flow policer Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#define HSAI_XNT_API_CLI_PBR
CTC_CLI(hsai_xnt_api_cli_acl_entry_ipv4_pbr_add,
    hsai_xnt_api_cli_acl_entry_ipv4_pbr_add_cmd,
    "hsai xnt-api acl add ipv4-pbr-entry group-id GROUP_ID entry-id ENTRY_ID "
    "(priority PRIORITY|) (dscp DSCP MASK|) "
    "(ip-da A.B.C.D A.B.C.D|) (ip-sa A.B.C.D A.B.C.D|)"
    "(l4-protocol L4_PROTOCOL_VALUE L4_PROTOCOL_MASK (icmp-type ICMP_TYPE MASK|) (icmp-code ICMP_CODE MASK|) "
    "(l4-src-port (use-mask|use-range) port0 PORT port1 PORT |) "
    "(l4-dst-port (use-mask|use-range) port0 PORT port1 PORT |) |)"
    "action (permit redirect VRFID A.B.C.D |discard) ",
    "hsai",
    "xnt-api",
    "",
    "")
{
    xnt_tl_acl_entry_t entry;
    uint32 group_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;
	uint32 dscp = 0;
	uint8 dscp_mask = 0;

    sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));

    entry.key.type = XNT_TL_ACL_KEY_IPV4_PBR;

    CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
    CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if(0xFF != index)
    {
        CTC_CLI_GET_INTEGER("priority", entry.priority, argv[index + 1]);
    }
	
    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
		CTC_CLI_GET_UINT32("dscp", dscp, argv[index + 1]);
        entry.key.u.ipv4_pbr_key.dscp = dscp;
		CTC_CLI_GET_UINT8("dscp_mask", dscp_mask, argv[index + 2]);
		entry.key.u.ipv4_pbr_key.dscp_mask = dscp_mask;
        HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_DSCP);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ip-da");
    if (0xFF != index)
    {
        CTC_CLI_GET_IPV4_ADDRESS("ip-da", entry.key.u.ipv4_pbr_key.ip_da, argv[index + 1]);
        CTC_CLI_GET_IPV4_ADDRESS("ip-da-mask", entry.key.u.ipv4_pbr_key.ip_da_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ip-sa");
    if (0xFF != index)
    {
        CTC_CLI_GET_IPV4_ADDRESS("ip-sa", entry.key.u.ipv4_pbr_key.ip_sa, argv[index + 1]);
        CTC_CLI_GET_IPV4_ADDRESS("ip-sa-mask", entry.key.u.ipv4_pbr_key.ip_sa_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_SA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("l4-protocol");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("l4-protocol", entry.key.u.ipv4_pbr_key.l4_protocol, argv[index + 1]);
        CTC_CLI_GET_UINT8("l4-protocol mask", entry.key.u.ipv4_pbr_key.l4_protocol_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL);

        index = CTC_CLI_GET_ARGC_INDEX("icmp-type");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-type", entry.key.u.ipv4_pbr_key.icmp_type, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-type-mask", entry.key.u.ipv4_pbr_key.icmp_type_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("icmp-code");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-code", entry.key.u.ipv4_pbr_key.icmp_code, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-code-mask", entry.key.u.ipv4_pbr_key.icmp_code_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("l4-src-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv4_pbr_key.l4_src_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("src port0", entry.key.u.ipv4_pbr_key.l4_src_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("src port1", entry.key.u.ipv4_pbr_key.l4_src_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_SRC_PORT);      \
        }
        index = CTC_CLI_GET_ARGC_INDEX("l4-dst-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv4_pbr_key.l4_dst_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("dst port0", entry.key.u.ipv4_pbr_key.l4_dst_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("dst port1", entry.key.u.ipv4_pbr_key.l4_dst_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_DST_PORT);
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("redirect");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT16("vrf id", entry.action.vrf_id, argv[index + 1]);
        CTC_CLI_GET_IPV4_ADDRESS("redirect nexthop", entry.action.ipv4_nexthop, argv[index + 2]);
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV4_NH);
    }

    index = CTC_CLI_GET_ARGC_INDEX("discard");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
    }

    ret = xnt_tl_acl_entry_add(group_id, &entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_acl_entry_ipv6_pbr_add,
    hsai_xnt_api_cli_acl_entry_ipv6_pbr_add_cmd,
    "hsai xnt-api acl add ipv6-pbr-entry group-id GROUP_ID entry-id ENTRY_ID "
    "(priority PRIORITY|) (mac-da MAC MASK|) (mac-sa MAC MASK|) (dscp DSCP MASK|) "
    "(ipv6-da X:X::X:X (host|X:X::X:X)|) (ipv6-sa X:X::X:X (host|X:X::X:X)|) (flow-label FLOW_LABEL MASK|) "
    "(l4-protocol L4_PROTOCOL_VALUE L4_PROTOCOL_MASK (icmp-type ICMP_TYPE MASK|) (icmp-code ICMP_CODE MASK|) "
    "(l4-src-port (use-mask|use-range) port0 PORT port1 PORT |) "
    "(l4-dst-port (use-mask|use-range) port0 PORT port1 PORT |) |) "
    "action (permit redirect VRFID X:X::X:X |discard)",
    "hsai",
    "xnt-api",
    "",
    "")
{
    xnt_tl_acl_entry_t entry;
    uint32 group_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;
    ipv6_addr_t ipv6_address;
	uint32 dscp = 0;
	uint8 dscp_mask = 0;

    sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));
    sal_memset(&ipv6_address, 0, sizeof(ipv6_addr_t));

    entry.key.type = XNT_TL_ACL_KEY_IPV6_PBR;

    CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
    CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if(0xFF != index)
    {
        CTC_CLI_GET_INTEGER("priority", entry.priority, argv[index + 1]);
    }
	
    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
		CTC_CLI_GET_UINT32("dscp", dscp, argv[index + 1]);
        entry.key.u.ipv6_pbr_key.dscp = dscp;
		CTC_CLI_GET_UINT8("dscp_mask", dscp_mask, argv[index + 2]);
		entry.key.u.ipv6_pbr_key.dscp_mask = dscp_mask;
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_DSCP);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-da");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-da", entry.key.u.ipv6_pbr_key.mac_da, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-da-mask", entry.key.u.ipv6_pbr_key.mac_da_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("mac-sa");
    if (0xFF != index)
    {
        CTC_CLI_GET_MAC_ADDRESS("mac-sa", entry.key.u.ipv6_pbr_key.mac_sa, argv[index + 1]);
        CTC_CLI_GET_MAC_ADDRESS("mac-sa-mask", entry.key.u.ipv6_pbr_key.mac_sa_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_SA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("ipv6-sa");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_IPV6_ADDRESS("ip-sa", ipv6_address, argv[index + 1]);
        entry.key.u.ipv6_pbr_key.ip_sa[0] = sal_htonl(ipv6_address[0]);
        entry.key.u.ipv6_pbr_key.ip_sa[1] = sal_htonl(ipv6_address[1]);
        entry.key.u.ipv6_pbr_key.ip_sa[2] = sal_htonl(ipv6_address[2]);
        entry.key.u.ipv6_pbr_key.ip_sa[3] = sal_htonl(ipv6_address[3]);
        if CLI_CLI_STR_EQUAL("host", index + 2)
        {
            entry.key.u.ipv6_pbr_key.ip_sa_mask[0] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_sa_mask[1] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_sa_mask[2] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_sa_mask[3] = 0xFFFFFFFF;
        }
        else
        {
            CTC_CLI_GET_IPV6_ADDRESS("ip-sa-mask", ipv6_address, argv[index + 2]);
            entry.key.u.ipv6_pbr_key.ip_sa_mask[0] = sal_htonl(ipv6_address[0]);
            entry.key.u.ipv6_pbr_key.ip_sa_mask[1] = sal_htonl(ipv6_address[1]);
            entry.key.u.ipv6_pbr_key.ip_sa_mask[2] = sal_htonl(ipv6_address[2]);
            entry.key.u.ipv6_pbr_key.ip_sa_mask[3] = sal_htonl(ipv6_address[3]);
        }
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_SA);
    }
    index = CTC_CLI_GET_ARGC_INDEX("ipv6-da");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_IPV6_ADDRESS("ip-da", ipv6_address, argv[index + 1]);
        entry.key.u.ipv6_pbr_key.ip_da[0] = sal_htonl(ipv6_address[0]);
        entry.key.u.ipv6_pbr_key.ip_da[1] = sal_htonl(ipv6_address[1]);
        entry.key.u.ipv6_pbr_key.ip_da[2] = sal_htonl(ipv6_address[2]);
        entry.key.u.ipv6_pbr_key.ip_da[3] = sal_htonl(ipv6_address[3]);
        if CLI_CLI_STR_EQUAL("host", index + 2)
        {
            entry.key.u.ipv6_pbr_key.ip_da_mask[0] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_da_mask[1] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_da_mask[2] = 0xFFFFFFFF;
            entry.key.u.ipv6_pbr_key.ip_da_mask[3] = 0xFFFFFFFF;
        }
        else
        {
            CTC_CLI_GET_IPV6_ADDRESS("ip-da-mask", ipv6_address, argv[index + 2]);
            entry.key.u.ipv6_pbr_key.ip_da_mask[0] = sal_htonl(ipv6_address[0]);
            entry.key.u.ipv6_pbr_key.ip_da_mask[1] = sal_htonl(ipv6_address[1]);
            entry.key.u.ipv6_pbr_key.ip_da_mask[2] = sal_htonl(ipv6_address[2]);
            entry.key.u.ipv6_pbr_key.ip_da_mask[3] = sal_htonl(ipv6_address[3]);
        }
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_DA);
    }

    index = CTC_CLI_GET_ARGC_INDEX("flow-label");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_UINT32("flow-label", entry.key.u.ipv6_pbr_key.flow_label, argv[index + 1]);
        CTC_CLI_GET_UINT32("flow-label mask", entry.key.u.ipv6_pbr_key.flow_label_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_FLOW_LABEL);
    }

    index = CTC_CLI_GET_ARGC_INDEX("l4-protocol");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("l4-protocol", entry.key.u.ipv6_pbr_key.l4_protocol, argv[index + 1]);
        CTC_CLI_GET_UINT8("l4-protocol mask", entry.key.u.ipv6_pbr_key.l4_protocol_mask, argv[index + 2]);
        HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL);

        index = CTC_CLI_GET_ARGC_INDEX("icmp-type");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-type", entry.key.u.ipv6_pbr_key.icmp_type, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-type-mask", entry.key.u.ipv6_pbr_key.icmp_type_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("icmp-code");
        if (INDEX_VALID(index))
        {
            CTC_CLI_GET_UINT8("icmp-code", entry.key.u.ipv6_pbr_key.icmp_code, argv[index + 1]);
            CTC_CLI_GET_UINT8("icmp-code-mask", entry.key.u.ipv6_pbr_key.icmp_code_mask, argv[index + 2]);
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE);
        }

        index = CTC_CLI_GET_ARGC_INDEX("l4-src-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv6_pbr_key.l4_src_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("src port0", entry.key.u.ipv6_pbr_key.l4_src_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("src port1", entry.key.u.ipv6_pbr_key.l4_src_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_SRC_PORT);      \
        }
        index = CTC_CLI_GET_ARGC_INDEX("l4-dst-port");
        if (INDEX_VALID(index))
        {
            if (CLI_CLI_STR_EQUAL("use-mask", index + 1))
            {
                entry.key.u.ipv6_pbr_key.l4_dst_port_use_mask = 1;
            }
            CTC_CLI_GET_UINT16("dst port0", entry.key.u.ipv6_pbr_key.l4_dst_port_0, argv[index + 3]);
            CTC_CLI_GET_UINT16("dst port1", entry.key.u.ipv6_pbr_key.l4_dst_port_1, argv[index + 5]);
            HSAI_SET_FLAG(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_DST_PORT);
        }
    }

    index = CTC_CLI_GET_ARGC_INDEX("redirect");
    if (INDEX_VALID(index))
    {
        CTC_CLI_GET_UINT16("vrf id", entry.action.vrf_id, argv[index + 1]);
        CTC_CLI_GET_IPV6_ADDRESS("redirect nh", ipv6_address, argv[index + 2]);
        entry.action.ipv6_nexthop[0] = sal_htonl(ipv6_address[0]);
        entry.action.ipv6_nexthop[1] = sal_htonl(ipv6_address[1]);
        entry.action.ipv6_nexthop[2] = sal_htonl(ipv6_address[2]);
        entry.action.ipv6_nexthop[3] = sal_htonl(ipv6_address[3]);
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_PBR_ACTION_FLAG_ASSIGN_IPV6_NH);
    }

    index = CTC_CLI_GET_ARGC_INDEX("discard");
    if (0xFF != index)
    {
        HSAI_SET_FLAG(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);
    }

    ret = xnt_tl_acl_entry_add(group_id, &entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_pbr_group_add,
    hsai_xnt_api_cli_pbr_group_add_cmd,
    "hsai xnt-api acl add group-id GROUP_ID (ipv4-pbr|ipv6-pbr) class-id CLASS_ID",
    "")
{
    xnt_tl_acl_group_info_t group;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group-id", group.group_id, argv[0]);
    CTC_CLI_GET_INTEGER("class-id", group.class_id, argv[2]);

    if(0 == sal_strcmp("ipv4-pbr", argv[1]))
    {
        group.type = XNT_TL_ACL_GROUP_TYPE_IPV4_PBR;
    }
    else
    {
        group.type = XNT_TL_ACL_GROUP_TYPE_IPV6_PBR;
    }

    ret = xnt_tl_acl_group_add(&group);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl add group failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_pbr_port_property_set,
    hsai_xnt_api_cli_pbr_port_property_set_cmd,
    "hsai xnt-api acl port-index GPORT_ID (ipv4-pbr|ipv6-pbr) (enable class-id VALUE |disable)",
    "")
{
    uint32 port_index;
    uint8 class_id;
    uint32 index = 0xFF;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("port-index", port_index, argv[0]);

    index = CTC_CLI_GET_ARGC_INDEX("class-id");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("class-id", class_id, argv[index + 1]);
    }

    if(0 == sal_strcmp("ipv4-pbr", argv[1]))
    {
        index = CTC_CLI_GET_ARGC_INDEX("enable");
        if (0xFF != index)
        {
            ret = xnt_tl_pbr_port_ipv4_lookup_enable(port_index, class_id);
        }
        else
        {
            ret = xnt_tl_pbr_port_ipv4_lookup_disable(port_index);
        }
    }
    else
    {
        index = CTC_CLI_GET_ARGC_INDEX("enable");
        if (0xFF != index)
        {
            ret = xnt_tl_pbr_port_ipv6_lookup_enable(port_index, class_id);
        }
        else
        {
            ret = xnt_tl_pbr_port_ipv6_lookup_disable(port_index);
        }
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl port property set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#define HSAI_XNT_API_SHOW_CLI

CTC_CLI(hsai_xnt_api_cli_route_mac_set,
    hsai_xnt_api_cli_route_mac_set_cmd,
    "hsai xnt-api route-mac MAC",
    "hsai",
    "xnt-api",
    "route mac",
    "mac address")
{
    int ret = HSAI_E_NONE;
    mac_addr_t mac;

    sal_memset(&mac, 0, sizeof(mac_addr_t));

    CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[0]);

    ret = xnt_tl_device_route_mac_set(mac);
    if(ret)
    {
        ctc_cli_out("%% xnt api route mac set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_vlan_info,
    hsai_xnt_api_cli_show_vlan_info_cmd,
    "hsai xnt-api show vlan VLAN_ID",
    "hsai",
    "xnt-api",
    "show",
    "vlan",
    "vlan id")
{
    xnt_tl_vlan_info_t vlan_info;
    uint16 vlan_id;
    int ret = HSAI_E_NONE;

    sal_memset(&vlan_info, 0, sizeof(xnt_tl_vlan_info_t));

    CTC_CLI_GET_UINT16("vlan", vlan_id, argv[0]);

    ret = xnt_tl_vlan_member_get(vlan_id, &vlan_info);
    if(ret)
    {
        ctc_cli_out("%% xnt api vlan info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }
    ctc_cli_out("-------------------------------------------------------------------\n");
    ctc_cli_out("vlan id: %d l3-switch-en: %s, vrf id: %d\n", vlan_id, vlan_info.l3_switch_en?"true":"false", vlan_info.vrf_id);
    ctc_cli_out("vlan member: ");
    for(int i = 0; i < vlan_info.member_port_cnt; i++)
    {
        ctc_cli_out("%d, ", vlan_info.member_port[i]);
    }
    ctc_cli_out("\n");
    ctc_cli_out("-------------------------------------------------------------------\n");

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_stats_clear_port_info,
    hsai_xnt_api_cli_stats_clear_port_info_cmd,
    "hsai xnt-api stats clear port-index GPORT",
    "hsai",
    "xnt-api",
    "stats",
    "clear",
    "port index",
    "port index id")
{
    uint8 portindex = 0;
    
    CTC_CLI_GET_UINT32("port", portindex, argv[0]);

    xnt_tl_port_stats_clear(portindex);

    return CLI_SUCCESS;
}


CTC_CLI(hsai_xnt_api_cli_show_port_info,
    hsai_xnt_api_cli_show_port_info_cmd,
    "hsai xnt-api show port-index GPORT",
    "hsai",
    "xnt-api",
    "show",
    "port index",
    "port index id")
{
    xnt_tl_port_info_t port_info;
    uint8 portindex = 0;
    int ret = HSAI_E_NONE;

    sal_memset(&port_info, 0, sizeof(xnt_tl_port_info_t));

    CTC_CLI_GET_UINT32("port", portindex, argv[0]);

    ret = xnt_tl_port_config_get(portindex, &port_info);
    if(ret)
    {
        ctc_cli_out("%% xnt api port info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("port-index: %d\n", portindex);
    ctc_cli_out("port config\n");
    ctc_cli_out("-------------------------------------------------------------------\n");
    ctc_cli_out("link stats: %s\n", port_info.link_state?"up":"down");
    ctc_cli_out("admindown: %d\n", port_info.prot_config.admin_down);
    ctc_cli_out("auto negotiation: %d\n", port_info.prot_config.auto_negotiation);
    ctc_cli_out("duplex mode: %d\n", port_info.prot_config.duplex_mode);
    ctc_cli_out("speed: %d\n", port_info.prot_config.speed);
    ctc_cli_out("mtu: %d\n", port_info.prot_config.mtu);
    ctc_cli_out("stats en: %d\n", port_info.prot_config.stats_en);
    ctc_cli_out("description: %s\n", port_info.prot_config.description);
    ctc_cli_out("link mode: %s\n", port_info.prot_config.link_mode?"route":"bridge");
    if(XNT_TL_PORT_LINK_MODE_ROUTE == port_info.prot_config.link_mode)
    {
        ctc_cli_out("vrf: %d\n", port_info.prot_config.u.route_config.vrf);
    }
    else
    {
        ctc_cli_out("vlan mode: %s\n", (XNT_TL_VLAN_MODE_TRUNK == port_info.prot_config.u.bridge_config.vlan_mode)?"trunk":"access");
        ctc_cli_out("default vlan: %d\n", port_info.prot_config.u.bridge_config.default_vlan);
    }
    ctc_cli_out("flow-ctl ingress enabel: %d\n", port_info.prot_config.flow_ctl_in);
    ctc_cli_out("flow-ctl egress enable: %d\n", port_info.prot_config.flow_ctl_eg);
    ctc_cli_out("-------------------------------------------------------------------\n");
    ctc_cli_out("port stats\n");
    ctc_cli_out("-------------------------------------------------------------------\n");
    ctc_cli_out("rx count: %ld\n", port_info.stats_info.rx_count);
    ctc_cli_out("rx byte: %ld\n", port_info.stats_info.rx_byte);
    ctc_cli_out("tx count: %ld\n", port_info.stats_info.tx_count);
    ctc_cli_out("tx byte: %ld\n", port_info.stats_info.tx_byte);
    ctc_cli_out("crc count: %ld\n", port_info.stats_info.crc_count);
    ctc_cli_out("error count: %ld\n", port_info.stats_info.error_count);
    ctc_cli_out("-------------------------------------------------------------------\n");

    return CLI_SUCCESS;
}


CTC_CLI(hsai_xnt_api_cli_show_agg_if_info,
    hsai_xnt_api_cli_show_agg_if_info_cmd,
    "hsai xnt-api show agg-group <1-8>",
    "hsai",
    "xnt-api",
    "show",
    "agg group",
    "1-8")
{
    xnt_tl_port_info_t agg_if_info;
    uint8 tid = 0;
    int ret = HSAI_E_NONE;

    sal_memset(&agg_if_info, 0, sizeof(xnt_tl_port_info_t));

    CTC_CLI_GET_UINT32("tid", tid, argv[0]);

    ret = xnt_tl_linkagg_if_config_get(tid, &agg_if_info);
    if(ret)
    {
        ctc_cli_out("%% xnt api agg if info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("tid: %d\n", tid);
    ctc_cli_out("port config\n");
    ctc_cli_out("-------------------------------------------------------------------\n");
    ctc_cli_out("link mode: %s\n", agg_if_info.prot_config.link_mode?"route":"bridge");
    if(XNT_TL_PORT_LINK_MODE_ROUTE == agg_if_info.prot_config.link_mode)
    {
        ctc_cli_out("vrf: %d\n", agg_if_info.prot_config.u.route_config.vrf);
        ctc_cli_out("mtu: %d\n", agg_if_info.prot_config.mtu);
    }
    else
    {
        ctc_cli_out("vlan mode: %s\n", (XNT_TL_VLAN_MODE_TRUNK == agg_if_info.prot_config.u.bridge_config.vlan_mode)?"trunk":"access");
        ctc_cli_out("default vlan: %d\n", agg_if_info.prot_config.u.bridge_config.default_vlan);
    }
    ctc_cli_out("-------------------------------------------------------------------\n");

    return CLI_SUCCESS;
}


CTC_CLI(hsai_xnt_api_cli_show_ipv4_arp_info,
    hsai_xnt_api_cli_show_ipv4_arp_info_cmd,
    "hsai xnt-api show ipv4 arp vrf VRFID ip-da A.B.C.D",
    "hsai",
    "xnt-api",
    "show",
    "ipv4",
    "arp",
    "vrf",
    "vrf id",
    "ip da",
    "ip address")
{
    xnt_tl_ipv4_arp_entry_t arp;
    int ret = HSAI_E_NONE;
    uint16 vrfid = 0;
    ip_addr_t ip_addr;

    sal_memset(&arp, 0, sizeof(xnt_tl_ipv4_arp_entry_t));
    sal_memset(&ip_addr, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_addr, argv[1]);

    arp.vrf = vrfid;
    arp.ip_addr = ip_addr;

    ret = xnt_tl_ipv4_arp_get(&arp);
    if(ret)
    {
        ctc_cli_out("%% xnt api arp info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("arp entry vrf: %d, ip da: %d.%d.%d.%d\n", arp.vrf, 
                ((uint8*)&arp.ip_addr)[3], 
                ((uint8*)&arp.ip_addr)[2], 
                ((uint8*)&arp.ip_addr)[1], 
                ((uint8*)&arp.ip_addr)[0]);
    ctc_cli_out("port-index: %d vlan: %d mac: %02X%02X.%02X%02X.%02X%02X\n", arp.port_index, arp.vlan, 
                arp.mac[0], 
                arp.mac[1], 
                arp.mac[2], 
                arp.mac[3], 
                arp.mac[4], 
                arp.mac[5]);
    ctc_cli_out("Joined in ecmp nhid: %d\n", arp.ecmp_nhid);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_ipv4_arp_info,
    hsai_xnt_api_cli_show_all_ipv4_arp_info_cmd,
    "hsai xnt-api show ipv4 arp (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "ipv4",
    "arp",
    "count",
    "value")
{
    xnt_tl_ipv4_arp_entry_t *arp = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    arp = (xnt_tl_ipv4_arp_entry_t*)sal_malloc(sizeof(xnt_tl_ipv4_arp_entry_t) * count);
    if(NULL == arp)
    {
        ctc_cli_out("%% xnt api arp info get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv4_arp_gets(arp, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api arp info get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(arp);
        return CLI_ERROR;
    }

    ctc_cli_out("arp count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("arp entry vrf: %d, ip da: %d.%d.%d.%d\n", arp[i].vrf, 
                    ((uint8*)&arp[i].ip_addr)[3], 
                    ((uint8*)&arp[i].ip_addr)[2], 
                    ((uint8*)&arp[i].ip_addr)[1], 
                    ((uint8*)&arp[i].ip_addr)[0]);
        ctc_cli_out("port-index: %d vlan: %d mac: %02X%02X.%02X%02X.%02X%02X\n", arp[i].port_index, arp[i].vlan, 
                    arp[i].mac[0], 
                    arp[i].mac[1], 
                    arp[i].mac[2], 
                    arp[i].mac[3], 
                    arp[i].mac[4], 
                    arp[i].mac[5]);
        ctc_cli_out("Joined in ecmp nhid: %d\n", arp[i].ecmp_nhid);
        ctc_cli_out("-------------------------------------------------------------------\n");
    }

    if(arp)
    {
        sal_free(arp);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_ipv4_fib_info,
    hsai_xnt_api_cli_show_ipv4_fib_info_cmd,
    "hsai xnt-api show ipv4 fib vrf VRFID A.B.C.D MASK_LEN",
    "hsai",
    "xnt-api",
    "show",
    "ipv4",
    "fib",
    "vrf",
    "vrf id",
    "ip address",
    "mask len")
{
    xnt_tl_ipv4_fib_entry_t fib;
    int ret = HSAI_E_NONE;
    uint32 vrfid = 0;
    ip_addr_t ip_da;
    uint8 mask_len = 0;

    sal_memset(&ip_da, 0, sizeof(ip_addr_t));

    CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
    CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

    fib.vrf = vrfid;
    fib.ip_da = ip_da;
    fib.masklen = mask_len;

    ret = xnt_tl_ipv4_fib_get(&fib);
    if(ret)
    {
        ctc_cli_out("%% xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("fib entry vrf: %d, ip da: %d.%d.%d.%d, mask len: %d\n", vrfid, 
                ((uint8*)&ip_da)[3], 
                ((uint8*)&ip_da)[2], 
                ((uint8*)&ip_da)[1], 
                ((uint8*)&ip_da)[0],
                mask_len);
    if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib.type)
    {
        ctc_cli_out("type: default-route, nh addr: %d.%d.%d.%d\n", 
                    ((uint8*)&fib.u.nh_addr)[3], 
                    ((uint8*)&fib.u.nh_addr)[2], 
                    ((uint8*)&fib.u.nh_addr)[1], 
                    ((uint8*)&fib.u.nh_addr)[0]);
    }
    else if(XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib.type)
    {
        ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                    fib.u.bsid[0], 
                    fib.u.bsid[1], 
                    fib.u.bsid[2], 
                    fib.u.bsid[3]);
    }
    else
    {
        ctc_cli_out("type: ecmp route, id: %d\n", 
                    fib.nhid);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_ipv4_fib_info,
    hsai_xnt_api_cli_show_all_ipv4_fib_info_cmd,
    "hsai xnt-api show ipv4 fib (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "ipv4",
    "fib",
    "count",
    "value")
{
    xnt_tl_ipv4_fib_entry_t *fib = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    fib = (xnt_tl_ipv4_fib_entry_t*)sal_malloc(sizeof(xnt_tl_ipv4_fib_entry_t) * count);
    if(NULL == fib)
    {
        ctc_cli_out("%% xnt api fib info get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv4_fib_gets(fib, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(fib);
        return CLI_ERROR;
    }

    ctc_cli_out("fib count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("fib entry vrf: %d, ip da: %d.%d.%d.%d, mask len: %d\n",fib[i].vrf, 
                ((uint8*)&fib[i].ip_da)[3], 
                ((uint8*)&fib[i].ip_da)[2], 
                ((uint8*)&fib[i].ip_da)[1], 
                ((uint8*)&fib[i].ip_da)[0],
                fib[i].masklen);
        if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib[i].type)
        {
            ctc_cli_out("type: default-route, nh addr: %d.%d.%d.%d\n", 
                        ((uint8*)&fib[i].u.nh_addr)[3], 
                        ((uint8*)&fib[i].u.nh_addr)[2], 
                        ((uint8*)&fib[i].u.nh_addr)[1], 
                        ((uint8*)&fib[i].u.nh_addr)[0]);
        }
        else if(XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib[i].type)
        {
            ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                        fib[i].u.bsid[0], 
                        fib[i].u.bsid[1], 
                        fib[i].u.bsid[2], 
                        fib[i].u.bsid[3]);
        }
        else
        {
            ctc_cli_out("type: ecmp route, id: %d\n", 
                        fib[i].nhid);
        }
        ctc_cli_out("-------------------------------------------------------------------\n");
    }

    if(fib)
    {
        sal_free(fib);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_srv6_sid_entry,
    hsai_xnt_api_cli_show_srv6_sid_entry_cmd,
    "hsai xnt-api show srv6 sid my-sid SID sid-mask SID",
    "hsai",
    "xnt-api",
    "show",
    "srv6",
    "sid",
    "my sid",
    "sid",
    "sid mask",
    "sid")
{
    int ret = HSAI_E_NONE;
    xnt_tl_srv6_sid_entry_t sid_entry;

    sal_memset(&sid_entry, 0, sizeof(xnt_tl_srv6_sid_entry_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid_entry.sid, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_entry.sid_mask, argv[1]);

    ret = xnt_tl_srv6_sid_entry_get(&sid_entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api sid entry get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("sid entry sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X\n",
                sid_entry.sid[0],
                sid_entry.sid[1],
                sid_entry.sid[2],
                sid_entry.sid[3],
                sid_entry.sid_mask[0],
                sid_entry.sid_mask[1],
                sid_entry.sid_mask[2],
                sid_entry.sid_mask[3]);

    ctc_cli_out("sid type: %d,ipv4 adjacent: %d.%d.%d.%d, ipv6 adjacent: %08X:%08X:%08X:%08X, port-index: %d, edit vlan: %d, vrf: %d, strip segment len: %d\n",
                sid_entry.type,
                ((uint8*)&sid_entry.assign_ipv4_adjacent)[3],
                ((uint8*)&sid_entry.assign_ipv4_adjacent)[2],
                ((uint8*)&sid_entry.assign_ipv4_adjacent)[1],
                ((uint8*)&sid_entry.assign_ipv4_adjacent)[0],
                sid_entry.assign_ipv6_adjacent[0],
                sid_entry.assign_ipv6_adjacent[1],
                sid_entry.assign_ipv6_adjacent[2],
                sid_entry.assign_ipv6_adjacent[3],
                sid_entry.port_index,
                sid_entry.edit_vlan,
                sid_entry.vrf,
                sid_entry.strip_segment_len);

    return HSAI_E_NONE;
}

CTC_CLI(hsai_xnt_api_cli_show_srv6_sid_entry_all,
    hsai_xnt_api_cli_show_srv6_sid_entry_all_cmd,
    "hsai xnt-api show srv6 sid (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "srv6",
    "sid",
    "count",
    "value")
{
    xnt_tl_srv6_sid_entry_t *sid_entry = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;
    
    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }
    
    sid_entry = (xnt_tl_srv6_sid_entry_t*)sal_malloc(sizeof(xnt_tl_srv6_sid_entry_t) * count);
    if(NULL == sid_entry)
    {
        ctc_cli_out("%% xnt api sid entry get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_srv6_sid_entry_gets(sid_entry, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api sid entry get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(sid_entry);
        return CLI_ERROR;
    }

    ctc_cli_out("sid entry count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("-------------------------------------------------------------------\n");
        ctc_cli_out("sid entry sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X\n",
        sid_entry[i].sid[0],
        sid_entry[i].sid[1],
        sid_entry[i].sid[2],
        sid_entry[i].sid[3],
        sid_entry[i].sid_mask[0],
        sid_entry[i].sid_mask[1],
        sid_entry[i].sid_mask[2],
        sid_entry[i].sid_mask[3]);

        ctc_cli_out("sid type: %d,ipv4 adjacent: %d.%d.%d.%d, ipv6 adjacent: %08X:%08X:%08X:%08X, port-index: %d, edit vlan: %d, vrf: %d, strip segment len: %d\n",
        sid_entry[i].type,
        ((uint8*)&sid_entry[i].assign_ipv4_adjacent)[3],
        ((uint8*)&sid_entry[i].assign_ipv4_adjacent)[2],
        ((uint8*)&sid_entry[i].assign_ipv4_adjacent)[1],
        ((uint8*)&sid_entry[i].assign_ipv4_adjacent)[0],
        sid_entry[i].assign_ipv6_adjacent[0],
        sid_entry[i].assign_ipv6_adjacent[1],
        sid_entry[i].assign_ipv6_adjacent[2],
        sid_entry[i].assign_ipv6_adjacent[3],
        sid_entry[i].port_index,
        sid_entry[i].edit_vlan,
        sid_entry[i].vrf,
        sid_entry[i].strip_segment_len);
    }

    if(sid_entry)
    {
        sal_free(sid_entry);
    }

    return HSAI_E_NONE;
}

CTC_CLI(hsai_xnt_api_cli_show_srv6_sr_policy_entry,
    hsai_xnt_api_cli_show_srv6_sr_policy_entry_cmd,
    "hsai xnt-api show srv6 sr-policy bsid SID",
    "hsai",
    "xnt-api",
    "show",
    "srv6",
    "sr policy",
    "bsid",
    "bsid")
{
    int ret = HSAI_E_NONE;
    xnt_tl_srv6_sr_policy_entry_t sr_policy_entry;

    sal_memset(&sr_policy_entry, 0, sizeof(xnt_tl_srv6_sr_policy_entry_t));

    CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", sr_policy_entry.bsid, argv[0]);

    ret = xnt_tl_srv6_sr_policy_entry_get(&sr_policy_entry);
    if(ret)
    {
        ctc_cli_out("%% xnt api sr policy entry get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("sr policy bsid: %08X:%08X:%08X:%08X\n", 
                sr_policy_entry.bsid[0],
                sr_policy_entry.bsid[1],
                sr_policy_entry.bsid[2],
                sr_policy_entry.bsid[3]);

    ctc_cli_out("segment list len: %d, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list:[\n"
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, \n"
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]\n", 
                sr_policy_entry.segment_list_len,
                sr_policy_entry.ip_da[0],
                sr_policy_entry.ip_da[1],
                sr_policy_entry.ip_da[2],
                sr_policy_entry.ip_da[3],
                sr_policy_entry.ip_sa[0],
                sr_policy_entry.ip_sa[1],
                sr_policy_entry.ip_sa[2],
                sr_policy_entry.ip_sa[3],
                sr_policy_entry.segment_list[0][0],
                sr_policy_entry.segment_list[0][1],
                sr_policy_entry.segment_list[0][2],
                sr_policy_entry.segment_list[0][3],
                sr_policy_entry.segment_list[1][0],
                sr_policy_entry.segment_list[1][1],
                sr_policy_entry.segment_list[1][2],
                sr_policy_entry.segment_list[1][3],
                sr_policy_entry.segment_list[2][0],
                sr_policy_entry.segment_list[2][1],
                sr_policy_entry.segment_list[2][2],
                sr_policy_entry.segment_list[2][3],
                sr_policy_entry.segment_list[3][0],
                sr_policy_entry.segment_list[3][1],
                sr_policy_entry.segment_list[3][2],
                sr_policy_entry.segment_list[3][3],
                sr_policy_entry.segment_list[4][0],
                sr_policy_entry.segment_list[4][1],
                sr_policy_entry.segment_list[4][2],
                sr_policy_entry.segment_list[4][3],
                sr_policy_entry.segment_list[5][0],
                sr_policy_entry.segment_list[5][1],
                sr_policy_entry.segment_list[5][2],
                sr_policy_entry.segment_list[5][3],
                sr_policy_entry.segment_list[6][0],
                sr_policy_entry.segment_list[6][1],
                sr_policy_entry.segment_list[6][2],
                sr_policy_entry.segment_list[6][3],
                sr_policy_entry.segment_list[7][0],
                sr_policy_entry.segment_list[7][1],
                sr_policy_entry.segment_list[7][2],
                sr_policy_entry.segment_list[7][3]);
    ctc_cli_out("Joined in ecmp nhid: %d\n", sr_policy_entry.ecmp_nhid);
    if(XNT_TL_SRV6_DSCP_SELECT_MAP == sr_policy_entry.dscp_select)
        ctc_cli_out("Dscp select map\n");
    if(XNT_TL_SRV6_NH_FLOW_LABEL_WITH_HASH == sr_policy_entry.flow_label_mode)
        ctc_cli_out("Flow label mode: hash\n");

    return HSAI_E_NONE;
}

CTC_CLI(hsai_xnt_api_cli_show_srv6_sr_policy_entry_all,
    hsai_xnt_api_cli_show_srv6_sr_policy_entry_all_cmd,
    "hsai xnt-api show srv6 sr-policy (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "srv6",
    "sr policy",
    "count",
    "value")
{
    xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;
    
    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }
    
    sr_policy_entry = (xnt_tl_srv6_sr_policy_entry_t*)sal_malloc(sizeof(xnt_tl_srv6_sr_policy_entry_t) * count);
    if(NULL == sr_policy_entry)
    {
        ctc_cli_out("%% xnt api sr policy entry get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_srv6_sr_policy_entry_gets(sr_policy_entry, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api sr policy entry get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(sr_policy_entry);
        return CLI_ERROR;
    }

    ctc_cli_out("sr policy entry count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("-------------------------------------------------------------------\n");
        ctc_cli_out("sr policy bsid: %08X:%08X:%08X:%08X\n", 
                    sr_policy_entry[i].bsid[0],
                    sr_policy_entry[i].bsid[1],
                    sr_policy_entry[i].bsid[2],
                    sr_policy_entry[i].bsid[3]);
        
        ctc_cli_out("ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list len: %d, segment list:[\n"
                    "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, \n"
                    "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]\n", 
                    sr_policy_entry[i].ip_da[0],
                    sr_policy_entry[i].ip_da[1],
                    sr_policy_entry[i].ip_da[2],
                    sr_policy_entry[i].ip_da[3],
                    sr_policy_entry[i].ip_sa[0],
                    sr_policy_entry[i].ip_sa[1],
                    sr_policy_entry[i].ip_sa[2],
                    sr_policy_entry[i].ip_sa[3],
                    sr_policy_entry[i].segment_list_len,
                    sr_policy_entry[i].segment_list[0][0],
                    sr_policy_entry[i].segment_list[0][1],
                    sr_policy_entry[i].segment_list[0][2],
                    sr_policy_entry[i].segment_list[0][3],
                    sr_policy_entry[i].segment_list[1][0],
                    sr_policy_entry[i].segment_list[1][1],
                    sr_policy_entry[i].segment_list[1][2],
                    sr_policy_entry[i].segment_list[1][3],
                    sr_policy_entry[i].segment_list[2][0],
                    sr_policy_entry[i].segment_list[2][1],
                    sr_policy_entry[i].segment_list[2][2],
                    sr_policy_entry[i].segment_list[2][3],
                    sr_policy_entry[i].segment_list[3][0],
                    sr_policy_entry[i].segment_list[3][1],
                    sr_policy_entry[i].segment_list[3][2],
                    sr_policy_entry[i].segment_list[3][3],
                    sr_policy_entry[i].segment_list[4][0],
                    sr_policy_entry[i].segment_list[4][1],
                    sr_policy_entry[i].segment_list[4][2],
                    sr_policy_entry[i].segment_list[4][3],
                    sr_policy_entry[i].segment_list[5][0],
                    sr_policy_entry[i].segment_list[5][1],
                    sr_policy_entry[i].segment_list[5][2],
                    sr_policy_entry[i].segment_list[5][3],
                    sr_policy_entry[i].segment_list[6][0],
                    sr_policy_entry[i].segment_list[6][1],
                    sr_policy_entry[i].segment_list[6][2],
                    sr_policy_entry[i].segment_list[6][3],
                    sr_policy_entry[i].segment_list[7][0],
                    sr_policy_entry[i].segment_list[7][1],
                    sr_policy_entry[i].segment_list[7][2],
                    sr_policy_entry[i].segment_list[7][3]);
        ctc_cli_out("Joined in ecmp nhid: %d\n", sr_policy_entry[i].ecmp_nhid);
        if(XNT_TL_SRV6_DSCP_SELECT_MAP == sr_policy_entry[i].dscp_select)
            ctc_cli_out("Dscp select map\n");
        if(XNT_TL_SRV6_NH_FLOW_LABEL_WITH_HASH == sr_policy_entry[i].flow_label_mode)
            ctc_cli_out("Flow label mode: hash\n");
    }

    if(sr_policy_entry)
    {
        sal_free(sr_policy_entry);
    }

    return HSAI_E_NONE;
}

CTC_CLI(hsai_xnt_api_cli_show_ipv6_arp_info,
    hsai_xnt_api_cli_show_ipv6_arp_info_cmd,
    "hsai xnt-api show ipv6 ndp vrf VRFID ip-da X:X::X:X",
    "hsai",
    "xnt-api",
    "show",
    "ipv6",
    "ndp",
    "vrf",
    "vrf id",
    "ip da",
    "ip address")
{
    xnt_tl_ipv6_ndp_entry_t ndp;
    int ret = HSAI_E_NONE;

    sal_memset(&ndp, 0, sizeof(xnt_tl_ipv4_arp_entry_t));

    CTC_CLI_GET_UINT8_RANGE("vrfid", ndp.vrf, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ndp.ipv6_addr, argv[1]);

    ret = xnt_tl_ipv6_ndp_get(&ndp);
    if(ret)
    {
        ctc_cli_out("%% xnt api ndp info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("arp entry vrf: %d, ip da: %08X:%08X:%08X:%08X\n", ndp.vrf, 
                ndp.ipv6_addr[0],
                ndp.ipv6_addr[1],
                ndp.ipv6_addr[2],
                ndp.ipv6_addr[3]);
    ctc_cli_out("port-index: %d vlan: %d mac: %02X%02X.%02X%02X.%02X%02X\n", ndp.port_index, ndp.vlan, 
                ndp.mac[0], 
                ndp.mac[1], 
                ndp.mac[2], 
                ndp.mac[3], 
                ndp.mac[4], 
                ndp.mac[5]);
    ctc_cli_out("Joined in ecmp nhid: %d\n", ndp.ecmp_nhid);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_ipv6_arp_info,
    hsai_xnt_api_cli_show_all_ipv6_arp_info_cmd,
    "hsai xnt-api show ipv6 ndp (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "ipv6",
    "ndp",
    "count",
    "value")
{
    xnt_tl_ipv6_ndp_entry_t *ndp = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    ndp = (xnt_tl_ipv6_ndp_entry_t*)sal_malloc(sizeof(xnt_tl_ipv6_ndp_entry_t) * count);
    if(NULL == ndp)
    {
        ctc_cli_out("%% xnt api ndp info get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv6_ndp_gets(ndp, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api ndp info get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(ndp);
        return CLI_ERROR;
    }

    ctc_cli_out("ndp count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("arp entry vrf: %d, ip da: %08X:%08X:%08X:%08X\n", ndp[i].vrf, 
                    ndp[i].ipv6_addr[0], 
                    ndp[i].ipv6_addr[1], 
                    ndp[i].ipv6_addr[2], 
                    ndp[i].ipv6_addr[3]);
        ctc_cli_out("port-index: %d vlan: %d mac: %02X%02X.%02X%02X.%02X%02X\n", ndp[i].port_index, ndp[i].vlan, 
                    ndp[i].mac[0], 
                    ndp[i].mac[1], 
                    ndp[i].mac[2], 
                    ndp[i].mac[3], 
                    ndp[i].mac[4], 
                    ndp[i].mac[5]);
        ctc_cli_out("Joined in ecmp nhid: %d\n", ndp[i].ecmp_nhid);
        ctc_cli_out("-------------------------------------------------------------------\n");
    }

    if(ndp)
    {
        sal_free(ndp);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_ipv6_fib_info,
    hsai_xnt_api_cli_show_ipv6_fib_info_cmd,
    "hsai xnt-api show ipv6 fib vrf VRFID X:X::X:X MASK_LEN",
    "hsai",
    "xnt-api",
    "show",
    "ipv6",
    "fib",
    "vrf",
    "vrf id",
    "ip address",
    "mask len")
{
    xnt_tl_ipv6_fib_entry_t fib;
    int ret = HSAI_E_NONE;

    sal_memset(&fib, 0, sizeof(xnt_tl_ipv6_fib_entry_t));

    CTC_CLI_GET_UINT8_RANGE("vrfid", fib.vrf, argv[0], 0, CTC_MAX_UINT8_VALUE);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", fib.ipv6_da, argv[1]);
    CTC_CLI_GET_UINT8_RANGE("mask", fib.masklen, argv[2], 0, CTC_MAX_UINT8_VALUE);

    ret = xnt_tl_ipv6_fib_get(&fib);
    if(ret)
    {
        ctc_cli_out("%% xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("fib entry vrf: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d\n", fib.vrf, 
                fib.ipv6_da[0], 
                fib.ipv6_da[1], 
                fib.ipv6_da[2], 
                fib.ipv6_da[3],
                fib.masklen);
    if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib.type)
    {
        ctc_cli_out("type: default-route, nh addr: %08X:%08X:%08X:%08X\n", 
                    fib.u.nh_addr[0], 
                    fib.u.nh_addr[1], 
                    fib.u.nh_addr[2], 
                    fib.u.nh_addr[3]);
    }
    else if(XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib.type)
    {
        ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                    fib.u.bsid[0], 
                    fib.u.bsid[1], 
                    fib.u.bsid[2], 
                    fib.u.bsid[3]);
    }
    else
    {
        ctc_cli_out("type: ecmp route, id: %d\n", 
                    fib.nhid);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_ipv6_fib_info,
    hsai_xnt_api_cli_show_all_ipv6_fib_info_cmd,
    "hsai xnt-api show ipv6 fib (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "ipv6",
    "fib",
    "count",
    "value")
{
    xnt_tl_ipv6_fib_entry_t *fib = NULL;
    int ret = HSAI_E_NONE;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    fib = (xnt_tl_ipv6_fib_entry_t*)sal_malloc(sizeof(xnt_tl_ipv6_fib_entry_t) * count);
    if(NULL == fib)
    {
        ctc_cli_out("%% xnt api fib info get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_ipv6_fib_gets(fib, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(fib);
        return CLI_ERROR;
    }

    ctc_cli_out("fib count: %d\n", count);
    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("fib entry vrf: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d\n",fib[i].vrf, 
                fib[i].ipv6_da[0], 
                fib[i].ipv6_da[1], 
                fib[i].ipv6_da[2], 
                fib[i].ipv6_da[3],
                fib[i].masklen);
        if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib[i].type)
        {
            ctc_cli_out("type: default-route, nh addr: %08X:%08X:%08X:%08X\n", 
                        fib[i].u.nh_addr[0], 
                        fib[i].u.nh_addr[1], 
                        fib[i].u.nh_addr[2], 
                        fib[i].u.nh_addr[3]);
        }
        else if(XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY == fib[i].type)
        {
            ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                        fib[i].u.bsid[0], 
                        fib[i].u.bsid[1], 
                        fib[i].u.bsid[2], 
                        fib[i].u.bsid[3]);
        }
        else
        {
            ctc_cli_out("type: ecmp route, id: %d\n", 
                        fib[i].nhid);
        }
        ctc_cli_out("-------------------------------------------------------------------\n");
    }

    if(fib)
    {
        sal_free(fib);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_agg_group_port_index,
    hsai_xnt_api_cli_show_agg_group_port_index_cmd,
    "hsai xnt-api show agg-group <1-8> port-index",
    "hsai",
    "xnt-api",
    "show",
    "agg group",
    "1-8",
    "port idnex")
{
    int ret = HSAI_E_NONE;
    xnt_tl_linkagg_group_t linkagg_group;

    sal_memset(&linkagg_group, 0, sizeof(xnt_tl_linkagg_group_t));

    if(argc)
    {
        CTC_CLI_GET_UINT8("tid", linkagg_group.tid, argv[0]);
    }

    ret = xnt_tl_linkagg_group_get(&linkagg_group);
    if(ret)
    {
        ctc_cli_out("%% xnt api agg info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("tid: %d, port-index: %d\n", linkagg_group.tid, linkagg_group.port_index);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_agg_group_member_info,
    hsai_xnt_api_cli_show_agg_group_member_info_cmd,
    "hsai xnt-api show agg-group <1-8> member-info",
    "hsai",
    "xnt-api",
    "show",
    "agg-group",
    "<1-8>",
    "member-info")
{
    int ret = HSAI_E_NONE;
    uint8 tid;
    uint8 port_index[16];
    uint32 port_count = 16;

    if(argc)
    {
        CTC_CLI_GET_UINT8("tid", tid, argv[0]);
    }

    ret = xnt_tl_linkagg_group_get_ports(tid, &port_count, port_index);
    if(ret)
    {
        ctc_cli_out("%% xnt api agg member info get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("tid: %d member port: [", tid);
    for(int i = 0; i < port_count; i++)
    {
        ctc_cli_out("%d, ", port_index[i]);
    }
    ctc_cli_out("]\n");

    return CLI_SUCCESS;
}

int32 hsai_bfd_cli_frr_session_avl_show(void* data, void* user_data1,
									void* user_data2)
{
	hsai_bfd_frr_session_t * frr_session = data;

	ctc_cli_out("frr session: %10d\n", frr_session->frr_session_id);

	return HSAI_E_NONE;
}


int hsai_bfd_cli_ipv6_bfd_session_show(ctc_cmd_element_t * self, ctc_vti_t * vty, int32 argc, char** argv)
{
	uint32 ret = HSAI_E_NONE;
	xnt_tl_ipv6_bfd_session_t *session_info = NULL;
	uint32 count = 50;

	if(0 == sal_strcmp("local-discr", argv[0]))
	{
		session_info = (xnt_tl_ipv6_bfd_session_t*)sal_malloc(sizeof(xnt_tl_ipv6_bfd_session_t));
		if(NULL == session_info)
		{
			ctc_cli_out("%% No memory!");
			return CLI_ERROR;
		}

		sal_memset(session_info, 0, sizeof(xnt_tl_ipv6_bfd_session_t));

		CTC_CLI_GET_UINT32("local discr", session_info->local_discr, argv[1]);

		ret =  xnt_tl_bfd_ipv6_session_get(session_info);
		if(ret)
		{
			ctc_cli_out("%% bfd ipv6 session get failed! %s\n", ctc_get_error_desc(ret));
			ctc_avl_tree_free(&session_info->frr_session_tree, NULL);
			sal_free(session_info);
			return CLI_ERROR;
		}
		count = 1;

		ctc_cli_out("ipv6 bfd session ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, vrf: %d, type: %d\n", 
					session_info->ipv6_da[0], session_info->ipv6_da[1], session_info->ipv6_da[2], session_info->ipv6_da[3],
					session_info->ipv6_sa[0], session_info->ipv6_sa[1], session_info->ipv6_sa[2], session_info->ipv6_sa[3],
					session_info->vrf_id, session_info->nh_type);
		ctc_cli_out(" local discr: %10d, flag: %2d, diag: %3d, state: %3d, detect mult: %3d, min tx interval: %4d, ttl: %3d, cos: %1d, src port: %5d\n",
					session_info->local_discr, session_info->local_flag, session_info->local_diag, session_info->local_state, session_info->local_detect_mult,
					session_info->desired_min_tx_interval, session_info->ttl, session_info->cos, session_info->bfd_src_port);
		ctc_cli_out("remote discr: %10d, flag: %2d, diag: %3d, state: %3d, detect mult: %3d, min tx interval: %4d\n", 
					session_info->remote_discr, session_info->remote_flag, session_info->remote_diag, session_info->remote_state, session_info->remote_detect_mult,
					session_info->required_min_rx_interval);

		if (session_info->frr_session_tree)
			ctc_avl_traverse2(session_info->frr_session_tree, hsai_bfd_cli_frr_session_avl_show, self, vty);
	}

	if(0 == sal_strcmp("all", argv[0]))
	{
		session_info = (xnt_tl_ipv6_bfd_session_t*)sal_malloc(sizeof(xnt_tl_ipv6_bfd_session_t) * count);
		if(NULL == session_info)
		{
			ctc_cli_out("%% No memory!");
			return CLI_ERROR;
		}
		
		sal_memset(session_info, 0, sizeof(xnt_tl_ipv6_bfd_session_t) * count);

		ret =  xnt_tl_bfd_ipv6_session_gets(session_info, &count);
		if(ret)
		{
			ctc_cli_out("%% bfd ipv6 session get failed! %s\n", ctc_get_error_desc(ret));
			for(int i = 0; i < count; i++)
			{
				ctc_avl_tree_free(&session_info[i].frr_session_tree, NULL);
			}
			sal_free(session_info);
			return CLI_ERROR;
		}

		for(int i = 0; i < count; i++)
		{
			ctc_cli_out("ipv6 bfd session ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, vrf: %d, type: %d\n", 
						session_info[i].ipv6_da[0], session_info[i].ipv6_da[1], session_info[i].ipv6_da[2], session_info[i].ipv6_da[3],
						session_info[i].ipv6_sa[0], session_info[i].ipv6_sa[1], session_info[i].ipv6_sa[2], session_info[i].ipv6_sa[3],
						session_info[i].vrf_id, session_info[i].nh_type);
			ctc_cli_out(" local discr: %10d, flag: %2d, diag: %3d, state: %3d, detect mult: %3d, min tx interval: %4d, ttl: %3d, cos: %1d, src port: %5d\n",
						session_info[i].local_discr, session_info[i].local_flag, session_info[i].local_diag, session_info[i].local_state, session_info[i].local_detect_mult,
						session_info[i].desired_min_tx_interval, session_info[i].ttl, session_info[i].cos, session_info[i].bfd_src_port);
			ctc_cli_out("remote discr: %10d, flag: %2d, diag: %3d, state: %3d, detect mult: %3d, min tx interval: %4d\n", 
						session_info[i].remote_discr, session_info[i].remote_flag, session_info[i].remote_diag, session_info[i].remote_state, session_info[i].remote_detect_mult,
						session_info[i].required_min_rx_interval);
			
			if (session_info[i].frr_session_tree)
				ctc_avl_traverse2(session_info[i].frr_session_tree, hsai_bfd_cli_frr_session_avl_show, self, vty);
		
			ctc_cli_out("-------------------------------------------------------------------\n");
		}
	}

	if(session_info)
	{
		for(int i = 0; i < count; i++)
		{
			ctc_avl_tree_free(&session_info[i].frr_session_tree, NULL);
		}
		sal_free(session_info);
	}

	return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_bfd_ipv6_session,
    hsai_xnt_api_cli_show_bfd_ipv6_session_cmd,
    "hsai xnt-api show bfd ipv6 (local-discr MY_DISCR | all)",
    "hsai",
    "xnt api",
    "bfd",
    "del",
    "ipv6",
    "local discr",
    "my discr")
{
    return hsai_bfd_cli_ipv6_bfd_session_show(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_show_sbfd_ipv6_session,
    hsai_xnt_api_cli_show_sbfd_ipv6_session_cmd,
    "hsai show sbfd ipv6 (local-discr MY_DISCR | all)",
    "hsai",
    "sbfd",
    "del",
    "ipv6",
    "local discr",
    "my discr")
{
    return hsai_bfd_cli_ipv6_bfd_session_show(self, vty, argc, argv);
}

CTC_CLI(hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_reason,
    hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_reason_cmd,
    "hsai xnt-api show cpu-traffic l2hdr-proto eth-type L2_HDR_PROTO",
    "hsai",
    "xnt-api",
    "show",
    "cpu-traffic",
    "l2hdr-proto",
    "eth-type",
    "value")
{
    int ret = HSAI_E_NONE;
    xnt_tl_cpu_traffic_l2hdr_proto_config_t config;

    sal_memset(&config, 0, sizeof(xnt_tl_cpu_traffic_l2hdr_proto_config_t));

    CTC_CLI_GET_UINT32("l2hdr-proto", config.l2hdr_proto, argv[0]);

    ret = xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_get(&config);
    if(ret)
    {
        ctc_cli_out("%% cpu-traffic l2hdr-proto get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("l2hdr-proto: 0x%04X  cpu-reason: %d\n", config.l2hdr_proto, config.cpu_reason);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_reason,
    hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_reason_cmd,
    "hsai xnt-api show cpu-traffic l2hdr-proto (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "cpu-traffic",
    "l2hdr-proto",
    "count",
    "value")
{
    int ret = HSAI_E_NONE;
    xnt_tl_cpu_traffic_l2hdr_proto_config_t *config = NULL;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    config = (xnt_tl_cpu_traffic_l2hdr_proto_config_t *)sal_malloc(sizeof(xnt_tl_cpu_traffic_l2hdr_proto_config_t) * count);
    if(NULL == config)
    {
        ctc_cli_out("%% cpu-traffic l2hdr-proto get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_cpu_traffic_l2hdr_proto_cpu_reason_gets(config, &count);
    if(ret)
    {
        ctc_cli_out("%% cpu-traffic l2hdr-proto get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(config);
        return CLI_ERROR;
    }

    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("l2hdr-proto: 0x%04X  cpu-reason: %d\n", config[i].l2hdr_proto, config[i].cpu_reason);
    }

    if(config)
    {
        sal_free(config);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_port_action_reason,
    hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_port_action_reason_cmd,
    "hsai xnt-api show cpu-traffic l2hdr-proto port-action port-index GPORT_ID eth-type L2_HDR_PROTO",
    "hsai",
    "xnt-api",
    "show",
    "cpu-traffic",
    "l2hdr-proto",
    "port-aciton",
    "port-index",
    "port",
    "eth-type",
    "value")
{
    int ret = HSAI_E_NONE;
    xnt_tl_cpu_traffic_port_config_t config;

    sal_memset(&config, 0, sizeof(xnt_tl_cpu_traffic_l2hdr_proto_config_t));

    CTC_CLI_GET_UINT32("port-index", config.port_index, argv[0]);
    CTC_CLI_GET_UINT32("l2hdr-proto", config.l2hdr_proto, argv[1]);

    ret = xnt_tl_cpu_traffic_l2hdr_proto_port_action_get(&config);
    if(ret)
    {
        ctc_cli_out("%% cpu-traffic l2hdr-proto port-action get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    if(XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU == config.action)
    {
        ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: redirect-to-cpu\n", 
            config.port_index, config.l2hdr_proto);
    }
    else if(XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU == config.action)
    {
        ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: copy-to-cpu\n", 
            config.port_index, config.l2hdr_proto);
    }
    else if(XNT_TL_L2PDU_ACTION_TYPE_FWD == config.action)
    {
        ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: forward\n", 
            config.port_index, config.l2hdr_proto);
    }
    else
    {
        ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: discard\n", 
            config.port_index, config.l2hdr_proto);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_port_action_reason,
    hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_port_action_reason_cmd,
    "hsai xnt-api show cpu-traffic l2hdr-proto port-action (count VALUE|)",
    "hsai",
    "xnt-api",
    "show",
    "cpu-traffic",
    "l2hdr-proto",
    "port-action",
    "count",
    "count value")
{
    int ret = HSAI_E_NONE;
    xnt_tl_cpu_traffic_port_config_t *config = NULL;
    uint32 count = 255;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    config = (xnt_tl_cpu_traffic_port_config_t*)sal_malloc(sizeof(xnt_tl_cpu_traffic_port_config_t) * count);
    if(NULL == config)
    {
        ctc_cli_out("%% cpu-traffic port-action get failed! not memory!\n");
    }

    ret = xnt_tl_cpu_traffic_l2hdr_proto_port_action_gets(config, &count);
    if(ret)
    {
        ctc_cli_out("%% cpu-traffic l2hdr-proto port-action get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(config);
        return CLI_ERROR;
    }

    for(int i = 0; i < count; i++)
    {
        if(XNT_TL_L2PDU_ACTION_TYPE_REDIRECT_TO_CPU == config[i].action)
        {
            ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: redirect-to-cpu\n", 
                config[i].port_index, config[i].l2hdr_proto);
        }
        else if(XNT_TL_L2PDU_ACTION_TYPE_COPY_TO_CPU == config[i].action)
        {
            ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: copy-to-cpu\n", 
                config[i].port_index, config[i].l2hdr_proto);
        }
        else if(XNT_TL_L2PDU_ACTION_TYPE_FWD == config[i].action)
        {
            ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: forward\n", 
                config[i].port_index, config[i].l2hdr_proto);
        }
        else
        {
            ctc_cli_out("port-index: %d, l2hdr-proto: 0x%04X  action: discard\n", 
                config[i].port_index, config[i].l2hdr_proto);
        }
    }

    if(config)
    {
        sal_free(config);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_acl_entry,
    hasi_xnt_api_cli_show_acl_entry_cmd,
    "hsai xnt-api show acl entry entry-id ENTRY_ID",
    "")
{
    xnt_tl_acl_entry_t entry;
    int32 ret = HSAI_E_NONE;

    sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));

    CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[0]);

    ret = xnt_tl_acl_entry_entry_get(&entry);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl get failed!\n");
        return CLI_ERROR;
    }

    if(XNT_TL_ACL_KEY_IPV4 == entry.key.type)
    {
        ctc_cli_out("type: ipv4, priority: %d, flag: %d\n", entry.priority, entry.key.u.ipv4_key.flag);
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_DA))
        {
            ctc_cli_out("mac da: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv4_key.mac_da[0], entry.key.u.ipv4_key.mac_da[1],
                    entry.key.u.ipv4_key.mac_da[2], entry.key.u.ipv4_key.mac_da[3],
                    entry.key.u.ipv4_key.mac_da[4], entry.key.u.ipv4_key.mac_da[5],
                    entry.key.u.ipv4_key.mac_da_mask[0], entry.key.u.ipv4_key.mac_da_mask[1],
                    entry.key.u.ipv4_key.mac_da_mask[2], entry.key.u.ipv4_key.mac_da_mask[3],
                    entry.key.u.ipv4_key.mac_da_mask[4], entry.key.u.ipv4_key.mac_da_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_MAC_SA))
        {
            ctc_cli_out("mac sa: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv4_key.mac_sa[0], entry.key.u.ipv4_key.mac_sa[1],
                    entry.key.u.ipv4_key.mac_sa[2], entry.key.u.ipv4_key.mac_sa[3],
                    entry.key.u.ipv4_key.mac_sa[4], entry.key.u.ipv4_key.mac_sa[5],
                    entry.key.u.ipv4_key.mac_sa_mask[0], entry.key.u.ipv4_key.mac_sa_mask[1],
                    entry.key.u.ipv4_key.mac_sa_mask[2], entry.key.u.ipv4_key.mac_sa_mask[3],
                    entry.key.u.ipv4_key.mac_sa_mask[4], entry.key.u.ipv4_key.mac_sa_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_DA))
        {
            ctc_cli_out("ip da: %d.%d.%d.%d, mask: %d.%d.%d.%d\n",
                ((uint8*)&entry.key.u.ipv4_key.ip_da)[3], ((uint8*)&entry.key.u.ipv4_key.ip_da)[2],
                ((uint8*)&entry.key.u.ipv4_key.ip_da)[1], ((uint8*)&entry.key.u.ipv4_key.ip_da)[0],
                ((uint8*)&entry.key.u.ipv4_key.ip_da_mask)[3], ((uint8*)&entry.key.u.ipv4_key.ip_da_mask)[2],
                ((uint8*)&entry.key.u.ipv4_key.ip_da_mask)[1], ((uint8*)&entry.key.u.ipv4_key.ip_da_mask)[0]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_IP_SA))
        {
            ctc_cli_out("ip sa: %d.%d.%d.%d, mask: %d.%d.%d.%d\n",
                ((uint8*)&entry.key.u.ipv4_key.ip_sa)[3], ((uint8*)&entry.key.u.ipv4_key.ip_sa)[2],
                ((uint8*)&entry.key.u.ipv4_key.ip_sa)[1], ((uint8*)&entry.key.u.ipv4_key.ip_sa)[0],
                ((uint8*)&entry.key.u.ipv4_key.ip_sa_mask)[3], ((uint8*)&entry.key.u.ipv4_key.ip_sa_mask)[2],
                ((uint8*)&entry.key.u.ipv4_key.ip_sa_mask)[1], ((uint8*)&entry.key.u.ipv4_key.ip_sa_mask)[0]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_PROTOCOL))
        {
            ctc_cli_out("l4 proto: %d, mask: %d\n",
                        entry.key.u.ipv4_key.l4_protocol,
                        entry.key.u.ipv4_key.l4_protocol_mask);

            if (HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE))
            {
                ctc_cli_out("icmp type: %d, mask: %d\n", entry.key.u.ipv4_key.icmp_type, entry.key.u.ipv4_key.icmp_type_mask);
            }
            if (HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE))
            {
                ctc_cli_out("icmp code: %d, mask: %d\n", entry.key.u.ipv4_key.icmp_code, entry.key.u.ipv4_key.icmp_code_mask);
            }

            if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_SRC_PORT))
            {
                ctc_cli_out(" l4 src port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv4_key.l4_src_port_0,
                            entry.key.u.ipv4_key.l4_src_port_1,
                            entry.key.u.ipv4_key.l4_src_port_use_mask);
            }
            if(HSAI_FLAG_ISSET(entry.key.u.ipv4_key.flag, XNT_TL_ACL_IPV4_KEY_FLAG_L4_DST_PORT))
            {
                ctc_cli_out(" l4 dst port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv4_key.l4_dst_port_0,
                            entry.key.u.ipv4_key.l4_dst_port_1,
                            entry.key.u.ipv4_key.l4_dst_port_use_mask);
            }
        }
    }
    else if(XNT_TL_ACL_KEY_IPV6 == entry.key.type)
    {
        ctc_cli_out("type: ipv6, priority: %d, flag: %d\n", entry.priority, entry.key.u.ipv6_key.flag);
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_DA))
        {
            ctc_cli_out("mac da: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv6_key.mac_da[0], entry.key.u.ipv6_key.mac_da[1],
                    entry.key.u.ipv6_key.mac_da[2], entry.key.u.ipv6_key.mac_da[3],
                    entry.key.u.ipv6_key.mac_da[4], entry.key.u.ipv6_key.mac_da[5],
                    entry.key.u.ipv6_key.mac_da_mask[0], entry.key.u.ipv6_key.mac_da_mask[1],
                    entry.key.u.ipv6_key.mac_da_mask[2], entry.key.u.ipv6_key.mac_da_mask[3],
                    entry.key.u.ipv6_key.mac_da_mask[4], entry.key.u.ipv6_key.mac_da_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_MAC_SA))
        {
            ctc_cli_out("mac da: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv6_key.mac_sa[0], entry.key.u.ipv6_key.mac_sa[1],
                    entry.key.u.ipv6_key.mac_sa[2], entry.key.u.ipv6_key.mac_sa[3],
                    entry.key.u.ipv6_key.mac_sa[4], entry.key.u.ipv6_key.mac_sa[5],
                    entry.key.u.ipv6_key.mac_sa_mask[0], entry.key.u.ipv6_key.mac_sa_mask[1],
                    entry.key.u.ipv6_key.mac_sa_mask[2], entry.key.u.ipv6_key.mac_sa_mask[3],
                    entry.key.u.ipv6_key.mac_sa_mask[4], entry.key.u.ipv6_key.mac_sa_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_DA))
        {
            ctc_cli_out("ip da: %08X:%08X:%08X:%08X, mask: %08X:%08X:%08X:%08X\n",
                        entry.key.u.ipv6_key.ip_da[0], entry.key.u.ipv6_key.ip_da[1],
                        entry.key.u.ipv6_key.ip_da[2], entry.key.u.ipv6_key.ip_da[3],
                        entry.key.u.ipv6_key.ip_da_mask[0], entry.key.u.ipv6_key.ip_da_mask[1],
                        entry.key.u.ipv6_key.ip_da_mask[2], entry.key.u.ipv6_key.ip_da_mask[3]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA))
        {
            ctc_cli_out("ip sa: %08X:%08X:%08X:%08X, mask: %08X:%08X:%08X:%08X\n",
                        entry.key.u.ipv6_key.ip_sa[0], entry.key.u.ipv6_key.ip_sa[1],
                        entry.key.u.ipv6_key.ip_sa[2], entry.key.u.ipv6_key.ip_sa[3],
                        entry.key.u.ipv6_key.ip_sa_mask[0], entry.key.u.ipv6_key.ip_sa_mask[1],
                        entry.key.u.ipv6_key.ip_sa_mask[2], entry.key.u.ipv6_key.ip_sa_mask[3]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_FLOW_LABEL))
        {
            ctc_cli_out("flow: %d, mask: %d\n", entry.key.u.ipv6_key.flow_label, entry.key.u.ipv6_key.flow_label_mask);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_PROTOCOL))
        {
            ctc_cli_out("l4 proto: %d, mask: %d\n",
                        entry.key.u.ipv6_key.l4_protocol,
                        entry.key.u.ipv6_key.l4_protocol_mask);

            if (HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE))
            {
                ctc_cli_out("icmp type: %d, mask: %d\n", entry.key.u.ipv6_key.icmp_type, entry.key.u.ipv6_key.icmp_type_mask);
            }
            if (HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE))
            {
                ctc_cli_out("icmp code: %d, mask: %d\n", entry.key.u.ipv6_key.icmp_code, entry.key.u.ipv6_key.icmp_code_mask);
            }

            if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_SRC_PORT))
            {
                ctc_cli_out(" l4 src port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv6_key.l4_src_port_0,
                            entry.key.u.ipv6_key.l4_src_port_1,
                            entry.key.u.ipv6_key.l4_src_port_use_mask);
            }
            if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_L4_DST_PORT))
            {
                ctc_cli_out(" l4 dst port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv6_key.l4_dst_port_0,
                            entry.key.u.ipv6_key.l4_dst_port_1,
                            entry.key.u.ipv6_key.l4_dst_port_use_mask);
            }
        }
    }
    else if(XNT_TL_ACL_KEY_IPV4_PBR == entry.key.type)
    {
        ctc_cli_out("type: ipv4, priority: %d, flag: %d\n", entry.priority, entry.key.u.ipv4_pbr_key.flag);
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_DA))
        {
            ctc_cli_out("ip da: %d.%d.%d.%d, mask: %d.%d.%d.%d\n",
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da)[3], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da)[2],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da)[1], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da)[0],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da_mask)[3], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da_mask)[2],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da_mask)[1], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_da_mask)[0]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_IP_SA))
        {
            ctc_cli_out("ip sa: %d.%d.%d.%d, mask: %d.%d.%d.%d\n",
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa)[3], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa)[2],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa)[1], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa)[0],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa_mask)[3], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa_mask)[2],
                ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa_mask)[1], ((uint8*)&entry.key.u.ipv4_pbr_key.ip_sa_mask)[0]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL))
        {
            ctc_cli_out("l4 proto: %d, mask: %d\n",
                        entry.key.u.ipv4_pbr_key.l4_protocol,
                        entry.key.u.ipv4_pbr_key.l4_protocol_mask);

            if (HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE))
            {
                ctc_cli_out("icmp type: %d, mask: %d\n", entry.key.u.ipv4_pbr_key.icmp_type, entry.key.u.ipv4_pbr_key.icmp_type_mask);
            }
            if (HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE))
            {
                ctc_cli_out("icmp code: %d, mask: %d\n", entry.key.u.ipv4_pbr_key.icmp_code, entry.key.u.ipv4_pbr_key.icmp_code_mask);
            }

            if(HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_SRC_PORT))
            {
                ctc_cli_out(" l4 src port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv4_pbr_key.l4_src_port_0,
                            entry.key.u.ipv4_pbr_key.l4_src_port_1,
                            entry.key.u.ipv4_pbr_key.l4_src_port_use_mask);
            }
            if(HSAI_FLAG_ISSET(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_L4_DST_PORT))
            {
                ctc_cli_out(" l4 dst port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv4_pbr_key.l4_dst_port_0,
                            entry.key.u.ipv4_pbr_key.l4_dst_port_1,
                            entry.key.u.ipv4_pbr_key.l4_dst_port_use_mask);
            }
        }
    }
    else if(XNT_TL_ACL_KEY_IPV6_PBR == entry.key.type)
    {
        ctc_cli_out("type: ipv6, priority: %d, flag: %d\n", entry.priority, entry.key.u.ipv6_pbr_key.flag);
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_DA))
        {
            ctc_cli_out("mac da: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv6_pbr_key.mac_da[0], entry.key.u.ipv6_pbr_key.mac_da[1],
                    entry.key.u.ipv6_pbr_key.mac_da[2], entry.key.u.ipv6_pbr_key.mac_da[3],
                    entry.key.u.ipv6_pbr_key.mac_da[4], entry.key.u.ipv6_pbr_key.mac_da[5],
                    entry.key.u.ipv6_pbr_key.mac_da_mask[0], entry.key.u.ipv6_pbr_key.mac_da_mask[1],
                    entry.key.u.ipv6_pbr_key.mac_da_mask[2], entry.key.u.ipv6_pbr_key.mac_da_mask[3],
                    entry.key.u.ipv6_pbr_key.mac_da_mask[4], entry.key.u.ipv6_pbr_key.mac_da_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_MAC_SA))
        {
            ctc_cli_out("mac da: %02X%02X.%02X%02X.%02X%02X, mask: %02X%02X.%02X%02X.%02X%02X\n",
                    entry.key.u.ipv6_pbr_key.mac_sa[0], entry.key.u.ipv6_pbr_key.mac_sa[1],
                    entry.key.u.ipv6_pbr_key.mac_sa[2], entry.key.u.ipv6_pbr_key.mac_sa[3],
                    entry.key.u.ipv6_pbr_key.mac_sa[4], entry.key.u.ipv6_pbr_key.mac_sa[5],
                    entry.key.u.ipv6_pbr_key.mac_sa_mask[0], entry.key.u.ipv6_pbr_key.mac_sa_mask[1],
                    entry.key.u.ipv6_pbr_key.mac_sa_mask[2], entry.key.u.ipv6_pbr_key.mac_sa_mask[3],
                    entry.key.u.ipv6_pbr_key.mac_sa_mask[4], entry.key.u.ipv6_pbr_key.mac_sa_mask[5]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_DA))
        {
            ctc_cli_out("ip da: %08X:%08X:%08X:%08X, mask: %08X:%08X:%08X:%08X\n",
                        entry.key.u.ipv6_pbr_key.ip_da[0], entry.key.u.ipv6_pbr_key.ip_da[1],
                        entry.key.u.ipv6_pbr_key.ip_da[2], entry.key.u.ipv6_pbr_key.ip_da[3],
                        entry.key.u.ipv6_pbr_key.ip_da_mask[0], entry.key.u.ipv6_pbr_key.ip_da_mask[1],
                        entry.key.u.ipv6_pbr_key.ip_da_mask[2], entry.key.u.ipv6_pbr_key.ip_da_mask[3]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_IP_SA))
        {
            ctc_cli_out("ip sa: %08X:%08X:%08X:%08X, mask: %08X:%08X:%08X:%08X\n",
                        entry.key.u.ipv6_pbr_key.ip_sa[0], entry.key.u.ipv6_pbr_key.ip_sa[1],
                        entry.key.u.ipv6_pbr_key.ip_sa[2], entry.key.u.ipv6_pbr_key.ip_sa[3],
                        entry.key.u.ipv6_pbr_key.ip_sa_mask[0], entry.key.u.ipv6_pbr_key.ip_sa_mask[1],
                        entry.key.u.ipv6_pbr_key.ip_sa_mask[2], entry.key.u.ipv6_pbr_key.ip_sa_mask[3]);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_FLOW_LABEL))
        {
            ctc_cli_out("flow: %d, mask: %d\n", entry.key.u.ipv6_pbr_key.flow_label, entry.key.u.ipv6_pbr_key.flow_label_mask);
        }
        if(HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL))
        {
            ctc_cli_out("l4 proto: %d, mask: %d\n",
                        entry.key.u.ipv6_pbr_key.l4_protocol,
                        entry.key.u.ipv6_pbr_key.l4_protocol_mask);

            if (HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE))
            {
                ctc_cli_out("icmp type: %d, mask: %d\n", entry.key.u.ipv6_pbr_key.icmp_type, entry.key.u.ipv6_pbr_key.icmp_type_mask);
            }
            if (HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE))
            {
                ctc_cli_out("icmp code: %d, mask: %d\n", entry.key.u.ipv6_pbr_key.icmp_code, entry.key.u.ipv6_pbr_key.icmp_code_mask);
            }

            if(HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_SRC_PORT))
            {
                ctc_cli_out(" l4 src port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv6_pbr_key.l4_src_port_0,
                            entry.key.u.ipv6_pbr_key.l4_src_port_1,
                            entry.key.u.ipv6_pbr_key.l4_src_port_use_mask);
            }
            if(HSAI_FLAG_ISSET(entry.key.u.ipv6_pbr_key.flag, XNT_TL_PBR_IPV6_KEY_FLAG_L4_DST_PORT))
            {
                ctc_cli_out(" l4 dst port: %d, mask: %d, use mask: %d\n",
                            entry.key.u.ipv6_pbr_key.l4_dst_port_0,
                            entry.key.u.ipv6_pbr_key.l4_dst_port_1,
                            entry.key.u.ipv6_pbr_key.l4_dst_port_use_mask);
            }
        }
    }

    ctc_cli_out("----------action----------\n");
    ctc_cli_out("flag: %d, vrf: %d, ipv4: %d.%d.%d.%d, ipv6: %08X:%08X:%08X:%08X\n",
                entry.action.flag, entry.action.vrf_id,
                ((uint8*)&entry.action.ipv4_nexthop)[3], ((uint8*)&entry.action.ipv4_nexthop)[2],
                ((uint8*)&entry.action.ipv4_nexthop)[1], ((uint8*)&entry.action.ipv4_nexthop)[0],
                entry.action.ipv6_nexthop[0], entry.action.ipv6_nexthop[1],
                entry.action.ipv6_nexthop[2], entry.action.ipv6_nexthop[3]);

    if(HSAI_FLAG_ISSET(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT))
    {
        ctc_cli_out("redirect port: %d\n",entry.action.port);
    }
    if(HSAI_FLAG_ISSET(entry.action.flag, XNT_TL_ACL_ACTION_FLAG_MICRO_FLOW_POLICER))
    {
        ctc_cli_out("micro flow policer id: %d\n", entry.action.micro_policer_id);
    }

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_all_acl_entry,
    hasi_xnt_api_cli_show_all_acl_entry_cmd,
    "hsai xnt-api show acl entry (count VALUE|)",
    "")
{
    xnt_tl_acl_entry_t *entry = NULL;
    uint32 count = 255;
    int32 ret = HSAI_E_NONE;

    if(argc)
    {
        CTC_CLI_GET_UINT32("count", count, argv[1]);
    }

    entry = (xnt_tl_acl_entry_t*)sal_malloc(sizeof(xnt_tl_acl_entry_t) * count);
    if(NULL == entry)
    {
        ctc_cli_out("%% xnt-api acl entry show failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_acl_entry_entry_gets(entry, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl entry show failed! %s\n", ctc_get_error_desc(ret));
        sal_free(entry);
        return CLI_ERROR;
    }

    for(int i = 0; i < count; i++)
    {
        if(XNT_TL_ACL_KEY_IPV4 == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv4", entry[i].priority, entry[i].key.u.ipv4_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV6 == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv6", entry[i].priority, entry[i].key.u.ipv6_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV4_PBR == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv4-pbr", entry[i].priority, entry[i].key.u.ipv4_pbr_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV6_PBR == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv6-pbr", entry[i].priority, entry[i].key.u.ipv6_pbr_key.flag, entry[i].action.flag);
        }
    }

    sal_free(entry);

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_acl_group,
    hasi_xnt_api_cli_show_acl_group_cmd,
    "hsai xnt-api show acl group group-id GROUP_ID",
    ""

    )
{
    xnt_tl_acl_group_info_t group;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group id", group.group_id, argv[0]);

    ret = xnt_tl_acl_group_get(&group);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl group get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("type: %d, dir: %d, class id: %d \n", group.type, group.dir, group.class_id);

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_all_acl_group,
    hasi_xnt_api_cli_show_all_acl_group_cmd,
    "hsai xnt-api show acl group (count VALUE|)",
    ""

    )
{
    xnt_tl_acl_group_info_t *group = NULL;
    uint32 count = 255;
    int32 ret = HSAI_E_NONE;

    if(argc)
    {
        CTC_CLI_GET_INTEGER("count", count, argv[1]);
    }

    group = (xnt_tl_acl_group_info_t*)sal_malloc(sizeof(xnt_tl_acl_group_info_t) * count);
    if(NULL == group)
    {
        ctc_cli_out("%% xnt-api acl get group failed! not memory!\n");
        return HSAI_E_NONE;
    }

    ret = xnt_tl_acl_group_gets(group, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl get group failed!\n");
        sal_free(group);
        return HSAI_E_NONE;
    }

    for(int i = 0; i < count; i++)
    {
        ctc_cli_out("group id: %d, type: %d, dir: %d, class id: %d\n",
                     group[i].group_id, group[i].type, group[i].dir, group[i].class_id);
    }

    sal_free(group);

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_acl_group_all_entry,
    hasi_xnt_api_cli_show_acl_group_all_entry_cmd,
    "hsai xnt-api show acl group-entry group-id GROUP_ID (count VALUE|)",
    ""
    )
{
    uint32 group_id = 0;
    xnt_tl_acl_entry_t *entry = NULL;
    uint32 count = 255;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);

    if(argc > 1)
    {
        CTC_CLI_GET_INTEGER("count", count, argv[2]);
    }

    entry = (xnt_tl_acl_entry_t*)sal_malloc(sizeof(xnt_tl_acl_entry_t) * count);
    if(NULL == entry)
    {
        ctc_cli_out("%% xnt-api acl group entry get failed! not memory!\n");
        return CLI_ERROR;
    }

    ret = xnt_tl_acl_group_entry_get(group_id, entry, &count);
    if(ret)
    {
        ctc_cli_out("%% xnt-api acl group entry get failed! %s\n", ctc_get_error_desc(ret));
        sal_free(entry);
        return CLI_ERROR;
    }

    for(int i = 0; i < count; i++)
    {
        if(XNT_TL_ACL_KEY_IPV4 == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv4", entry[i].priority, entry[i].key.u.ipv4_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV6 == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv6", entry[i].priority, entry[i].key.u.ipv6_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV4_PBR == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv4-pbr", entry[i].priority, entry[i].key.u.ipv4_pbr_key.flag, entry[i].action.flag);
        }
        else if(XNT_TL_ACL_KEY_IPV6_PBR == entry[i].key.type)
        {
            ctc_cli_out("entry id: %d, type: %-7s, priority: %d, key flag: %d, action flag: %d\n",
                entry[i].entry_id, "ipv6-pbr", entry[i].priority, entry[i].key.u.ipv4_pbr_key.flag, entry[i].action.flag);
        }
    }

    sal_free(entry);

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_acl_port,
    hasi_xnt_api_cli_show_acl_port_cmd,
    "hsai xnt-api show acl port-index GPORT_ID (ipv4|ipv6) dir (in|out)",
    ""
    )
{
    uint8 port_index = 0;
    xnt_tl_direction_t dir;
    bool enable = FALSE;
    uint8 class_id = 0;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("port index", port_index, argv[0]);

    if(0 == sal_strcmp(argv[2], "in"))
    {
        dir = XNT_TL_INGRESS;
    }
    else
    {
        dir = XNT_TL_EGRESS;
    }

    if(0 == sal_strcmp(argv[1], "ipv4"))
    {
        ret = xnt_tl_acl_port_ipv4_lookup_get(port_index, dir, &enable, &class_id);
    }
    else
    {
        ret = xnt_tl_acl_port_ipv6_lookup_get(port_index, dir, &enable, &class_id);
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl show failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("port: %d, type: %s, enable: %d, class id: %d\n", port_index, argv[1], enable, class_id);

    return CLI_SUCCESS;
}

CTC_CLI(hasi_xnt_api_cli_show_acl_pbr_port,
    hasi_xnt_api_cli_show_acl_pbr_port_cmd,
    "hsai xnt-api show acl port-index GPORT_ID (ipv4-pbr|ipv6-pbr)",
    ""
    )
{
    uint8 port_index = 0;
    bool enable = FALSE;
    uint8 class_id = 0;
    int32 ret = HSAI_E_NONE;

    CTC_CLI_GET_INTEGER("port index", port_index, argv[0]);

    if(0 == sal_strcmp(argv[1], "ipv4-pbr"))
    {
        ret = xnt_tl_pbr_port_ipv4_lookup_get(port_index, &enable, &class_id);
    }
    else
    {
        ret = xnt_tl_pbr_port_ipv6_lookup_get(port_index, &enable, &class_id);
    }

    if(ret)
    {
        ctc_cli_out("%% xnt-api acl show failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    ctc_cli_out("port: %d, type: %s, enable: %d, class id: %d\n", port_index, argv[1], enable, class_id);

    return CLI_SUCCESS;
}

#endif

#define HSAI_XNT_API_CLI_DEBUG

CTC_CLI(hsai_debug_cli_dump_all,
    hsai_debug_cli_dump_all_cmd,
    "hsai debug dump (srv6 | vlan | if | ipuc | bfd | opf | all)",
    "hsai",
    "debug",
    "dump",
    "srv6",
    "vlan",
    "port",
    "ipuc",
    "opf",
    "all")
{
    if(0 == sal_strcmp(argv[0], "srv6"))
    {
        hsai_debug_dump_module_srv6();
    }

    if(0 == sal_strcmp(argv[0], "vlan"))
    {
        hsai_debug_dump_module_vlan();
    }

    if(0 == sal_strcmp(argv[0], "if"))
    {
        hsai_debug_dump_module_if();
    }

    if(0 == sal_strcmp(argv[0], "ipuc"))
    {
        hsai_debug_dump_module_ipuc();
    }

    if(0 == sal_strcmp(argv[0], "bfd"))
    {
        hsai_debug_dump_module_bfd();
    }

    if(0 == sal_strcmp(argv[0], "opf"))
    {
        hsai_debug_dump_opf_resource();
    }

    if(0 == sal_strcmp(argv[0], "all"))
    {
        hsai_debug_dump_all_module();
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_debug_cli_module_debug_controller,
    hsai_debug_cli_module_debug_controller_cmd,
    "hsai debug module (hsai | debug | port | agg | vlan | ipuc | srv6 | notify | pkt | qos | stats | all) (enalbe|disable)",
    "hsai",
    "debug",
    "module",
    "hsai",
    "debug",
    "port",
    "agg",
    "vlan",
    "ipuc",
    "srv6",
    "notify",
    "pkt",
    "qos",
    "stats",
    "all",
    "enable",
    "disalbe")
{
    bool enable = TRUE;
    uint32 module = HSAI_DEBUG_MODULE_NONE;

    if(0 == sal_strcmp(argv[1], "enable"))
    {
        enable = FALSE;
    }

    if(0 == sal_strcmp(argv[0], "debug"))
    {
        module = HSAI_DEBUG_MODULE_DEBUG;
    }

    if(0 == sal_strcmp(argv[0], "hsai"))
    {
        module = HSAI_DEBUG_MODULE;
    }

    if(0 == sal_strcmp(argv[0], "port"))
    {
        module = HSAI_DEBUG_MODULE_PORT;
    }

    if(0 == sal_strcmp(argv[0], "agg"))
    {
        module = HSAI_DEBUG_MODULE_AGG;
    }

    if(0 == sal_strcmp(argv[0], "vlan"))
    {
        module = HSAI_DEBUG_MODULE_VLAN;
    }

    if(0 == sal_strcmp(argv[0], "ipuc"))
    {
        module = HSAI_DEBUG_MODULE_IPUC;
    }

    if(0 == sal_strcmp(argv[0], "srv6"))
    {
        module = HSAI_DEBUG_MODULE_SRV6;
    }

    if(0 == sal_strcmp(argv[0], "notify"))
    {
        module = HSAI_DEBUG_MODULE_PORT;
    }

    if(0 == sal_strcmp(argv[0], "pkt"))
    {
        module = HSAI_DEBUG_MODULE_PKT;
    }

    if(0 == sal_strcmp(argv[0], "qos"))
    {
        module = HSAI_DEBUG_MODULE_QOS;
    }

    if(0 == sal_strcmp(argv[0], "stats"))
    {
        module = HSAI_DEBUG_MODULE_STATS;
    }

    if(0 == sal_strcmp(argv[0], "all"))
    {
        if(enable)
        {
            debug_en_flags = 0x1FFF;
        }
        else
        {
            debug_en_flags = 0;
        }

        return CLI_SUCCESS;
    }

    if(enable)
    {
        HSAI_SET_FLAG(debug_en_flags, (1U << module));
    }

    return CLI_SUCCESS;
}
    
#define HSAI_XNT_API_CLI_NOTIFY

CTC_CLI(hsai_notify_cli_port_stats_report_interval_set,
    hsai_notify_cli_port_stats_report_interval_set_cmd,
    "hsai xnt-api notify port-stats-report time INTERVAL",
    "hsai",
    "xnt api",
    "notify",
    "port stats report",
    "time",
    "interval")
{
    uint32 interval = sal_atoi(argv[0]);
    uint32 ret = HSAI_E_NONE;

    ret = xnt_tl_notify_port_stats_report_timer_set(interval);
    if(ret)
    {
        ctc_cli_out("%% xnt api notify set failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

#ifndef HSAI_QOS_CLI
#define HSAI_QOS_CLI
CTC_CLI(hsai_qos_cli_wred_profile_add,
    hsai_qos_cli_wred_profile_add_cmd,
    "hsai qos add wred profile VALUE max-threshold VALUE VALUE VALUE min-threshold VALUE VALUE VALUE drop-probability VALUE VALUE VALUE",
    "hsai",
    "qos",
    "add",
    "wred",
    "profile",
    "profile name",
    "max-threshold",
    "VALUE1",
    "VALUE2",
    "VALUE3",
    "min-threshold",
    "VALUE1",
    "VALUE2",
    "VALUE3",
    "drop-probability",
    "VALUE1",
    "VALUE2",
    "VALUE3")
{
    xnt_tl_qos_wred_profile_t profile;
    uint8 index = 0;
    uint8 i = 0;
    int32 ret = 0;

    sal_memset (&profile, 0, sizeof (hsai_qos_wred_profile_t));
    sal_strncpy (profile.profile_name, argv[index++], XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    /* i = 0: max-threshold, i = 1: min-threshold */
    for (i = 0; i < 2; i++)
    {
        CTC_CLI_GET_UINT16_RANGE ("Threshold1", profile.thresholds[i].discardpercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
        index++;
        CTC_CLI_GET_UINT16_RANGE ("Threshold2", profile.thresholds[i].highLimitPercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
        index++;
        CTC_CLI_GET_UINT16_RANGE ("Threshold3", profile.thresholds[i].lowLimitPercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
        index++;
    }
    profile.thresholds[0].extendLimitPercentage = 0x44;

    /* drop probability */
    CTC_CLI_GET_UINT16_RANGE ("drpo probability1", profile.thresholds[2].discardpercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
    index++;
    CTC_CLI_GET_UINT16_RANGE ("drpo probability2", profile.thresholds[2].highLimitPercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
    index++;
    CTC_CLI_GET_UINT16_RANGE ("drpo probability3", profile.thresholds[2].lowLimitPercentage, argv[index], 0, CTC_MAX_UINT16_VALUE);
    profile.thresholds[2].extendLimitPercentage = 10;

    ret = xnt_tl_qos_wred_profile_add (&profile);
    if (ret)
    {
        ctc_cli_out ("%% add wred profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_wred_profile_del,
    hsai_qos_cli_wred_profile_del_cmd,
    "hsai qos del wred profile VALUE",
    "hsai",
    "qos",
    "del",
    "wred",
    "profile",
    "profile name")
{
    int32 ret = 0;

    ret = xnt_tl_qos_wred_profile_del (argv[0]);
    if (ret)
    {
        ctc_cli_out ("%% del wred profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_wred_profile_show,
    hsai_qos_cli_wred_profile_show_cmd,
    "hsai qos show wred profile VALUE",
    "hsai",
    "qos",
    "show",
    "wred",
    "profile",
    "profile name")
{
    xnt_tl_qos_wred_profile_t profile;
    int32 ret = 0;

    sal_memset (&profile, 0, sizeof (hsai_qos_wred_profile_t));
    sal_strncpy (profile.profile_name, argv[0], XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    ret = xnt_tl_qos_wred_profile_get (&profile);
    if (ret)
    {
        ctc_cli_out ("%% get wred profile Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("WRED Profile: %-20s\n", profile.profile_name);
    ctc_cli_out ("%-25s %-10d %-10d %-10d\n", "discardpercentage:", profile.thresholds[0].discardpercentage, 
                                                               profile.thresholds[1].discardpercentage, 
                                                               profile.thresholds[2].discardpercentage);

    ctc_cli_out ("%-25s %-10d %-10d %-10d\n", "highLimitPercentage:", profile.thresholds[0].highLimitPercentage, 
                                                               profile.thresholds[1].highLimitPercentage, 
                                                               profile.thresholds[2].highLimitPercentage);

    ctc_cli_out ("%-25s %-10d %-10d %-10d\n", "lowLimitPercentage:", profile.thresholds[0].lowLimitPercentage, 
                                                               profile.thresholds[1].lowLimitPercentage, 
                                                               profile.thresholds[2].lowLimitPercentage);

    ctc_cli_out ("%-25s %-10d %-10d %-10d\n", "extendLimitPercentage:", profile.thresholds[0].extendLimitPercentage, 
                                                               profile.thresholds[1].extendLimitPercentage, 
                                                               profile.thresholds[2].extendLimitPercentage);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_queue_profile_add,
    hsai_qos_cli_queue_profile_add_cmd,
    "hsai qos add queue profile VALUE",
    "hsai",
    "qos",
    "add",
    "queue",
    "profile",
    "profile name")
{
    int32 ret = 0;

    ret = xnt_tl_qos_queue_profile_add (argv[0]);
    if (ret)
    {
        ctc_cli_out ("%% create queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_queue_profile_set,
    hsai_qos_cli_queue_profile_set_cmd,
    "hsai qos set queue profile VALUE queue-id VALUE priority VALUE weight VALUE shape (none| (cir VALUE cbs VALUE (pir VALUE pbs VALUE |))) (wred-profile VALUE|)",
    "hsai",
    "qos",
    "set",
    "queue",
    "profile",
    "profile name",
    "queue-id",
    "queue Id",
    "priority",
    "pri",
    "weight",
    "weight Value",
    "shape",
    "none",
    "cir",
    "CIR",
    "cbs",
    "CBS",
    "pir",
    "PIR",
    "pbs",
    "PBS",
    "wred profile",
    "value")
{
    xnt_tl_qos_queue_info_t queue_cfg;
    uint8 index = 1;
    uint8 queue_id = 0;
    int32 ret = 0;

    sal_memset (&queue_cfg, 0, sizeof (xnt_tl_qos_queue_info_t));

    CTC_CLI_GET_UINT8_RANGE ("queue_id", queue_id, argv[index], 0, XNT_TL_QUEUE_AND_PRI_PARAM_MAX);
    index++;
    CTC_CLI_GET_UINT8_RANGE ("priority", queue_cfg.pri, argv[index], 0, XNT_TL_QUEUE_AND_PRI_PARAM_MAX);
    index++;
    CTC_CLI_GET_UINT8_RANGE ("weight", queue_cfg.weight, argv[index], 1, XNT_TL_QUEUE_WEIGHT_NUM_MAX);
    index++;

    if (0 == sal_strncmp("n", argv[index], 1))
    {
        index++;
        queue_cfg.shape.enable = 0;
    }
    else 
    {
        queue_cfg.shape.enable = 1;
        if ((argc > index) && (0 == sal_strcmp ("cir", argv[index])))
        {
            index++;
            CTC_CLI_GET_UINT32_RANGE ("CIR", queue_cfg.shape.cir, argv[index], 0, CTC_MAX_UINT32_VALUE);
            index++;
        }
        if ((argc > index) && (0 == sal_strcmp ("cbs", argv[index])))
        {
            index++;
            CTC_CLI_GET_UINT32_RANGE ("CBS", queue_cfg.shape.cbs, argv[index], 0, CTC_MAX_UINT32_VALUE);
            index++;
        }
        if ((argc > index) && (0 == sal_strcmp ("pir", argv[index])))
        {
            index++;
            CTC_CLI_GET_UINT32_RANGE ("PIR", queue_cfg.shape.pir, argv[index], 0, CTC_MAX_UINT32_VALUE);
            index++;
        }
        if ((argc > index) && (0 == sal_strcmp ("pbs", argv[index])))
        {
            index++;
            CTC_CLI_GET_UINT32_RANGE ("PBS", queue_cfg.shape.pbs, argv[index], 0, CTC_MAX_UINT32_VALUE);
            index++;
        }

        if (0 == queue_cfg.shape.pir)
        {
            queue_cfg.shape.pir = queue_cfg.shape.cir;
        }

        if (0 == queue_cfg.shape.pbs)
        {
            queue_cfg.shape.pbs = queue_cfg.shape.cbs;
        }
    }

    if ((argc > index) && (0 == sal_strncmp ("w", argv[index++], 1)))
    {
        sal_strncpy (queue_cfg.wred_profile_name, argv[index], XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);
    }

    ret = xnt_tl_qos_queue_profile_set (argv[0], queue_id, &queue_cfg);
    if (ret)
    {
        ctc_cli_out ("%% set queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_queue_profile_del,
    hsai_qos_cli_queue_profile_del_cmd,
    "hsai qos del queue profile VALUE",
    "hsai",
    "qos",
    "del",
    "queue",
    "profile",
    "profile name")
{
    int32 ret = 0;

    ret = xnt_tl_qos_queue_profile_del (argv[0]);
    if (ret)
    {
        ctc_cli_out ("%% del queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_queue_profile_show,
    hsai_qos_cli_queue_profile_show_cmd,
    "hsai qos show queue profile VALUE",
    "hsai",
    "qos",
    "show",
    "queue",
    "profile",
    "profile name")
{
    xnt_tl_qos_flow_queue_profile_t flow_queue;
    int32 ret = 0;
    uint8 i = 0;

    sal_memset (&flow_queue, 0, sizeof (xnt_tl_qos_flow_queue_profile_t));
    sal_strncpy (flow_queue.profile_name, argv[0], HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

    ret = xnt_tl_qos_queue_profile_get (&flow_queue);
    if (ret)
    {
        ctc_cli_out ("%% show queue profile Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("===============================================\n");
    ctc_cli_out ("Name: %-15s\n", flow_queue.profile_name);
    for (i = 0; i < XNT_TL_MAX_QUEUE_NUM; i++)
    {
        ctc_cli_out ("-----------------------------------------------\n");
        ctc_cli_out ("Queue id: %-15d\n", i);
        ctc_cli_out ("Priority: %-15d\n", flow_queue.queue[i].pri);
        ctc_cli_out ("Shape Cir: %-15u (kbps)\n", flow_queue.queue[i].shape.cir);
        ctc_cli_out ("Shape Cbs: %-15d (bytes)\n", flow_queue.queue[i].shape.cbs);
        ctc_cli_out ("Shape Pir: %-15u (kbps)\n", flow_queue.queue[i].shape.pir);
        ctc_cli_out ("Shape Pbs: %-15d (bytes)\n", flow_queue.queue[i].shape.pbs);
        if (sal_strlen (flow_queue.queue[i].wred_profile_name) > 0)
        {
            ctc_cli_out ("Queue Drop: %-15s\n", flow_queue.queue[i].wred_profile_name);
        }
        ctc_cli_out ("-----------------------------------------------\n");
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_queue_profile_add,
    hsai_qos_cli_port_queue_profile_add_cmd,
    "hsai qos add port queue port-index GPORT queue profile VALUE",
    "hsai",
    "qos",
    "add",
    "port",
    "queue",
    "port-index",
    "port index",
    "queue",
    "queue profile",
    "queue profile name")
{
    uint8 port_index = 0;
    int32 ret = 0;

    CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_apply_profile (port_index, argv[1]);
    if (ret)
    {
        ctc_cli_out ("%% apply port queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_queue_profile_del,
    hsai_qos_cli_port_queue_profile_del_cmd,
    "hsai qos del port queue port-index GPORT",
    "hsai",
    "qos",
    "del",
    "port",
    "queue",
    "port-index",
    "port index")
{
    uint8 port_index = 0;
    int32 ret = 0;

    CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_unapply_profile (port_index);
    if (ret)
    {
        ctc_cli_out ("%% unapply port queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_queue_profile_show,
    hsai_qos_cli_port_queue_profile_show_cmd,
    "hsai qos show port queue port-index GPORT",
    "hsai",
    "qos",
    "show",
    "port",
    "queue",
    "port-index",
    "port index")
{
    xnt_tl_qos_port_queue_t port_queue;
    int32 ret = 0;

    sal_memset (&port_queue, 0, sizeof (xnt_tl_qos_port_queue_t));

    CTC_CLI_GET_UINT8 ("port-index", port_queue.port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_apply_info_get (&port_queue);
    if (ret)
    {
        ctc_cli_out ("%% get port queue profile Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("===============================================\n");
    ctc_cli_out ("port Index: %-20d\n", port_queue.port_index);
    ctc_cli_out ("queue Profile: %-20s\n", port_queue.queue_profile_name);

    return CLI_SUCCESS;
}


CTC_CLI(hsai_qos_cli_port_shape_set,
    hsai_qos_cli_port_shape_set_cmd,
    "hsai qos shape port-index GPORT (none | pir PIR (pbs PBS|))",
    "hsai",
    "qos",
    "shape",
    "port-index",
    "port index",
    "cancel port shaping",
    "config pir",
    "PIR in kbps/pps",
    "config pbs",
    "PBS")
{
    xnt_tl_qos_port_shape_t port_shape;
    int32 ret = CLI_SUCCESS;
    
    sal_memset (&port_shape, 0, sizeof (xnt_tl_qos_port_shape_t));

    CTC_CLI_GET_UINT8 ("port-index", port_shape.port_index, argv[0]);
    if (0 == sal_strncmp("n", argv[1], 1))
    {
        port_shape.enable = 0;
    }
    else if (0 == sal_strncmp("p", argv[1], 1))
    {
        port_shape.enable = 1;
        CTC_CLI_GET_UINT32_RANGE("pir", port_shape.pir, argv[2], 0, CTC_MAX_UINT32_VALUE);
    }

    if(argc > 3)
    {
        CTC_CLI_GET_UINT32_RANGE("pbs", port_shape.pbs, argv[4], 0, CTC_MAX_UINT32_VALUE);
    }

    ret = xnt_tl_qos_port_shape_set(&port_shape);
    if (ret)
    {
        ctc_cli_out ("%% set port shape Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_shape_show,
    hsai_qos_cli_port_shape_show_cmd,
    "hsai qos show port shape port-index GPORT",
    "hsai",
    "qos",
    "show",
    "port",
    "shape",
    "port-index",
    "port index")
{
    xnt_tl_qos_port_shape_t port_shape;
    int32 ret = CLI_SUCCESS;

    sal_memset (&port_shape, 0, sizeof (xnt_tl_qos_port_shape_t));

    CTC_CLI_GET_UINT8 ("port-index", port_shape.port_index, argv[0]);

    ctc_cli_out ("===============================================\n");
    ctc_cli_out ("port Index: %-20d\n", port_shape.port_index);

    ret = xnt_tl_qos_port_shape_get(&port_shape);
    if (ret)
    {
        ctc_cli_out ("%% get port shape Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("shape-en: %-20d\n", port_shape.enable);
    ctc_cli_out ("pir(kbps/pps): %-20d\n", port_shape.pir);
    ctc_cli_out ("pbs(kb/pkt): %-20d\n", port_shape.pbs);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_flow_policer_add,
    hsai_qos_cli_flow_policer_add_cmd,
    "hsai qos add policer flow POLICER_ID mode rfc2698 (cir CIR) (pir PIR) (cbs CBS|) (pbs PBS|)",
    "hsai",
    "qos",
    "add",
    "policer",
    "flow",
    "policer id",
    "mode",
    "rfc2698",
    "config cir",
    "CIR in kbps/pps",
    "config pir",
    "PIR in kbps/pps",
    "config cbs",
    "CBS, Burst size in kb/pkt, default is 64",
    "config pbs",
    "PBS, Burst size in kb/pkt, default is 64")
{
    xnt_tl_qos_policer_t qos_policer;
    int32 ret = CLI_SUCCESS;
    uint16_t index = 0;

    sal_memset(&qos_policer, 0, sizeof(xnt_tl_qos_policer_t));

    CTC_CLI_GET_UINT16("policer id", qos_policer.policer_id, argv[0]);
    qos_policer.cbs = 64;
    qos_policer.pbs = 64;

    index = CTC_CLI_GET_ARGC_INDEX("cir");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT32_RANGE("cir", qos_policer.cir, argv[index + 1], 0, CTC_MAX_UINT32_VALUE);
    }

    index = CTC_CLI_GET_ARGC_INDEX("pir");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT32_RANGE("pir", qos_policer.pir, argv[index + 1], 0, CTC_MAX_UINT32_VALUE);
    }

    index = CTC_CLI_GET_ARGC_INDEX("cbs");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT32_RANGE("cbs", qos_policer.cbs, argv[index + 1], 0, CTC_MAX_UINT32_VALUE);
    }

    index = CTC_CLI_GET_ARGC_INDEX("pbs");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT32_RANGE("pbs", qos_policer.pbs, argv[index + 1], 0, CTC_MAX_UINT32_VALUE);
    }

    ret = xnt_tl_qos_flow_policer_add(&qos_policer);
    if (ret)
    {
        ctc_cli_out ("%% add flow policer Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_flow_policer_del,
    hsai_qos_cli_flow_policer_del_cmd,
    "hsai qos del policer flow POLICER_ID",
    "hsai",
    "qos",
    "del",
    "policer",
    "flow",
    "policer id")
{
    xnt_tl_qos_policer_t qos_policer;
    int32 ret = CLI_SUCCESS;

    sal_memset(&qos_policer, 0, sizeof(xnt_tl_qos_policer_t));

    CTC_CLI_GET_UINT16("policer id", qos_policer.policer_id, argv[0]);

    ret = xnt_tl_qos_flow_policer_del(&qos_policer);
    if (ret)
    {
        ctc_cli_out ("%% del flow policer Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}


CTC_CLI(hsai_qos_cli_flow_policer_show,
    hsai_qos_cli_flow_policer_show_cmd,
    "hsai qos show policer flow POLICER_ID",
    "hsai",
    "qos",
    "show",
    "policer",
    "flow",
    "policer id")
{
    xnt_tl_qos_policer_t qos_policer;
    int32 ret = CLI_SUCCESS;

    sal_memset (&qos_policer, 0, sizeof (xnt_tl_qos_policer_t));

    CTC_CLI_GET_UINT8 ("port-index", qos_policer.policer_id, argv[0]);

    ctc_cli_out ("===============================================\n");
    ctc_cli_out ("policer id: %-20d\n", qos_policer.policer_id);

    ret = xnt_tl_qos_flow_policer_get(&qos_policer);
    if (ret)
    {
        ctc_cli_out ("%% get flow policer Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("cir(kbps/pps): %-20d\n", qos_policer.cir);
    ctc_cli_out ("pir(kbps/pps): %-20d\n", qos_policer.pir);
    ctc_cli_out ("cbs(kb/pkt): %-20d\n", qos_policer.cbs);
    ctc_cli_out ("pbs(kb/pkt): %-20d\n", qos_policer.pbs);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_domain_map_egs_set,
    hsai_qos_cli_domain_map_egs_set_cmd,
    "hsai xnt-api qos set (domain DOMAIN) map (priority PRIORITY) (color (green | yellow | red)) to \
    (cos COS | dscp DSCP)",
    "hsai",
    "xnt api",
    CTC_CLI_QOS_STR,
    "set",
    CTC_CLI_QOS_DOMAIN_STR,
    CTC_CLI_QOS_DOMAIN_VALUE,
    "Mapping",
    "Priority",
    CTC_CLI_PRIORITY_VALUE,
    "Color",
    "Green",
    "Yellow",
    "Red",
    "To",
    "Cos",
    "<0-7>",
    "Dscp",
    "<0-63>")
{
    xnt_tl_qos_domain_map_t domain;
    int32 ret = CLI_SUCCESS;
    uint16 index = 0;

    sal_memset(&domain, 0, sizeof(xnt_tl_qos_domain_map_t));

    index = CTC_CLI_GET_ARGC_INDEX("domain");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("qos domain", domain.domain_id, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("priority", domain.priority, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("green");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_GREEN;
    }

    index = CTC_CLI_GET_ARGC_INDEX("yellow");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_YELLOW;
    }

    index = CTC_CLI_GET_ARGC_INDEX("red");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_RED;
    }

    index = CTC_CLI_GET_ARGC_INDEX("cos");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("cos", domain.hdr_pri.cos, argv[index + 1]);
        domain.type = XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS;
    }

    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("dscp", domain.hdr_pri.dscp, argv[index + 1]);
        domain.type = XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP;
    }

    ret = xnt_tl_qos_domain_set(&domain);
    if (ret < 0)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_domain_map_igs_set,
    hsai_qos_cli_domain_map_igs_set_cmd,
    "hsai xnt-api qos set (domain DOMAIN) map (cos COS| dscp DSCP) \
    to (priority PRIORITY) (color (green |yellow | red))",
    "hsai",
    "xnt api",
    CTC_CLI_QOS_STR,
    "set",
    CTC_CLI_QOS_DOMAIN_STR,
    CTC_CLI_QOS_DOMAIN_VALUE,
    "Mapping",
    "Cos",
    "<0-7>",
    "Dscp",
    "<0-63>",
    "To",
    "Priority",
    CTC_CLI_PRIORITY_VALUE,
    "Color",
    "Green",
    "Yellow",
    "Red")
{
    xnt_tl_qos_domain_map_t domain;
    int32 ret = CLI_SUCCESS;
    uint16 index = 0;

    sal_memset(&domain, 0, sizeof(xnt_tl_qos_domain_map_t));

    index = CTC_CLI_GET_ARGC_INDEX("domain");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("qos domain", domain.domain_id, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("cos");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("cos", domain.hdr_pri.cos, argv[index + 1]);
        domain.type = XNT_TL_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR;
    }

    index = CTC_CLI_GET_ARGC_INDEX("dscp");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("dscp", domain.hdr_pri.dscp, argv[index + 1]);
        domain.type = XNT_TL_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR;
    }

    index = CTC_CLI_GET_ARGC_INDEX("priority");
    if (0xFF != index)
    {
        CTC_CLI_GET_UINT8("priority", domain.priority, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX("green");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_GREEN;
    }

    index = CTC_CLI_GET_ARGC_INDEX("yellow");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_YELLOW;
    }

    index = CTC_CLI_GET_ARGC_INDEX("red");
    if (0xFF != index)
    {
        domain.color = XNT_TL_QOS_COLOR_RED;
    }

    ret = xnt_tl_qos_domain_set(&domain);
    if (ret < 0)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_domain_set,
    hsai_qos_cli_port_domain_set_cmd,
	"hsai xnt-api qos set port-index  GPHYPORT_ID domain DOMAIN type (stag-cos|ctag-cos)",
	"hsai",
	"xnt api",
	"qos",
	"set",
	"port",
	"port index",
	CTC_CLI_QOS_DOMAIN_STR,
	CTC_CLI_QOS_DOMAIN_VALUE,
	"type",
	"stag cos",
	"ctag cos")
{
    int32 ret = 0;
    uint8 port_index;
    uint8 dscp_select_map = 0;
    uint32 domain_id;
    xnt_tl_qos_trust_type_t type;

    CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);
    CTC_CLI_GET_UINT32 ("domain id", domain_id,argv[1]);

    if(0 == sal_strcmp("stag-cos", argv[2]))
    {
        type = XNT_TL_QOS_TRUST_STAG_COS;
    }
    else if(0 == sal_strcmp("ctag-cos", argv[2]))
    {
        type = XNT_TL_QOS_TRUST_CTAG_COS;
    }

    ret = xnt_tl_qos_port_priority_map_set(port_index, domain_id, type, dscp_select_map);
    if(ret)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_qos_cli_port_domain_set_dscp,
	hsai_qos_cli_port_domain_set_dscp_cmd,
	"hsai xnt-api qos set port-index GPHYPORT_ID domain DOMAIN type dscp (dscp-select-map|)",
	"hsai",
	"xnt api",
	"qos",
	"set",
	"port",
	"port index",
	CTC_CLI_QOS_DOMAIN_STR,
	CTC_CLI_QOS_DOMAIN_VALUE,
	"type",
	"dscp",
	"dscp-select-map")
{
	int32 ret = 0;
	uint8 port_index;
	uint8 dscp_select_map = 0;
	uint32 domain_id;
	xnt_tl_qos_trust_type_t type;

	CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);
	CTC_CLI_GET_UINT32 ("domain id", domain_id,argv[1]);

	type = XNT_TL_QOS_TRUST_DSCP;
	if (argc > 2)
	{
		dscp_select_map = 1;
	}

	ret = xnt_tl_qos_port_priority_map_set(port_index, domain_id, type, dscp_select_map);
	if(ret)
	{
		ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
		return CLI_ERROR;
	}

	return CLI_SUCCESS;
}

#endif

#ifndef HSAI_MIRROR_CLI
#define HSAI_MIRROR_CLI
CTC_CLI(hsai_mirror_cli_set_port_enable,
    hsai_mirror_cli_set_port_enable_cmd,
    "hsai xnt-api mirror source port-index GPHYPORT_ID direction (ingress | egress | both) (enable session <0-3> | disable)",
    "hsai",
    "xnt api",
    "mirror",
    "source port",
    "port",
    "port index",
    "The direction of monitored traffic",
    "Mirror received traffic",
    "Mirror transmitted traffic",
    "Mirror received and transmitted traffic",
    "Mirror enable",
    "Configure a mirror session",
    "Session_id range <0-3>, cpu mirror don't care session id",
    "Mirror disable")
{
    uint8 gport = 0;
    uint8 session_id = 0;
    xnt_tl_mirror_dir_t dir = XNT_TL_MIRROR_DIR_BOTH_DIRECTION;
    int32 ret = 0;


    CTC_CLI_GET_UINT32("gport", gport, argv[0]);

    if(0 == sal_strcmp(argv[1], "ingress"))
    {
        dir = XNT_TL_MIRROR_DIR_INGRESS;
    }
    else if(0 == sal_strcmp(argv[1], "egress"))
    {
        dir = XNT_TL_MIRROR_DIR_EGRESS;
    }
    else if(0 == sal_strcmp(argv[1], "both"))
    {
        dir = XNT_TL_MIRROR_DIR_BOTH_DIRECTION;
    }

    if(0 == sal_strcmp(argv[2], "enable"))
    {
        CTC_CLI_GET_UINT8("session", session_id, argv[4]);

        ret = xnt_tl_mirror_src_port_en_add(gport, dir, session_id);
        if(ret)
        {
            ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
            return CLI_ERROR;
        }
    }
    else if(0 == sal_strcmp(argv[2], "disable"))
    {
        ret = xnt_tl_mirror_src_port_en_del(gport, dir, session_id);
        if(ret)
        {
            ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
            return CLI_ERROR;
        }
    }    
    else
    {
        ctc_cli_out("%% invalid type!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_mirror_cli_add_session,
    hsai_mirror_cli_add_session_cmd,
    "hsai xnt-api mirror destination add port-index GPHYPORT_ID session <0-3>",
    "hsai",
    "xnt api",
    "mirror",
    "destination port",
    "add",
    "port",
    "port index",
    "session",
    "session id",
    "The direction of monitored traffic",
    "Mirror received traffic",
    "Mirror transmitted traffic",
    "Mirror received and transmitted traffic")
{
    uint8 gport = 0;
    uint8 session_id = 0;
    int32 ret = 0;


    CTC_CLI_GET_UINT32("gport", gport, argv[0]);

    CTC_CLI_GET_UINT8("session", session_id, argv[1]);

    ret = xnt_tl_mirror_dst_port_en_add(gport, session_id);
    if(ret)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_mirror_cli_remove_session,
    hsai_mirror_cli_remove_session_cmd,
    "hsai xnt-api mirror destination remove session <0-3>",
    "hsai",
    "xnt api",
    "mirror",
    "destination port",
    "remove destination",
    "session",
    "session id")
{
    uint8 session_id = 0;
    int32 ret = 0;


    CTC_CLI_GET_UINT8("session", session_id, argv[0]);

    ret = xnt_tl_mirror_dst_port_en_del(session_id);
    if(ret)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_mirror_info_show,
    hsai_mirror_info_show_cmd,
    "hsai xnt-api show mirror info brief",
    "hsai",
    "xnt api",
    "show",
    "mirror",
    "information",
    "brief")
{
    uint8 lchip = 0;
    int32 ret = 0;


    ret = xnt_tl_mirror_info_getall(lchip);
    if(ret)
    {
        ctc_cli_out("%% ret = %d, %s\n", ret, ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}
#endif

CTC_CLI(hsai_xnt_api_cli_twamp_client_ipv4_add,
           hsai_xnt_api_cli_twamp_client_ipv4_add_cmd,
           "hsai xnt-api twamp client add session <1-4> sender-ip A.B.C.D responder-ip A.B.C.D sender-port <1024-65535> responder-port <1-65535> (dscp <0-63>|) (padding <64-8500>|)",
           "hsai",
           "xnt api",
           "twamp",
           "client side",
           "add",
           "twamp test session",
           "session ID",
           "sender ip address",
           "ip address",
           "responder ip address",
           "ip address",
           "sender udp port",
           "udp port num",
           "responder udp port",
           "udp port num",
           "dscp",
           "dscp value",
           "packet padding",
           "padding len")
{
    uint8 index;
    int32 ret;
    xnt_tl_twamp_light_client_t twamp_client;

    sal_memset(&twamp_client, 0, sizeof(xnt_tl_twamp_light_client_t));

    CTC_CLI_GET_UINT32("session id", twamp_client.session_id, argv[0]);
    CTC_CLI_GET_IPV4_ADDRESS("sender ip", twamp_client.sender_ip.ipv4, argv[1]);
    CTC_CLI_GET_IPV4_ADDRESS("responder ip", twamp_client.responder_ip.ipv4, argv[2]);
    CTC_CLI_GET_INTEGER("sender port", twamp_client.sender_port, argv[3]);
    CTC_CLI_GET_INTEGER("responder port", twamp_client.responder_port, argv[4]);

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("dscp");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("dscp", twamp_client.dscp, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("padding");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("padding", twamp_client.padding_len, argv[index + 1]);
    }
    else
    {
        twamp_client.padding_len = XNT_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT;
    }

    twamp_client.link_type = XNT_TL_TWAMP_LINK_TYPE_IPV4;

    ret = xnt_tl_twamp_light_client_add(&twamp_client);
    if(ret)
    {
        ctc_cli_out("%% twamp client add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_client_ipv6_add,
           hsai_xnt_api_cli_twamp_client_ipv6_add_cmd,
           "hsai xnt-api twamp client add session <1-4> sender-ip X:X::X:X responder-ip X:X::X:X sender-port <1024-65535> responder-port <1-65535> (dscp <0-63>|) (padding <64-8500>|)",
           "hsai",
           "xnt api",
           "twamp",
           "client side",
           "add",
           "twamp test session",
           "session ID",
           "sender ip address",
           "ip address",
           "responder ip address",
           "ip address",
           "sender udp port",
           "udp port num",
           "responder udp port",
           "udp port num",
           "dscp",
           "dscp value",
           "packet padding",
           "padding len")
{
    uint8 index;
    int32 ret;
    xnt_tl_twamp_light_client_t twamp_client;

    sal_memset(&twamp_client, 0, sizeof(xnt_tl_twamp_light_client_t));

    CTC_CLI_GET_UINT32("session id", twamp_client.session_id, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sender ip", twamp_client.sender_ip.ipv6, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("responder ip", twamp_client.responder_ip.ipv6, argv[2]);
    CTC_CLI_GET_INTEGER("sender port", twamp_client.sender_port, argv[3]);
    CTC_CLI_GET_INTEGER("responder port", twamp_client.responder_port, argv[4]);

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("dscp");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("dscp", twamp_client.dscp, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("padding");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("padding", twamp_client.padding_len, argv[index + 1]);
    }
    else
    {
        twamp_client.padding_len = XNT_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT;
    }

    twamp_client.link_type = XNT_TL_TWAMP_LINK_TYPE_IPV6;

    ret = xnt_tl_twamp_light_client_add(&twamp_client);
    if(ret)
    {
        ctc_cli_out("%% twamp client add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_client_srv6_add,
           hsai_xnt_api_cli_twamp_client_srv6_add_cmd,
           "hsai xnt-api twamp client add session <1-4> sender-sid X:X::X:X responder-sid X:X::X:X encap-source X:X::X:X sender-port <1024-65535> responder-port <1-65535> (dscp <0-63>|) (padding <64-8500>|)",
           "hsai",
           "xnt api",
           "twamp",
           "client side",
           "add",
           "twamp test session",
           "session ID",
           "sender SID",
           "SID",
           "responder SID",
           "SID",
           "srv6 encapulation source",
           "source ipv6 address",
           "sender udp port",
           "udp port num",
           "responder udp port",
           "udp port num",
           "dscp",
           "dscp value",
           "packet padding",
           "padding len")
{
    
    uint8 index;
    int32 ret;
    xnt_tl_twamp_light_client_t twamp_client;

    sal_memset(&twamp_client, 0, sizeof(xnt_tl_twamp_light_client_t));

    CTC_CLI_GET_UINT32("session id", twamp_client.session_id, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("sender ip", twamp_client.sender_ip.ipv6, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("responder ip", twamp_client.responder_ip.ipv6, argv[2]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("encap source", twamp_client.srv6_source, argv[3]);
    CTC_CLI_GET_INTEGER("sender port", twamp_client.sender_port, argv[4]);
    CTC_CLI_GET_INTEGER("responder port", twamp_client.responder_port, argv[5]);

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("dscp");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("dscp", twamp_client.dscp, argv[index + 1]);
    }
    else
    {
        twamp_client.dscp = XNT_TWAMP_LIGHT_SENDER_DSCP_DEFAULT;
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("padding");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("padding", twamp_client.padding_len, argv[index + 1]);
    }
    else
    {
        twamp_client.padding_len = XNT_TWAMP_LIGHT_SENDER_PADDING_LEN_DEFAULT;
    }

    twamp_client.link_type = XNT_TL_TWAMP_LINK_TYPE_SRV6;

    ret = xnt_tl_twamp_light_client_add(&twamp_client);
    if(ret)
    {
        ctc_cli_out("%% twamp client add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_client_del,
           hsai_xnt_api_cli_twamp_client_del_cmd,
           "hsai xnt-api twamp client delete session <1-4>",
           "hsai",
           "xnt api",
           "twamp",
           "client side",
           "delete",
           "twamp test session",
           "session ID")
{
    uint32 session_id;
    int32 ret;

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_light_client_del(session_id);
    if(ret)
    {
        ctc_cli_out("%% twamp client delete failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_sender_start,
           hsai_xnt_api_cli_twamp_sender_start_cmd,
           "hsai xnt-api twamp sender start session <1-4> (duration <1-120> | packet-count <1-65535> | continual) (rate <1-1000000>|) (ipg <1-63>|) (timeout <0-10>|)",
           "hsai",
           "xnt api",
           "twamp",
           "sender",
           "twamp test session",
           "start",
           "session ID",
           "duration time",
           "time (unit : second)",
           "assign packet count",
           "packet count",
           "continual",
           "send rate",
           "rate (unit : bit/ms)",
           "inter-packet gap",
           "ipg value",
           "timeout period for retransmission after packet interaction fails",
           "timeout value (unit : second)")
{
    uint8 index;
    int32 ret;
    xnt_tl_twamp_light_sender_config_t twamp_sender;

    sal_memset(&twamp_sender, 0, sizeof(xnt_tl_twamp_light_sender_config_t));
    twamp_sender.rate = XNT_TWAMP_LIGHT_SENDER_SEND_RATE_DEFAULT;
    twamp_sender.ipg = XNT_TWAMP_LIGHT_SENDER_SEND_IPG_DEFAULT;
    twamp_sender.timeout = XNT_TWAMP_LIGHT_SENDER_SEND_TIMEOUT_DEFAULT;

    CTC_CLI_GET_UINT32("session id", twamp_sender.session_id, argv[0]);

    if (0 == sal_strcmp("duration", argv[1]))
    {
        twamp_sender.mode = XNT_TL_TWAMP_LIGHT_SENDER_MODE_DURATION;
        CTC_CLI_GET_INTEGER("duration", twamp_sender.period, argv[2]);
    }
    
    if (0 == sal_strcmp("packet-count", argv[1]))
    {
        twamp_sender.mode = XNT_TL_TWAMP_LIGHT_SENDER_MODE_PKT_CNT;
        CTC_CLI_GET_INTEGER("packet cnt", twamp_sender.pkt_cnt, argv[2]);
    }

    else if (0 == sal_strcmp("continual", argv[1]))
    {
        twamp_sender.mode = XNT_TL_TWAMP_LIGHT_SENDER_MODE_CONTINUE;
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("rate");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("rate", twamp_sender.rate, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("ipg");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("ipg", twamp_sender.ipg, argv[index + 1]);
    }

    index = CTC_CLI_GET_ARGC_INDEX_ENHANCE("timeout");
    if (0xFF != index)
    {
        CTC_CLI_GET_INTEGER("timeout", twamp_sender.timeout, argv[index + 1]);
    }

    ret = xnt_tl_twamp_light_sender_start(&twamp_sender);
    if(ret)
    {
        ctc_cli_out("%% twamp sender start failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_sender_stop,
           hsai_xnt_api_cli_twamp_sender_stop_cmd,
           "hsai xnt-api twamp sender stop session <1-4>",
           "hsai",
           "xnt api",
           "twamp",
           "sender",
           "stop",
           "twamp test session",
           "session ID")
{
    uint32 session_id;
    int32 ret;

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_light_sender_stop(session_id);
    if(ret)
    {
        ctc_cli_out("%% twamp sender stop failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_responder_ipv4_add,
           hsai_xnt_api_cli_twamp_responder_ipv4_add_cmd,
           "hsai xnt-api twamp responder add session <1-4> local-ip A.B.C.D remote-ip A.B.C.D local-port <1-65535> remote-port <1024-65535>",
           "hsai",
           "xnt api",
           "twamp",
           "responder side",
           "add",
           "twamp test session",
           "session ID",
           "local ip address",
           "ip address",
           "remote ip address",
           "ip address",
           "local udp port",
           "udp port num",
           "remote udp port",
           "udp port num")
{
    //uint8 index;
    int32 ret;
    xnt_tl_twamp_light_responder_t twamp_responder;

    sal_memset(&twamp_responder, 0, sizeof(xnt_tl_twamp_light_responder_t));

    CTC_CLI_GET_UINT32("session id", twamp_responder.session_id, argv[0]);
    CTC_CLI_GET_IPV4_ADDRESS("local ip", twamp_responder.local_ip.ipv4, argv[1]);
    CTC_CLI_GET_IPV4_ADDRESS("remote ip", twamp_responder.remote_ip.ipv4, argv[2]);
    CTC_CLI_GET_INTEGER("local port", twamp_responder.local_port, argv[3]);
    CTC_CLI_GET_INTEGER("remote port", twamp_responder.remote_port, argv[4]);

    twamp_responder.link_type = XNT_TL_TWAMP_LINK_TYPE_IPV4;

    ret = xnt_tl_twamp_light_responder_add(&twamp_responder);
    if(ret)
    {
        ctc_cli_out("%% twamp responder add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_responder_ipv6_add,
           hsai_xnt_api_cli_twamp_responder_ipv6_add_cmd,
           "hsai xnt-api twamp responder add session <1-4> local-ip X:X::X:X remote-ip X:X::X:X local-port <1-65535> remote-port <1024-65535>",
           "hsai",
           "xnt api",
           "twamp",
           "responder side",
           "add",
           "twamp test session",
           "session ID",
           "local ip address",
           "ip address",
           "remote ip address",
           "ip address",
           "local udp port",
           "udp port num",
           "remote udp port",
           "udp port num")
{
    //uint8 index;
    int32 ret;
    xnt_tl_twamp_light_responder_t twamp_responder;

    sal_memset(&twamp_responder, 0, sizeof(xnt_tl_twamp_light_responder_t));

    CTC_CLI_GET_UINT32("session id", twamp_responder.session_id, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("local ip", twamp_responder.local_ip.ipv6, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("remote ip", twamp_responder.remote_ip.ipv6, argv[2]);
    CTC_CLI_GET_INTEGER("local port", twamp_responder.local_port, argv[3]);
    CTC_CLI_GET_INTEGER("remote port", twamp_responder.remote_port, argv[4]);

    twamp_responder.link_type = XNT_TL_TWAMP_LINK_TYPE_IPV6;

    ret = xnt_tl_twamp_light_responder_add(&twamp_responder);
    if(ret)
    {
        ctc_cli_out("%% twamp responder add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_responder_srv6_add,
           hsai_xnt_api_cli_twamp_responder_srv6_add_cmd,
           "hsai xnt-api twamp responder add session <1-4> local-sid X:X::X:X remote-sid X:X::X:X encap-source X:X::X:X local-port <1-65535> remote-port <1024-65535>",
           "hsai",
           "xnt api",
           "twamp",
           "responder side",
           "add",
           "twamp test session",
           "session ID",
           "local SID",
           "SID",
           "remote SID",
           "SID",
           "srv6 encapulation source",
           "source ipv6 address",
           "local udp port",
           "udp port num",
           "remote udp port",
           "udp port num"
           )
{
    //uint8 index;
    int32 ret;
    xnt_tl_twamp_light_responder_t twamp_responder;

    sal_memset(&twamp_responder, 0, sizeof(xnt_tl_twamp_light_responder_t));

    CTC_CLI_GET_UINT32("session id", twamp_responder.session_id, argv[0]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("local sid", twamp_responder.local_ip.ipv6, argv[1]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("remote sid", twamp_responder.remote_ip.ipv6, argv[2]);
    CTC_CLI_GET_IPV6_ADDRESS_HTONL("encap source", twamp_responder.srv6_source, argv[3]);
    CTC_CLI_GET_INTEGER("local port", twamp_responder.local_port, argv[4]);
    CTC_CLI_GET_INTEGER("remote port", twamp_responder.remote_port, argv[5]);

    twamp_responder.link_type = XNT_TL_TWAMP_LINK_TYPE_SRV6;

    ret = xnt_tl_twamp_light_responder_add(&twamp_responder);
    if(ret)
    {
        ctc_cli_out("%% twamp responder add failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_responder_del,
           hsai_xnt_api_cli_twamp_responder_del_cmd,
           "hsai xnt-api twamp responder delete session <1-4>",
           "hsai",
           "xnt api",
           "twamp",
           "responder side",
           "delete",
           "twamp test session",
           "session ID")
{
    uint32 session_id;
    int32 ret;

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_light_responder_del(session_id);
    if(ret)
    {
        ctc_cli_out("%% twamp responder delete failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_client_show,
           hsai_xnt_api_cli_twamp_client_show_cmd,
           "hsai xnt-api show twamp client session <1-4>",
           "hsai",
           "xnt api",
           "show",
           "twamp",
           "client",
           "twamp test session",
           "session ID")
{
    uint32 session_id;
    xnt_tl_twamp_light_client_t client;
    xnt_tl_twamp_light_sender_config_t sender;
    int ret;

    sal_memset(&client, 0, sizeof(client));
    sal_memset(&sender, 0, sizeof(sender));

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_client_get(session_id, &client, &sender);

    if (ret) {
        ctc_cli_out("%% twamp client not found !\n");
        return CLI_ERROR;
    }

    ctc_cli_out("\n");
    ctc_cli_out("%-17s : %d\n", "Session Id", client.session_id);
    if(XNT_TL_TWAMP_LINK_TYPE_IPV4 == client.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "IPv4");
        ctc_cli_out("%-17s : "NIP4FMT"\n", "Sender IP", NIP4(client.sender_ip.ipv4));
        ctc_cli_out("%-17s : "NIP4FMT"\n", "Responder IP", NIP4(client.responder_ip.ipv4));
    }
    else if(XNT_TL_TWAMP_LINK_TYPE_IPV6 == client.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "IPv6");
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Sender IP", NIP6(client.sender_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Responder IP", NIP6(client.responder_ip.ipv6));
    }
    else if(XNT_TL_TWAMP_LINK_TYPE_SRV6 == client.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "SRv6");
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Sender SID", NIP6(client.sender_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Responder SID", NIP6(client.responder_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Encap Source", NIP6(client.srv6_source));
    }
    ctc_cli_out("%-17s : %d\n", "Sender Port", client.sender_port);
    ctc_cli_out("%-17s : %d\n", "Responder Port", client.responder_port);
    ctc_cli_out("%-17s : %d\n", "Dscp", client.dscp);
    ctc_cli_out("%-17s : %d\n", "Padding", client.padding_len);

    if(XNT_TL_TWAMP_LIGHT_SENDER_MODE_CONTINUE == sender.mode)
    {
        ctc_cli_out("%-17s : %s\n", "Sender Mode", "Continue");
    }
    else if(XNT_TL_TWAMP_LIGHT_SENDER_MODE_PKT_CNT == sender.mode)
    {
        ctc_cli_out("%-17s : %s %d\n", "Sender Mode", "Send Packet", sender.pkt_cnt);
    }
    else if(XNT_TL_TWAMP_LIGHT_SENDER_MODE_DURATION == sender.mode)
    {
        ctc_cli_out("%-17s : %s %ds\n", "Sender Mode", "Duration", sender.period);
    }
    ctc_cli_out("%-17s : %-24d\n", "Sender Rate", sender.rate);
    ctc_cli_out("%-17s : %-24d\n", "Sender IPG(inter packet gap)", sender.ipg);
    ctc_cli_out("%-17s : %-24d\n", "Sender TIMEOUT(inter packet gap)", sender.timeout);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_responder_show,
           hsai_xnt_api_cli_twamp_responder_show_cmd,
           "hsai xnt-api show twamp responder session <1-4>",
           "hsai",
           "xnt api",
           "show",
           "twamp",
           "responder",
           "twamp session",
           "session ID")
{
    uint32 session_id;
    xnt_tl_twamp_light_responder_t responder;
    int ret;

    sal_memset(&responder, 0, sizeof(responder));

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_responder_get(session_id, &responder);

    if (ret) {
        ctc_cli_out("%% twamp responder not found !\n");
        return CLI_ERROR;
    }

    ctc_cli_out("\n");
    ctc_cli_out("%-17s : %d\n", "Session Id", responder.session_id);
    if(XNT_TL_TWAMP_LINK_TYPE_IPV4 == responder.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "IPv4");
        ctc_cli_out("%-17s : "NIP4FMT"\n", "Local IP", NIP4(responder.local_ip.ipv4));
        ctc_cli_out("%-17s : "NIP4FMT"\n", "Remote IP", NIP4(responder.remote_ip.ipv4));
    }
    else if(XNT_TL_TWAMP_LINK_TYPE_IPV6 == responder.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "IPv6");
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Local IP", NIP6(responder.local_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Remote IP", NIP6(responder.remote_ip.ipv6));
    }
    else if(XNT_TL_TWAMP_LINK_TYPE_SRV6 == responder.link_type)
    {
        ctc_cli_out("%-17s : %s\n", "Test Link Type", "SRv6");
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Local SID", NIP6(responder.local_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Remote SID", NIP6(responder.remote_ip.ipv6));
        ctc_cli_out("%-17s : "NIP6FMT"\n", "Encap Source", NIP6(responder.srv6_source));
    }
    ctc_cli_out("%-17s : %d\n", "Local Port", responder.local_port);
    ctc_cli_out("%-17s : %d\n", "Remote Port", responder.remote_port);
    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_sender_stats_show,
           hsai_xnt_api_cli_twamp_sender_stats_show_cmd,
           "hsai xnt-api show twamp sender stats session <1-4>",
           "hsai",
           "xnt api",
           "show",
           "twamp",
           "sender",
           "statistic info",
           "twamp test session",
           "session ID")
{
    uint32 session_id;
    xnt_tl_twamp_light_sender_stats_t stats_obj, *stats = &stats_obj;
    int32 ret;

    sal_memset(&stats_obj, 0, sizeof(stats_obj));

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    ret = xnt_tl_twamp_sender_stats_get(session_id, &stats_obj);
    if(ret)
    {
        ctc_cli_out("%% twamp sender stats get failed! %s\n", ctc_get_error_desc(ret));
        return CLI_ERROR;
    }
    ctc_cli_out("\n");
    ctc_cli_out("%-17s: %-24s\n", "Sender Status", stats->tx_en ? "Sending":"Finish");
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Tx Packets", stats->tx_packets, "Rx Packets", stats->rx_packets);
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Tx Bytes", stats->tx_bytes, "Rx Bytes", stats->rx_bytes);
    if (stats->tx_en)
        ctc_cli_out("%-17s : %-24s %-17s : %-24s%\n", "Frame Lost", "-", "Frame Lost Ratio", "-");
    else
        ctc_cli_out("%-17s : %-24lu %-17s : %.3f%\n", "Frame Lost", stats->frame_lost, "Frame Lost Ratio", ((double)stats->frame_lost_ratio) / 1000);
    ctc_cli_out("%-17s : %s\n", "Deyal/Jitter unit", "ns");
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Total Delay", stats->total_delay, "Average Delay", stats->delay_average);
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Max Delay", stats->max_delay, "Min Delay", stats->min_delay);
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Max Jitter", stats->max_jitter, "Min Jitter", stats->min_jitter);
    ctc_cli_out("%-17s : %-24lu %-17s : %-24lu\n", "Total Jitter", stats->total_jitter, "Average Jitter", stats->avera_jitter);
    ctc_cli_out("%-17s : %.3fs\n", "Duration Time", (double)stats->time_duration/1000000000);

    return CLI_SUCCESS;
}

CTC_CLI(hsai_xnt_api_cli_twamp_sender_stats_clear,
           hsai_xnt_api_cli_twamp_sender_stats_clear_cmd,
           "hsai xnt-api clear twamp sender stats session <1-4>",
           "hsai",
           "xnt api",
           "clear",
           "twamp",
           "sender",
           "statistic info",
           "twamp test session",
           "session ID")
{
    uint32 session_id;

    CTC_CLI_GET_UINT32("session id", session_id, argv[0]);

    xnt_tl_twamp_sender_stats_clear(session_id);

    return CLI_SUCCESS;
}



int32
xnt_app_cli_init(void)
{
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_l3_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_if_set_port_sid_forward_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_link_type_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_speed_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_duplex_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_mtu_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_auto_negotiation_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_admin_down_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_vrf_cmd);
    install_element(CTC_SDK_MODE, &hsai_cli_if_set_port_route_mac_cmd);

    install_element(CTC_APP_MODE, &hsai_cli_version_show_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_add_vlan_member_port_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_del_vlan_member_port_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_enable_vlan_l3_switch_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_disable_vlan_l3_switch_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_vlan_vrf_id_set_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_vlan_route_mac_set_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_vlan_info_show_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_srv6_sr_policy_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_srv6_sr_policy_del_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_iloop_vrf_set_cmd);

    install_element(CTC_APP_MODE, &hsai_cli_srv6_sid_end_dt_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_srv6_sid_end_dx4_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_srv6_sid_end_dx6_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_srv6_sid_del_cmd);

    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv4_arp_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv4_arp_del_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv4_fib_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv4_fib_del_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv6_arp_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv6_arp_del_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv6_fib_add_cmd);
    install_element(CTC_APP_MODE, &hsai_cli_ipuc_ipv6_fib_del_cmd);

    install_element(CTC_SDK_MODE, &hsai_cli_buffer_config_example_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_enable_vlan_l3_switch_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_disable_vlan_l3_switch_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_add_vlan_member_port_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_del_vlan_member_port_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_arp_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_arp_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_fib_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_fib_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_fib_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_arp_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_arp_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_fib_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_fib_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_fib_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sr_policy_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sr_policy_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sid_end_dt_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sid_end_dx4_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sid_end_dx6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sid_redirect_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_srv6_sid_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_if_set_port_bridge_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_if_set_port_route_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ecmp_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ecmp_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_ecmp_nh_addr_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_ecmp_nh_addr_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ecmp_nh_addr_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_fib_ecmp_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv4_fib_ecmp_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_fib_ecmp_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_buffer_cli_ipuc_ipv6_fib_ecmp_del_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_srv6_sid_redirect_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_create_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_destroy_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_member_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_member_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_mtu_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_agg_load_balance_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_ipuc_ipv4_fib_to_cpu_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_ipuc_ipv6_fib_to_cpu_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_local_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_local_tx_timer_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_remote_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_frr_session_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_frr_session_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_bfd_ipv6_session_del_cmd);
	
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_session_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_reflect_session_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_ipv6_session_local_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_ipv6_session_local_tx_timer_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_ipv6_session_remote_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_ipv6_session_frr_session_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_sbfd_session_del_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_cpu_traffic_l2hdr_proto_cpu_reason_del_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_ipv4_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_ipv6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_install_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_group_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_group_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_group_install_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_port_property_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_action_field_flow_policer_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_action_field_flow_policer_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_action_field_color_priority_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_action_field_color_priority_del_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_ipv4_pbr_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_acl_entry_ipv6_pbr_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_pbr_port_property_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_pbr_group_add_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_acl_port_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_acl_pbr_port_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_route_mac_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_vlan_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_port_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_agg_if_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_stats_clear_port_info_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_ipv4_arp_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_ipv4_arp_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_ipv4_fib_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_ipv4_fib_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_srv6_sid_entry_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_srv6_sid_entry_all_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_srv6_sr_policy_entry_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_srv6_sr_policy_entry_all_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_ipv6_arp_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_ipv6_arp_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_ipv6_fib_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_ipv6_fib_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_agg_group_port_index_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_agg_group_member_info_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_bfd_ipv6_session_cmd);
	install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_sbfd_ipv6_session_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_reason_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_reason_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_cpu_traffic_l2hdr_proto_port_action_reason_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_all_cpu_traffic_l2hdr_proto_port_action_reason_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_acl_entry_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_all_acl_entry_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_acl_group_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_all_acl_group_cmd);
    install_element(CTC_SDK_MODE, &hasi_xnt_api_cli_show_acl_group_all_entry_cmd);


    install_element(CTC_SDK_MODE, &hsai_debug_cli_dump_all_cmd);
    install_element(CTC_SDK_MODE, &hsai_debug_cli_module_debug_controller_cmd);
    install_element(CTC_SDK_MODE, &hsai_notify_cli_port_stats_report_interval_set_cmd);

    install_element(CTC_SDK_MODE, &hsai_qos_cli_wred_profile_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_wred_profile_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_wred_profile_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_queue_profile_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_queue_profile_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_queue_profile_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_queue_profile_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_queue_profile_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_queue_profile_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_queue_profile_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_domain_map_egs_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_domain_map_igs_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_domain_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_domain_set_dscp_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_shape_set_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_port_shape_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_flow_policer_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_flow_policer_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_qos_cli_flow_policer_show_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_l3if_create_or_destroy_l3_sub_if_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_l3if_subif_set_ip_prop_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_l3if_subif_set_ipv6_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_l3if_subif_set_mtu_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_show_l3if_id_cmd);

    install_element(CTC_SDK_MODE, &hsai_mirror_cli_set_port_enable_cmd);
    install_element(CTC_SDK_MODE, &hsai_mirror_cli_add_session_cmd);
    install_element(CTC_SDK_MODE, &hsai_mirror_cli_remove_session_cmd);
    install_element(CTC_SDK_MODE, &hsai_mirror_info_show_cmd);

	install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_replace_dscp_enable_cmd);

    install_element(CTC_SDK_MODE, &hsai_tapif_cli_set_mac_addr_cmd);
    install_element(CTC_SDK_MODE, &hsai_tapif_cli_l3if_set_ipv4_cmd);
    install_element(CTC_SDK_MODE, &hsai_tapif_cli_l3if_subif_set_ipv4_cmd);
    install_element(CTC_SDK_MODE, &hsai_tapif_cli_l3if_set_ipv6_cmd);
    install_element(CTC_SDK_MODE, &hsai_tapif_cli_l3if_subif_set_ipv6_cmd);

    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_client_ipv4_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_client_ipv6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_client_srv6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_client_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_sender_start_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_sender_stop_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_responder_ipv4_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_responder_ipv6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_responder_srv6_add_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_responder_del_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_client_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_responder_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_sender_stats_show_cmd);
    install_element(CTC_SDK_MODE, &hsai_xnt_api_cli_twamp_sender_stats_clear_cmd);

    return CLI_SUCCESS;
}

