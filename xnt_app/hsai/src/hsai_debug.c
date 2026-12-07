#include "include/hsai_debug.h"
#include "include/hsai_bfd.h"
#include "include/hsai_if.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_srv6.h"
#include "include/hsai_fdb.h"
#include "include/hsai_svi.h"

const char *level_str[HSAI_LEVEL_MAX] = {"[EMERG]", "[ALERT]",  "[CRIT]", "[ERROR]",
                                         "[WARN]",  "[NOTICE]", "[INFO]", "[DEBUG]"};

const char *module_dir[HSAI_DEBUG_MODULE_MAX] = {
    HSAI_DEBUG_DIR "null_log",        HSAI_DEBUG_DIR "debug_log",  HSAI_DEBUG_DIR "port_log",
    HSAI_DEBUG_DIR "linkagg_log",     HSAI_DEBUG_DIR "vlan_log",   HSAI_DEBUG_DIR "ipuc_log",
    HSAI_DEBUG_DIR "srv6_log",        HSAI_DEBUG_DIR "notify_log", HSAI_DEBUG_DIR "pkt_log",
    HSAI_DEBUG_DIR "qos_log",         HSAI_DEBUG_DIR "stats_log",  HSAI_DEBUG_DIR "bfd_log",
    HSAI_DEBUG_DIR "cpu_traffic_log", HSAI_DEBUG_DIR "acl_log",    HSAI_DEBUG_DIR "fdb_log",
    HSAI_DEBUG_DIR "svi_log",         HSAI_DEBUG_DIR "hsai_log",
};

uint32 debug_en_flags = 0;

#define HSAI_DEBUG_LOG(fmt, args...) HSAI_DEBUG_WRITE_FILE_DIRECT(HSAI_DEBUG_MODULE_DEBUG, fmt, ##args)

#define HSAI_DEBUG_LOG_RAW(fmt, args...) HSAI_DEBUG_WRITE_FILE_RAW_PRINT(HSAI_DEBUG_MODULE_DEBUG, fmt, ##args)

int hsai_debug_dump_module_if_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_if_info_t *if_info = data;
    hsai_port_config_t *config = &if_info->config;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    HSAI_DEBUG_LOG("%-7s %-6s %-9s %-7s %-6s %-14s %-14s", "[gport]", "[type]", "[ifindex]", "[flags]", "[l3if]",
                   "[igs stats id]", "[egs stats id]");

    HSAI_DEBUG_LOG(" %-7d %-6d %-9d %-7d %-6d %-14d %-14d", if_info->gport, if_info->ifp_type, if_info->ifindex,
                   if_info->flags, if_info->l3if, if_info->igs_stats_id, if_info->egs_stats_id);

    HSAI_DEBUG_LOG("%-11s %-12s %-10s %-13s %-7s %-5s %-10s %-11s %-14s %-5s %-14s %-6s", "[link mode]", "[admin down]",
                   "[auto neg]", "[duplex mode]", "[speed]", "[mtu]", "[stats en]", "[link type]", "[default vlan]",
                   "[vrf]", "[route mac]", "[desc]");

    HSAI_DEBUG_LOG(" %-11s %-12d %-10d %-13d %-7d %-5d %-10d %-11s %-14d %-5d %02X%02X.%02X%02X.%02X%02X %-20s",
                   (HSAI_PORT_LINK_MODE_BRIDGE == config->link_mode) ? "bridge" : "route", config->admin_down,
                   config->auto_negotiation, config->duplex_mode, config->speed, config->mtu, config->stats,
                   (HSAI_VLAN_MODE_ACCESS == config->u.bridge_config.vlan_mode) ? "access" : "trunk",
                   config->u.bridge_config.default_vlan, config->u.route_config.vrf,
                   config->u.route_config.route_mac[0], config->u.route_config.route_mac[1],
                   config->u.route_config.route_mac[2], config->u.route_config.route_mac[3],
                   config->u.route_config.route_mac[4], config->u.route_config.route_mac[5], config->description);

    return 0;
}

int hsai_debug_dump_module_if()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump if info!");
    hsai_if_dump_all(hsai_debug_dump_module_if_fn, NULL);

    return 0;
}

int hsai_debug_dump_module_vlan_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_vlan_info_t *vlan_info = data;
    hsai_if_info_t *if_info = NULL;
    struct ctc_listnode *node = NULL;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    HSAI_DEBUG_LOG("%-6s %-6s %-5s %-7s %-14s %-14s %-14s", "[vlan]", "[l3if]", "[vrf]", "[flags]", "[route mac]",
                   "[igs stats id]", "[egs stats id]");
    HSAI_DEBUG_LOG(" %-6d %-6d %-5d %-7d %02X%02X.%02X%02X.%02X%02X %-14d %-14d", vlan_info->vlan, vlan_info->l3if,
                   vlan_info->vrf, vlan_info->flags, vlan_info->route_mac[0], vlan_info->route_mac[1],
                   vlan_info->route_mac[2], vlan_info->route_mac[3], vlan_info->route_mac[4], vlan_info->route_mac[5],
                   vlan_info->igs_stats_id, vlan_info->egs_stats_id);

    HSAI_DEBUG_LOG_RAW("[mem gport]: {");

    CTC_LIST_LOOP(vlan_info->mem_port, if_info, node)
    {
        HSAI_DEBUG_LOG_RAW("%d, ", if_info->gport);
    }

    HSAI_DEBUG_LOG_RAW("}\n");

    return HSAI_E_NONE;
}

int hsai_debug_dump_module_vlan()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump vlan info!");
    hsai_vlan_dump_all(hsai_debug_dump_module_vlan_fn, NULL);

    return 0;
}

int hsai_debug_dump_module_ipuc_vrf_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_ipuc_vrf_t *vrf_info = data;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    HSAI_DEBUG_LOG("%-5s %-11s %-11s", "[vrf]", "[arp count]", "[fib count]");
    HSAI_DEBUG_LOG("%-5d %-11d %-11d", vrf_info->vrf, CTC_AVL_COUNT(vrf_info->arp_tree),
                   CTC_AVL_COUNT(vrf_info->fib_tree));

    return 0;
}

int hsai_debug_dump_module_ipuc_arp_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_ipuc_arp_entry_t *arp = data;
    hsai_arp_info_t *arp_info = &arp->arp_info;
    char ipv4_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ipv6_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    uint32 ipv6_address[4] = {0, 0, 0, 0};
    uint32 ipv4_address;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    ipv4_address = sal_ntohl(arp_info->ip.ipv4_addr);
    sal_inet_ntop(AF_INET, &ipv4_address, ipv4_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(arp_info->ip.ipv6_addr[0]);
    ipv6_address[1] = sal_ntohl(arp_info->ip.ipv6_addr[1]);
    ipv6_address[2] = sal_ntohl(arp_info->ip.ipv6_addr[2]);
    ipv6_address[3] = sal_ntohl(arp_info->ip.ipv6_addr[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ipv6_str, CTC_IPV6_ADDR_STR_LEN);

    HSAI_DEBUG_LOG("%-8s %-5s %-16s %-40s %-14s %-6s %-7s %-8s %-4s %-7s", "[ip ver]", "[vrf]", "[v4 address]",
                   "[v6 address]", "[mac]", "[vlan]", "[gport]", "[arp id]", "[nh]", "[flags]");
    HSAI_DEBUG_LOG(" %-8s %-5d %-16s %-40s %02X%02X.%02X%02X.%02X%02X %-6d %-7d %-8d %-4d %-7d",
                   (HSAI_IP_VER_4 == arp_info->ip_ver) ? "v4" : "v6", arp_info->vrf, ipv4_str, ipv6_str,
                   arp_info->mac[0], arp_info->mac[1], arp_info->mac[2], arp_info->mac[3], arp_info->mac[4],
                   arp_info->mac[5], arp_info->vlan, arp_info->gport, arp->arp_id, arp->nexthop_id, arp->flags);

    return 0;
}

int hsai_debug_dump_module_ipuc_fib_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_ipuc_fib_entry_t *fib = data;
    hsai_fib_info_t *fib_info = &fib->fib_info;
    char v4_da_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char v6_da_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char nh_v4_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char nh_v6_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char nh_bsid_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    uint32 ipv6_address[4] = {0, 0, 0, 0};
    uint32 ipv4_address;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    ipv4_address = sal_ntohl(fib_info->ip_da.ipv4_da);
    sal_inet_ntop(AF_INET, &ipv4_address, v4_da_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(fib_info->ip_da.ipv6_da[0]);
    ipv6_address[1] = sal_ntohl(fib_info->ip_da.ipv6_da[1]);
    ipv6_address[2] = sal_ntohl(fib_info->ip_da.ipv6_da[2]);
    ipv6_address[3] = sal_ntohl(fib_info->ip_da.ipv6_da[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, v6_da_str, CTC_IPV6_ADDR_STR_LEN);

    ipv4_address = sal_ntohl(fib_info->nh.ipv4_nh_addr);
    sal_inet_ntop(AF_INET, &ipv4_address, nh_v4_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(fib_info->nh.ipv6_nh_addr[0]);
    ipv6_address[1] = sal_ntohl(fib_info->nh.ipv6_nh_addr[1]);
    ipv6_address[2] = sal_ntohl(fib_info->nh.ipv6_nh_addr[2]);
    ipv6_address[3] = sal_ntohl(fib_info->nh.ipv6_nh_addr[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, nh_v6_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(fib_info->nh.bsid[0]);
    ipv6_address[1] = sal_ntohl(fib_info->nh.bsid[1]);
    ipv6_address[2] = sal_ntohl(fib_info->nh.bsid[2]);
    ipv6_address[3] = sal_ntohl(fib_info->nh.bsid[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, nh_bsid_str, CTC_IPV6_ADDR_STR_LEN);

    HSAI_DEBUG_LOG("%-8s %-5s %-16s %-40s %-10s %-6s %-4s %-7s", "[ip ver]", "[vrf]", "[v4 da]", "[v6 da]",
                   "[mask len]", "[flag]", "[nh]", "[flags]");
    HSAI_DEBUG_LOG(" %-8s %-5d %-16s %-40s %-10d %-6d %-4d %-7d", (HSAI_IP_VER_4 == fib_info->ip_ver) ? "v4" : "v6",
                   fib_info->vrf, v4_da_str, v6_da_str, fib_info->mask_len, fib_info->flag, fib->nexthop_id,
                   fib->flags);

    HSAI_DEBUG_LOG("%-14s %-16s %-40s %-40s", "[type]", "[v4 nh addr]", "[v6 nh addr]", "[bsid]");
    HSAI_DEBUG_LOG(" %-14s %-16s %-40s %-40s", (HSAI_FIB_TYPE_DEFAULT == fib_info->type) ? "default" : "sr policy",
                   nh_v4_str, nh_v6_str, nh_bsid_str);

    return 0;
}

int hsai_debug_dump_module_ipuc()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump ipuc vrf info!");
    hsai_ipuc_vrf_dump_all(hsai_debug_dump_module_ipuc_vrf_fn, NULL);

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump ipuc arp info!");
    hsai_ipuc_arp_dump_all(hsai_debug_dump_module_ipuc_arp_fn, NULL);

    HSAI_DEBUG_LOG("start dump ipuc fib info!");
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    hsai_ipuc_fib_dump_all(hsai_debug_dump_module_ipuc_fib_fn, NULL);

    return 0;
}

int hsai_debug_dump_module_srv6_sid_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_srv6_sid_entry_t *sid_entry = data;
    hsai_srv6_sid_info_t *sid_info = &sid_entry->sid_info;
    char sid_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char sid_mask_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ipv4_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ipv6_str[CTC_IPV6_ADDR_STR_LEN] = {0};

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    uint32 ipv4_address = sal_ntohl(sid_info->assign_ipv4_adjacent);
    sal_inet_ntop(AF_INET, &ipv4_address, ipv4_str, CTC_IPV6_ADDR_STR_LEN);

    uint32 ipv6_address[4] = {0, 0, 0, 0};
    ipv6_address[0] = sal_ntohl(sid_info->assign_ipv6_adjacent[0]);
    ipv6_address[1] = sal_ntohl(sid_info->assign_ipv6_adjacent[1]);
    ipv6_address[2] = sal_ntohl(sid_info->assign_ipv6_adjacent[2]);
    ipv6_address[3] = sal_ntohl(sid_info->assign_ipv6_adjacent[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ipv6_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(sid_info->sid[0]);
    ipv6_address[1] = sal_ntohl(sid_info->sid[1]);
    ipv6_address[2] = sal_ntohl(sid_info->sid[2]);
    ipv6_address[3] = sal_ntohl(sid_info->sid[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, sid_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(sid_info->sid_mask[0]);
    ipv6_address[1] = sal_ntohl(sid_info->sid_mask[1]);
    ipv6_address[2] = sal_ntohl(sid_info->sid_mask[2]);
    ipv6_address[3] = sal_ntohl(sid_info->sid_mask[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, sid_mask_str, CTC_IPV6_ADDR_STR_LEN);

    HSAI_DEBUG_LOG("%-40s %-40s %-6s %-7s %-6s %-5s %-15s %-16s %-40s", "[sid]", "[mask]", "[type]", "[gport]",
                   "[vlan]", "[vrf]", "[strip-seg-len]", "[v4 adjacent]", "[v6 adjacent]");

    HSAI_DEBUG_LOG(" %-40s %-40s %-6d %-7d %-6d %-5d %-15d %-16s %-40s", sid_str, sid_mask_str, sid_info->type,
                   sid_info->gport, sid_info->assign_edit_vlan, sid_info->vrf, sid_info->strip_segment_len, ipv4_str,
                   ipv6_str);

    HSAI_DEBUG_LOG("%-12s %-7s %-8s %-9s %-10s %-11s %-11s %-18s %-7s %-7s", "[iloop port]", "[flags]", "[scl id]",
                   "[src cid]", "[metadata]", "[v4 acl id]", "[v6 acl id]", "[sec stage acl id]", "[v4 nh]", "[v6 nh]");

    HSAI_DEBUG_LOG(" %-12d %-7d %-8d %-9d %-10d %-11d %-11d %-18d %-7d %-7d", sid_entry->internal_port,
                   sid_entry->flags, sid_entry->scl_id, sid_entry->src_cid, sid_entry->metadata, sid_entry->ipv4_acl_id,
                   sid_entry->ipv6_acl_id, sid_entry->second_stage_acl_id, sid_entry->output_ipv4_nexthop,
                   sid_entry->output_ipv6_nexthop);

    return 0;
}

int hsai_debug_dump_module_srv6_sr_policy_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_srv6_sr_policy_entry_t *sr_policy = data;
    hsai_srv6_sr_policy_info_t *sr_policy_info = &sr_policy->sr_policy_info;
    hsai_srv6_sr_proto_tunnel_t *sr_proto_tunnel = NULL;
    hsai_srv6_srh_header_edit_t *header_edit = NULL;
    hsai_srv6_srh_seg_edit_t *seg_list_edit = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 ipv6_address[4] = {0, 0, 0, 0};
    char bsid_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ip_da_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ip_sa_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char seg_list_str[HSAI_SRV6_MAX_SEGMENT_LEN][CTC_IPV6_ADDR_STR_LEN] = {0};

    ipv6_address[0] = sal_ntohl(sr_policy_info->bsid[0]);
    ipv6_address[1] = sal_ntohl(sr_policy_info->bsid[1]);
    ipv6_address[2] = sal_ntohl(sr_policy_info->bsid[2]);
    ipv6_address[3] = sal_ntohl(sr_policy_info->bsid[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, bsid_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(sr_policy_info->ip_sa[0]);
    ipv6_address[1] = sal_ntohl(sr_policy_info->ip_sa[1]);
    ipv6_address[2] = sal_ntohl(sr_policy_info->ip_sa[2]);
    ipv6_address[3] = sal_ntohl(sr_policy_info->ip_sa[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ip_sa_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(sr_policy_info->ip_da[0]);
    ipv6_address[1] = sal_ntohl(sr_policy_info->ip_da[1]);
    ipv6_address[2] = sal_ntohl(sr_policy_info->ip_da[2]);
    ipv6_address[3] = sal_ntohl(sr_policy_info->ip_da[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ip_da_str, CTC_IPV6_ADDR_STR_LEN);

    for (int i = 0; i < HSAI_SRV6_MAX_SEGMENT_LEN; i++)
    {
        ipv6_address[0] = sal_ntohl(sr_policy_info->segment_list[i][0]);
        ipv6_address[1] = sal_ntohl(sr_policy_info->segment_list[i][1]);
        ipv6_address[2] = sal_ntohl(sr_policy_info->segment_list[i][2]);
        ipv6_address[3] = sal_ntohl(sr_policy_info->segment_list[i][3]);
        sal_inet_ntop(AF_INET6, ipv6_address, seg_list_str[i], CTC_IPV6_ADDR_STR_LEN);
    }

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    HSAI_DEBUG_LOG("%-40s %-7s %-40s %-40s %-14s", "[bsid]", "[flags]", "[ip da]", "[ip sa]", "[seg list len]");
    HSAI_DEBUG_LOG(" %-40s %-7d %-40s %-40s %-14d", bsid_str, sr_policy->flags, ip_da_str, ip_sa_str,
                   sr_policy_info->segment_list_len);

    HSAI_DEBUG_LOG("%-40s %-40s %-40s %-40s", "[segment1]", "[segment2]", "[segment3]", "[segment4]");
    HSAI_DEBUG_LOG(" %-40s %-40s %-40s %-40s", seg_list_str[0], seg_list_str[1], seg_list_str[2], seg_list_str[3]);

    HSAI_DEBUG_LOG("%-40s %-40s %-40s %-40s", "[segment5]", "[segment6]", "[segment7]", "[segment8]");
    HSAI_DEBUG_LOG(" %-40s %-40s %-40s %-40s", seg_list_str[4], seg_list_str[5], seg_list_str[6], seg_list_str[7]);

    CTC_AVL_TREE_LOOP(sr_policy->sr_proto_tunnel_tree, sr_proto_tunnel, node)
    {

        header_edit = &sr_proto_tunnel->header_edit;
        seg_list_edit = sr_proto_tunnel->seg_list_edit;

        ipv6_address[0] = sal_ntohl(header_edit->ip_sa[0]);
        ipv6_address[1] = sal_ntohl(header_edit->ip_sa[1]);
        ipv6_address[2] = sal_ntohl(header_edit->ip_sa[2]);
        ipv6_address[3] = sal_ntohl(sr_policy_info->ip_sa[3]);
        sal_inet_ntop(AF_INET6, ipv6_address, ip_sa_str, CTC_IPV6_ADDR_STR_LEN);

        ipv6_address[0] = sal_ntohl(header_edit->ip_da[0]);
        ipv6_address[1] = sal_ntohl(header_edit->ip_da[1]);
        ipv6_address[2] = sal_ntohl(header_edit->ip_da[2]);
        ipv6_address[3] = sal_ntohl(header_edit->ip_da[3]);
        sal_inet_ntop(AF_INET6, ipv6_address, ip_da_str, CTC_IPV6_ADDR_STR_LEN);

        HSAI_DEBUG_LOG("%-7s %-5s %-12s %-9s %-9s", "[proto]", "[vrf]", "[iloop port]", "[ref cnt]", "[seg len]");
        HSAI_DEBUG_LOG(" %-7d %-5d %-12d %-9d %-9d", sr_proto_tunnel->protocol, sr_proto_tunnel->vrf_id,
                       sr_proto_tunnel->iloop_port, sr_proto_tunnel->ref_count, sr_proto_tunnel->seg_list_len);

        HSAI_DEBUG_LOG("%-11s %-40s %-40s", "[header nh]", "[ip da]", "[ip sa]");
        HSAI_DEBUG_LOG("%-11d %-40s %-40s", header_edit->nexthop_id, ip_da_str, ip_sa_str);

        for (int i = 0; i < HSAI_SRV6_MAX_ILOOP_COUNT; i++)
        {
            ipv6_address[0] = sal_ntohl(seg_list_edit[i].seg_1[0]);
            ipv6_address[1] = sal_ntohl(seg_list_edit[i].seg_1[1]);
            ipv6_address[2] = sal_ntohl(seg_list_edit[i].seg_1[2]);
            ipv6_address[3] = sal_ntohl(seg_list_edit[i].seg_1[3]);
            sal_inet_ntop(AF_INET6, ipv6_address, ip_sa_str, CTC_IPV6_ADDR_STR_LEN);

            ipv6_address[0] = sal_ntohl(seg_list_edit[i].seg_2[0]);
            ipv6_address[1] = sal_ntohl(seg_list_edit[i].seg_2[1]);
            ipv6_address[2] = sal_ntohl(seg_list_edit[i].seg_2[2]);
            ipv6_address[3] = sal_ntohl(seg_list_edit[i].seg_2[3]);
            sal_inet_ntop(AF_INET6, ipv6_address, ip_da_str, CTC_IPV6_ADDR_STR_LEN);

            HSAI_DEBUG_LOG("%-7s %-12s %-8s %-9s %-40s %-40s", "[nh id]", "[logic port]", "[acl id]", "[one seg]",
                           "[seg 1]", "[seg 2]");
            HSAI_DEBUG_LOG("%-7d %-12d %-8d %-9s %-40s %-40s", seg_list_edit[i].nexthop_id,
                           seg_list_edit[i].dest_logic_port, seg_list_edit[i].acl_id,
                           BOOL_TO_STR(seg_list_edit[i].only_one_seg_edit), ip_sa_str, ip_da_str);
        }
    }

    return 0;
}

int hsai_debug_dump_module_srv6_iloop_port_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_srv6_iloop_port_t *iloop_port = data;

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");

    HSAI_DEBUG_LOG("%-5s %-6s %-12s %-6s %-10s %-9s %-14s %-17s", "[vrf]", "[port]", "[eloop port]", "[l3if]",
                   "[iloop nh]", "[misc nh]", "[port ref cnt]", "[misc nh ref cnt]");
    HSAI_DEBUG_LOG(" %-5d %-6d %-12d %-6d %-10d %-9d %-14d %-17d", iloop_port->vrf_id, iloop_port->iloop_port,
                   iloop_port->iloop_port_nh_eloop_port, iloop_port->iloop_port_l3if,
                   iloop_port->iloop_port_iloop_nexthop, iloop_port->iloop_port_misc_nexthop,
                   iloop_port->iloop_port_ref_count, iloop_port->iloop_misc_nh_ref_count);

    return 0;
}

int hsai_debug_dump_module_srv6()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump srv6 sr policy info!");
    hsai_srv6_sr_policy_dump_all(hsai_debug_dump_module_srv6_sr_policy_fn, NULL);

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump srv6 sid info!");
    hsai_srv6_sid_dump_all(hsai_debug_dump_module_srv6_sid_fn, NULL);

    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump srv6 iloop port info!");
    hsai_srv6_iloop_port_dump_all(hsai_debug_dump_module_srv6_iloop_port_fn, NULL);

    return 0;
}

int hsai_debug_dump_module_bfd_session_fn(void *data, void *rsv)
{
    HSAI_PTR_CHECK(data);

    hsai_bfd_session_t *bfd_session = data;
    hsai_ipv6_bfd_session_info_t *ipv6_session_info = &bfd_session->ipv6_session_info;
    uint32 ipv6_address[4] = {0, 0, 0, 0};
    char ip_da_str[CTC_IPV6_ADDR_STR_LEN] = {0};
    char ip_sa_str[CTC_IPV6_ADDR_STR_LEN] = {0};

    ipv6_address[0] = sal_ntohl(ipv6_session_info->ipv6_da[0]);
    ipv6_address[1] = sal_ntohl(ipv6_session_info->ipv6_da[1]);
    ipv6_address[2] = sal_ntohl(ipv6_session_info->ipv6_da[2]);
    ipv6_address[3] = sal_ntohl(ipv6_session_info->ipv6_da[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ip_da_str, CTC_IPV6_ADDR_STR_LEN);

    ipv6_address[0] = sal_ntohl(ipv6_session_info->ipv6_sa[0]);
    ipv6_address[1] = sal_ntohl(ipv6_session_info->ipv6_sa[1]);
    ipv6_address[2] = sal_ntohl(ipv6_session_info->ipv6_sa[2]);
    ipv6_address[3] = sal_ntohl(ipv6_session_info->ipv6_sa[3]);
    sal_inet_ntop(AF_INET6, ipv6_address, ip_sa_str, CTC_IPV6_ADDR_STR_LEN);

    HSAI_DEBUG_LOG("%-6s %-6s %-6s %-6s", "[lmep]", "[rmep]", "[flag]", "[nhid]");
    HSAI_DEBUG_LOG(" %-6d %-6d %-6d %-6d", bfd_session->lmep_index, bfd_session->rmep_index, bfd_session->flag,
                   bfd_session->nexthop_id);

    HSAI_DEBUG_LOG("%-11s %-7s %-6s %-6s %-13s %-13s %-5s %-5s %-10s", "[loc discr]", "[state]", "[diag]", "[flag]",
                   "[detect mult]", "[tx interval]", "[ttl]", "[cos]", "[udp port]");
    HSAI_DEBUG_LOG(" %-11d %-7d %-6d %-6d %-13d %-13d %-5d %-5d %-10d", ipv6_session_info->local_discr,
                   ipv6_session_info->local_state, ipv6_session_info->local_diag, ipv6_session_info->local_flag,
                   ipv6_session_info->local_detect_mult, ipv6_session_info->desired_min_tx_interval,
                   ipv6_session_info->ttl, ipv6_session_info->cos, ipv6_session_info->bfd_src_port);

    HSAI_DEBUG_LOG("%-11s %-7s %-6s %-6s %-13s %-13s %-9s %-5s", "[rem discr]", "[state]", "[diag]", "[flag]",
                   "[detect mult]", "[rx interval]", "[nh type]", "[vrf]");
    HSAI_DEBUG_LOG(" %-11d %-7d %-6d %-6d %-13d %-13d %-9d %-5d", ipv6_session_info->remote_discr,
                   ipv6_session_info->remote_state, ipv6_session_info->remote_diag, ipv6_session_info->remote_flag,
                   ipv6_session_info->remote_detect_mult, ipv6_session_info->required_min_rx_interval,
                   ipv6_session_info->nh_type, ipv6_session_info->vrf_id);

    HSAI_DEBUG_LOG("%-40s %-40s", "[ipv6 da]", "[ipv6 sa]");
    HSAI_DEBUG_LOG(" %-40s %-40s", ip_da_str, ip_sa_str);

    return 0;
}

int hsai_debug_dump_module_bfd()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump BFD session info!");
    hsai_bfd_session_dump_all(hsai_debug_dump_module_bfd_session_fn, NULL);

    return 0;
}

int hsai_debug_dump_opf_resource()
{
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************l3if*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->l3if_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************arp*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->arp_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************nexthop*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->nexthop_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************scl*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->scl_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************acl*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->acl_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************stats*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->stats_id_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************logic port*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->logic_port_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************cid*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->cid_pool);
    CTC_OPF_DBG_OUT(CTC_DEBUG_LEVEL_DUMP, "*************metadata*************\n");
    ctc_opf_print_alloc_info(&p_hsai_master->metadata_pool);

    return 0;
}

int hsai_debug_dump_module_fdb()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump FDB info!");
    hsai_fdb_debug_dump();
    return 0;
}

int hsai_debug_dump_module_svi()
{
    HSAI_DEBUG_LOG("---------------------------------------------------------------------------------------------------"
                   "----------");
    HSAI_DEBUG_LOG("start dump SVI info!");
    hsai_svi_debug_dump();
    return 0;
}

int hsai_debug_dump_all_module()
{

    hsai_debug_dump_module_srv6();
    hsai_debug_dump_module_ipuc();
    hsai_debug_dump_module_if();
    hsai_debug_dump_module_vlan();
    hsai_debug_dump_module_bfd();
    hsai_debug_dump_module_fdb();
    hsai_debug_dump_module_svi();

    return 0;
}

int hsai_debug_module_init()
{
    mkdir(HSAI_DEBUG_DIR, 0755);

    debug_en_flags = 0;

    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE, "hsai debug module init success!");

    return 0;
}
