#include "xnt_tl_buffer_parser.h"
#include "include/hsai.h"
#include "include/hsai_pkt.h"
#include "xnt_tl_api.h"

const char *op_str[] = {"undefine", "add", "undefine", "del", "undefine"};

int xnt_tl_buffer_vlan_member_config(xnt_tl_buffer_vlan_mem_config_payload_t *payload, uint32 len, uint8 op)
{

    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("vlan member op: %s, vlan id: %d, member port: %d", op_str[op],
                                  sal_ntohs(payload[i].vlan_id), payload[i].port);
            HSAI_ERROR_RETURN(xnt_tl_vlan_member_add(sal_ntohs(payload[i].vlan_id), payload[0].port));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("vlan member op: %s, vlan id: %d, member port: %d", op_str[op],
                                  sal_ntohs(payload[i].vlan_id), payload[i].port);
            HSAI_ERROR_RETURN(xnt_tl_vlan_member_del(sal_ntohs(payload[i].vlan_id), payload[0].port));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_vlan_l3_switch(xnt_tl_buffer_vlan_l3_switch_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("vlan l3 switch op: %s, vlan id: %d, vrf id: %d", op_str[op],
                                  sal_ntohs(payload[i].vlan_id), payload[i].vrf_id);
            HSAI_ERROR_RETURN(xnt_tl_vlan_if_l3_enable(sal_ntohs(payload[i].vlan_id), payload[0].vrf_id));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("vlan l3 switch op: %s, vlan id: %d, vrf id: %d", op_str[op],
                                  sal_ntohs(payload[i].vlan_id), payload[i].vrf_id);
            HSAI_ERROR_RETURN(xnt_tl_vlan_if_l3_disable(sal_ntohs(payload[i].vlan_id)));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv4_fib_payload(xnt_tl_buffer_ipv4_fib_payload_t *payload, uint32 len, uint8 op)
{

    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "ipv4 fib op: %s, vrf id: %d ip da: %d.%d.%d.%d, mask len: %d, type: %d, ip addr: %d.%d.%d.%d",
                op_str[op], payload[i].vrf_id, ((uint8 *)&payload[i].ip_da)[0], ((uint8 *)&payload[i].ip_da)[1],
                ((uint8 *)&payload[i].ip_da)[2], ((uint8 *)&payload[i].ip_da)[3], payload[i].mask_len, payload[i].type,
                ((uint8 *)&payload[i].nh.ip_addr)[0], ((uint8 *)&payload[i].nh.ip_addr)[1],
                ((uint8 *)&payload[i].nh.ip_addr)[2], ((uint8 *)&payload[i].nh.ip_addr)[3]);

            xnt_tl_ipv4_fib_entry_t fib;

            sal_memset(&fib, 0, sizeof(xnt_tl_ipv4_fib_entry_t));

            fib.ip_da = sal_ntohl(payload[i].ip_da);
            fib.masklen = payload[i].mask_len;
            fib.vrf = payload[i].vrf_id;
            if (0x0 == payload[i].type)
            {
                fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
                fib.u.nh_addr = sal_ntohl(payload[i].nh.ip_addr);
            }
            if (0x1 == payload[i].type)
            {
                fib.type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
                fib.u.bsid[0] = sal_ntohl(payload[i].nh.bsid[0]);
                fib.u.bsid[1] = sal_ntohl(payload[i].nh.bsid[1]);
                fib.u.bsid[2] = sal_ntohl(payload[i].nh.bsid[2]);
                fib.u.bsid[3] = sal_ntohl(payload[i].nh.bsid[3]);
            }

            HSAI_ERROR_RETURN(xnt_tl_ipv4_fib_add(&fib));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "ipv4 fib op: %s, vrf id: %d ip da: %d.%d.%d.%d, mask len: %d, type: %d, bsid: %08X:%08X:%08X:%08X",
                op_str[op], payload[i].vrf_id, ((uint8 *)&payload[i].ip_da)[0], ((uint8 *)&payload[i].ip_da)[1],
                ((uint8 *)&payload[i].ip_da)[2], ((uint8 *)&payload[i].ip_da)[3], payload[i].mask_len, payload[i].type,
                sal_ntohl(payload[i].nh.bsid[0]), sal_ntohl(payload[i].nh.bsid[1]), sal_ntohl(payload[i].nh.bsid[2]),
                sal_ntohl(payload[i].nh.bsid[3]));

            HSAI_ERROR_RETURN(xnt_tl_ipv4_fib_del(payload[i].vrf_id, sal_ntohl(payload[i].ip_da), payload[i].mask_len));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv4_arp_payload(xnt_tl_buffer_ipv4_arp_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv4 arp op: %s, ip address: %d.%d.%d.%d, mac address: %02X%02X.%02X%02X.%02X%02X, "
                                  "vrf id: %d, vlan id: %d, port: %d",
                                  op_str[op], ((uint8 *)&payload[i].ip_addr)[0], ((uint8 *)&payload[i].ip_addr)[1],
                                  ((uint8 *)&payload[i].ip_addr)[2], ((uint8 *)&payload[i].ip_addr)[3],
                                  payload[i].mac[0], payload[i].mac[1], payload[i].mac[2], payload[i].mac[3],
                                  payload[i].mac[4], payload[i].mac[5], payload[i].vrf_id,
                                  sal_ntohs(payload[i].vlan_id), payload[i].port);

            xnt_tl_ipv4_arp_entry_t arp;

            sal_memset(&arp, 0, sizeof(xnt_tl_ipv4_arp_entry_t));

            arp.ip_addr = sal_ntohl(payload[i].ip_addr);
            sal_memcpy(arp.mac, payload[i].mac, sizeof(mac_addr_t));
            arp.vlan = sal_ntohs(payload[i].vlan_id);
            arp.vrf = payload[i].vrf_id;
            arp.port_index = payload[i].port;
            arp.subif = payload[i].subif;

            HSAI_ERROR_RETURN(xnt_tl_ipv4_arp_add(&arp));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv4 arp op: %s, ip address: %d.%d.%d.%d, mac address: %02X%02X.%02X%02X.%02X%02X, "
                                  "vrf id: %d, vlan id: %d, port: %d",
                                  op_str[op], ((uint8 *)&payload[i].ip_addr)[0], ((uint8 *)&payload[i].ip_addr)[1],
                                  ((uint8 *)&payload[i].ip_addr)[2], ((uint8 *)&payload[i].ip_addr)[3],
                                  payload[i].mac[0], payload[i].mac[1], payload[i].mac[2], payload[i].mac[3],
                                  payload[i].mac[4], payload[i].mac[5], payload[i].vrf_id,
                                  sal_ntohs(payload[i].vlan_id), payload[i].port);

            HSAI_ERROR_RETURN(xnt_tl_ipv4_arp_del(sal_ntohl(payload[i].ip_addr), payload[i].vrf_id));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv6_fib_payload(xnt_tl_buffer_ipv6_fib_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv6 fib op: %s, vrf id: %d ip da: %08X:%08X:%08X:%08X, mask len: %d, type: %d, "
                                  "bsid: %08X:%08X:%08X:%08X",
                                  op_str[op], payload[i].vrf_id, sal_ntohl(payload[i].ip_da[0]),
                                  sal_ntohl(payload[i].ip_da[1]), sal_ntohl(payload[i].ip_da[2]),
                                  sal_ntohl(payload[i].ip_da[3]), payload[i].mask_len, payload[i].type,
                                  sal_ntohl(payload[i].nh.bsid[0]), sal_ntohl(payload[i].nh.bsid[1]),
                                  sal_ntohl(payload[i].nh.bsid[2]), sal_ntohl(payload[i].nh.bsid[3]));

            xnt_tl_ipv6_fib_entry_t fib;

            sal_memset(&fib, 0, sizeof(xnt_tl_ipv6_fib_entry_t));

            fib.ipv6_da[0] = sal_ntohl(payload[i].ip_da[0]);
            fib.ipv6_da[1] = sal_ntohl(payload[i].ip_da[1]);
            fib.ipv6_da[2] = sal_ntohl(payload[i].ip_da[2]);
            fib.ipv6_da[3] = sal_ntohl(payload[i].ip_da[3]);
            fib.masklen = payload[i].mask_len;
            fib.vrf = payload[i].vrf_id;

            if (0x0 == payload[i].type)
            {
                fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
                fib.u.nh_addr[0] = sal_ntohl(payload[i].nh.ip_addr[0]);
                fib.u.nh_addr[1] = sal_ntohl(payload[i].nh.ip_addr[1]);
                fib.u.nh_addr[2] = sal_ntohl(payload[i].nh.ip_addr[2]);
                fib.u.nh_addr[3] = sal_ntohl(payload[i].nh.ip_addr[3]);
            }
            else if (0x1 == payload[i].type)
            {
                fib.type = XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY;
                fib.u.bsid[0] = sal_ntohl(payload[i].nh.bsid[0]);
                fib.u.bsid[1] = sal_ntohl(payload[i].nh.bsid[1]);
                fib.u.bsid[2] = sal_ntohl(payload[i].nh.bsid[2]);
                fib.u.bsid[3] = sal_ntohl(payload[i].nh.bsid[3]);
            }

            HSAI_ERROR_RETURN(xnt_tl_ipv6_fib_add(&fib));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv6 fib op: %s, vrf id: %d ip da: %08X:%08X:%08X:%08X, mask len: %d, type: %d, ip "
                                  "addr: %08X:%08X:%08X:%08X",
                                  op_str[op], payload[i].vrf_id, sal_ntohl(payload[i].ip_da[0]),
                                  sal_ntohl(payload[i].ip_da[1]), sal_ntohl(payload[i].ip_da[2]),
                                  sal_ntohl(payload[i].ip_da[3]), payload[i].mask_len, payload[i].type,
                                  sal_ntohl(payload[i].nh.ip_addr[0]), sal_ntohl(payload[i].nh.ip_addr[1]),
                                  sal_ntohl(payload[i].nh.ip_addr[2]), sal_ntohl(payload[i].nh.ip_addr[3]));

            ipv6_addr_t ipv6_da;

            ipv6_da[0] = sal_ntohl(payload[i].ip_da[0]);
            ipv6_da[1] = sal_ntohl(payload[i].ip_da[1]);
            ipv6_da[2] = sal_ntohl(payload[i].ip_da[2]);
            ipv6_da[3] = sal_ntohl(payload[i].ip_da[3]);

            HSAI_ERROR_RETURN(xnt_tl_ipv6_fib_del(payload[i].vrf_id, ipv6_da, payload[i].mask_len));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_ipv6_ndp_payload(xnt_tl_buffer_ipv6_ndp_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv6 ndp op: %s, ip address: %08X:%08X:%08X:%08X, mac address: "
                                  "%02X%02X.%02X%02X.%02X%02X, vrf id: %d, vlan id: %d, port: %d",
                                  op_str[op], sal_ntohl(payload[i].ip_addr[0]), sal_ntohl(payload[i].ip_addr[1]),
                                  sal_ntohl(payload[i].ip_addr[2]), sal_ntohl(payload[i].ip_addr[3]), payload[i].mac[0],
                                  payload[i].mac[1], payload[i].mac[2], payload[i].mac[3], payload[i].mac[4],
                                  payload[i].mac[5], payload[i].vrf_id, sal_ntohs(payload[i].vlan_id), payload[i].port);

            xnt_tl_ipv6_ndp_entry_t ndp;

            sal_memset(&ndp, 0, sizeof(xnt_tl_ipv6_ndp_entry_t));

            ndp.ipv6_addr[0] = sal_ntohl(payload[i].ip_addr[0]);
            ndp.ipv6_addr[1] = sal_ntohl(payload[i].ip_addr[1]);
            ndp.ipv6_addr[2] = sal_ntohl(payload[i].ip_addr[2]);
            ndp.ipv6_addr[3] = sal_ntohl(payload[i].ip_addr[3]);
            sal_memcpy(ndp.mac, payload[i].mac, sizeof(mac_addr_t));
            ndp.vrf = payload[i].vrf_id;
            ndp.vlan = sal_ntohs(payload[i].vlan_id);
            ndp.port_index = payload[i].port;
            ndp.subif = payload[i].subif;

            HSAI_ERROR_RETURN(xnt_tl_ipv6_ndp_add(&ndp));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("ipv6 ndp op: %s, ip address: %08X:%08X:%08X:%08X, mac address: "
                                  "%02X%02X.%02X%02X.%02X%02X, vrf id: %d, vlan id: %d, port: %d",
                                  op_str[op], sal_ntohl(payload[i].ip_addr[0]), sal_ntohl(payload[i].ip_addr[1]),
                                  sal_ntohl(payload[i].ip_addr[2]), sal_ntohl(payload[i].ip_addr[3]), payload[i].mac[0],
                                  payload[i].mac[1], payload[i].mac[2], payload[i].mac[3], payload[i].mac[4],
                                  payload[i].mac[5], payload[i].vrf_id, sal_ntohs(payload[i].vlan_id), payload[i].port);
            ipv6_addr_t ip_addr;

            ip_addr[0] = sal_ntohl(payload[i].ip_addr[0]);
            ip_addr[1] = sal_ntohl(payload[i].ip_addr[1]);
            ip_addr[2] = sal_ntohl(payload[i].ip_addr[2]);
            ip_addr[3] = sal_ntohl(payload[i].ip_addr[3]);

            HSAI_ERROR_RETURN(xnt_tl_ipv6_ndp_del(payload[i].vrf_id, ip_addr));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_sr_policy_payload(xnt_tl_buffer_sr_policy_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "sr policy op: %s, bsid: %08X:%08X:%08X:%08X, segment list len: %d, "
                "ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, dscp_mode: %d, flow_label_mode: %d, segment list:["
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, "
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]",
                op_str[op], sal_ntohl(payload[i].bsid[0]), sal_ntohl(payload[i].bsid[1]), sal_ntohl(payload[i].bsid[2]),
                sal_ntohl(payload[i].bsid[3]), payload[i].segment_list_len, sal_ntohl(payload[i].ip_da[0]),
                sal_ntohl(payload[i].ip_da[1]), sal_ntohl(payload[i].ip_da[2]), sal_ntohl(payload[i].ip_da[3]),
                sal_ntohl(payload[i].ip_sa[0]), sal_ntohl(payload[i].ip_sa[1]), sal_ntohl(payload[i].ip_sa[2]),
                sal_ntohl(payload[i].ip_sa[3]), payload[i].dscp_select, payload[i].flow_label_mode, sal_ntohl(payload[i].segment_list[0][0]),
                sal_ntohl(payload[i].segment_list[0][1]), sal_ntohl(payload[i].segment_list[0][2]),
                sal_ntohl(payload[i].segment_list[0][3]), sal_ntohl(payload[i].segment_list[1][0]),
                sal_ntohl(payload[i].segment_list[1][1]), sal_ntohl(payload[i].segment_list[1][2]),
                sal_ntohl(payload[i].segment_list[1][3]), sal_ntohl(payload[i].segment_list[2][0]),
                sal_ntohl(payload[i].segment_list[2][1]), sal_ntohl(payload[i].segment_list[2][2]),
                sal_ntohl(payload[i].segment_list[2][3]), sal_ntohl(payload[i].segment_list[3][0]),
                sal_ntohl(payload[i].segment_list[3][1]), sal_ntohl(payload[i].segment_list[3][2]),
                sal_ntohl(payload[i].segment_list[3][3]), sal_ntohl(payload[i].segment_list[4][0]),
                sal_ntohl(payload[i].segment_list[4][1]), sal_ntohl(payload[i].segment_list[4][2]),
                sal_ntohl(payload[i].segment_list[4][3]), sal_ntohl(payload[i].segment_list[5][0]),
                sal_ntohl(payload[i].segment_list[5][1]), sal_ntohl(payload[i].segment_list[5][2]),
                sal_ntohl(payload[i].segment_list[5][3]), sal_ntohl(payload[i].segment_list[6][0]),
                sal_ntohl(payload[i].segment_list[6][1]), sal_ntohl(payload[i].segment_list[6][2]),
                sal_ntohl(payload[i].segment_list[6][3]), sal_ntohl(payload[i].segment_list[7][0]),
                sal_ntohl(payload[i].segment_list[7][1]), sal_ntohl(payload[i].segment_list[7][2]),
                sal_ntohl(payload[i].segment_list[7][3]));

            xnt_tl_srv6_sr_policy_entry_t sr_policy_entry;

            sal_memset(&sr_policy_entry, 0, sizeof(xnt_tl_srv6_sr_policy_entry_t));

            sr_policy_entry.bsid[0] = sal_ntohl(payload[i].bsid[0]);
            sr_policy_entry.bsid[1] = sal_ntohl(payload[i].bsid[1]);
            sr_policy_entry.bsid[2] = sal_ntohl(payload[i].bsid[2]);
            sr_policy_entry.bsid[3] = sal_ntohl(payload[i].bsid[3]);

            sr_policy_entry.ip_da[0] = sal_ntohl(payload[i].ip_da[0]);
            sr_policy_entry.ip_da[1] = sal_ntohl(payload[i].ip_da[1]);
            sr_policy_entry.ip_da[2] = sal_ntohl(payload[i].ip_da[2]);
            sr_policy_entry.ip_da[3] = sal_ntohl(payload[i].ip_da[3]);

            sr_policy_entry.ip_sa[0] = sal_ntohl(payload[i].ip_sa[0]);
            sr_policy_entry.ip_sa[1] = sal_ntohl(payload[i].ip_sa[1]);
            sr_policy_entry.ip_sa[2] = sal_ntohl(payload[i].ip_sa[2]);
            sr_policy_entry.ip_sa[3] = sal_ntohl(payload[i].ip_sa[3]);

            for (int seg_len = 0; seg_len < payload[i].segment_list_len; seg_len++)
            {
                sr_policy_entry.segment_list[seg_len][0] = sal_ntohl(payload[i].segment_list[seg_len][0]);
                sr_policy_entry.segment_list[seg_len][1] = sal_ntohl(payload[i].segment_list[seg_len][1]);
                sr_policy_entry.segment_list[seg_len][2] = sal_ntohl(payload[i].segment_list[seg_len][2]);
                sr_policy_entry.segment_list[seg_len][3] = sal_ntohl(payload[i].segment_list[seg_len][3]);
            }

            sr_policy_entry.segment_list_len = payload[i].segment_list_len;
            sr_policy_entry.dscp_select = payload[i].dscp_select;
            sr_policy_entry.flow_label_mode = payload[i].flow_label_mode;

            HSAI_ERROR_RETURN(xnt_tl_srv6_sr_policy_entry_add(&sr_policy_entry));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "sr policy op: %s, bsid: %08X:%08X:%08X:%08X, segment list len: %d, "
                "ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list:["
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, "
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]",
                op_str[op], sal_ntohl(payload[i].bsid[0]), sal_ntohl(payload[i].bsid[1]), sal_ntohl(payload[i].bsid[2]),
                sal_ntohl(payload[i].bsid[3]), payload[i].segment_list_len, sal_ntohl(payload[i].segment_list[0][0]),
                sal_ntohl(payload[i].segment_list[0][1]), sal_ntohl(payload[i].segment_list[0][2]),
                sal_ntohl(payload[i].segment_list[0][3]), sal_ntohl(payload[i].segment_list[1][0]),
                sal_ntohl(payload[i].segment_list[1][1]), sal_ntohl(payload[i].segment_list[1][2]),
                sal_ntohl(payload[i].segment_list[1][3]), sal_ntohl(payload[i].segment_list[2][0]),
                sal_ntohl(payload[i].segment_list[2][1]), sal_ntohl(payload[i].segment_list[2][2]),
                sal_ntohl(payload[i].segment_list[2][3]), sal_ntohl(payload[i].segment_list[3][0]),
                sal_ntohl(payload[i].segment_list[3][1]), sal_ntohl(payload[i].segment_list[3][2]),
                sal_ntohl(payload[i].segment_list[3][3]), sal_ntohl(payload[i].segment_list[4][0]),
                sal_ntohl(payload[i].segment_list[4][1]), sal_ntohl(payload[i].segment_list[4][2]),
                sal_ntohl(payload[i].segment_list[4][3]), sal_ntohl(payload[i].segment_list[5][0]),
                sal_ntohl(payload[i].segment_list[5][1]), sal_ntohl(payload[i].segment_list[5][2]),
                sal_ntohl(payload[i].segment_list[5][3]), sal_ntohl(payload[i].segment_list[6][0]),
                sal_ntohl(payload[i].segment_list[6][1]), sal_ntohl(payload[i].segment_list[6][2]),
                sal_ntohl(payload[i].segment_list[6][3]), sal_ntohl(payload[i].segment_list[7][0]),
                sal_ntohl(payload[i].segment_list[7][1]), sal_ntohl(payload[i].segment_list[7][2]),
                sal_ntohl(payload[i].segment_list[7][3]), sal_ntohl(payload[i].ip_da[0]),
                sal_ntohl(payload[i].ip_da[1]), sal_ntohl(payload[i].ip_da[2]), sal_ntohl(payload[i].ip_da[3]),
                sal_ntohl(payload[i].ip_sa[0]), sal_ntohl(payload[i].ip_sa[1]), sal_ntohl(payload[i].ip_sa[2]),
                sal_ntohl(payload[i].ip_sa[3]));

            ipv6_addr_t bsid;

            bsid[0] = sal_ntohl(payload[i].bsid[0]);
            bsid[1] = sal_ntohl(payload[i].bsid[1]);
            bsid[2] = sal_ntohl(payload[i].bsid[2]);
            bsid[3] = sal_ntohl(payload[i].bsid[3]);

            HSAI_ERROR_RETURN(xnt_tl_srv6_sr_policy_entry_del(bsid));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_sid_payload(xnt_tl_buffer_sid_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "sid op: %s, sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, type: %d, "
                "nh: 0x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x, "
                "port: %d, strip segment len: %d",
                op_str[op], sal_ntohl(payload[i].sid[0]), sal_ntohl(payload[i].sid[1]), sal_ntohl(payload[i].sid[2]),
                sal_ntohl(payload[i].sid[3]), sal_ntohl(payload[i].sid_mask[0]), sal_ntohl(payload[i].sid_mask[1]),
                sal_ntohl(payload[i].sid_mask[2]), sal_ntohl(payload[i].sid_mask[3]), payload[i].vrf_id,
                payload[i].type, payload[i].nh[0], payload[i].nh[1], payload[i].nh[2], payload[i].nh[3],
                payload[i].nh[4], payload[i].nh[5], payload[i].nh[6], payload[i].nh[7], payload[i].nh[8],
                payload[i].nh[9], payload[i].nh[10], payload[i].nh[11], payload[i].nh[12], payload[i].nh[13],
                payload[i].nh[14], payload[i].nh[15], payload[i].nh[16], payload[i].nh[17], payload[i].nh[18],
                payload[i].nh[19], payload[i].port, payload[i].strip_segment_len);

            xnt_tl_srv6_sid_entry_t sid_entry;

            sal_memset(&sid_entry, 0, sizeof(xnt_tl_srv6_sid_entry_t));

            sid_entry.sid[0] = sal_ntohl(payload[i].sid[0]);
            sid_entry.sid[1] = sal_ntohl(payload[i].sid[1]);
            sid_entry.sid[2] = sal_ntohl(payload[i].sid[2]);
            sid_entry.sid[3] = sal_ntohl(payload[i].sid[3]);

            sid_entry.sid_mask[0] = sal_ntohl(payload[i].sid_mask[0]);
            sid_entry.sid_mask[1] = sal_ntohl(payload[i].sid_mask[1]);
            sid_entry.sid_mask[2] = sal_ntohl(payload[i].sid_mask[2]);
            sid_entry.sid_mask[3] = sal_ntohl(payload[i].sid_mask[3]);

            sid_entry.port_index = payload[i].port;
            sid_entry.vrf = payload[i].vrf_id;
            sid_entry.strip_segment_len = payload[i].strip_segment_len;
            if (0 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DT4;
            }

            if (1 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DX4;
                sid_entry.assign_ipv4_adjacent = sal_ntohl(*(ip_addr_t *)payload[i].nh);
            }

            if (2 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DT6;
            }

            if (3 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DX6;
                sid_entry.assign_ipv6_adjacent[0] = sal_ntohl(((ip_addr_t *)payload[i].nh)[0]);
                sid_entry.assign_ipv6_adjacent[1] = sal_ntohl(((ip_addr_t *)payload[i].nh)[1]);
                sid_entry.assign_ipv6_adjacent[2] = sal_ntohl(((ip_addr_t *)payload[i].nh)[2]);
                sid_entry.assign_ipv6_adjacent[3] = sal_ntohl(((ip_addr_t *)payload[i].nh)[3]);
            }

            if (4 == payload[i].type)
            {
                return HSAI_E_NOT_SUPPORT;
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DX46;
            }

            if (5 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DT46;
            }

            if (6 == payload[i].type)
            {
                sid_entry.type = XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT;
                sid_entry.port_index = payload[i].port;
            }

            HSAI_ERROR_RETURN(xnt_tl_srv6_sid_entry_add(&sid_entry));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG(
                "sid op: %s, sid: %08X:%08X:%08X:%08X, sid mask: %08X:%08X:%08X:%08X, vrf id: %d, type: %d, "
                "nh: 0x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x, "
                "port: %d, strip segment len: %d",
                op_str[op], sal_ntohl(payload[i].sid[0]), sal_ntohl(payload[i].sid[1]), sal_ntohl(payload[i].sid[2]),
                sal_ntohl(payload[i].sid[3]), sal_ntohl(payload[i].sid_mask[0]), sal_ntohl(payload[i].sid_mask[1]),
                sal_ntohl(payload[i].sid_mask[2]), sal_ntohl(payload[i].sid_mask[3]), payload[i].vrf_id,
                payload[i].type, payload[i].nh[0], payload[i].nh[1], payload[i].nh[2], payload[i].nh[3],
                payload[i].nh[4], payload[i].nh[5], payload[i].nh[6], payload[i].nh[7], payload[i].nh[8],
                payload[i].nh[9], payload[i].nh[10], payload[i].nh[11], payload[i].nh[12], payload[i].nh[13],
                payload[i].nh[14], payload[i].nh[15], payload[i].nh[16], payload[i].nh[17], payload[i].nh[18],
                payload[i].nh[19], payload[i].port, payload[i].strip_segment_len);

            ipv6_addr_t sid;
            ipv6_addr_t sid_mask;

            sid[0] = sal_ntohl(payload[i].sid[0]);
            sid[1] = sal_ntohl(payload[i].sid[1]);
            sid[2] = sal_ntohl(payload[i].sid[2]);
            sid[3] = sal_ntohl(payload[i].sid[3]);

            sid_mask[0] = sal_ntohl(payload[i].sid_mask[0]);
            sid_mask[1] = sal_ntohl(payload[i].sid_mask[1]);
            sid_mask[2] = sal_ntohl(payload[i].sid_mask[2]);
            sid_mask[3] = sal_ntohl(payload[i].sid_mask[3]);

            HSAI_ERROR_RETURN(xnt_tl_srv6_sid_entry_del(sid, sid_mask));
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_buffer_port_payload(xnt_tl_buffer_port_payload_t *payload, uint32 len, uint8 op)
{
    if (XNT_TL_BUFFER_OP_ADD == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("port: %d, op: %s, speed: %d, admin down: %d, auto negotiation: %d, duplex: %d, mtu: "
                                  "%d, stats en: %d, link mode: %d, description: %s",
                                  payload[i].port, op_str[op], payload[i].speed, payload[i].admin_down,
                                  payload[i].auto_negotiation, payload[i].duplex, sal_ntohs(payload[i].mtu),
                                  payload[i].stats_en, payload[i].link_mode, (char *)payload[i].description);
            uint8 port_index;
            xnt_tl_port_config_t config;

            sal_memset(&config, 0, sizeof(xnt_tl_port_config_t));

            port_index = payload[i].port;
            config.admin_down = payload[i].admin_down;
            config.auto_negotiation = payload[i].auto_negotiation;
            config.duplex_mode = payload[i].duplex;
            config.speed = payload[i].speed;
            config.mtu = sal_ntohs(payload[i].mtu);
            config.stats_en = payload[i].stats_en;
            sal_memcpy(config.description, payload[i].description, sizeof(char) * (XNT_TL_MAX_STR_LEN - 1));

            if (0 == payload[i].link_mode)
            {
                HSAI_MODULE_LOG_DEBUG("link-type is %s, default vlan is %d",
                                      payload[i].config.bridge_config.link_type ? "trunk" : "access",
                                      sal_ntohs(payload[i].config.bridge_config.default_vlan));
                config.link_mode = XNT_TL_PORT_LINK_MODE_BRIDGE;
                config.u.bridge_config.vlan_mode = payload[i].config.bridge_config.link_type;
                config.u.bridge_config.default_vlan = sal_ntohs(payload[i].config.bridge_config.default_vlan);
            }
            else if (1 == payload[i].link_mode)
            {
                HSAI_MODULE_LOG_DEBUG("vrf id: %d", payload[i].config.route_config.vrf_id);
                config.link_mode = XNT_TL_PORT_LINK_MODE_ROUTE;
                config.u.route_config.vrf = payload[i].config.route_config.vrf_id;
            }

            HSAI_ERROR_RETURN(xnt_tl_port_config_set(port_index, &config));
        }
    }

    if (XNT_TL_BUFFER_OP_DEL == op)
    {
        for (int i = 0; i < len; i++)
        {
            HSAI_MODULE_LOG_DEBUG("port: %d, op: %s, speed: %d, admin down: %d, auto negotiation: %d, duplex: %d, mtu: "
                                  "%d, stats en: %d, link mode: %d, description: %s",
                                  payload[i].port, op_str[op], payload[i].speed, payload[i].admin_down,
                                  payload[i].auto_negotiation, payload[i].duplex, sal_ntohs(payload[i].mtu),
                                  payload[i].stats_en, payload[i].link_mode, (char *)payload[i].description);
        }
    }

    return HSAI_E_NONE;
}

int xnt_tl_write(uint8 *buffer, uint32 len)
{
    uint16 CRC = 0;

    HSAI_PTR_CHECK(buffer);

    HSAI_MODULE_LOG_DEBUG("------------------------------------------------------------");
    hsai_packet_sample_dump8_to_file(HSAI_DEBUG_MODULE, buffer, len);
    HSAI_MODULE_LOG_DEBUG("------------------------------------------------------------");

    CRC = GICREN_CalcCRC16((unsigned char *)(buffer + 4), (len - 6));

    xnt_tl_buffer_parser_t *buffer_parser = (xnt_tl_buffer_parser_t *)buffer;

    HSAI_MODULE_LOG_DEBUG("parser sync header: 0x%02x%02x%02x%02x, frame len: %d, fixed unit: 0x%04x, type: %d, op: "
                          "%d, payload len: %d, CRC: 0x%02x%02x, calculate crc: 0x%04x, crc check %s!",
                          buffer_parser->sync_header[0], buffer_parser->sync_header[1], buffer_parser->sync_header[2],
                          buffer_parser->sync_header[3], sal_ntohs(buffer_parser->frame_len),
                          sal_ntohs(buffer_parser->fixed_unit), buffer_parser->type, buffer_parser->op,
                          sal_ntohs(buffer_parser->payload_len), buffer[len - 2], buffer[len - 1], CRC,
                          *((uint16 *)&buffer[len - 2]) == CRC ? "success" : "failed");

    switch (buffer_parser->type)
    {
    case 0x1:
        HSAI_ERROR_RETURN(xnt_tl_buffer_vlan_member_config(buffer_parser->payload.vlan_mem_config_payload,
                                                           sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x2:
        HSAI_ERROR_RETURN(xnt_tl_buffer_ipv4_fib_payload(buffer_parser->payload.ipv4_fib_payload,
                                                         sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x3:
        HSAI_ERROR_RETURN(xnt_tl_buffer_ipv4_arp_payload(buffer_parser->payload.ipv4_arp_payload,
                                                         sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x4:
        HSAI_ERROR_RETURN(xnt_tl_buffer_ipv6_fib_payload(buffer_parser->payload.ipv6_fib_payload,
                                                         sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x5:
        HSAI_ERROR_RETURN(xnt_tl_buffer_ipv6_ndp_payload(buffer_parser->payload.ipv6_ndp_payload,
                                                         sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x6:
        HSAI_ERROR_RETURN(xnt_tl_buffer_sr_policy_payload(buffer_parser->payload.sr_policy_payload,
                                                          sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x7:
        HSAI_ERROR_RETURN(xnt_tl_buffer_sid_payload(buffer_parser->payload.sid_payload,
                                                    sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x10:
        HSAI_ERROR_RETURN(xnt_tl_buffer_vlan_l3_switch(buffer_parser->payload.vlan_l3_switch_payload,
                                                       sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;
    case 0x11:
        HSAI_ERROR_RETURN(xnt_tl_buffer_port_payload(buffer_parser->payload.port_payload,
                                                     sal_ntohs(buffer_parser->payload_len), buffer_parser->op));
        break;

    default:
        break;
    }

    return HSAI_E_NONE;
}
