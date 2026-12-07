#include "include/hsai_acl.h"
#include "include/hsai_if.h"
#include "include/hsai_ipuc.h"


hsai_acl_master_t *p_acl_master;

int hsai_acl_group_node_avl_cmp(void *data1, void *data2)
{
    hsai_acl_group_node_t *group_n1 = data1;
    hsai_acl_group_node_t *group_n2 = data2;

    if (NULL == group_n1 || NULL == group_n2)
    {
        return 0;
    }

    return sal_memcmp(&group_n1->group_info.group_id, &group_n2->group_info.group_id, sizeof(uint32));
}

int hsai_acl_entry_node_avl_cmp(void *data1, void *data2)
{
    hsai_acl_entry_node_t *entry_n1 = data1;
    hsai_acl_entry_node_t *entry_n2 = data2;

    if (NULL == entry_n1 || NULL == entry_n2)
    {
        return 0;
    }

    return sal_memcmp(&entry_n1->entry_info.entry_id, &entry_n2->entry_info.entry_id, sizeof(uint32));
}

hsai_acl_group_node_t *hsai_acl_group_node_search(uint32 group_id)
{
    hsai_acl_group_node_t group_n;
    struct ctc_avl_node *node = NULL;

    group_n.group_info.group_id = group_id;

    node = ctc_avl_search(HSAI_ACL_GROUP_NODE_TREE, &group_n);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_acl_group_node_t *hsai_acl_group_node_create(uint32 group_id)
{
    hsai_acl_group_node_t *group_n = hsai_acl_group_node_search(group_id);

    if (NULL == group_n)
    {
        group_n = (hsai_acl_group_node_t *)sal_malloc(sizeof(hsai_acl_group_node_t));
        if (NULL == group_n)
        {
            return NULL;
        }
        group_n->group_info.group_id = group_id;
        group_n->install = FALSE;
        group_n->acl_entry_node_list = ctc_list_new();

        ctc_avl_insert(HSAI_ACL_GROUP_NODE_TREE, group_n);
    }

    return group_n;
}

int hsai_acl_group_node_destroy(uint32 group_id)
{
    hsai_acl_group_node_t *group_n = hsai_acl_group_node_search(group_id);

    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_ACL_GROUP_NODE_TREE, group_n);

    ctc_list_delete(group_n->acl_entry_node_list);

    sal_free(group_n);

    return HSAI_E_NONE;
}

hsai_acl_entry_node_t *hsai_acl_entry_node_search(uint32 entry_id)
{
    hsai_acl_entry_node_t entry_n;
    struct ctc_avl_node *node = NULL;

    entry_n.entry_info.entry_id = entry_id;

    node = ctc_avl_search(HSAI_ACL_ENTRY_NODE_TREE, &entry_n);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_acl_entry_node_t *hsai_acl_entry_node_create(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = hsai_acl_entry_node_search(entry_id);

    if (NULL == entry_n)
    {
        entry_n = (hsai_acl_entry_node_t *)sal_malloc(sizeof(hsai_acl_entry_node_t));
        if (NULL == entry_n)
        {
            return NULL;
        }

        entry_n->entry_info.entry_id = entry_id;
        entry_n->install = FALSE;

        ctc_avl_insert(HSAI_ACL_ENTRY_NODE_TREE, entry_n);
    }

    return entry_n;
}

int hsai_acl_entry_node_destroy(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = hsai_acl_entry_node_search(entry_id);

    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_ACL_ENTRY_NODE_TREE, entry_n);

    sal_free(entry_n);

    return HSAI_E_NONE;
}

int hsai_acl_entry_map_ipv4_key(ctc_acl_ipv4_key_t *ctc_ipv4_key, hsai_acl_ipv4_key_t *ipv4_key)
{
    HSAI_PTR_CHECK(ctc_ipv4_key);
    HSAI_PTR_CHECK(ipv4_key);

    ctc_ipv4_key->key_size = CTC_ACL_KEY_SIZE_DOUBLE;

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_MAC_DA);
        sal_memcpy(ctc_ipv4_key->mac_da, ipv4_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv4_key->mac_da_mask, ipv4_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_MAC_SA);
        sal_memcpy(ctc_ipv4_key->mac_sa, ipv4_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv4_key->mac_sa_mask, ipv4_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_IP_SA);
        ctc_ipv4_key->ip_sa = ipv4_key->ip_sa;
        ctc_ipv4_key->ip_sa_mask = ipv4_key->ip_sa_mask;
    }

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_IP_DA);
        ctc_ipv4_key->ip_da = ipv4_key->ip_da;
        ctc_ipv4_key->ip_da_mask = ipv4_key->ip_da_mask;
    }

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_DSCP);
        ctc_ipv4_key->dscp = ipv4_key->dscp;
        ctc_ipv4_key->dscp_mask = ipv4_key->dscp_mask;
    }

    if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(ctc_ipv4_key->flag, CTC_ACL_IPV4_KEY_FLAG_L4_PROTOCOL);
        ctc_ipv4_key->l4_protocol = ipv4_key->l4_protocol;
        ctc_ipv4_key->l4_protocol_mask = ipv4_key->l4_protocol_mask;

        if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(ctc_ipv4_key->sub_flag, CTC_ACL_IPV4_KEY_SUB_FLAG_ICMP_TYPE);
            ctc_ipv4_key->icmp_type = ipv4_key->icmp_type;
            ctc_ipv4_key->icmp_type_mask = ipv4_key->icmp_type_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(ctc_ipv4_key->sub_flag, CTC_ACL_IPV4_KEY_SUB_FLAG_ICMP_CODE);
            ctc_ipv4_key->icmp_code = ipv4_key->icmp_code;
            ctc_ipv4_key->icmp_code_mask = ipv4_key->icmp_code_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv4_key->sub_flag, CTC_ACL_IPV4_KEY_SUB_FLAG_L4_SRC_PORT);
            ctc_ipv4_key->l4_src_port_0 = ipv4_key->l4_src_port_0;
            ctc_ipv4_key->l4_src_port_1 = ipv4_key->l4_src_port_1;
            ctc_ipv4_key->l4_src_port_use_mask = ipv4_key->l4_src_port_use_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_key->flag, HSAI_ACL_IPV4_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv4_key->sub_flag, CTC_ACL_IPV4_KEY_SUB_FLAG_L4_DST_PORT);
            ctc_ipv4_key->l4_dst_port_0 = ipv4_key->l4_dst_port_0;
            ctc_ipv4_key->l4_dst_port_1 = ipv4_key->l4_dst_port_1;
            ctc_ipv4_key->l4_dst_port_use_mask = ipv4_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

int hsai_acl_entry_map_ipv6_key(ctc_acl_ipv6_key_t *ctc_ipv6_key, hsai_acl_ipv6_key_t *ipv6_key)
{
    HSAI_PTR_CHECK(ctc_ipv6_key);
    HSAI_PTR_CHECK(ipv6_key);

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_MAC_DA);
        sal_memcpy(ctc_ipv6_key->mac_da, ipv6_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv6_key->mac_da_mask, ipv6_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_MAC_SA);
        sal_memcpy(ctc_ipv6_key->mac_sa, ipv6_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv6_key->mac_sa_mask, ipv6_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_IP_SA);
        sal_memcpy(ctc_ipv6_key->ip_sa, ipv6_key->ip_sa, sizeof(ipv6_addr_t));
        sal_memcpy(ctc_ipv6_key->ip_sa_mask, ipv6_key->ip_sa_mask, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_IP_DA);
        sal_memcpy(ctc_ipv6_key->ip_da, ipv6_key->ip_da, sizeof(ipv6_addr_t));
        sal_memcpy(ctc_ipv6_key->ip_da_mask, ipv6_key->ip_da_mask, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_FLOW_LABEL))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_FLOW_LABEL);
        ctc_ipv6_key->flow_label = ipv6_key->flow_label;
        ctc_ipv6_key->flow_label_mask = ipv6_key->flow_label_mask;
    }
	
    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_DSCP);
        ctc_ipv6_key->dscp = ipv6_key->dscp;
        ctc_ipv6_key->dscp_mask = ipv6_key->dscp_mask;

        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_L3_TYPE);
        ctc_ipv6_key->l3_type = CTC_PARSER_L3_TYPE_IPV6;
    }

    if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(ctc_ipv6_key->flag, CTC_ACL_IPV6_KEY_FLAG_L4_PROTOCOL);
        ctc_ipv6_key->l4_protocol = ipv6_key->l4_protocol;
        ctc_ipv6_key->l4_protocol_mask = ipv6_key->l4_protocol_mask;

        if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(ctc_ipv6_key->sub_flag, CTC_ACL_IPV6_KEY_SUB_FLAG_ICMP_TYPE);
            ctc_ipv6_key->icmp_type = ipv6_key->icmp_type;
            ctc_ipv6_key->icmp_type_mask = ipv6_key->icmp_type_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(ctc_ipv6_key->sub_flag, CTC_ACL_IPV6_KEY_SUB_FLAG_ICMP_CODE);
            ctc_ipv6_key->icmp_code = ipv6_key->icmp_code;
            ctc_ipv6_key->icmp_code_mask = ipv6_key->icmp_code_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv6_key->sub_flag, CTC_ACL_IPV6_KEY_SUB_FLAG_L4_SRC_PORT);
            ctc_ipv6_key->l4_src_port_0 = ipv6_key->l4_src_port_0;
            ctc_ipv6_key->l4_src_port_1 = ipv6_key->l4_src_port_1;
            ctc_ipv6_key->l4_src_port_use_mask = ipv6_key->l4_src_port_use_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_key->flag, HSAI_ACL_IPV6_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv6_key->sub_flag, CTC_ACL_IPV6_KEY_SUB_FLAG_L4_DST_PORT);
            ctc_ipv6_key->l4_dst_port_0 = ipv6_key->l4_dst_port_0;
            ctc_ipv6_key->l4_dst_port_1 = ipv6_key->l4_dst_port_1;
            ctc_ipv6_key->l4_dst_port_use_mask = ipv6_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

int hsai_acl_entry_map_ipv4_pbr_key(ctc_acl_pbr_ipv4_key_t *ctc_ipv4_pbr_key, hsai_pbr_ipv4_key_t *ipv4_pbr_key)
{
    HSAI_PTR_CHECK(ctc_ipv4_pbr_key);
    HSAI_PTR_CHECK(ipv4_pbr_key);

    if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(ctc_ipv4_pbr_key->flag, CTC_ACL_PBR_IPV4_KEY_FLAG_IP_SA);
        ctc_ipv4_pbr_key->ip_sa = ipv4_pbr_key->ip_sa;
        ctc_ipv4_pbr_key->ip_sa_mask = ipv4_pbr_key->ip_sa_mask;
    }

    if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(ctc_ipv4_pbr_key->flag, CTC_ACL_PBR_IPV4_KEY_FLAG_IP_DA);
        ctc_ipv4_pbr_key->ip_da = ipv4_pbr_key->ip_da;
        ctc_ipv4_pbr_key->ip_da_mask = ipv4_pbr_key->ip_da_mask;
    }
	
    if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(ctc_ipv4_pbr_key->flag, CTC_ACL_PBR_IPV4_KEY_FLAG_DSCP);
        ctc_ipv4_pbr_key->dscp = ipv4_pbr_key->dscp;
        ctc_ipv4_pbr_key->dscp_mask = ipv4_pbr_key->dscp_mask;
    }

    if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(ctc_ipv4_pbr_key->flag, CTC_ACL_PBR_IPV4_KEY_FLAG_L4_PROTOCOL);
        ctc_ipv4_pbr_key->l4_protocol = ipv4_pbr_key->l4_protocol;
        ctc_ipv4_pbr_key->l4_protocol_mask = ipv4_pbr_key->l4_protocol_mask;

        if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(ctc_ipv4_pbr_key->sub_flag, CTC_ACL_PBR_IPV4_KEY_SUB_FLAG_ICMP_TYPE);
            ctc_ipv4_pbr_key->icmp_type = ipv4_pbr_key->icmp_type;
            ctc_ipv4_pbr_key->icmp_type_mask = ipv4_pbr_key->icmp_type_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(ctc_ipv4_pbr_key->sub_flag, CTC_ACL_PBR_IPV4_KEY_SUB_FLAG_ICMP_CODE);
            ctc_ipv4_pbr_key->icmp_code = ipv4_pbr_key->icmp_code;
            ctc_ipv4_pbr_key->icmp_code_mask = ipv4_pbr_key->icmp_code_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv4_pbr_key->sub_flag, CTC_ACL_PBR_IPV4_KEY_SUB_FLAG_L4_SRC_PORT);
            ctc_ipv4_pbr_key->l4_src_port_0 = ipv4_pbr_key->l4_src_port_0;
            ctc_ipv4_pbr_key->l4_src_port_1 = ipv4_pbr_key->l4_src_port_1;
            ctc_ipv4_pbr_key->l4_src_port_use_mask = ipv4_pbr_key->l4_src_port_use_mask;
        }

        if (HSAI_FLAG_ISSET(ipv4_pbr_key->flag, HSAI_PBR_IPV4_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv4_pbr_key->sub_flag, CTC_ACL_PBR_IPV4_KEY_SUB_FLAG_L4_DST_PORT);
            ctc_ipv4_pbr_key->l4_dst_port_0 = ipv4_pbr_key->l4_dst_port_0;
            ctc_ipv4_pbr_key->l4_dst_port_1 = ipv4_pbr_key->l4_dst_port_1;
            ctc_ipv4_pbr_key->l4_dst_port_use_mask = ipv4_pbr_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

int hsai_acl_entry_map_ipv6_pbr_key(ctc_acl_pbr_ipv6_key_t *ctc_ipv6_pbr_key, hsai_pbr_ipv6_key_t *ipv6_pbr_key)
{
    HSAI_PTR_CHECK(ctc_ipv6_pbr_key);
    HSAI_PTR_CHECK(ipv6_pbr_key);

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_DA))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_MAC_DA);
        sal_memcpy(ctc_ipv6_pbr_key->mac_da, ipv6_pbr_key->mac_da, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv6_pbr_key->mac_da_mask, ipv6_pbr_key->mac_da_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_MAC_SA))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_MAC_SA);
        sal_memcpy(ctc_ipv6_pbr_key->mac_sa, ipv6_pbr_key->mac_sa, sizeof(mac_addr_t));
        sal_memcpy(ctc_ipv6_pbr_key->mac_sa_mask, ipv6_pbr_key->mac_sa_mask, sizeof(mac_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_IP_SA))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_IP_SA);
        sal_memcpy(ctc_ipv6_pbr_key->ip_sa, ipv6_pbr_key->ip_sa, sizeof(ipv6_addr_t));
        sal_memcpy(ctc_ipv6_pbr_key->ip_sa_mask, ipv6_pbr_key->ip_sa_mask, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_IP_DA))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_IP_DA);
        sal_memcpy(ctc_ipv6_pbr_key->ip_da, ipv6_pbr_key->ip_da, sizeof(ipv6_addr_t));
        sal_memcpy(ctc_ipv6_pbr_key->ip_da_mask, ipv6_pbr_key->ip_da_mask, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_FLOW_LABEL))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_FLOW_LABEL);
        ctc_ipv6_pbr_key->flow_label = ipv6_pbr_key->flow_label;
        ctc_ipv6_pbr_key->flow_label_mask = ipv6_pbr_key->flow_label_mask;
    }
	
    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_DSCP))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_DSCP);
        ctc_ipv6_pbr_key->dscp = ipv6_pbr_key->dscp;
        ctc_ipv6_pbr_key->dscp_mask = ipv6_pbr_key->dscp_mask;
    }

    if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_PROTOCOL))
    {
        HSAI_SET_FLAG(ctc_ipv6_pbr_key->flag, CTC_ACL_PBR_IPV6_KEY_FLAG_L4_PROTOCOL);
        ctc_ipv6_pbr_key->l4_protocol = ipv6_pbr_key->l4_protocol;
        ctc_ipv6_pbr_key->l4_protocol_mask = ipv6_pbr_key->l4_protocol_mask;

        if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_TYPE))
        {
            HSAI_SET_FLAG(ctc_ipv6_pbr_key->sub_flag, CTC_ACL_PBR_IPV6_KEY_SUB_FLAG_ICMP_TYPE);
            ctc_ipv6_pbr_key->icmp_type = ipv6_pbr_key->icmp_type;
            ctc_ipv6_pbr_key->icmp_type_mask = ipv6_pbr_key->icmp_type_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_ICMP_CODE))
        {
            HSAI_SET_FLAG(ctc_ipv6_pbr_key->sub_flag, CTC_ACL_PBR_IPV6_KEY_SUB_FLAG_ICMP_CODE);
            ctc_ipv6_pbr_key->icmp_code = ipv6_pbr_key->icmp_code;
            ctc_ipv6_pbr_key->icmp_code_mask = ipv6_pbr_key->icmp_code_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_SRC_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv6_pbr_key->sub_flag, CTC_ACL_PBR_IPV6_KEY_SUB_FLAG_L4_SRC_PORT);
            ctc_ipv6_pbr_key->l4_src_port_0 = ipv6_pbr_key->l4_src_port_0;
            ctc_ipv6_pbr_key->l4_src_port_1 = ipv6_pbr_key->l4_src_port_1;
            ctc_ipv6_pbr_key->l4_src_port_use_mask = ipv6_pbr_key->l4_src_port_use_mask;
        }

        if (HSAI_FLAG_ISSET(ipv6_pbr_key->flag, HSAI_PBR_IPV6_KEY_FLAG_L4_DST_PORT))
        {
            HSAI_SET_FLAG(ctc_ipv6_pbr_key->sub_flag, CTC_ACL_PBR_IPV6_KEY_SUB_FLAG_L4_DST_PORT);
            ctc_ipv6_pbr_key->l4_dst_port_0 = ipv6_pbr_key->l4_dst_port_0;
            ctc_ipv6_pbr_key->l4_dst_port_1 = ipv6_pbr_key->l4_dst_port_1;
            ctc_ipv6_pbr_key->l4_dst_port_use_mask = ipv6_pbr_key->l4_dst_port_use_mask;
        }
    }

    return HSAI_E_NONE;
}

int hsai_acl_entry_map_action(ctc_acl_action_t *ctc_action, hsai_acl_action_t *action, hsai_direction_t dir)
{
    HSAI_PTR_CHECK(ctc_action);
    HSAI_PTR_CHECK(action);

    if (HSAI_FLAG_ISSET(action->flag, HSAI_ACL_ACTION_FLAG_DISCARD))
    {
        HSAI_SET_FLAG(ctc_action->flag, CTC_ACL_ACTION_FLAG_DISCARD);
    }

    if (HSAI_FLAG_ISSET(action->flag, HSAI_ACL_ACTION_FLAG_REDIRECT))
    {
        HSAI_SET_FLAG(ctc_action->flag, CTC_ACL_ACTION_FLAG_REDIRECT);
    }

    return HSAI_E_NONE;
}

int hsai_acl_add_ace(hsai_acl_entry_node_t *entry_n)
{
    ctc_acl_entry_t acl_entry;
    uint32 fwd_nh_id = 0;

    HSAI_PTR_CHECK(entry_n);

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));

    HSAI_ACL_ERROR_RETURN(hsai_acl_entry_map_action(&acl_entry.action, &entry_n->entry_info.action, entry_n->dir));

    if (HSAI_FLAG_ISSET (acl_entry.action.flag, CTC_ACL_ACTION_FLAG_REDIRECT))
    {
        HSAI_ACL_ERROR_RETURN(ctc_nh_get_l2uc(entry_n->fwdGport, CTC_NH_PARAM_BRGUC_SUB_TYPE_BYPASS, &fwd_nh_id));
        acl_entry.action.nh_id= fwd_nh_id;
    }

    acl_entry.entry_id = entry_n->entry_info.entry_id;
    acl_entry.priority_valid = TRUE;
    acl_entry.priority = HSAI_ACL_ENTRY_RULE_PRIORITY_MAX - entry_n->entry_info.priority;

    if (HSAI_ACL_KEY_IPV4 == entry_n->entry_info.key.type)
    {
        acl_entry.key.type = CTC_ACL_KEY_IPV4;
        HSAI_ACL_ERROR_RETURN(
            hsai_acl_entry_map_ipv4_key(&acl_entry.key.u.ipv4_key, &entry_n->entry_info.key.u.ipv4_key));
    }
    else if (HSAI_ACL_KEY_IPV6 == entry_n->entry_info.key.type)
    {
        acl_entry.key.type = CTC_ACL_KEY_IPV6;
        HSAI_ACL_ERROR_RETURN(
            hsai_acl_entry_map_ipv6_key(&acl_entry.key.u.ipv6_key, &entry_n->entry_info.key.u.ipv6_key));
    }
    else if (HSAI_ACL_KEY_IPV4_PBR == entry_n->entry_info.key.type)
    {
        acl_entry.key.type = CTC_ACL_KEY_PBR_IPV4;
        HSAI_ACL_ERROR_RETURN(
            hsai_acl_entry_map_ipv4_pbr_key(&acl_entry.key.u.pbr_ipv4_key, &entry_n->entry_info.key.u.ipv4_pbr_key));

        /** add ipv4 pbr action */
        if(HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD))
        {
            HSAI_UNSET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_DISCARD);
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_PBR_DENY);
        }

        if(HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH) ||
           HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
        {
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_CANCEL_DISCARD);
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_PBR_FWD);
            acl_entry.action.nh_id = entry_n->redirect_nhid;
        }

    }
    else if(HSAI_ACL_KEY_IPV6_PBR == entry_n->entry_info.key.type)
    {
        acl_entry.key.type = CTC_ACL_KEY_PBR_IPV6;
        HSAI_ACL_ERROR_RETURN(
            hsai_acl_entry_map_ipv6_pbr_key(&acl_entry.key.u.pbr_ipv6_key, &entry_n->entry_info.key.u.ipv6_pbr_key));

        /** add ipv6 pbr action */
        if(HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_DISCARD))
        {
            HSAI_UNSET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_DISCARD);
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_PBR_DENY);
        }

        if(HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH) ||
           HSAI_FLAG_ISSET(entry_n->entry_info.action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
        {
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_CANCEL_DISCARD);
            HSAI_SET_FLAG(acl_entry.action.flag, CTC_ACL_ACTION_FLAG_PBR_FWD);
            acl_entry.action.nh_id = entry_n->redirect_nhid;
        }
    }
    else
    {
        return HSAI_E_INVALID_PARAM;
    }

    HSAI_ACL_ERROR_RETURN(ctc_acl_add_entry(entry_n->group_id, &acl_entry));
    HSAI_ACL_ERROR_RETURN(ctc_acl_install_entry(entry_n->entry_info.entry_id));

    entry_n->install = TRUE;

    return HSAI_E_NONE;
}

int hsai_acl_entry_add(uint32 group_id, hsai_acl_entry_t *entry)
{
    hsai_acl_group_node_t *group_n = NULL;
    hsai_acl_entry_node_t *entry_n = NULL;
    uint32 nexthop_id = 0;

    HSAI_PTR_CHECK(entry);

    group_n = hsai_acl_group_node_search(group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    entry_n = hsai_acl_entry_node_search(entry->entry_id);
    if (entry_n)
    {
        return HSAI_E_EXIST;
    }

    if(HSAI_FLAG_ISSET(entry->action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV4_NH))
    {
        HSAI_ACL_ERROR_RETURN(hsai_ipuc_ipv4_lpm_nexthop_get(entry->action.vrf_id, entry->action.ipv4_nexthop, &nexthop_id));
    }
    else if(HSAI_FLAG_ISSET(entry->action.flag, HSAI_PBR_ACTION_FLAG_ASSIGN_IPV6_NH))
    {
        HSAI_ACL_ERROR_RETURN(hsai_ipuc_ipv6_lpm_nexthop_get(entry->action.vrf_id, entry->action.ipv6_nexthop, &nexthop_id));
    }

    entry_n = hsai_acl_entry_node_create(entry->entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NO_MEMORY;
    }

    entry_n->group_id = group_id;
    entry_n->dir = group_n->group_info.dir;
    entry_n->redirect_nhid = nexthop_id;

    if(HSAI_FLAG_ISSET(entry->action.flag, HSAI_ACL_ACTION_FLAG_REDIRECT))
    {
        entry_n->fwdGport = entry->action.fwdGport;
    }

    sal_memcpy(&entry_n->entry_info, entry, sizeof(hsai_acl_entry_t));

    ctc_listnode_add(group_n->acl_entry_node_list, entry_n);

    /* add acl entry to sdk */
    HSAI_ACL_ERROR_RETURN(hsai_acl_add_ace(entry_n));

    return HSAI_E_NONE;
}

int hsai_acl_entry_del(uint32 entry_id)
{
    hsai_acl_group_node_t *group_n = NULL;
    hsai_acl_entry_node_t *entry_n = NULL;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    group_n = hsai_acl_group_node_search(entry_n->group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    /* del acl entry to sdk */
    if (entry_n->install)
    {
        HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_uninstall_entry(entry_n->entry_info.entry_id));
    }

    HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_remove_entry(entry_n->entry_info.entry_id));

    ctc_listnode_delete(group_n->acl_entry_node_list, entry_n);

    HSAI_ACL_ERROR_DO_NOTHING(hsai_acl_entry_node_destroy(entry_id));

    return HSAI_E_NONE;
}


int hsai_acl_entry_action_field_color_priority_add(uint32 entry_id, uint16_t color, uint16_t priority)
{
    hsai_acl_entry_node_t *entry_n = NULL;
    ctc_acl_field_action_t act_field[1];
    uint32 field_cnt = 2;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memset(act_field, 0, field_cnt * sizeof(ctc_acl_field_action_t));

    act_field[0].type = CTC_ACL_FIELD_ACTION_COLOR;
    act_field[0].data0 = color;

    act_field[1].type = CTC_ACL_FIELD_ACTION_PRIORITY;
    act_field[1].data0 = color;
    act_field[1].data1 = priority;

    HSAI_ACL_ERROR_RETURN(field_cnt>1? ctc_acl_add_action_field_list(entry_id, act_field, &field_cnt): ctc_acl_add_action_field(entry_id, act_field));
 
    HSAI_SET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_COLOR);
    HSAI_SET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_PRIORITY);
    entry_n->entry_info.action.color = color;
    entry_n->entry_info.action.priority = priority;

    return HSAI_E_NONE;
}

int hsai_acl_entry_action_field_color_priority_del(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = NULL;
    ctc_acl_field_action_t act_field[1];
    uint32 field_cnt = 2;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memset(act_field, 0, field_cnt * sizeof(ctc_acl_field_action_t));

    act_field[0].type = CTC_ACL_FIELD_ACTION_COLOR;
    act_field[1].type = CTC_ACL_FIELD_ACTION_PRIORITY;

    HSAI_ACL_ERROR_RETURN(field_cnt>1? ctc_acl_remove_action_field_list(entry_id, act_field, &field_cnt): ctc_acl_remove_action_field(entry_id, act_field));

    HSAI_UNSET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_COLOR);
    HSAI_UNSET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_PRIORITY);
    entry_n->entry_info.action.color = 0;
    entry_n->entry_info.action.priority = 0;

    return HSAI_E_NONE;

}


int hsai_acl_entry_action_field_flow_policer_add(uint32 entry_id, uint16_t policer_id)
{
    hsai_acl_entry_node_t *entry_n = NULL;
    ctc_acl_field_action_t act_field[1];
    uint32 field_cnt = 1;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memset(act_field, 0, 1 * sizeof(ctc_acl_field_action_t));

    act_field[0].type = CTC_ACL_FIELD_ACTION_MICRO_FLOW_POLICER;
    act_field[0].data0 = policer_id;

    HSAI_ACL_ERROR_RETURN(field_cnt>1? ctc_acl_add_action_field_list(entry_id, act_field, &field_cnt): ctc_acl_add_action_field(entry_id, act_field));
 
    HSAI_SET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_MICRO_FLOW_POLICER);
    entry_n->entry_info.action.micro_policer_id = policer_id;

    return HSAI_E_NONE;
}

int hsai_acl_entry_action_field_flow_policer_del(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = NULL;
    ctc_acl_field_action_t act_field[1];
    uint32 field_cnt = 1;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    sal_memset(act_field, 0, 1 * sizeof(ctc_acl_field_action_t));

    act_field[0].type = CTC_ACL_FIELD_ACTION_MICRO_FLOW_POLICER;

    HSAI_ACL_ERROR_RETURN(field_cnt>1? ctc_acl_remove_action_field_list(entry_id, act_field, &field_cnt): ctc_acl_remove_action_field(entry_id, act_field));

    HSAI_UNSET_FLAG(entry_n->entry_info.action.flag, HSAI_ACL_ACTION_FLAG_MICRO_FLOW_POLICER);
    entry_n->entry_info.action.micro_policer_id = 0;

    return HSAI_E_NONE;
}

int hsai_acl_entry_install(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = NULL;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (entry_n->install)
    {
        return HSAI_E_NONE;
    }

    /* install acl entry */
    HSAI_ACL_ERROR_RETURN(ctc_acl_install_entry(entry_n->entry_info.entry_id));

    entry_n->install = TRUE;

    return HSAI_E_NONE;
}

int hsai_acl_entry_uninstall(uint32 entry_id)
{
    hsai_acl_entry_node_t *entry_n = NULL;

    entry_n = hsai_acl_entry_node_search(entry_id);
    if (NULL == entry_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (FALSE == entry_n->install)
    {
        return HSAI_E_NONE;
    }

    /* uninstall acl entry */
    HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_uninstall_entry(entry_n->entry_info.entry_id));

    entry_n->install = FALSE;

    return HSAI_E_NONE;
}

int hsai_acl_group_add(hsai_acl_group_info_t *group)
{
    hsai_acl_group_node_t *group_n = NULL;
    ctc_acl_group_info_t group_info;

    HSAI_PTR_CHECK(group);

    sal_memset(&group_info, 0, sizeof(ctc_acl_group_info_t));

    group_n = hsai_acl_group_node_search(group->group_id);
    if (group_n)
    {
        return HSAI_E_EXIST;
    }

    group_n = hsai_acl_group_node_create(group->group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NO_MEMORY;
    }

    sal_memcpy(&group_n->group_info, group, sizeof(hsai_acl_group_info_t));

    group_info.type = CTC_ACL_GROUP_TYPE_PORT_CLASS;
    group_info.dir = group_n->group_info.dir;
    if (HSAI_ACL_GROUP_TYPE_IPV4 == group_n->group_info.type)
    {
        group_info.priority = HSAI_ACL_IPV4_GROUP_PRIORITY;
    }
    else if (HSAI_ACL_GROUP_TYPE_IPV6 == group_n->group_info.type)
    {
        group_info.priority = HSAI_ACL_IPV6_GROUP_PRIORITY;
    }
    else if (HSAI_ACL_GROUP_TYPE_IPV4_PBR == group_n->group_info.type)
    {
        group_info.priority = HSAI_PBR_IPV4_GROUP_PRIORITY;
    }
    else if (HSAI_ACL_GROUP_TYPE_IPV6_PBR == group_n->group_info.type)
    {
        group_info.priority = HSAI_PBR_IPV6_GROUP_PRIORITY;
    }
    else
    {
        HSAI_ACL_ERROR_RETURN(hsai_acl_group_node_destroy(group->group_id));
        return HSAI_E_NOT_SUPPORT;
    }

    group_info.un.port_class_id = group_n->group_info.class_id;

    HSAI_ACL_ERROR_RETURN(ctc_acl_create_group(group_n->group_info.group_id, &group_info));
    HSAI_ACL_ERROR_RETURN(ctc_acl_install_group(group_n->group_info.group_id, &group_info));

    group_n->install = TRUE;

    return HSAI_E_NONE;
}

int hsai_acl_group_del(uint32 group_id)
{
    hsai_acl_group_node_t *group_n = NULL;
    ctc_acl_group_info_t group_info;
    hsai_acl_entry_node_t *entry_n = NULL;
    struct ctc_listnode *node = NULL;
    struct ctc_listnode *nn = NULL;

    sal_memset(&group_info, 0, sizeof(ctc_acl_group_info_t));

    group_n = hsai_acl_group_node_search(group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (TRUE == group_n->install)
    {
        HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_uninstall_group(group_n->group_info.group_id));
    }

    CTC_LIST_LOOP_DEL(group_n->acl_entry_node_list, entry_n, node, nn)
    {
        HSAI_ACL_ERROR_DO_NOTHING(hsai_acl_entry_node_destroy(entry_n->entry_info.entry_id));
    }

    HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_remove_all_entry(group_n->group_info.group_id));
    HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_destroy_group(group_n->group_info.group_id));

    HSAI_ACL_ERROR_DO_NOTHING(hsai_acl_group_node_destroy(group_n->group_info.group_id));

    return HSAI_E_NONE;
}

int hsai_acl_group_install(uint32 group_id)
{
    hsai_acl_group_node_t *group_n = NULL;
    ctc_acl_group_info_t group_info;

    sal_memset(&group_info, 0, sizeof(ctc_acl_group_info_t));

    group_n = hsai_acl_group_node_search(group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (group_n->install)
    {
        return HSAI_E_NONE;
    }

    HSAI_ACL_ERROR_RETURN(ctc_acl_install_group(group_n->group_info.group_id, &group_info));

    group_n->install = TRUE;

    return HSAI_E_NONE;
}

int hsai_acl_group_uninstall(uint32 group_id)
{
    hsai_acl_group_node_t *group_n = NULL;

    group_n = hsai_acl_group_node_search(group_id);
    if (NULL == group_n)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (FALSE == group_n->install)
    {
        return HSAI_E_NONE;
    }

    HSAI_ACL_ERROR_DO_NOTHING(ctc_acl_uninstall_group(group_n->group_info.group_id));

    group_n->install = FALSE;

    return HSAI_E_NONE;
}

int hsai_acl_port_property_set(uint32 gport, uint32 priority, ctc_direction_t dir, bool acl_en, uint8 class_id)
{
    ctc_acl_property_t p_prop;

    sal_memset(&p_prop, 0, sizeof(ctc_acl_property_t));

    p_prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_L2_L3;
    p_prop.acl_en = acl_en;
    p_prop.acl_priority = priority;
    p_prop.class_id = class_id;
    p_prop.direction = dir;

    HSAI_ACL_ERROR_DO_NOTHING(ctc_port_set_acl_property(gport, &p_prop));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv4_enable(uint32 gport, hsai_direction_t dir, uint8 class_id)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv4_lookup_class_id[dir] = class_id;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_ACL_IPV4_GROUP_PRIORITY, HSAI_ACL_DIR_TO_CTC(dir), TRUE, class_id));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv4_disable(uint32 gport, hsai_direction_t dir)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv4_lookup_class_id[dir] = HSAI_ACL_INVALID_CLASS_ID;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_ACL_IPV4_GROUP_PRIORITY, HSAI_ACL_DIR_TO_CTC(dir), FALSE, 0));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv6_enable(uint32 gport, hsai_direction_t dir, uint8 class_id)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv6_lookup_class_id[dir] = class_id;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_ACL_IPV6_GROUP_PRIORITY, HSAI_ACL_DIR_TO_CTC(dir), TRUE, class_id));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv6_disable(uint32 gport, hsai_direction_t dir)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv6_lookup_class_id[dir] = HSAI_ACL_INVALID_CLASS_ID;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_ACL_IPV6_GROUP_PRIORITY, HSAI_ACL_DIR_TO_CTC(dir), FALSE, 0));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv4_pbr_enable(uint32 gport, uint8 class_id)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv4_pbr_lookup_class_id = class_id;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_PBR_IPV4_GROUP_PRIORITY, CTC_INGRESS, TRUE, class_id));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv4_pbr_disable(uint32 gport)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv4_pbr_lookup_class_id = HSAI_ACL_INVALID_CLASS_ID;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_PBR_IPV4_GROUP_PRIORITY, CTC_INGRESS, FALSE, 0));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv6_pbr_enable(uint32 gport, uint8 class_id)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv6_pbr_lookup_class_id = class_id;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_PBR_IPV6_GROUP_PRIORITY, CTC_INGRESS, TRUE, class_id));

    return HSAI_E_NONE;
}

int hsai_acl_port_ipv6_pbr_disable(uint32 gport)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);

    if (NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if_info->ipv6_pbr_lookup_class_id = HSAI_ACL_INVALID_CLASS_ID;

    HSAI_ACL_ERROR_RETURN(hsai_acl_port_property_set(gport, HSAI_PBR_IPV6_GROUP_PRIORITY, CTC_INGRESS, FALSE, 0));

    return HSAI_E_NONE;
}

int hsai_acl_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *acl_module_info = NULL;

    p_acl_master = (hsai_acl_master_t *)sal_malloc(sizeof(hsai_acl_master_t));
    acl_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_ACL_PTR_CHECK(p_acl_master);
    HSAI_ACL_PTR_CHECK(acl_module_info);

    sal_memset(p_acl_master, 0, sizeof(hsai_acl_master_t));
    sal_memset(acl_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_ACL_ERROR_RETURN(ctc_avl_create(&HSAI_ACL_GROUP_NODE_TREE, 0, hsai_acl_group_node_avl_cmp));
    HSAI_ACL_ERROR_RETURN(ctc_avl_create(&HSAI_ACL_ENTRY_NODE_TREE, 0, hsai_acl_entry_node_avl_cmp));

    acl_module_info->module = HSAI_MODULE_ACL;
    acl_module_info->data = p_acl_master;
    hsai_master->module_info[HSAI_MODULE_ACL] = acl_module_info;

    HSAI_MODULE_LOG_DEBUG("hsai acl master init success!");

    return HSAI_E_NONE;
}
