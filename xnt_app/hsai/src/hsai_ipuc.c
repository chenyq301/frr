#include "include/hsai_ipuc.h"
#include "include/hsai_if.h"
#include "include/hsai_srv6.h"
#include "include/hsai_vlan.h"

hsai_ipuc_master_t *p_ipuc_master = NULL;

int hsai_ipuc_vrf_avl_cmp(void *data1, void *data2)
{
    hsai_ipuc_vrf_t *vrf_info1 = data1;
    hsai_ipuc_vrf_t *vrf_info2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    return (vrf_info1->vrf - vrf_info2->vrf);
}

int hsai_ipuc_arp_entry_avl_cmp(void *data1, void *data2)
{
    hsai_ipuc_arp_entry_t *arp_entry1 = data1;
    hsai_ipuc_arp_entry_t *arp_entry2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    if (HSAI_IP_VER_4 == arp_entry1->arp_info.ip_ver && HSAI_IP_VER_4 == arp_entry2->arp_info.ip_ver)
    {
        return (arp_entry1->arp_info.ip.ipv4_addr - arp_entry2->arp_info.ip.ipv4_addr);
    }

    if (HSAI_IP_VER_6 == arp_entry1->arp_info.ip_ver && HSAI_IP_VER_6 == arp_entry2->arp_info.ip_ver)
    {
        return sal_memcmp(arp_entry1->arp_info.ip.ipv6_addr, arp_entry2->arp_info.ip.ipv6_addr, sizeof(ipv6_addr_t));
    }

    return (arp_entry1->arp_info.ip_ver - arp_entry2->arp_info.ip_ver);
}

int hsai_ipuc_fib_entry_avl_cmp(void *data1, void *data2)
{
    hsai_ipuc_fib_entry_t *fib_entry1 = data1;
    hsai_ipuc_fib_entry_t *fib_entry2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    if (fib_entry1->fib_info.mask_len != fib_entry2->fib_info.mask_len)
    {
        return (fib_entry1->fib_info.mask_len - fib_entry2->fib_info.mask_len);
    }

    if (HSAI_IP_VER_4 == fib_entry1->fib_info.ip_ver && HSAI_IP_VER_4 == fib_entry2->fib_info.ip_ver)
    {
        return sal_memcmp(&fib_entry1->fib_info.ip_da.ipv4_da, &fib_entry2->fib_info.ip_da.ipv4_da, sizeof(ip_addr_t));
    }

    if (HSAI_IP_VER_6 == fib_entry1->fib_info.ip_ver && HSAI_IP_VER_6 == fib_entry2->fib_info.ip_ver)
    {
        return sal_memcmp(&fib_entry1->fib_info.ip_da.ipv6_da, &fib_entry2->fib_info.ip_da.ipv6_da,
                          sizeof(ipv6_addr_t));
    }

    return (fib_entry1->fib_info.ip_ver - fib_entry2->fib_info.ip_ver);
}

hsai_ipuc_vrf_t *hsai_ipuc_vrf_entry_search(uint16 vrf_id)
{
    hsai_ipuc_vrf_t vrf_info;
    struct ctc_avl_node *node = NULL;

    sal_memset(&vrf_info, 0, sizeof(hsai_ipuc_vrf_t));

    vrf_info.vrf = vrf_id;

    node = ctc_avl_search(HSAI_IPUC_VRF_TREE, &vrf_info);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_ipuc_vrf_t *hsai_ipuc_vrf_entry_create(uint16 vrf_id)
{
    hsai_ipuc_vrf_t *vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);

    if (NULL == vrf_info)
    {
        vrf_info = (hsai_ipuc_vrf_t *)sal_malloc(sizeof(hsai_ipuc_vrf_t));
        if (NULL == vrf_info)
        {
            return NULL;
        }

        sal_memset(vrf_info, 0, sizeof(hsai_ipuc_vrf_t));

        vrf_info->vrf = vrf_id;
        ctc_avl_create(&vrf_info->arp_tree, 0, hsai_ipuc_arp_entry_avl_cmp);
        ctc_avl_create(&vrf_info->fib_tree, 0, hsai_ipuc_fib_entry_avl_cmp);

        ctc_avl_insert(HSAI_IPUC_VRF_TREE, vrf_info);
    }

    return vrf_info;
}

int hsai_ipuc_vrf_entry_destroy(uint16 vrf_id)
{
    hsai_ipuc_vrf_t *vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);

    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_tree_free(&vrf_info->arp_tree, NULL);
    ctc_avl_tree_free(&vrf_info->fib_tree, NULL);

    ctc_avl_remove(HSAI_IPUC_VRF_TREE, vrf_info);

    sal_free(vrf_info);

    return HSAI_E_NONE;
}

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv4_entry_search(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t arp_entry;
    struct ctc_avl_node *node = NULL;

    if (!arp_tree)
    {
        return NULL;
    }

    sal_memset(&arp_entry, 0, sizeof(hsai_ipuc_arp_entry_t));

    arp_entry.arp_info.ip_ver = HSAI_IP_VER_4;
    arp_entry.arp_info.ip.ipv4_addr = ip_addr;

    node = ctc_avl_search(arp_tree, &arp_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv6_entry_search(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t arp_entry;
    struct ctc_avl_node *node = NULL;

    if (!arp_tree)
    {
        return NULL;
    }

    sal_memset(&arp_entry, 0, sizeof(hsai_ipuc_arp_entry_t));

    arp_entry.arp_info.ip_ver = HSAI_IP_VER_6;
    sal_memcpy(arp_entry.arp_info.ip.ipv6_addr, ip_addr, sizeof(ipv6_addr_t));

    node = ctc_avl_search(arp_tree, &arp_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv4_entry_create(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    if (!arp_tree)
    {
        return NULL;
    }

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        arp_entry = (hsai_ipuc_arp_entry_t *)sal_malloc(sizeof(hsai_ipuc_arp_entry_t));
        if (NULL == arp_entry)
        {
            return NULL;
        }

        sal_memset(arp_entry, 0, sizeof(hsai_ipuc_arp_entry_t));
        arp_entry->arp_info.ip_ver = HSAI_IP_VER_4;
        arp_entry->arp_info.ip.ipv4_addr = ip_addr;

        ctc_avl_insert(arp_tree, arp_entry);
    }

    return arp_entry;
}

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv6_entry_create(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    if (!arp_tree)
    {
        return NULL;
    }

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        arp_entry = (hsai_ipuc_arp_entry_t *)sal_malloc(sizeof(hsai_ipuc_arp_entry_t));
        if (NULL == arp_entry)
        {
            return NULL;
        }

        sal_memset(arp_entry, 0, sizeof(hsai_ipuc_arp_entry_t));
        arp_entry->arp_info.ip_ver = HSAI_IP_VER_6;
        sal_memcpy(arp_entry->arp_info.ip.ipv6_addr, ip_addr, sizeof(ipv6_addr_t));

        ctc_avl_insert(arp_tree, arp_entry);
    }

    return arp_entry;
}

int hsai_ipuc_arp_ipv4_entry_destroy(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(arp_tree, arp_entry);

    sal_free(arp_entry);

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_entry_destroy(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(arp_tree, arp_entry);

    sal_free(arp_entry);

    return HSAI_E_NONE;
}

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv4_entry_search(struct ctc_avl_tree *fib_tree, ip_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t fib_entry;
    struct ctc_avl_node *node = NULL;

    if (!fib_tree)
    {
        return NULL;
    }

    sal_memset(&fib_entry, 0, sizeof(hsai_ipuc_fib_entry_t));

    fib_entry.fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry.fib_info.ip_da.ipv4_da = ip_da;
    fib_entry.fib_info.mask_len = mask_len;

    node = ctc_avl_search(fib_tree, &fib_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv6_entry_search(struct ctc_avl_tree *fib_tree, ipv6_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t fib_entry;
    struct ctc_avl_node *node = NULL;

    if (!fib_tree)
    {
        return NULL;
    }

    sal_memset(&fib_entry, 0, sizeof(hsai_ipuc_fib_entry_t));

    fib_entry.fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry.fib_info.mask_len = mask_len;
    sal_memcpy(fib_entry.fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));

    node = ctc_avl_search(fib_tree, &fib_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv4_entry_create(struct ctc_avl_tree *fib_tree, ip_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    if (!fib_tree)
    {
        return NULL;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        fib_entry = (hsai_ipuc_fib_entry_t *)sal_malloc(sizeof(hsai_ipuc_fib_entry_t));
        if (NULL == fib_entry)
        {
            return NULL;
        }

        sal_memset(fib_entry, 0, sizeof(hsai_ipuc_fib_entry_t));

        fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
        fib_entry->fib_info.mask_len = mask_len;
        fib_entry->fib_info.ip_da.ipv4_da = ip_da;

        ctc_avl_insert(fib_tree, fib_entry);
    }

    return fib_entry;
}

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv6_entry_create(struct ctc_avl_tree *fib_tree, ipv6_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    if (!fib_tree)
    {
        return NULL;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        fib_entry = (hsai_ipuc_fib_entry_t *)sal_malloc(sizeof(hsai_ipuc_fib_entry_t));
        if (NULL == fib_entry)
        {
            return NULL;
        }

        sal_memset(fib_entry, 0, sizeof(hsai_ipuc_fib_entry_t));

        fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
        fib_entry->fib_info.mask_len = mask_len;
        sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));

        ctc_avl_insert(fib_tree, fib_entry);
    }

    return fib_entry;
}

int hsai_ipuc_fib_ipv4_entry_destroy(struct ctc_avl_tree *fib_tree, ip_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPUC_PTR_CHECK(fib_tree);

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(fib_tree, fib_entry);

    sal_free(fib_entry);

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_entry_destroy(struct ctc_avl_tree *fib_tree, ipv6_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPUC_PTR_CHECK(fib_tree);

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(fib_tree, fib_entry);

    sal_free(fib_entry);

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv4_nexthop_search(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr, uint32 *nexthop)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);
    HSAI_IPUC_PTR_CHECK(nexthop);

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    *nexthop = arp_entry->nexthop_id;

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv4_arp_id_search(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr, uint16 *arp_id)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);
    HSAI_IPUC_PTR_CHECK(arp_id);

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    *arp_id = arp_entry->arp_id;

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_nexthop_search(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr, uint32 *nexthop)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);
    HSAI_IPUC_PTR_CHECK(nexthop);

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    *nexthop = arp_entry->nexthop_id;

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_arp_id_search(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr, uint16 *arp_id)
{
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_PTR_CHECK(arp_tree);
    HSAI_IPUC_PTR_CHECK(arp_id);

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    *arp_id = arp_entry->arp_id;

    return HSAI_E_NONE;
}

int hsai_ipuc_ipv4_lpm_nexthop_get(uint16 vrf_id, ip_addr_t ip_da, uint32 *nexthop_id)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 mask_len = 0;
    bool not_found = TRUE;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d", vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1],
                               ((uint8 *)&ip_da)[2], ((uint8 *)&ip_da)[3]);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    CTC_AVL_TREE_LOOP(vrf_info->arp_tree, arp_entry, node)
    {
        if (HSAI_IP_VER_6 == arp_entry->arp_info.ip_ver)
        {
            continue;
        }

        if (HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_VLAN_L3_INVALID) ||
            HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_PORT_L3_INVALID))
        {
            continue;
        }

        if (ip_da == arp_entry->arp_info.ip.ipv4_addr)
        {
            *nexthop_id = arp_entry->nexthop_id;
            return HSAI_E_NONE;
        }
    }

    CTC_AVL_TREE_LOOP(vrf_info->fib_tree, fib_entry, node)
    {
        if (HSAI_IP_VER_6 == fib_entry->fib_info.ip_ver)
        {
            continue;
        }

        if (fib_entry->fib_info.mask_len < mask_len)
        {
            continue;
        }

        if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_NEXTHOP_INVALID) 

||
            HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU)
)
        {
            continue;
        }

        ip_addr_t ip_da_s = fib_entry->fib_info.ip_da.ipv4_da;
        ip_addr_t ip_da_d = ip_da;

        HSAI_IPV4_MASK(ip_da_s, fib_entry->fib_info.mask_len);
        HSAI_IPV4_MASK(ip_da_d, fib_entry->fib_info.mask_len);

        if (ip_da_s == ip_da_d)
        {
            mask_len = fib_entry->fib_info.mask_len;
            *nexthop_id = fib_entry->nexthop_id;
            not_found = FALSE;
        }
    }

    if (not_found)
    {
        return HSAI_E_NOT_EXIST;
    }

    return HSAI_E_NONE;
}

int hsai_ipuc_ipv6_lpm_nexthop_get(uint16 vrf_id, ipv6_addr_t ip_da, uint32 *nexthop_id)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 mask_len = 0;
    bool not_found = TRUE;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d", vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1],
                               ((uint8 *)&ip_da)[2], ((uint8 *)&ip_da)[3]);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    CTC_AVL_TREE_LOOP(vrf_info->arp_tree, arp_entry, node)
    {
        if (HSAI_IP_VER_4 == arp_entry->arp_info.ip_ver)
        {
            continue;
        }

        if (HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_VLAN_L3_INVALID) ||
            HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_PORT_L3_INVALID))
        {
            continue;
        }

        if (0 == sal_memcmp(ip_da, arp_entry->arp_info.ip.ipv6_addr, sizeof(ipv6_addr_t)))
        {
            *nexthop_id = arp_entry->nexthop_id;
            return HSAI_E_NONE;
        }
    }

    CTC_AVL_TREE_LOOP(vrf_info->fib_tree, fib_entry, node)
    {
        if (HSAI_IP_VER_4 == fib_entry->fib_info.ip_ver)
        {
            continue;
        }

        if (fib_entry->fib_info.mask_len < mask_len)
        {
            continue;
        }

        if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_NEXTHOP_INVALID) 

||
            HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU))
        {
            continue;
        }

        ipv6_addr_t ip_da_s;
        ipv6_addr_t ip_da_d;

        sal_memcpy(ip_da_s, ip_da, sizeof(ipv6_addr_t));
        sal_memcpy(ip_da_d, fib_entry->fib_info.ip_da.ipv6_da, sizeof(ipv6_addr_t));

        HSAI_IPV6_MASK(ip_da_s, fib_entry->fib_info.mask_len);
        HSAI_IPV6_MASK(ip_da_d, fib_entry->fib_info.mask_len);

        if (0 == sal_memcmp(ip_da_s, ip_da_d, sizeof(ipv6_addr_t)))
        {
            mask_len = fib_entry->fib_info.mask_len;
            *nexthop_id = fib_entry->nexthop_id;
            not_found = FALSE;
        }
    }

    if (not_found)
    {
        return HSAI_E_NOT_EXIST;
    }

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_add(hsai_ipuc_arp_entry_t *arp_entry)
{
    ctc_nh_nexthop_mac_param_t param;
    ctc_ip_nh_param_t nh_param;
    ctc_nh_oif_info_t oif;

    HSAI_IPUC_PTR_CHECK(arp_entry);

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "nexthop id: %d, arp id:%d, ip ver: %d, ipv4: %d.%d.%d.%d, ipv6: %08X:%08X:%08X:%08X, mac: "
        "%02X%02X.%02X%02X.%02X%02X, vlan: %d, gport: %d",
        arp_entry->nexthop_id, arp_entry->arp_id, arp_entry->arp_info.ip_ver,
        ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[0], ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[1],
        ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[2], ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[3],
        arp_entry->arp_info.ip.ipv6_addr[0], arp_entry->arp_info.ip.ipv6_addr[1], arp_entry->arp_info.ip.ipv6_addr[2],
        arp_entry->arp_info.ip.ipv6_addr[3], arp_entry->arp_info.mac[0], arp_entry->arp_info.mac[1],
        arp_entry->arp_info.mac[2], arp_entry->arp_info.mac[3], arp_entry->arp_info.mac[4], arp_entry->arp_info.mac[5],
        arp_entry->arp_info.vlan, arp_entry->arp_info.gport);

    sal_memset(&param, 0, sizeof(ctc_nh_nexthop_mac_param_t));
    sal_memset(&nh_param, 0, sizeof(ctc_ip_nh_param_t));
    sal_memset(&oif, 0, sizeof(ctc_nh_oif_info_t));

    if(TRUE == arp_entry->arp_info.subif)
    {
        oif.gport = arp_entry->arp_info.gport;
        oif.vid = arp_entry->arp_info.vlan;
        sal_memcpy(&(nh_param.oif), &oif, sizeof(ctc_nh_oif_info_t));
        sal_memcpy(nh_param.mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));

        HSAI_IPUC_ERROR_RETURN(ctc_nh_add_ipuc(arp_entry->nexthop_id, &nh_param));
        return HSAI_E_NONE;
    }

    if (arp_entry->arp_info.vlan)
    {
        param.flag |= CTC_NH_NEXTHOP_MAC_VLAN_VALID;
        param.vlan_id = arp_entry->arp_info.vlan;
    }
    param.gport = arp_entry->arp_info.gport;
    sal_memcpy(param.mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));

    HSAI_IPUC_ERROR_RETURN(ctc_nh_add_nexthop_mac(arp_entry->arp_id, &param));

    nh_param.arp_id = arp_entry->arp_id;

    HSAI_IPUC_ERROR_RETURN(ctc_nh_add_ipuc(arp_entry->nexthop_id, &nh_param));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_update(hsai_ipuc_arp_entry_t *arp_entry)
{
    ctc_nh_nexthop_mac_param_t param;

    HSAI_IPUC_PTR_CHECK(arp_entry);

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "nexthop id: %d, arp id:%d, ip ver: %d, ipv4: %d.%d.%d.%d, ipv6: %08X:%08X:%08X:%08X, mac: "
        "%02X%02X.%02X%02X.%02X%02X, vlan: %d, gport: %d",
        arp_entry->nexthop_id, arp_entry->arp_id, arp_entry->arp_info.ip_ver,
        ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[0], ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[1],
        ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[2], ((uint8 *)&arp_entry->arp_info.ip.ipv4_addr)[3],
        arp_entry->arp_info.ip.ipv6_addr[0], arp_entry->arp_info.ip.ipv6_addr[1], arp_entry->arp_info.ip.ipv6_addr[2],
        arp_entry->arp_info.ip.ipv6_addr[3], arp_entry->arp_info.mac[0], arp_entry->arp_info.mac[1],
        arp_entry->arp_info.mac[2], arp_entry->arp_info.mac[3], arp_entry->arp_info.mac[4], arp_entry->arp_info.mac[5],
        arp_entry->arp_info.vlan, arp_entry->arp_info.gport);

    sal_memset(&param, 0, sizeof(ctc_nh_nexthop_mac_param_t));

    if (arp_entry->arp_info.vlan)
    {
        param.flag |= CTC_NH_NEXTHOP_MAC_VLAN_VALID;
        param.vlan_id = arp_entry->arp_info.vlan;
    }
    param.gport = arp_entry->arp_info.gport;
    sal_memcpy(param.mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));

    HSAI_IPUC_ERROR_RETURN(ctc_nh_update_nexthop_mac(arp_entry->arp_id, &param));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_del(uint32 nexthop_id, uint16 arp_id)
{

    HSAI_IPUC_MODULE_LOG_DEBUG("nexthop id: %d, arp id: %d", nexthop_id, arp_id);

    HSAI_IPUC_ERROR_DO_NOTHING(ctc_nh_remove_ipuc(nexthop_id));
    HSAI_IPUC_ERROR_RETURN(ctc_nh_remove_nexthop_mac(arp_id));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_add(hsai_ipuc_fib_entry_t *fib_entry)
{
    ctc_ipuc_param_t ipuc_param;

    HSAI_PTR_CHECK(fib_entry);

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, nexthop id: %d, ip ver: %d, ipv4 da: %d.%d.%d.%d, ipv6 da: %08X:%08X:%08X:%08X, mask len: %d, "
        "type: %d, "
        "ipv4 nh addr: %d.%d.%d.%d, ipv6 nh addr: %08X:%08X:%08X:%08X, falgs: %d",
        fib_entry->fib_info.vrf, fib_entry->nexthop_id, fib_entry->fib_info.ip_ver,
        ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[0], ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[1],
        ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[2], ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[3],
        fib_entry->fib_info.ip_da.ipv6_da[0], fib_entry->fib_info.ip_da.ipv6_da[1],
        fib_entry->fib_info.ip_da.ipv6_da[2], fib_entry->fib_info.ip_da.ipv6_da[3], fib_entry->fib_info.mask_len,
        fib_entry->fib_info.type, ((uint8 *)&fib_entry->fib_info.nh.ipv4_nh_addr)[0],
        ((uint8 *)&fib_entry->fib_info.nh.ipv4_nh_addr)[1], ((uint8 *)&fib_entry->fib_info.nh.ipv4_nh_addr)[2],
        ((uint8 *)&fib_entry->fib_info.nh.ipv4_nh_addr)[3], fib_entry->fib_info.nh.ipv6_nh_addr[0],
        fib_entry->fib_info.nh.ipv6_nh_addr[1], fib_entry->fib_info.nh.ipv6_nh_addr[2],
        fib_entry->fib_info.nh.ipv6_nh_addr[3], fib_entry->flags);

    sal_memset(&ipuc_param, 0, sizeof(ctc_ipuc_param_t));

    ipuc_param.vrf_id = fib_entry->fib_info.vrf;
    ipuc_param.nh_id = fib_entry->nexthop_id;
    ipuc_param.masklen = fib_entry->fib_info.mask_len;

    if (HSAI_IP_VER_4 == fib_entry->fib_info.ip_ver)
    {
        ipuc_param.ip_ver = CTC_IP_VER_4;
        ipuc_param.ip.ipv4 = fib_entry->fib_info.ip_da.ipv4_da;
    }
    else if (HSAI_IP_VER_6 == fib_entry->fib_info.ip_ver)
    {
        ipuc_param.ip_ver = CTC_IP_VER_6;
        sal_memcpy(ipuc_param.ip.ipv6, fib_entry->fib_info.ip_da.ipv6_da, sizeof(ipv6_addr_t));
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU))
    {
        ipuc_param.route_flag |= CTC_IPUC_FLAG_CPU;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU))
    {
        ipuc_param.nh_id = 2;
        if ((32 == ipuc_param.masklen && CTC_IP_VER_4 == ipuc_param.ip_ver) ||
            (128 == ipuc_param.masklen && CTC_IP_VER_6 == ipuc_param.ip_ver))
        {
            ipuc_param.route_flag |= CTC_IPUC_FLAG_NEIGHBOR;
            ipuc_param.route_flag |= CTC_IPUC_FLAG_SELF_ADDRESS;
        }
    }

    HSAI_IPUC_ERROR_RETURN(ctc_ipuc_add(&ipuc_param));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_del(hsai_ipuc_fib_entry_t *fib_entry)
{
    ctc_ipuc_param_t ipuc_param;

    HSAI_PTR_CHECK(fib_entry);

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, nexthop id: %d, ip ver: %d, ipv4 da: %d.%d.%d.%d, ipv6 da: %08X:%08X:%08X:%08X, mask len: %d",
        fib_entry->fib_info.vrf, fib_entry->nexthop_id, fib_entry->fib_info.ip_ver,
        ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[0], ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[1],
        ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[2], ((uint8 *)&fib_entry->fib_info.ip_da.ipv4_da)[3],
        fib_entry->fib_info.ip_da.ipv6_da[0], fib_entry->fib_info.ip_da.ipv6_da[1],
        fib_entry->fib_info.ip_da.ipv6_da[2], fib_entry->fib_info.ip_da.ipv6_da[3], fib_entry->fib_info.mask_len);

    sal_memset(&ipuc_param, 0, sizeof(ctc_ipuc_param_t));

    ipuc_param.vrf_id = fib_entry->fib_info.vrf;
    ipuc_param.nh_id = fib_entry->nexthop_id;
    ipuc_param.masklen = fib_entry->fib_info.mask_len;

    if (HSAI_IP_VER_4 == fib_entry->fib_info.ip_ver)
    {
        ipuc_param.ip_ver = CTC_IP_VER_4;
        ipuc_param.ip.ipv4 = fib_entry->fib_info.ip_da.ipv4_da;
    }
    else if (HSAI_IP_VER_6 == fib_entry->fib_info.ip_ver)
    {
        ipuc_param.ip_ver = CTC_IP_VER_6;
        sal_memcpy(ipuc_param.ip.ipv6, fib_entry->fib_info.ip_da.ipv6_da, sizeof(ipv6_addr_t));
    }

    HSAI_IPUC_ERROR_RETURN(ctc_ipuc_remove(&ipuc_param));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv4_add(uint16 vrf_id, ip_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport, uint8_t subif)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip_addr: %d.%d.%d.%d, mac: %02X%02X.%02X%02X.%02X%02X, vlan id: %d, gport: %d", vrf_id,
        ((uint8 *)&ip_addr)[0], ((uint8 *)&ip_addr)[1], ((uint8 *)&ip_addr)[2], ((uint8 *)&ip_addr)[3], mac[0], mac[1],
        mac[2], mac[3], mac[4], mac[5], vlan_id, gport);

    if (!((vlan_id && hsai_if_check_vlan_l3_enable(vlan_id)) || (!vlan_id && hsai_if_check_port_l3_enable(gport)) || subif))
    {
        return HSAI_E_INVALID_PORT;
    }

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    arp_entry = hsai_ipuc_arp_ipv4_entry_create(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    arp_entry->arp_info.ip_ver = HSAI_IP_VER_4;
    arp_entry->arp_info.vrf = vrf_id;
    arp_entry->arp_info.ip.ipv4_addr = ip_addr;
    arp_entry->arp_info.vlan = vlan_id;
    arp_entry->arp_info.gport = gport;
    arp_entry->arp_info.subif = subif;
    sal_memcpy(arp_entry->arp_info.mac, mac, sizeof(mac_addr_t));
    HSAI_SET_FLAG(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ARP_ID_OPF, 1, (uint32 *)&arp_entry->arp_id));
    HSAI_IPUC_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &arp_entry->nexthop_id));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_add(arp_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv4_update(uint16 vrf_id, ip_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip_addr: %d.%d.%d.%d, mac: %02X%02X.%02X%02X.%02X%02X, vlan id: %d, gport: %d", vrf_id,
        ((uint8 *)&ip_addr)[0], ((uint8 *)&ip_addr)[1], ((uint8 *)&ip_addr)[2], ((uint8 *)&ip_addr)[3], mac[0], mac[1],
        mac[2], mac[3], mac[4], mac[5], vlan_id, gport);

    if (!((vlan_id && hsai_if_check_vlan_l3_enable(vlan_id)) || (!vlan_id && hsai_if_check_port_l3_enable(gport))))
    {
        return HSAI_E_INVALID_PORT;
    }

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry->arp_info.vlan = vlan_id;
    arp_entry->arp_info.gport = gport;
    sal_memcpy(arp_entry->arp_info.mac, mac, sizeof(mac_addr_t));
    HSAI_SET_FLAG(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_update(arp_entry));

    return HSAI_E_NONE;
}


int hsai_ipuc_arp_ipv4_del(uint16 vrf_id, ip_addr_t ip_addr)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip addr: %d.%d.%d.%d", vrf_id, ((uint8 *)&ip_addr)[0],
                               ((uint8 *)&ip_addr)[1], ((uint8 *)&ip_addr)[2], ((uint8 *)&ip_addr)[3]);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv4_entry_search(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_arp_del(arp_entry->nexthop_id, arp_entry->arp_id));

    HSAI_IPUC_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ARP_ID_OPF, 1, arp_entry->arp_id));
    HSAI_IPUC_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, arp_entry->nexthop_id));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv4_entry_destroy(vrf_info->arp_tree, ip_addr));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_add(uint16 vrf_id, ipv6_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport, uint8_t subif)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip addr: %08X:%08X:%08X:%08X, mac: %02X%02X.%02X%02X.%02X%02X, vlan id: %d, gport: %d", vrf_id,
        ip_addr[0], ip_addr[1], ip_addr[2], ip_addr[3], mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], vlan_id, gport);

    if (!((vlan_id && hsai_if_check_vlan_l3_enable(vlan_id)) || (!vlan_id && hsai_if_check_port_l3_enable(gport)) || subif))
    {
        return HSAI_E_INVALID_PORT;
    }

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    arp_entry = hsai_ipuc_arp_ipv6_entry_create(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    arp_entry->arp_info.ip_ver = HSAI_IP_VER_6;
    arp_entry->arp_info.vrf = vrf_id;
    arp_entry->arp_info.vlan = vlan_id;
    arp_entry->arp_info.gport = gport;
    arp_entry->arp_info.subif = subif;
    sal_memcpy(arp_entry->arp_info.ip.ipv6_addr, ip_addr, sizeof(ipv6_addr_t));
    sal_memcpy(arp_entry->arp_info.mac, mac, sizeof(mac_addr_t));
    HSAI_SET_FLAG(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ARP_ID_OPF, 1, (uint32 *)&arp_entry->arp_id));
    HSAI_IPUC_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &arp_entry->nexthop_id));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_add(arp_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_update(uint16 vrf_id, ipv6_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip addr: %08X:%08X:%08X:%08X, mac: %02X%02X.%02X%02X.%02X%02X, vlan id: %d, gport: %d", vrf_id,
        ip_addr[0], ip_addr[1], ip_addr[2], ip_addr[3], mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], vlan_id, gport);

    if (!((vlan_id && hsai_if_check_vlan_l3_enable(vlan_id)) || (!vlan_id && hsai_if_check_port_l3_enable(gport))))
    {
        return HSAI_E_INVALID_PORT;
    }

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry->arp_info.vlan = vlan_id;
    arp_entry->arp_info.gport = gport;
    sal_memcpy(arp_entry->arp_info.mac, mac, sizeof(mac_addr_t));
    HSAI_SET_FLAG(arp_entry->flags, HSAI_IPUC_ARP_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_update(arp_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_arp_ipv6_del(uint16 vrf_id, ipv6_addr_t ip_addr)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip addr: %08X:%08X:%08X:%08X", vrf_id, ip_addr[0], ip_addr[1], ip_addr[2],
                               ip_addr[3]);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    arp_entry = hsai_ipuc_arp_ipv6_entry_search(vrf_info->arp_tree, ip_addr);
    if (NULL == arp_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_arp_del(arp_entry->nexthop_id, arp_entry->arp_id));

    HSAI_IPUC_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_ARP_ID_OPF, 1, arp_entry->arp_id));
    HSAI_IPUC_ERROR_DO_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, arp_entry->nexthop_id));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv6_entry_destroy(vrf_info->arp_tree, ip_addr));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv4_default_add(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ip_addr_t nh_ip_addr, uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d, mask len: %d, nh ip addr: %d.%d.%d.%d, flags: %d",
                               vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1], ((uint8 *)&ip_da)[2],
                               ((uint8 *)&ip_da)[3], mask_len, ((uint8 *)&nh_ip_addr)[0], ((uint8 *)&nh_ip_addr)[1],
                               ((uint8 *)&nh_ip_addr)[2], ((uint8 *)&nh_ip_addr)[3], flags);

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (!HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv4_nexthop_search(vrf_info->arp_tree, nh_ip_addr, &nexthop_id));
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_DEFAULT;
    fib_entry->fib_info.flag = flags;
    fib_entry->fib_info.ip_da.ipv4_da = ip_da;
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->fib_info.nh.ipv4_nh_addr = nh_ip_addr;
    fib_entry->nexthop_id = nexthop_id;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv4_default_set(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ip_addr_t nh_ip_addr, uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d, mask len: %d, nh ip addr: %d.%d.%d.%d, flags: %d",
                               vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1], ((uint8 *)&ip_da)[2],
                               ((uint8 *)&ip_da)[3], mask_len, ((uint8 *)&nh_ip_addr)[0], ((uint8 *)&nh_ip_addr)[1],
                               ((uint8 *)&nh_ip_addr)[2], ((uint8 *)&nh_ip_addr)[3], flags);

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (!HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv4_nexthop_search(vrf_info->arp_tree, nh_ip_addr, &nexthop_id));
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_DEFAULT;
    fib_entry->fib_info.flag = flags;
    fib_entry->fib_info.ip_da.ipv4_da = ip_da;
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->fib_info.nh.ipv4_nh_addr = nh_ip_addr;
    fib_entry->nexthop_id = nexthop_id;

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv4_sr_policy_add(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid, uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id = 0;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d, mask len: %d, nh bsid: %08X:%08X:%08X:%08X, falgs: %d",
                               vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1], ((uint8 *)&ip_da)[2],
                               ((uint8 *)&ip_da)[3], mask_len, nh_bsid[0], nh_bsid[1], nh_bsid[2], nh_bsid[3], flags);

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV4, &nexthop_id));

    fib_entry = hsai_ipuc_fib_ipv4_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV4);
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV4);
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry->fib_info.flag = flags;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_SRV6_SR_POLICY;
    fib_entry->fib_info.ip_da.ipv4_da = ip_da;
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;
    sal_memcpy(fib_entry->fib_info.nh.bsid, nh_bsid, sizeof(ipv6_addr_t));
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv4_sr_policy_set(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid, uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id = 0;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d, mask len: %d, nh bsid: %08X:%08X:%08X:%08X, falgs: %d",
                               vrf_id, ((uint8 *)&ip_da)[0], ((uint8 *)&ip_da)[1], ((uint8 *)&ip_da)[2],
                               ((uint8 *)&ip_da)[3], mask_len, nh_bsid[0], nh_bsid[1], nh_bsid[2], nh_bsid[3], flags);

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type && fib_entry->nexthop_id)
    {
        HSAI_IPUC_ERROR_DO_NOTHING(hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, fib_entry->fib_info.nh.bsid, HSAI_SRV6_PROTO_IPV4));
        HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV4, &nexthop_id));
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry->fib_info.flag = flags;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_SRV6_SR_POLICY;
    fib_entry->fib_info.ip_da.ipv4_da = ip_da;
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;
    sal_memcpy(fib_entry->fib_info.nh.bsid, nh_bsid, sizeof(ipv6_addr_t));

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv4_del(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %d.%d.%d.%d, mask len: %d", vrf_id, ((uint8 *)&ip_da)[0],
                               ((uint8 *)&ip_da)[1], ((uint8 *)&ip_da)[2], ((uint8 *)&ip_da)[3], mask_len);

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type && fib_entry->nexthop_id)
    {
        HSAI_IPUC_ERROR_DO_NOTHING(hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, fib_entry->fib_info.nh.bsid, HSAI_SRV6_PROTO_IPV4));
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_fib_del(fib_entry));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_ipv4_entry_destroy(vrf_info->fib_tree, ip_da, mask_len));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_default_add(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_ip_addr,
                                   uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d, nh ip addr: %08X:%08X:%08X:%08X, flags: %d", vrf_id,
        ip_da[0], ip_da[1], ip_da[2], ip_da[3], mask_len, nh_ip_addr[0], nh_ip_addr[1], nh_ip_addr[2], nh_ip_addr[3],
        flags);

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (!HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv6_nexthop_search(vrf_info->arp_tree, nh_ip_addr, &nexthop_id));
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_DEFAULT;
    fib_entry->fib_info.flag = flags;
    sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(fib_entry->fib_info.nh.ipv6_nh_addr, nh_ip_addr, sizeof(ipv6_addr_t));
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_default_set(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_ip_addr,
                                   uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d, nh ip addr: %08X:%08X:%08X:%08X, flags: %d", vrf_id,
        ip_da[0], ip_da[1], ip_da[2], ip_da[3], mask_len, nh_ip_addr[0], nh_ip_addr[1], nh_ip_addr[2], nh_ip_addr[3],
        flags);

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (!HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_IPUC_ERROR_RETURN(hsai_ipuc_arp_ipv6_nexthop_search(vrf_info->arp_tree, nh_ip_addr, &nexthop_id));
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_DEFAULT;
    fib_entry->fib_info.flag = flags;
    sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(fib_entry->fib_info.nh.ipv6_nh_addr, nh_ip_addr, sizeof(ipv6_addr_t));
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_sr_policy_add(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid,
                                     uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id = 0;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d, nh bsid: %08X:%08X:%08X:%08X, flags: %d", vrf_id,
        ip_da[0], ip_da[1], ip_da[2], ip_da[3], mask_len, nh_bsid[0], nh_bsid[1], nh_bsid[2], nh_bsid[3], flags);

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV6, &nexthop_id));

    fib_entry = hsai_ipuc_fib_ipv6_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV6);
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV6);
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_SRV6_SR_POLICY;
    fib_entry->fib_info.flag = flags;
    sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(fib_entry->fib_info.nh.bsid, nh_bsid, sizeof(ipv6_addr_t));
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_sr_policy_set(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid,
                                     uint32 flags)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32 nexthop_id = 0;

    HSAI_IPUC_MODULE_LOG_DEBUG(
        "vrf id: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d, nh bsid: %08X:%08X:%08X:%08X, flags: %d", vrf_id,
        ip_da[0], ip_da[1], ip_da[2], ip_da[3], mask_len, nh_bsid[0], nh_bsid[1], nh_bsid[2], nh_bsid[3], flags);

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type && fib_entry->nexthop_id)
    {
        HSAI_IPUC_ERROR_DO_NOTHING(hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, fib_entry->fib_info.nh.bsid, HSAI_SRV6_PROTO_IPV6));
        HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(vrf_id, nh_bsid, HSAI_SRV6_PROTO_IPV6, &nexthop_id));
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_SRV6_SR_POLICY;
    fib_entry->fib_info.flag = flags;
    sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));
    sal_memcpy(fib_entry->fib_info.nh.bsid, nh_bsid, sizeof(ipv6_addr_t));
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = nexthop_id;

    if (HSAI_FLAG_ISSET(flags, HSAI_FIB_INFO_FLAG_COPY_TO_CPU))
    {
        HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_COPY_TO_CPU);
    }

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_ipv6_del(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPUC_MODULE_LOG_DEBUG("vrf id: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d", vrf_id, ip_da[0], ip_da[1],
                               ip_da[2], ip_da[3], mask_len);

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_FIB_TYPE_SRV6_SR_POLICY == fib_entry->fib_info.type && fib_entry->nexthop_id)
    {
        HSAI_IPUC_ERROR_DO_NOTHING(hsai_srv6_sr_policy_proto_nexthop_release(vrf_id, fib_entry->fib_info.nh.bsid, HSAI_SRV6_PROTO_IPV6));
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_fib_del(fib_entry));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_ipv6_entry_destroy(vrf_info->fib_tree, ip_da, mask_len));

    return HSAI_E_NONE;
}

int hsai_ip4in6_ip_tunnel_add(ipv6_addr_t bsid, uint32_t *nexthop_id)
{
    HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(10, bsid, HSAI_SRV6_PROTO_IPV4, nexthop_id));

    return HSAI_E_NONE;
}

int hsai_ip4in6_ip_tunnel_del(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_proto_nexthop_release(10, bsid, HSAI_SRV6_PROTO_IPV4);
    return HSAI_E_NONE;
}

int hsai_ip6in6_ip_tunnel_add(ipv6_addr_t bsid, uint32_t *nexthop_id)
{
    HSAI_IPUC_ERROR_RETURN(hsai_srv6_sr_policy_proto_nexthop_alloc(10, bsid, HSAI_SRV6_PROTO_IPV6, nexthop_id));

    return HSAI_E_NONE;
}

int hsai_ip6in6_ip_tunnel_del(ipv6_addr_t bsid)
{
    hsai_srv6_sr_policy_proto_nexthop_release(10, bsid, HSAI_SRV6_PROTO_IPV6);
    return HSAI_E_NONE;
}

int hsai_ecmp_add(uint32 ecmp_nhid)
{
    ctc_nh_ecmp_nh_param_t nh_param;
    ctc_parser_ecmp_hash_ctl_t ecmp_hash_ctl;

    sal_memset(&nh_param, 0, sizeof(ctc_nh_ecmp_nh_param_t));
    sal_memset(&ecmp_hash_ctl, 0, sizeof(ctc_parser_ecmp_hash_ctl_t));

    HSAI_IPUC_ERROR_RETURN(ctc_nh_add_ecmp(ecmp_nhid, &nh_param));

    ecmp_hash_ctl.hash_type_bitmap |= CTC_PARSER_ECMP_HASH_TYPE_FLAGS_IP;
    ecmp_hash_ctl.ip_flag |= CTC_PARSER_IP_ECMP_HASH_FLAGS_PROTOCOL;
    ecmp_hash_ctl.ip_flag |= CTC_PARSER_IP_ECMP_HASH_FLAGS_IPV6_FLOW_LABEL;
    ecmp_hash_ctl.ip_flag |= CTC_PARSER_IP_ECMP_HASH_FLAGS_IPSA;
    ecmp_hash_ctl.ip_flag |= CTC_PARSER_IP_ECMP_HASH_FLAGS_IPDA;
    ecmp_hash_ctl.hash_type_bitmap |= CTC_PARSER_ECMP_HASH_TYPE_FLAGS_L4;
    ecmp_hash_ctl.l4_flag |= CTC_PARSER_L4_ECMP_HASH_FLAGS_SRC_PORT;
    ecmp_hash_ctl.l4_flag |= CTC_PARSER_L4_ECMP_HASH_FLAGS_DST_PORT;

    HSAI_IPUC_ERROR_RETURN(ctc_parser_set_ecmp_hash_field(&ecmp_hash_ctl));

    return HSAI_E_NONE;
}

int hsai_ecmp_update(uint32 ecmp_nhid, uint32_t nexthop_id)
{
    ctc_nh_ecmp_nh_param_t nh_param;

    sal_memset(&nh_param, 0, sizeof(ctc_nh_ecmp_nh_param_t));

    nh_param.upd_type = CTC_NH_ECMP_ADD_MEMBER;
    nh_param.nhid[0] = nexthop_id;
    nh_param.nh_num = 1;

    HSAI_IPUC_ERROR_RETURN(ctc_nh_update_ecmp(ecmp_nhid, &nh_param));

    return HSAI_E_NONE;
}

int hsai_ecmp_del(uint32 ecmp_nhid)
{
    HSAI_IPUC_ERROR_RETURN(ctc_nh_remove_ecmp(ecmp_nhid));

    return HSAI_E_NONE;
}

int hsai_ipv4_fib_ecmp_add(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32_t flags = 0;

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_4;
    fib_entry->fib_info.flag = flags;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_ECMP;
    fib_entry->fib_info.ip_da.ipv4_da = ip_da;
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = ecmp_nhid;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_fib_add(fib_entry));

    return HSAI_E_NONE;
}

int hsai_ipv4_fib_ecmp_del(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPV4_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_fib_del(fib_entry));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_ipv4_entry_destroy(vrf_info->fib_tree, ip_da, mask_len));

    return HSAI_E_NONE;
}

int hsai_ipv6_fib_ecmp_add(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;
    uint32_t flags = 0;

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_create(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NO_MEMORY;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_create(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NO_MEMORY;
    }

    if (HSAI_FLAG_ISSET(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE))
    {
        return HSAI_E_EXIST;
    }

    fib_entry->fib_info.ip_ver = HSAI_IP_VER_6;
    fib_entry->fib_info.type = HSAI_FIB_TYPE_ECMP;
    fib_entry->fib_info.flag = flags;
    sal_memcpy(fib_entry->fib_info.ip_da.ipv6_da, ip_da, sizeof(ipv6_addr_t));
    fib_entry->fib_info.vrf = vrf_id;
    fib_entry->fib_info.mask_len = mask_len;
    fib_entry->nexthop_id = ecmp_nhid;
    HSAI_SET_FLAG(fib_entry->flags, HSAI_IPUC_FIB_FLAG_ALREADY_CREATE);

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_add(fib_entry));
    return HSAI_E_NONE;
}

int hsai_ipv6_fib_ecmp_del(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_IPV6_MASK(ip_da, mask_len);

    vrf_info = hsai_ipuc_vrf_entry_search(vrf_id);
    if (NULL == vrf_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, ip_da, mask_len);
    if (NULL == fib_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    HSAI_IPUC_ERROR_DO_NOTHING(hsai_ipuc_fib_del(fib_entry));

    HSAI_IPUC_ERROR_RETURN(hsai_ipuc_fib_ipv6_entry_destroy(vrf_info->fib_tree, ip_da, mask_len));

    return HSAI_E_NONE;
}

int hsai_ipuc_vrf_dump_all(avl_traversal_fn fn, void *data)
{
    ctc_avl_traverse(HSAI_IPUC_VRF_TREE, fn, data);
    return HSAI_E_NONE;
}

int hsai_ipuc_arp_dump_all(avl_traversal_fn fn, void *data)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IPUC_VRF_TREE, vrf_info, node)
    {
        ctc_avl_traverse(vrf_info->arp_tree, fn, data);
    }

    return HSAI_E_NONE;
}

int hsai_ipuc_fib_dump_all(avl_traversal_fn fn, void *data)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    struct ctc_avl_node *node = NULL;

    CTC_AVL_TREE_LOOP(HSAI_IPUC_VRF_TREE, vrf_info, node)
    {
        ctc_avl_traverse(vrf_info->fib_tree, fn, data);
    }

    return HSAI_E_NONE;
}

int hsai_ipuc_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *ipuc_module_info = NULL;
    ctc_lb_hash_config_t hash_cfg;

    p_ipuc_master = (hsai_ipuc_master_t *)sal_malloc(sizeof(hsai_ipuc_master_t));
    ipuc_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_IPUC_PTR_CHECK(p_ipuc_master);
    HSAI_IPUC_PTR_CHECK(ipuc_module_info);

    sal_memset(p_ipuc_master, 0, sizeof(hsai_ipuc_master_t));
    sal_memset(ipuc_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_IPUC_ERROR_RETURN(ctc_avl_create(&HSAI_IPUC_VRF_TREE, 0, hsai_ipuc_vrf_avl_cmp));

    ipuc_module_info->module = HSAI_MODULE_IPUC;
    ipuc_module_info->data = p_ipuc_master;

    hsai_master->module_info[HSAI_MODULE_IPUC] = ipuc_module_info;

    /* enable lb-hash used-ipv6-flow-label */
    sal_memset(&hash_cfg,0,sizeof(hash_cfg));
    hash_cfg.sel_id = 0;
    hash_cfg.cfg_type = CTC_LB_HASH_CFG_HASH_CONTROL;
    hash_cfg.hash_control = CTC_LB_HASH_CONTROL_IPV6_USE_FLOW_LABEL;
    hash_cfg.value = 1;
    HSAI_IPUC_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_LB_HASH_KEY, &hash_cfg));

    HSAI_MODULE_LOG_DEBUG("hsai ipuc master init success!");

    return HSAI_E_NONE;
}
