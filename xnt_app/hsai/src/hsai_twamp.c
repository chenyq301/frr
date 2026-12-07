#include "include/hsai_lib.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_srv6.h"
#include "include/hsai_twamp.h"

hsai_twamp_master_t *p_twamp_master = NULL;

static hsai_twamp_ipv4_test_packet_t ipv4_test_pkt;
static hsai_twamp_ipv6_test_packet_t ipv6_test_pkt;

static int32 seed = 0;

int32 hsai_twamp_light_oam_mep_name_build(uint32 level, char *name)
{
    uint8 rand_str[6] = {0};

    sal_srand(seed);

    seed = sal_rand();

    rand_str[0] = seed % 26 + 65;
    rand_str[1] = (seed >> 3) % 26 + 65;
    rand_str[2] = (seed >> 6) % 26 + 65;
    rand_str[3] = (seed >> 9) % 26 + 65;
    rand_str[4] = (seed >> 12) % 26 + 65;

    sal_sprintf(name, "twamp%d%s", level, rand_str);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_oam_mep_cmp(void *data1, void *data2)
{
    hsai_twamp_oam_mep_t *oam_mep1 = data1;
    hsai_twamp_oam_mep_t *oam_mep2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    return (oam_mep1->mep_id - oam_mep2->mep_id);
}

hsai_twamp_oam_mep_t *hsai_twamp_light_oam_mep_search(uint32 mep_id)
{
    hsai_twamp_oam_mep_t oam_mep;
    struct ctc_avl_node *node = NULL;

    sal_memset(&oam_mep, 0, sizeof(hsai_twamp_oam_mep_t));
    oam_mep.mep_id = mep_id;

    node = ctc_avl_search(HSAI_TWAMP_OAM_MEP_TREE, &oam_mep);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_twamp_oam_mep_t *hsai_twamp_light_oam_mep_create(uint32 mep_id)
{
    hsai_twamp_oam_mep_t *oam_mep = NULL;
    int ret = 0;

    oam_mep = (hsai_twamp_oam_mep_t *)sal_malloc(sizeof(hsai_twamp_oam_mep_t));
    if (NULL == oam_mep)
    {
        return NULL;
    }

    sal_memset(oam_mep, 0, sizeof(*oam_mep));
    oam_mep->mep_id = mep_id;

    ret = ctc_avl_insert(HSAI_TWAMP_OAM_MEP_TREE, oam_mep);
    if (ret)
    {
        sal_free(oam_mep);
        oam_mep = NULL;
    }

    return oam_mep;
}

int hsai_twamp_light_oam_mep_destroy(uint32 mep_id)
{
    hsai_twamp_oam_mep_t *oam_mep = NULL;

    oam_mep = hsai_twamp_light_oam_mep_search(mep_id);
    if (NULL == oam_mep)
    {
        return HSAI_TWAMP_E_ENTRY_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_TWAMP_OAM_MEP_TREE, oam_mep);
    sal_free(oam_mep);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_oam_maid_add(char *md_name, char *ma_name)
{
    ctc_oam_maid_t maid;
    uint8 md_name_len = 0;
    uint8 ma_name_len = 0;
    uint8 maid_len = 0;

    sal_memset(&maid, 0, sizeof(ctc_oam_maid_t));

    md_name_len = sal_strlen(md_name);
    ma_name_len = sal_strlen(ma_name);
    if (md_name_len > 43)
    {
        return -1;
    }
    else
    {
        if (ma_name_len > (44 - md_name_len))
        {
            return -1;
        }
    }

	maid.mep_type = CTC_OAM_MEP_TYPE_ETH_1AG;

    maid.maid[0] = 0x4;  /* MD name format */
    maid.maid[1] = md_name_len;  /* MD name len */
    sal_memcpy(&maid.maid[2], md_name, md_name_len);  /* MD name string */

    maid.maid[2 + md_name_len] = 0x2;  /* MA name format */
    maid.maid[3 + md_name_len] = ma_name_len;  /* MA name len */
    sal_memcpy(&maid.maid[4 + md_name_len], ma_name, ma_name_len);

    maid_len = 4 + md_name_len + ma_name_len;
    maid.maid_len = maid_len;

    HSAI_TWAMP_ERROR_RETURN(ctc_oam_add_maid(&maid));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_oam_build_maid(ctc_oam_maid_t *maid, char *md_name, char *ma_name)
{
    uint8 md_name_len = 0;
    uint8 ma_name_len = 0;
    uint8 maid_len = 0;

    md_name_len = sal_strlen(md_name);
    ma_name_len = sal_strlen(ma_name);
    if (md_name_len > 43)
    {
        return -1;
    }
    else
    {
        if (ma_name_len > (44 - md_name_len))
        {
            return -1;
        }
    }

    maid->maid[0] = 0x4;
    maid->maid[1] = md_name_len;
    sal_memcpy(&maid->maid[2], md_name, md_name_len);

    maid->maid[2 + md_name_len] = 0x2;
    maid->maid[3 + md_name_len] = ma_name_len;
    sal_memcpy(&maid->maid[4 + md_name_len], ma_name, ma_name_len);

    maid_len = 4 + md_name_len + ma_name_len;
    maid->maid_len = maid_len;

    return 0;
}

int hsai_twamp_light_oam_maid_del(char *md_name, char *ma_name)
{
    ctc_oam_maid_t maid;

    HSAI_TWAMP_PTR_CHECK(md_name);
    HSAI_TWAMP_PTR_CHECK(ma_name);

    sal_memset(&maid, 0, sizeof(ctc_oam_maid_t));

    maid.mep_type = CTC_OAM_MEP_TYPE_ETH_1AG;
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_oam_build_maid(&maid, md_name, ma_name));
    
    HSAI_TWAMP_ERROR_RETURN(ctc_oam_remove_maid(&maid));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_ipv4_udp_src_port_check(uint16 src_port)
{
    struct sal_sockaddr_in addr;
    int32 fd;
    int32 ret;

    fd = sal_socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
    {
        return -1;
    }

    sal_memset(&addr, 0, sizeof(struct sal_sockaddr_in));
    addr.sin_family = AF_INET;
    addr.sin_port = sal_htons(src_port);
    addr.sin_addr.s_addr = sal_htonl(INADDR_ANY);

    ret = sal_bind(fd, (struct sal_sockaddr *)&addr, sizeof(struct sal_sockaddr_in));
    sal_close(fd);

    return ret < 0 ? -1 : 0;
}

int hsai_twamp_light_ipv6_udp_src_port_check(uint16 src_port)
{
    struct sockaddr_in6 addr;
    int32 fd;
    int32 ret;

    fd = sal_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (fd < 0)
    {
        return -1;
    }

    sal_memset(&addr, 0, sizeof(struct sockaddr_in6));
    addr.sin6_family = AF_INET6;
    addr.sin6_port = sal_htons(src_port);

    ret = sal_bind(fd, (struct sal_sockaddr *)&addr, sizeof(struct sockaddr_in6));
    sal_close(fd);

    return ret < 0 ? -1 : 0;
}

#if 0
int hsai_twamp_light_udp_src_port_check(bool is_ipv4, uint16 sender_port)
{
    if (is_ipv4)
    {
        return hsai_twamp_light_ipv4_udp_src_port_check(sender_port);
    }
    else
    {
        return hsai_twamp_light_ipv6_udp_src_port_check(sender_port);
    }
}
#endif

uint16 hsai_twamp_light_ipv4_checksum(uint16 *ptr, uint32 nbytes)
{
    register int32 sum = 0;
    uint16 oddbyte = 0;
    register uint16 result;
    uint8 *p = NULL;
    uint8 *q = NULL;

    while (nbytes > 1)
    {
        sum += *ptr++;
        nbytes -= 2;
    }

    if (nbytes == 1)
    {
        p = (uint8 *)&oddbyte;
        q = (uint8 *)ptr;
        *p = *q;
        sum += oddbyte;
    }

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = ~sum;

    return result;
}

uint16 hsai_twamp_light_ipv6_checksum(hsai_twamp_prefix_t *psrc,
                                                 hsai_twamp_prefix_t *pdst,
                                                  uint8 nxt_hdr,
                                                 uint16 *ptr,
                                                 uint32 nbytes)
{
    hsai_twamp_in6_pseudo_hdr_t in6_ph;
    register uint16 result;
    register int32 sum = 0;
    uint16 tmp_size;
    uint16 *tmp_p;

    sal_memset(&in6_ph, 0, sizeof(hsai_twamp_in6_pseudo_hdr_t));
    sal_memcpy(in6_ph.in6_src, psrc->u.prefix6, sizeof(ipv6_addr_t));
    sal_memcpy(in6_ph.in6_dst, pdst->u.prefix6, sizeof(ipv6_addr_t));
    in6_ph.len = sal_htonl(nbytes);
    in6_ph.nxt_hdr = nxt_hdr;

    tmp_size = sizeof(hsai_twamp_in6_pseudo_hdr_t);
    tmp_p = (uint16 *)&in6_ph;
    while (tmp_size)
    {
        sum += *tmp_p++;
        tmp_size -= sizeof(uint16);
    }

    tmp_size = nbytes;
    tmp_p = ptr;
    while (tmp_size > 1)
    {
        sum += *tmp_p++;
        tmp_size -= sizeof(uint16);
    }

    if (1 == tmp_size)
    {
        sum += *((uint8 *) tmp_p);
    }

    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    result = ~sum;

    return result;
}

int hsai_twamp_light_ipv4_test_packet_build(ip_addr_t src_ip, ip_addr_t dst_ip, uint16 src_port, uint16 dst_port,
                                                        uint32 dscp, uint32 padding_len, hsai_twamp_ipv4_test_packet_t *ipv4_test_pkt)
{
    uint8 buf[9800] = {0};
    uint32 udp_pseudo_hdr_size = 12;
    hsai_twamp_ipv4_hdr_t *ip4_hdr = NULL;
    hsai_twamp_udp_hdr_t *udp_hdr = NULL;
    hsai_twamp_test_packet_twamp_header_t *twamp_hdr = NULL;
    uint8 ip4_hdr_len;
    uint8 udp_hdr_len;
    uint16 twamp_hdr_len;

    HSAI_TWAMP_PTR_CHECK(ipv4_test_pkt);
    ip4_hdr = &ipv4_test_pkt->ip_hdr;
    udp_hdr = &ipv4_test_pkt->udp_hdr;
    twamp_hdr = &ipv4_test_pkt->twamp_hdr;

    ip4_hdr_len = sizeof(hsai_twamp_ipv4_hdr_t);
    udp_hdr_len = sizeof(hsai_twamp_udp_hdr_t);
    twamp_hdr_len = sizeof(hsai_twamp_test_packet_twamp_header_t);

    ipv4_test_pkt->eth_hdr.eth_type = sal_htons(0x0800);
    ip4_hdr->ip_v = 4;
    ip4_hdr->ip_hl = 5;
    ip4_hdr->ip_tos = (dscp << 2);
    ip4_hdr->ip_ttl = 255;
    ip4_hdr->ip_p = 17;
    ip4_hdr->ip_id = 0xcdcd;
    ip4_hdr->ip_src = sal_htonl(src_ip);
    ip4_hdr->ip_dst = sal_htonl(dst_ip);
    ip4_hdr->ip_len = sal_htons(ip4_hdr->ip_hl * 4 + padding_len + udp_hdr_len);
    ip4_hdr->ip_sum = hsai_twamp_light_ipv4_checksum((uint16 *) ip4_hdr, ip4_hdr_len);

    udp_hdr->uh_sport = sal_htons(src_port);
    udp_hdr->uh_dport = sal_htons(dst_port);
    udp_hdr->uh_ulen = sal_htons(padding_len + 8); // 8 is udp header length
    twamp_hdr->err_estimate = sal_htons(0x4001);
    twamp_hdr->sender_ttl = 0xff;

    sal_memcpy(buf, &ip4_hdr->ip_src, 4);
    sal_memcpy((buf + 4), &ip4_hdr->ip_dst, 4);
    sal_memcpy((buf + 9), &ip4_hdr->ip_p, 1);
    sal_memcpy((buf + 10), &udp_hdr->uh_ulen, 2);
    sal_memcpy((buf + udp_pseudo_hdr_size), udp_hdr, (udp_hdr_len + twamp_hdr_len));

    udp_hdr->uh_sum = hsai_twamp_light_ipv4_checksum((uint16 *)buf, (padding_len + 8 + udp_pseudo_hdr_size));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_ipv6_test_packet_build(ipv6_addr_t src_ip, ipv6_addr_t dst_ip, uint16 src_port, uint16 dst_port,
                                                          uint32 dscp, uint32 padding_len, hsai_twamp_ipv6_test_packet_t *ipv6_test_pkt)
{
    uint8 buf[9800] = {0};
    hsai_twamp_prefix_t psrc;
    hsai_twamp_prefix_t pdst;
    uint32 udp_pseudo_hdr_size = 40;
    hsai_twamp_ipv6_hdr_t *ip6_hdr = NULL;
    hsai_twamp_udp_hdr_t *udp_hdr = NULL;
    uint8 udp_hdr_len;
    uint16 twamp_hdr_len;

    HSAI_TWAMP_PTR_CHECK(ipv6_test_pkt);
    ip6_hdr = &ipv6_test_pkt->ip_hdr;
    udp_hdr = &ipv6_test_pkt->udp_hdr;

    udp_hdr_len = sizeof(hsai_twamp_udp_hdr_t);
    twamp_hdr_len = sizeof(hsai_twamp_test_packet_twamp_header_t);

    ipv6_test_pkt->eth_hdr.eth_type = sal_htons(0x086DD);
    ip6_hdr->ip6_ctlun.ip6_un1.ip6_un1_flow =  sal_htonl((0x6 << 28) + (dscp << 22));
    ip6_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt = 17;
    ip6_hdr->ip6_ctlun.ip6_un1.ip6_un1_hlim = 255;
    ip6_hdr->ip6_ctlun.ip6_un1.ip6_un1_plen = sal_htons(padding_len + 8);
    

    sal_memcpy(ip6_hdr->ip6_src, src_ip, sizeof(ipv6_addr_t));
    sal_memcpy(ip6_hdr->ip6_dst, dst_ip, sizeof(ipv6_addr_t));
    HSAI_TWAMP_IPV6_ADDR_HTONL(ip6_hdr->ip6_src);
    HSAI_TWAMP_IPV6_ADDR_HTONL(ip6_hdr->ip6_dst);

    udp_hdr->uh_sport = sal_htons(src_port);
    udp_hdr->uh_dport = sal_htons(dst_port);
    udp_hdr->uh_ulen = sal_htons(padding_len + 8);

    ipv6_test_pkt->twamp_hdr.err_estimate = sal_htons(0x4001);
    ipv6_test_pkt->twamp_hdr.sender_ttl = 0xff;

    sal_memcpy(psrc.u.prefix6, ip6_hdr->ip6_src, sizeof(ipv6_addr_t));
    sal_memcpy(pdst.u.prefix6, ip6_hdr->ip6_dst, sizeof(ipv6_addr_t));
    sal_memcpy((buf + udp_pseudo_hdr_size), udp_hdr, (udp_hdr_len + twamp_hdr_len));

    udp_hdr->uh_sum = hsai_twamp_light_ipv6_checksum(&psrc, &pdst, 17, (uint16 *)buf, (padding_len + 8));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_test_pkt_recognize_to_mep_acl_add(uint8 link_type, uint32 acl_id, hsai_twamp_light_ip_add_t *src_ip, hsai_twamp_light_ip_add_t *dst_ip,
                                                    uint16 src_port, uint16 dst_port, uint32 mep_id)
{
    hsai_twamp_oam_mep_t *oam_mep = NULL;
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_oam_t acl_oam;
    ctc_acl_field_action_t action_field;
    ctc_acl_to_cpu_t to_cpu;
    ipv6_addr_t ipv6_mask = {0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF};

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    sal_memset(&acl_oam, 0, sizeof(ctc_acl_oam_t));
    sal_memset(&action_field, 0, sizeof(action_field));
    sal_memset(&to_cpu, 0, sizeof(ctc_acl_to_cpu_t));

    oam_mep = hsai_twamp_light_oam_mep_search(mep_id);
    if (NULL == oam_mep)
    {
        return HSAI_TWAMP_E_ENTRY_NOT_EXIST;
    }

    /* add acl group */
    acl_entry.key_type = (HSAI_TWAMP_LINK_TYPE_IPV4 == link_type) ? CTC_ACL_KEY_IPV4_EXT : CTC_ACL_KEY_IPV6_EXT;
    acl_entry.entry_id = acl_id;
    acl_entry.priority_valid = TRUE;
    acl_entry.priority = HSAI_TWAMP_ACL_ENTRY_HIGH_PRIORITY;
    acl_entry.mode = 1;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_entry(HSAI_TWAMP_ACL_GRP_ID, &acl_entry));

    /* add acl key field */
    key_field.type = CTC_FIELD_KEY_L3_TYPE;
    key_field.data = (HSAI_TWAMP_LINK_TYPE_IPV4 == link_type) ? CTC_PARSER_L3_TYPE_IPV4 : CTC_PARSER_L3_TYPE_IPV6;
    key_field.mask = 0xFF;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);

    if (HSAI_TWAMP_LINK_TYPE_IPV4 == link_type)
    {
        if (src_ip)
        {
            key_field.type = CTC_FIELD_KEY_IP_SA;    /* set source ip address */
            key_field.data = src_ip->ipv4;
            key_field.mask = 0xFFFFFFFF;
            HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);
        }

        if (dst_ip)
        {
            key_field.type = CTC_FIELD_KEY_IP_DA;    /* set destination ip address */
            key_field.data = dst_ip->ipv4;
            key_field.mask = 0xFFFFFFFF;
            HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);
        }
    }
    else
    {
    	if (src_ip)
    	{
            key_field.type = CTC_FIELD_KEY_IPV6_SA;    /* set source ip address */
            key_field.ext_data = src_ip->ipv6;
            key_field.ext_mask = ipv6_mask;
            HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);
        }

        if (dst_ip)
        {
            key_field.type = CTC_FIELD_KEY_IPV6_DA;    /* set destination ip address */
            key_field.ext_data = dst_ip->ipv6;
            key_field.ext_mask = ipv6_mask;
            HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);
        }
    }

    key_field.type = CTC_FIELD_KEY_L4_TYPE;  /* set L4 protocol : UDP */
    key_field.data = CTC_PARSER_L4_TYPE_UDP;
    key_field.mask = 0xFF;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);

    key_field.type = CTC_FIELD_KEY_L4_SRC_PORT;  /* set source udp port */
    key_field.data = src_port;
    key_field.mask = 0xFFFF;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);

    key_field.type = CTC_FIELD_KEY_L4_DST_PORT;   /* set destination udp port */
    key_field.data = dst_port;
    key_field.mask = 0xFFFF;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_key_field(acl_id, &key_field),_err);

    /* add acl action field */
    action_field.type = CTC_ACL_FIELD_ACTION_OAM;
    action_field.ext_data = &acl_oam;
    acl_oam.lmep_index = oam_mep->mep_index;
    acl_oam.oam_type = CTC_ACL_OAM_TYPE_TWAMP;         /* acl recognize type : twamp */
    acl_oam.packet_offset = (HSAI_TWAMP_LINK_TYPE_IPV4 == link_type) ? HSAI_TWAMP_IPV4_PACKET_OFFSET : HSAI_TWAMP_IPV6_PACKET_OFFSET;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_action_field(acl_id, &action_field),_err);

    action_field.type = CTC_ACL_FIELD_ACTION_CP_TO_CPU;  /* copy the packet to cpu? */
    action_field.ext_data = &to_cpu;
    to_cpu.mode = CTC_ACL_TO_CPU_MODE_CANCEL_TO_CPU;
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_add_action_field(acl_id, &action_field),_err);

    /* install the acl entry to the chip */
    HSAI_TWAMP_ERROR_GOTO(ctc_acl_install_entry(acl_id),_err);

    return HSAI_TWAMP_E_NONE;
_err:
    ctc_acl_remove_entry(acl_id);
    return HSAI_TWAMP_E_INVALID_PARAM;
}

int hsai_twamp_light_uninstall_acl(uint32 acl_id)
{
    if (acl_id == 0)
        return HSAI_TWAMP_E_NONE;

    ctc_acl_uninstall_entry(acl_id);
    ctc_acl_remove_entry(acl_id);

    return HSAI_TWAMP_E_NONE;
}

int32 hsai_twamp_light_client_nh_lookup(hsai_twamp_light_client_t *client)
{
    hsai_ipuc_vrf_t *vrf_info = NULL;
    hsai_ipuc_arp_entry_t *arp_entry = NULL;
    hsai_twamp_light_client_private_t *client_pri = NULL;
    hsai_twamp_nh_addr_info_t *nh_info = NULL;
    hsai_ipuc_fib_entry_t *fib_entry = NULL;

    HSAI_PTR_CHECK(client);
    client_pri = &client->client_private;
    nh_info = &client_pri->nh_info;

    HSAI_SET_FLAG(client_pri->flag, HSAI_TWAMP_CLIENT_FLAG_NH_INVALID);

    vrf_info = hsai_ipuc_vrf_entry_search(HSAI_TWAMP_REROUTE_VRF);
    if (NULL == vrf_info)
    {
        return HSAI_TWAMP_E_ENTRY_NOT_EXIST;
    }

    if (HSAI_TWAMP_LINK_TYPE_IPV4 == client->link_type)
    {
        fib_entry = hsai_ipuc_fib_ipv4_entry_search(vrf_info->fib_tree, client->responder_ip.ipv4, 32);
        if (fib_entry)
            arp_entry = hsai_ipuc_arp_ipv4_entry_search(vrf_info->arp_tree, fib_entry->fib_info.nh.ipv4_nh_addr);
    }
    else
    {
        fib_entry = hsai_ipuc_fib_ipv6_entry_search(vrf_info->fib_tree, client->responder_ip.ipv6, 128);
        if (fib_entry)
            arp_entry = hsai_ipuc_arp_ipv6_entry_search(vrf_info->arp_tree, fib_entry->fib_info.nh.ipv6_nh_addr);
    }

    if (NULL != arp_entry)
    {
        nh_info->ip_ver = arp_entry->arp_info.ip_ver;
        nh_info->rt_mask_len = 32;
        nh_info->gport = arp_entry->arp_info.gport;
        sal_memcpy(nh_info->nh_mac, arp_entry->arp_info.mac, sizeof(mac_addr_t));
        if (HSAI_IP_VER_4 == arp_entry->arp_info.ip_ver)
        {
            nh_info->nh_ip.ipv4 = arp_entry->arp_info.ip.ipv4_addr;
        }
        else
        {
            sal_memcpy(nh_info->nh_ip.ipv6, arp_entry->arp_info.ip.ipv6_addr, sizeof(ipv6_addr_t));
        }
        HSAI_UNSET_FLAG(client_pri->flag, HSAI_TWAMP_CLIENT_FLAG_NH_INVALID);
        return HSAI_TWAMP_E_NONE;
    }

    return HSAI_TWAMP_E_ENTRY_NOT_EXIST;

}

int hsai_twamp_light_client_cmp(void *data1, void *data2)
{
    hsai_twamp_light_client_t *client1 = data1;
    hsai_twamp_light_client_t *client2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    return (client1->session_id - client2->session_id);
}

hsai_twamp_light_client_t *hsai_twamp_light_client_search(uint32 session_id)
{
    hsai_twamp_light_client_t client;
    struct ctc_avl_node *node = NULL;

    sal_memset(&client, 0, sizeof(hsai_twamp_light_client_t));
    client.session_id = session_id;

    node = ctc_avl_search(HSAI_TWAMP_CLIENT_TREE, &client);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_twamp_light_client_t *hsai_twamp_light_client_create(uint32 session_id)
{
    hsai_twamp_light_client_t *client_entry = NULL;
    int32 ret = HSAI_TWAMP_E_NONE;

    /* allocate memory for client entry */
    client_entry = (hsai_twamp_light_client_t *)sal_malloc(sizeof(hsai_twamp_light_client_t));
    if (NULL == client_entry)
    {
        return NULL;
    }

    sal_memset(client_entry, 0, sizeof(*client_entry));

    client_entry->session_id = session_id;

    /* add client entry to the avl tree */
    ret = ctc_avl_insert(HSAI_TWAMP_CLIENT_TREE, client_entry);
    if (ret)
    {
        sal_free(client_entry);
        return NULL;
    }

    return client_entry;
}

int hsai_twamp_light_client_destroy(uint32 session_id)
{
    hsai_twamp_light_client_t *client = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    ctc_avl_remove(HSAI_TWAMP_CLIENT_TREE, client);
    sal_free(client);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_client_mep_add(uint32 session_id, uint32 mep_id, uint32 oam_level, uint32 vrf_id, uint32 gport,
                                                 char *md_name, char *ma_name)
{
    ctc_oam_lmep_t lmep;
    ctc_oam_update_t u_lmep;
    hsai_twamp_oam_mep_t *oam_mep = NULL;

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));
    sal_memset(&u_lmep, 0, sizeof(ctc_oam_update_t));

    lmep.key.u.eth.gport = gport;
    lmep.key.u.eth.vlan_id = oam_level;
    lmep.key.u.eth.md_level = oam_level;
    lmep.key.mep_type = CTC_OAM_MEP_TYPE_ETH_1AG;
    lmep.u.y1731_lmep.mep_id = mep_id;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_MEP_EN;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_TWAMP_EN;
    lmep.u.y1731_lmep.ccm_interval = 1;
    lmep.u.y1731_lmep.tpid_index = CTC_PARSER_L2_TPID_SVLAN_TPID_0;

    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_oam_build_maid(&lmep.maid, md_name, ma_name));

    HSAI_TWAMP_ERROR_RETURN(ctc_oam_add_lmep(&lmep));

    oam_mep = hsai_twamp_light_oam_mep_create(mep_id);
    if (NULL == oam_mep)
    {
        return HSAI_TWAMP_E_NO_MEMORY;
    }

    oam_mep->mep_index = lmep.lmep_index;

    sal_memcpy(&u_lmep.key, &lmep.key, sizeof(ctc_oam_key_t));
    u_lmep.is_local = TRUE;
    u_lmep.key.u.eth.md_level = oam_level;
    u_lmep.update_type = CTC_OAM_Y1731_LMEP_UPDATE_TYPE_NPM;
    u_lmep.update_value = session_id;

    HSAI_TWAMP_ERROR_GOTO(ctc_oam_update_lmep(&u_lmep),_err);

    return HSAI_TWAMP_E_NONE;
_err:
    ctc_oam_remove_lmep(&lmep);
    return HSAI_TWAMP_E_INVALID_PARAM;
}

int hsai_twamp_light_client_mep_del(uint32 mep_id, uint32 oam_level, uint32 gport, uint16 vrf_id)
{
    ctc_oam_lmep_t lmep;

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));

    lmep.key.u.eth.gport = gport;
    lmep.key.u.eth.vlan_id = oam_level; // assign vlan id
    lmep.key.u.eth.md_level = oam_level;
    lmep.key.mep_type = CTC_OAM_MEP_TYPE_ETH_1AG;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_TWAMP_EN;

    ctc_oam_remove_lmep(&lmep);

    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_oam_mep_destroy(mep_id));

    return HSAI_TWAMP_E_NONE;
}

int hsai_tl_twamp_light_client_alloc_pri_resources(hsai_twamp_light_client_t *client)
{
    hsai_twamp_light_client_private_t *client_pri = NULL;
    uint32 gport = 0;

    HSAI_TWAMP_PTR_CHECK(client);
    client_pri = &client->client_private;

    client->session_status = HSAI_TWMAP_CLIENT_TEST_SESSION_INVALID;

#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
    HSAI_TWAMP_ERROR_RETURN(hsai_lib_iloop_route_port_alloc(HSAI_TWAMP_REROUTE_VRF, &client_pri->iloop_port));
    gport = client_pri->iloop_port;
#else
    ret = hsai_twamp_light_client_nh_lookup(client);
    if (HSAI_TWAMP_E_ENTRY_NOT_EXIST == ret)
    {
    	HSAI_TWAMP_MODULE_LOG_ERROR("twamp client nexthop not found!");
        return HSAI_TWAMP_E_NONE;
    }
    gport = client_pri->nh_info.gport;
#endif

    client_pri->oam_level = HSAI_TWAMP_SENDER_OAM_LEVEL(client->session_id);
    client_pri->npm_session_id = HSAI_TWAMP_SENDER_NPM_SESSION_ID(client->session_id);

    /* build md name, ma name */
    hsai_twamp_light_oam_mep_name_build(client_pri->npm_session_id, client_pri->md_name);
    sal_memcpy(client_pri->ma_name, client_pri->md_name, HSAI_TWAMP_MA_NAME_LEN);

    /* add maid */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_oam_maid_add(client_pri->md_name, client_pri->ma_name));

    /* alloc acl id, mep id */
    HSAI_TWAMP_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &client_pri->acl_id));
    HSAI_TWAMP_ERROR_RETURN(ctc_opf_alloc_offset(HSAI_MEP_ID_OPF, 1, &client_pri->mep_id));

    /* create mep */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_client_mep_add(client_pri->npm_session_id, 
                client_pri->mep_id, client_pri->oam_level, HSAI_TWAMP_REROUTE_VRF, 
                gport, client_pri->md_name, client_pri->ma_name));

    /* add key and action fields for acl entry, and install acl entry to the chip */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_test_pkt_recognize_to_mep_acl_add(client->link_type, 
                client_pri->acl_id, 
                client->link_type == HSAI_TWAMP_LINK_TYPE_SRV6 ? NULL : &client->responder_ip, 
                &client->sender_ip, client->responder_port, client->sender_port, client_pri->mep_id));

    client->session_status = HSAI_TWMAP_CLIENT_TEST_SESSION_READY;

    return HSAI_TWAMP_E_NONE;
}

int hsai_tl_twamp_light_client_del_pri_resources(uint32 session_id)
{
    hsai_twamp_light_client_t *client = NULL;
    hsai_twamp_light_client_private_t *client_pri = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    client_pri = &client->client_private;

    /* uninstall acl from chip, remove acl entry */
    if (client_pri->acl_id)
    {
        hsai_twamp_light_uninstall_acl(client_pri->acl_id);
        ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, client_pri->acl_id);
        client_pri->acl_id = 0;
    }

    /* remove oam lmep from chip, remobe mep avl tree */
    if (client_pri->mep_id)
    {
        uint32 gport = client_pri->nh_info.gport;
#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
        gport = client_pri->iloop_port;
#endif
        hsai_twamp_light_client_mep_del(client_pri->mep_id, client_pri->oam_level, 
                                gport, HSAI_TWAMP_REROUTE_VRF);
        ctc_opf_free_offset(HSAI_MEP_ID_OPF, 1, client_pri->mep_id);
        client_pri->mep_id = 0;
    }

    /* remove maid from chip */
    hsai_twamp_light_oam_maid_del(client_pri->md_name, client_pri->ma_name);

#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
    hsai_lib_iloop_route_port_release(HSAI_TWAMP_REROUTE_VRF, client_pri->iloop_port);
#endif

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_client_add(hsai_twamp_light_client_t *client)
{
    int ret;
    HSAI_TWAMP_PTR_CHECK(client);
  
    /* alloc oam, acl, iloop port resourcess */
    ret = hsai_tl_twamp_light_client_alloc_pri_resources(client);
    if (ret)
    {
        hsai_tl_twamp_light_client_del_pri_resources(client->session_id);
    }

    return ret;
}

int hsai_twamp_light_client_del(uint32 session_id)
{
    /* destroy the private resources of client, include oam, acl, iloop port */
    hsai_tl_twamp_light_client_del_pri_resources(session_id);

    // stop npm session if any
    hsai_twamp_light_sender_stop(session_id);

    /* remove client avl tree and free the resources */
    hsai_twamp_light_client_destroy(session_id);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_cmp(void *data1, void *data2)
{
    hsai_twamp_light_responder_t *responder1 = data1;
    hsai_twamp_light_responder_t *responder2 = data2;

    if (!data1 || !data2)
    {
        return 0;
    }

    return (responder1->session_id - responder2->session_id);
}

hsai_twamp_light_responder_t *hsai_twamp_light_responder_search(uint32 session_id)
{
    hsai_twamp_light_responder_t responder;
    struct ctc_avl_node *node = NULL;

    sal_memset(&responder, 0, sizeof(hsai_twamp_light_responder_t));
    responder.session_id = session_id;

    node = ctc_avl_search(HSAI_TWAMP_RESPONDER_TREE, &responder);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_twamp_light_responder_t *hsai_twamp_light_responder_create(uint32 session_id)
{
    hsai_twamp_light_responder_t *responder = NULL;
    int ret = 0;

    responder = (hsai_twamp_light_responder_t *)sal_malloc(sizeof(hsai_twamp_light_responder_t));
    if (NULL == responder)
    {
        return NULL;
    }

    sal_memset(responder, 0, sizeof(*responder));

    responder->session_id = session_id;

    ret = ctc_avl_insert(HSAI_TWAMP_RESPONDER_TREE, responder);
    if (ret)
    {
        sal_free(responder);
        responder = NULL;
    }

    return responder;
}

int hsai_twamp_light_responder_destroy(uint32 session_id)
{
    hsai_twamp_light_responder_t *responder = NULL;

    responder = hsai_twamp_light_responder_search(session_id);
    if (NULL == responder)
    {
        return HSAI_TWAMP_E_ENTRY_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_TWAMP_RESPONDER_TREE, responder);
    sal_free(responder);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_ipv6_test_pkt_recognize_to_nh_acl_add(uint32 acl_id, ipv6_addr_t ip_da,
                                                                                    uint16 src_port, uint16 dst_port, uint32 nhid)
{
    ipv6_addr_t ipv6_mask = {0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF};
    ctc_acl_entry_t acl_entry;
    ctc_field_key_t key_field;
    ctc_acl_field_action_t action_field;
    ctc_acl_to_cpu_t to_cpu;

    sal_memset(&acl_entry, 0, sizeof(ctc_acl_entry_t));
    sal_memset(&action_field, 0, sizeof(ctc_acl_field_action_t));
    sal_memset(&key_field, 0, sizeof(ctc_field_key_t));
    sal_memset(&to_cpu, 0, sizeof(ctc_acl_to_cpu_t));

    acl_entry.entry_id = acl_id;
    acl_entry.key_type = CTC_ACL_KEY_IPV6_EXT;
    acl_entry.mode = 1;
    acl_entry.priority_valid = TRUE;
    acl_entry.priority = HSAI_TWAMP_ACL_ENTRY_LOW_PRIORITY;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_entry(HSAI_TWAMP_ACL_GRP_ID, &acl_entry));

    key_field.type = CTC_FIELD_KEY_L3_TYPE;
    key_field.data = CTC_PARSER_L3_TYPE_IPV6;
    key_field.mask = 0xFF;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_key_field(acl_id, &key_field));

    key_field.type = CTC_FIELD_KEY_IPV6_DA;
    key_field.ext_data = ip_da;
    key_field.ext_mask = ipv6_mask;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_key_field(acl_id, &key_field));

    key_field.type = CTC_FIELD_KEY_L4_TYPE;
    key_field.data = CTC_PARSER_L4_TYPE_UDP;
    key_field.mask = 0xFF;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_key_field(acl_id, &key_field));

    key_field.type = CTC_FIELD_KEY_L4_SRC_PORT;
    key_field.data = src_port;
    key_field.mask = 0xFFFFFFFF;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_key_field(acl_id, &key_field));

    key_field.type = CTC_FIELD_KEY_L4_DST_PORT;
    key_field.data = dst_port;
    key_field.mask = 0xFFFFFFFF;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_key_field(acl_id, &key_field));

    action_field.type = CTC_ACL_FIELD_ACTION_REDIRECT;
    action_field.data0 = nhid;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_action_field(acl_id, &action_field));

    action_field.type = CTC_ACL_FIELD_ACTION_CANCEL_DISCARD;
    action_field.data0 = CTC_QOS_COLOR_NONE;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_action_field(acl_id, &action_field));

    action_field.type = CTC_ACL_FIELD_ACTION_CP_TO_CPU;
    action_field.ext_data = &to_cpu;
    to_cpu.mode = CTC_ACL_TO_CPU_MODE_CANCEL_TO_CPU;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_add_action_field(acl_id, &action_field));

    HSAI_TWAMP_ERROR_RETURN(ctc_acl_install_entry(acl_id));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_mep_add(uint32 mep_id, uint32 oam_level, uint32 vrf_id,
                                              uint32 nhid, char *md_name, char *ma_name)
{
    ctc_oam_lmep_t lmep;
    ctc_oam_update_t u_lmep;
    hsai_twamp_oam_mep_t *oam_mep = NULL;
    hsai_iloop_port_t *iloop_port = NULL;
    uint32 gport = 0;

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));
    sal_memset(&u_lmep, 0, sizeof(ctc_oam_update_t));

    iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (iloop_port)
    {
        gport = iloop_port->iloop_port;
    }
    
    lmep.key.u.eth.gport = gport;
    lmep.key.u.eth.vlan_id = oam_level;
    lmep.key.u.eth.md_level = oam_level;
    lmep.key.mep_type = CTC_OAM_MEP_TYPE_ETH_1AG;
    lmep.u.y1731_lmep.mep_id = mep_id;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_MEP_EN;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_TWAMP_EN;
    lmep.u.y1731_lmep.ccm_interval = 1;
    lmep.u.y1731_lmep.tpid_index = CTC_PARSER_L2_TPID_SVLAN_TPID_0;
    lmep.u.y1731_lmep.nhid = nhid;

    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_oam_build_maid(&lmep.maid, md_name, ma_name));

    HSAI_TWAMP_ERROR_RETURN(ctc_oam_add_lmep(&lmep));

    oam_mep = hsai_twamp_light_oam_mep_create(mep_id);
    if (NULL == oam_mep)
    {
        return HSAI_TWAMP_E_NO_MEMORY;
    }

    oam_mep->mep_index = lmep.lmep_index;

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_mep_del(uint32 mep_id, uint32 oam_level, uint16 vrf_id)
{
    hsai_iloop_port_t *iloop_port = NULL;
    ctc_oam_lmep_t lmep;
    uint32 gport = 0;

    if (mep_id == 0)
        return HSAI_TWAMP_E_NONE;

    sal_memset(&lmep, 0, sizeof(ctc_oam_lmep_t));

    iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (iloop_port)
    {
        gport = iloop_port->iloop_port;
    }

    lmep.key.u.eth.gport = gport;
    lmep.key.u.eth.vlan_id = oam_level;
    lmep.key.u.eth.md_level = oam_level;
    lmep.u.y1731_lmep.flag |= CTC_OAM_Y1731_LMEP_FLAG_TWAMP_EN;

    ctc_oam_remove_lmep(&lmep);

    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_oam_mep_destroy(mep_id));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_nexthop_add(uint32 nhid, uint32 vrf_id, uint32 ip_ver)
{
    hsai_iloop_port_t *iloop_port = NULL;
    ctc_misc_nh_param_t nh_param;
    uint32 gport = 0;

    sal_memset(&nh_param, 0, sizeof(ctc_misc_nh_param_t));

    iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (iloop_port)
    {
        gport = iloop_port->iloop_port;
    }

    nh_param.type = CTC_MISC_NH_TYPE_FLEX_EDIT_HDR;
    nh_param.misc_param.flex_edit.packet_type = CTC_MISC_NH_PACKET_TYPE_UDPORTCP;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IP_HDR;
    if (HSAI_TWAMP_LINK_TYPE_IPV4 == ip_ver)
    {
        nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_IPV4;
    }
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_L2_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_MACDA;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_IP;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_L4_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_L4_PORT;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_UDP_PORT;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_UPDATE_UDP_CHKSUM;
    nh_param.gport = gport;

    HSAI_TWAMP_ERROR_RETURN(ctc_nh_add_misc(nhid, &nh_param));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_nexthop_del(uint32 nhid)
{
    if (nhid == 0)
        return HSAI_TWAMP_E_NONE;

    HSAI_TWAMP_ERROR_RETURN(ctc_nh_remove_misc(nhid));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_srv6_responder_first_stage_edit_nh_add(uint32 nhid, ipv6_addr_t srv6_source, uint32 vrf_id)
{
    hsai_iloop_port_t *iloop_port = NULL;
    ctc_misc_nh_param_t nh_param;
    uint32 gport = 0;

    sal_memset(&nh_param, 0, sizeof(ctc_misc_nh_param_t));

    iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (iloop_port)
    {
        gport = iloop_port->iloop_port;
    }

    nh_param.type = CTC_MISC_NH_TYPE_FLEX_EDIT_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IP_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IPSA;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_L4_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_SWAP_L4_PORT;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_UDP_PORT;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_UPDATE_UDP_CHKSUM;
    nh_param.misc_param.flex_edit.packet_type = CTC_MISC_NH_PACKET_TYPE_UDPORTCP;
    nh_param.gport = gport;
    sal_memcpy(nh_param.misc_param.flex_edit.ip_sa.ipv6, srv6_source, sizeof(ipv6_addr_t));

    HSAI_TWAMP_ERROR_RETURN(ctc_nh_add_misc(nhid, &nh_param));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_srv6_responder_second_stage_edit_nh_add(uint32 nhid, uint32 vrf_id, ipv6_addr_t remote_ip)
{
    hsai_iloop_port_t *iloop_port = NULL;
    ctc_misc_nh_param_t nh_param;
    uint32 gport = 0;

    sal_memset(&nh_param, 0, sizeof(ctc_misc_nh_param_t));

    iloop_port = hsai_lib_vrf_iloop_port_search(vrf_id);
    if (iloop_port)
    {
        gport = iloop_port->iloop_port;
    }

    nh_param.type = CTC_MISC_NH_TYPE_FLEX_EDIT_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IP_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_IPDA;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_REPLACE_L4_HDR;
    nh_param.misc_param.flex_edit.flag |= CTC_MISC_NH_FLEX_EDIT_UPDATE_UDP_CHKSUM;
    nh_param.misc_param.flex_edit.packet_type = CTC_MISC_NH_PACKET_TYPE_UDPORTCP;
    nh_param.gport = gport;
    sal_memcpy(nh_param.misc_param.flex_edit.ip_da.ipv6, remote_ip, sizeof(ipv6_addr_t));

    HSAI_TWAMP_ERROR_RETURN(ctc_nh_add_misc(nhid, &nh_param));

    return HSAI_TWAMP_E_NONE;
}

int32 hsai_twamp_light_sender_packet_build(hsai_twamp_light_client_t *client, uint8 *buff, int32 *buff_size)
{
    ipv6_addr_t src_ipv6;

    HSAI_DEBUG_TWAMP_FUNC("Enter into %s. Line %d", __FUNCTION__, __LINE__);

    HSAI_TWAMP_PTR_CHECK(client);
    HSAI_TWAMP_PTR_CHECK(buff);
    HSAI_TWAMP_PTR_CHECK(buff_size);

    sal_memset(&ipv4_test_pkt, 0, sizeof(hsai_twamp_ipv4_test_packet_t));
    sal_memset(&ipv6_test_pkt, 0, sizeof(hsai_twamp_ipv6_test_packet_t));
    sal_memset(src_ipv6, 0, sizeof(ipv6_addr_t));

    if (HSAI_TWAMP_LINK_TYPE_IPV6 == client->link_type)
    {
        sal_memcpy(src_ipv6, client->sender_ip.ipv6, sizeof(ipv6_addr_t));
    }
    else if (HSAI_TWAMP_LINK_TYPE_SRV6 == client->link_type)
    {
        sal_memcpy(src_ipv6, client->srv6_source, sizeof(ipv6_addr_t));
    }

    if (HSAI_TWAMP_LINK_TYPE_IPV4 == client->link_type)
    {
        if (sizeof(ipv4_test_pkt) + client->padding_len > *buff_size)
        {
            return HSAI_TWAMP_E_INVALID_PARAM;
        }

        HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_ipv4_test_packet_build(client->sender_ip.ipv4, client->responder_ip.ipv4, client->sender_port,
                                                                        client->responder_port, client->dscp, client->padding_len, &ipv4_test_pkt));
        sal_memcpy(buff, &ipv4_test_pkt, sizeof(ipv4_test_pkt));
        *buff_size = sizeof(ipv4_test_pkt);
    }
    else
    {
        if (sizeof(ipv6_test_pkt) + client->padding_len > *buff_size)
        {
            return HSAI_TWAMP_E_INVALID_PARAM;
        }
        HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_ipv6_test_packet_build(src_ipv6, client->responder_ip.ipv6, client->sender_port,
                                                                        client->responder_port, client->dscp, client->padding_len, &ipv6_test_pkt));
        sal_memcpy(buff, &ipv6_test_pkt, sizeof(ipv6_test_pkt));
        *buff_size = sizeof(ipv6_test_pkt);
    }

    sal_memcpy(buff, client->client_private.nh_info.nh_mac, sizeof(mac_addr_t));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_set_npm_config(hsai_twamp_light_client_t *client, uint16 vrf_id, uint8 *pkt_buf, uint32 pkt_len)
{
    mac_addr_t mac_addr;
    ctc_npm_cfg_t cfg;
    hsai_twamp_light_sender_mode_t mode;
    hsai_twamp_light_sender_config_t *sender_cfg = NULL;
    uint32 gport = 0;
    hsai_twamp_link_type_t link_type;
    uint32 ts_offset;
    uint32 seq_num_offset;
    uint32 checksum_offset;
    uint32 pkt_header_len;

    HSAI_TWAMP_PTR_CHECK(client);
    HSAI_TWAMP_PTR_CHECK(pkt_buf);

    sal_memset(&cfg, 0, sizeof(ctc_npm_cfg_t));
    sender_cfg = &(client->sender_config);
    mode = sender_cfg->mode;
    link_type = client->link_type;

    if (HSAI_TWAMP_LINK_TYPE_IPV4 == link_type)
    {
        ts_offset = HSAI_TWAMP_IPV4_TS_OFFSET;
        seq_num_offset = HSAI_TWAMP_IPV4_SEQ_NUM_OFFSET;
        checksum_offset = HSAI_TWAMP_IPV4_CHECKSUM_OFFSET;
        pkt_header_len = HSAI_TWAMP_IPV4_PKT_HDR_LEN;
    }
    else
    {
        ts_offset = HSAI_TWAMP_IPV6_TS_OFFSET;
        seq_num_offset = HSAI_TWAMP_IPV6_SEQ_NUM_OFFSET;
        checksum_offset = HSAI_TWAMP_IPV6_CHECKSUM_OFFSET;
        pkt_header_len = HSAI_TWAMP_IPV6_PKT_HDR_LEN;
    }

    gport = client->client_private.nh_info.gport;
#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
    gport = client->client_private.iloop_port;
#endif

    HSAI_TWAMP_ERROR_RETURN(ctc_l3if_get_router_mac(mac_addr));
    sal_memcpy(pkt_buf + sizeof(mac_addr_t), mac_addr, sizeof(mac_addr_t));

    if (HSAI_TWAMP_LIGHT_SENDER_MODE_PERIOD == mode)
    {
        cfg.tx_mode = CTC_NPM_TX_MODE_PERIOD;
        cfg.tx_period = sender_cfg->period;
    }
    else if (HSAI_TWAMP_LIGHT_SENDER_MODE_PKT_CNT == mode)
    {
        cfg.tx_mode = CTC_NPM_TX_MODE_PACKET_NUM;
        cfg.packet_num = sender_cfg->pkt_cnt;
    }
    else
    {
        cfg.tx_mode = CTC_NPM_TX_MODE_CONTINUOUS;
    }

    cfg.session_id = client->client_private.npm_session_id;
    cfg.dest_gport = gport;
    cfg.timeout = sender_cfg->timeout;
    cfg.rate = sender_cfg->rate;

    cfg.flag |= CTC_NPM_CFG_FLAG_TS_EN;     /* enable timestamp add function */
    cfg.pkt_format.ts_offset = ts_offset;   /* the offset of timestamp */

    cfg.flag |= CTC_NPM_CFG_FLAG_SEQ_EN;    /* enable sequence number add function */
    cfg.pkt_format.seq_num_offset = seq_num_offset;   /* the offset of sequence number */

    cfg.pkt_format.chksum_offset = checksum_offset;  /* the offset of checksum */

    cfg.pkt_format.pkt_header = (void *)pkt_buf;  /* , mac address */
    cfg.pkt_format.header_len = pkt_len;

    cfg.pkt_format.frame_size_mode = 0;
    cfg.pkt_format.frame_size = pkt_header_len + client->padding_len + HSAI_TWAMP_CRC_LEN + HSAI_TWAMP_TRAILER_LEN;

    cfg.pkt_format.ipg = sender_cfg->ipg;

    /* clear statistic information and install configuration to npm */
    ctc_npm_clear_stats(0, client->client_private.npm_session_id);
    HSAI_TWAMP_ERROR_RETURN(ctc_npm_set_config(0, &cfg));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_set_npm_tx_en(uint32 npm_session_id)
{
    HSAI_TWAMP_ERROR_RETURN(ctc_npm_set_transmit_en(0, npm_session_id, TRUE));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_set_npm_tx_dis(uint32 npm_session_id)
{
    HSAI_TWAMP_ERROR_RETURN(ctc_npm_set_transmit_en(0, npm_session_id, FALSE));

    return HSAI_TWAMP_E_NONE;
}

int32 hsai_twamp_light_sender_config_install(hsai_twamp_light_client_t *client)
{
    uint8 pkt_buf[4096] = {0};
    int32 pkt_buf_size = 0;
    hsai_twamp_light_client_private_t *private = NULL;

    HSAI_TWAMP_PTR_CHECK(client);
    private = &client->client_private;
    pkt_buf_size = sizeof(pkt_buf);

    /* build Test-request packet */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_sender_packet_build(client, pkt_buf, &pkt_buf_size));

    /* set npm configuration to the chip */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_sender_set_npm_config(client, HSAI_TWAMP_REROUTE_VRF, pkt_buf, pkt_buf_size));

    /* set npm Tx enable to the chip */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_sender_set_npm_tx_en(private->npm_session_id));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_start(uint32 session_id, uint32 mode, uint32 pkt_cnt, uint32 period, uint32 rate, uint32 ipg, uint8 timeout)
{
    hsai_twamp_light_client_t *client = NULL;
    hsai_twamp_light_sender_config_t *sender_cfg = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    if (client->session_status == HSAI_TWMAP_CLIENT_TEST_SESSION_INVALID)
    {
        return HSAI_TWAMP_E_INVALID_PARAM;
    }
 
    if (client->session_status == HSAI_TWMAP_CLIENT_TEST_SESSION_STARTED)
    {
        return HSAI_TWAMP_E_SENDER_ALREADY_START;
    }

    /* update sender configuration */
    sender_cfg = &client->sender_config;
    sender_cfg->mode = mode;
    sender_cfg->pkt_cnt = pkt_cnt;
    sender_cfg->period = period;
    sender_cfg->rate = rate;
    sender_cfg->ipg = ipg;
    sender_cfg->timeout = timeout;

    /* update client status */
    client->session_status = HSAI_TWMAP_CLIENT_TEST_SESSION_STARTED;

    /* clear statistic information */
    sal_memset(&client->sender_stats, 0, sizeof(hsai_twamp_light_sender_stats_t));

    /* build Test-request packet, enable npm session, start sending test-request packets */
    HSAI_TWAMP_ERROR_RETURN(hsai_twamp_light_sender_config_install(client));

    return HSAI_TWAMP_E_NONE;
}

int32 hsai_twamp_light_sender_stop(uint32 session_id)
{
    hsai_twamp_light_client_t *client = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    if (HSAI_TWMAP_CLIENT_TEST_SESSION_STARTED != client->session_status)
    {
        return HSAI_TWAMP_E_SENDER_ALREADY_STOP;
    }

    client->session_status = HSAI_TWMAP_CLIENT_TEST_SESSION_ESTABLISHED;
    client->sender_stats.tx_en = FALSE;

    hsai_twamp_light_sender_set_npm_tx_dis(client->client_private.npm_session_id);

    return HSAI_TWAMP_E_NONE;
}

static int hsai_twamp_light_responder_del_resource(uint32 session_id)
{
    hsai_twamp_light_responder_t *responder = NULL;
    hsai_twamp_light_responder_private_t *responder_pri = NULL;

    responder = hsai_twamp_light_responder_search(session_id);
    if (NULL == responder)
    {
        return HSAI_TWAMP_E_ENTRY_NOT_EXIST;
    }

    responder_pri = &responder->responder_private;

    if (responder_pri->acl_id)
    {
        HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_uninstall_acl(responder_pri->acl_id));
        HSAI_TWAMP_ERROR_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, responder_pri->acl_id));
    }

    if (responder_pri->mep_id)
    {
        HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_responder_mep_del(responder_pri->mep_id, responder_pri->oam_level, HSAI_TWAMP_REROUTE_VRF));
        HSAI_TWAMP_ERROR_NOTHING(ctc_opf_free_offset(HSAI_MEP_ID_OPF, 1, responder_pri->mep_id));
    }
    
    HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_oam_maid_del(responder_pri->md_name, responder_pri->ma_name));

    if (responder_pri->nhid)
    {
        HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_responder_nexthop_del(responder_pri->nhid));
        HSAI_TWAMP_ERROR_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, responder_pri->nhid));
    }

#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
    hsai_lib_iloop_route_port_release(HSAI_TWAMP_REROUTE_VRF, responder_pri->iloop_port);
#endif

    if (HSAI_TWAMP_LINK_TYPE_SRV6 == responder->link_type)
    {
        if (responder_pri->srv6_second_stage_edit_nhid)
        {
            HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_responder_nexthop_del(responder_pri->srv6_second_stage_edit_nhid));
            HSAI_TWAMP_ERROR_NOTHING(ctc_opf_free_offset(HSAI_NEXTHOP_ID_OPF, 1, responder_pri->srv6_second_stage_edit_nhid));
        }
        if (responder_pri->srv6_second_stage_edit_acl_id)
        {
            HSAI_TWAMP_ERROR_NOTHING(hsai_twamp_light_uninstall_acl(responder_pri->srv6_second_stage_edit_acl_id));
            HSAI_TWAMP_ERROR_NOTHING(ctc_opf_free_offset(HSAI_ACL_ID_OPF, 1, responder_pri->srv6_second_stage_edit_acl_id));
        }
    }

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_responder_add(uint32 session_id)
{
    hsai_twamp_light_responder_t *responder = NULL;
    hsai_twamp_light_responder_private_t *responder_pri = NULL;
    hsai_twamp_light_ip_add_t remote_ip;

    responder = hsai_twamp_light_responder_search(session_id);
    if (NULL == responder)
    {
        return HSAI_TWAMP_E_RESPONDER_NOT_FOUND;
    }

    sal_memset(&remote_ip, 0, sizeof(hsai_twamp_light_ip_add_t));

    responder_pri = &responder->responder_private;
    responder_pri->oam_level = HSAI_TWAMP_RESPONDER_OAM_LEVEL(responder->session_id);

    HSAI_TWAMP_ERROR_GOTO(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, &responder_pri->acl_id), _err);
    HSAI_TWAMP_ERROR_GOTO(ctc_opf_alloc_offset(HSAI_MEP_ID_OPF, 1, &responder_pri->mep_id) ,_err);
    HSAI_TWAMP_ERROR_GOTO(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, &responder_pri->nhid), _err);

#ifdef HSAI_TWAMP_SENDER_USE_REROUTE
    HSAI_TWAMP_ERROR_GOTO(hsai_lib_iloop_route_port_alloc(HSAI_TWAMP_REROUTE_VRF, &responder_pri->iloop_port), _err);
#endif

    HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_oam_mep_name_build(responder_pri->oam_level, responder_pri->md_name), _err);
    sal_memcpy(responder_pri->ma_name, responder_pri->md_name, HSAI_TWAMP_MA_NAME_LEN);

    HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_oam_maid_add(responder_pri->md_name, responder_pri->ma_name), _err);

    if (HSAI_TWAMP_LINK_TYPE_SRV6 != responder->link_type)
    {
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_responder_nexthop_add(responder_pri->nhid, 
                    HSAI_TWAMP_REROUTE_VRF, responder->link_type), _err);
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_responder_mep_add(responder_pri->mep_id, 
            responder_pri->oam_level, HSAI_TWAMP_REROUTE_VRF, responder_pri->nhid, 
            responder_pri->md_name, responder_pri->ma_name), _err);
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_test_pkt_recognize_to_mep_acl_add(
                responder->link_type, responder_pri->acl_id, &responder->remote_ip, 
                &responder->local_ip, responder->remote_port, responder->local_port, 
                responder_pri->mep_id), _err);
    }

    if (HSAI_TWAMP_LINK_TYPE_SRV6 == responder->link_type)
    {
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_srv6_responder_first_stage_edit_nh_add(
                responder_pri->nhid, responder->srv6_source, HSAI_TWAMP_REROUTE_VRF), _err);
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_ipv6_test_pkt_recognize_to_nh_acl_add(
                responder_pri->acl_id, responder->local_ip.ipv6,
                responder->remote_port, responder->local_port, responder_pri->nhid), _err);
        HSAI_TWAMP_ERROR_GOTO(ctc_opf_alloc_offset(HSAI_ACL_ID_OPF, 1, 
                &responder_pri->srv6_second_stage_edit_acl_id), _err);
        HSAI_TWAMP_ERROR_GOTO(ctc_opf_alloc_offset(HSAI_NEXTHOP_ID_OPF, 1, 
                &responder_pri->srv6_second_stage_edit_nhid), _err);
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_srv6_responder_second_stage_edit_nh_add(
                responder_pri->srv6_second_stage_edit_nhid, HSAI_TWAMP_REROUTE_VRF,
                responder->remote_ip.ipv6), _err);
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_responder_mep_add(responder_pri->mep_id, 
                responder_pri->oam_level, HSAI_TWAMP_REROUTE_VRF,
                responder_pri->srv6_second_stage_edit_nhid, responder_pri->md_name,
                responder_pri->ma_name), _err);
        sal_memcpy(remote_ip.ipv6, responder->srv6_source, sizeof(ipv6_addr_t));
        HSAI_TWAMP_ERROR_GOTO(hsai_twamp_light_test_pkt_recognize_to_mep_acl_add(
                responder->link_type, responder_pri->srv6_second_stage_edit_acl_id,
                &remote_ip, &responder->local_ip, responder->local_port,
                responder->remote_port, responder_pri->mep_id), _err);
    }

    return HSAI_TWAMP_E_NONE;
_err:
    hsai_twamp_light_responder_del_resource(session_id);
    return HSAI_TWAMP_E_INVALID_PARAM;
}

int hsai_twamp_light_responder_del(uint32 session_id)
{
    hsai_twamp_light_responder_del_resource(session_id);

    hsai_twamp_light_responder_destroy(session_id);

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_stats_get(uint32 session_id, hsai_twamp_light_sender_stats_t *twamp_sender_stats)
{
    hsai_twamp_light_client_t *twamp_client = NULL;
    ctc_npm_stats_t stats;
    hsai_twamp_light_sender_stats_t *sender_stats = NULL;

    twamp_client = hsai_twamp_light_client_search(session_id);
    if (NULL == twamp_client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    sender_stats = &twamp_client->sender_stats;

    sal_memset(&stats, 0, sizeof(ctc_npm_stats_t));
    HSAI_TWAMP_ERROR_RETURN(ctc_npm_get_stats(0, twamp_client->client_private.npm_session_id, &stats));

    sender_stats->total_delay = stats.total_delay;
    sender_stats->delay_average = stats.rx_pkts ? stats.total_delay/stats.rx_pkts : 0;
    sender_stats->first_timestamp = stats.first_ts;
    sender_stats->last_timestamp = stats.last_ts;
    sender_stats->time_duration = (stats.last_ts >= stats.first_ts) ? (stats.last_ts - stats.first_ts) : 0;
    sender_stats->tx_packets = stats.tx_pkts;
    sender_stats->rx_packets = stats.rx_pkts;
    sender_stats->tx_bytes = stats.tx_bytes;
    sender_stats->rx_bytes = stats.rx_bytes;
    sender_stats->max_delay = stats.max_delay;
    sender_stats->min_delay = stats.min_delay;
    sender_stats->max_jitter = stats.max_jitter;
    sender_stats->min_jitter = stats.min_jitter;
    sender_stats->total_jitter = stats.total_jitter;
    sender_stats->avera_jitter = stats.rx_pkts ? stats.total_jitter/stats.rx_pkts : 0;
    sender_stats->tx_en = stats.tx_en;
    if (FALSE == stats.tx_en && stats.tx_pkts >= stats.rx_pkts)
    {
        uint64 fl = stats.tx_pkts - stats.rx_pkts;
        double fl_ratio = (fl ? ((double)fl / stats.tx_pkts) : 0);
        sender_stats->frame_lost = fl;
        sender_stats->frame_lost_ratio = fl_ratio * 100000;
    }

    sal_memcpy(twamp_sender_stats, sender_stats, sizeof(hsai_twamp_light_sender_stats_t));

    return HSAI_TWAMP_E_NONE;
}

int hsai_twamp_light_sender_stats_clear(uint32 session_id)
{
    hsai_twamp_light_client_t *client = NULL;

    client = hsai_twamp_light_client_search(session_id);
    if (NULL == client)
    {
        return HSAI_TWAMP_E_CLIENT_NOT_FOUND;
    }

    HSAI_TWAMP_ERROR_RETURN(ctc_npm_clear_stats(0, client->client_private.npm_session_id));

    return HSAI_E_NONE;
}

static int
hsai_twamp_npm_global_config(void)
{
    ctc_npm_global_cfg_t npm_cfg;

    sal_memset(&npm_cfg, 0, sizeof(ctc_npm_global_cfg_t));

    npm_cfg.session_mode = CTC_NPM_SESSION_MODE_4;

    HSAI_TWAMP_ERROR_RETURN(ctc_npm_set_global_config(0, &npm_cfg));

    return HSAI_E_NONE;
}


int hsai_twamp_init_acl_group()
{
    ctc_acl_group_info_t acl_group_info;
    ctc_acl_property_t prop;

    sal_memset(&acl_group_info, 0, sizeof(ctc_acl_group_info_t));
    sal_memset(&prop,0,sizeof(ctc_acl_property_t));

    prop.acl_priority = HSAI_TWAMP_ACL_PRIORITY;
    prop.acl_en = TRUE;
    prop.direction= CTC_INGRESS;
    prop.tcam_lkup_type = CTC_ACL_TCAM_LKUP_TYPE_L3_EXT;
    HSAI_TWAMP_ERROR_RETURN(ctc_global_ctl_set(CTC_GLOBAL_ACL_LKUP_PROPERTY, &prop));

    acl_group_info.type = CTC_ACL_GROUP_TYPE_GLOBAL;
    acl_group_info.key_size = CTC_ACL_KEY_SIZE_NONE;
    acl_group_info.priority = HSAI_TWAMP_ACL_PRIORITY;
    acl_group_info.dir = CTC_INGRESS;
    HSAI_TWAMP_ERROR_RETURN(ctc_acl_create_group(HSAI_TWAMP_ACL_GRP_ID, &acl_group_info));

    return HSAI_E_NONE;
}

int hsai_twamp_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *twamp_module_info = NULL;

    p_twamp_master = (hsai_twamp_master_t *)sal_malloc(sizeof(hsai_twamp_master_t));
    twamp_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_TWAMP_PTR_CHECK(p_twamp_master);
    HSAI_TWAMP_PTR_CHECK(twamp_module_info);

    sal_memset(p_twamp_master, 0, sizeof(hsai_twamp_master_t));
    sal_memset(twamp_module_info, 0, sizeof(hsai_module_info_t));

    HSAI_TWAMP_ERROR_RETURN(ctc_avl_create(&HSAI_TWAMP_CLIENT_TREE, 0, hsai_twamp_light_client_cmp));
    HSAI_TWAMP_ERROR_RETURN(ctc_avl_create(&HSAI_TWAMP_RESPONDER_TREE, 0, hsai_twamp_light_responder_cmp));
    HSAI_TWAMP_ERROR_RETURN(ctc_avl_create(&HSAI_TWAMP_OAM_MEP_TREE, 0, hsai_twamp_light_oam_mep_cmp));
    hsai_twamp_npm_global_config();
    hsai_twamp_init_acl_group();

    twamp_module_info->module = HSAI_MODULE_TWAMP;
    twamp_module_info->data = p_twamp_master;

    hsai_master->module_info[HSAI_MODULE_TWAMP] = twamp_module_info;

    HSAI_MODULE_LOG_DEBUG("hsai twamp master init success!");

    return HSAI_TWAMP_E_NONE;
}
