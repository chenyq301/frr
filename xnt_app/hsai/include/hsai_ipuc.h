#ifndef HSAI_IPUC_H
#define HSAI_IPUC_H

#include "hsai.h"

#define HSAI_IPUC_VRF_TREE (p_ipuc_master->vrf_tree)

#define HSAI_IPUC_MODULE_LOG_DEBUG(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_IPUC, fmt, ##args)

#define HSAI_IPUC_MODULE_LOG_INFO(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_IPUC, fmt, ##args)

#define HSAI_IPUC_MODULE_LOG_WARN(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_IPUC, fmt, ##args)

#define HSAI_IPUC_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_IPUC, fmt, ##args)

#define HSAI_IPUC_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_IPUC_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_IPUC_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_IPUC_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_IPUC_ERROR_DO_NOTHING(op)                                                                                 \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_IPUC_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }

enum hsai_fib_type_e
{
    HSAI_FIB_TYPE_DEFAULT,
    HSAI_FIB_TYPE_SRV6_SR_POLICY,
    HSAI_FIB_TYPE_ECMP,
};
typedef enum hsai_fib_type_e hsai_fib_type_t;

enum hsai_fib_info_flag_e
{
    HSAI_FIB_INFO_FLAG_COPY_TO_CPU = (1U << 0),
    HSAI_FIB_INFO_FLAG_REDIRECT_TO_CPU = (1U << 1),
};
typedef enum hsai_fib_info_flag_e hsai_fib_info_flag_t;

struct hsai_arp_info_s
{
    hsai_ip_ver_t ip_ver;

    union {
        ip_addr_t ipv4_addr;
        ipv6_addr_t ipv6_addr;
    } ip;

    mac_addr_t mac;
    uint32 gport;
    uint16 vlan;
    uint16 vrf;
    uint8_t subif;
};
typedef struct hsai_arp_info_s hsai_arp_info_t;

struct hsai_fib_info_s
{
    hsai_ip_ver_t ip_ver;

    union {
        ip_addr_t ipv4_da;
        ipv6_addr_t ipv6_da;
    } ip_da;

    uint8 mask_len; /** Mask length of destination */

    uint32 flag; /** refer to hsai_fib_info_flag_t */

    uint16 vrf;

    hsai_fib_type_t type;

    union {
        ip_addr_t ipv4_nh_addr;   /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t ipv6_nh_addr; /** nexhotp address.(while loopkup arp entry) */
        ipv6_addr_t bsid;         /** sr policy bsid. if set meaning, this route is to srv6 tunnel. */
    } nh;
};
typedef struct hsai_fib_info_s hsai_fib_info_t;

enum hsai_ipuc_arp_flag_e
{
    HSAI_IPUC_ARP_FLAG_VLAN_L3_INVALID = (1U << 0),
    HSAI_IPUC_ARP_FLAG_PORT_L3_INVALID = (1U << 1),
    HSAI_IPUC_ARP_FLAG_ALREADY_CREATE = (1U << 2),
};
typedef enum hsai_ipuc_arp_flag_e hsai_ipuc_arp_flag_t;

struct hsai_ipuc_arp_entry_s
{
    uint16 arp_id;

    uint32 nexthop_id;

#if 0
#define HSAI_IPUC_ARP_TYPE_PORT 0
#define HSAI_IPUC_ARP_TYPE_VLAN 1
    uint32 type;
#endif

    uint32 flags;

    hsai_arp_info_t arp_info;

    uint32 ecmp_nhid;
};
typedef struct hsai_ipuc_arp_entry_s hsai_ipuc_arp_entry_t;

enum hsai_ipuc_fib_flag_e
{
    HSAI_IPUC_FIB_FLAG_NEXTHOP_INVALID = (1U << 0),
    HSAI_IPUC_FIB_FLAG_COPY_TO_CPU = (1U << 1),
    HSAI_IPUC_FIB_FLAG_REDIRECT_TO_CPU = (1U << 2),
    HSAI_IPUC_FIB_FLAG_ALREADY_CREATE = (1U << 3),
};
typedef enum hsai_ipuc_fib_flag_e hsai_ipuc_fib_flag_t;

struct hsai_ipuc_fib_entry_s
{
    uint32 flags;

    hsai_fib_info_t fib_info;

    uint32 nexthop_id;
    //    void *forward_info; /** if fib is default data is struct hsai_ipuc_arp_entry_s, if fib is sr policy data is
    //    struct hsai_srv6_sr_policy_entry_s*/
};
typedef struct hsai_ipuc_fib_entry_s hsai_ipuc_fib_entry_t;

struct hsai_ipuc_vrf_s
{
    uint16 vrf;
    struct ctc_avl_tree *arp_tree;
    struct ctc_avl_tree *fib_tree;
};
typedef struct hsai_ipuc_vrf_s hsai_ipuc_vrf_t;

struct hsai_ipuc_master_s
{
    struct ctc_avl_tree *vrf_tree;
};
typedef struct hsai_ipuc_master_s hsai_ipuc_master_t;

int hsai_ipuc_module_init(hsai_master_t *hsai_master);

int hsai_ipuc_ipv4_lpm_nexthop_get(uint16 vrf_id, ip_addr_t ip_da, uint32 *nexthop_id);

int hsai_ipuc_ipv6_lpm_nexthop_get(uint16 vrf_id, ipv6_addr_t ip_da, uint32 *nexthop_id);

int hsai_ipuc_arp_ipv4_add(uint16 vrf_id, ip_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport, uint8_t subif);

int hsai_ipuc_arp_ipv4_update(uint16 vrf_id, ip_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport);

int hsai_ipuc_arp_ipv4_del(uint16 vrf_id, ip_addr_t ip_addr);

int hsai_ipuc_arp_ipv6_add(uint16 vrf_id, ipv6_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport, uint8_t subif);

int hsai_ipuc_arp_ipv6_update(uint16 vrf_id, ipv6_addr_t ip_addr, mac_addr_t mac, uint16 vlan_id, uint32 gport);

int hsai_ipuc_arp_ipv6_del(uint16 vrf_id, ipv6_addr_t ip_addr);

int hsai_ipuc_fib_ipv4_default_add(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ip_addr_t nh_ip_addr, uint32 flags);

int hsai_ipuc_fib_ipv4_default_set(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ip_addr_t nh_ip_addr, uint32 flags);

int hsai_ipuc_fib_ipv4_sr_policy_add(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid, uint32 flags);

int hsai_ipuc_fib_ipv4_sr_policy_set(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid, uint32 flags);

int hsai_ipuc_fib_ipv4_del(uint16 vrf_id, ip_addr_t ip_da, uint8 mask_len);

int hsai_ipuc_fib_ipv6_default_add(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_ip_addr,
                                   uint32 flags);

int hsai_ipuc_fib_ipv6_default_set(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_ip_addr,
                                   uint32 flags);

int hsai_ipuc_fib_ipv6_sr_policy_add(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid,
                                     uint32 flags);

int hsai_ipuc_fib_ipv6_sr_policy_set(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len, ipv6_addr_t nh_bsid,
                                     uint32 flags);

int hsai_ipuc_fib_ipv6_del(uint16 vrf_id, ipv6_addr_t ip_da, uint8 mask_len);

int hsai_ip4in6_ip_tunnel_add(ipv6_addr_t bsid, uint32_t *nexthop_id);

int hsai_ip6in6_ip_tunnel_add(ipv6_addr_t bsid, uint32_t *nexthop_id);

int hsai_ip4in6_ip_tunnel_del(ipv6_addr_t bsid);

int hsai_ip6in6_ip_tunnel_del(ipv6_addr_t bsid);

int hsai_ecmp_add(uint32 ecmp_nhid);

int hsai_ecmp_update(uint32 ecmp_nhid, uint32_t nexthop_id);

int hsai_ecmp_del(uint32 ecmp_nhid);

int hsai_ipv4_fib_ecmp_add(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);

int hsai_ipv4_fib_ecmp_del(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len);

int hsai_ipv6_fib_ecmp_add(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);

int hsai_ipv6_fib_ecmp_del(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len);

hsai_ipuc_vrf_t *hsai_ipuc_vrf_entry_search(uint16 vrf_id);

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv4_entry_search(struct ctc_avl_tree *arp_tree, ip_addr_t ip_addr);

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv4_entry_search(struct ctc_avl_tree *fib_tree, ip_addr_t ip_da, uint8 mask_len);

hsai_ipuc_arp_entry_t *hsai_ipuc_arp_ipv6_entry_search(struct ctc_avl_tree *arp_tree, ipv6_addr_t ip_addr);

hsai_ipuc_fib_entry_t *hsai_ipuc_fib_ipv6_entry_search(struct ctc_avl_tree *fib_tree, ipv6_addr_t ip_da,
                                                       uint8 mask_len);

int hsai_ipuc_vrf_dump_all(avl_traversal_fn fn, void *data);

int hsai_ipuc_arp_dump_all(avl_traversal_fn fn, void *data);

int hsai_ipuc_fib_dump_all(avl_traversal_fn fn, void *data);

#endif
