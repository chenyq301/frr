#ifndef XNT_TL_TAPIF_H
#define XNT_TL_TAPIF_H

#include "sal_types.h"

int xnt_tl_tapif_create(int port_index, int vlan);
int xnt_tl_tapif_destroy(int port_index, int vlan);
int xnt_tl_tapif_set_mac_address(int port_index, int vlan, mac_addr_t mac);
int xnt_tl_tapif_add_ip_address(int port_index, int vlan, ip_addr_t ip, uint8 mask_len);
int xnt_tl_tapif_del_ip_address(int port_index, int vlan, ip_addr_t ip, uint8 mask_len);
int xnt_tl_tapif_add_ipv6_address(int port_index, int vlan, ipv6_addr_t ip, uint8 mask_len);
int xnt_tl_tapif_del_ipv6_address(int port_index, int vlan, ipv6_addr_t ip, uint8 mask_len);


#endif