/*
 * hsai_stub.c - 测试用桩：提供 hsl_sdk_ctc.c 引用的非 packet hsai_* 符号，
 * 让 HSL packet 边界测试可在不依赖真实 hsai 后端/vpp-sdk 的容器里链接。
 * hsai_pkt_* 由 test_hsl_packet_vpp.c 提供 mock。
 */
#include "hsai/hsai.h"
#include "hsai/hsai_laguard.h"

bool hsai_backend_available(void) { return true; }
int hsai_vlan_create(uint16_t vlan) { (void)vlan; return HSAI_STATUS_OK; }
int hsai_vlan_delete(uint16_t vlan) { (void)vlan; return HSAI_STATUS_OK; }
int hsai_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			 uint16_t access_vlan, uint16_t native_vlan,
			 const uint8_t *allow_map)
{ (void)ifindex; (void)enabled; (void)trunk; (void)access_vlan;
  (void)native_vlan; (void)allow_map; return HSAI_STATUS_OK; }
int hsai_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{ (void)vlan; if (exists) *exists = false; if (owned) *owned = false;
  return HSAI_STATUS_OK; }
int hsai_if_port_get(uint32_t ifindex, struct hsai_if_port_info *info)
{ (void)ifindex; (void)info; return HSAI_STATUS_NOTSUP; }
int hsai_if_port_set_admin(uint32_t ifindex, bool up)
{ (void)ifindex; (void)up; return HSAI_STATUS_OK; }
int hsai_if_port_set_mtu(uint32_t ifindex, uint32_t mtu)
{ (void)ifindex; (void)mtu; return HSAI_STATUS_OK; }
int hsai_if_addr_add_del(uint32_t gport, const char *addr, bool is_add, bool del_all)
{ (void)gport; (void)addr; (void)is_add; (void)del_all;
  return HSAI_STATUS_OK; }
int hsai_if_svi_create(uint16_t vlan, uint32_t ifindex, const char *ifname,
		       uint32_t *gport, uint16_t *l3if_id)
{ (void)vlan; (void)ifindex; (void)ifname; (void)gport;
  (void)l3if_id; return HSAI_STATUS_OK; }
int hsai_if_svi_delete(uint16_t vlan) { (void)vlan; return HSAI_STATUS_OK; }
int hsai_if_svi_get(uint16_t vlan, struct hsai_if_svi_info *info)
{ (void)vlan; (void)info; return HSAI_STATUS_NOTSUP; }
int hsai_if_svi_set_admin(uint16_t vlan, bool up)
{ (void)vlan; (void)up; return HSAI_STATUS_OK; }
int hsai_if_svi_add_addr(uint16_t vlan, const char *addr)
{ (void)vlan; (void)addr; return HSAI_STATUS_OK; }
int hsai_if_svi_del_addr(uint16_t vlan, const char *addr)
{ (void)vlan; (void)addr; return HSAI_STATUS_OK; }
int hsai_nbr_add(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		 uint32_t gport, uint8_t flags, uint32_t *arp_id)
{ (void)vrf_id; (void)ip; (void)mac; (void)gport; (void)flags;
  if (arp_id) *arp_id = 0; return HSAI_STATUS_OK; }
int hsai_nbr_update(uint16_t vrf_id, uint32_t ip, const uint8_t mac[6],
		    uint32_t gport)
{ (void)vrf_id; (void)ip; (void)mac; (void)gport; return HSAI_STATUS_OK; }
int hsai_nbr_del(uint16_t vrf_id, uint32_t ip, uint32_t gport)
{ (void)vrf_id; (void)ip; (void)gport; return HSAI_STATUS_OK; }
int hsai_nbr_get(uint16_t vrf_id, uint32_t ip, uint32_t gport, bool *exists)
{ (void)vrf_id; (void)ip; (void)gport; if (exists) *exists = false;
  return HSAI_STATUS_OK; }
int hsai_route_add(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		   uint32_t nh_ip, uint8_t type, uint8_t flags)
{ (void)vrf_id; (void)prefix; (void)len; (void)nh_ip; (void)type;
  (void)flags; return HSAI_STATUS_OK; }
int hsai_route_update(uint16_t vrf_id, uint32_t prefix, uint8_t len,
		      uint32_t nh_ip, uint8_t type, uint8_t flags)
{ (void)vrf_id; (void)prefix; (void)len; (void)nh_ip; (void)type;
  (void)flags; return HSAI_STATUS_OK; }
int hsai_route_add_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			 uint32_t nh_ip, uint8_t type, uint8_t flags,
			 uint32_t gport)
{ (void)vrf_id; (void)prefix; (void)len; (void)nh_ip; (void)type;
  (void)flags; (void)gport; return HSAI_STATUS_OK; }
int hsai_route_update_gport(uint16_t vrf_id, uint32_t prefix, uint8_t len,
			    uint32_t nh_ip, uint8_t type, uint8_t flags,
			    uint32_t gport)
{ (void)vrf_id; (void)prefix; (void)len; (void)nh_ip; (void)type;
  (void)flags; (void)gport; return HSAI_STATUS_OK; }
int hsai_route_del(uint16_t vrf_id, uint32_t prefix, uint8_t len)
{ (void)vrf_id; (void)prefix; (void)len; return HSAI_STATUS_OK; }
int hsai_route_get(uint16_t vrf_id, uint32_t prefix, uint8_t len, bool *exists)
{ (void)vrf_id; (void)prefix; (void)len; if (exists) *exists = false;
  return HSAI_STATUS_OK; }
int hsai_laguard_available(void) { return HSAI_STATUS_NOTSUP; }
int hsai_laguard_module_init(void) { return HSAI_STATUS_OK; }
int hsai_laguard_module_fini(void) { return HSAI_STATUS_OK; }
int hsai_laguard_rule_set(const char *ifname, uint8_t attack, uint8_t enabled,
			  uint16_t actions)
{ (void)ifname; (void)attack; (void)enabled; (void)actions;
  return HSAI_STATUS_OK; }
int hsai_laguard_stats_get(const char *ifname, uint8_t attack, uint64_t *packets)
{ (void)ifname; (void)attack; if (packets) *packets = 0;
  return HSAI_STATUS_OK; }
int hsai_laguard_stats_get_all(uint64_t *packets)
{ if (packets) *packets = 0; return HSAI_STATUS_OK; }
int hsai_laguard_alert_register(hsai_laguard_alert_cb_t cb, void *arg)
{ (void)cb; (void)arg; return HSAI_STATUS_OK; }
int hsai_laguard_alert_poll(void) { return 0; }
const char *hsai_backend_name(void) { return "vpp"; }
