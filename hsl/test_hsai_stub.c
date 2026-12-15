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
{ (void)ifname;
  /* host 测试用确定性假 gport（与 VPP 后端 BVI sw_if_index 无关）。 */
  if (gport) *gport = 0x100u + vlan;
  if (l3if_id) *l3if_id = (uint16_t)vlan;
  (void)ifindex;
  return HSAI_STATUS_OK; }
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

/* ---- ads: hsai_agg_*（linkagg ADK 边界，VPP 边界测试用桩） ---- */
#include "hsai/hsai_agg.h"
int hsai_agg_module_init(void) { return HSAI_STATUS_OK; }
bool hsai_agg_lacp_supported(void) { return false; }
int hsai_agg_group_create_ex(uint8_t tid, uint8_t mode, uint8_t lb,
			     uint8_t *pi, uint32_t *gp)
{ (void)mode; (void)lb; if (pi) *pi = 0;
  /* VPP 后端：gport = bond sw_if_index（测试用确定性值 0x1f00 + tid）。 */
  if (gp) *gp = 0x1f00u + tid;
  return HSAI_STATUS_OK; }
int hsai_agg_group_destroy(uint8_t tid) { (void)tid; return HSAI_STATUS_OK; }
int hsai_agg_group_get(uint8_t tid, struct hsai_agg_group_info *out)
{ (void)tid; if (out) out->tid = tid; return HSAI_STATUS_OK; }
int hsai_agg_group_gport_get(uint8_t tid, uint32_t *g) { (void)tid; if (g) *g = 0; return HSAI_STATUS_OK; }
int hsai_agg_group_set_admin(uint8_t tid, bool up) { (void)tid; (void)up; return HSAI_STATUS_OK; }
int hsai_agg_group_member_port_add(uint8_t tid, uint32_t g) { (void)tid; (void)g; return HSAI_STATUS_OK; }
int hsai_agg_group_member_port_add_ex(uint8_t tid, uint32_t g, bool p, bool l)
{ (void)tid; (void)g; (void)p; (void)l; return HSAI_STATUS_OK; }
int hsai_agg_group_member_port_del(uint8_t tid, uint32_t g) { (void)tid; (void)g; return HSAI_STATUS_OK; }
int hsai_agg_group_replace_ports(uint8_t tid, const uint32_t *g, uint16_t c)
{ (void)tid; (void)g; (void)c; return HSAI_STATUS_OK; }
int hsai_agg_group_get_ports(uint8_t tid, uint32_t *g, uint16_t *c)
{ (void)tid; (void)g; if (c) *c = 0; return HSAI_STATUS_OK; }
int hsai_agg_group_member_dump(uint8_t tid, hsai_agg_member_cb cb, void *a)
{ (void)tid; (void)cb; (void)a; return HSAI_STATUS_OK; }
int hsai_agg_group_mtu_set(uint8_t tid, uint32_t m) { (void)tid; (void)m; return HSAI_STATUS_OK; }
int hsai_agg_group_member_weight_set(uint8_t tid, uint32_t g, uint32_t w)
{ (void)tid; (void)g; (void)w; return HSAI_STATUS_OK; }
int hsai_agg_group_mac_set(uint8_t tid, const uint8_t mac[6]) { (void)tid; (void)mac; return HSAI_STATUS_OK; }
int hsai_agg_group_load_balance_set(uint8_t tid, uint8_t lb) { (void)tid; (void)lb; return HSAI_STATUS_OK; }
int hsai_agg_group_load_balance_get(uint8_t tid, uint8_t *lb) { (void)tid; if (lb) *lb = 0; return HSAI_STATUS_OK; }
int hsai_agg_group_global_load_balance_set(uint8_t lb) { (void)lb; return HSAI_STATUS_OK; }
int hsai_agg_group_global_load_balance_get(uint8_t *lb) { if (lb) *lb = 0; return HSAI_STATUS_OK; }
int hsai_agg_group_get_max_members(uint16_t *m) { if (m) *m = 32; return HSAI_STATUS_OK; }

/* vlan port apply by gport（LAG 接口 switchport，VPP 边界测试桩）。 */
int hsai_vlan_port_apply_gport(uint32_t gport, bool enabled, bool trunk,
			       uint16_t access_vlan, uint16_t native_vlan,
			       const uint8_t *allow_map)
{ (void)gport; (void)enabled; (void)trunk; (void)access_vlan;
  (void)native_vlan; (void)allow_map; return HSAI_STATUS_OK; }
