# 函数API手册

本文档主要介绍xnt_tl_api.h中API函数使用时参数配置示例。

## 接口函数API

#### 接口配置

配置接口双工、自协商、速率等信息，会将接口的所有配置更新。

##### 函数API

```c
int xnt_tl_port_config_set(uint8 port_index, xnt_tl_port_config_t *config);
```

##### 使用示例

```c
uint8 port_index;
xnt_tl_port_config_t config;

sal_memset(&config, 0, sizeof(xnt_tl_port_config_t));

port_index = 1;
config.admin_down = FALSE;
config.auto_negotiation = TRUE;
config.duplex_mode = 1;
config.speed = 2;
config.mtu = 1500;
config.stats_en = TRUE;

config.link_mode = XNT_TL_PORT_LINK_MODE_BRIDGE;
config.u.bridge_config.vlan_mode = XNT_TL_VLAN_MODE_TRUNK;
config.u.bridge_config.default_vlan = 10;

HSAI_ERROR_RETURN(xnt_tl_port_config_set(port_index, &config));
```

#### 接口查询

根据port_index信息，返回查询到接口的配置和统计信息。

##### 函数API

```c
int xnt_tl_port_config_get(uint8 port_index, xnt_tl_port_info_t *port_info);
```

##### 使用示例

```c
xnt_tl_port_info_t port_info;
uint8 portindex = 0;
int ret = HSAI_E_NONE;

sal_memset(&port_info, 0, sizeof(xnt_tl_port_info_t));

CTC_CLI_GET_UINT32("port", portindex, argv[0]);

ret = xnt_tl_port_config_get(portindex, &port_info);
if(ret)
{
    ctc_cli_out("xnt api port info get failed! %s\n", ctc_get_error_desc(ret));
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
```

## vlan函数API

#### vlan成员口添加

##### 函数API

```c
int xnt_tl_vlan_member_add(uint16 vlan, uint8 port_index);
```

##### 使用示例

```c
xnt_tl_vlan_member_add(10, 1);
```

#### vlan成员口删除

##### 函数API

```c
int xnt_tl_vlan_member_del(uint16 vlan, uint8 port_index);
```

##### 使用示例

```c
xnt_tl_vlan_member_del(10, 1);
```

#### 使能vlan三层转发功能

使能vlan的三层转发后，vlan可用于路由的创建

##### 函数API

```c
int xnt_tl_vlan_if_l3_enable(uint16 vlan, uint8 vrf);
```

##### 使用示例

```c
xnt_tl_vlan_if_l3_enable(10, 0);
```

#### 关闭vlan三层转发功能

##### 函数API

```c
int xnt_tl_vlan_if_l3_disable(uint16 vlan);
```

##### 使用示例

```c
xnt_tl_vlan_if_l3_disable(10);
```

#### vlan成员口查询

##### 函数API

```c
int xnt_tl_vlan_member_get(uint16 vlan, xnt_tl_vlan_info_t* vlan_info);
```

##### 使用示例

```c
xnt_tl_vlan_info_t vlan_info;
uint16 vlan_id;
int ret = HSAI_E_NONE;

sal_memset(&vlan_info, 0, sizeof(xnt_tl_vlan_info_t));

CTC_CLI_GET_UINT16("vlan", vlan_id, argv[0]);

ret = xnt_tl_vlan_member_get(vlan_id, &vlan_info);
if(ret)
{
    ctc_cli_out("xnt api vlan info get failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
ctc_cli_out("-------------------------------------------------------------------\n");
ctc_cli_out("vlan id: %d l3-switch_en: %s\n", vlan_id, vlan_info.l3_switch_en?"true":"false");
ctc_cli_out("vlan member: ");
for(int i = 0; i < vlan_info.member_port_cnt; i++)
{
    ctc_cli_out("%d, ", vlan_info.member_port[i]);
}
ctc_cli_out("\n");
ctc_cli_out("-------------------------------------------------------------------\n");

```



## **VLAN**子接口函数API

#### **VLAN**子接口添加

##### **函数API**

```c
int xnt_tl_subif_add (uint8_t port_index, uint16_t vlan, uint8_t vrf_id);
```

##### **使用示例**

```c
xnt_tl_subif_add(1, 100, 0)
```



#### **VLAN**子接口删除

##### **函数API**

```c
int xnt_tl_subif_del(uint8_t port_index, uint16_t vlan, uint8_t vrf_id);
```

##### **使用示例**

```c
xnt_tl_subif_del(1, 100, 0)
```



#### **VLAN**子接口IPv4地址添加/删除

##### **函数API**

```c
int xnt_tl_subif_ip_add_del(int8_t port_index, ip_addr_t ip_addr, uint16_t vlan, uint8 vrf_id, bool enable);
```

##### **使用示例**

```c
//添加
xnt_tl_subif_ip_add_del(1, 10.11.12.1, 100, 0, TRUE);
//删除
xnt_tl_subif_ip_add_del(1, 10.11.12.1, 100, 0, FALSE);
```



#### **VLAN**子接口IPv6地址添加/删除

##### **函数API**

```c
int xnt_tl_subif_ipv6_add_del (int8_t port_index, ipv6_addr_t ip_addr, uint16_t vlan, uint8 mask_len,uint8 vrf_id, bool enable);
```

##### **使用示例**

```c
//添加
xnt_tl_subif_ipv6_add_del(2, 2002::1, 200, 64, 0, TRUE);
//删除
xnt_tl_subif_ipv6_add_del(2, 2002::1, 200, 64, 0, FALSE);
```



#### **VLAN**子接口查看

##### **函数API**

```c
int xnt_tl_subif_get(uint8_t port_index, uint16_t vlan, xnt_tl_subif_l3if_t *subif);
```

##### **使用示例**

```c
xnt_tl_subif_l3if_t subif_info; 
uint16 vlan; 
uint32 port_index; 
int ret = HSAI_E_NONE; 

sal_memset(&subif_info, 0, sizeof(xnt_tl_subif_l3if_t)); 

CTC_CLI_GET_UINT8("port_index", port_index, argv[0]); 
CTC_CLI_GET_UINT16("vlan", vlan, argv[1]); 

ret = xnt_tl_subif_get(port_index, vlan, &subif_info); 
if(ret && CTC_E_NOT_EXIST == ret) 
{ 
	ctc_cli_out("Subif member: 0\n"); 
	return CLI_SUCCESS; 
}
else 
{ 
	ctc_cli_out("%% subif show failed! %s\n", ctc_get_error_desc(ret)); 
	return CLI_ERROR; 
}

ctc_cli_out("L3if type: Sub interface \n"); 
ctc_cli_out("Vlan: %d \n", subif_info.vlan_id); 
ctc_cli_out("Gport: 0x%x \n", subif_info.gport); 
ctc_cli_out("Get l3if id: %d \n", subif_info.l3ifid); 

return CLI_SUCCESS;
```



## 路由函数API

#### ipv4 arp添加

##### 函数API

```c
int xnt_tl_ipv4_arp_add(xnt_tl_ipv4_arp_entry_t *arp);
```

##### 使用示例

```c
xnt_tl_ipv4_arp_entry_t arp;

sal_memset(&arp, 0, sizeof(xnt_tl_ipv4_arp_entry_t));

CTC_CLI_GET_IPV4_ADDRESS("ip da", arp.ip_addr, "1.2.3.4");
CTC_CLI_GET_MAC_ADDRESS("mac", arp.mac, "aaaa.aaaa.aaaa");
arp.vlan = 10;
arp.vrf = 0;
arp.port_index = 1;

HSAI_ERROR_RETURN(xnt_tl_ipv4_arp_add(&arp));
```

#### ipv4 arp删除

##### 函数API

```c
int xnt_tl_ipv4_arp_del(ip_addr_t ip_addr, uint8 vrf_id);
```

##### 使用示例

```c
ip_addr_t ip_addr;

CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_addr, "1.2.3.4");

HSAI_ERROR_RETURN(xnt_tl_ipv4_arp_del(ip_addr, 0));
```

#### ipv4 arp查询

##### 函数API

```c
int xnt_tl_ipv4_arp_get(xnt_tl_ipv4_arp_entry_t *arp);
int xnt_tl_ipv4_arp_gets(xnt_tl_ipv4_arp_entry_t *arp, uint32 *count);
```

##### 使用示例

get

```c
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
    ctc_cli_out("xnt api arp info get failed! %s\n", ctc_get_error_desc(ret));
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
```

gets

```c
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
    ctc_cli_out("xnt api arp info get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_ipv4_arp_gets(arp, &count);
if(ret)
{
    ctc_cli_out("xnt api arp info get failed! %s\n", ctc_get_error_desc(ret));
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
    ctc_cli_out("-------------------------------------------------------------------\n");
}

sal_free(arp);
```

#### ipv4 fib添加

##### 函数API

```c
int xnt_tl_ipv4_fib_add(xnt_tl_ipv4_fib_entry_t *fib);
```

##### 使用示例

```c

xnt_tl_ipv4_fib_entry_t fib;

sal_memset(&fib, 0, sizeof(xnt_tl_ipv4_fib_entry_t));

CTC_CLI_GET_IPV4_ADDRESS("ip da", fib.ip_da, "1.2.3.0");
fib.masklen = 24;
fib.vrf = 0;

fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
CTC_CLI_GET_IPV4_ADDRESS("nh addr", fib.u.nh_addr, "10.10.10.10");

HSAI_ERROR_RETURN(xnt_tl_ipv4_fib_add(&fib));
```

##### ipv4 fib删除

##### 函数API

```c
int xnt_tl_ipv4_fib_del(uint8 vrf, ip_addr_t ip_da, uint8 mask_len);
```

##### 使用示例

```c
ip_addr_t ip_da;

CTC_CLI_GET_IPV4_ADDRESS("ip da", ip_da, "1.2.3.0");

HSAI_ERROR_RETURN(xnt_tl_ipv4_fib_del(0, ip_da, 24);
```

#### ipv4 fib查询

##### 函数API

```c
int xnt_tl_ipv4_fib_get(xnt_tl_ipv4_fib_entry_t *fib);
int xnt_tl_ipv4_fib_gets(xnt_tl_ipv4_fib_entry_t *fib, uint32 *count);
```

##### 使用示例

get

```c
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
    ctc_cli_out("xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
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
else
{
    ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                fib.u.bsid[0], 
                fib.u.bsid[1], 
                fib.u.bsid[2], 
                fib.u.bsid[3]);
}

```

gets

```c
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
    ctc_cli_out("xnt api fib info get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_ipv4_fib_gets(fib, &count);
if(ret)
{
    ctc_cli_out("xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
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
    else
    {
        ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                    fib[i].u.bsid[0], 
                    fib[i].u.bsid[1], 
                    fib[i].u.bsid[2], 
                    fib[i].u.bsid[3]);
    }
    ctc_cli_out("-------------------------------------------------------------------\n");
}

sal_free(fib);

```



#### ipv6 ndp添加

##### 函数API

```c
int xnt_tl_ipv6_ndp_add(xnt_tl_ipv6_ndp_entry_t *ndp);
```

##### 使用示例

```c
xnt_tl_ipv6_ndp_entry_t ndp;

sal_memset(&ndp, 0, sizeof(xnt_tl_ipv6_ndp_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ndp.ipv6_addr, "2000::1");

sal_memcpy(ndp.mac, payload[i].mac, sizeof(mac_addr_t));
ndp.vrf = 0;
ndp.vlan = 10;
ndp.port_index = 1;

HSAI_ERROR_RETURN(xnt_tl_ipv6_ndp_add(&ndp));
```

#### ipv6 ndp删除

##### 函数API

```c
int xnt_tl_ipv6_ndp_del(uint8 vrf_id, ipv6_addr_t ip_addr);
```

##### 使用示例

```c
ipv6_addr_t ip_addr;

CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ip_addr, "2000::1");

HSAI_ERROR_RETURN(0, ip_addr));
```

#### ipv6 ndp查询

##### 函数API

```
int xnt_tl_ipv6_ndp_get(xnt_tl_ipv6_ndp_entry_t *ndp);
int xnt_tl_ipv6_ndp_gets(xnt_tl_ipv6_ndp_entry_t *ndp, uint32 *count);
```

##### 使用示例

get

```c
xnt_tl_ipv6_ndp_entry_t ndp;
int ret = HSAI_E_NONE;

sal_memset(&ndp, 0, sizeof(xnt_tl_ipv4_arp_entry_t));

CTC_CLI_GET_UINT8_RANGE("vrfid", ndp.vrf, argv[0], 0, CTC_MAX_UINT8_VALUE);
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", ndp.ipv6_addr, argv[1]);

ret = xnt_tl_ipv6_ndp_get(&ndp);
if(ret)
{
    ctc_cli_out("xnt api ndp info get failed! %s\n", ctc_get_error_desc(ret));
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
```

gets

```c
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
    ctc_cli_out("xnt api ndp info get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_ipv6_ndp_gets(ndp, &count);
if(ret)
{
    ctc_cli_out("xnt api ndp info get failed! %s\n", ctc_get_error_desc(ret));
    sal_free(ndp);
    return CLI_ERROR;
}

ctc_cli_out("ndp count: %d\n", count);
for(int i = 0; i < count; i++)
{
    ctc_cli_out("arp entry vrf: %d, ip da: %08X:%08X:%08X:%08X\n", ndp[i].vrf, 
                ndp[i].ipv6_addr[3], 
                ndp[i].ipv6_addr[2], 
                ndp[i].ipv6_addr[1], 
                ndp[i].ipv6_addr[0]);
    ctc_cli_out("port-index: %d vlan: %d mac: %02X%02X.%02X%02X.%02X%02X\n", ndp[i].port_index, ndp[i].vlan, 
                ndp[i].mac[0], 
                ndp[i].mac[1], 
                ndp[i].mac[2], 
                ndp[i].mac[3], 
                ndp[i].mac[4], 
                ndp[i].mac[5]);
    ctc_cli_out("-------------------------------------------------------------------\n");
}

```

#### ipv6 fib添加

##### 函数API

```c
int xnt_tl_ipv6_fib_add(xnt_tl_ipv6_fib_entry_t *fib);
```

##### 使用示例

```c
xnt_tl_ipv6_fib_entry_t fib;

sal_memset(&fib, 0, sizeof(xnt_tl_ipv6_fib_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip addr", fib.ipv6_da, "2001::1");
fib.masklen = 64;
fib.vrf = 0;

fib.type = XNT_TL_FIB_ENTRY_TYPE_DEFAULT;
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip addr", fib.u.nh_addr, "2000::1");

HSAI_ERROR_RETURN(xnt_tl_ipv6_fib_add(&fib));
```

#### ipv6 fib删除

##### 函数API

```c
int xnt_tl_ipv6_fib_del(uint8 vrf, ipv6_addr_t ipv6_da, uint8 mask_len);
```

##### 使用示例

```c
ipv6_addr_t ipv6_da;

CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip addr", ipv6_da, "2001::1");

HSAI_ERROR_RETURN(xnt_tl_ipv6_fib_del(0, ipv6_da, 64);
```

#### ipv6 fib查询

##### 函数API

```c
int xnt_tl_ipv6_fib_get(xnt_tl_ipv6_fib_entry_t *fib);
int xnt_tl_ipv6_fib_gets(xnt_tl_ipv6_fib_entry_t *fib, uint32 *count);
```

##### 使用示例

get

```c
xnt_tl_ipv6_fib_entry_t fib;
int ret = HSAI_E_NONE;

sal_memset(&fib, 0, sizeof(xnt_tl_ipv6_fib_entry_t));

CTC_CLI_GET_UINT8_RANGE("vrfid", fib.vrf, argv[0], 0, CTC_MAX_UINT8_VALUE);
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", fib.ipv6_da, argv[1]);
CTC_CLI_GET_UINT8_RANGE("mask", fib.masklen, argv[2], 0, CTC_MAX_UINT8_VALUE);

ret = xnt_tl_ipv6_fib_get(&fib);
if(ret)
{
    ctc_cli_out("xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

ctc_cli_out("fib entry vrf: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d\n", fib.vrf, 
            fib.ipv6_da[3], 
            fib.ipv6_da[2], 
            fib.ipv6_da[1], 
            fib.ipv6_da[0],
            fib.masklen);
if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib.type)
{
    ctc_cli_out("type: default-route, nh addr: %08X:%08X:%08X:%08X\n", 
                fib.u.nh_addr[3], 
                fib.u.nh_addr[2], 
                fib.u.nh_addr[1], 
                fib.u.nh_addr[0]);
}
else
{
    ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                fib.u.bsid[0], 
                fib.u.bsid[1], 
                fib.u.bsid[2], 
                fib.u.bsid[3]);
}

```

gets

```c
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
    ctc_cli_out("xnt api fib info get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_ipv6_fib_gets(fib, &count);
if(ret)
{
    ctc_cli_out("xnt api fib info get failed! %s\n", ctc_get_error_desc(ret));
    sal_free(fib);
    return CLI_ERROR;
}

ctc_cli_out("fib count: %d\n", count);
for(int i = 0; i < count; i++)
{
    ctc_cli_out("fib entry vrf: %d, ip da: %08X:%08X:%08X:%08X, mask len: %d\n",fib[i].vrf, 
            fib[i].ipv6_da[3], 
            fib[i].ipv6_da[2], 
            fib[i].ipv6_da[1], 
            fib[i].ipv6_da[0],
            fib[i].masklen);
    if(XNT_TL_FIB_ENTRY_TYPE_DEFAULT == fib[i].type)
    {
        ctc_cli_out("type: default-route, nh addr: %08X:%08X:%08X:%08X\n", 
                    fib[i].u.nh_addr[3], 
                    fib[i].u.nh_addr[2], 
                    fib[i].u.nh_addr[1], 
                    fib[i].u.nh_addr[0]);
    }
    else
    {
        ctc_cli_out("type: sr policy route, nh bsid: %08X:%08X:%08X:%08X\n", 
                    fib[i].u.bsid[0], 
                    fib[i].u.bsid[1], 
                    fib[i].u.bsid[2], 
                    fib[i].u.bsid[3]);
    }
    ctc_cli_out("-------------------------------------------------------------------\n");
}

sal_free(fib);

```

## srv6函数API

#### srv6 sid添加

##### 函数API

```c
int xnt_tl_srv6_sid_entry_add(xnt_tl_srv6_sid_entry_t *sid_entry);
```

##### 使用示例

```c
xnt_tl_srv6_sid_entry_t sid_entry;

sal_memset(&sid_entry, 0, sizeof(xnt_tl_srv6_sid_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid_entry.sid, "2000::1");

CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid mask", sid_entry.sid_mask, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
sid_entry.port_index = 1;
sid_entry.vrf = 0;
sid_entry.strip_segment_len = 0;
sid_entry.type = XNT_TL_SRV6_SID_TYPE_END_DT4;


HSAI_ERROR_RETURN(xnt_tl_srv6_sid_entry_add(&sid_entry));
```

#### srv6 sid删除

##### 函数API

```c
int xnt_tl_srv6_sid_entry_del(ipv6_addr_t sid, ipv6_addr_t sid_mask);
```

##### 使用示例

```c
ipv6_addr_t sid;
ipv6_addr_t sid_mask;

CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid, "2000::1");

CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid mask", sid_mask, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");

HSAI_ERROR_RETURN(xnt_tl_srv6_sid_entry_del(sid, sid_mask));
```

#### srv6 sid查询

##### 函数API

```c
int xnt_tl_srv6_sid_entry_get(xnt_tl_srv6_sid_entry_t *sid_entry);
int xnt_tl_srv6_sid_entry_gets(xnt_tl_srv6_sid_entry_t *sid_entry, uint32 *count);
```

##### 使用示例

get

```c
int ret = HSAI_E_NONE;
xnt_tl_srv6_sid_entry_t sid_entry;

sal_memset(&sid_entry, 0, sizeof(xnt_tl_srv6_sid_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid", sid_entry.sid, argv[0]);
CTC_CLI_GET_IPV6_ADDRESS_HTONL("sid-mask", sid_entry.sid_mask, argv[1]);

ret = xnt_tl_srv6_sid_entry_get(&sid_entry);
if(ret)
{
    ctc_cli_out("xnt api sid entry get failed! %s\n", ctc_get_error_desc(ret));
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

ctc_cli_out("sid type: %d,ipv4 adjacent: %d.%d.%d.%d, ipv6 adjacent: %08X:%08X:%08X:%08X, port-index: %d, vrf: %d, strip segment len: %d\n",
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
            sid_entry.vrf,
            sid_entry.strip_segment_len);

```

gets

```c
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
    ctc_cli_out("xnt api sid entry get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_srv6_sid_entry_gets(sid_entry, &count);
if(ret)
{
    ctc_cli_out("xnt api sid entry get failed! %s\n", ctc_get_error_desc(ret));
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

    ctc_cli_out("sid type: %d,ipv4 adjacent: %d.%d.%d.%d, ipv6 adjacent: %08X:%08X:%08X:%08X, port-index: %d, vrf: %d, strip segment len: %d\n",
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
    sid_entry[i].vrf,
    sid_entry[i].strip_segment_len);
}

sal_free(sid_entry);

```



#### srv6 sr policy添加

##### 函数API

```c
int xnt_tl_srv6_sr_policy_entry_add(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
```

##### 使用示例

```c
xnt_tl_srv6_sr_policy_entry_t sr_policy_entry;

sal_memset(&sr_policy_entry, 0, sizeof(xnt_tl_srv6_sr_policy_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", sr_policy_entry.bsid, "2000::1");
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", sr_policy_entry.ip_da, "2400::1");
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip sa", sr_policy_entry.ip_sa, "2300::1");

sr_policy_entry.segment_list_len = 0;

HSAI_ERROR_RETURN(xnt_tl_srv6_sr_policy_entry_add(&sr_policy_entry));
```

#### srv6 sr policy删除

##### 函数API

```c
int xnt_tl_srv6_sr_policy_entry_del(ipv6_addr_t bsid);
```

##### 使用示例

```c
ipv6_addr_t bsid;

CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", bsid, "2000::1");

HSAI_ERROR_RETURN(xnt_tl_srv6_sr_policy_entry_del(bsid));
```

#### srv6 sr policy查询

##### 函数API

```c
int xnt_tl_srv6_sr_policy_entry_get(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
int xnt_tl_srv6_sr_policy_entry_gets(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry, uint32 *count);
```

##### 使用示例

get

```c
int ret = HSAI_E_NONE;
xnt_tl_srv6_sr_policy_entry_t sr_policy_entry;

sal_memset(&sr_policy_entry, 0, sizeof(xnt_tl_srv6_sr_policy_entry_t));

CTC_CLI_GET_IPV6_ADDRESS_HTONL("bsid", sr_policy_entry.bsid, argv[0]);

ret = xnt_tl_srv6_sr_policy_entry_get(&sr_policy_entry);
if(ret)
{
    ctc_cli_out("xnt api sr policy entry get failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

ctc_cli_out("sr policy bsid: %08X:%08X:%08X:%08X\n", 
            sr_policy_entry.bsid[0],
            sr_policy_entry.bsid[1],
            sr_policy_entry.bsid[2],
            sr_policy_entry.bsid[3]);

ctc_cli_out("segment list len: %d, ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list:["
            "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, "
            "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X]", 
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

```

gets

```c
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
    ctc_cli_out("xnt api sr policy entry get failed! not memory!\n");
    return CLI_ERROR;
}

ret = xnt_tl_srv6_sr_policy_entry_gets(sr_policy_entry, &count);
if(ret)
{
    ctc_cli_out("xnt api sr policy entry get failed! %s\n", ctc_get_error_desc(ret));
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
    
    ctc_cli_out("ip da: %08X:%08X:%08X:%08X, ip sa: %08X:%08X:%08X:%08X, segment list len: %d, segment list:["
                "%08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, %08X:%08X:%08X:%08X, "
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

}

sal_free(sr_policy_entry);
```



## BFD函数API

#### 创建BFD会话

##### **函数API**

```c
int xnt_tl_bfd_ipv6_session_add(xnt_tl_ipv6_bfd_session_t *session_info)
```

##### **使用示例**

```c
int ret = HSAI_E_NONE;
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

session_info.bfd_src_port = 49153;
session_info.local_discr = 12;
session_info.remote_discr = 14;
session_info.vrf_id = 0;

CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip sa", session_info.ipv6_sa, argv[3]);
CTC_CLI_GET_IPV6_ADDRESS_HTONL("ip da", session_info.ipv6_da, argv[4]);

HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_SESSION_EN);
HSAI_SET_FLAG(session_info.remote_flag, XNT_TL_BFD_REMOTE_FLAG_SESSION_EN);
HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_CC_EN);
HSAI_SET_FLAG(session_info.local_flag, XNT_TL_BFD_LOCAL_FLAG_IP_SINGLE_HOP);

ret = xnt_tl_bfd_ipv6_session_add(&session_info);
if(ret)
{
    ctc_cli_out("%% bfd ipv6 session add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### BFD更新

##### **函数API**

```c
int xnt_tl_bfd_ipv6_session_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info)
int xnt_tl_bfd_ipv6_session_frr_set(xnt_tl_ipv6_bfd_session_update_t *session_update_info)
```

##### **使用示例**

session_set

```c
uint32 ret = HSAI_E_NONE;
uint8 index = 0;
xnt_tl_ipv6_bfd_session_update_t session_update_info;

sal_memset(&session_update_info, 0, sizeof(xnt_tl_ipv6_bfd_session_update_t));

session_update_info.is_local = TRUE;

CTC_CLI_GET_UINT32("local-discr", session_update_info.local_discr, argv[0]);

session_update_info.update_type = XNT_TL_BFD_LOCAL_UPDATE_TYPE_SESSION_EN;
session_update_info.update_value = 1;

ret = xnt_tl_bfd_ipv6_session_set(&session_update_info);
if(ret)
{
    ctc_cli_out("%% bfd ipv6 session set failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```

session_frr_set

```c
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
```



#### BFD会话删除

##### **函数API**

```c
int xnt_tl_bfd_ipv6_session_del(uint32 local_discr)
```

##### **使用示例**

```c
uint32 local_discr;
uint32 ret = HSAI_E_NONE;

CTC_CLI_GET_UINT32("local discr", local_discr, argv[0]);

ret = xnt_tl_bfd_ipv6_session_del(local_discr);
if(ret)
{
    ctc_cli_out("%% bfd ipv6 session del failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



## qos函数API

```c
/*
    qos domain 模板创建
*/
int xnt_tl_qos_domain_add(xnt_tl_qos_domain_map_t *domain);
int xnt_tl_qos_domain_del(uint8 domain_id);
/*
    在接口 应用 qos domain 模板 和 qos 工作类型(cos/dscp)
*/
int xnt_tl_qos_port_set(uint8 port_index, uint32 domain_id, xnt_tl_qos_trust_type_t type);
```

#### qos流丢弃模板的创建

##### 函数API

```c
int32 xnt_tl_qos_wred_profile_add (xnt_tl_qos_wred_profile_t *wred_profile);
```

##### 使用示例

```c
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
        ctc_cli_out ("add wred profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```

#### qos流丢弃模板的删除

##### 函数API

```c
int32 xnt_tl_qos_wred_profile_del (char *profile_name);
```

##### 使用示例

```c
	int32 ret = 0;

    ret = xnt_tl_qos_wred_profile_del (argv[0]);
    if (ret)
    {
        ctc_cli_out ("del wred profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```

#### qos流丢弃模板参数的读取

##### 函数API

```c
int32 xnt_tl_qos_wred_profile_get (xnt_tl_qos_wred_profile_t *wred_profile);
```

##### 使用示例

```c
    xnt_tl_qos_wred_profile_t profile;
    int32 ret = 0;

    sal_memset (&profile, 0, sizeof (hsai_qos_wred_profile_t));
    sal_strncpy (profile.profile_name, argv[0], XNT_TL_MAX_PROFILE_NAME_STR_LEN - 1);

    ret = xnt_tl_qos_wred_profile_get (&profile);
    if (ret)
    {
        ctc_cli_out ("get wred profile Failed!\n");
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
```

#### qos流队列模板的创建

##### 函数API

```c
int32 xnt_tl_qos_queue_profile_add (char *profile_name);
```

##### 使用示例

```c
    int32 ret = 0;

    ret = xnt_tl_qos_queue_profile_add (argv[0]);
    if (ret)
    {
        ctc_cli_out ("create queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```
#### qos流队列模板参数的设置

##### 函数API

```c
int32 xnt_tl_qos_queue_profile_set (char *profile_name, uint8_t queue_id, xnt_tl_qos_queue_info_t *queue_cfg);
```

##### 使用示例

```c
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
        ctc_cli_out ("set queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```
#### qos流队列模板的删除

##### 函数API

```c
int32 xnt_tl_qos_queue_profile_del (char *profile_name);
```

##### 使用示例

```c
    int32 ret = 0;

    ret = xnt_tl_qos_queue_profile_del (argv[0]);
    if (ret)
    {
        ctc_cli_out ("del queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```
#### qos流队列模板信息的读取

##### 函数API

```c
int32 xnt_tl_qos_queue_profile_get (xnt_tl_qos_flow_queue_profile_t *queue_profile);
```

##### 使用示例

```c
    xnt_tl_qos_flow_queue_profile_t flow_queue;
    int32 ret = 0;
    uint8 i = 0;

    sal_memset (&flow_queue, 0, sizeof (xnt_tl_qos_flow_queue_profile_t));
    sal_strncpy (flow_queue.profile_name, argv[0], HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

    ret = xnt_tl_qos_queue_profile_get (&flow_queue);
    if (ret)
    {
        ctc_cli_out ("show queue profile Failed!\n");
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
```

#### qos接口应用流队列模板

##### 函数API

```c
int32 xnt_tl_qos_port_queue_apply_profile (uint8_t port_index, char *profile_name);
```

##### 使用示例

```c
    uint8 port_index = 0;
    int32 ret = 0;

    CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_apply_profile (port_index, argv[1]);
    if (ret)
    {
        ctc_cli_out ("apply port queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```

#### qos接口取消应用流队列模板

##### 函数API

```c
int32 xnt_tl_qos_port_queue_unapply_profile (uint8_t port_index);
```

##### 使用示例

```c
    uint8 port_index = 0;
    int32 ret = 0;

    CTC_CLI_GET_UINT8 ("port-index", port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_unapply_profile (port_index);
    if (ret)
    {
        ctc_cli_out ("unapply port queue profile Failed!\n");
        return CLI_ERROR;
    }

    return CLI_SUCCESS;
```

#### qos接口应用流队列模板信息的读取

##### 函数API

```c
int32 xnt_tl_qos_port_queue_apply_info_get (xnt_tl_qos_port_queue_t *port_queue);
```

##### 使用示例

```c
    xnt_tl_qos_port_queue_t port_queue;
    int32 ret = 0;

    sal_memset (&port_queue, 0, sizeof (xnt_tl_qos_port_queue_t));

    CTC_CLI_GET_UINT8 ("port-index", port_queue.port_index, argv[0]);

    ret = xnt_tl_qos_port_queue_apply_info_get (&port_queue);
    if (ret)
    {
        ctc_cli_out ("get port queue profile Failed!\n");
        return CLI_ERROR;
    }

    ctc_cli_out ("===============================================\n");
    ctc_cli_out ("port Index: %-20d\n", port_queue.port_index);
    ctc_cli_out ("queue Profile: %-20s\n", port_queue.queue_profile_name);

    return CLI_SUCCESS;
```



## ACL函数API

#### 流量策略添加

##### **函数API**

```c
int32 xnt_tl_qos_flow_policer_add(xnt_tl_qos_policer_t *qos_policer)
```

##### **使用示例**

```c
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
```

​	

#### 流量策略删除

##### **函数API**

```c
int32 xnt_tl_qos_flow_policer_del(xnt_tl_qos_policer_t *qos_policer)
```

##### **使用示例**

```c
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
```

​	

#### **流量策略显示**

##### **函数API**

```c
int32 xnt_tl_qos_flow_policer_get(xnt_tl_qos_policer_t *qos_policer)
```

##### **使用示例**

```c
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
```

​	

#### **ACL应用流量策略**

##### **函数API**

```c
int xnt_tl_acl_action_field_flow_policer_add(uint32 entry_id, uint16_t policer_id)
```

##### **使用示例**

```c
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
```

​	

#### **ACL取消应用流量策略**

##### **函数API**

```c
int xnt_tl_acl_action_field_flow_policer_del(uint32 entry_id)
```

##### **使用示例**

```c
int32 ret = CLI_SUCCESS;
uint32 entry_id = 0;

CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);

ret = xnt_tl_acl_action_field_flow_policer_del(entry_id);
if (ret)
{
    ctc_cli_out ("%% del flow policer acl entry action field flow policer Failed!\n");
    return CLI_ERROR;
}
```



#### 添加ACL(匹配IPv4报文的IP或端口等执行对应的动作)

##### **函数API**

```c
int xnt_tl_acl_add(xnt_tl_acl_info_t *u_info)
```

##### **使用示例**

```c
xnt_tl_acl_info_t acl_info;
int32 ret = HSAI_E_NONE;

sal_memset(&acl_info, 0, sizeof(xnt_tl_acl_info_t));

acl_info.acl_group_info.group_id = 1001;    
acl_info.acl_group_info.dir = XNT_TL_INGRESS;
acl_info.acl_group_info.type = XNT_TL_ACL_GROUP_TYPE_IPV4;
acl_info.acl_group_info.no_class_flag = 1;

acl_info.acl_entry_info.key.type = XNT_TL_ACL_KEY_IPV4;

acl_info.acl_entry_info.key.u.ipv4_key.dscp = 36;
acl_info.acl_entry_info.key.u.ipv4_key.dscp_mask = 0x3f;

HSAI_SET_FLAG(acl_info.acl_entry_info.action.flag, XNT_TL_ACL_ACTION_FLAG_DISCARD);

ret = xnt_tl_acl_add(&acl_info);
if(ret)
{
    ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 添加ACL(匹配IPv6报文的IP或端口等执行对应的动作)

##### **函数API**

```c
int xnt_tl_acl_add(xnt_tl_acl_info_t *u_info)
```

##### **使用示例**

```c
xnt_tl_acl_info_t acl_info;
uint32 index = 0xFF;
int32 ret = HSAI_E_NONE;
ipv6_addr_t ipv6_address;
uint8 port_index;
uint8 dscp;
uint8 dscp_mask;
uint32 policy_id;
uint32 group_pri = 0;

sal_memset(&acl_info, 0, sizeof(xnt_tl_acl_info_t));
sal_memset(&ipv6_address, 0, sizeof(ipv6_addr_t));

acl_info.acl_group_info.group_id = 1001;
acl_info.acl_group_info.dir = XNT_TL_BOTH_DIRECTION;
acl_info.acl_group_info.type = XNT_TL_ACL_GROUP_TYPE_IPV6;
acl_info.acl_group_info.no_class_flag = 1;

index = CTC_CLI_GET_ARGC_INDEX("ipv6-sa");
if (INDEX_VALID(index))
{
    CTC_CLI_GET_IPV6_ADDRESS("ip-sa", ipv6_address, argv[index + 1]);
    acl_info.acl_entry_info.key.u.ipv6_key.ip_sa[0] = sal_htonl(ipv6_address[0]);
    acl_info.acl_entry_info.key.u.ipv6_key.ip_sa[1] = sal_htonl(ipv6_address[1]);
    acl_info.acl_entry_info.key.u.ipv6_key.ip_sa[2] = sal_htonl(ipv6_address[2]);
    acl_info.acl_entry_info.key.u.ipv6_key.ip_sa[3] = sal_htonl(ipv6_address[3]);
    if CLI_CLI_STR_EQUAL("host", index + 2)
    {
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[0] = 0xFFFFFFFF;
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[1] = 0xFFFFFFFF;
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[2] = 0xFFFFFFFF;
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[3] = 0xFFFFFFFF;
    }
    else
    {
        CTC_CLI_GET_IPV6_ADDRESS("ip-sa-mask", ipv6_address, argv[index + 2]);
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[0] = sal_htonl(ipv6_address[0]);
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[1] = sal_htonl(ipv6_address[1]);
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[2] = sal_htonl(ipv6_address[2]);
        acl_info.acl_entry_info.key.u.ipv6_key.ip_sa_mask[3] = sal_htonl(ipv6_address[3]);
    }
    HSAI_SET_FLAG(acl_info.acl_entry_info.key.u.ipv6_key.flag, XNT_TL_ACL_IPV6_KEY_FLAG_IP_SA);
}

acl_info.acl_entry_info.key.type = XNT_TL_ACL_KEY_IPV6;

if(0 == sal_strcmp("policy-id", argv[index + 1]))
{
    CTC_CLI_GET_UINT32("policy-id", policy_id, argv[index + 2]);
    acl_info.acl_entry_info.action.policy_id = policy_id;
    HSAI_SET_FLAG(acl_info.acl_entry_info.action.flag, XNT_TL_ACL_ACTION_FLAG_REDIRECT_POLICY);
}

ret = xnt_tl_acl_add(&acl_info);
if(ret)
{
    ctc_cli_out("%% xnt api acl add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 端口使能/去使能ACL

##### **函数API**

```c
int xnt_tl_acl_port_ipv4_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t no_class_flag, uint8_t class_id)
int xnt_tl_acl_port_ipv4_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t no_class_flag)
int xnt_tl_acl_port_ipv6_lookup_enable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t no_class_flag, uint8_t class_id)
int xnt_tl_acl_port_ipv6_lookup_disable(uint8_t port_index, xnt_tl_direction_t dir, uint8_t no_class_flag)
```

##### **使用示例**

```c
uint32 port_index;
xnt_tl_direction_t dir;
uint8 class_id = 0;
int32 ret = HSAI_E_NONE;

CTC_CLI_GET_INTEGER("port-index", port_index, argv[0]);
dir = XNT_TL_INGRESS;

ret = xnt_tl_acl_port_ipv4_lookup_enable(port_index, dir, 1, class_id);
if(ret)
{
    ctc_cli_out("%% xnt-api acl port property set failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 删除ACL Entry

##### **函数API**

```c
int xnt_tl_acl_entry_del(uint32 entry_id)
```

##### **使用示例**

```c
uint32 entry_id;
int32 ret = HSAI_E_NONE;

CTC_CLI_GET_INTEGER("entry-id", entry_id, argv[0]);

ret = xnt_tl_acl_entry_del(entry_id);
if(ret)
{
    ctc_cli_out("%% xnt api acl del failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 安装/卸载ACL Entry

##### **函数API**

```c
int xnt_tl_acl_entry_install(uint32_t entry_id)
int xnt_tl_acl_entry_uninstall(uint32_t entry_id)
```

##### **使用示例**

```c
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
```



#### 创建ACL Group

##### **函数API**

```c
int xnt_tl_acl_group_add(xnt_tl_acl_group_info_t *u_group)
```

##### **使用示例**

```c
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
```



#### 删除ACL Group

##### **函数API**

```c
int xnt_tl_acl_group_del(uint32_t group_id)
```

##### **使用示例**

```c
uint32 group_id;
int32 ret = HSAI_E_NONE;

CTC_CLI_GET_INTEGER("group-id", group_id, argv[0]);

ret = xnt_tl_acl_group_del(group_id);
if(ret)
{
    ctc_cli_out("%% xnt-api acl del group failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 安装/卸载ACL Group

##### **函数API**

```c
int xnt_tl_acl_group_install(uint32_t group_id)
int xnt_tl_acl_group_uninstall(uint32_t group_id)
```

##### **使用示例**

```c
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
```



#### 报文标记新的color和优先级

##### **函数API**

```c
int xnt_tl_acl_action_field_color_priority_add(uint32 entry_id, uint16_t color, uint16_t prioriry)
```

##### **使用示例**

```c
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
```



#### 删除报文标记的color和优先级

##### **函数API**

```c
int xnt_tl_acl_action_field_color_priority_del(uint32 entry_id)
```

##### **使用示例**

```c
int32 ret = CLI_SUCCESS;
uint32 entry_id = 0;

CTC_CLI_GET_UINT32("entry-id", entry_id, argv[0]);

ret = xnt_tl_acl_action_field_color_priority_del(entry_id);
if (ret)
{
    ctc_cli_out ("%% del acl entry action field color and priority Failed!\n");
    return CLI_ERROR;
}
```



## ACL PBR函数API

#### 添加ACL PBR(匹配IPv4报文属性执行对应动作)

##### **函数API**

```c
int xnt_tl_acl_entry_add(uint32_t group_id, xnt_tl_acl_entry_t *u_entry)
```

##### **使用示例**

```c
xnt_tl_acl_entry_t entry;
uint32 group_id;
uint32 index = 0xFF;
int32 ret = HSAI_E_NONE;

sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));

entry.key.type = XNT_TL_ACL_KEY_IPV4_PBR;

CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

entry.key.u.ipv4_pbr_key.dscp = 36;
entry.key.u.ipv4_pbr_key.dscp_mask = 0x3f;
HSAI_SET_FLAG(entry.key.u.ipv4_pbr_key.flag, XNT_TL_PBR_IPV4_KEY_FLAG_DSCP);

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
```

​	

#### 添加ACL PBR(匹配IPv6报文属性执行对应动作)

##### **函数API**

```c
int xnt_tl_acl_entry_add(uint32_t group_id, xnt_tl_acl_entry_t *u_entry)
```

##### **使用示例**

```c
xnt_tl_acl_entry_t entry;
uint32 group_id;
uint32 index = 0xFF;
int32 ret = HSAI_E_NONE;
ipv6_addr_t ipv6_address;

sal_memset(&entry, 0, sizeof(xnt_tl_acl_entry_t));
sal_memset(&ipv6_address, 0, sizeof(ipv6_addr_t));

entry.key.type = XNT_TL_ACL_KEY_IPV6_PBR;

CTC_CLI_GET_INTEGER("group id", group_id, argv[0]);
CTC_CLI_GET_INTEGER("entry id", entry.entry_id, argv[1]);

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
```

​	

#### 创建ACL Group

##### **函数API**

```c
int xnt_tl_acl_group_add(xnt_tl_acl_group_info_t *u_group)
```

##### **使用示例**

```c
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
```

​	

#### 端口使能/去使能acl pbr

##### **函数API**

```c
int xnt_tl_pbr_port_ipv4_lookup_enable(uint8_t port_index, uint8_t no_class_flag, uint8_t class_id)
int xnt_tl_pbr_port_ipv4_lookup_disable(uint8_t port_index, uint8_t no_class_flag)
int xnt_tl_pbr_port_ipv6_lookup_enable(uint8_t port_index, uint8_t no_class_flag, uint8_t class_id)
int xnt_tl_pbr_port_ipv6_lookup_disable(uint8_t port_index, uint8_t no_class_flag)
```

##### **使用示例**

```c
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

ret = xnt_tl_pbr_port_ipv4_lookup_enable(port_index, 0, class_id);
if(ret)
{
    ctc_cli_out("%% xnt-api acl port property set failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```

​	

## agg函数API

#### 创建链路聚合组

##### **函数API**

```C
int xnt_tl_linkagg_group_create(xnt_tl_linkagg_group_t *linkagg_group);
```

##### **使用示例**

```C
int ret = HSAI_E_NONE;
xnt_tl_linkagg_group_t linkagg_group;

sal_memset(&linkagg_group, 0, sizeof(xnt_tl_linkagg_group_t));

CTC_CLI_GET_UINT8("tid", linkagg_group.tid, argv[0]);

ret = xnt_tl_linkagg_group_create(&linkagg_group);
if(ret)
{
    ctc_cli_out("%% xnt api linkagg create set failed! %s\n",
    ctc_get_error_desc(ret));
    return CLI_ERROR;
}

ctc_cli_out("tid: %d port-index is %d\n", linkagg_group.tid, linkagg_group.port_index);
```



#### 删除链路聚合组

##### **函数API**

```C
int xnt_tl_linkagg_group_destroy(uint8 tid);
```

##### **使用示例**

```C
int ret = HSAI_E_NONE;
uint8 tid;
CTC_CLI_GET_UINT8("tid", tid, argv[0]);

ret = xnt_tl_linkagg_group_destroy(tid);
if(ret)
{
    ctc_cli_out("%% xnt api linkagg destroy set failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 查询链路聚合组

##### **函数API**

```C
int xnt_tl_linkagg_group_get(xnt_tl_linkagg_group_t *linkagg_group);
```

##### **使用示例**

```C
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
    ctc_cli_out("%% xnt api agg info get failed! %s\n",
    ctc_get_error_desc(ret));
    return CLI_ERROR;
}

ctc_cli_out("tid: %d, port-index: %d\n", linkagg_group.tid, linkagg_group.port_index);
```



#### 添加聚合组成员

##### **函数API**

```C
int xnt_tl_linkagg_group_add_port(uint8 tid, uint8 port_index);
```

##### **使用示例**

```C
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
```



#### 删除聚合组成员

##### **函数API**

```C
int xnt_tl_linkagg_group_remove_port(uint8 tid, uint8 port_index);
```

##### **使用示例**

```C
int ret = HSAI_E_NONE;
uint8 tid;
uint8 port_index;

CTC_CLI_GET_UINT8("tid", tid, argv[0]);
CTC_CLI_GET_UINT8("port index", port_index, argv[1]);

ret = xnt_tl_linkagg_group_add_port(tid, port_index);
if(ret)
{
    ctc_cli_out("%% xnt api linkagg member add failed! %s\n",
    ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



#### 查询聚合组成员

##### **函数API**

```C
int xnt_tl_linkagg_group_get_ports(uint8 tid, uint32 *port_cnt, uint8 *port_index);
```

##### **使用示例**

```C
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
    ctc_cli_out("%% xnt api agg member info get failed! %s\n",
    ctc_get_error_desc(ret));
    return CLI_ERROR;
}

ctc_cli_out("tid: %d member port: [", tid);
for(int i = 0; i < port_count; i++)
{
	ctc_cli_out("%d, ", port_index[i]);
}
ctc_cli_out("]\n");
```



#### 设置负载分担

##### **函数API**

```C
int xnt_tl_linkagg_group_global_load_balance_set(xnt_tl_agg_load_balance_t load_balance);
```

##### **使用示例**

```C
#按照目的mac进行负载
xnt_tl_linkagg_group_global_load_balance_set(0);
```



#### 获取负载分担模式

##### **函数API**

```C
int xnt_tl_linkagg_group_global_load_balance_get(xnt_tl_agg_load_balance_t *load_balance);
```

##### **使用示例**

```C
int ret = HSAI_E_NONE;
xnt_tl_agg_load_balance_t load_balance = XNT_TL_AGG_LOAD_BALANCE_DST_MAC;

ret = xnt_tl_linkagg_group_global_load_balance_get(&load_balance);
if(ret)
{
    ctc_cli_out("%% xnt api agg load balance get failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```



## 报文收发函数API

##### 函数API

```C
int xnt_tl_packet_tx(xnt_tl_packet_tx_t *tx);

typedef int (*XNT_TL_PKT_RX_CALLBACK)(xnt_tl_packet_rx_t *rx);

int xnt_tl_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb);
```

##### 使用示例

发送

```c
void
xnt_tl_packet_tx_example()
{
    xnt_tl_packet_tx_t tx;

    sal_memset(&tx, 0, sizeof(xnt_tl_packet_tx_t));

    static uint8 pkt_buf_uc[CTC_PKT_MTU] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0x00, 0x00, 0x0a,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x22, 0xf5, 0xc7, 0xc7,
        0xc7, 0x01, 0xc8, 0x01, 0x01, 0x01, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa,
        0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa,
        0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa
    };
    uint32 pkt_buf_uc_len = 80;
    uint8 port = 1;

    tx.len = pkt_buf_uc_len;
    tx.pkt = pkt_buf_uc;
    tx.port_index = port;

    xnt_tl_packet_tx(&tx);

    return;
}
```

接收

```c
int xnt_tl_packet_rx_process_example(xnt_tl_packet_rx_t *rx)
{
	// 用户根据需要进行报文的处理。
    return 0;
}

int main()
{
    xnt_tl_packet_rx_callback_registry(xnt_tl_packet_rx_process_example);
    return 0;
}

```



## 通知告警函数API

##### 函数API

```
typedef int (*XNT_TL_NOTIFY_CALLBACK)(xnt_tl_notify_info_t *notify_info);
int xnt_tl_notify_receive_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb);
```

##### 使用示例

```c
int xnt_tl_notify_receive_cb_example(xnt_tl_notify_info_t *notify_info)
{
    switch(notify_info->event)
    {
        case XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED:
            printf("port %d link state changed to %s!", 
                    notify_info->u.link_state_changed.port_index, 
                    (XNT_TL_PORT_LINK_STATE_UP == notify_info->u.link_state_changed.link_state)?"up":"down");
            break;
        case XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT:
            printf("port %d stats report! rx count: %ld, tx count: %ld.", 
                    notify_info->u.port_stats_report.port_index,
                    notify_info->u.port_stats_report.port_info.stats_info.rx_count,
                    notify_info->u.port_stats_report.port_info.stats_info.tx_count);
            break;
        default:
            break;
    }
    return 0;
}


int main()
{
    xnt_tl_notify_receive_callback_registry(xnt_tl_notify_receive_cb_example);
    
    
    return 0;
}
```



## 镜像功能函数API

#### 添加镜像源端口

##### **函数API**

```C
int xnt_tl_mirror_src_port_en_add(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);
```

##### **使用示例**

```C
xnt_tl_mirror_src_port_en_add(1, ingress, 0);
```



#### 删除镜像源端口

##### **函数API**

```C
int xnt_tl_mirror_src_port_en_del(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);
```

##### **使用示例**

```C
xnt_tl_mirror_src_port_en_del(1, ingress, 0);
```



#### 添加镜像目的端口

##### **函数API**

```C
int xnt_tl_mirror_dst_port_en_add(uint8_t port_index, uint8 session_id);
```

##### **使用示例**

```C
xnt_tl_mirror_dst_port_en_add(1, 0);
```



#### 删除镜像目的端口

##### **函数API**

```C
int xnt_tl_mirror_dst_port_en_del(uint8 session_id);
```

##### **使用示例**

```C
xnt_tl_mirror_dst_port_en_del(0);
```



#### 查看镜像功能

##### **函数API**

```C
int xnt_tl_mirror_info_getall(uint8 lchip);
```

##### **使用示例**

```C
xnt_tl_mirror_info_getall(0);
```



## 端口限速函数API

#### 设置端口限速

##### **函数API**

```C
int32 xnt_tl_qos_port_shape_set(xnt_tl_qos_port_shape_t *port_shape);
```

##### **使用示例**

```C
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
```



#### 显示端口限速

##### **函数API**

```C
int32 xnt_tl_qos_port_shape_get(xnt_tl_qos_port_shape_t *port_shape);
```

##### **使用示例**

```C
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
```



## ECMP函数API

#### 添加ecmp nexthop

##### **函数API**

```C
int xnt_tl_ecmp_add(uint32 ecmp_nhid, uint8_t type, ipv6_addr_t *bsid_arr, uint8_t count);
```

##### **使用示例**

```C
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
        sal_memcpy(bsid_arr[0], nh_bsid, sizeof(ipv6_addr_t));
    }
    count++;
}
if(argc > 4)
{
    if(0 == sal_strncmp("nh-bsid", argv[4], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-bsid", nh_bsid, argv[5]);
        sal_memcpy(bsid_arr[1], nh_bsid, sizeof(ipv6_addr_t));
    }
    count++;
}
if(argc > 6)
{
    if(0 == sal_strncmp("nh-bsid", argv[6], 7))
    {
        CTC_CLI_GET_IPV6_ADDRESS("nh-bsid", nh_bsid, argv[7]);
        sal_memcpy(bsid_arr[2], nh_bsid, sizeof(ipv6_addr_t));
    }
    count++;
}

ret = xnt_tl_ecmp_add(ecmp_nhid, type, bsid_arr, count);
if (ret)
{
    ctc_cli_out ("%% add ecmp Failed!\n");
    return CLI_ERROR;
}
```



#### 删除ecmp nexthop

##### **函数API**

```C
int xnt_tl_ecmp_del(uint32 ecmp_nhid);
```

##### **使用示例**

```C
xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry = NULL;
uint32 count = 255;
int32_t i, ret;

HSAI_ERROR_RETURN(hsai_ecmp_del(ecmp_nhid));
sr_policy_entry =(xnt_tl_srv6_sr_policy_entry_t*)sal_malloc(sizeof(xnt_tl_srv6_sr_policy_entry_t) * count);
ret = xnt_tl_srv6_sr_policy_entry_gets(sr_policy_entry, &count);
if(ret)
{
	count = 0;
}
for(i = 0; i < count; i++)
{
    if(sr_policy_entry[i].ecmp_nhid == ecmp_nhid)
    {
        HSAI_ERROR_RETURN(hsai_ip4in6_ip_tunnel_del(sr_policy_entry[i].bsid));
        HSAI_ERROR_RETURN(hsai_ip6in6_ip_tunnel_del(sr_policy_entry[i].bsid));
    }
}
if(sr_policy_entry)
{
	sal_free(sr_policy_entry);
}
```



#### 添加ecmp nexthop出路由

##### **函数API**

**（1）IPv4**

```C
int xnt_tl_ecmp_nh_addr_ipv4_add(uint32 ecmp_nhid, uint16_t vrfid, ip_addr_t *addr_arr, uint8_t count);
```

**（2）IPv6**

```C
int xnt_tl_ecmp_nh_addr_ipv6_add(uint32 ecmp_nhid, uint16_t vrfid, ipv6_addr_t *addr_arr, uint8_t count);
```

##### **使用示例**

```C
//ipv4
int ret = HSAI_E_NONE;
uint32 ecmp_nhid;
ip_addr_t nh_addr, addr_arr[3];
uint8_t count = 0;
uint16_t vrfid = 0;

CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);
CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[1], 0, CTC_MAX_UINT16_VALUE);

sal_memset(&nh_addr, 0, sizeof(ip_addr_t));
CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[2]);
addr_arr[0] = nh_addr;
count++;

if(argc > 3)
{
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[3]);
    addr_arr[1] = nh_addr;
    count++;
}

if(argc > 4)
{
    CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("nh-addr", nh_addr, argv[4]);
    addr_arr[2] = nh_addr;
    count++;
}

ret = xnt_tl_ecmp_nh_addr_ipv4_add(ecmp_nhid, vrfid, addr_arr, count);
if (ret)
{
    ctc_cli_out ("%% add ecmp nh_addr ipv4 Failed!\n");
    return CLI_ERROR;
}

//ipv6
int ret = HSAI_E_NONE;
uint32 ecmp_nhid;
ipv6_addr_t nh_addr, addr_arr[3];
uint8_t count = 0;
uint16_t vrfid = 0;

CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);
CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[1], 0, CTC_MAX_UINT16_VALUE);

sal_memset(&nh_addr, 0, sizeof(ipv6_addr_t));
CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[2]);
sal_memcpy(addr_arr[0], nh_addr, sizeof(ipv6_addr_t));
count++;

if(argc > 3)
{
    CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[3]);
    sal_memcpy(addr_arr[1], nh_addr, sizeof(ipv6_addr_t));
    count++;
}

if(argc > 4)
{
    CTC_CLI_GET_IPV6_ADDRESS("nh-addr", nh_addr, argv[4]);
    sal_memcpy(addr_arr[2], nh_addr, sizeof(ipv6_addr_t));
    count++;
}

ret = xnt_tl_ecmp_nh_addr_ipv6_add(ecmp_nhid, vrfid, addr_arr, count);
if (ret)
{
    ctc_cli_out ("%% add ecmp nh_addr ipv6 Failed!\n");
    return CLI_ERROR;
}
```



####  删除ecmp nexthop

##### **函数API**

```C
int xnt_tl_ecmp_nh_addr_del(uint32 ecmp_nhid);
```

##### **使用示例**

```C
int ret = HSAI_E_NONE;
uint32 ecmp_nhid;

CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[0]);

ret = xnt_tl_ecmp_nh_addr_del(ecmp_nhid);
if (ret)
{
    ctc_cli_out ("%% del ecmp nh_addr Failed!\n");
    return CLI_ERROR;
}
```



#### 添加路由应用ecmp下一跳

##### **函数API**

**（1）IPv4**

```C
int xnt_tl_buffer_ipv4_fib_ecmp_add(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);
```

**（2）IPv6**

```C
int xnt_tl_buffer_ipv6_fib_ecmp_add(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len, uint32_t ecmp_nhid);
```

##### **使用示例**

```C
//ipv4
int ret = HSAI_E_NONE;
ip_addr_t ip_da;
uint8_t vrf_id = 0;
uint8_t mask_len = 0;
uint32 ecmp_nhid = 0;

sal_memset(&ip_da, 0, sizeof(ip_addr_t));

CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da, argv[1]);
CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);
CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[3]);

ret = xnt_tl_buffer_ipv4_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid);
if (ret)
{
    ctc_cli_out ("%% add ipuc ipv4 fib ecmp Failed!\n");
    return CLI_ERROR;
}

//ipv6
int ret = HSAI_E_NONE;
ipv6_addr_t ip_da;
uint8_t vrf_id = 0;
uint8_t mask_len = 0;
uint32 ecmp_nhid = 0;

sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));

CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);
CTC_CLI_GET_UINT32("ECMP nexthop ID", ecmp_nhid, argv[3]);

ret = xnt_tl_buffer_ipv6_fib_ecmp_add(vrf_id, ip_da, mask_len, ecmp_nhid);
if (ret)
{
    ctc_cli_out ("%% add ipuc ipv6 fib ecmp Failed!\n");
    return CLI_ERROR;
}
```



#### 删除路由应用ecmp下一跳

##### **函数API**

**IPv4**

```C
int xnt_tl_buffer_ipv4_fib_ecmp_del(uint8_t vrf_id, ip_addr_t ip_da, uint8_t mask_len);
```

**IPv6**

```C
int xnt_tl_buffer_ipv6_fib_ecmp_del(uint8_t vrf_id, ipv6_addr_t ip_da, uint8_t mask_len);
```

##### **使用示例**

```C
//ipv4
int ret = HSAI_E_NONE;
ip_addr_t ip_da;
uint8_t vrf_id = 0;
uint8_t mask_len = 0;

sal_memset(&ip_da, 0, sizeof(ip_addr_t));

CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_da, argv[1]);
CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

ret = xnt_tl_buffer_ipv4_fib_ecmp_del(vrf_id, ip_da, mask_len);
if (ret)
{
    ctc_cli_out ("%% del ipuc ipv4 fib ecmp Failed!\n");
    return CLI_ERROR;
}

//ipv6
int ret = HSAI_E_NONE;
ipv6_addr_t ip_da;
uint8_t vrf_id = 0;
uint8_t mask_len = 0;

sal_memset(&ip_da, 0, sizeof(ipv6_addr_t));

CTC_CLI_GET_UINT16_RANGE("vrfid", vrf_id, argv[0], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_IPV6_ADDRESS("ip da", ip_da, argv[1]);
CTC_CLI_GET_UINT8_RANGE("mask", mask_len, argv[2], 0, CTC_MAX_UINT8_VALUE);

ret = xnt_tl_buffer_ipv6_fib_ecmp_del(vrf_id, ip_da, mask_len);
if (ret)
{
    ctc_cli_out ("%% del ipuc ipv6 fib ecmp Failed!\n");
    return CLI_ERROR;
}
```

