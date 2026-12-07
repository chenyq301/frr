# Bufrer API手册(命令行版)

buffer接口配置手册，介绍如何通过buffer接口配置。通过sdk命令行将用户输入的参数转化为buffer接口需要的buffer格式，详细实现细节见命令行实现。

## 端口配置

#### 测试命令行

```
hsai buffer if add port-index GPORT speed VALUE admin-down VALUE auto-negotiation VALUE duplex VALUE mtu VALUE stats-en VALUE link-mode bridge link-type (access|trunk) default-vlan VLAN_ID description STRING
```

##### 参数说明

speed

| 值   | 含义  |
| ---- | ----- |
| 0    | 10M   |
| 1    | 100M  |
| 2    | 1000M |
| 3    | 2.5G  |
| 4    | 5G    |
| 5    | 10G   |
| 6    | Auto  |

admin-down

| 值   | 含义      |
| ---- | --------- |
| 0    | 端口 up   |
| 1    | 端口 down |

auto-negotiation

| 值   | 含义       |
| ---- | ---------- |
| 0    | 关闭自协商 |
| 1    | 开启自协商 |

duplex

| 值   | 含义   |
| ---- | ------ |
| 0    | 半双工 |
| 1    | 全双工 |
| 2    | Auto   |

#### 代码示例

```c
int ret = HSAI_E_NONE;
uint16 port = 0;
uint8 speed = 0;
uint8 admin_down = 0;
uint8 auto_negotiation = 0;
uint8 duplex = 0;
uint16 mtu = 0;
uint8 stats_en = 0;
uint8 vrf_id = 0;

xnt_tl_buffer_parser_t parser;
uint8 *buffer = (uint8 *)&parser;
uint32 len = 0;
uint16 crc = 0;
uint16 frame_len = 0;

sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

frame_len = sizeof(xnt_tl_buffer_port_payload_t) + 8;

CTC_CLI_GET_UINT16("port", port, argv[0]);
CTC_CLI_GET_UINT8("speed", speed, argv[1]);
CTC_CLI_GET_UINT8("admin down", admin_down, argv[2]);
CTC_CLI_GET_UINT8("auto negotiation", auto_negotiation, argv[3]);
CTC_CLI_GET_UINT8("duplex", duplex, argv[4]);
CTC_CLI_GET_UINT16("mtu", mtu, argv[5]);
CTC_CLI_GET_UINT8("stats en", stats_en, argv[6]);
CTC_CLI_GET_UINT8("vrf id", vrf_id, argv[7]);

sal_memcpy(parser.payload.port_payload[0].description, argv[8], sizeof(parser.payload.port_payload[0].description) - 1);

parser.sync_header[0] = 0x49;
parser.sync_header[1] = 0x96;
parser.sync_header[2] = 0x02;
parser.sync_header[3] = 0xd2;
parser.fixed_unit = sal_htons(0x30c1);
parser.frame_len = sal_htons(frame_len);
parser.type = XNT_TL_BUFFER_TYPE_PORT_OP;
parser.payload_len = sal_htons(1);
parser.op = XNT_TL_BUFFER_OP_ADD;

parser.payload.port_payload[0].port = port;
parser.payload.port_payload[0].speed = speed;
parser.payload.port_payload[0].admin_down = admin_down;
parser.payload.port_payload[0].auto_negotiation = auto_negotiation;
parser.payload.port_payload[0].duplex = duplex;
parser.payload.port_payload[0].mtu = sal_ntohs(mtu);
parser.payload.port_payload[0].stats_en = stats_en;
parser.payload.port_payload[0].link_mode = 1;
parser.payload.port_payload[0].config.route_config.vrf_id = vrf_id;

crc = GICREN_CalcCRC16((buffer + 4), frame_len);

len = frame_len + 6;
buffer[len - 2] = ((uint8*)&crc)[0];
buffer[len - 1] = ((uint8*)&crc)[1];

ret = xnt_tl_write(buffer, len);
if(ret)
{
    ctc_cli_out("gport %s set failed! %s\n", argv[0], ctc_get_error_desc(ret));
    return CLI_ERROR;
}
```

## vlan配置

### vlan成员口添加

#### 测试命令行

```
hsai buffer vlan VLAN_ID add port-index GPHYPORT_ID
```

#### 代码示例

```c
int ret = HSAI_E_NONE;
uint16 vlan_id = 0;
uint32 port = 0;
xnt_tl_buffer_parser_t parser;
uint8 *buffer = (uint8 *)&parser;
uint32 len = 0;
uint16 crc = 0;
uint16 frame_len = 0;

sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));

frame_len = sizeof(xnt_tl_buffer_vlan_mem_config_payload_t) + 8;

CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[0]);
CTC_CLI_GET_UINT32("port", port, argv[1]);

parser.sync_header[0] = 0x49;
parser.sync_header[1] = 0x96;
parser.sync_header[2] = 0x02;
parser.sync_header[3] = 0xd2;
parser.fixed_unit = sal_htons(0x30c1);
parser.frame_len = sal_htons(frame_len);
parser.type = XNT_TL_BUFFER_TYPE_VLAN_MEMBER_OP;
parser.payload_len = sal_htons(1);
parser.op = XNT_TL_BUFFER_OP_ADD;
parser.payload.vlan_mem_config_payload[0].vlan_id = sal_htons(vlan_id);
parser.payload.vlan_mem_config_payload[0].port = port;

crc = GICREN_CalcCRC16((buffer + 4), frame_len);

len = frame_len + 6;
buffer[len - 2] = ((uint8*)&crc)[0];
buffer[len - 1] = ((uint8*)&crc)[1];

ret = xnt_tl_write(buffer, len);
if(ret)
{
    ctc_cli_out("vlan member add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

```

### vlan成员口删除

#### 测试命令行

```
hsai buffer vlan VLAN_ID del port-index GPHYPORT_ID
```

### vlan三层转发使能

#### 测试命令行

```
hsai buffer vlan VLAN_ID vrf-id VRFID l3-switch-enable
```

### vlan三层转发关闭

#### 测试命令行

```
hsai buffer vlan VLAN_ID l3-switch-disable
```

## 路由配置

### ipv4 arp添加

#### 测试命令行

```
hsai buffer ipuc ipv4 add arp vrf VRFID ip-da A.B.C.D mac MAC (vlan VLAN_ID port-index GPORT_ID | port-index GPORT_ID)
```

#### 代码示例

```c
int ret = HSAI_E_NONE;
uint16 vrfid = 0;
ip_addr_t ip_addr;
mac_addr_t mac;
uint16 vlan_id = 0;
uint32 port = 0;
xnt_tl_buffer_parser_t parser;
uint8 *buffer = (uint8 *)&parser;
uint32 len = 0;
uint16 crc = 0;
uint16 frame_len = 0;

sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
sal_memset(&ip_addr, 0, sizeof(ip_addr_t));
sal_memset(&mac, 0, sizeof(mac_addr_t));

frame_len = sizeof(xnt_tl_buffer_ipv4_arp_payload_t) + 8;


CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[0], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_IPV4_ADDRESS_NO_HTON("ip da", ip_addr, argv[1]);
CTC_CLI_GET_MAC_ADDRESS("mac", mac, argv[2]);
if(0 == sal_strncmp("vlan", argv[3], 4))
{
    CTC_CLI_GET_UINT16("vlan id", vlan_id, argv[4]);
    CTC_CLI_GET_UINT32("gport", port, argv[6]);
}
else if(0 == sal_strncmp("port", argv[3], 4))
{
    CTC_CLI_GET_UINT32("port", port, argv[4]);
}
else
{
    ret = HSAI_E_NOT_SUPPORT;
}

parser.sync_header[0] = 0x49;
parser.sync_header[1] = 0x96;
parser.sync_header[2] = 0x02;
parser.sync_header[3] = 0xd2;
parser.fixed_unit = sal_htons(0x30c1);
parser.frame_len = sal_htons(frame_len);
parser.type = XNT_TL_BUFFER_TYPE_IPV4_ARP_OP;
parser.payload_len = sal_htons(1);
parser.op = XNT_TL_BUFFER_OP_ADD;
parser.payload.ipv4_arp_payload[0].vrf_id = vrfid;
parser.payload.ipv4_arp_payload[0].ip_addr = ip_addr;
sal_memcpy(parser.payload.ipv4_arp_payload[0].mac, mac, sizeof(mac_addr_t));
parser.payload.ipv4_arp_payload[0].vlan_id = sal_htons(vlan_id);
parser.payload.ipv4_arp_payload[0].port = port;

crc = GICREN_CalcCRC16((buffer + 4), frame_len);

len = frame_len + 6;
buffer[len - 2] = ((uint8*)&crc)[0];
buffer[len - 1] = ((uint8*)&crc)[1];

ret = xnt_tl_write(buffer, len);
if(ret)
{
        ctc_cli_out("ipuc ipv4 arp add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

```

### Ipv4 arp删除

#### 测试命令行

```
hsai buffer ipuc ipv4 del arp vrf VRFID ip-da A.B.C.D
```

### ipv4 fib添加

#### 测试命令行

```
hsai buffer ipuc ipv4 add fib vrf VRFID A.B.C.D MASK_LEN (nh-addr A.B.C.D | nh-bsid SID)
```

### ipv4 fib删除

#### 测试命令行

```
hsai buffer ipuc ipv4 del fib vrf VRFID A.B.C.D MASK_LEN
```

### ipv6 ndp添加

#### 测试命令行

```
hsai buffer ipuc ipv6 add ndp vrf VRFID ip-da X:X::X:X mac MAC (vlan VLAN_ID port-index GPORT_ID | port-index GPORT_ID)
```

### ipv6 ndp删除

#### 测试命令行

```
hsai buffer ipuc ipv6 del ndp vrf VRFID ip-da X:X::X:X
```

### ipv6 fib添加

#### 测试命令行

```
hsai buffer ipuc ipv6 add fib vrf VRFID X:X::X:X MASK_LEN (nh-addr X:X::X:X | nh-bsid SID)
```

### ipv6 fib删除

#### 测试命令行

```
hsai buffer ipuc ipv6 del fib vrf VRFID X:X::X:X MASK_LEN
```

## srv6配置

### sid添加

#### 测试命令行

```
hsai buffer srv6 sid add type (end.dt4|end.dt6|end.dt46) my-sid SID sid-mask SID vrfid VRFID strip-segment-len VALUE
```

#### 代码示例

```c
int ret = HSAI_E_NONE;
ipv6_addr_t sid;
ipv6_addr_t sid_mask;
uint32 vrfid = 0;
uint8 strip_segment_len;
xnt_tl_buffer_parser_t parser;
uint8 *buffer = (uint8 *)&parser;
uint32 len = 0;
uint16 crc = 0;
uint16 frame_len = 0;

sal_memset(&parser, 0, sizeof(xnt_tl_buffer_parser_t));
sal_memset(&sid, 0, sizeof(ipv6_addr_t));
sal_memset(&sid_mask, 0, sizeof(ipv6_addr_t));

frame_len = sizeof(xnt_tl_buffer_sid_payload_t) + 8;

CTC_CLI_GET_IPV6_ADDRESS("sid", sid, argv[1]);
CTC_CLI_GET_IPV6_ADDRESS("sid-mask", sid_mask, argv[2]);
CTC_CLI_GET_UINT16_RANGE("vrfid", vrfid, argv[3], 0, CTC_MAX_UINT16_VALUE);
CTC_CLI_GET_UINT8("strip-segment-len", strip_segment_len, argv[4]);

if(0 == sal_strcmp("end.dt46", argv[0]))
{
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT46;
}
else if(0 == sal_strcmp("end.dt6", argv[0]))
{
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT6;
}
else if(0 == sal_strcmp("end.dt4", argv[0]))
{
    parser.payload.sid_payload[0].type = XNT_TL_BUFFER_SID_TYPE_END_DT4;
}
else
{
    ret = HSAI_E_NOT_SUPPORT;
    ctc_cli_out("srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

parser.sync_header[0] = 0x49;
parser.sync_header[1] = 0x96;
parser.sync_header[2] = 0x02;
parser.sync_header[3] = 0xd2;
parser.fixed_unit = sal_htons(0x30c1);
parser.frame_len = sal_htons(frame_len);
parser.type = XNT_TL_BUFFER_TYPE_SID_OP;
parser.payload_len = sal_htons(1);
parser.op = XNT_TL_BUFFER_OP_ADD;
parser.payload.sid_payload[0].vrf_id = vrfid;
parser.payload.sid_payload[0].strip_segment_len = strip_segment_len;
sal_memcpy(parser.payload.sid_payload[0].sid, sid, sizeof(ipv6_addr_t));
sal_memcpy(parser.payload.sid_payload[0].sid_mask, sid_mask, sizeof(ipv6_addr_t));

crc = GICREN_CalcCRC16((buffer + 4), frame_len);

len = frame_len + 6;
buffer[len - 2] = ((uint8*)&crc)[0];
buffer[len - 1] = ((uint8*)&crc)[1];

ret = xnt_tl_write(buffer, len);
if(ret)
{
    ctc_cli_out("srv6 sid add failed! %s\n", ctc_get_error_desc(ret));
    return CLI_ERROR;
}

```

### sid删除

#### 测试命令行

```
hsai buffer srv6 sid del my-sid SID sid-mask SID
```

### sr policy添加

#### 测试命令行

```
hsai buffer srv6 sr-policy add bsid SID ip-da X:X::X:X ip-sa X:X::X:X (segment-list SID0 (SID1 (SID2 (SID3 (SID4 (SID5 (SID6 (SID7 |)|)|)|)|)|)|)|)
```

### sr policy删除

#### 测试命令行

```
hsai buffer srv6 sr-policy del bsid SID
```

