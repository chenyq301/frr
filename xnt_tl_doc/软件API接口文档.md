# 7132 API接口文档

### API使用说明

set接口为更新接口，更新时会将所有配置更新为set接口中的值。

查询接口使用结构体中key值进行查询。

参数标识：

- C：创建参数
- R：可读参数
- O：可选参数
- K：key值，用于查询、删除参数

### 一、VLAN模块

#### 参数列表

##### `xnt_tl_vlan_info_t`

| 参数名          | 属性名称   | 类型       | 最大长度 | 标识 | 取值范围说明             |
| :-------------- | ---------- | ---------- | -------- | ---- | ------------------------ |
| l3_switch_en    | 三层转发   | bool       |          | [R]  |                          |
| member_port     | vlan成员口 | uint32_t[] | 255      | [R]  | 指定vlan下所有成员口信息 |
| member_port_cnt | 成员口数量 | uint32_t   | —        | [R]  | 指定vlan下所有成员口数量 |

#### API接口

##### VLAN成员口配置

```c
# 添加vlan成员口
int xnt_tl_vlan_member_add(uint16 vlan, uint8 port_index);
# 删除vlan成员口
int xnt_tl_vlan_member_del(uint16 vlan, uint8 port_index);
# 获取vlan成员口信息
int xnt_tl_vlan_member_get(uint16 vlan, xnt_tl_vlan_info_t *vlan_info);
```

##### VLAN接口三层转发使能配置

```c
# 使能vlan接口三层转发功能
int xnt_tl_vlan_if_l3_enable(uint16 vlan, uint8 vrf);

# 关闭vlan接口三层转发功能
int xnt_tl_vlan_if_l3_disable(uint16 vlan);
```

### 二、端口配置模块

#### 参数列表

##### `xnt_tl_port_route_config_t`

| 参数名       | 属性名称 | 类型                    | 最大长度 | 参数标识 | 取值范围说明                                        |
| :----------- | -------- | ----------------------- | -------- | -------- | --------------------------------------------------- |
| vlan_mode    | vlan模式 | enum xnt_tl_vlan_mode_e |          | [C、R]   | XNT_TL_VLAN_MODE_ACCESS<br />XNT_TL_VLAN_MODE_TRUNK |
| default_vlan | 默认vlan | uint16_t                |          | [C、R]   | 1~4094                                              |

##### `xnt_tl_port_route_config_t`

| 参数名    | 属性名称  | 类型       | 最大长度 | 参数标识 | 取值范围说明 |
| :-------- | --------- | ---------- | -------- | -------- | ------------ |
| vrf       | vrf       | uint8_t    |          | [C、R]   | 接口所属vrf  |
| route_mac | route mac | mac_addr_t |          | [C、R]   |              |

##### `xnt_tl_port_stats_info_t`

| 参数名      | 属性名称       | 类型     | 最大长度 | 参数标识 | 取值范围说明   |
| :---------- | -------------- | -------- | -------- | -------- | -------------- |
| rx_count    | 接收报文数     | uint64_t |          | [R]      | 接收报文数     |
| rx_byte     | 接收报文字节数 | uint64_t |          | [R]      | 接收报文字节数 |
| tx_count    | 发送报文数     | uint64_t |          | [R]      | 发送报文数     |
| tx_byte     | 发送报文字节数 | uint64_t |          | [R]      | 发送报文字节数 |
| crc_count   | crc错包数量    | uint64_t |          | [R]      | crc错包数量    |
| error_count | error报文数量  | uint64_t |          | [R]      | error报文数量  |

##### `xnt_tl_port_config_t`

| 参数名           | 属性名称     | 类型                          | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :--------------- | ------------ | ----------------------------- | -------- | -------- | ------------------------------------------------------------ |
| link_mode        | 链路模式     | enum xnt_tl_port_link_mode_e  |          | [C、R]   | XNT_TL_PORT_LINK_MODE_BRIDGE=桥接模式<br />XNT_TL_PORT_LINK_MODE_ROUTE=路由模式 |
| admin_down       | 管理员down   | bool                          |          | [C、R]   | True=管理员down<br />False=非管理员down                      |
| auto_negotiation | 自动协商     | bool                          |          | [C、R]   | True=开启自动协商<br />False=关闭自动协商                    |
| duplex_mode      | 双工模式     | enum xnt_tl_port_duple_mode_e |          | [C、R]   | XNT_TL_PORT_DUPLE_MODE_HALF=半双工<br />XNT_TL_PORT_DUPLE_MODE_FULL=全双工 |
| speed            | 带宽         | enum xnt_tl_port_bandwith_e   |          | [C、R]   | XNT_TL_PORT_BANDWITH_10M<br />XNT_TL_PORT_BANDWITH_100M<br />XNT_TL_PORT_BANDWITH_1000M<br />XNT_TL_PORT_BANDWITH_10G |
| mtu              | 最大传输单元 | uint16_t                      |          | [C、R]   | 最大传输单元长度。                                           |
| stats            | 统计开关     | bool                          |          | [C、R]   | True=开启统计<br />False=关闭统计                            |
| u.route_config   | 路由接口配置 | xnt_tl_port_route_config_t    |          | [C、R]   | 配置接口所属vrf                                              |
| u.bridge_config  | 桥接接口配置 | xnt_tl_port_bridge_config_t   |          | [C、R]   | 配置接口默认vlan，需要link_mode配置为Bridge模式              |
| description      | 描述信息     | char[]                        | 20       | [C、R]   | 接口描述信息                                                 |

##### `xnt_tl_port_info_t`

| 参数名      | 属性名称     | 类型                          | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :---------- | ------------ | ----------------------------- | -------- | -------- | ------------------------------------------------------------ |
| prot_config | 端口配置     | xnt_tl_port_info_t            |          | [R]      | 端口配置信息                                                 |
| stats_info  | 端口统计     | xnt_tl_port_stats_info_t      |          | [R]      | 端口统计信息                                                 |
| link_state  | 链路状态信息 | enum xnt_tl_port_link_state_e |          | [R]      | XNT_TL_PORT_LINK_STATE_DOWN=接口链路状态为DOWN<br />XNT_TL_PORT_LINK_STATE_UP=接口链路状态为UP |

#### API接口

##### 端口配置

```c
# 设置端口配置
int xnt_tl_port_config_set(uint8_t port_index, xnt_tl_port_config_t *config);
# 获取端口信息
int xnt_tl_port_config_get(uint8_t port_index, xnt_tl_port_info_t *port_info);
```



### 三、Trunk链路聚合模块

#### 参数列表

##### `xnt_tl_linkagg_group_t`

| 参数名     | 属性名称   | 类型    | 最大长度 | 参数标识 | 取值范围说明                |
| :--------- | ---------- | ------- | -------- | -------- | --------------------------- |
| tid        | 聚合组ID   | uint8_t |          | [C、R]   | 1-64                        |
| port_index | 聚合组port | uint8_t |          | [R]      | 返回值，标识聚合组的port id |

#### API接口

##### 创建linkagg聚合组

```c
# 创建链路聚合组
int xnt_tl_linkagg_group_create(xnt_tl_linkagg_group_t *linkagg_group);
# 查询链路聚合组信息
int xnt_tl_linkagg_group_get(xnt_tl_linkagg_group_t *linkagg_group);
# 删除链路聚合组
int xnt_tl_linkagg_group_destroy(uint8_t tid);
```

##### 配置linkagg成员口

```c
# 添加聚合组的成员
int xnt_tl_linkagg_group_add_port(uint8_t tid, uint8_t port_index);
# 删除聚合组的成员
int xnt_tl_linkagg_group_remove_port(uint8_t tid, uint8_t port_index);
# 获取聚合组的成员
int xnt_tl_linkagg_group_get_ports(uint8_t tid, uint32_t *port_cnt, uint8_t *port_index);
```



### 四、IPv4路由模块

#### 参数列表

##### `xnt_tl_ipv4_arp_entry_t`

| 参数名     | 属性名称   | 类型       | 最大长度 | 参数标识  | 取值范围说明                                                 |
| :--------- | ---------- | ---------- | -------- | --------- | ------------------------------------------------------------ |
| ip_addr    | ipv4地址   | ip_addr_t  |          | [C、K、R] | arp的ip地址                                                  |
| vrf        | vrf id     | uint8_t    |          | [C、K、R] | 指定arp所在vrf                                               |
| mac        | mac地址    | mac_addr_t |          | [C、R]    | arp的mac地址                                                 |
| port_index | 出接口信息 | uint8_t    |          | [C、R]    | arp的出接口信息                                              |
| vlan       | vlan id    | uint16_t   |          | [C、R、O] | 指定vlan出口，如果配置，vlan必须使能三层转发功能，如果不指定vlan，则port必须为route模式 |

##### `xnt_tl_ipv4_fib_entry_t`

| 参数名    | 属性名称       | 类型                         | 最大长度 | 参数标识  | 取值范围说明                                                 |
| --------- | -------------- | ---------------------------- | -------- | --------- | ------------------------------------------------------------ |
| ip_da     | 目的IP地址     | ip_addr_t                    |          | [C、K、R] | 目的网段IP地址                                               |
| masklen   | 目的IP地址掩码 | uint8_t                      |          | [C、K、R] | 目的网段IP地址的掩码                                         |
| vrf       | vrf id         | uint8_t                      |          | [C、K、R] | 指定fib所在vrf                                               |
| flag      | 功能标记       | enum xnt_tl_fib_flag_e       |          | [C、R、O] | XNT_TL_FIB_FLAG_COPY_TO_CPU=报文复制到CPU<br />XNT_TL_FIB_FLAG_REDIRECT_TO_CPU=报文重定向到CPU |
| type      | fib条目类型    | enum xnt_tl_fib_entry_type_e |          | [C、R]    | XNT_TL_FIB_ENTRY_TYPE_DEFAULT=普通路由<br />XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY=SRv6隧道路由 |
| u.nh_addr | 下一跳IP地址   | ip_addr_t                    |          | [C、R]    | 此条路由为普通ipv4路由时，表示下一跳IP地址                   |
| u.bsid    | BSID           | ipv6_addr_t                  |          | [C、R]    | 此路由的下一跳是srv6隧道。通过BSID索引到srv6隧道。           |

#### API接口

##### 配置ipv4 arp

```c
# 创建ipv4 arp条目
int xnt_tl_ipv4_arp_add(xnt_tl_ipv4_arp_entry_t *arp);
# 删除指定ip和vrf的arp条目
int xnt_tl_ipv4_arp_del(ip_addr_t ip_addr, uint8_t vrf_id);
# 更新指定ip和vrf的arp条目
int xnt_tl_ipv4_arp_set(xnt_tl_ipv4_arp_entry_t *arp);
# 获取指定ip和vrf的arp条目
int xnt_tl_ipv4_arp_get(xnt_tl_ipv4_arp_entry_t *arp);
int xnt_tl_ipv4_arp_gets(xnt_tl_ipv4_arp_entry_t *arp, uint32 *count);
```

##### 配置ipv4 FIB

```c
# 创建ipv4 fib条目
int xnt_tl_ipv4_fib_add(xnt_tl_ipv4_fib_entry_t *fib);
# 删除指定ip、掩码和vrf的fib条目
int xnt_tl_ipv4_fib_del(uint8_t vrf, ip_addr_t ip_da, uint8_t mask_len);
# 更新指定ip、掩码和vrf的fib条目
int xnt_tl_ipv4_fib_set(xnt_tl_ipv4_fib_entry_t *fib);
# 获取指定ip、掩码和vrf的fib条目
int xnt_tl_ipv4_fib_get(xnt_tl_ipv4_fib_entry_t *fib);
int xnt_tl_ipv4_fib_gets(xnt_tl_ipv4_fib_entry_t *fib, uint32 *count);
```



### 五、IPv6路由模块

#### 参数列表

##### `xnt_tl_ipv6_ndp_entry_t`

| 参数名     | 属性名称 | 类型        | 最大长度 | 参数标识  | 取值范围说明              |
| :--------- | -------- | ----------- | -------- | --------- | ------------------------- |
| ipv6_addr  | ipv6地址 | ipv6_addr_t |          | [C、K、R] | ipv6地址                  |
| vrf        | vrf id   | uint8_t     |          | [C、K、R] | ndp条目所在vrf            |
| mac        | mac地址  | mac_addr_t  |          | [C、R]    | mac地址                   |
| port_index | 出端口   | uint8_t     |          | [C、R]    | 出端口必须配置为route模式 |
| vlan       | vlan id  | uint16_t    |          | [C、R、O] | vlan id                   |

##### `xnt_tl_ipv6_fib_entry_t`

| 参数名    | 属性名称       | 类型                         | 最大长度 | 参数标识  | 取值范围说明                                                 |
| :-------- | -------------- | ---------------------------- | -------- | --------- | ------------------------------------------------------------ |
| ipv6_da   | 目的IP地址     | ipv6_addr_t                  |          | [C、K、R] | 目的IPv6地址                                                 |
| masklen   | 目的IP地址掩码 | uint8_t                      |          | [C、K、R] | 目的IPv6地址掩码                                             |
| vrf       | vrf id         | uint8_t                      |          | [C、K、R] | vrf id                                                       |
| flag      | 功能标记       | enum xnt_tl_fib_flag_e       |          | [C、R、O] | XNT_TL_FIB_FLAG_COPY_TO_CPU=报文复制到CPU<br />XNT_TL_FIB_FLAG_REDIRECT_TO_CPU=报文重定向到CPU |
| type      | fib条目类型    | enum xnt_tl_fib_entry_type_e |          | [C、R]    | XNT_TL_FIB_ENTRY_TYPE_DEFAULT=普通路由<br />XNT_TL_FIB_ENTRY_TYPE_SRV6_SR_POLICY=SRv6隧道路由 |
| u.nh_addr | 下一跳地址     | ipv6_addr_t                  |          | [C、R]    | 下一跳IP地址                                                 |
| u.bsid    | BSID           | ipv6_addr_t                  |          | [C、R]    | 此路由的下一跳是srv6隧道。通过BSID索引到srv6隧道。           |

#### API接口

##### 配置ipv6 NDP

```c
# 创建NDP条目
int xnt_tl_ipv6_ndp_add(xnt_tl_ipv6_ndp_entry_t *ndp);
# 删除指定ip和vrf的NDP条目
int xnt_tl_ipv6_ndp_del(uint8_t vrf_id, ipv6_addr_t ip_addr);
# 更新指定ip和vrf的NDP条目
int xnt_tl_ipv6_ndp_set(xnt_tl_ipv6_ndp_entry_t *ndp);
# 获取指定ip和vrf的NDP条目
int xnt_tl_ipv6_ndp_get(xnt_tl_ipv6_ndp_entry_t *ndp);
int xnt_tl_ipv6_ndp_gets(xnt_tl_ipv6_ndp_entry_t *ndp, uint32 *count);
```

##### 配置IPv6 FIB

```c
# 创建ipv6 fib条目
int xnt_tl_ipv6_fib_add(xnt_tl_ipv6_fib_entry_t *fib);
# 删除指定ip、掩码和vrf的fib条目
int xnt_tl_ipv6_fib_del(uint8_t vrf, ipv6_addr_t ipv6_da, uint8_t mask_len
# 更新指定ip、掩码和vrf的fib条目
int xnt_tl_ipv6_fib_set(xnt_tl_ipv6_fib_entry_t *fib);
# 获取指定ip、掩码和vrf的fib条目
int xnt_tl_ipv6_fib_get(xnt_tl_ipv6_fib_entry_t *fib);
int xnt_tl_ipv6_fib_gets(xnt_tl_ipv6_fib_entry_t *fib, uint32 *count);
```



### 六、SRv6模块

#### 参数列表

##### `xnt_tl_srv6_sid_entry_t`

| 参数名     | 属性名称   | 类型                        | 最大长度 | 参数标识  | 取值范围说明                                                 |
| :--------- | ---------- | --------------------------- | -------- | --------- | ------------------------------------------------------------ |
| sid        | segment id | ipv6_addr_t                 |          | [C、K、R] | segment id                                                   |
| sid_mask   | sid 掩码   | ipv6_addr_t                 |          | [C、K、R] | sid的掩码                                                    |
| type       | sid类型    | enum xnt_tl_srv6_sid_type_e |          | [C、R]    | XNT_TL_SRV6_SID_TYPE_END_DT4<br />XNT_TL_SRV6_SID_TYPE_END_DX4<br />XNT_TL_SRV6_SID_TYPE_END_DT6<br />XNT_TL_SRV6_SID_TYPE_END_DX6<br />XNT_TL_SRV6_SID_TYPE_END_DX46<br />XNT_TL_SRV6_SID_TYPE_END_DT46<br />XNT_TL_SRV6_SID_TYPE_REDIRECT_PORT<br /> |
| nexthop    | 下一跳邻接 | ip_addr_t                   |          | [C、R、O] | 用于DX4、DX6指定邻接                                         |
| port_index | 端口号     | uint8_t                     |          | [C、R、O] | 用于接口重定向操作，将数据重定向到其他端口                   |
| vrf        | vrf id     | uint8_t                     |          | [C、R]    | 表示SID对应的VPN                                             |

##### `xnt_tl_srv6_sr_policy_entry_t`

| 参数名       | 属性名称        | 类型          | 最大长度 | 参数标识  | 取值范围说明                          |
| :----------- | --------------- | ------------- | -------- | --------- | ------------------------------------- |
| bsid         | BSID            | ipv6_addr_t   |          | [C、K、R] | BSID                                  |
| segment_list | segment列表     | ipv6_addr_t[] |          | [C、R]    | segment列表                           |
| segment_len  | segment列表长度 | uint16_t      |          | [C、R]    | segment列表长度。为0表示SR-Policy为BE |
| ip_da        | 目的IP地址      | ipv6_addr_t   |          | [C、R]    | srv6隧道的目的IP地址                  |
| ip_sa        | 源IP地址        | ipv6_addr_t   |          | [C、R]    | srv6隧道的源IP地址                    |

#### API接口

##### 配置SRv6 SID行为

```c
# 创建SRv6 SID 行为条目
int xnt_tl_srv6_sid_entry_add(xnt_tl_srv6_sid_entry_t *sid_entry);
# 删除指定SID 、掩码和VRF的SRv6 SID 行为条目
int xnt_tl_srv6_sid_entry_del(ipv6_addr_t sid, ipv6_addr_t sid_mask);
# 更新指定SID 、掩码和VRF的SRv6 SID 行为条目
int xnt_tl_srv6_sid_entry_set(xnt_tl_srv6_sid_entry_t *sid_entry);
# 获取指定SID 、掩码和VRF的SRv6 SID 行为条目
int xnt_tl_srv6_sid_entry_get(xnt_tl_srv6_sid_entry_t *sid_entry);
int xnt_tl_srv6_sid_entry_gets(xnt_tl_srv6_sid_entry_t *sid_entry, uint32 *count);
```

##### 配置SRv6 SR Policy

```c
# 创建SRv6 SR policy 条目
int xnt_tl_srv6_sr_policy_entry_add(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
# 删除指定BSID的SRv6 SR policy 条目
int xnt_tl_srv6_sr_policy_entry_del(ipv6_addr_t bsid);
# 更新指定BSID的SRv6 SR policy 条目
int xnt_tl_srv6_sr_policy_entry_set(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
# 获取指定BSID的SRv6 SR policy 条目
int xnt_tl_srv6_sr_policy_entry_get(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry);
int xnt_tl_srv6_sr_policy_entry_gets(xnt_tl_srv6_sr_policy_entry_t *sr_policy_entry, uint32 *count);
```



### 七、QOS模块

#### 参数列表

##### `xnt_tl_qos_domain_map_t`

| 参数名       | 属性名称   | 类型                              | 最大长度 | 参数标识  | 取值范围说明                                                 |
| :----------- | ---------- | --------------------------------- | -------- | --------- | ------------------------------------------------------------ |
| domain_id    | qos 域 id  | uint8_t                           |          | [C、K、R] | 1~255                                                        |
| type         | doamin类型 | enum xnt_tl_qos_domain_map_type_e |          | [C、R]    | XNT_TL_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR=配置qos域入方向cos映射优先级<br />XNT_TL_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR=配置qos域入入方向dscp映射优先级<br />XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS=配置qos域出方向cos优先级映射<br />XNT_TL_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP=配置qos域出方向dscp优先级映射 |
| priority     | 优先级     | uint8_t                           |          | [C、R]    | <0-15>                                                       |
| color        | 颜色       | enum xnt_tl_qos_color_e           |          | [C、R]    | XNT_TL_QOS_COLOR_RED<br />XNT_TL_QOS_COLOR_YELLOW<br />XNT_TL_QOS_COLOR_GREEN |
| hdr_pri.cos  | vlan cos   | uint8_t                           |          | [C、R]    | <0-7>                                                        |
| hdr_pri.dscp | ip优先级   | uint8_t                           |          | [C、R]    | <0-63>                                                       |

##### `xnt_tl_qos_trust_type_t`（枚举类型）

| 参数名                    | 属性名称 | 类型 | 最大长度 | 取值范围说明                           |
| :------------------------ | -------- | ---- | -------- | -------------------------------------- |
| XNT_TL_QOS_TRUST_NONE     |          |      |          | disable                                |
| XNT_TL_QOS_TRUST_STAG_COS |          |      |          | trust stag-cos                         |
| XNT_TL_QOS_TRUST_CTAG_COS |          |      |          | trust ctag-cos                         |
| XNT_TL_QOS_TRUST_DSCP     |          |      |          | trust DSCP ，配置的port必须为route模式 |

##### `xnt_tl_qos_wred_profile_t`

| 参数名                | 属性名称                       | 类型     | 最大长度 | 参数标识  | 取值范围说明                   |
| --------------------- | ------------------------------ | -------- | -------- | --------- | ------------------------------ |
| discardpercentage     | 颜色为red报文阈值和丢弃概率    | uint16_t |          | [C、R]    | 颜色为red报文阈值和丢弃概率    |
| highLimitPercentage   | 颜色为yellow报文阈值和丢弃概率 | uint16_t |          | [C、R]    | 颜色为yellow报文阈值和丢弃概率 |
| lowLimitPercentage    | 颜色为green报文阈值和丢弃概率  | uint16_t |          | [C、R]    | 颜色为green报文阈值和丢弃概率  |
| extendLimitPercentage | 额外配置                       | uint16_t |          | [C、O、R] | 额外配置                       |

##### `xnt_tl_qos_wred_profile_t`

| 参数名       | 属性名称          | 类型                                | 最大长度 | 参数标识  | 取值范围说明                                                 |
| ------------ | ----------------- | ----------------------------------- | -------- | --------- | ------------------------------------------------------------ |
| profile_name | 流丢弃模板的key值 | char[]                              | 31       | [C、K、R] | 流丢弃模板的key值                                            |
| thresholds   | 阈值              | xnt_tl_qos_drop_color_threshold_t[] | 3        | [C、R]    | 阈值[0]表示max-threshold<br />阈值[1]表示min-threshold<br />阈值[2]表示drop-probability |

##### `xnt_tl_qos_queue_priority_t`（枚举类型）

| 参数名                 | 属性名称 | 类型 | 最大长度 | 取值范围说明 |
| ---------------------- | -------- | ---- | -------- | ------------ |
| XNT_TL_QOS_QUEUE_PRI_0 |          |      |          | 优先级0      |
| XNT_TL_QOS_QUEUE_PRI_1 |          |      |          | 优先级1      |
| XNT_TL_QOS_QUEUE_PRI_2 |          |      |          | 优先级2      |
| XNT_TL_QOS_QUEUE_PRI_3 |          |      |          | 优先级3      |
| XNT_TL_QOS_QUEUE_PRI_4 |          |      |          | 优先级4      |
| XNT_TL_QOS_QUEUE_PRI_5 |          |      |          | 优先级5      |
| XNT_TL_QOS_QUEUE_PRI_6 |          |      |          | 优先级6      |
| XNT_TL_QOS_QUEUE_PRI_7 |          |      |          | 优先级7      |

##### `xnt_tl_qos_shape_param_t`

| 参数名 | 属性名称     | 类型     | 最大长度 | 参数标识  | 取值范围说明              |
| ------ | ------------ | -------- | -------- | --------- | ------------------------- |
| enable | 使能shaping  | uint8_t  |          | [C、R、O] | TRUE时使能该队列的shaping |
| cir    | 承诺信息速率 | uint32_t |          | [C、R、O] | 单位：kbps                |
| cbs    | 承诺突发大小 | uint32_t |          | [C、R、O] | 单位：bytes               |
| pir    | 峰值信息速率 | uint32_t |          | [C、R、O] | 单位：kbps                |
| pbs    | 峰值突发大小 | uint32_t |          | [C、R、O] | 单位：bytes               |

##### `xnt_tl_qos_queue_info_t`

| 参数名            | 属性名称          | 类型                        | 最大长度 | 参数标识  | 取值范围说明                    |
| ----------------- | ----------------- | --------------------------- | -------- | --------- | ------------------------------- |
| pri               | 队列优先级        | xnt_tl_qos_queue_priority_t |          | [C、R]    | 用于设置队列的优先级            |
| weight            | 队列权重          | uint8_t                     |          | [C、R]    | 用于设置队列的权重，范围<1-127> |
| shape             | shaping           | xnt_tl_qos_shape_param_t    |          | [C、R、O] | 用于设置队列shaping             |
| wred_profile_name | 流丢弃模板的key值 | char[]                      | 31       | [R、O、K] | 队列绑定流丢弃模板              |

##### `xnt_tl_qos_flow_queue_profile_t`

| 参数名       | 属性名称          | 类型                      | 最大长度 | 参数标识  | 取值范围说明      |
| ------------ | ----------------- | ------------------------- | -------- | --------- | ----------------- |
| profile_name | 流队列模板的key值 | char[]                    | 31       | [C、K、R] | 流队列模板的key值 |
| queue        | 队列信息          | xnt_tl_qos_queue_info_t[] | 8        | [C、O、R] | 队列的相关参数    |

##### `xnt_tl_qos_port_queue_t`

| 参数名             | 属性名称          | 类型    | 最大长度 | 参数标识  | 取值范围说明                               |
| ------------------ | ----------------- | ------- | -------- | --------- | ------------------------------------------ |
| port_index         | 端口号            | uint8_t |          | [C、K、R] | 用于接口重定向操作，将数据重定向到其他端口 |
| queue_profile_name | 流队列模板的key值 | char[]  | 31       | [C、K、R] | 接口绑定的流队列模板                       |

#### API接口

##### 配置qos域模板

```c
# 创建qos域模板
int xnt_tl_qos_domain_add(xnt_tl_qos_domain_map_t *domain)
# 删除qos域模板
int xnt_tl_qos_domain_del(uint8_t domain_id)
```

##### 配置接口qos类型

```c
# 设置接口qos工作类型
int xnt_tl_qos_port_set(uint8_t port_index, uint32_t domain_id, xnt_tl_qos_trust_type_t type)
```

##### 配置qos流丢弃模板

```C
# 创建qos流丢弃模板
int32 xnt_tl_qos_wred_profile_add (xnt_tl_qos_wred_profile_t *wred_profile);
# 删除qos流丢弃模板
int32 xnt_tl_qos_wred_profile_del (char *profile_name);
# 获取qos流丢弃模板的配置信息
int32 xnt_tl_qos_wred_profile_get (xnt_tl_qos_wred_profile_t *wred_profile);
```

##### 配置qos流队列模板

```c
# 创建qos流队列模板
int32 xnt_tl_qos_queue_profile_add (char *profile_name);
# 设置qos流队列模板中队列的相关参数
int32 xnt_tl_qos_queue_profile_set (char *profile_name, uint8_t queue_id, xnt_tl_qos_queue_info_t *queue_cfg);
# 删除qos流队列模板
int32 xnt_tl_qos_queue_profile_del (char *profile_name);
# 获取qos流队列模板的配置信息
int32 xnt_tl_qos_queue_profile_get (xnt_tl_qos_flow_queue_profile_t *queue_profile);
```

##### 接口应用qos流队列模板

```c
# 设置接口应用qos流队列模板
int32 xnt_tl_qos_port_queue_apply_profile (uint8_t port_index, char *profile_name);
# 设置接口取消应用qos流队列模板
int32 xnt_tl_qos_port_queue_unapply_profile (uint8_t port_index);
# 获取接口应用的qos流队列模板
int32 xnt_tl_qos_port_queue_apply_info_get (xnt_tl_qos_port_queue_t *port_queue);
```

### 八、通知告警模块

#### 参数列表

##### `xnt_tl_notify_link_state_t`

| 参数名     | 属性名称 | 类型                          | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :--------- | -------- | ----------------------------- | -------- | -------- | ------------------------------------------------------------ |
| port_index | 接口信息 | uint8_t                       |          | [R]      | 接口信息                                                     |
| link_state | 链路状态 | enum xnt_tl_port_link_state_e |          | [R]      | XNT_TL_PORT_LINK_STATE_DOWN=接口down<br />XNT_TL_PORT_LINK_STATE_UP=接口up |

##### `xnt_tl_port_info_t`

| 参数名      | 属性名称     | 类型                          | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :---------- | ------------ | ----------------------------- | -------- | -------- | ------------------------------------------------------------ |
| prot_config | 端口配置信息 | xnt_tl_port_config_t          |          | [R]      | 端口配置信息                                                 |
| stats_info  | 端口统计信息 | xnt_tl_port_stats_info_t      |          | [R]      | 端口统计信息                                                 |
| link_state  | 链路状态     | enum xnt_tl_port_link_state_e |          | [R]      | XNT_TL_PORT_LINK_STATE_DOWN = 端口状态down<br/>    XNT_TL_PORT_LINK_STATE_UP = 端口状态变为up |

##### `xnt_tl_port_stats_info_t`

| 参数名      | 属性名称      | 类型     | 最大长度 | 参数标识 | 取值范围说明  |
| :---------- | ------------- | -------- | -------- | -------- | ------------- |
| rx_count    | 发送报文数量  | uint64_t |          | [R]      | 发送报文数量  |
| rx_byte     | 发送报文大小  | uint64_t |          | [R]      | 发送报文大小  |
| tx_count    | 接收报文数量  | uint64_t |          | [R]      | 接收报文数量  |
| tx_byte     | 接收报文大小  | uint64_t |          | [R]      | 接收报文大小  |
| crc_conut   | crc错包数量   | uint64_t |          | [R]      | crc错包数量   |
| error_count | error报文数量 | uint64_t |          | [R]      | error报文数量 |

##### `xnt_tl_notify_port_stats_report_t`

| 参数名     | 属性名称 | 类型                     | 最大长度 | 参数标识 | 取值范围说明 |
| :--------- | -------- | ------------------------ | -------- | -------- | ------------ |
| port_index | 端口     | uint8_t                  |          | [R]      | 端口序号     |
| port_info  | 端口信息 | xnt_tl_port_stats_info_t |          | [R]      | 端口信息     |

##### `xnt_tl_notify_info_t`

| 参数名               | 属性名称         | 类型                              | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :------------------- | ---------------- | --------------------------------- | -------- | -------- | ------------------------------------------------------------ |
| event                | 事件             | enum xnt_tl_notify_event_e        |          | [R]      | XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED=接口链路状态变化事件<br />XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT=端口统计上报事件 |
| level                | 等级             | enum xnt_tl_notify_level_e        |          | [R]      | XNT_TL_NOTIFY_LEVEL_DEBUG<br />XNT_TL_NOTIFY_LEVEL_INFO<br />XNT_TL_NOTIFY_LEVEL_WARN<br />XNT_TL_NOTIFY_LEVEL_ERR |
| u.link_state_changed | 链路状态         | xnt_tl_notify_link_state_t        |          | [R]      | 链路状态信息                                                 |
| u.port_stats_report  | 端口统计上报信息 | xnt_tl_notify_port_stats_report_t |          | [R]      | 端口统计上报信息                                             |

#### 回调API接口

##### 通知事件注册函数

```c
# 通知告警注册函数
typedef int (*XNT_TL_NOTIFY_CALLBACK)(xnt_tl_notify_info_t *notify_info);
int xnt_tl_notify_receive_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb);
```

- 不支持光功率获取
- 不支持接口IP地址配置和获取
- 不支持光电属性配置和获取

### 九、报文收发模块

#### 参数列表

##### `xnt_tl_packet_rx_t`

| 参数名     | 属性名称       | 类型                          | 最大长度 | 参数标识 | 取值范围说明                                                 |
| :--------- | -------------- | ----------------------------- | -------- | -------- | ------------------------------------------------------------ |
| port_index | 接收接口       | uint8_t                       |          | [C]      | 接收接口                                                     |
| reason     | 报文to cpu原因 | xnt_tl_packet_to_cpu_reason_t |          | [C]      | XNT_TL_PACKET_TO_CPU_REASON_IPV4_COPY_TO_CPU=ipv4路由复制到cpu<br />XNT_TL_PACKET_TO_CPU_REASON_IPV4_REDIRECT_TO_CPU=ipv4路由重定向到cpu<br />XNT_TL_PACKET_TO_CPU_REASON_IPV6_COPY_TO_CPU=ipv6路由复制到cpu<br />XNT_TL_PACKET_TO_CPU_REASON_IPV6_REDIRECT_TO_CPU=ipv6路由重定向到cpu |
| len        | 接收报文长度   | uint32_t                      |          | [C]      | 接收报文长度                                                 |
| pkt        | 接收报文数据   | uint8_t *                     | 8192     | [C]      | 接收报文数据                                                 |

##### `xnt_tl_packet_tx_t`

| 参数名     | 属性名称     | 类型      | 最大长度 | 参数标识 | 取值范围说明     |
| :--------- | ------------ | --------- | -------- | -------- | ---------------- |
| port_index | 发送接口     | uint8_t   |          | [R]      | 发送接口         |
| vlan       | vlan id      | uint32_t  |          | [R]      | 指定vlan接口发送 |
| len        | 发送报文长度 | uint32_t  |          | [R]      | 发送报文长度     |
| pkt        | 发送报文数据 | uint8_t * | 8192     | [R]      | 发送报文数据     |

#### API接口

##### 报文发送函数

```c
# 发送报文接口函数
int xnt_tl_packet_tx(xnt_tl_packet_tx_t *tx);
```

#### 回调API接口

##### 报文接收注册函数

```c
# 接收报文接口函数示例
typedef int (*XNT_TL_PKT_RX_CALLBACK)(xnt_tl_packet_rx_t *rx);
int xnt_tl_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb);
```

### 十、其他API

```c
# 配置设备route-mac
int xnt_tl_device_route_mac_set(mac_addr_t route_mac);
```





##### 备注：

- 不支持光功率获取
- 不支持接口IP地址配置和获取
- 不支持光电属性配置和获取
