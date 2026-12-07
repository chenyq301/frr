## Buffer 数据TLV定义

![](./assets/buffer_define.drawio.svg)

> buffer格式中所有参数统一采用网络字节序，即大端字节序。

## VLAN 配置TLV定义

![](./assets/buffer_define_vlan.drawio.svg)







## IPv4 FIB表配置TLV定义

![](./assets/buffer_define_ipv4_fib_payload.drawio.svg)



![](./assets/buffer_define_ipv4_fib.drawio.svg)







## IPv4 ARP表配置TLV定义

![](./assets/buffer_define_ipv4_arp.drawio.svg)







## IPv6 FIB表配置TLV定义

![](./assets/buffer_define_ipv6_fib_payload.drawio.svg)





![](./assets/buffer_define_ipv6_fib.drawio.svg)

## IPv6 NDP表配置TLV定义

![](./assets/buffer_define_ipv6_ndp.drawio.svg)





## SR Policy 配置TLV定义

![](./assets/buffer_define_sr_policy.drawio.svg)





## SID 配置TLV定义

![](./assets/buffer_define_sid.drawio.svg)

## 端口配置 TLV定义

![](./assets/buffer_define_port.drawio.svg)

##### speed

| 值   | 功能 |
| ---- | ---- |
| 0    | 10M  |
| 1    | 100M |
| 2    | 1G   |
| 3    | 2G5  |
| 4    | 5G   |
| 5    | 10G  |

##### admin down

| 值   | 功能            |
| ---- | --------------- |
| 0    | admin down 关闭 |
| 1    | admin down 开启 |

##### auto negotiation

| 值   | 功能       |
| ---- | ---------- |
| 0    | 自协商关闭 |
| 1    | 自协商开启 |

##### duplex

| 值   | 功能   |
| ---- | ------ |
| 0    | 半双工 |
| 1    | 全双工 |

##### stats

| 值   | 功能     |
| ---- | -------- |
| 0    | 关闭统计 |
| 1    | 开启统计 |

##### vlan mode

| 值   | 功能        |
| ---- | ----------- |
| 0    | access mode |
| 1    | trunk mode  |
