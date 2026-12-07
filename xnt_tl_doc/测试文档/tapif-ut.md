## 配置示例如下：

```

## ctc_shell
hsai xnt-api route-mac 0.0.1
# 此命令行会创建eth-0-1 (port x 对应 eth-0-x，类推)
hsai buffer if add port-index 1 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description route-port
# ipv4: 配置接口IP
hsai xnt-api ipuc ipv4 add fib vrf 0 10.1.1.124 32 redirct-to-cpu
# ipv6: 配置接口IP
hsai xnt-api ipuc ipv6 add fib vrf 0 2001::1 128 redirct-to-cpu

## 下面的配置均在shell模式

# 配置接口route-mac
ip link set eth-0-1 down
ip link set eth-0-1 address 00:00:00:00:00:01
ip link set eth-0-1 up

# 配置 ipv4地址 
ip addr add 10.1.1.124/24 dev eth-0-1

# 配置接口ipv6地址
ip -6 addr add 2001::1/64 dev eth-0-1

# ping 外部主机
ping 10.1.1.1
ping6 2001::2

```

update interface create tapif cli

```shell
# DUT1 配置全局route-mac
hsai xnt-api route-mac 0000.0154.0001
# DUT1 此命令行会创建eth-0-1
hsai buffer if add port-index 1 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description route-port
# DUT1 此命令行会设置eth-0-1 mac
hsai tapif port-index 1 mac 0.154.1
## ip link set eth-0-1 down
## ip link set eth-0-1 address 00:00:01:54:00:01
## ip link set eth-0-1 up
# 配置ipuc路由重定向到cpu
hsai xnt-api ipuc ipv4 add fib vrf 0 10.1.1.154 32 redirct-to-cpu
# DUT1 此命令行会设置eth-0-1的IP地址
hsai tapif port-index 1 ipv4 add 10.1.1.154 24
## ip addr add 10.1.1.154/24 dev eth-0-1
# DUT1 此命令行会删除eth-0-1的IP地址
hsai tapif port-index 1 ipv4 del 10.1.1.154 24
## ip addr del 10.1.1.154/24 dev eth-0-1
```

interface create tapif cli (ipv6)

```shell
# DUT1 配置全局route-mac
hsai xnt-api route-mac 0000.0154.0001
# DUT1 此命令行会创建eth-0-1
hsai buffer if add port-index 1 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description route-port
# DUT1 此命令行会设置eth-0-1 mac
hsai tapif port-index 4 mac 0000.0154.0001
## ip link set eth-0-1 down
## ip link set eth-0-1 address 00:00:01:54:00:01
## ip link set eth-0-1 up
# 配置ipuc路由重定向到cpu
hsai xnt-api ipuc ipv6 add fib vrf 0 2001::1 128 redirct-to-cpu
# DUT1 此命令行会设置eth-0-1的IPv6地址
hsai tapif port-index 1 ipv6 add 2001::1 64
## ip -6 addr add 2001::1/64 dev eth-0-1

# DUT1 此命令行会删除eth-0-1的IPv6地址
hsai tapif port-index 1 ipv6 del 2001::1 64
## ip -6 addr del 2001::1/64 dev eth-0-1
```

子接口 create tapif cli

```shell
# DUT1 配置全局route-mac
hsai xnt-api route-mac 0000.0154.0001
# DUT1 此命令行会创建eth-0-1.100并设置mac为router-mac
hsai xnt-api sub-if port-index 1 create vlan 100 vrf 0
# DUT1 此命令行会设置eth-0-1.100 mac
hsai tapif port-index 1 vlan 100 mac 0.154.1
## ip link set eth-0-1.100 down
## ip link set eth-0-1.100 address 00:00:01:54:00:01
## ip link set eth-0-1.100 up
# 配置ipuc路由重定向到cpu
hsai xnt-api ipuc ipv4 add fib vrf 0 10.1.100.154 32 redirct-to-cpu
# DUT1 此命令行会设置eth-0-1.100的IP地址
hsai tapif port-index 1 vlan 100 ipv4 add 10.1.100.154 24
## ip addr add 10.1.100.154/24 dev eth-0-1.100

# DUT2 SRv6版本的镜像XNOS-SRv6-V1.8.2启动设备 eth-0-3接口连接port-index 1
!
interface eth-0-3
 port link-mode route
 subif 1 encapsulation-dot1q 100
 ip address 10.1.100.131/24
 exit-subif
!
# DUT1 ping 外部直连接口IP地址
/ # ping 10.1.100.131
PING 10.1.100.131 (10.1.100.131) 56(84) bytes of data.
64 bytes from 10.1.100.131: icmp_seq=1 ttl=64 time=1.54 ms
64 bytes from 10.1.100.131: icmp_seq=2 ttl=64 time=1.74 ms
64 bytes from 10.1.100.131: icmp_seq=3 ttl=64 time=1.43 ms
64 bytes from 10.1.100.131: icmp_seq=4 ttl=64 time=1.43 ms

# DUT1 此命令行会删除eth-0-1.100的指定IP地址
hsai tapif port-index 1 vlan 100 ipv4 del 10.1.100.154 24
# 删除ipuc路由
hsai xnt-api sub-if port-index 1 vlan 100 ipv4 del 10.1.100.154 32 vrf 0
# DUT1 此命令行会将eth-0-1.100设为DOWN状态
hsai xnt-api sub-if port-index 1 destroy vlan 100 vrf 0
```

子接口 create tapif cli(ipv6)

```shell
# DUT1 配置全局route-mac
hsai xnt-api route-mac 0000.0154.0001
# DUT1 此命令行会创建eth-0-1.100
hsai xnt-api sub-if port-index 1 create vlan 100 vrf 0
# DUT1 此命令行会设置eth-0-1.100 mac
hsai tapif port-index 1 vlan 100 mac 0000.0154.0001
## ip link set eth-0-1.100 down
## ip link set eth-0-1.100 address 00:00:01:54:00:01
## ip link set eth-0-1.100 up
# 配置ipuc路由重定向到cpu
hsai xnt-api ipuc ipv6 add fib vrf 0 2001::100 128 redirct-to-cpu
# DUT1 此命令行会设置eth-0-1.100的IPv6地址
hsai tapif port-index 1 vlan 100 ipv6 add 2001::100 64
## ip -6 addr add 2001::100/64 dev eth-0-1.100

# ping6 外部主机
/ # ping6 2001::2
PING 2001::2(2001::2) 56 data bytes
64 bytes from 2001::2: icmp_seq=1 ttl=255 time=1.71 ms
64 bytes from 2001::2: icmp_seq=2 ttl=255 time=1.28 ms
64 bytes from 2001::2: icmp_seq=3 ttl=255 time=2.27 ms
^C
--- 2001::2 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2002ms
rtt min/avg/max/mdev = 1.288/1.759/2.278/0.408 ms

# DUT1 此命令行会删除eth-0-1.100的IPv6地址
hsai tapif port-index 1 vlan 100 ipv6 del 2001::100 64
## ip -6 addr del 2001::1/64 dev eth-0-4.100
```

agg口 create tapif cli

```shell
# DUT1 配置全局route-mac
hsai xnt-api route-mac 0000.0154.0001
# DUT1 此命令行会创建eth-0-1并设置mac为router-mac
hsai buffer if add port-index 1 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description route-port
hsai xnt-api agg create tid 1
tid: 1 port-index is 241
hsai xnt-api agg tid 1 member add port-index 1
CTC_CLI(ctc-sdk)# hsai xnt-api show agg-group 1 port-index
tid: 1, port-index: 241
CTC_CLI(ctc-sdk)# hsai xnt-api show agg-group 1 member-info
tid: 1 member port: [1, ]
# DUT1 此命令行会创建eth-0-241
hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description route-port
# DUT1 此命令行会设置eth-0-241 mac
hsai tapif port-index 241 mac 0.154.1
## ip link set eth-0-241 down
## ip link set eth-0-241 address 00:00:01:54:00:01
## ip link set eth-0-241 up
# ipv4: 配置接口IP
hsai xnt-api ipuc ipv4 add fib vrf 0 10.1.241.154 32 redirct-to-cpu
# 此命令行会设置eth-0-154的IP地址
hsai tapif port-index 241 ipv4 add 10.1.241.154 24
## ip addr add 10.1.241.154/24 dev eth-0-241
```
