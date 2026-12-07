# agg subif mtu UT报告



## 拓扑图

### SingleDevice

```mermaid
graph LR;
	subgraph SingleDevice
	port1---DUT1
	port2---DUT1
	DUT1---port3
	DUT1---port4
	end
```

### SingleStreamDevice

```mermaid
graph LR;
	subgraph SingleStreamDevice
	打流仪1口--port1---DUT1
	DUT1--port2---打流仪2口
	end
```

### DoubleStreamDevice

```mermaid
graph LR;
	subgraph DoubleStreamDevice
	DUT1--port3---DUT2
	DUT1--port4---DUT2
	打流仪1口--port1---DUT1
	打流仪2口--port2---DUT1
	DUT2--port1---打流仪3口
	DUT2--port2---打流仪4口
	end
```

### ThirdDevice

```mermaid
graph LR;
	subgraph ThirdDevice
	打流仪1口--port1---DUT1
	打流仪2口--port2---DUT2
	DUT1--port3---DUT2
	打流仪3口--port3---DUT3
	DUT2--port1---DUT3
	DUT3--port2---DUT1
	end
```



## 测试方法

### 测试项目

| 序号    | 测试说明    | 测试结果 | 备注 |
| ------- | ---------- | -------- | ---- |
| 1 | 设置mtu | PASS |      |
| 2 | 三层口设置mtu | PASS |      |
| 3 | 三层口mtu功能测试 | PASS | 打流 |
| 4 | 设置agg mtu | PASS | |
| 5 | 设置三层agg mtu | PASS | |
| 6 | VLAN子接口mtu功能测试 | PASS | 打流 |
| 7 | 设置agg口创建VLAN子接口 | PASS | |
| 8 | 设置agg口VLAN子接口mtu | PASS | |
| 9 | 三层路由出agg口 | PASS | 打流 |
| 10 | 三层路由出agg口VLAN子接口 | PASS | 打流 |
| 11 | 聚合口MTU测试 | PASS | 打流 |
| 12 | 聚合口VLAN子接口MTU测试 | PASS | 打流 |
| 13 | 聚合口切换主备 |  | 打流，切换连线后，未能通流 |

## 详细设计

##### 1.设置mtu。

| 测试目的 | 设置mtu。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.显示接口信息，mtu默认为1556<br />2.配置接口mtu<br />3.显示接口信息，mtu为1500 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api show port-index 15<br />2.hsai if port-index 15 mtu 1500<br />3.hsai xnt-api show port-index 15 |
| 测试结果 | 步骤1：<br />![image-20260417112602193](agg_subif_mtu_ut.assets/show_port_info.png)<br />步骤2：<br />![image-20260417112954411](agg_subif_mtu_ut.assets/port_set_mtu.png)<br />步骤3：<br />![image-20260417113221873](agg_subif_mtu_ut.assets/show_port_info2.png) |
| 备注     | 芯片查看命令：show port 0x1c max-frame-size<br />![image-20260417113415983](agg_subif_mtu_ut.assets/ctc_cli1.png) |

##### 2.三层口设置mtu。

| 测试目的 | 三层口设置mtu。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.设置接口为三层口<br />2.配置接口mtu<br />3.查看接口信息，link mode为route，mtu为1500 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai if port-index 15 l3-enable<br />2.hsai if port-index 15 mtu 1500<br />3.hsai xnt-api show port-index 15 |
| 测试结果 | 步骤1：<br />![image-20260417142540376](agg_subif_mtu_ut.assets/image-20260417142540376.png)<br />步骤2：<br />![image-20260417112954411](agg_subif_mtu_ut.assets/port_set_mtu.png)<br />步骤3：<br />![image-20260417143951982](agg_subif_mtu_ut.assets/image-20260417143951982.png) |
| 备注     | 芯片查看命令：<br />![image-20260417154154050](agg_subif_mtu_ut.assets/image-20260417154154050.png) |

##### 3.三层口mtu功能测试。

| 测试目的 | 三层口mtu功能测试。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice        |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.设置接口15为三层口，mtu为1500<br />2.设置接口17为三层口，mtu为1500<br />3.设置route-mac为a.a.a<br />4.设置ARP条目出接口17<br />5.设置路由条目下一跳到步骤4的ARP条目<br />6.打流仪1口发送1518字节的报文，2口接收到流量<br />7.打流仪1口发送1519字节的报文，2口接收不到流量 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description hello<br />2.hsai buffer if add port-index 17 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description hello<br />3.hsai xnt-api route-mac a.a.a<br />4.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2001::1 mac a.b.c port-index 17<br />5.hsai buffer ipuc ipv6 add fib vrf 0 2001::1 128 nh-addr 2001::1 |
| 测试结果 | 步骤1、2：<br />![image-20260417160238172](agg_subif_mtu_ut.assets/image-20260417160238172.png)<br />步骤3：<br />![image-20260417160336630](agg_subif_mtu_ut.assets/route_mac.png)<br />步骤4、5：<br />![image-20260417160403290](agg_subif_mtu_ut.assets/image-20260417160403290.png)<br />步骤6：<br />![image-20260417160804729](agg_subif_mtu_ut.assets/image-20260417160804729.png)<br />步骤7：<br />![image-20260417160908830](agg_subif_mtu_ut.assets/image-20260417160908830.png) |
| 备注     |                        |

##### 4.设置agg mtu。

| 测试目的 | 设置agg mtu。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.port 16加入agg1<br />4.查看成员口mtu<br />5.设置聚合口agg1的mtu<br />6.查看成员口mtu |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api agg tid 1 member add port-index 16<br />4.hsai xnt-api show port-index 17<br />hsai xnt-api show port-index 16<br />5.hsai xnt-api agg tid 1 mtu 2000<br />6.hsai xnt-api show port-index 17<br />hsai xnt-api show port-index 16 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2、3：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤4：<br />![image-20260422103813872](agg_subif_mtu_ut.assets/show_port_status.png)<br />步骤5：<br />![image-20260422104049487](agg_subif_mtu_ut.assets/set_agg_mtu.png)<br />步骤6：<br />![image-20260422104007930](agg_subif_mtu_ut.assets/image-20260422104007930.png) |
| 备注     | 芯片命令查看：<br />![image-20260422104411826](agg_subif_mtu_ut.assets/image-20260422104411826.png)<br />删除命令：<br />hsai xnt-api agg tid 1 mtu 1556<br />hsai xnt-api agg destroy tid 1 |

##### 5.设置三层agg mtu。

| 测试目的 | 设置三层agg mtu。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.创建聚合口agg1<br />2.添加agg1成员口17、16<br />3.设置设备router-mac<br />4.设置agg口为三层口<br />5.查看成员口mtu<br />6.设置聚合口agg1的mtu<br />7.查看成员口mtu |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />hsai xnt-api agg tid 1 member add port-index 16<br />3.hsai xnt-api route-mac a.a.a<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 2 mtu 1556 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai xnt-api show port-index 17<br />hsai xnt-api show port-index 16<br />6.hsai xnt-api agg tid 1 mtu 2000<br />7.hsai xnt-api show port-index 17<br />hsai xnt-api show port-index 16 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤3：<br />![image-20260417160336630](agg_subif_mtu_ut.assets/route_mac.png)<br />步骤4：<br />![image-20260422105921516](agg_subif_mtu_ut.assets/image-20260422105921516.png)<br />步骤5：<br />![image-20260422110113849](agg_subif_mtu_ut.assets/image-20260422110113849.png)<br />步骤6：<br />![image-20260422104049487](agg_subif_mtu_ut.assets/set_agg_mtu.png)<br />步骤7：<br />![image-20260422110654860](agg_subif_mtu_ut.assets/image-20260422110654860.png) |
| 备注     | 芯片查看命令：<br />![image-20260422110858346](agg_subif_mtu_ut.assets/image-20260422110858346.png)<br />删除命令：<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 2 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai xnt-api agg tid 1 mtu 1556<br />hsai xnt-api agg destroy tid 1 |

##### 6.VLAN子接口mtu功能测试。

| 测试目的 | VLAN子接口mtu功能测试。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice        |
| 脚本编号 |  |
| 预制配置 | hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />hsai buffer if add port-index 17 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建接口15的VLAN100子接口<br />2.创建接口17的VLAN200子接口<br />3.添加接口17的VLAN200子接口的ipv6地址2002::1<br />4.添加ARP条目，ipv6地址2002::1条目下一跳为目的mac地址为a.b.c，目的接口为17的VLAN200子接口<br />5.添加IPUC路由条目，目的地址为2002::2的报文下一跳为2002::1的ARP条目<br />6.打流仪1口发送带VLAN100标签、目的ipv6地址2002::2、字节为1500的ipv6报文<br />7.打流仪2口接收到VLAN200标签、目的ipv6地址2002::2的ipv6报文<br />8.设置VLAN200子接口mtu1400<br />9.打流仪2口接收不到报文 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api sub-if port-index 15 create vlan 100 vrf 0<br />2.hsai xnt-api sub-if port-index 17 create vlan 200 vrf 0<br />3.hsai xnt-api sub-if port-index 17 vlan 200 ipv6 add 2002::1 128 vrf 0<br />4.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2002::1 mac a.b.c sub-if port-index 17 vlan 200<br />5.hsai buffer ipuc ipv6 add fib vrf 0 2002::2 128 nh-addr 2002::1<br />8.hsai xnt-api sub-if port-index 17 vlan 200 mtu 1400 |
| 测试结果 | 步骤1、2：<br />![image-20260421174226211](agg_subif_mtu_ut.assets/image-20260421174226211.png)<br />步骤3：<br />![image-20260421174039169](agg_subif_mtu_ut.assets/image-20260421174039169.png)<br />步骤4、5：<br />![image-20260421173956833](agg_subif_mtu_ut.assets/image-20260421173956833.png)<br />步骤6：<br />![](agg_subif_mtu_ut.assets/pkt_send.png)<br />步骤7：<br />![image-20260421172612279](agg_subif_mtu_ut.assets/image-20260421172612279.png)<br />步骤8：<br />![image-20260421175456900](agg_subif_mtu_ut.assets/image-20260421175456900.png)<br />步骤9：<br />![image-20260421175626010](agg_subif_mtu_ut.assets/image-20260421175626010.png) |
| 备注     | 删除命令：<br />hsai buffer ipuc ipv6 del fib vrf 0 2002::2 128<br />hsai buffer ipuc ipv6 del ndp vrf 0 ip-da 2002::1<br />hsai xnt-api sub-if port-index 17 vlan 200 ipv6 del 2002::1 128 vrf 0<br />hsai xnt-api sub-if port-index 17 destroy vlan 200 vrf 0<br />hsai xnt-api sub-if port-index 15 destroy vlan 100 vrf 0<br />hsai buffer if add port-index 17 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test |

##### 7.设置agg口创建VLAN子接口。

| 测试目的 | 设置agg口创建VLAN子接口。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.port 16加入agg1<br />4.聚合口agg1设为三层口<br />5.聚合口agg1创建VLAN子接口 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api agg tid 1 member add port-index 16<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai xnt-api sub-if port-index 241 create vlan 100 vrf 0 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2、3：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />步骤5：<br />![image-20260421181336165](agg_subif_mtu_ut.assets/create_agg_subif.png) |
| 备注     | 删除配置：<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 0 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description hello<br />hsai xnt-api agg destroy tid 1 |

##### 8.设置agg口VLAN子接口mtu。

| 测试目的 | 设置agg口VLAN子接口mtu。 |
| -------- | ------------------------ |
| 拓扑图   | SingleDevice              |
| 脚本编号 |  |
| 预制配置 | 无 |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.port 16加入agg1<br />4.聚合口agg1设为三层口<br />5.聚合口agg1创建VLAN100子接口<br />6.聚合口agg1VLAN100子接口设置mtu |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api agg tid 1 member add port-index 16<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai xnt-api sub-if port-index 241 create vlan 100 vrf 0<br />6.hsai xnt-api sub-if port-index 241 vlan 100 mtu 2000 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2、3：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />步骤5：<br />![image-20260421181336165](agg_subif_mtu_ut.assets/create_agg_subif.png)<br />步骤6：<br />![image-20260422151425463](agg_subif_mtu_ut.assets/set_agg_subif_mtu.png) |
| 备注     | 删除命令：<br />hsai xnt-api sub-if port-index 241 destroy vlan 100 vrf 0<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 0 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description hello<br />hsai xnt-api agg destroy tid 1 |

##### 9.三层路由出agg口。

| 测试目的 | 三层路由出agg口。       |
| -------- | -------------------- |
| 拓扑图   | SingleStreamDevice   |
| 脚本编号 |          |
| 预制配置 | hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.port 16加入agg1<br />4.聚合口agg1设为三层口<br />5.添加ARP条目出聚合口agg1<br />6.添加路由条目到步骤5的ARP条目<br />7.打流仪1口发送报文<br />8.打流仪2口接收到报文 |
| 预期结果 | 配置能正常下发                 |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api agg tid 1 member add port-index 16<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2002::2 mac a.b.c port-index 241<br />6.hsai buffer ipuc ipv6 add fib vrf 0 2002::2 128 nh-addr 2002::2 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2、3：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />步骤5、6：<br />![image-20260422123037026](agg_subif_mtu_ut.assets/image-20260422123037026.png)<br />步骤7：<br />![](agg_subif_mtu_ut.assets/pkt_send.png)<br />步骤8：<br />![image-20260422123334380](agg_subif_mtu_ut.assets/image-20260422123334380.png) |
| 备注     | 删除命令：<br />hsai buffer ipuc ipv6 del fib vrf 0 2002::2 128<br />hsai buffer ipuc ipv6 del ndp vrf 0 ip-da 2002::1<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 0 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description hello<br />hsai xnt-api agg destroy tid 1 |

##### 10.三层路由出agg口VLAN子接口。

| 测试目的 | 三层路由出agg口VLAN子接口。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice        |
| 脚本编号 |  |
| 预制配置 | hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />hsai buffer if add port-index 17 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 16 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.port 16加入agg1<br />4.聚合口agg1设为三层口<br />5.聚合口agg1创建VLAN100子接口<br />6.聚合口agg1VLAN100子接口设置ipv6地址<br />7.添加ARP条目出聚合口agg1VLAN100子接口<br />8.添加路由条目，下一跳到步骤7的ARP条目<br />9.打流仪1口发送报文<br />10.打流仪2口接收到报文 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api agg tid 1 member add port-index 16<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai xnt-api sub-if port-index 241 create vlan 100 vrf 0<br />6.hsai xnt-api sub-if port-index 241 vlan 100 ipv6 add 2002::1 128 vrf 0<br />7.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2002::1 mac a.b.c sub-if port-index 241 vlan 100<br />8.hsai buffer ipuc ipv6 add fib vrf 0 2002::2 128 nh-addr 2002::1 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2、3：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />步骤5：<br />![image-20260421181336165](agg_subif_mtu_ut.assets/create_agg_subif.png)<br />步骤6：<br />![image-20260422163029321](agg_subif_mtu_ut.assets/add_ipv6.png)<br />步骤7：<br />![image-20260422162900038](agg_subif_mtu_ut.assets/add_ndp.png)<br />步骤8：<br />![image-20260422163209514](agg_subif_mtu_ut.assets/add_ipuc_v6.png)<br />步骤9：<br />![image-20260422123426861](agg_subif_mtu_ut.assets/pkt_send.png)<br />步骤10：<br />![image-20260422164222659](agg_subif_mtu_ut.assets/pkt_recv_agg_subif.png) |
| 备注     | 删除命令：<br />hsai buffer ipuc ipv6 del fib vrf 0 2002::2 128<br />hsai buffer ipuc ipv6 del ndp vrf 0 ip-da 2002::1<br />hsai xnt-api sub-if port-index 17 vlan 200 ipv6 del 2002::1 128 vrf 0<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 0 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description hello<br />hsai xnt-api agg destroy tid 1 |

##### 11.聚合口MTU测试。

| 测试目的 | 聚合口MTU测试。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice |
| 脚本编号 |  |
| 预制配置 | hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1<br />3.查看成员口状态，port17接口状态为up<br />4.聚合口agg1设为三层口, 设置mtu为1500B; port 15设为三层口, 设置mtu为2000B<br />5.添加ARP条目出聚合口agg1<br />6.添加路由条目，下一跳到步骤7的ARP条目<br />7.打流仪1口发送字节为2000Byte的报文<br />8.打流仪2口接收不到报文，丢包100%<br />9.聚合口agg1设置mtu为2000B<br />10.打流仪2口接收到报文，无丢包 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api show port-index 17<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 2000 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2002::1 mac a.b.c port-index 241<br />6.hsai buffer ipuc ipv6 add fib vrf 0 2002::2 128 nh-addr 2002::1<br />9.hsai xnt-api agg tid 1 mtu 2000 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2：<br />![image-20260612113338381](agg_subif_mtu_ut.assets/agg_add_member1.png)<br />步骤3：<br />![image-20260611190340804](agg_subif_mtu_ut.assets/show_port.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />![image-20260612112242446](agg_subif_mtu_ut.assets/set_if_route_mtu.png)<br />步骤5：<br />![image-20260612113808438](agg_subif_mtu_ut.assets/add_ndp_to_agg.png)<br />步骤6：<br />![image-20260422163209514](agg_subif_mtu_ut.assets/add_ipuc_v6.png)<br />步骤7：<br />![image-20260422123426861](agg_subif_mtu_ut.assets/pkt_send.png)<br />![image-20260422172131082](agg_subif_mtu_ut.assets/pkt_mtu_2000.png)<br />步骤8：<br />![image-20260612114145082](agg_subif_mtu_ut.assets/test_agg_mtu1.png)<br />步骤9：<br />![image-20260612114310365](agg_subif_mtu_ut.assets/set_agg_mtu2.png)<br />步骤10：<br />![image-20260612114802109](agg_subif_mtu_ut.assets/test_agg_mtu2.png) |
| 备注     | 删除命令：<br />hsai buffer ipuc ipv6 del fib vrf 0 2002::2 128<br />hsai buffer ipuc ipv6 del ndp vrf 0 ip-da 2002::1<br />hsai xnt-api agg destroy tid 1 |

##### 12.聚合口VLAN子接口MTU测试。

| 测试目的 | 聚合口VLAN子接口MTU测试。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice |
| 脚本编号 |  |
| 预制配置 | hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 2000 stats-en 1 link-mode route vrf-id 0 description test<br />hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1，port 16加入agg1<br />3.查看成员口状态，port17接口状态为up，port16接口状态为down<br />4.聚合口agg1设为三层口<br />5.聚合口agg1创建VLAN100子接口<br />6.聚合口agg1VLAN100子接口设置ipv6地址<br />7.添加ARP条目出聚合口agg1VLAN100子接口<br />8.添加路由条目，下一跳到步骤7的ARP条目<br />9.打流仪1口发送字节为2000Byte的报文<br />10.聚合口agg1VLAN100子接口设置mtu为1500B<br />11.打流仪2口接收不到报文，丢包100%<br />12.聚合口agg1VLAN100子接口设置mtu为2000B<br />13.打流仪2口接收到报文，无丢包 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 | 1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 17<br />hsai xnt-api agg tid 1 member add port-index 16<br />3.hsai xnt-api show port-index 17<br />hsai xnt-api show port-index 16<br />4.hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 1500 stats-en 1 link-mode route vrf-id 0 description test<br />5.hsai xnt-api sub-if port-index 241 create vlan 100 vrf 0<br />6.hsai xnt-api sub-if port-index 241 vlan 100 ipv6 add 2002::1 128 vrf 0<br />7.hsai buffer ipuc ipv6 add ndp vrf 0 ip-da 2002::1 mac a.b.c sub-if port-index 241 vlan 100<br />8.hsai buffer ipuc ipv6 add fib vrf 0 2002::2 128 nh-addr 2002::1<br />10.hsai xnt-api sub-if port-index 241 vlan 100 mtu 1500<br />12.hsai xnt-api sub-if port-index 241 vlan 100 mtu 2000 |
| 测试结果 | 步骤1：<br />![image-20260417114321317](agg_subif_mtu_ut.assets/agg_create.png)<br />步骤2：<br />![image-20260417115312266](agg_subif_mtu_ut.assets/agg_add_member.png)<br />步骤3：<br />![image-20260422103813872](agg_subif_mtu_ut.assets/show_port_status.png)<br />步骤4：<br />![image-20260421181926873](agg_subif_mtu_ut.assets/set_agg_route.png)<br />步骤5：<br />![image-20260421181336165](agg_subif_mtu_ut.assets/create_agg_subif.png)<br />步骤6：<br />![image-20260422163029321](agg_subif_mtu_ut.assets/add_ipv6.png)<br />步骤7：<br />![image-20260422162900038](agg_subif_mtu_ut.assets/add_ndp.png)<br />步骤8：<br />![image-20260422163209514](agg_subif_mtu_ut.assets/add_ipuc_v6.png)<br />步骤9：<br />![image-20260422123426861](agg_subif_mtu_ut.assets/pkt_send.png)<br />![image-20260422172131082](agg_subif_mtu_ut.assets/pkt_mtu_2000.png)<br />步骤10：<br />![image-20260422172608975](agg_subif_mtu_ut.assets/set_agg_subif_mtu_1500.png)<br />步骤11：<br />![image-20260422173308231](agg_subif_mtu_ut.assets/test_agg_vlanif_mtu.png)<br />步骤12：<br />![image-20260422151425463](agg_subif_mtu_ut.assets/set_agg_subif_mtu.png)<br />步骤13：<br />![image-20260422173141064](agg_subif_mtu_ut.assets/test_agg_vlanif_mtu2000.png) |
| 备注     | 删除命令：<br />hsai buffer ipuc ipv6 del fib vrf 0 2002::2 128<br />hsai buffer ipuc ipv6 del ndp vrf 0 ip-da 2002::1<br />hsai xnt-api sub-if port-index 241 vlan 100 ipv6 del 2002::1 128 vrf 0<br />hsai buffer if add port-index 241 speed 2 admin-down 0 auto-negotiation 1 duplex 0 mtu 1556 stats-en 1 link-mode bridge link-type access default-vlan 1 description hello<br />hsai xnt-api agg destroy tid 1 |

##### 13.聚合口切换主备。

| 测试目的 | 聚合口切换主备。 |
| -------- | ------------------------ |
| 拓扑图   | SingleStreamDevice |
| 脚本编号 |  |
| 预制配置 | hsai buffer vlan 1 add port-index 15<br />hsai buffer vlan 1 add port-index 16<br />hsai buffer vlan 1 add port-index 17<br />hsai buffer if add port-index 15 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 2000 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 16 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 2000 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai buffer if add port-index 17 speed 2 admin-down 0 auto-negotiation 1 duplex 1 mtu 2000 stats-en 1 link-mode bridge link-type access default-vlan 1 description test<br />hsai xnt-api route-mac a.a.a |
| 测试过程 | 1.创建聚合口agg1<br />2.port 17加入agg1，port 16加入agg1<br />3.查看成员口状态，port16接口状态为up，port17接口状态为down<br />4.打流仪1口发送字节为2000Byte的报文<br />5.打流仪2口接收到报文，无丢包<br />6.将打流仪2口与port16的连线换到打流仪2口与port17，port 16接口状态为down，port 17接口状态为up时，查看打流仪2口接收情况 |
| 预期结果 | 配置能正常下发             |
| 测试步骤 |1.hsai xnt-api agg create tid 1<br />2.hsai xnt-api agg tid 1 member add port-index 16<br />hsai xnt-api agg tid 1 member add port-index 17<br />3.hsai xnt-api show port-index 16<br />hsai xnt-api show port-index 17|
| 测试结果 ||
| 备注 ||