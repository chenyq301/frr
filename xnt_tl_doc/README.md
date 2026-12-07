## 功能模块以及版本定义

目前研制约定，采用多次版本release开发，具体版本发布功能通过《`软件阶段计划.pdf`》[^1]进行查看；

## 软件接口使用说明

目前方案支持以下二种接口使用方式， 具体模块接口通过《`Buffer接口格式定义文档.pdf`》[^2] 和《 `软件API接口文档.pdf`》[^3]中参考；

### Buffer API 接口

Buffer API 接口 通过用户输入 buffer 和 size 进行配置， 目前根据会议结论，其参考如下：

> 具体格式参考《`Buffer接口格式定义文档.pdf`》 根据Buffer格式图形示意图，生成的工程头文件《`xnt_tl_buffer_parser.h`》[^4]

> buffer中参数采用网络字节序，即大端字节序。

- create
    通过《`Buffer接口格式定义文档.pdf`》指定的格式进行创建配置项；

- delete
    通过《`Buffer接口格式定义文档.pdf`》指定的格式进行删除；（删除要求对所有的字段跟创建时一样）
- update
    不支持
- get
    通过api方式支持，参考《`软件API接口文档.pdf`》；

### 函数 API 接口

api 接口为外部使用接口， 目前模块对外提供 CURD 接口方式进行编程；其API约定格式如下：

> 具体工程头文件《`xnt_tl_api.h`》[^ 5]

> 函数API接口中的参数采用小端序。

- create
    xnt_tl__<模块>\_add()
- delete

    xnt_tl__<模块>\_del()
- 更新

    xnt_tl__<模块>\_update()
- 查询

    xnt_tl__<模块>\_get()

    xnt_tl__<模块>\_gets()

## 事件通知接口

事件通知接口， 进支持api方式进行访问；

```c
int xnt_tl_notify_receive_cb_example(xnt_tl_notify_info_t *notify_info)
{
    switch(notify_info->event)
    {
        case XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED:
            // 接口状态变化，用户根据需要自行调用处理函数
            break;
        case XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT:
            // 端口统计上报，用户根据需要自行调用处理函数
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



## 系统发包函数接口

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

## 系统收包函数接口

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

## 接口映射关系配置

参照`port-mapping.json`[^6] 配置接口序号和芯片的logic port之间的关系。

```c
{
    "ports": [
        {
            "logic_port": "0x0001",
            "ifindex": 1
        },
        {
            "logic_port": "0x0000",
            "ifindex": 2
        },
        {
            "logic_port": "0x0003",
            "ifindex": 3
        },
        {
            "logic_port": "0x0002",
            "ifindex": 4
        }
    ]
}
```



[^1]: [软件阶段计划.pdf](软件阶段计划.pdf)
[^2]: [Buffer接口格式定义文档.pdf](Buffer接口格式定义文档.pdf)
[^3]: [软件API接口文档.pdf](软件API接口文档.pdf)
[^4]: [xnt_tl_buffer_parser.h](./接口代码/xnt_tl_buffer_parser.h)
[^5]: [xnt_tl_api.h](./接口代码/xnt_tl_api.h)
[^6]: [port-mapping.json](./接口代码/port-mapping.json)
