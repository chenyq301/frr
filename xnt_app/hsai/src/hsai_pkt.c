#include "include/hsai_pkt.h"
#include "include/hsai_if.h"
#include "include/hsai_cpu_traffic.h"

hsai_pkt_master_t *p_pkt_master = NULL;

int32 hsai_packet_sample_dump8_to_file(uint32 module, uint8 *data, uint32 len)
{
    uint32 cnt = 0;
    char line[256];
    char tmp[256];

    if (0 == len)
    {
        return CTC_E_NONE;
    }

    for (cnt = 0; cnt < len; cnt++)
    {
        if ((cnt % 16) == 0)
        {
            if (cnt != 0)
            {
                HSAI_DEBUG_WRITE_FILE_DIRECT(module, "%s", line);
            }

            sal_memset(line, 0, sizeof(line));
            sal_sprintf(tmp, "0x%04x:  ", cnt);
            if (sal_strlen(tmp) > 32)
            {
                tmp[32] = '\0';
            }
            sal_strcat(line, tmp);
        }

        sal_sprintf(tmp, "%02x", data[cnt]);
        if (sal_strlen(tmp) > 32)
        {
            tmp[32] = '\0';
        }
        sal_strcat(line, tmp);

        if ((cnt % 2) == 1)
        {
            sal_strcat(line, " ");
        }
    }

    HSAI_DEBUG_WRITE_FILE_DIRECT(module, "%s", line);

    return CTC_E_NONE;
}

STATIC int32 hsai_packet_sample_dump8(uint8 *data, uint32 len)
{
    return hsai_packet_sample_dump8_to_file(HSAI_DEBUG_MODULE_PKT, data, len);
}

int32 hsai_packet_sample_dump_info(ctc_pkt_info_t *p_info, uint32 is_tx)
{
    if (is_tx)
    {
        HSAI_PKT_MODULE_LOG_DEBUG("Tx Information");
    }
    else
    {
        HSAI_PKT_MODULE_LOG_DEBUG("Rx Information");
    }

    HSAI_PKT_MODULE_LOG_DEBUG("------------------------------------------------------------");
    HSAI_PKT_MODULE_LOG_DIRECT("flags              :   0x%08X", p_info->flags);
    HSAI_PKT_MODULE_LOG_DIRECT("oper_type          :   %d", p_info->oper_type);
    HSAI_PKT_MODULE_LOG_DIRECT("priority           :   %d", p_info->priority);
    HSAI_PKT_MODULE_LOG_DIRECT("color              :   %d", p_info->color);
    HSAI_PKT_MODULE_LOG_DIRECT("src_cos            :   %d", p_info->src_cos);
    HSAI_PKT_MODULE_LOG_DIRECT("TTL                :   %d", p_info->ttl);
    HSAI_PKT_MODULE_LOG_DIRECT("is_critical        :   %d", p_info->is_critical);
    HSAI_PKT_MODULE_LOG_DIRECT("dest_gport         :   0x%04x", p_info->dest_gport);
    HSAI_PKT_MODULE_LOG_DIRECT("dest_group_id      :   %d", p_info->dest_group_id);
    HSAI_PKT_MODULE_LOG_DIRECT("src_svid           :   %d", p_info->src_svid);
    HSAI_PKT_MODULE_LOG_DIRECT("src_cvid           :   %d", p_info->src_cvid);
    HSAI_PKT_MODULE_LOG_DIRECT("src_gport          :   0x%04x", p_info->src_port);
    HSAI_PKT_MODULE_LOG_DIRECT("logic src_gport    :   %d", p_info->logic_src_port);

    if (CTC_PKT_OPER_OAM == p_info->oper_type)
    {
        /* OAM */
        HSAI_PKT_MODULE_LOG_DIRECT("oam.type           :   %d", p_info->oam.type);
        HSAI_PKT_MODULE_LOG_DIRECT("oam.flags          :   0x%08X", p_info->oam.flags);
        HSAI_PKT_MODULE_LOG_DIRECT("oam.mep_index      :   %d", p_info->oam.mep_index);
        if (CTC_FLAG_ISSET(p_info->oam.flags, CTC_PKT_OAM_FLAG_IS_DM))
        {
            HSAI_PKT_MODULE_LOG_DIRECT("oam.dm_ts_offset   :   %d", p_info->oam.dm_ts_offset);
            HSAI_PKT_MODULE_LOG_DIRECT("oam.dm_ts.sec      :   %d", p_info->oam.dm_ts.seconds);
            HSAI_PKT_MODULE_LOG_DIRECT("oam.dm_ts.ns       :   %d", p_info->oam.dm_ts.nanoseconds);
        }
    }

    if (CTC_PKT_OPER_PTP == p_info->oper_type)
    {
        /* PTP */
        if (is_tx)
        {
            HSAI_PKT_MODULE_LOG_DIRECT("ptp.oper           :   %d", p_info->ptp.oper);
            HSAI_PKT_MODULE_LOG_DIRECT("ptp.seq_id         :   %d", p_info->ptp.seq_id);
        }

        HSAI_PKT_MODULE_LOG_DIRECT("ptp.ts.sec         :   %d", p_info->ptp.ts.seconds);
        HSAI_PKT_MODULE_LOG_DIRECT("ptp.ts.ns          :   %d", p_info->ptp.ts.nanoseconds);
    }

    if (is_tx)
    {
        /* TX */
        HSAI_PKT_MODULE_LOG_DIRECT("nh_offset          :   %d", p_info->nh_offset);
        HSAI_PKT_MODULE_LOG_DIRECT("hash               :   %d", p_info->hash);
    }
    else
    {
        /* RX */
        HSAI_PKT_MODULE_LOG_DIRECT("reason             :   %d", p_info->reason);
        HSAI_PKT_MODULE_LOG_DIRECT("vrfid              :   %d", p_info->vrfid);
        HSAI_PKT_MODULE_LOG_DIRECT("packet_type        :   %d", p_info->packet_type);
        HSAI_PKT_MODULE_LOG_DIRECT("src_chip           :   %d", p_info->src_chip);
        HSAI_PKT_MODULE_LOG_DIRECT("payload_offset     :   %d", p_info->payload_offset);
    }

    HSAI_PKT_MODULE_LOG_DEBUG("------------------------------------------------------------");
    return CTC_E_NONE;
}

int32 hsai_packet_sample_dump_pkt_buf(ctc_pkt_buf_t *p_pkt_data, uint32 buf_count)
{
    ctc_pkt_buf_t *p_data = NULL;
    uint32 i = 0;

    HSAI_PKT_MODULE_LOG_DEBUG("------------------------------------------------------------");

    for (i = 0; i < buf_count; i++)
    {
        p_data = &(p_pkt_data[i]);
        HSAI_PKT_MODULE_LOG_DIRECT("Buffer %d : Length %d", i, p_data->len);
        HSAI_PKT_MODULE_LOG_DIRECT("------------------------------------------------");
        hsai_packet_sample_dump8(p_data->data, p_data->len);
    }

    HSAI_PKT_MODULE_LOG_DEBUG("------------------------------------------------------------");
    return CTC_E_NONE;
}

int32 hsai_packet_sample_build_raw_pkt(uint8 *p_pkt, ctc_pkt_rx_t *p_pkt_rx)
{
    uint32 i = 0;
    uint8 *p = p_pkt;

    for (i = 0; i < p_pkt_rx->buf_count; i++)
    {
        sal_memcpy(p, p_pkt_rx->pkt_buf[i].data, p_pkt_rx->pkt_buf[i].len);
        p += p_pkt_rx->pkt_buf[i].len;
    }

    return CTC_E_NONE;
}

int32 hsai_packet_sample_dump_raw_pkt(ctc_pkt_rx_t *p_pkt_rx)
{
    uint8 *p_pkt = NULL;
    uint8 *p = NULL;
    uint16 data_len = 0;

    p_pkt = sal_malloc(p_pkt_rx->pkt_len);
    if (NULL == p_pkt)
    {
        return CTC_E_NO_MEMORY;
    }

    hsai_packet_sample_build_raw_pkt(p_pkt, p_pkt_rx);

    p = p_pkt;
    if (p_pkt_rx->eth_hdr_len)
    {
        HSAI_PKT_MODULE_LOG_DIRECT("ETH Header Length : %d", p_pkt_rx->eth_hdr_len);
        HSAI_PKT_MODULE_LOG_DIRECT("------------------------------------------------");
        hsai_packet_sample_dump8(p, p_pkt_rx->eth_hdr_len);
        p += p_pkt_rx->eth_hdr_len;
    }

    if (p_pkt_rx->pkt_hdr_len)
    {
        HSAI_PKT_MODULE_LOG_DIRECT("Packet Header Length : %d", p_pkt_rx->pkt_hdr_len);
        HSAI_PKT_MODULE_LOG_DIRECT("------------------------------------------------");
        hsai_packet_sample_dump8(p, p_pkt_rx->pkt_hdr_len);
        p += p_pkt_rx->pkt_hdr_len;
    }

    if (p_pkt_rx->stk_hdr_len)
    {
        HSAI_PKT_MODULE_LOG_DIRECT("Stacking Header Length : %d", p_pkt_rx->stk_hdr_len);
        HSAI_PKT_MODULE_LOG_DIRECT("------------------------------------------------");
        hsai_packet_sample_dump8(p, p_pkt_rx->stk_hdr_len);
        p += p_pkt_rx->stk_hdr_len;
    }

    p = p_pkt + CTC_PKT_TOTAL_HDR_LEN(p_pkt_rx);
    data_len = p_pkt_rx->pkt_len - CTC_PKT_TOTAL_HDR_LEN(p_pkt_rx);

    HSAI_PKT_MODULE_LOG_DIRECT("Packet Data Length : %d", data_len);
    HSAI_PKT_MODULE_LOG_DIRECT("------------------------------------------------");
    hsai_packet_sample_dump8(p, data_len);

    sal_free(p_pkt);
    p_pkt = NULL;

    return CTC_E_NONE;
}

xnt_tl_pkt_type_t
hsai_packet_type_map(uint8 ctc_pkt_type)
{
    
    if(CTC_PARSER_PKT_TYPE_ETHERNET == ctc_pkt_type)
    {
        return XNT_TL_PKT_TYPE_ETHERNET;
    }
    else if(CTC_PARSER_PKT_TYPE_IP_OR_IPV6 == ctc_pkt_type)
    {
        return XNT_TL_PKT_TYPE_IP_OR_IPV6;
    }
    else if(CTC_PARSER_PKT_TYPE_IPV6 == ctc_pkt_type)
    {
        return XNT_TL_PKT_TYPE_IPV6;
    }
    else
    {
        return XNT_TL_PKT_TYPE_UNKNOWN;
    }

    return XNT_TL_PKT_TYPE_UNKNOWN;
}

xnt_tl_packet_to_cpu_reason_t
hsai_packet_to_cpu_reason_map(ctc_pkt_cpu_reason_t ctc_reason)
{

    if(CTC_PKT_CPU_REASON_L3_COPY_CPU == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_IP_COPY_TO_CPU;
    }
    else if(CTC_PKT_CPU_REASON_FWD_CPU == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_IP_REDIRECT_TO_CPU;
    }
    else if((CTC_PKT_CPU_REASON_OAM + CTC_OAM_EXCP_LEARNING_BFD_TO_CPU) == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_BFD_LEARNING;
    }
    else if((CTC_PKT_CPU_REASON_L3_PDU + CTC_L3PDU_ACTION_INDEX_ARP) == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_L3_PDU_ARP;
    }
    else if((CTC_PKT_CPU_REASON_L3_PDU + CTC_L3PDU_ACTION_INDEX_ICMPV6) == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_L3_PDU_ICMPV6;
    }
    else if(CTC_PKT_CPU_REASON_LINK_ID_FAIL == ctc_reason)
    {
        return XNT_TL_PACKET_TO_CPU_REASON_IPV6_LINK_LOCAL;
    }
    else if((CTC_PKT_CPU_REASON_L2_PDU + CTC_L2PDU_ACTION_INDEX_XNT_DEFAULT) <= ctc_reason && 
            (CTC_PKT_CPU_REASON_L2_PDU + CTC_L2PDU_ACTION_INDEX_XNT_INDEX15) >= ctc_reason)
    {
        return HSAI_CPU_TRAFFIC_MAP_CTC_REASON_TO_XNT(ctc_reason - CTC_PKT_CPU_REASON_L2_PDU);
    }

    return XNT_TL_PACKET_TO_CPU_REASON_UNKNOWN;
}

int hsai_packet_rx_proc_isr(ctc_pkt_rx_t *p_pkt_rx)
{
    if (CTC_PKT_CPU_REASON_NPM_IM_DELAY == p_pkt_rx->rx_info.reason)
    {
        HSAI_PKT_MODULE_LOG_DEBUG("im flow id %u : ", p_pkt_rx->rx_info.efd_flow_id);
        HSAI_PKT_MODULE_LOG_DEBUG("    ingress timestamp: seconds %u, nanoseconds %u", p_pkt_rx->rx_info.ptp.ts.seconds,
                                  p_pkt_rx->rx_info.ptp.ts.nanoseconds);
        HSAI_PKT_MODULE_LOG_DEBUG("    egress  timestamp: seconds %u, nanoseconds %u",
                                  p_pkt_rx->rx_info.ptp.egs_ts.seconds, p_pkt_rx->rx_info.ptp.egs_ts.nanoseconds);
        return CTC_E_NONE;
    }

    if (CTC_PKT_MODE_ETH == p_pkt_rx->mode)
    {
        HSAI_PKT_MODULE_LOG_DEBUG("RX Packet by ETH ");
    }
    else
    {
        HSAI_PKT_MODULE_LOG_DEBUG("RX Packet by DMA channel %d ", p_pkt_rx->dma_chan);
    }

    HSAI_PKT_ERROR_RETURN(hsai_packet_sample_dump_info(&p_pkt_rx->rx_info, FALSE));

    HSAI_PKT_MODULE_LOG_DEBUG("Packet in %d buffers : Length %d, Header Length (ETH %d, Packet %d, Stacking %d)",
                              p_pkt_rx->buf_count, p_pkt_rx->pkt_len, p_pkt_rx->eth_hdr_len, p_pkt_rx->pkt_hdr_len,
                              p_pkt_rx->stk_hdr_len);
    HSAI_PKT_ERROR_RETURN(hsai_packet_sample_dump_pkt_buf(p_pkt_rx->pkt_buf, p_pkt_rx->buf_count));

    HSAI_PKT_MODULE_LOG_DEBUG("Packet in one consistent buffer : Length %d, Header Length (ETH %d, Packet %d)",
                              p_pkt_rx->pkt_len, p_pkt_rx->eth_hdr_len, p_pkt_rx->pkt_hdr_len);
    HSAI_PKT_ERROR_RETURN(hsai_packet_sample_dump_raw_pkt(p_pkt_rx));

    if (p_pkt_master->rx_cb)
    {
        xnt_tl_packet_rx_t rx;
        uint8 *p_pkt = NULL;
        uint8 *p = NULL;

        p_pkt = sal_malloc(p_pkt_rx->pkt_len);
        if (NULL == p_pkt)
        {
            return HSAI_E_NO_MEMORY;
        }

        hsai_packet_sample_build_raw_pkt(p_pkt, p_pkt_rx);

        p = p_pkt;
        if (p_pkt_rx->eth_hdr_len)
        {
            p += p_pkt_rx->eth_hdr_len;
        }

        if (p_pkt_rx->pkt_hdr_len)
        {
            p += p_pkt_rx->pkt_hdr_len;
        }

        if (p_pkt_rx->stk_hdr_len)
        {
            p += p_pkt_rx->stk_hdr_len;
        }

        p = p_pkt + CTC_PKT_TOTAL_HDR_LEN(p_pkt_rx);

        rx.len = p_pkt_rx->pkt_len - CTC_PKT_TOTAL_HDR_LEN(p_pkt_rx);
        rx.pkt = p;
        rx.port_index = hsai_if_gport_to_port_index(p_pkt_rx->rx_info.src_port);

        rx.pkt_type = hsai_packet_type_map(p_pkt_rx->rx_info.packet_type);
        rx.reason = hsai_packet_to_cpu_reason_map(p_pkt_rx->rx_info.reason);

        p_pkt_master->rx_cb(&rx);

        sal_free(p_pkt);
    }

    return HSAI_E_NONE;
}

int hsai_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb)
{
    if(NULL == p_pkt_master)
    {
        return HSAI_E_NOT_INIT;
    }

    p_pkt_master->rx_cb = rx_cb;

    return HSAI_E_NONE;
}

int32 hsai_packet_tx(uint8 *user_buffer, uint32 user_buffer_len, uint16 vlan, uint32 gport)
{
    static ctc_pkt_tx_t pkt_tx;
    ctc_pkt_tx_t *p_pkt_tx = &pkt_tx;
    ctc_pkt_info_t *p_tx_info = &(p_pkt_tx->tx_info);
    ctc_pkt_skb_t *p_skb = &(p_pkt_tx->skb);

    sal_memset(&pkt_tx, 0, sizeof(pkt_tx));

    p_tx_info->ttl = 255;

    pkt_tx.mode = CTC_PKT_MODE_DMA;
    p_tx_info->dest_gport = gport;

    p_tx_info->flags |= CTC_PKT_FLAG_NH_OFFSET_BYPASS;

    p_skb->data = user_buffer;
    p_skb->len = user_buffer_len;

    HSAI_PKT_ERROR_RETURN(ctc_packet_tx(p_pkt_tx));

    return HSAI_E_NONE;
}

void hsai_packet_tx_example(void *data)
{
    HSAI_PKT_MODULE_LOG_DEBUG("data ptr address: %p, p_pkt_master ptr address: %p", data, p_pkt_master);

    ctc_sal_task_sleep(10000);

    static uint8 pkt_buf_uc[CTC_PKT_MTU] =
    {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x81, 0x00, 0x00, 0x0a,
        0x08, 0x00, 0x45, 0x00, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x22, 0xf5, 0xc7, 0xc7,
        0xc7, 0x01, 0xc8, 0x01, 0x01, 0x01, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa,
        0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa,
        0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa, 0xaa, 0xdd, 0xaa, 0xaa
    };

    uint32 pkt_buf_uc_len = 80;
    uint32 gport = 0x0001;

    hsai_packet_tx(pkt_buf_uc, pkt_buf_uc_len, 0, gport);

    return;
}

int hsai_pkt_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *pkt_module_info = NULL;

    p_pkt_master = (hsai_pkt_master_t *)sal_malloc(sizeof(hsai_pkt_master_t));
    pkt_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_PKT_PTR_CHECK(p_pkt_master);
    HSAI_PKT_PTR_CHECK(pkt_module_info);

    sal_memset(p_pkt_master, 0, sizeof(hsai_pkt_master_t));
    sal_memset(pkt_module_info, 0, sizeof(hsai_module_info_t));

    pkt_module_info->module = HSAI_MODULE_PKT;
    pkt_module_info->data = p_pkt_master;

    hsai_master->module_info[HSAI_MODULE_PKT] = pkt_module_info;

#if 0
    if(0 != sal_task_create(&(p_pkt_master->pkt_tx_task), "hsai_packet_tx_thread", 256*1024, 0, hsai_packet_tx_example, p_pkt_master))
    {
        HSAI_PKT_MODULE_LOG_DEBUG("hsai pkt tx task create fail!");
        return HSAI_E_INIT_FAIL;
    }
#endif

    HSAI_MODULE_LOG_DEBUG("hsai pkt master init success!");

    return HSAI_E_NONE;
}
