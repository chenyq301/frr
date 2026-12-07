#include "include/hsai.h"
#include "include/hsai_agg.h"
#include "include/hsai_bfd.h"
#include "include/hsai_debug.h"
#include "include/hsai_if.h"
#include "include/hsai_ipuc.h"
#include "include/hsai_notify.h"
#include "include/hsai_pkt.h"
#include "include/hsai_qos.h"
#include "include/hsai_srv6.h"
#include "include/hsai_stats.h"
#include "include/hsai_vlan.h"
#include "include/hsai_cpu_traffic.h"
#include "include/hsai_acl.h"
#include "include/hsai_twamp.h"
#include "include/hsai_fdb.h"
#include "include/hsai_svi.h"
#include "include/hsai_lib.h"

const uint8 hsai_lchip_id = 0;

hsai_master_t *p_hsai_master = NULL;

uint16 GICREN_TableCRC16[] = {
    0x0000, 0x8005, 0x800F, 0x000A, 0x801B, 0x001E, 0x0014, 0x8011, 0x8033, 0x0036, 0x003C, 0x8039, 0x0028, 0x802D,
    0x8027, 0x0022, 0x8063, 0x0066, 0x006C, 0x8069, 0x0078, 0x807D, 0x8077, 0x0072, 0x0050, 0x8055, 0x805F, 0x005A,
    0x804B, 0x004E, 0x0044, 0x8041, 0x80C3, 0x00C6, 0x00CC, 0x80C9, 0x00D8, 0x80DD, 0x80D7, 0x00D2, 0x00F0, 0x80F5,
    0x80FF, 0x00FA, 0x80EB, 0x00EE, 0x00E4, 0x80E1, 0x00A0, 0x80A5, 0x80AF, 0x00AA, 0x80BB, 0x00BE, 0x00B4, 0x80B1,
    0x8093, 0x0096, 0x009C, 0x8099, 0x0088, 0x808D, 0x8087, 0x0082, 0x8183, 0x0186, 0x018C, 0x8189, 0x0198, 0x819D,
    0x8197, 0x0192, 0x01B0, 0x81B5, 0x81BF, 0x01BA, 0x81AB, 0x01AE, 0x01A4, 0x81A1, 0x01E0, 0x81E5, 0x81EF, 0x01EA,
    0x81FB, 0x01FE, 0x01F4, 0x81F1, 0x81D3, 0x01D6, 0x01DC, 0x81D9, 0x01C8, 0x81CD, 0x81C7, 0x01C2, 0x0140, 0x8145,
    0x814F, 0x014A, 0x815B, 0x015E, 0x0154, 0x8151, 0x8173, 0x0176, 0x017C, 0x8179, 0x0168, 0x816D, 0x8167, 0x0162,
    0x8123, 0x0126, 0x012C, 0x8129, 0x0138, 0x813D, 0x8137, 0x0132, 0x0110, 0x8115, 0x811F, 0x011A, 0x810B, 0x010E,
    0x0104, 0x8101, 0x8303, 0x0306, 0x030C, 0x8309, 0x0318, 0x831D, 0x8317, 0x0312, 0x0330, 0x8335, 0x833F, 0x033A,
    0x832B, 0x032E, 0x0324, 0x8321, 0x0360, 0x8365, 0x836F, 0x036A, 0x837B, 0x037E, 0x0374, 0x8371, 0x8353, 0x0356,
    0x035C, 0x8359, 0x0348, 0x834D, 0x8347, 0x0342, 0x03C0, 0x83C5, 0x83CF, 0x03CA, 0x83DB, 0x03DE, 0x03D4, 0x83D1,
    0x83F3, 0x03F6, 0x03FC, 0x83F9, 0x03E8, 0x83ED, 0x83E7, 0x03E2, 0x83A3, 0x03A6, 0x03AC, 0x83A9, 0x03B8, 0x83BD,
    0x83B7, 0x03B2, 0x0390, 0x8395, 0x839F, 0x039A, 0x838B, 0x038E, 0x0384, 0x8381, 0x0280, 0x8285, 0x828F, 0x028A,
    0x829B, 0x029E, 0x0294, 0x8291, 0x82B3, 0x02B6, 0x02BC, 0x82B9, 0x02A8, 0x82AD, 0x82A7, 0x02A2, 0x82E3, 0x02E6,
    0x02EC, 0x82E9, 0x02F8, 0x82FD, 0x82F7, 0x02F2, 0x02D0, 0x82D5, 0x82DF, 0x02DA, 0x82CB, 0x02CE, 0x02C4, 0x82C1,
    0x8243, 0x0246, 0x024C, 0x8249, 0x0258, 0x825D, 0x8257, 0x0252, 0x0270, 0x8275, 0x827F, 0x027A, 0x826B, 0x026E,
    0x0264, 0x8261, 0x0220, 0x8225, 0x822F, 0x022A, 0x823B, 0x023E, 0x0234, 0x8231, 0x8213, 0x0216, 0x021C, 0x8219,
    0x0208, 0x820D, 0x8207, 0x0202};

uint16 GICREN_CalcCRC16(unsigned char *data, unsigned char len)
{
    unsigned char Index;
    uint16 Init = 0xffff;
    while (len--)
    {
        Index = (unsigned char)(Init >> 8) ^ (*(data++));
        Init = GICREN_TableCRC16[Index] ^ (Init << 8);
    }
    return Init;
}

int hsai_l3if_global_route_mac_set(mac_addr_t route_mac)
{
    HSAI_MODULE_LOG_DEBUG("route mac: %02X%02X.%02X%02X.%02X%02X", route_mac[0], route_mac[1], route_mac[2],
                          route_mac[3], route_mac[4], route_mac[5]);

    HSAI_ERROR_RETURN(ctc_l3if_set_router_mac(route_mac));

    return HSAI_E_NONE;
}

int hsai_l3if_global_route_mac_get(mac_addr_t route_mac)
{
    HSAI_ERROR_RETURN(ctc_l3if_get_router_mac(route_mac));

    return HSAI_E_NONE;
}

void *hsai_get_moudle_master(hsai_module_id_t module)
{
    if (module < 0 || module >= HSAI_MODULE_MAX)
    {
        return NULL;
    }

    return p_hsai_master->module_info[module]->data;
}

extern int32 ctc_cli_read(int32 ctc_shell_mode);

void hsai_cli_server_thread(void *data)
{
    ctc_cli_read(1);
    return;
}

int hsai_start_cli_server()
{
    if (0 != sal_task_create(&(p_hsai_master->cli_task), "hsai_cli_server_thread", 256 * 1024, 0,
                             hsai_cli_server_thread, NULL))
    {
        HSAI_MODULE_LOG_DEBUG("hsai cli server task create fail!");
        return HSAI_E_INIT_FAIL;
    }

    return HSAI_E_NONE;
}

char *hsai_intr_abnormal_action_str(ctc_interrupt_fatal_intr_action_t action)
{
    switch (action)
    {
    case CTC_INTERRUPT_FATAL_INTR_NULL:
        return "Ignore";
    case CTC_INTERRUPT_FATAL_INTR_LOG:
        return "Log";
    case CTC_INTERRUPT_FATAL_INTR_RESET:
        return "Reset Chip";
    default:
        return "Unknown";
    }
}

int32 hsai_isr_chip_abnormal_isr(uint8 gchip, void *p_data)
{
    ctc_interrupt_abnormal_status_t *p_status = NULL;
    char action_str[20];
    uint8 index = 0;

    sal_memset(action_str, 0, sizeof(action_str));
    CTC_PTR_VALID_CHECK(p_data);
    p_status = (ctc_interrupt_abnormal_status_t *)p_data;

    HSAI_MODULE_LOG_ERROR("### Detect Chip Abnormal Interrupt ###");
    HSAI_MODULE_LOG_RAW("Type          :   %d\n", p_status->type.intr);
    HSAI_MODULE_LOG_RAW("Sub Type      :   %d\n", p_status->type.sub_intr);
    HSAI_MODULE_LOG_RAW("Low Type      :   %d\n", p_status->type.low_intr);
    HSAI_MODULE_LOG_RAW("Status Bits   :   %d\n", p_status->status.bit_count);
    HSAI_MODULE_LOG_RAW("Status        : ");

    for (index = 0; index < CTC_INTR_STAT_SIZE; index++)
    {
        if (0 == index % 4)
        {
            HSAI_MODULE_LOG_RAW("%s", "\n");
            HSAI_MODULE_LOG_RAW("%17s", " ");
        }
        HSAI_MODULE_LOG_RAW(" %08X", p_status->status.bmp[index]);
    }

    HSAI_MODULE_LOG_RAW("\nAction        :   %s\n", hsai_intr_abnormal_action_str(p_status->action));

    return CTC_E_NONE;
}

int hsai_oam_status_update_isr(uint8 gchip, void *p_data)
{
    ctc_oam_event_t *p_event = p_data;

    HSAI_PTR_CHECK(p_event)

    for (int i = 0; i < p_event->valid_entry_num; i++)
    {
        if (p_event->oam_event_entry[i].mep_type == CTC_OAM_MEP_TYPE_IP_BFD)
        {
            hsai_bfd_status_update_isr(&p_event->oam_event_entry[i]);
        }
    }
    return HSAI_E_NONE;
}

int hsai_module_init()
{
    hsai_debug_module_init();

    p_hsai_master = (hsai_master_t *)sal_malloc(sizeof(hsai_master_t));
    HSAI_PTR_CHECK(p_hsai_master);

    sal_memset(p_hsai_master, 0, sizeof(hsai_master_t));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->l3if_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->l3if_id_pool, HSAI_L3IF_ID_START, HSAI_L3IF_ID_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->stats_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->stats_id_pool, HSAI_STATS_ID_START, HSAI_STATS_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->acl_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->acl_id_pool, HSAI_ACL_ID_START, HSAI_ACL_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->scl_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->scl_id_pool, HSAI_SCL_ID_START, HSAI_SCL_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->arp_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->arp_id_pool, HSAI_ARP_ID_START, HSAI_ARP_ID_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->nexthop_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(
        ctc_opf_init_offset(&p_hsai_master->nexthop_id_pool, HSAI_NEXTHOP_ID_START, HSAI_NEXTHOP_ID_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->logic_port_pool.pool_type, 1));
    HSAI_ERROR_RETURN(
        ctc_opf_init_offset(&p_hsai_master->logic_port_pool, HSAI_LOGIC_PORT_START, HSAI_LOGIC_PORT_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->cid_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->cid_pool, HSAI_CID_START, HSAI_CID_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->metadata_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->metadata_pool, HSAI_METADATA_START, HSAI_METADATA_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->l2hdr_index_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->l2hdr_index_pool, HSAI_L2HDR_INDEX_START, HSAI_L2HDR_INDEX_MAX_COUNT));

    HSAI_ERROR_RETURN(ctc_opf_init2(&p_hsai_master->mep_id_pool.pool_type, 1));
    HSAI_ERROR_RETURN(ctc_opf_init_offset(&p_hsai_master->mep_id_pool, 1, HSAI_MEP_ID_MAX));

    HSAI_ERROR_RETURN(hsai_stats_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_if_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_agg_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_vlan_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_ipuc_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_srv6_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_qos_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_bfd_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_pkt_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_notify_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_cpu_traffic_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_acl_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_twamp_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_fdb_module_init(p_hsai_master));
    HSAI_ERROR_RETURN(hsai_svi_module_init(p_hsai_master));
	HSAI_ERROR_RETURN(hsai_lib_module_init(p_hsai_master));

    HSAI_ERROR_RETURN(ctc_interrupt_register_event_cb(CTC_EVENT_ABNORMAL_INTR, hsai_isr_chip_abnormal_isr));

    HSAI_ERROR_RETURN(ctc_interrupt_register_event_cb(CTC_EVENT_OAM_STATUS_UPDATE, hsai_oam_status_update_isr));

    //HSAI_ERROR_RETURN(ctc_port_set_property(0x00fa, CTC_PORT_PROP_REPLACE_DSCP_EN, TRUE));

    HSAI_MODULE_LOG_DEBUG("hsai master init success!");

    return HSAI_E_NONE;
}
