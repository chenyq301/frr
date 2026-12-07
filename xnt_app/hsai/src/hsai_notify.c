#include "include/hsai_notify.h"
#include "include/hsai_if.h"

hsai_notify_master_t *p_notify_master = NULL;

int hsai_notify_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb)
{

    p_notify_master->notify_cb = notify_cb;

    return HSAI_E_NONE;
}

int hsai_notify_port_stats()
{
    hsai_if_master_t *if_master = NULL;
    hsai_if_info_t *if_info = NULL;
    struct ctc_avl_node *node = NULL;
    xnt_tl_notify_info_t notify_info;
    hsai_port_stats_info_t stats_info;
    xnt_tl_port_info_t *port_info = &notify_info.u.port_stats_report.port_info;
    uint32 gport;
    
    if (access("/tmp/port_stats_disable", F_OK) == 0)
        return 0;

    if (NULL == p_notify_master->notify_cb)
    {
        return HSAI_E_NONE;
    }

    if_master = (hsai_if_master_t *)hsai_get_moudle_master(HSAI_MODULE_INTERFACE);
    if (NULL == if_master)
    {
        return HSAI_E_INIT_FAIL;
    }

    CTC_AVL_TREE_LOOP(if_master->if_tree, if_info, node)
    {
        if (HSAI_IS_LINKAGG_PORT(if_info->gport))
        {
            continue;
        }

        sal_memset(&notify_info, 0, sizeof(xnt_tl_notify_info_t));
        sal_memset(&stats_info, 0, sizeof(hsai_port_stats_info_t));

        gport = if_info->gport;

        notify_info.event = XNT_TL_NOTIFY_EVENT_PORT_STATS_REPORT;
        notify_info.level = XNT_TL_NOTIFY_LEVEL_INFO;

        notify_info.u.port_stats_report.port_index = hsai_if_gport_to_port_index(gport);

        port_info->prot_config.link_mode = if_info->config.link_mode;
        port_info->prot_config.admin_down = if_info->config.admin_down;
        port_info->prot_config.auto_negotiation = if_info->config.auto_negotiation;
        port_info->prot_config.duplex_mode = if_info->config.duplex_mode;
        port_info->prot_config.speed = if_info->config.speed;
        port_info->prot_config.mtu = if_info->config.mtu;
        port_info->prot_config.stats_en = if_info->config.stats;
        if (HSAI_PORT_LINK_MODE_BRIDGE == if_info->config.link_mode)
        {
            port_info->prot_config.u.bridge_config.default_vlan = if_info->config.u.bridge_config.default_vlan;
            port_info->prot_config.u.bridge_config.vlan_mode = if_info->config.u.bridge_config.vlan_mode;
        }
        else
        {
            port_info->prot_config.u.route_config.vrf = if_info->config.u.route_config.vrf;
            sal_memcpy(port_info->prot_config.u.route_config.route_mac, if_info->config.u.route_config.route_mac,
                       sizeof(mac_addr_t));
        }

        sal_strncpy(port_info->prot_config.description, if_info->config.description, sizeof(XNT_TL_MAX_STR_LEN));

        HSAI_ERROR_RETURN(hsai_if_get_link_state(gport, (hsai_port_link_state_t *)&port_info->link_state));

        HSAI_ERROR_RETURN(hsai_if_get_stats(gport, &stats_info));

        port_info->stats_info.rx_byte = stats_info.rx_byte;
        port_info->stats_info.rx_count = stats_info.rx_count;
        port_info->stats_info.tx_byte = stats_info.tx_byte;
        port_info->stats_info.tx_count = stats_info.tx_count;
        port_info->stats_info.crc_count = stats_info.rx_crc_count;
        port_info->stats_info.error_count = stats_info.rx_error_count + stats_info.tx_error_count;

        p_notify_master->notify_cb(&notify_info);
    }

    return HSAI_E_NONE;
}

int hsai_notify_port_state_changed(uint32 gport, bool is_up)
{
    xnt_tl_notify_info_t notify_info;

    sal_memset(&notify_info, 0, sizeof(xnt_tl_notify_info_t));

    if (NULL == p_notify_master->notify_cb)
    {
        return HSAI_E_NONE;
    }

    notify_info.event = XNT_TL_NOTIFY_EVENT_LINK_STATE_CHANGED;
    notify_info.level = XNT_TL_NOTIFY_LEVEL_INFO;
    notify_info.u.link_state_changed.link_state = is_up ? XNT_TL_PORT_LINK_STATE_UP : XNT_TL_PORT_LINK_STATE_DOWN;
    notify_info.u.link_state_changed.port_index = hsai_if_gport_to_port_index(gport);

    p_notify_master->notify_cb(&notify_info);

    return HSAI_E_NONE;
}

int hsai_notify_bfd_state_changed(ctc_oam_bfd_lmep_info_t *bfd_lmep, ctc_oam_bfd_rmep_info_t *bfd_rmep)
{
    xnt_tl_notify_info_t notify_info;

    sal_memset(&notify_info, 0, sizeof(xnt_tl_notify_info_t));

    if (NULL == p_notify_master->notify_cb)
    {
        return HSAI_E_NONE;
    }

    notify_info.event = XNT_TL_NOTIFY_EVENT_BFD_STATE_CHANGED;
    notify_info.level = XNT_TL_NOTIFY_LEVEL_INFO;
    notify_info.u.bfd_state_changed.local_discr = bfd_lmep->local_discr;
    notify_info.u.bfd_state_changed.local_session_en = bfd_lmep->mep_en;
    notify_info.u.bfd_state_changed.local_state = bfd_lmep->loacl_state;
    notify_info.u.bfd_state_changed.local_diag = bfd_lmep->local_diag;
    notify_info.u.bfd_state_changed.local_detect_mult = bfd_lmep->local_detect_mult;
    notify_info.u.bfd_state_changed.actual_tx_interval = bfd_lmep->actual_tx_interval;
    notify_info.u.bfd_state_changed.desired_min_tx_interval = bfd_lmep->desired_min_tx_interval;
    notify_info.u.bfd_state_changed.single_hop = bfd_lmep->single_hop;
    notify_info.u.bfd_state_changed.cc_en = bfd_lmep->cc_enable;

    notify_info.u.bfd_state_changed.remote_discr = bfd_rmep->remote_discr;
    notify_info.u.bfd_state_changed.remote_session_en = bfd_rmep->mep_en;
    notify_info.u.bfd_state_changed.remote_state = bfd_rmep->remote_state;
    notify_info.u.bfd_state_changed.remote_diag = bfd_rmep->remote_diag;
    notify_info.u.bfd_state_changed.remote_detect_mult = bfd_rmep->remote_detect_mult;
    notify_info.u.bfd_state_changed.actual_rx_interval = bfd_rmep->actual_rx_interval;
    notify_info.u.bfd_state_changed.required_min_rx_interval = bfd_rmep->required_min_rx_interval;
    notify_info.u.bfd_state_changed.first_pkt_rx = bfd_rmep->first_pkt_rx;
    notify_info.u.bfd_state_changed.mis_connect = bfd_rmep->mis_connect;

    p_notify_master->notify_cb(&notify_info);

    return HSAI_E_NONE;
}

void hsai_notify_thread(void *data)
{
    for (;;)
    {
        sleep(HSAI_NOTIFY_PORT_REPORT_TIMER);
        hsai_notify_port_stats();
    }

    return;
}

int hsai_notify_set_port_stats_report_timer(uint32 interval)
{
    HSAI_NOTIFY_PORT_REPORT_TIMER = interval;
    return HSAI_E_NONE;
}

int hsai_notify_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *notify_module_info = NULL;

    p_notify_master = (hsai_notify_master_t *)sal_malloc(sizeof(hsai_notify_master_t));
    notify_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_NOTIFY_PTR_CHECK(p_notify_master);
    HSAI_NOTIFY_PTR_CHECK(notify_module_info);

    sal_memset(p_notify_master, 0, sizeof(hsai_notify_master_t));
    sal_memset(notify_module_info, 0, sizeof(hsai_module_info_t));

    notify_module_info->module = HSAI_MODULE_NOTIFY;
    notify_module_info->data = p_notify_master;

    hsai_master->module_info[HSAI_MODULE_NOTIFY] = notify_module_info;

    HSAI_NOTIFY_PORT_REPORT_TIMER = 10;

    HSAI_MODULE_LOG_DEBUG("hsai notify master init success!");

    if (0 !=
        sal_task_create(&(p_notify_master->notify_task), "hsai_notify_thread", 256 * 1024, 0, hsai_notify_thread, NULL))
    {
        HSAI_NOTIFY_MODULE_LOG_DEBUG("hsai notify task create fail!");
        return HSAI_E_INIT_FAIL;
    }

    return HSAI_E_NONE;
}
