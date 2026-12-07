#include "include/hsai_cpu_traffic.h"

hsai_cpu_traffic_master_t *p_cpu_traffic_master;

int hsai_cpu_traffic_l2pdu_l2hdr_proto_index_add(uint32 index, uint32 l2hdr_proto);
int hsai_cpu_traffic_l2pdu_l2hdr_proto_index_action_add(uint32 index, uint32 action_index, uint8 valid);
uint32 hsai_cpu_traffic_l2hdr_proto_index_alloc(uint32 l2hdr_proto);
int hsai_cpu_traffic_l2hdr_proto_index_release(uint32 l2hdr_proto);

int hsai_cpu_traffic_l2hdr_proto_cmp(void *data1, void *data2)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto1 = data1;
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto2 = data2;

    if (NULL == l2hdr_proto1 || NULL == l2hdr_proto2)
    {
        return 0;
    }

    if (l2hdr_proto1->l2hdr_proto != l2hdr_proto2->l2hdr_proto)
    {
        return sal_memcmp(&l2hdr_proto1->l2hdr_proto, &l2hdr_proto2->l2hdr_proto, sizeof(uint32));
    }

    return sal_memcmp(&l2hdr_proto1->port_index, &l2hdr_proto2->port_index, sizeof(uint8));
}

int hsai_cpu_traffic_l2hdr_proto_index_cmp(void *data1, void *data2)
{
    hsai_cpu_traffic_l2hdr_proto_index_t *l2hdr_proto_index1 = data1;
    hsai_cpu_traffic_l2hdr_proto_index_t *l2hdr_proto_index2 = data2;

    if (NULL == l2hdr_proto_index1 || NULL == l2hdr_proto_index2)
    {
        return 0;
    }

    return sal_memcmp(&l2hdr_proto_index1->l2hdr_proto, &l2hdr_proto_index2->l2hdr_proto, sizeof(uint32));
}

hsai_cpu_traffic_l2hdr_proto_entry_t *hsai_cpu_traffic_l2hdr_proto_search(uint8 port_index, uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t l2hdr_proto_entry;
    struct ctc_avl_node *node = NULL;

    l2hdr_proto_entry.port_index = port_index;
    l2hdr_proto_entry.l2hdr_proto = l2hdr_proto;

    node = ctc_avl_search(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, &l2hdr_proto_entry);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_cpu_traffic_l2hdr_proto_entry_t *hsai_cpu_traffic_l2hdr_proto_create(uint8 port_index, uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry =
        hsai_cpu_traffic_l2hdr_proto_search(port_index, l2hdr_proto);

    uint32 index = HSAI_CPU_TRAFFIC_L2HDR_PROTO_INVALID_INDEX;

    if (NULL == l2hdr_proto_entry)
    {
        l2hdr_proto_entry =
            (hsai_cpu_traffic_l2hdr_proto_entry_t *)sal_malloc(sizeof(hsai_cpu_traffic_l2hdr_proto_entry_t));
        if (NULL == l2hdr_proto_entry)
        {
            return NULL;
        }

        l2hdr_proto_entry->port_index = port_index;
        l2hdr_proto_entry->l2hdr_proto = l2hdr_proto;
        l2hdr_proto_entry->action_index = CTC_L2PDU_ACTION_INDEX_XNT_DEFAULT;
        index = hsai_cpu_traffic_l2hdr_proto_index_alloc(l2hdr_proto);
        if (HSAI_CPU_TRAFFIC_L2HDR_PROTO_INVALID_INDEX == index)
        {
            sal_free(l2hdr_proto_entry);
            return NULL;
        }
        l2hdr_proto_entry->index = index;

        ctc_avl_insert(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, l2hdr_proto_entry);
    }

    return l2hdr_proto_entry;
}

int hsai_cpu_traffic_l2hdr_proto_destroy(uint8 port_index, uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry =
        hsai_cpu_traffic_l2hdr_proto_search(port_index, l2hdr_proto);

    if (NULL == l2hdr_proto_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    hsai_cpu_traffic_l2hdr_proto_index_release(l2hdr_proto);
    ctc_avl_remove(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, l2hdr_proto_entry);

    sal_free(l2hdr_proto_entry);

    return HSAI_E_NONE;
}

hsai_cpu_traffic_l2hdr_proto_index_t *hsai_cpu_traffic_l2hdr_proto_index_search(uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_index_t l2hdr_proto_index;
    struct ctc_avl_node *node = NULL;

    l2hdr_proto_index.l2hdr_proto = l2hdr_proto;

    node = ctc_avl_search(HSAI_CPU_TRAFFIC_L2HDR_PROTO_INDEX_TREE, &l2hdr_proto_index);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

int hsai_cpu_traffic_l2hdr_proto_index_destroy(uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_index_t *l2hdr_proto_index = hsai_cpu_traffic_l2hdr_proto_index_search(l2hdr_proto);

    if (NULL == l2hdr_proto_index)
    {
        return HSAI_E_NOT_EXIST;
    }

    hsai_cpu_traffic_l2pdu_l2hdr_proto_index_add(l2hdr_proto_index->index, 0);
    hsai_cpu_traffic_l2pdu_l2hdr_proto_index_action_add(l2hdr_proto_index->index, 0, FALSE);

    ctc_avl_remove(HSAI_CPU_TRAFFIC_L2HDR_PROTO_INDEX_TREE, l2hdr_proto_index);

    ctc_opf_free_offset(HSAI_L2HDR_INDEX_OPF, 1, l2hdr_proto_index->index);

    sal_free(l2hdr_proto_index);

    return HSAI_E_NONE;
}

uint32 hsai_cpu_traffic_l2hdr_proto_index_alloc(uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_index_t *l2hdr_proto_index = hsai_cpu_traffic_l2hdr_proto_index_search(l2hdr_proto);

    if (NULL == l2hdr_proto_index)
    {
        l2hdr_proto_index =
            (hsai_cpu_traffic_l2hdr_proto_index_t *)sal_malloc(sizeof(hsai_cpu_traffic_l2hdr_proto_index_t));
        if (NULL == l2hdr_proto_index)
        {
            return HSAI_CPU_TRAFFIC_L2HDR_PROTO_INVALID_INDEX;
        }

        l2hdr_proto_index->l2hdr_proto = l2hdr_proto;
        l2hdr_proto_index->ref_cnt = 0;
        ctc_opf_alloc_offset(HSAI_L2HDR_INDEX_OPF, 1, &l2hdr_proto_index->index);

        ctc_avl_insert(HSAI_CPU_TRAFFIC_L2HDR_PROTO_INDEX_TREE, l2hdr_proto_index);

        hsai_cpu_traffic_l2pdu_l2hdr_proto_index_add(l2hdr_proto_index->index, l2hdr_proto_index->l2hdr_proto);
        hsai_cpu_traffic_l2pdu_l2hdr_proto_index_action_add(l2hdr_proto_index->index,
                                                            CTC_L2PDU_ACTION_INDEX_XNT_DEFAULT, TRUE);
    }

    l2hdr_proto_index->ref_cnt++;

    return l2hdr_proto_index->index;
}

int hsai_cpu_traffic_l2hdr_proto_index_release(uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_index_t *l2hdr_proto_index = hsai_cpu_traffic_l2hdr_proto_index_search(l2hdr_proto);

    if (NULL == l2hdr_proto_index)
    {
        return HSAI_E_NOT_EXIST;
    }

    l2hdr_proto_index->ref_cnt--;

    if (l2hdr_proto_index->ref_cnt <= 0)
    {
        return hsai_cpu_traffic_l2hdr_proto_index_destroy(l2hdr_proto);
    }

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_l2pdu_l2hdr_proto_index_add(uint32 index, uint32 l2hdr_proto)
{
    ctc_pdu_l2pdu_key_t key;

    sal_memset(&key, 0, sizeof(ctc_pdu_l2pdu_key_t));

    key.l2hdr_proto = l2hdr_proto;

    HSAI_CPU_TRAFFIC_ERROR_RETURN(ctc_l2pdu_classify_l2pdu(CTC_PDU_L2PDU_TYPE_L2HDR_PROTO, index, &key));

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_l2pdu_l2hdr_proto_index_action_add(uint32 index, uint32 action_index, uint8 valid)
{
    ctc_pdu_global_l2pdu_action_t l2pdu_action;

    sal_memset(&l2pdu_action, 0, sizeof(ctc_pdu_global_l2pdu_action_t));

    l2pdu_action.entry_valid = valid;
    l2pdu_action.action_index = action_index;

    HSAI_CPU_TRAFFIC_ERROR_RETURN(ctc_l2pdu_set_global_action(CTC_PDU_L2PDU_TYPE_L2HDR_PROTO, index, &l2pdu_action));

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_l2pdu_port_action_add(uint32 gport, uint32 action_index, ctc_pdu_port_l2pdu_action_t action)
{

    HSAI_CPU_TRAFFIC_ERROR_RETURN(ctc_l2pdu_set_port_action(gport, action_index, action));

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_port_action_add(uint8 port_index, uint32 l2hdr_proto, hsai_cpu_traffic_port_l2pdu_action_t action)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    uint32 gport;

    gport = hsai_if_port_index_to_gport(port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    l2hdr_proto_entry = hsai_cpu_traffic_l2hdr_proto_create(port_index, l2hdr_proto);
    if (NULL == l2hdr_proto_entry)
    {
        return HSAI_E_NO_RESOURCE;
    }

    l2hdr_proto_entry->action = action;

    hsai_cpu_traffic_l2pdu_port_action_add(gport, l2hdr_proto_entry->action_index,
                                           HSAI_CPU_TRAFFIC_MAC_ACTION_TO_CTC(l2hdr_proto_entry->action));

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_port_action_del(uint8 port_index, uint32 l2hdr_proto)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    struct ctc_avl_node *node = NULL;
    uint32 gport;
    uint32 action_index;

    gport = hsai_if_port_index_to_gport(port_index);
    if (HSAI_IF_INVALID_GPORT_ID == gport)
    {
        return HSAI_E_NOT_EXIST;
    }

    l2hdr_proto_entry = hsai_cpu_traffic_l2hdr_proto_search(port_index, l2hdr_proto);
    if (NULL == l2hdr_proto_entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    action_index = l2hdr_proto_entry->action_index;

    hsai_cpu_traffic_l2hdr_proto_destroy(port_index, l2hdr_proto);

    CTC_AVL_TREE_LOOP(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, l2hdr_proto_entry, node)
    {
        if (action_index == l2hdr_proto_entry->action_index && port_index == l2hdr_proto_entry->port_index)
        {
            return HSAI_E_NONE;
        }
    }

    hsai_cpu_traffic_l2pdu_port_action_add(gport, action_index, CTC_PDU_L2PDU_ACTION_TYPE_FWD);

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_l2hdr_proto_cpu_reason_add(uint32 l2hdr_proto, ctc_l2pdu_action_index_t action_index)
{
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry = NULL;
    hsai_cpu_traffic_l2hdr_proto_entry_t *l2hdr_proto_entry_nn = NULL;
    struct ctc_avl_node *node = NULL;
    struct ctc_avl_node *nn = NULL;
    uint32 old_action_index;

    CTC_AVL_TREE_LOOP(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, l2hdr_proto_entry, node)
    {
        bool need_del = TRUE;
        if (l2hdr_proto != l2hdr_proto_entry->l2hdr_proto)
        {
            continue;
        }

        old_action_index = l2hdr_proto_entry->action_index;
        l2hdr_proto_entry->action_index = action_index;

        hsai_cpu_traffic_l2pdu_l2hdr_proto_index_action_add(l2hdr_proto_entry->index, l2hdr_proto_entry->action_index,
                                                            TRUE);
        hsai_cpu_traffic_l2pdu_port_action_add(hsai_if_port_index_to_gport(l2hdr_proto_entry->port_index),
                                               l2hdr_proto_entry->action_index,
                                               HSAI_CPU_TRAFFIC_MAC_ACTION_TO_CTC(l2hdr_proto_entry->action));

        CTC_AVL_TREE_LOOP(HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, l2hdr_proto_entry_nn, nn)
        {
            if (l2hdr_proto_entry->port_index == l2hdr_proto_entry_nn->port_index &&
                old_action_index == l2hdr_proto_entry_nn->action_index)
            {
                need_del = FALSE;
            }
        }

        if (need_del)
        {
            hsai_cpu_traffic_l2pdu_port_action_add(hsai_if_port_index_to_gport(l2hdr_proto_entry->port_index),
                                                   old_action_index, CTC_PDU_L2PDU_ACTION_TYPE_FWD);
        }
    }

    return HSAI_E_NONE;
}

int hsai_cpu_traffic_l2hdr_proto_cpu_reason_del(uint32 l2hdr_proto)
{
    return hsai_cpu_traffic_l2hdr_proto_cpu_reason_add(l2hdr_proto, CTC_L2PDU_ACTION_INDEX_XNT_DEFAULT);
}

int hsai_cpu_traffic_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *cpu_traffic_module_info = NULL;

    p_cpu_traffic_master = (hsai_cpu_traffic_master_t *)sal_malloc(sizeof(hsai_cpu_traffic_master_t));
    cpu_traffic_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_CPU_TRAFFIC_PTR_CHECK(p_cpu_traffic_master);
    HSAI_CPU_TRAFFIC_PTR_CHECK(cpu_traffic_module_info);

    sal_memset(p_cpu_traffic_master, 0, sizeof(hsai_cpu_traffic_master_t));
    sal_memset(cpu_traffic_module_info, 0, sizeof(hsai_module_info_t));

    cpu_traffic_module_info->module = HSAI_MODULE_CPU_TRAFFIC;
    cpu_traffic_module_info->data = p_cpu_traffic_master;
    hsai_master->module_info[HSAI_MODULE_CPU_TRAFFIC] = cpu_traffic_module_info;

    HSAI_CPU_TRAFFIC_ERROR_RETURN(
        ctc_avl_create(&HSAI_CPU_TRAFFIC_L2HDR_PROTO_TREE, 0, hsai_cpu_traffic_l2hdr_proto_cmp));

    HSAI_CPU_TRAFFIC_ERROR_RETURN(ctc_avl_create(&HSAI_CPU_TRAFFIC_L2HDR_PROTO_INDEX_TREE,
                                                 HSAI_CPU_TRAFFIC_MAC_L2HDR_PROTO_COUNT,
                                                 hsai_cpu_traffic_l2hdr_proto_index_cmp));

    HSAI_MODULE_LOG_DEBUG("hsai cpu traffic master init success!");

    return HSAI_E_NONE;
}
