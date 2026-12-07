#include "include/hsai_qos.h"
#include "include/hsai_if.h"
extern int32 sys_usw_qos_domain_map_default(uint8 lchip);

hsai_qos_master_t *p_qos_master = NULL;

#if 0
int hsai_qos_domain_avl_cmp(void *data1, void *data2)
{
    hsai_qos_domain_map_t *domain1 = data1;
    hsai_qos_domain_map_t *domain2 = data2;

    return (domain1->domain_id - domain2->domain_id);
}

int hsai_qos_port_avl_cmp(void *data1, void *data2)
{
    hsai_qos_port_t *port1 = data1;
    hsai_qos_port_t *port2 = data2;

    return (port1->gport - port2->gport);
}
#endif

int hsai_qos_wred_profile_avl_cmp(void *data1, void *data2)
{
    hsai_qos_wred_profile_t *profile1 = data1;
    hsai_qos_wred_profile_t *profile2 = data2;

    return sal_strncmp(profile1->profile_name, profile2->profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);
}

int hsai_qos_queue_profile_avl_cmp(void *data1, void *data2)
{
    hsai_qos_flow_queue_profile_t *profile1 = data1;
    hsai_qos_flow_queue_profile_t *profile2 = data2;

    return sal_strncmp(profile1->profile_name, profile2->profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);
}

int hsai_qos_port_queue_avl_cmp(void *data1, void *data2)
{
    hsai_qos_port_queue_t *port1 = data1;
    hsai_qos_port_queue_t *port2 = data2;

    return (port1->gport - port2->gport);
}

#if 0
hsai_qos_domain_map_t *hsai_qos_domain_search(uint8 domain_id)
{
    hsai_qos_domain_map_t domain_map;
    struct ctc_avl_node *node = NULL;

    sal_memset(&domain_map, 0, sizeof(hsai_qos_domain_map_t));

    domain_map.domain_id = domain_id;

    node = ctc_avl_search(HSAI_QOS_DOMAIN_TREE, &domain_map);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_qos_domain_map_t *hsai_qos_domain_create(uint8 domain_id)
{
    hsai_qos_domain_map_t *domain_map = hsai_qos_domain_search(domain_id);
    if (NULL == domain_map)
    {
        domain_map = (hsai_qos_domain_map_t *)sal_malloc(sizeof(hsai_qos_domain_map_t));
        if (NULL == domain_map)
        {
            return NULL;
        }

        sal_memset(domain_map, 0, sizeof(hsai_qos_domain_map_t));
        domain_map->domain_id = domain_id;

        ctc_avl_insert(HSAI_QOS_DOMAIN_TREE, domain_map);
    }

    return domain_map;
}

int hsai_qos_domain_destroy(uint8 domain_id)
{
    hsai_qos_domain_map_t *domain_map = hsai_qos_domain_search(domain_id);
    if (NULL == domain_map)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_QOS_DOMAIN_TREE, domain_map);

    sal_free(domain_map);

    return HSAI_E_NONE;
}

hsai_qos_port_t *hsai_qos_port_search(uint32 gport)
{
    hsai_qos_port_t qos_port;
    struct ctc_avl_node *node = NULL;

    sal_memset(&qos_port, 0, sizeof(hsai_qos_port_t));

    qos_port.gport = gport;

    node = ctc_avl_search(HSAI_QOS_PORT_TREE, &qos_port);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_qos_port_t *hsai_qos_port_create(uint8 gport)
{
    hsai_qos_port_t *qos_port = hsai_qos_port_search(gport);
    if (NULL == qos_port)
    {
        qos_port = (hsai_qos_port_t *)sal_malloc(sizeof(hsai_qos_port_t));
        if (NULL == qos_port)
        {
            return NULL;
        }

        sal_memset(qos_port, 0, sizeof(hsai_qos_domain_map_t));
        qos_port->gport = gport;

        ctc_avl_insert(HSAI_QOS_PORT_TREE, qos_port);
    }

    return qos_port;
}

int hsai_qos_port_destroy(uint8 gport)
{
    hsai_qos_port_t *qos_port = hsai_qos_port_search(gport);
    if (NULL == qos_port)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_QOS_PORT_TREE, qos_port);

    sal_free(qos_port);

    return HSAI_E_NONE;
}
#endif

hsai_qos_wred_profile_t *hsai_qos_wred_profile_search(char *profile_name)
{
    hsai_qos_wred_profile_t profile;
    struct ctc_avl_node *node = NULL;

    sal_memset(&profile, 0, sizeof(hsai_qos_wred_profile_t));
    sal_strncpy(profile.profile_name, profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

    node = ctc_avl_search(HSAI_QOS_WRED_PROFILE_TREE, &profile);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_qos_wred_profile_t *hsai_qos_wred_profile_create(char *profile_name)
{
    hsai_qos_wred_profile_t *profile = NULL;

    profile = hsai_qos_wred_profile_search(profile_name);
    if (NULL == profile)
    {
        profile = (hsai_qos_wred_profile_t *)sal_malloc(sizeof(hsai_qos_wred_profile_t));
        if (NULL == profile)
        {
            return NULL;
        }

        sal_memset(profile, 0, sizeof(hsai_qos_wred_profile_t));
        sal_strncpy(profile->profile_name, profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

        ctc_avl_insert(HSAI_QOS_WRED_PROFILE_TREE, profile);
    }

    return profile;
}

int32 hsai_qos_wred_profile_destory(char *profile_name)
{
    hsai_qos_wred_profile_t *profile = NULL;

    profile = hsai_qos_wred_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_QOS_WRED_PROFILE_TREE, profile);

    sal_free(profile);

    return HSAI_E_NONE;
}

hsai_qos_flow_queue_profile_t *hsai_qos_queue_profile_search(char *profile_name)
{
    hsai_qos_flow_queue_profile_t profile;
    struct ctc_avl_node *node = NULL;

    sal_memset(&profile, 0, sizeof(hsai_qos_flow_queue_profile_t));
    sal_strncpy(profile.profile_name, profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

    node = ctc_avl_search(HSAI_QOS_QUEUE_PROFILE_TREE, &profile);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_qos_flow_queue_profile_t *hsai_qos_queue_profile_create(char *profile_name)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL == profile)
    {
        profile = (hsai_qos_flow_queue_profile_t *)sal_malloc(sizeof(hsai_qos_flow_queue_profile_t));
        if (NULL == profile)
        {
            return NULL;
        }

        sal_memset(profile, 0, sizeof(hsai_qos_flow_queue_profile_t));
        sal_strncpy(profile->profile_name, profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

        ctc_avl_insert(HSAI_QOS_QUEUE_PROFILE_TREE, profile);
    }

    return profile;
}

int32 hsai_qos_queue_profile_destory(char *profile_name)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_QOS_QUEUE_PROFILE_TREE, profile);

    sal_free(profile);

    return HSAI_E_NONE;
}

hsai_qos_port_queue_t *hsai_qos_port_queue_search(uint32 gport)
{
    hsai_qos_port_queue_t port_queue;
    struct ctc_avl_node *node = NULL;

    sal_memset(&port_queue, 0, sizeof(hsai_qos_port_queue_t));
    port_queue.gport = gport;

    node = ctc_avl_search(HSAI_QOS_PORT_QUEUE_TREE, &port_queue);
    if (NULL == node)
    {
        return NULL;
    }

    return node->info;
}

hsai_qos_port_queue_t *hsai_qos_port_queue_create(uint32 gport)
{
    hsai_qos_port_queue_t *port_queue = NULL;

    port_queue = hsai_qos_port_queue_search(gport);
    if (NULL == port_queue)
    {
        port_queue = (hsai_qos_port_queue_t *)sal_malloc(sizeof(hsai_qos_port_queue_t));
        if (NULL == port_queue)
        {
            return NULL;
        }

        sal_memset(port_queue, 0, sizeof(hsai_qos_port_queue_t));
        port_queue->gport = gport;

        ctc_avl_insert(HSAI_QOS_PORT_QUEUE_TREE, port_queue);
    }

    return port_queue;
}

int32 hsai_qos_port_queue_destory(uint32 gport)
{
    hsai_qos_port_queue_t *port_queue = NULL;

    port_queue = hsai_qos_port_queue_search(gport);
    if (NULL == port_queue)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(HSAI_QOS_PORT_QUEUE_TREE, port_queue);

    sal_free(port_queue);

    return HSAI_E_NONE;
}

int hsai_qos_domain_set(uint8 domain_id, hsai_qos_domain_map_type_t type, uint8 priority,
                                 hsai_qos_color_t color, uint8 cos)
{
    ctc_qos_domain_map_t p_domain_map;
#if 0
    hsai_qos_domain_map_t *domain_map = NULL;
#endif

    sal_memset(&p_domain_map, 0, sizeof(ctc_qos_domain_map_t));

#if 0
    domain_map = hsai_qos_domain_create(domain_id);
    if (NULL == domain_map)
    {
        return HSAI_E_NO_MEMORY;
    }

    domain_map->type = type;
    domain_map->priority = priority;
    domain_map->color = color;
    domain_map->hdr_pri.cos = cos;
#endif

    p_domain_map.domain_id = domain_id;
    p_domain_map.priority = priority;
    p_domain_map.color = color;

    if (HSAI_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR == type)
    {
        p_domain_map.hdr_pri.dot1p.cos = cos;
        p_domain_map.type = CTC_QOS_DOMAIN_MAP_IGS_COS_TO_PRI_COLOR;
    }
    else if (HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS == type)
    {
        p_domain_map.hdr_pri.dot1p.cos = cos;
        p_domain_map.type = CTC_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_COS;
    }
    else if (HSAI_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR == type)
    {
        p_domain_map.hdr_pri.tos.dscp = cos;
        p_domain_map.type = CTC_QOS_DOMAIN_MAP_IGS_DSCP_TO_PRI_COLOR;
    }
    else if (HSAI_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP == type)
    {
        p_domain_map.hdr_pri.tos.dscp = cos;
        p_domain_map.type = CTC_QOS_DOMAIN_MAP_EGS_PRI_COLOR_TO_DSCP;
    }

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_domain_map(&p_domain_map));

    return HSAI_E_NONE;
}

int hsai_qos_domain_set_default()
{

    HSAI_QOS_ERROR_RETURN(sys_usw_qos_domain_map_default(hsai_lchip_id));

    return HSAI_E_NONE;
}

int hsai_qos_port_queuen_map_add(uint32 gport, uint32 domain_id, hsai_qos_trust_type_t type, uint8 dscp_select_map)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);
    if(NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if(HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
    {
        HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_DSCP_SELECT_MODE, CTC_DSCP_SELECT_NONE));
        HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_IGS_QOS_DSCP_DOMAIN, 0));
        HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_TRUST_DSCP, FALSE));
    }

    if (HSAI_QOS_TRUST_STAG_COS == type)
    {
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_STAG_COS));
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_REPLACE_STAG_COS, TRUE));
        HSAI_QOS_ERROR_RETURN(
                ctc_port_set_direction_property(gport, CTC_PORT_DIR_PROP_QOS_DOMAIN, CTC_BOTH_DIRECTION, domain_id));
    }
    else if (HSAI_QOS_TRUST_CTAG_COS == type)
    {
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_CTAG_COS));
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_REPLACE_CTAG_COS, TRUE));
        HSAI_QOS_ERROR_RETURN(
                ctc_port_set_direction_property(gport, CTC_PORT_DIR_PROP_QOS_DOMAIN, CTC_BOTH_DIRECTION, domain_id));
    }
    else if (HSAI_QOS_TRUST_DSCP == type)
    {
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_DSCP));
        HSAI_QOS_ERROR_RETURN(
                ctc_port_set_direction_property(gport, CTC_PORT_DIR_PROP_QOS_DOMAIN, CTC_BOTH_DIRECTION, domain_id));

        if(HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
        {
    		if(dscp_select_map)
    		{
                HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_DSCP_SELECT_MODE, CTC_DSCP_SELECT_MAP));
    		}
            HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_IGS_QOS_DSCP_DOMAIN, domain_id));
            HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_TRUST_DSCP, TRUE));
        }
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    return HSAI_E_NONE;
}

#if 0
int hsai_qos_port_queuen_map_del(uint32 gport, hsai_qos_trust_type_t type)
{
    hsai_if_info_t *if_info = hsai_if_info_search(gport);
    if(NULL == if_info)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (HSAI_QOS_TRUST_STAG_COS == type)
    {
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_PORT));
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_REPLACE_STAG_COS, FALSE));
    }
    else if (HSAI_QOS_TRUST_CTAG_COS == type)
    {
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_QOS_POLICY, CTC_QOS_TRUST_PORT));
        HSAI_QOS_ERROR_RETURN(ctc_port_set_property(gport, CTC_PORT_PROP_REPLACE_CTAG_COS, FALSE));
    }
    else if (HSAI_QOS_TRUST_DSCP == type)
    {
        if(!HSAI_FLAG_ISSET(if_info->flags, HSAI_IF_FLAG_L3_ENABLE))
        {
            return HSAI_E_NONE;
        }
        /* ingress */
        HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_TRUST_DSCP, FALSE));
        /* egress */
        HSAI_QOS_ERROR_RETURN(ctc_l3if_set_property(if_info->l3if, CTC_L3IF_PROP_DSCP_SELECT_MODE, CTC_DSCP_SELECT_NONE));
    }
    else
    {
        return HSAI_E_NOT_SUPPORT;
    }

    return HSAI_E_NONE;
}
#endif

int32 hsai_qos_wred_profile_add(hsai_qos_wred_profile_t *wred_profile)
{
    hsai_qos_wred_profile_t *profile = NULL;

    HSAI_PTR_CHECK(wred_profile);

    profile = hsai_qos_wred_profile_search(wred_profile->profile_name);
    if (NULL != profile)
    {
        return HSAI_E_EXIST;
    }

    profile = hsai_qos_wred_profile_create(wred_profile->profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NO_MEMORY;
    }

    sal_memcpy(profile->thresholds, wred_profile->thresholds, sizeof(hsai_qos_drop_color_threshold_t) * 3);

    return HSAI_E_NONE;
}

int32 hsai_qos_wred_profile_del(char *profile_name)
{
    hsai_qos_wred_profile_t *profile = NULL;

    HSAI_PTR_CHECK(profile_name);

    profile = hsai_qos_wred_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (0 != profile->used_num)
    {
        return HSAI_E_IN_USE;
    }

    HSAI_QOS_ERROR_RETURN(hsai_qos_wred_profile_destory(profile_name));

    return HSAI_E_NONE;
}

int32 hsai_qos_queue_profile_add(char *profile_name)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;
    uint8 i = 0;

    HSAI_PTR_CHECK(profile_name);

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL != profile)
    {
        return HSAI_E_EXIST;
    }

    profile = hsai_qos_queue_profile_create(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NO_MEMORY;
    }

    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&profile->port_queue_tree, 0, hsai_qos_port_queue_avl_cmp));

    /* init queue profile's queue param */
    for (i = 0; i < HSAI_QOS_QUEUE_NUM; i++)
    {
        profile->queue[i].pri = i;
        profile->queue[i].weight = 1;
        profile->queue[i].shape.enable = 0;
        profile->queue[i].shape.cir = HSAI_QOS_QUEUE_SHAPE_RATE_MAX;
        profile->queue[i].shape.cbs = HSAI_QOS_QUEUE_SHAPE_BUCKET_MAX;
        profile->queue[i].shape.pir = HSAI_QOS_QUEUE_SHAPE_RATE_MAX;
        profile->queue[i].shape.pbs = HSAI_QOS_QUEUE_SHAPE_BUCKET_MAX;
    }

    return HSAI_E_NONE;
}

int32 hsai_qos_update_port_queue(uint32 gport, uint8 queue_id, hsai_qos_queue_info_t *queue_info)
{
    hsai_qos_wred_profile_t *wred_profile = NULL;
    ctc_qos_drop_t drop_param;
    ctc_qos_queue_drop_t drop;

    sal_memset(&drop_param, 0, sizeof(ctc_qos_drop_t));
    sal_memset(&drop, 0, sizeof(ctc_qos_queue_drop_t));

    drop_param.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    drop_param.queue.gport = gport;
    drop_param.queue.queue_id = queue_id;

    /* queue drop params */
    if (sal_strlen(queue_info->wred_profile_name) > 0)
    {
        wred_profile = hsai_qos_wred_profile_search(queue_info->wred_profile_name);
        if (NULL == wred_profile)
        {
            return HSAI_E_NOT_EXIST;
        }

        drop.mode = CTC_QUEUE_DROP_WRED;
        drop.max_th[0] = wred_profile->thresholds[0].discardpercentage;
        drop.max_th[1] = wred_profile->thresholds[0].highLimitPercentage;
        drop.max_th[2] = wred_profile->thresholds[0].lowLimitPercentage;
        drop.max_th[3] = wred_profile->thresholds[0].extendLimitPercentage;

        drop.min_th[0] = wred_profile->thresholds[1].discardpercentage;
        drop.min_th[1] = wred_profile->thresholds[1].highLimitPercentage;
        drop.min_th[2] = wred_profile->thresholds[1].lowLimitPercentage;
        drop.min_th[3] = wred_profile->thresholds[1].extendLimitPercentage;

        drop.drop_prob[0] = wred_profile->thresholds[2].discardpercentage;
        drop.drop_prob[1] = wred_profile->thresholds[2].highLimitPercentage;
        drop.drop_prob[2] = wred_profile->thresholds[2].lowLimitPercentage;
        drop.drop_prob[3] = wred_profile->thresholds[2].extendLimitPercentage;
    }
    else
    {
        drop.mode = CTC_QUEUE_DROP_WTD;
        drop.is_dynamic = 1;
        drop.drop_factor[0] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
        drop.drop_factor[1] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
        drop.drop_factor[2] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
        drop.drop_factor[3] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
    }

    sal_memcpy(&drop_param.drop, &drop, sizeof(ctc_qos_queue_drop_t));
    HSAI_QOS_ERROR_RETURN(ctc_qos_set_drop_scheme(&drop_param));

    /* update shape & schedule */
    HSAI_QOS_ERROR_RETURN(hsai_qos_port_queue_schedule_shape_set(gport, queue_id, queue_info));

    return HSAI_E_NONE;
}

int32 hsai_qos_queue_profile_update(hsai_qos_flow_queue_profile_t *profile, uint8 queue_id)
{
    hsai_qos_port_queue_t *data = NULL;
    struct ctc_avl_node *node = NULL;

    HSAI_PTR_CHECK(profile);

    CTC_AVL_TREE_LOOP(profile->port_queue_tree, data, node)
    {
        HSAI_QOS_ERROR_RETURN(hsai_qos_update_port_queue(data->gport, queue_id, &profile->queue[queue_id]));
    }

    return HSAI_E_NONE;
}

int32 hsai_qos_queue_profile_set(char *profile_name, uint8 queue_id, hsai_qos_queue_info_t *queue_cfg)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;
    hsai_qos_wred_profile_t *wred_profile1 = NULL;
    hsai_qos_wred_profile_t *wred_profile2 = NULL;

    HSAI_PTR_CHECK(profile_name);
    HSAI_PTR_CHECK(queue_cfg);

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (sal_strlen(queue_cfg->wred_profile_name) > 0)
    {
        wred_profile2 = hsai_qos_wred_profile_search(queue_cfg->wred_profile_name);
        if (NULL == wred_profile2)
        {
            return HSAI_E_NOT_EXIST;
        }
    }

    profile->queue[queue_id].pri = queue_cfg->pri;
    profile->queue[queue_id].weight = queue_cfg->weight;
    profile->queue[queue_id].shape.enable = queue_cfg->shape.enable;
    if (0 == queue_cfg->shape.enable)
    {
        sal_memset(&profile->queue[queue_id].shape, 0, sizeof(hsai_qos_shape_param_t));
        profile->queue[queue_id].shape.cir = HSAI_QOS_QUEUE_SHAPE_RATE_MAX;
        profile->queue[queue_id].shape.cbs = HSAI_QOS_QUEUE_SHAPE_BUCKET_MAX;
        profile->queue[queue_id].shape.pir = HSAI_QOS_QUEUE_SHAPE_RATE_MAX;
        profile->queue[queue_id].shape.pbs = HSAI_QOS_QUEUE_SHAPE_BUCKET_MAX;
    }
    else
    {
        profile->queue[queue_id].shape.cir = queue_cfg->shape.cir;
        profile->queue[queue_id].shape.cbs = queue_cfg->shape.cbs;
        profile->queue[queue_id].shape.pir = queue_cfg->shape.pir;
        profile->queue[queue_id].shape.pbs = queue_cfg->shape.pbs;
    }

    if (sal_strlen(profile->queue[queue_id].wred_profile_name) > 0)
    {
        if (NULL != wred_profile2)
        {
            if (0 != sal_strcmp(profile->queue[queue_id].wred_profile_name, queue_cfg->wred_profile_name))
            {
                wred_profile1 = hsai_qos_wred_profile_search(profile->queue[queue_id].wred_profile_name);
                if (NULL != wred_profile1)
                {
                    wred_profile1->used_num--;
                }

                sal_memset(profile->queue[queue_id].wred_profile_name, 0, HSAI_QOS_PROFILE_NAME_MAX_SIZE);
                wred_profile2->used_num++;
                sal_strncpy(profile->queue[queue_id].wred_profile_name, queue_cfg->wred_profile_name,
                            HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);
            }
        }
        else
        {
            wred_profile1 = hsai_qos_wred_profile_search(profile->queue[queue_id].wred_profile_name);
            if (NULL != wred_profile1)
            {
                wred_profile1->used_num--;
            }
            sal_memset(profile->queue[queue_id].wred_profile_name, 0, HSAI_QOS_PROFILE_NAME_MAX_SIZE);
        }
    }
    else
    {
        if (NULL != wred_profile2)
        {
            wred_profile2->used_num++;
            sal_strncpy(profile->queue[queue_id].wred_profile_name, queue_cfg->wred_profile_name,
                        HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);
        }
    }

    HSAI_QOS_ERROR_RETURN(hsai_qos_queue_profile_update(profile, queue_id));

    return HSAI_E_NONE;
}

int32 hsai_qos_queue_profile_del(char *profile_name)
{
    hsai_qos_flow_queue_profile_t *profile = NULL;
    uint8 i = 0;

    HSAI_PTR_CHECK(profile_name);

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (profile->port_queue_tree && profile->port_queue_tree->count != 0)
    {
        return HSAI_E_IN_USE;
    }

    for (i = 0; i < HSAI_QOS_QUEUE_NUM; i++)
    {
        if (sal_strlen(profile->queue[i].wred_profile_name) > 0)
        {
            hsai_qos_wred_profile_t *wred_profile = hsai_qos_wred_profile_search(profile->queue[i].wred_profile_name);
            if (NULL != wred_profile)
            {
                wred_profile->used_num--;
            }
        }
    }

    ctc_avl_tree_free(&profile->port_queue_tree, NULL);

    HSAI_QOS_ERROR_RETURN(hsai_qos_queue_profile_destory(profile_name));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_wred_drop_set(uint32 gport, uint16 queue_id, hsai_qos_wred_profile_t *profile)
{
    ctc_qos_drop_t drop_param;
    ctc_qos_queue_drop_t drop;

    sal_memset(&drop_param, 0, sizeof(ctc_qos_drop_t));
    sal_memset(&drop, 0, sizeof(ctc_qos_queue_drop_t));

    drop_param.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    drop_param.queue.gport = gport;
    drop_param.queue.queue_id = queue_id;

    drop.mode = CTC_QUEUE_DROP_WRED;
    drop.max_th[0] = profile->thresholds[0].discardpercentage;
    drop.max_th[1] = profile->thresholds[0].highLimitPercentage;
    drop.max_th[2] = profile->thresholds[0].lowLimitPercentage;
    drop.max_th[3] = profile->thresholds[0].extendLimitPercentage;

    drop.min_th[0] = profile->thresholds[1].discardpercentage;
    drop.min_th[1] = profile->thresholds[1].highLimitPercentage;
    drop.min_th[2] = profile->thresholds[1].lowLimitPercentage;
    drop.min_th[3] = profile->thresholds[1].extendLimitPercentage;

    drop.drop_prob[0] = profile->thresholds[2].discardpercentage;
    drop.drop_prob[1] = profile->thresholds[2].highLimitPercentage;
    drop.drop_prob[2] = profile->thresholds[2].lowLimitPercentage;
    drop.drop_prob[3] = profile->thresholds[2].extendLimitPercentage;

    sal_memcpy(&drop_param.drop, &drop, sizeof(ctc_qos_queue_drop_t));

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_drop_scheme(&drop_param));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_wtd_def_drop_set(uint32 gport, uint16 queue_id)
{
    ctc_qos_drop_t drop_param;
    ctc_qos_queue_drop_t drop;

    sal_memset(&drop_param, 0, sizeof(ctc_qos_drop_t));
    sal_memset(&drop, 0, sizeof(ctc_qos_queue_drop_t));

    drop_param.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    drop_param.queue.gport = gport;
    drop_param.queue.queue_id = queue_id;

    drop.mode = CTC_QUEUE_DROP_WTD;
    drop.is_dynamic = 1;
    drop.drop_factor[0] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
    drop.drop_factor[1] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
    drop.drop_factor[2] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;
    drop.drop_factor[3] = HSAI_QOS_QUEUE_WTD_DEFAULT_DROP_FACTOR;

    sal_memcpy(&drop_param.drop, &drop, sizeof(ctc_qos_queue_drop_t));

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_drop_scheme(&drop_param));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_schedule_shape_set(uint32 gport, uint16 queue_id, hsai_qos_queue_info_t *queue_info)
{
    ctc_qos_sched_t sched_param;
    ctc_qos_shape_t qos_shape;
    ctc_qos_shape_queue_t shape;

    sal_memset(&sched_param, 0, sizeof(ctc_qos_sched_t));
    sal_memset(&qos_shape, 0, sizeof(qos_shape));
    sal_memset(&shape, 0, sizeof(shape));

    sched_param.type = CTC_QOS_SCHED_QUEUE;
    sched_param.sched.queue_sched.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    sched_param.sched.queue_sched.queue.queue_id = queue_id;
    sched_param.sched.queue_sched.queue.gport = gport;
    sched_param.sched.queue_sched.cfg_type = CTC_QOS_SCHED_CFG_EXCEED_CLASS;
    sched_param.sched.queue_sched.exceed_class = queue_info->pri;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_sched(&sched_param));

    sched_param.sched.queue_sched.cfg_type = CTC_QOS_SCHED_CFG_EXCEED_WEIGHT;
    sched_param.sched.queue_sched.exceed_weight = queue_info->weight;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_sched(&sched_param));

    qos_shape.type = CTC_QOS_SHAPE_QUEUE;
    shape.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    shape.queue.queue_id = queue_id;
    shape.queue.gport = gport;
    if (1 == queue_info->shape.enable)
    {
        shape.enable = 1;
        shape.cir = queue_info->shape.cir;
        shape.cbs = queue_info->shape.cbs;
        shape.pir = queue_info->shape.pir;
        shape.pbs = queue_info->shape.pbs;
    }
    else
    {
        shape.enable = 0;
    }

    sal_memcpy(&qos_shape.shape, &shape, sizeof(shape));
    HSAI_QOS_ERROR_RETURN(ctc_qos_set_shape(&qos_shape));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_schedule_shape_unset(uint32 gport, uint16 queue_id)
{
    ctc_qos_sched_t sched_param;
    ctc_qos_shape_t qos_shape;
    ctc_qos_shape_queue_t shape;

    sal_memset(&sched_param, 0, sizeof(ctc_qos_sched_t));
    sal_memset(&qos_shape, 0, sizeof(qos_shape));
    sal_memset(&shape, 0, sizeof(shape));

    sched_param.type = CTC_QOS_SCHED_QUEUE;
    sched_param.sched.queue_sched.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    sched_param.sched.queue_sched.queue.queue_id = queue_id;
    sched_param.sched.queue_sched.queue.gport = gport;
    sched_param.sched.queue_sched.cfg_type = CTC_QOS_SCHED_CFG_EXCEED_CLASS;
    sched_param.sched.queue_sched.exceed_class = queue_id;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_sched(&sched_param));

    sched_param.sched.queue_sched.cfg_type = CTC_QOS_SCHED_CFG_EXCEED_WEIGHT;
    sched_param.sched.queue_sched.exceed_weight = 1;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_sched(&sched_param));

    qos_shape.type = CTC_QOS_SHAPE_QUEUE;
    shape.queue.queue_type = CTC_QUEUE_TYPE_NETWORK_EGRESS;
    shape.queue.queue_id = queue_id;
    shape.queue.gport = gport;
    shape.enable = 0;

    sal_memcpy(&qos_shape.shape, &shape, sizeof(shape));
    HSAI_QOS_ERROR_RETURN(ctc_qos_set_shape(&qos_shape));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_info_set(uint32 gport, uint16 queue_id, hsai_qos_queue_info_t *queue_info)
{
    hsai_qos_wred_profile_t *profile = NULL;

    if (0 != sal_strlen(queue_info->wred_profile_name))
    {
        profile = hsai_qos_wred_profile_search(queue_info->wred_profile_name);
        if (NULL == profile)
        {
            return HSAI_E_NOT_EXIST;
        }

        /* set port queue wred param */
        HSAI_QOS_ERROR_RETURN(hsai_qos_port_queue_wred_drop_set(gport, queue_id, profile));
    }
    else
    {
        HSAI_QOS_ERROR_RETURN(hsai_qos_port_queue_wtd_def_drop_set(gport, queue_id));
    }

    /* set port queue schedule & shape */
    HSAI_QOS_ERROR_RETURN(hsai_qos_port_queue_schedule_shape_set(gport, queue_id, queue_info));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_profile_apply(uint32 gport, char *profile_name)
{
    hsai_qos_port_queue_t *port_queue = NULL;
    hsai_qos_flow_queue_profile_t *profile = NULL;
    uint8 i = 0;
    int32 ret = 0;

    profile = hsai_qos_queue_profile_search(profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    port_queue = hsai_qos_port_queue_search(gport);
    if (NULL != port_queue)
    {
        if (0 == sal_strcmp(port_queue->queue_profile_name, profile_name))
        {
            return HSAI_E_NONE;
        }
    }
    else
    {
        port_queue = hsai_qos_port_queue_create(gport);
        if (NULL == port_queue)
        {
            return HSAI_E_NO_MEMORY;
        }
    }

    sal_strncpy(port_queue->queue_profile_name, profile_name, HSAI_QOS_PROFILE_NAME_MAX_SIZE - 1);

    for (i = 0; i < HSAI_QOS_QUEUE_NUM; i++)
    {
        ret = hsai_qos_port_queue_info_set(gport, i, &profile->queue[i]);
        if (ret < 0)
        {
            hsai_qos_port_queue_profile_unapply(gport);
            return HSAI_E_INVALID_PARAM;
        }
    }

    ctc_avl_insert(profile->port_queue_tree, port_queue);

    return HSAI_E_NONE;
}

int32 hsai_qos_port_queue_profile_unapply(uint32 gport)
{
    hsai_qos_port_queue_t *port_queue = NULL;
    hsai_qos_flow_queue_profile_t *profile = NULL;
    uint8 i = 0;

    port_queue = hsai_qos_port_queue_search(gport);
    if (NULL == port_queue)
    {
        return HSAI_E_NOT_EXIST;
    }

    profile = hsai_qos_queue_profile_search(port_queue->queue_profile_name);
    if (NULL == profile)
    {
        return HSAI_E_NOT_EXIST;
    }

    ctc_avl_remove(profile->port_queue_tree, port_queue);

    for (i = 0; i < HSAI_QOS_QUEUE_NUM; i++)
    {
        hsai_qos_port_queue_wtd_def_drop_set(gport, i);
        hsai_qos_port_queue_schedule_shape_unset(gport, i);
    }

    HSAI_QOS_ERROR_RETURN(hsai_qos_port_queue_destory(gport));

    return HSAI_E_NONE;
}

int32 hsai_qos_port_shape_set(hsai_qos_port_shape_t *port_shape)
{
    ctc_qos_shape_t shape;

    HSAI_QOS_MODULE_LOG_DEBUG("set port shape");
    HSAI_QOS_MODULE_LOG_DEBUG("gport: 0x%d, enable: %d, pir: %d, pbs: %d", port_shape->gport, port_shape->enable, port_shape->pir, port_shape->pbs);

    sal_memset (&shape, 0, sizeof(ctc_qos_shape_t));

    shape.type = CTC_QOS_SHAPE_PORT;
    shape.shape.port_shape.gport = port_shape->gport;
    shape.shape.port_shape.enable = port_shape->enable;
    shape.shape.port_shape.pir = port_shape->pir;
    shape.shape.port_shape.pbs = port_shape->pbs;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_shape(&shape));

    return HSAI_E_NONE;
}

hsai_qos_port_shape_t *hsai_qos_port_shape_search(uint32 gport)
{
    hsai_qos_port_shape_t *port_shape = NULL;
    ctc_qos_shape_t shape;
    int32 ret = 0;

    port_shape = (hsai_qos_port_shape_t *)sal_malloc(sizeof(hsai_qos_port_shape_t));
    if (NULL == port_shape)
    {
        return NULL;
    }
    sal_memset(port_shape, 0, sizeof(hsai_qos_port_shape_t));
    sal_memset (&shape, 0, sizeof(ctc_qos_shape_t));

    shape.type = CTC_QOS_SHAPE_PORT;
    shape.shape.port_shape.gport = gport;

    ret = ctc_qos_get_shape(&shape);
    if (ret < 0)
    {
        sal_free(port_shape);
        return NULL;
    }
    port_shape->enable = shape.shape.port_shape.enable;
    port_shape->pir = shape.shape.port_shape.pir;
    port_shape->pbs = shape.shape.port_shape.pbs;

    return port_shape;
}

int32 hsai_qos_flow_policer_add(hsai_qos_policer_t *flow_policer)
{
    ctc_qos_policer_t qos_policer;

    HSAI_QOS_MODULE_LOG_DEBUG("add flow policer");

    sal_memset (&qos_policer, 0, sizeof(ctc_qos_policer_t));

    /* policer id */
    qos_policer.dir = CTC_INGRESS;
    qos_policer.enable = 1;
    /* init default params */
    qos_policer.policer.is_color_aware = 0;
    qos_policer.policer.drop_color = CTC_QOS_COLOR_RED;
    qos_policer.policer.use_l3_length = 0;

    qos_policer.type = CTC_QOS_POLICER_TYPE_FLOW;
    qos_policer.id.policer_id = flow_policer->policer_id;
    qos_policer.policer.policer_mode = CTC_QOS_POLICER_MODE_RFC2698;
    qos_policer.policer.cir = flow_policer->cir;
    qos_policer.policer.pir = flow_policer->pir;
    qos_policer.policer.cbs = flow_policer->cbs;
    qos_policer.policer.pbs = flow_policer->pbs;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_policer(&qos_policer));

    return HSAI_E_NONE;
}

int32 hsai_qos_flow_policer_del(hsai_qos_policer_t *flow_policer)
{
    ctc_qos_policer_t qos_policer;

    HSAI_QOS_MODULE_LOG_DEBUG("del flow policer");

    sal_memset (&qos_policer, 0, sizeof(ctc_qos_policer_t));

    /* policer id */
    qos_policer.dir = CTC_INGRESS;
    qos_policer.enable = 0;
    /* init default params */
    qos_policer.type = CTC_QOS_POLICER_TYPE_FLOW;
    qos_policer.id.policer_id = flow_policer->policer_id;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_policer(&qos_policer));

    return HSAI_E_NONE;
}

hsai_qos_policer_t *hsai_qos_flow_policer_search(uint16_t policer_id)
{
    hsai_qos_policer_t *qos_policer = NULL;
    ctc_qos_policer_t policer;
    int32 ret = 0;

    qos_policer = (hsai_qos_policer_t *)sal_malloc(sizeof(hsai_qos_policer_t));
    if (NULL == qos_policer)
    {
        return NULL;
    }
    sal_memset(qos_policer, 0, sizeof(hsai_qos_policer_t));
    sal_memset (&policer, 0, sizeof(ctc_qos_policer_t));

    policer.id.policer_id = policer_id;
    policer.type = CTC_QOS_POLICER_TYPE_FLOW;
    ret = ctc_qos_get_policer(&policer);
    if (ret < 0)
    {
        sal_free(qos_policer);
        return NULL;
    }
    qos_policer->cir = policer.policer.cir;
    qos_policer->pir = policer.policer.pir;
    qos_policer->cbs = policer.policer.cbs;
    qos_policer->pbs = policer.policer.pbs;

    return qos_policer;
}

int32
hsai_qos_cpu_traffic_set_total_rate(uint32 pir)
{
    ctc_qos_shape_t shape;

    HSAI_QOS_MODULE_LOG_DEBUG("cpu tracffic global set pir: %d", pir);

    sal_memset (&shape, 0, sizeof(ctc_qos_shape_t));

    shape.type = CTC_QOS_SHAPE_PORT;
    shape.shape.port_shape.gport = CTC_LPORT_CPU;
    shape.shape.port_shape.enable = TRUE;
    shape.shape.port_shape.pir = pir;
    shape.shape.port_shape.pbs = HSAI_QOS_CPU_TRAFFIC_DEFAULT_SHAPE_BURST;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_shape(&shape));

    return HSAI_E_NONE;
}

int32
hsai_qos_cpu_traffic_set_rate_by_reason(uint16 to_cpu_reason, uint32 pir)
{
    ctc_qos_shape_t shape;

    HSAI_QOS_MODULE_LOG_DEBUG("cpu tracffic set rate by reason, pir: %d", pir);

    sal_memset (&shape, 0, sizeof(ctc_qos_shape_t));

    shape.type = CTC_QOS_SHAPE_QUEUE;
    shape.shape.queue_shape.queue.queue_type = CTC_QUEUE_TYPE_EXCP_CPU;
    shape.shape.queue_shape.queue.queue_id = 0;
    shape.shape.queue_shape.enable = TRUE;
    shape.shape.queue_shape.queue.cpu_reason = to_cpu_reason;
    shape.shape.queue_shape.pir = pir;
    shape.shape.queue_shape.pbs = HSAI_QOS_CPU_TRAFFIC_DEFAULT_SHAPE_BURST;

    HSAI_QOS_ERROR_RETURN(ctc_qos_set_shape(&shape));

    return HSAI_E_NONE;
}

int32
hsai_qos_cpu_traffic_to_cpu_reason_rate_init()
{

    HSAI_QOS_MODULE_LOG_DEBUG("to cpu reason rate init!");

    HSAI_QOS_ERROR_RETURN(hsai_qos_cpu_traffic_set_rate_by_reason(CTC_PKT_CPU_REASON_FWD_CPU, HSAI_QOS_CPU_TRAFFIC_CPU_REASON_FWD_CPU_RATE_MAX));
    HSAI_QOS_ERROR_RETURN(hsai_qos_cpu_traffic_set_rate_by_reason(CTC_PKT_CPU_REASON_L3_COPY_CPU, HSAI_QOS_CPU_TRAFFIC_CPU_REASON_L3_COPY_CPU_RATE_MAX));

    return HSAI_E_NONE;
}



int hsai_qos_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *qos_module_info = NULL;

    p_qos_master = (hsai_qos_master_t *)sal_malloc(sizeof(hsai_qos_master_t));
    qos_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_QOS_PTR_CHECK(p_qos_master);
    HSAI_QOS_PTR_CHECK(qos_module_info);

    sal_memset(p_qos_master, 0, sizeof(hsai_qos_master_t));
    sal_memset(qos_module_info, 0, sizeof(hsai_module_info_t));

#if 0
    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&p_qos_master->domain_tree, 0, hsai_qos_domain_avl_cmp));
    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&p_qos_master->port_tree, 0, hsai_qos_port_avl_cmp));
#endif
    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&p_qos_master->wred_profile_tree, 0, hsai_qos_wred_profile_avl_cmp));
    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&p_qos_master->queue_profile_tree, 0, hsai_qos_queue_profile_avl_cmp));
    HSAI_QOS_ERROR_RETURN(ctc_avl_create(&p_qos_master->port_queue_tree, 0, hsai_qos_port_queue_avl_cmp));

    qos_module_info->module = HSAI_MODULE_QOS;
    qos_module_info->data = p_qos_master;

    hsai_master->module_info[HSAI_MODULE_QOS] = qos_module_info;

    HSAI_QOS_ERROR_RETURN(hsai_qos_cpu_traffic_set_total_rate(HSAI_QOS_CPU_TRAFFIC_DEFAULT_TOTAL_RATE));
    HSAI_QOS_ERROR_RETURN(hsai_qos_cpu_traffic_to_cpu_reason_rate_init());

    HSAI_MODULE_LOG_DEBUG("hsai qos master init success!");

    return HSAI_E_NONE;
}
