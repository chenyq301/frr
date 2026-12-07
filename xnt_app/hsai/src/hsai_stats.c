#include "include/hsai_stats.h"

hsai_stats_master_t *p_stats_master = NULL;

int hsai_stats_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *stats_module_info = NULL;

    p_stats_master = (hsai_stats_master_t *)sal_malloc(sizeof(hsai_stats_master_t));
    stats_module_info = (hsai_module_info_t *)sal_malloc(sizeof(hsai_module_info_t));

    HSAI_STATS_PTR_CHECK(p_stats_master);
    HSAI_STATS_PTR_CHECK(stats_module_info);

    sal_memset(p_stats_master, 0, sizeof(hsai_stats_master_t));
    sal_memset(stats_module_info, 0, sizeof(hsai_module_info_t));

    stats_module_info->module = HSAI_MODULE_STATS;
    stats_module_info->data = p_stats_master;

    hsai_master->module_info[HSAI_MODULE_STATS] = stats_module_info;

    HSAI_MODULE_LOG_DEBUG("hsai stats master init success!");

    return HSAI_E_NONE;
}