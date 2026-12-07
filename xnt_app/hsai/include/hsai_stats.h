#ifndef HSAI_STATS_H
#define HSAI_STATS_H

#include "hsai.h"

#define HSAI_STATS_MODULE_LOG_DEBUG(fmt, args...)                                                                      \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_STATS, fmt, ##args)

#define HSAI_STATS_MODULE_LOG_INFO(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_STATS, fmt, ##args)

#define HSAI_STATS_MODULE_LOG_WARN(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_STATS, fmt, ##args)

#define HSAI_STATS_MODULE_LOG_ERROR(fmt, args...)                                                                      \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_STATS, fmt, ##args)

#define HSAI_STATS_PTR_CHECK(ptr)                                                                                      \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_STATS_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                       \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_STATS_ERROR_RETURN(op)                                                                                    \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_STATS_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                    \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

struct hsai_stats_master_s
{
};
typedef struct hsai_stats_master_s hsai_stats_master_t;

int hsai_stats_module_init(hsai_master_t *hsai_master);

#endif