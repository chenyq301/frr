#ifndef HSAI_MIRROR_H
#define HSAI_MIRROR_H

#include "hsai.h"
#include "xnt_tl_api.h"


#define HSAI_MIRROR_MODULE_LOG_DEBUG(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_MIRROR_MODULE_LOG_INFO(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_MIRROR_MODULE_LOG_WARN(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_MIRROR_MODULE_LOG_ERROR(fmt, args...)                                                                       \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_VLAN, fmt, ##args)

#define HSAI_MIRROR_PTR_CHECK(ptr)                                                                                       \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_MIRROR_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                        \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_MIRROR_ERROR_RETURN(op)                                                                                     \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_MIRROR_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_MIRROR_ERROR_DO_NOTHING(op)                                                                                 \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_MIRROR_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                     \
        }                                                                                                              \
    }


int hsai_mirror_src_port_add(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);

int hsai_mirror_src_port_del(uint8_t port_index, xnt_tl_mirror_dir_t dir, uint8 session_id);

int hsai_mirror_dst_port_add(uint8_t port_index, uint8 session_id);

int hsai_mirror_dst_port_del(uint8 session_id);

int hsai_mirror_info_getall(uint8 lchip);

#endif
