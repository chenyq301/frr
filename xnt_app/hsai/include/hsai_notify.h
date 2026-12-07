#ifndef HSAI_NOTIFY_H
#define HSAI_NOTIFY_H

#include "hsai.h"
#include "include/hsai_if.h"
#include "xnt_tl_api.h"

#define HSAI_NOTIFY_PORT_REPORT_TIMER p_notify_master->port_stats_report_interval

#define HSAI_NOTIFY_MODULE_LOG_DEBUG(fmt, args...)                                                                     \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_NOTIFY, fmt, ##args)

#define HSAI_NOTIFY_MODULE_LOG_INFO(fmt, args...)                                                                      \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_NOTIFY, fmt, ##args)

#define HSAI_NOTIFY_MODULE_LOG_WARN(fmt, args...)                                                                      \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_NOTIFY, fmt, ##args)

#define HSAI_NOTIFY_MODULE_LOG_ERROR(fmt, args...)                                                                     \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_NOTIFY, fmt, ##args)

#define HSAI_NOTIFY_PTR_CHECK(ptr)                                                                                     \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_NOTIFY_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                      \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_NOTIFY_ERROR_RETURN(op)                                                                                   \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_NOTIFY_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                   \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

enum hsai_notify_level_e
{
    HSAI_NOTIFY_LEVEL_DEBUG,
    HSAI_NOTIFY_LEVEL_INFO,
    HSAI_NOTIFY_LEVEL_WARN,
    HSAI_NOTIFY_LEVEL_ERR,
};
typedef enum hsai_notify_level_e hsai_notify_level_t;

enum hsai_notify_event_e
{
    HSAI_NOTIFY_EVENT_LINK_STATE_CHANGED,
};
typedef enum hsai_notify_event_e hsai_notify_event_t;

struct hsai_notify_link_state_s
{
    uint32 gport;

    hsai_port_link_state_t link_state;
};
typedef struct hsai_notify_link_state_s hsai_notify_link_state_t;

struct hsai_notify_info_s
{
    hsai_notify_event_t event;
    hsai_notify_level_t level;

    union {
        hsai_notify_link_state_t link_state_changed;
    } u;
};
typedef struct hsai_notify_info_s hsai_notify_info_t;

typedef int (*HSAI_NOTIFY_CALLBACK)(hsai_notify_info_t *notify_info);

struct hsai_notify_master_s
{
    XNT_TL_NOTIFY_CALLBACK notify_cb;

    sal_task_t *notify_task;

    uint32 port_stats_report_interval;
};
typedef struct hsai_notify_master_s hsai_notify_master_t;

int hsai_notify_module_init(hsai_master_t *hsai_master);

int hsai_notify_port_stats();

int hsai_notify_port_state_changed(uint32 gport, bool is_up);

int hsai_notify_bfd_state_changed(ctc_oam_bfd_lmep_info_t *bfd_lmep, ctc_oam_bfd_rmep_info_t *bfd_rmep);

int hsai_notify_callback_registry(XNT_TL_NOTIFY_CALLBACK notify_cb);

int hsai_notify_set_port_stats_report_timer(uint32 interval);

#endif
