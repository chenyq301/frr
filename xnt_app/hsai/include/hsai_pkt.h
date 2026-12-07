#ifndef HSAI_PKT_H
#define HSAI_PKT_H

#include "hsai.h"
#include "xnt_tl_api.h"

#define HSAI_PKT_MAX_PKT_SIZE (1024 * 32)

#define HSAI_PKT_MODULE_LOG_DEBUG(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_PKT, fmt, ##args)

#define HSAI_PKT_MODULE_LOG_INFO(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_PKT, fmt, ##args)

#define HSAI_PKT_MODULE_LOG_WARN(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_PKT, fmt, ##args)

#define HSAI_PKT_MODULE_LOG_ERROR(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_PKT, fmt, ##args)

#define HSAI_PKT_MODULE_LOG_DIRECT(fmt, args...) HSAI_DEBUG_WRITE_FILE_DIRECT(HSAI_DEBUG_MODULE_PKT, fmt, ##args)

#define HSAI_PKT_PTR_CHECK(ptr)                                                                                        \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_PKT_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                         \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_PKT_ERROR_RETURN(op)                                                                                      \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_PKT_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            return (rv);                                                                                               \
        }                                                                                                              \
    }


struct hsai_packet_rx_s
{
    uint32 gport;
    uint32 len;
    uint8 *pkt;
};
typedef struct hsai_packet_rx_s hsai_packet_rx_t;

struct hsai_packet_tx_s
{
    uint32 gport;
    uint32 len;
    uint8 *pkt;
};
typedef struct hsai_packet_tx_s hsai_packet_tx_t;

struct hsai_pkt_master_s
{
    XNT_TL_PKT_RX_CALLBACK rx_cb;

    sal_task_t *pkt_tx_task;
};
typedef struct hsai_pkt_master_s hsai_pkt_master_t;

int hsai_pkt_module_init(hsai_master_t *hsai_master);

int hsai_packet_rx_proc_isr(ctc_pkt_rx_t *p_pkt_rx);

int hsai_packet_rx_callback_registry(XNT_TL_PKT_RX_CALLBACK rx_cb);

int32 hsai_packet_tx(uint8 *user_buffer, uint32 user_buffer_len, uint16 vlan, uint32 gport);

int32 hsai_packet_sample_dump8_to_file(uint32 module, uint8 *data, uint32 len);

#endif
