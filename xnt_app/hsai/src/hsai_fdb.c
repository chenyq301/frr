#include "include/hsai_fdb.h"

#include "ctc_api.h"
#include "common/include/ctc_l2.h"
#include "common/include/ctc_learning_aging.h"

/*
 * P1 HSAI FDB module.
 *
 * The API intentionally mirrors the CTC L2 FDB API:
 *   add/del/flush/get/dump/aging/callback.
 *
 * The real SDK DMA callback is hsai_fdb_dma_learn_cb().  On a board build the
 * CTC DMA configuration must set:
 *   hw_learning_sync_en = 1
 *   learning_proc_func  = hsai_fdb_dma_learn_cb
 *
 * For host/unit tests, HSAI_FDB_STANDALONE redirects debug output to stderr;
 * hsai_fdb_debug_inject_event() can inject learn/age/move events.
 */

#define HSAI_FDB_MAX_BATCH 128

struct hsai_fdb_master_s
{
    hsai_fdb_event_cb event_cb;
    void *event_userdata;

    uint32 add_count;
    uint32 del_count;
    uint32 flush_count;
    uint32 dump_count;
    uint32 event_count;
    uint32 error_count;
    uint32 last_aging_seconds;
};
typedef struct hsai_fdb_master_s hsai_fdb_master_t;

static hsai_fdb_master_t *p_fdb_master = NULL;

#ifdef HSAI_FDB_STANDALONE
#include <stdio.h>
#define HSAI_FDB_LOG(level, fmt, args...)                                                              \
    do                                                                                                 \
    {                                                                                                  \
        fprintf(stderr, "[HSAI-FDB] " fmt "\n", ##args);                                               \
    } while (0)
#else
#define HSAI_FDB_LOG(level, fmt, args...)                                                              \
    HSAI_DEBUG_WRITE_FILE(level, HSAI_DEBUG_MODULE_FDB, fmt, ##args)
#endif

static uint32 hsai_fdb_ctc_flags(uint32 flags)
{
    uint32 ctc_flags = 0;

    if (flags & HSAI_FDB_FLAG_STATIC)
        ctc_flags |= CTC_L2_FLAG_IS_STATIC;
    if (flags & HSAI_FDB_FLAG_DISCARD)
        ctc_flags |= CTC_L2_FLAG_DISCARD;
    if (flags & HSAI_FDB_FLAG_AGING_DISABLE)
        ctc_flags |= CTC_L2_FLAG_AGING_DISABLE;
    if (flags & HSAI_FDB_FLAG_BIND_PORT)
        ctc_flags |= CTC_L2_FLAG_BIND_PORT;
    if (flags & HSAI_FDB_FLAG_SYSTEM)
        ctc_flags |= CTC_L2_FLAG_SYSTEM_RSV;

    return ctc_flags;
}

static uint32 hsai_fdb_hsai_flags(uint32 ctc_flags)
{
    uint32 flags = 0;

    if (ctc_flags & CTC_L2_FLAG_IS_STATIC)
        flags |= HSAI_FDB_FLAG_STATIC;
    if (ctc_flags & CTC_L2_FLAG_DISCARD)
        flags |= HSAI_FDB_FLAG_DISCARD;
    if (ctc_flags & CTC_L2_FLAG_AGING_DISABLE)
        flags |= HSAI_FDB_FLAG_AGING_DISABLE;
    if (ctc_flags & CTC_L2_FLAG_BIND_PORT)
        flags |= HSAI_FDB_FLAG_BIND_PORT;
    if (ctc_flags & CTC_L2_FLAG_SYSTEM_RSV)
        flags |= HSAI_FDB_FLAG_SYSTEM;

    return flags;
}

static void hsai_fdb_fill_entry(const ctc_l2_addr_t *addr,
                                hsai_fdb_entry_t *entry)
{
    sal_memset(entry, 0, sizeof(*entry));
    entry->key.vid = addr->fid;
    sal_memcpy(entry->key.mac, addr->mac, sizeof(mac_addr_t));
    entry->gport = addr->gport;
    entry->flags = hsai_fdb_hsai_flags(addr->flag);
    entry->is_logic_port = addr->is_logic_port;
}

int hsai_fdb_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *module_info = NULL;

    HSAI_PTR_CHECK(hsai_master);

    if (p_fdb_master)
        return HSAI_E_NONE;

    p_fdb_master = (hsai_fdb_master_t *)sal_malloc(sizeof(*p_fdb_master));
    HSAI_PTR_CHECK(p_fdb_master);
    sal_memset(p_fdb_master, 0, sizeof(*p_fdb_master));

    module_info = (hsai_module_info_t *)sal_malloc(sizeof(*module_info));
    if (!module_info)
    {
        sal_free(p_fdb_master);
        p_fdb_master = NULL;
        return HSAI_E_NO_MEMORY;
    }

    module_info->module = HSAI_MODULE_FDB;
    module_info->data = p_fdb_master;
    hsai_master->module_info[HSAI_MODULE_FDB] = module_info;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG, "hsai_fdb module init success");
    return HSAI_E_NONE;
}

int hsai_fdb_add(uint16 vid, mac_addr_t mac, uint32 gport, uint32 flags)
{
    ctc_l2_addr_t addr;
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;
    if (!mac || !gport)
        return HSAI_E_INVALID_PARAM;

    sal_memset(&addr, 0, sizeof(addr));
    sal_memcpy(addr.mac, mac, sizeof(mac_addr_t));
    addr.fid = vid;
    addr.gport = gport;
    addr.flag = hsai_fdb_ctc_flags(flags);
    addr.is_logic_port = HSAI_IS_LINKAGG_PORT(gport) ? 1 : 0;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                 "add vid=%u mac=%02X%02X.%02X%02X.%02X%02X gport=%u flags=0x%x",
                 vid, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                 gport, flags);

    ret = ctc_l2_add_fdb(&addr);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR, "ctc_l2_add_fdb failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    p_fdb_master->add_count++;
    return HSAI_E_NONE;
}

int hsai_fdb_del(uint16 vid, mac_addr_t mac)
{
    ctc_l2_addr_t addr;
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;
    if (!mac)
        return HSAI_E_INVALID_PARAM;

    sal_memset(&addr, 0, sizeof(addr));
    sal_memcpy(addr.mac, mac, sizeof(mac_addr_t));
    addr.fid = vid;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                 "del vid=%u mac=%02X%02X.%02X%02X.%02X%02X",
                 vid, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    ret = ctc_l2_remove_fdb(&addr);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR, "ctc_l2_remove_fdb failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    p_fdb_master->del_count++;
    return HSAI_E_NONE;
}

int hsai_fdb_del_by_index(uint32 index)
{
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG, "del by index=%u", index);
    ret = ctc_l2_remove_fdb_by_index(index);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR,
                     "ctc_l2_remove_fdb_by_index failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    p_fdb_master->del_count++;
    return HSAI_E_NONE;
}

int hsai_fdb_flush(uint16 vid, uint32 gport, uint8 flush_flag,
                   uint8 flush_type)
{
    ctc_l2_flush_fdb_t flush;
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;

    sal_memset(&flush, 0, sizeof(flush));
    flush.fid = vid;
    flush.gport = gport;
    flush.use_logic_port = HSAI_IS_LINKAGG_PORT(gport) ? 1 : 0;
    flush.flush_type = flush_type;

    switch (flush_flag)
    {
    case HSAI_FDB_FLUSH_DYNAMIC:
        flush.flush_flag = CTC_L2_FDB_ENTRY_DYNAMIC;
        break;
    case HSAI_FDB_FLUSH_STATIC:
        flush.flush_flag = CTC_L2_FDB_ENTRY_STATIC;
        break;
    case HSAI_FDB_FLUSH_LOCAL_DYNAMIC:
        flush.flush_flag = CTC_L2_FDB_ENTRY_LOCAL_DYNAMIC;
        break;
    case HSAI_FDB_FLUSH_ALL:
        flush.flush_flag = CTC_L2_FDB_ENTRY_ALL;
        break;
    case HSAI_FDB_FLUSH_MCAST:
        flush.flush_flag = CTC_L2_FDB_ENTRY_MCAST;
        break;
    default:
        return HSAI_E_INVALID_PARAM;
    }

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                 "flush vid=%u gport=%u flag=%u type=%u", vid, gport,
                 flush_flag, flush_type);

    ret = ctc_l2_flush_fdb(&flush);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR, "ctc_l2_flush_fdb failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    p_fdb_master->flush_count++;
    return HSAI_E_NONE;
}

int hsai_fdb_get(uint16 vid, mac_addr_t mac, hsai_fdb_entry_t *entry)
{
    ctc_l2_fdb_query_t query;
    ctc_l2_fdb_query_rst_t result;
    ctc_l2_addr_t buffer[1];
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;
    if (!mac || !entry)
        return HSAI_E_INVALID_PARAM;

    sal_memset(&query, 0, sizeof(query));
    sal_memset(&result, 0, sizeof(result));
    sal_memset(buffer, 0, sizeof(buffer));

    sal_memcpy(query.mac, mac, sizeof(mac_addr_t));
    query.fid = vid;
    query.query_type = CTC_L2_FDB_ENTRY_OP_BY_MAC_VLAN;
    query.count = 1;

    result.buffer = buffer;
    result.buffer_len = sizeof(buffer);

    ret = ctc_l2_get_fdb_entry(&query, &result);
    if (ret < 0)
    {
        HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                     "get vid=%u mac=%02X%02X.%02X%02X.%02X%02X failed: %s (%d)",
                     vid, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                     ctc_get_error_desc(ret), ret);
        return ret;
    }
    if (query.count == 0)
        return HSAI_E_NOT_EXIST;

    hsai_fdb_fill_entry(&buffer[0], entry);
    return HSAI_E_NONE;
}

int hsai_fdb_get_by_index(uint32 index, hsai_fdb_entry_t *entry)
{
    ctc_l2_addr_t addr;
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;
    if (!entry)
        return HSAI_E_INVALID_PARAM;

    sal_memset(&addr, 0, sizeof(addr));
    ret = ctc_l2_get_fdb_by_index(index, &addr);
    if (ret < 0)
    {
        HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                     "get_by_index index=%u failed: %s (%d)", index,
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    hsai_fdb_fill_entry(&addr, entry);
    entry->hw_index = index;
    return HSAI_E_NONE;
}

int hsai_fdb_dump(hsai_fdb_dump_cb cb, void *userdata)
{
    ctc_l2_fdb_query_t query;
    ctc_l2_fdb_query_rst_t result;
    ctc_l2_addr_t *buffer = NULL;
    uint32 total;
    uint32 i;
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;
    if (!cb)
        return HSAI_E_INVALID_PARAM;

    sal_memset(&query, 0, sizeof(query));
    query.query_type = CTC_L2_FDB_ENTRY_OP_ALL;
    query.query_flag = CTC_L2_FDB_ENTRY_ALL;

    ret = ctc_l2_get_fdb_count(&query);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR, "get_fdb_count failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    total = query.count;
    if (total == 0)
        return HSAI_E_NONE;

    buffer = (ctc_l2_addr_t *)sal_malloc(sizeof(*buffer) * total);
    if (!buffer)
        return HSAI_E_NO_MEMORY;

    sal_memset(buffer, 0, sizeof(*buffer) * total);
    sal_memset(&result, 0, sizeof(result));
    result.buffer = buffer;
    result.buffer_len = sizeof(*buffer) * total;

    do
    {
        result.start_index = result.next_query_index;
        query.count = total;

        ret = ctc_l2_get_fdb_entry(&query, &result);
        if (ret < 0)
        {
            p_fdb_master->error_count++;
            HSAI_FDB_LOG(HSAI_LEVEL_ERR, "get_fdb_entry failed: %s (%d)",
                         ctc_get_error_desc(ret), ret);
            sal_free(buffer);
            return ret;
        }

        for (i = 0; i < query.count; i++)
        {
            hsai_fdb_entry_t entry;

            hsai_fdb_fill_entry(&buffer[i], &entry);
            if (cb(&entry, userdata) < 0)
                break;
            p_fdb_master->dump_count++;
        }
    } while (!result.is_end);

    sal_free(buffer);
    return HSAI_E_NONE;
}

int hsai_fdb_set_aging(uint32 seconds)
{
    int32 ret;

    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG, "set aging=%u seconds", seconds);

    ret = ctc_aging_set_property(CTC_AGING_TBL_MAC,
                                 CTC_AGING_PROP_INTERVAL, seconds);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR,
                     "ctc_aging_set_property interval failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    ret = ctc_aging_set_property(CTC_AGING_TBL_MAC,
                                 CTC_AGING_PROP_AGING_SCAN_EN,
                                 seconds ? 1 : 0);
    if (ret < 0)
    {
        p_fdb_master->error_count++;
        HSAI_FDB_LOG(HSAI_LEVEL_ERR,
                     "ctc_aging_set_property scan failed: %s (%d)",
                     ctc_get_error_desc(ret), ret);
        return ret;
    }

    p_fdb_master->last_aging_seconds = seconds;
    return HSAI_E_NONE;
}

int hsai_fdb_register_callback(hsai_fdb_event_cb cb, void *userdata)
{
    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;

    p_fdb_master->event_cb = cb;
    p_fdb_master->event_userdata = userdata;
    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG, "register callback %p userdata=%p",
                 cb, userdata);
    return HSAI_E_NONE;
}

int32 hsai_fdb_dma_learn_cb(uint8 lchip, void *p_learn_info, uint8 entry_num)
{
    ctc_l2_sync_msg_t *msgs = (ctc_l2_sync_msg_t *)p_learn_info;
    hsai_fdb_event_t events[HSAI_FDB_MAX_BATCH];
    uint8 count = entry_num;
    uint8 i;

    (void)lchip;

    if (!p_fdb_master || !msgs || !entry_num)
        return HSAI_E_NONE;

    if (count > HSAI_FDB_MAX_BATCH)
        count = HSAI_FDB_MAX_BATCH;

    sal_memset(events, 0, sizeof(events));

    for (i = 0; i < count; i++)
    {
        events[i].vid = msgs[i].fid;
        sal_memcpy(events[i].mac, msgs[i].mac, sizeof(mac_addr_t));
        events[i].gport = msgs[i].gport;
        events[i].hw_index = msgs[i].index;
        events[i].is_logic_port =
            (msgs[i].flag & CTC_L2_SYNC_MSG_FLAG_IS_LOGIC_PORT) ? 1 : 0;
        events[i].is_aging =
            (msgs[i].flag & CTC_L2_SYNC_MSG_FLAG_IS_AGING) ? 1 : 0;
        events[i].type = events[i].is_aging ? HSAI_FDB_EV_AGE
                                             : HSAI_FDB_EV_LEARN;
    }

    p_fdb_master->event_count += count;

    if (p_fdb_master->event_cb)
        return p_fdb_master->event_cb(events, count,
                                      p_fdb_master->event_userdata);

    return HSAI_E_NONE;
}

int hsai_fdb_debug_inject_event(const hsai_fdb_event_t *ev)
{
    if (!p_fdb_master || !ev)
        return HSAI_E_INVALID_PARAM;

    p_fdb_master->event_count++;

    if (p_fdb_master->event_cb)
        return p_fdb_master->event_cb(ev, 1, p_fdb_master->event_userdata);

    return HSAI_E_NONE;
}

static int hsai_fdb_debug_dump_cb(const hsai_fdb_entry_t *entry, void *userdata)
{
    (void)userdata;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                 "dump vid=%u mac=%02X%02X.%02X%02X.%02X%02X gport=%u flags=0x%x index=0x%x logic=%u",
                 entry->key.vid,
                 entry->key.mac[0], entry->key.mac[1], entry->key.mac[2],
                 entry->key.mac[3], entry->key.mac[4], entry->key.mac[5],
                 entry->gport, entry->flags, entry->hw_index,
                 entry->is_logic_port);
    return HSAI_E_NONE;
}

int hsai_fdb_debug_dump(void)
{
    if (!p_fdb_master)
        return HSAI_E_NOT_INIT;

    HSAI_FDB_LOG(HSAI_LEVEL_DEBUG,
                 "stats add=%u del=%u flush=%u dump=%u event=%u error=%u aging=%u",
                 p_fdb_master->add_count, p_fdb_master->del_count,
                 p_fdb_master->flush_count, p_fdb_master->dump_count,
                 p_fdb_master->event_count, p_fdb_master->error_count,
                 p_fdb_master->last_aging_seconds);

    return hsai_fdb_dump(hsai_fdb_debug_dump_cb, NULL);
}
