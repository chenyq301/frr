#ifndef HSAI_FDB_H
#define HSAI_FDB_H

#include "sal.h"
#include "hsai.h"

#define HSAI_FDB_MAX_MAC_STR 18

/* FDB entry flags, mapped to CTC_L2_FLAG_xxx by hsai_fdb.c. */
enum hsai_fdb_flag_e
{
    HSAI_FDB_FLAG_STATIC        = (1U << 0),
    HSAI_FDB_FLAG_DISCARD       = (1U << 1),
    HSAI_FDB_FLAG_AGING_DISABLE = (1U << 2),
    HSAI_FDB_FLAG_BIND_PORT     = (1U << 3),
    HSAI_FDB_FLAG_SYSTEM        = (1U << 4),
    HSAI_FDB_FLAG_SECURE        = (1U << 5),
};
typedef enum hsai_fdb_flag_e hsai_fdb_flag_t;

/* Flush selector. */
enum hsai_fdb_flush_flag_e
{
    HSAI_FDB_FLUSH_DYNAMIC = 0,
    HSAI_FDB_FLUSH_STATIC,
    HSAI_FDB_FLUSH_LOCAL_DYNAMIC,
    HSAI_FDB_FLUSH_ALL,
    HSAI_FDB_FLUSH_MCAST,
};
typedef enum hsai_fdb_flush_flag_e hsai_fdb_flush_flag_t;

enum hsai_fdb_flush_type_e
{
    HSAI_FDB_FLUSH_BY_VID = 0,
    HSAI_FDB_FLUSH_BY_PORT,
    HSAI_FDB_FLUSH_BY_MAC,
    HSAI_FDB_FLUSH_BY_PORT_VLAN,
    HSAI_FDB_FLUSH_BY_MAC_VLAN,
    HSAI_FDB_FLUSH_ALL_ENTRIES,
};
typedef enum hsai_fdb_flush_type_e hsai_fdb_flush_type_t;

struct hsai_fdb_key_s
{
    uint16 vid;
    mac_addr_t mac;
};
typedef struct hsai_fdb_key_s hsai_fdb_key_t;

struct hsai_fdb_entry_s
{
    hsai_fdb_key_t key;
    uint32 gport;
    uint32 flags;
    uint32 hw_index;
    uint8 is_logic_port;
};
typedef struct hsai_fdb_entry_s hsai_fdb_entry_t;

enum hsai_fdb_event_type_e
{
    HSAI_FDB_EV_LEARN = 0,
    HSAI_FDB_EV_AGE,
    HSAI_FDB_EV_MOVE,
};
typedef enum hsai_fdb_event_type_e hsai_fdb_event_type_t;

struct hsai_fdb_event_s
{
    hsai_fdb_event_type_t type;
    uint16 vid;
    mac_addr_t mac;
    uint32 gport;
    uint32 old_gport;
    uint32 hw_index;
    uint8 is_logic_port;
    uint8 is_aging;
};
typedef struct hsai_fdb_event_s hsai_fdb_event_t;

typedef int (*hsai_fdb_dump_cb)(const hsai_fdb_entry_t *entry, void *userdata);
typedef int (*hsai_fdb_event_cb)(const hsai_fdb_event_t *ev, uint32 num, void *userdata);

int hsai_fdb_module_init(hsai_master_t *hsai_master);

int hsai_fdb_add(uint16 vid, mac_addr_t mac, uint32 gport, uint32 flags);
int hsai_fdb_del(uint16 vid, mac_addr_t mac);
int hsai_fdb_del_by_index(uint32 index);
int hsai_fdb_flush(uint16 vid, uint32 gport, uint8 flush_flag, uint8 flush_type);
int hsai_fdb_get(uint16 vid, mac_addr_t mac, hsai_fdb_entry_t *entry);
int hsai_fdb_get_by_index(uint32 index, hsai_fdb_entry_t *entry);
int hsai_fdb_dump(hsai_fdb_dump_cb cb, void *userdata);
int hsai_fdb_set_aging(uint32 seconds);

int hsai_fdb_register_callback(hsai_fdb_event_cb cb, void *userdata);

/* CTC DMA learning callback. Called from the SDK DMA thread. */
int32 hsai_fdb_dma_learn_cb(uint8 lchip, void *p_learn_info, uint8 entry_num);

/* Debug helpers for P1 unit/board-less validation. */
int hsai_fdb_debug_inject_event(const hsai_fdb_event_t *ev);
int hsai_fdb_debug_dump(void);

#endif /* HSAI_FDB_H */
