#include "include/hsai_svi.h"

#include "include/hsai_if.h"

/*
 * HSAI SVI module.
 *
 * The SDK returns the SVI gport from the VLAN L3IF create path
 * (ctc_l3if_create() fills ctc_l3if_t::gport).  hsai_vlan.c exposes that
 * value through hsai_vlan_l3if_get().  This module stores the resulting
 * object and owns both directions of the ifindex <-> gport mapping.
 *
 * For host/unit tests, HSAI_SVI_STANDALONE redirects logging to stderr and
 * the test supplies mock hsai_vlan_* / hsai_if_* bind helpers.
 */

struct hsai_svi_entry_s
{
    uint8 used;
    hsai_svi_info_t info;
};
typedef struct hsai_svi_entry_s hsai_svi_entry_t;

static hsai_svi_entry_t svi_table[HSAI_SVI_MAX_ENTRIES];
static hsai_svi_master_t *p_svi_master = NULL;

#ifdef HSAI_SVI_STANDALONE
#include <stdio.h>
#define HSAI_SVI_LOG(level, fmt, args...)                                                              \
    do                                                                                                 \
    {                                                                                                  \
        fprintf(stderr, "[HSAI-SVI] " fmt "\n", ##args);                                               \
    } while (0)
#else
#define HSAI_SVI_LOG(level, fmt, args...)                                                              \
    HSAI_DEBUG_WRITE_FILE(level, HSAI_DEBUG_MODULE_SVI, fmt, ##args)
#endif

static hsai_svi_entry_t *hsai_svi_find_vlan(uint16 vlan_id)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (svi_table[i].used && svi_table[i].info.vlan == vlan_id)
        {
            return &svi_table[i];
        }
    }
    return NULL;
}

static hsai_svi_entry_t *hsai_svi_find_ifindex(uint32 ifindex)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (svi_table[i].used && svi_table[i].info.ifindex == ifindex)
        {
            return &svi_table[i];
        }
    }
    return NULL;
}

static hsai_svi_entry_t *hsai_svi_find_gport(uint32 gport)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (svi_table[i].used && svi_table[i].info.gport == gport)
        {
            return &svi_table[i];
        }
    }
    return NULL;
}

static hsai_svi_entry_t *hsai_svi_alloc(void)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (!svi_table[i].used)
        {
            sal_memset(&svi_table[i], 0, sizeof(svi_table[i]));
            svi_table[i].used = 1;
            return &svi_table[i];
        }
    }
    return NULL;
}

int hsai_svi_module_init(hsai_master_t *hsai_master)
{
    hsai_module_info_t *module_info = NULL;

    if (NULL == hsai_master)
    {
        return HSAI_E_INVALID_PARAM;
    }

    if (p_svi_master)
    {
        return HSAI_E_NONE;
    }

    sal_memset(svi_table, 0, sizeof(svi_table));

    p_svi_master = (hsai_svi_master_t *)sal_malloc(sizeof(*p_svi_master));
    if (NULL == p_svi_master)
    {
        return HSAI_E_NO_MEMORY;
    }
    sal_memset(p_svi_master, 0, sizeof(*p_svi_master));

    module_info = (hsai_module_info_t *)sal_malloc(sizeof(*module_info));
    if (NULL == module_info)
    {
        sal_free(p_svi_master);
        p_svi_master = NULL;
        return HSAI_E_NO_MEMORY;
    }

    module_info->module = HSAI_MODULE_SVI;
    module_info->data = p_svi_master;
    hsai_master->module_info[HSAI_MODULE_SVI] = module_info;

    HSAI_SVI_LOG(HSAI_LEVEL_DEBUG, "hsai_svi module init success");
    return HSAI_E_NONE;
}

int hsai_svi_create(uint16 vlan_id, uint32 ifindex, uint16 *l3if_id, uint32 *gport)
{
    hsai_svi_entry_t *entry;
    hsai_svi_info_t *info;
    uint16 got_l3if = HSAI_INVALID_L3IF_ID;
    uint32 got_gport = 0;
    int ret;

    if (vlan_id == 0 || vlan_id > 4094)
    {
        return HSAI_E_INVALID_PARAM;
    }

    /* FRR pseudo SVIs carry ifindex 0; keep a stable synthetic key. */
    if (ifindex == 0)
    {
        ifindex = HSAI_SVI_SYNTHETIC_IFINDEX_BASE | vlan_id;
    }

    entry = hsai_svi_find_vlan(vlan_id);
    if (entry)
    {
        if (entry->info.ifindex != ifindex)
        {
            HSAI_SVI_LOG(HSAI_LEVEL_WARN,
                         "SVI vlan=%u already bound to ifindex=%u, requested %u",
                         vlan_id, entry->info.ifindex, ifindex);
            return HSAI_E_EXIST;
        }
        if (l3if_id)
        {
            *l3if_id = entry->info.l3if;
        }
        if (gport)
        {
            *gport = entry->info.gport;
        }
        return HSAI_E_NONE;
    }

    ret = hsai_vlan_l3_enable(vlan_id);
    if (ret < 0)
    {
        if (p_svi_master)
        {
            p_svi_master->error_count++;
        }
        HSAI_SVI_LOG(HSAI_LEVEL_ERR, "hsai_vlan_l3_enable(%u) failed: %d", vlan_id, ret);
        return ret;
    }

    ret = hsai_vlan_l3if_get(vlan_id, &got_l3if, &got_gport);
    if (ret < 0)
    {
        (void)hsai_vlan_l3_disabe(vlan_id);
        if (p_svi_master)
        {
            p_svi_master->error_count++;
        }
        HSAI_SVI_LOG(HSAI_LEVEL_ERR, "hsai_vlan_l3if_get(%u) failed: %d", vlan_id, ret);
        return ret;
    }

    if (got_gport == 0 || got_gport == HSAI_IF_INVALID_GPORT_ID)
    {
        (void)hsai_vlan_l3_disabe(vlan_id);
        if (p_svi_master)
        {
            p_svi_master->error_count++;
        }
        HSAI_SVI_LOG(HSAI_LEVEL_ERR, "SVI vlan=%u has no SDK gport", vlan_id);
        return HSAI_E_NOT_EXIST;
    }

    entry = hsai_svi_alloc();
    if (NULL == entry)
    {
        (void)hsai_vlan_l3_disabe(vlan_id);
        return HSAI_E_NO_MEMORY;
    }

    info = &entry->info;
    info->vlan = vlan_id;
    info->l3if = got_l3if;
    info->ifindex = ifindex;
    info->gport = got_gport;
    info->flags = HSAI_SVI_FLAG_L3_ENABLE;

    /* Publish the mapping in the shared IF tree for arpd/dump users. */
    ret = hsai_if_info_bind_svi(got_gport, ifindex, got_l3if);
    if (ret < 0 && ret != HSAI_E_EXIST)
    {
        HSAI_SVI_LOG(HSAI_LEVEL_WARN,
                     "bind SVI vlan=%u gport=0x%x ifindex=%u failed: %d",
                     vlan_id, got_gport, ifindex, ret);
    }
    else
    {
        info->flags |= HSAI_SVI_FLAG_BOUND;
    }

    if (p_svi_master)
    {
        p_svi_master->create_count++;
    }

    HSAI_SVI_LOG(HSAI_LEVEL_INFO,
                 "SVI create vlan=%u ifindex=%u l3if=%u gport=0x%x",
                 vlan_id, ifindex, got_l3if, got_gport);

    if (l3if_id)
    {
        *l3if_id = got_l3if;
    }
    if (gport)
    {
        *gport = got_gport;
    }
    return HSAI_E_NONE;
}

int hsai_svi_delete(uint16 vlan_id)
{
    hsai_svi_entry_t *entry = hsai_svi_find_vlan(vlan_id);
    int ret;

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }

    if (entry->info.flags & HSAI_SVI_FLAG_BOUND)
    {
        ret = hsai_if_info_unbind_svi(entry->info.gport);
        if (ret < 0 && ret != HSAI_E_NOT_EXIST)
        {
            HSAI_SVI_LOG(HSAI_LEVEL_WARN, "unbind SVI gport=0x%x failed: %d",
                         entry->info.gport, ret);
        }
    }

    ret = hsai_vlan_l3_disabe(vlan_id);
    if (ret < 0 && ret != HSAI_E_NOT_EXIST)
    {
        if (p_svi_master)
        {
            p_svi_master->error_count++;
        }
        HSAI_SVI_LOG(HSAI_LEVEL_ERR, "hsai_vlan_l3_disabe(%u) failed: %d", vlan_id, ret);
        return ret;
    }

    HSAI_SVI_LOG(HSAI_LEVEL_INFO, "SVI delete vlan=%u ifindex=%u gport=0x%x",
                 vlan_id, entry->info.ifindex, entry->info.gport);

    sal_memset(entry, 0, sizeof(*entry));

    if (p_svi_master)
    {
        p_svi_master->delete_count++;
    }
    return HSAI_E_NONE;
}

int hsai_svi_get(uint16 vlan_id, hsai_svi_info_t *info)
{
    hsai_svi_entry_t *entry = hsai_svi_find_vlan(vlan_id);

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }
    if (info)
    {
        *info = entry->info;
    }
    return HSAI_E_NONE;
}

int hsai_svi_get_by_ifindex(uint32 ifindex, hsai_svi_info_t *info)
{
    hsai_svi_entry_t *entry = hsai_svi_find_ifindex(ifindex);

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }
    if (info)
    {
        *info = entry->info;
    }
    return HSAI_E_NONE;
}

int hsai_svi_get_by_gport(uint32 gport, hsai_svi_info_t *info)
{
    hsai_svi_entry_t *entry = hsai_svi_find_gport(gport);

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }
    if (info)
    {
        *info = entry->info;
    }
    return HSAI_E_NONE;
}

int hsai_svi_ifindex_to_gport(uint32 ifindex, uint32 *gport)
{
    hsai_svi_entry_t *entry = hsai_svi_find_ifindex(ifindex);

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }
    if (gport)
    {
        *gport = entry->info.gport;
    }
    return HSAI_E_NONE;
}

int hsai_svi_gport_to_ifindex(uint32 gport, uint32 *ifindex)
{
    hsai_svi_entry_t *entry = hsai_svi_find_gport(gport);

    if (NULL == entry)
    {
        return HSAI_E_NOT_EXIST;
    }
    if (ifindex)
    {
        *ifindex = entry->info.ifindex;
    }
    return HSAI_E_NONE;
}

int hsai_svi_dump(void (*cb)(const hsai_svi_info_t *info, void *userdata), void *userdata)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (!svi_table[i].used)
        {
            continue;
        }
        if (cb)
        {
            cb(&svi_table[i].info, userdata);
        }
    }
    return HSAI_E_NONE;
}

int hsai_svi_debug_dump(void)
{
    uint32 i;

    for (i = 0; i < HSAI_SVI_MAX_ENTRIES; i++)
    {
        if (!svi_table[i].used)
        {
            continue;
        }
        HSAI_SVI_LOG(HSAI_LEVEL_DEBUG,
                     "SVI vlan=%u ifindex=%u l3if=%u gport=0x%x flags=0x%x",
                     svi_table[i].info.vlan, svi_table[i].info.ifindex,
                     svi_table[i].info.l3if, svi_table[i].info.gport,
                     svi_table[i].info.flags);
    }
    return HSAI_E_NONE;
}
