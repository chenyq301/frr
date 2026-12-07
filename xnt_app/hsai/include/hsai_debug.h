#ifndef HSAI_DEBUG_H
#define HSAI_DEBUG_H

#include "sal.h"
#include <sys/stat.h>

#define HSAI_FILE_DEBUG_MAX_SIZE (2 * 1024 * 1024) // 2MB

#define HSAI_DEBUG_DIR "/var/log/ctc_sdk/"

enum hsai_debug_module_e
{
    HSAI_DEBUG_MODULE_NONE = 0,
    HSAI_DEBUG_MODULE_DEBUG,
    HSAI_DEBUG_MODULE_PORT,
    HSAI_DEBUG_MODULE_AGG,
    HSAI_DEBUG_MODULE_VLAN,
    HSAI_DEBUG_MODULE_IPUC,
    HSAI_DEBUG_MODULE_SRV6,
    HSAI_DEBUG_MODULE_NOTIFY,
    HSAI_DEBUG_MODULE_PKT,
    HSAI_DEBUG_MODULE_QOS,
    HSAI_DEBUG_MODULE_STATS,
    HSAI_DEBUG_MODULE_BFD,
    HSAI_DEBUG_MODULE_CPU_TRAFFIC,
    HSAI_DEBUG_MODULE_ACL,
    HSAI_DEBUG_MODULE_TWAMP,
    HSAI_DEBUG_MODULE_FDB,
    HSAI_DEBUG_MODULE_SVI,
    HSAI_DEBUG_MODULE,
    HSAI_DEBUG_MODULE_MAX,
};

enum hsai_debug_level_e
{
    HSAI_LEVEL_EMERG = 0,
    HSAI_LEVEL_ALERT,
    HSAI_LEVEL_CRIT,
    HSAI_LEVEL_ERR,
    HSAI_LEVEL_WARN,
    HSAI_LEVEL_NOTICE,
    HSAI_LEVEL_INFO,
    HSAI_LEVEL_DEBUG,
    HSAI_LEVEL_MAX,
};
typedef enum hsai_debug_level_e hsai_debug_level_t;

extern const char *level_str[HSAI_LEVEL_MAX];
extern const char *module_dir[HSAI_DEBUG_MODULE_MAX];
extern uint32 debug_en_flags;

#define HSAI_DEBUG_WRITE_FILE(level, MODULE, fmt, args...)                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(debug_en_flags & (1U << MODULE)))                                                                        \
            break;                                                                                                     \
        struct timespec hsai_timestamp;                                                                                \
        char format_fun_lin_str[100] = {0};                                                                            \
        char hsai_time_str[100] = {0};                                                                                 \
        struct tm *hsai_tm = NULL;                                                                                     \
        FILE *hsai_debug_fp = NULL;                                                                                    \
        clock_gettime(CLOCK_REALTIME, &hsai_timestamp);                                                                \
        hsai_tm = localtime(&hsai_timestamp.tv_sec);                                                                   \
        strftime(hsai_time_str, 100, "%F %T", hsai_tm);                                                                \
        if ((hsai_debug_fp = fopen(module_dir[MODULE], "a")) != NULL)                                                  \
        {                                                                                                              \
            long hsai_debug_fp_len = ftell(hsai_debug_fp);                                                             \
            if (hsai_debug_fp_len >= HSAI_FILE_DEBUG_MAX_SIZE)                                                         \
            {                                                                                                          \
                fclose(hsai_debug_fp);                                                                                 \
                break;                                                                                                 \
            }                                                                                                          \
            fprintf(hsai_debug_fp, level_str[level]);                                                                  \
            fprintf(hsai_debug_fp, "[%s:%ld]", hsai_time_str, hsai_timestamp.tv_nsec);                                 \
            snprintf(format_fun_lin_str, (sizeof(char) * 100), "[%s:%d", __FUNCTION__, __LINE__);                      \
            fprintf(hsai_debug_fp, "%-30s] ", format_fun_lin_str);                                                     \
            fprintf(hsai_debug_fp, fmt, ##args);                                                                       \
            fprintf(hsai_debug_fp, "\n");                                                                              \
            fclose(hsai_debug_fp);                                                                                     \
        }                                                                                                              \
    } while (0)

#define HSAI_DEBUG_WRITE_FILE_DIRECT(MODULE, fmt, args...)                                                             \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(debug_en_flags & (1U << MODULE)))                                                                        \
            break;                                                                                                     \
        FILE *hsai_debug_fp = NULL;                                                                                    \
        if ((hsai_debug_fp = fopen(module_dir[MODULE], "a")) != NULL)                                                  \
        {                                                                                                              \
            long hsai_debug_fp_len = ftell(hsai_debug_fp);                                                             \
            if (hsai_debug_fp_len >= HSAI_FILE_DEBUG_MAX_SIZE)                                                         \
            {                                                                                                          \
                fclose(hsai_debug_fp);                                                                                 \
                break;                                                                                                 \
            }                                                                                                          \
            fprintf(hsai_debug_fp, fmt, ##args);                                                                       \
            fprintf(hsai_debug_fp, "\n");                                                                              \
            fclose(hsai_debug_fp);                                                                                     \
        }                                                                                                              \
    } while (0)

#define HSAI_DEBUG_WRITE_FILE_RAW_PRINT(MODULE, fmt, args...)                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(debug_en_flags & (1 << MODULE)))                                                                         \
            break;                                                                                                     \
        FILE *hsai_debug_fp = NULL;                                                                                    \
        if ((hsai_debug_fp = fopen(module_dir[MODULE], "a")) != NULL)                                                  \
        {                                                                                                              \
            long hsai_debug_fp_len = ftell(hsai_debug_fp);                                                             \
            if (hsai_debug_fp_len >= HSAI_FILE_DEBUG_MAX_SIZE)                                                         \
            {                                                                                                          \
                fclose(hsai_debug_fp);                                                                                 \
                break;                                                                                                 \
            }                                                                                                          \
            fprintf(hsai_debug_fp, fmt, ##args);                                                                       \
            fclose(hsai_debug_fp);                                                                                     \
        }                                                                                                              \
    } while (0)

int hsai_debug_module_init();

int hsai_debug_dump_all_module();

int hsai_debug_dump_module_srv6();
int hsai_debug_dump_module_ipuc();
int hsai_debug_dump_module_if();
int hsai_debug_dump_module_vlan();
int hsai_debug_dump_module_bfd();
int hsai_debug_dump_module_fdb();
int hsai_debug_dump_module_svi();
int hsai_debug_dump_opf_resource();

#endif
