// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL ACL/QoS reference module - common types and debug.
 *
 * This is a standalone HSL reference implementation used by the unit test
 * harness.  It mirrors the object model documented in HSL-ACL-QOS-DESIGN.md
 * and keeps the SDK boundary in hsl_sdk_ctc.c.
 */

#ifndef HSL_TYPES_H
#define HSL_TYPES_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HSL_ACL_QOS_NAME_LEN 64
#define HSL_IFNAME_LEN 16
#define HSL_MAX(a, b) ((a) > (b) ? (a) : (b))

/* 通用 IPv4 地址/前缀（网络序；sgcore 与 scanguard 共用）。 */
struct hsl_ip4 {
	uint8_t addr[4];
};
struct hsl_prefix4 {
	uint8_t addr[4];
	uint8_t len; /* 0..32，主机位必须为 0 */
};

enum hsl_status {
	HSL_OK = 0,
	HSL_ERR_INVAL = -1,
	HSL_ERR_NOMEM = -2,
	HSL_ERR_NOTSUP = -3,
	HSL_ERR_EXIST = -4,
	HSL_ERR_NOENT = -5,
	HSL_ERR_BUSY = -6,
	HSL_ERR_SDK = -7,
	HSL_ERR_PARTIAL = -8,
	/* sgcore/srcpolicy HSL 扩展（沿用 09 §7.1 编号；-11 保留） */
	HSL_ERR_NOSPC = -9,    /* -ENOSPC */
	HSL_ERR_PERM = -10,    /* -EPERM */
	HSL_ERR_NODEV = -12,   /* -ENODEV（未连接 pending / 接口未知） */
	HSL_ERR_TIMEDOUT = -13,/* -ETIMEDOUT（结果未知） */
};

/*
 * HSL internal debug categories.  These are controlled by
 * "debug hsl <module>" / "no debug hsl <module>" in zebra.
 *
 * A module flag is intentionally combined with HSL_DBG_API/STATE/TRACE in
 * existing call sites; the parser accepts "api", "state", "trace" etc. as
 * independent switches.
 */
enum hsl_debug_flag {
	HSL_DBG_API = 1u << 0,
	HSL_DBG_SDK = 1u << 1,
	HSL_DBG_ACL = 1u << 2,
	HSL_DBG_QOS = 1u << 3,
	HSL_DBG_STATE = 1u << 4,
	HSL_DBG_ERROR = 1u << 5,
	HSL_DBG_TRACE = 1u << 6,
	HSL_DBG_LAG = 1u << 7,
	HSL_DBG_IF = 1u << 8,
	HSL_DBG_PKT = 1u << 9,
	HSL_DBG_HOST = 1u << 10,
	HSL_DBG_ROUTE = 1u << 11,
	HSL_DBG_FDB = 1u << 12,
	HSL_DBG_MIRROR = 1u << 13,
	HSL_DBG_LAGUARD = 1u << 14,
	HSL_DBG_SGCORE = 1u << 15,
	HSL_DBG_SCANGUARD = 1u << 16,
	HSL_DBG_ALL = 0xffffffffu,
};

/*
 * HSAI boundary debug categories.  These are controlled by
 * "debug hsai <module>" / "no debug hsai <module>".
 *
 * HSAI debug is ON by default during development: the boundary trace is the
 * primary way to verify which hsai_* API is called with which parameters.
 */
enum hsl_hsai_debug_flag {
	HSL_HSAI_DBG_ACL = 1u << 0,
	HSL_HSAI_DBG_IF = 1u << 1,
	HSL_HSAI_DBG_LAG = 1u << 2,
	HSL_HSAI_DBG_MIRROR = 1u << 3,
	HSL_HSAI_DBG_PKT = 1u << 4,
	HSL_HSAI_DBG_QOS = 1u << 5,
	HSL_HSAI_DBG_ROUTE = 1u << 6,
	HSL_HSAI_DBG_HOST = 1u << 7,
	HSL_HSAI_DBG_FDB = 1u << 8,
	HSL_HSAI_DBG_COMMON = 1u << 9,
	HSL_HSAI_DBG_LAGUARD = 1u << 10,
	HSL_HSAI_DBG_SCANGUARD = 1u << 11,
	HSL_HSAI_DBG_SGCORE = 1u << 12,
	HSL_HSAI_DBG_ALL = 0xffffffffu,
};

extern unsigned int hsl_debug_mask;
extern unsigned int hsl_hsai_debug_mask;

typedef void (*hsl_log_cb)(const char *msg);

void hsl_debug_set(const char *spec);
bool hsl_debug_enable(const char *name, bool enable);
unsigned int hsl_debug_get_mask(void);
void hsl_debug_mask_str(char *buf, size_t len);

void hsl_hsai_debug_set(const char *spec);
bool hsl_hsai_debug_enable(const char *name, bool enable);
unsigned int hsl_hsai_debug_get_mask(void);
void hsl_hsai_debug_mask_str(char *buf, size_t len);

void hsl_log_set_callback(hsl_log_cb cb);
void hsl_log(unsigned int flag, const char *fmt, ...);
void hsl_hsai_log(unsigned int flag, const char *fmt, ...);
void hsl_log_raw(const char *fmt, ...);
unsigned int hsl_hsai_flag_from_hsl(unsigned int hsl_flag);
const char *hsl_status_str(enum hsl_status st);
/* SDK 负 errno -> HSL 状态码（未知负值返回 HSL_ERR_SDK）。 */
int hsl_status_from_errno(int rv);

#define HSL_LOG(flag, fmt, ...) hsl_log((flag), fmt, ##__VA_ARGS__)

/*
 * HSL_ENTER is the standard function-entry trace.  The pointer/parameter
 * format string is supplied by the caller; the function name is added
 * automatically:
 *
 *   HSL_ENTER(HSL_DBG_ACL, "table=%s key_type=%u", name, key_type);
 */
#define HSL_ENTER(flag, fmt, ...)                                             \
	hsl_log((flag), "ENTER %s: " fmt, __func__, ##__VA_ARGS__)

/*
 * HSL_HSAI_LOG replaces HSL_LOG inside hsl_sdk_ctc.c.  It is filtered by the
 * independent HSAI mask, not by the HSL internal mask.
 */
#define HSL_HSAI_LOG(flag, fmt, ...) hsl_hsai_log((flag), fmt, ##__VA_ARGS__)

#define HSL_ERR(fmt, ...)                                                     \
	fprintf(stderr, "HSL-ERROR: " fmt "\n", ##__VA_ARGS__)

#endif /* HSL_TYPES_H */
