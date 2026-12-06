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
};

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
	HSL_DBG_ALL = 0xffffffffu,
};

extern unsigned int hsl_debug_mask;

typedef void (*hsl_log_cb)(const char *msg);

void hsl_debug_set(const char *spec);
void hsl_log_set_callback(hsl_log_cb cb);
void hsl_log(unsigned int flag, const char *fmt, ...);
const char *hsl_status_str(enum hsl_status st);

#define HSL_LOG(flag, fmt, ...) hsl_log((flag), fmt, ##__VA_ARGS__)

#define HSL_ERR(fmt, ...)                                                     \
	fprintf(stderr, "HSL-ERROR: " fmt "\n", ##__VA_ARGS__)

#endif /* HSL_TYPES_H */
