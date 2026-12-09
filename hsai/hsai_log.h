// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI 日志封装。
 *
 * 目的：让 hsai/ 目录不直接依赖 hsl/ 的日志宏，保持后端实现层与
 * 通用行为层解耦。日志最终仍由 hsl 的日志系统输出（zebra 的 zlog
 * 回调），因此格式一致。
 *
 * 调试掩码复用 hsl 的定义，避免两套开关。
 */

#ifndef HSAI_LOG_H
#define HSAI_LOG_H

#include "hsl/hsl_types.h"

/* HSAI 后端日志：与 HSL 的 HSAI 边界日志共用输出通道。 */
#define HSAI_LOG(flag, fmt, ...) HSL_HSAI_LOG(flag, fmt, ##__VA_ARGS__)

/* 常用掩码别名，避免后端代码直接引用 HSL_ 前缀。 */
#define HSAI_DBG_IF HSL_HSAI_DBG_IF
#define HSAI_DBG_COMMON HSL_HSAI_DBG_COMMON

#endif /* HSAI_LOG_H */
