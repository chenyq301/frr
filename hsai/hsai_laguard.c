/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * hsai_laguard.c - 经典攻击防护 HSAI 边界实现
 *
 * 说明：
 *   - 本文件只做 SDK 调用编排（参数转换、日志、回调转发）；
 *   - 在 FRR/Linux 构建中，它通过 vpp_sdk_laguard_* 直连 VPP 插件；
 *   - 在纯 ASIC 板卡构建中（定义 HSAI_LAGUARD_ASIC），
 *     把 lag_sdk_* 换成芯片 SDK 调用；
 *
 * 编译约束：
 *   本文件刻意不包含 hsai_debug.h / sal.h（那是芯片 SDK 的依赖，
 *   FRR 侧没有），改用标准 C 与 printf 风格的日志，
 *   由 HSL 层通过 hsl_hsai_log 统一转发。
 */
#include "hsai_laguard.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

/*
 * SDK 只用于 VPP 后端；板卡后端用 HSAI_LAGUARD_ASIC 切换。
 *
 * 另外必须与 zebra 的链接方式一致：只有 --with-vpp-sdk 构建
 * （HSL_USE_VPP_SDK 且 CPPFLAGS 带 -Ivpp-sdk/include）才能包含
 * vpp_sdk.h。普通 FRR 构建（build_frr.sh 默认）没有 vpp-sdk 头
 * 和 libvppsdk，强制包含会导致 "vpp_sdk.h: No such file"。
 * 无 SDK 时降级为“laguard 不可用”，其余 HSAI 功能不受影响。
 */
#if !defined(HSAI_LAGUARD_ASIC) && defined(HSL_USE_VPP_SDK)
#include "vpp_sdk.h"
#include "hsai_vpp_vlan.h"	/* hsai_vpp_ready(): 懒连接 VPP SDK */
#define LAG_BACKEND_VPP 1
#else
#define LAG_BACKEND_VPP 0
#endif

static hsai_laguard_alert_cb_t lag_alert_cb;
static void *lag_alert_arg;
static int lag_inited;
static int lag_available;

/* 打开调试时输出到 stderr（由上层 hsl_hsai_log 决定是否转发）。 */
int hsai_laguard_debug_on;

static void lag_log(const char *fmt, ...)
{
    va_list ap;

    if (!hsai_laguard_debug_on)
        return;
    va_start(ap, fmt);
    fprintf(stderr, "HSAI[laguard]: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

#if LAG_BACKEND_VPP
/* SDK 告警回调 -> HSAI 回调。 */
static void lag_sdk_alert_cb(const struct vpp_sdk_laguard_alert *a, void *arg)
{
    hsai_laguard_alert_t h;

    (void)arg;
    if (!a)
        return;

    memset(&h, 0, sizeof(h));
    if (vpp_sdk_if_name_by_index(a->sw_if_index, h.ifname,
                                 sizeof(h.ifname)))
        snprintf(h.ifname, sizeof(h.ifname), "if%u", a->sw_if_index);
    h.attack = a->attack;
    h.af = a->af;
    h.action_taken = a->action_taken;
    h.proto = a->proto;
    memcpy(h.src, a->src_addr, sizeof(h.src));
    memcpy(h.dst, a->dst_addr, sizeof(h.dst));
    h.src_port = a->src_port;
    h.dst_port = a->dst_port;
    h.pkt_len = a->pkt_len;
    h.ts_ms = a->ts_ms;

    lag_log("SDK alert if=%s atk=%u proto=%u len=%u", h.ifname, h.attack,
            h.proto, h.pkt_len);

    if (lag_alert_cb)
        lag_alert_cb(&h, lag_alert_arg);
}
#endif

int hsai_laguard_module_init(void)
{
    lag_log("init");

#if LAG_BACKEND_VPP
    /* laguard 不依赖 VLAN 模块触发连接，这里主动连接一次 VPP SDK。 */
    if (hsai_vpp_ready() != 0) {
        lag_log("VPP SDK not ready at init; laguard will retry lazily");
    }
    lag_available = vpp_sdk_laguard_available() ? 1 : 0;
#else
    lag_available = 1;
#endif
    if (!lag_available) {
        lag_log("plugin not available; laguard degraded (no-op)");
        return HSAI_LAGUARD_OK;
    }

    lag_inited = 1;
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_module_fini(void)
{
#if LAG_BACKEND_VPP
    if (lag_inited)
        (void)vpp_sdk_laguard_register_alert_cb(NULL, NULL);
#endif
    lag_inited = 0;
    lag_alert_cb = NULL;
    lag_alert_arg = NULL;
    lag_log("fini");
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_rule_set(const char *ifname, uint8_t attack, uint8_t enabled,
                          uint16_t actions)
{
    int rv;
#if LAG_BACKEND_VPP
    /* VPP 可能晚于 zebra 启动，每次下发前懒连接一次（内部有 5 秒退避）。 */
    if (!lag_inited || !lag_available) {
        if (hsai_vpp_ready() == 0 && vpp_sdk_laguard_available()) {
            lag_available = 1;
            lag_inited = 1;
            lag_log("laguard became available after lazy connect");
        }
    }
#endif

    if (attack >= HSAI_LAGUARD_ATTACK_MAX) {
        lag_log("rule_set invalid attack %u", attack);
        return HSAI_LAGUARD_ERR_PARAM;
    }
    if (!lag_inited || !lag_available) {
        lag_log("rule_set ignored (not available)");
        return HSAI_LAGUARD_ERR_NOTSUP;
    }

    lag_log("%s if=%s atk=%u actions=0x%x", enabled ? "enable" : "disable",
            ifname ? ifname : "?", attack, actions);

#if LAG_BACKEND_VPP
    /*
     * 下发序列（"已使能但未配动作=只计数" 由上层保证）：
     *   1) 未使能时只需 enable_disable(0)，插件会把该检测点关闭；
     *   2) 使能时先 set_action（动作互斥由 SDK/插件校验），
     *      再 enable_disable(1)，避免出现"使能瞬间动作为 0"的窗口。
     */
    if (!enabled) {
        rv = vpp_sdk_laguard_attack_enable_disable(ifname, 0, attack, 0);
        if (rv) {
            lag_log("disable failed rv=%d (%s)", rv, vpp_sdk_last_error());
            return HSAI_LAGUARD_ERR_SDK;
        }
        return HSAI_LAGUARD_OK;
    }
    rv = vpp_sdk_laguard_attack_set_action(ifname, 0, attack, actions);
    if (rv) {
        lag_log("set_action failed rv=%d (%s)", rv, vpp_sdk_last_error());
        return HSAI_LAGUARD_ERR_SDK;
    }
    rv = vpp_sdk_laguard_attack_enable_disable(ifname, 0, attack, 1);
    if (rv) {
        lag_log("enable failed rv=%d (%s)", rv, vpp_sdk_last_error());
        return HSAI_LAGUARD_ERR_SDK;
    }
#else
    (void)enabled;
    (void)actions;
    (void)ifname;
#endif
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_alert_register(hsai_laguard_alert_cb_t cb, void *arg)
{
    lag_alert_cb = cb;
    lag_alert_arg = arg;

    if (!lag_inited || !lag_available)
        return HSAI_LAGUARD_OK;

#if LAG_BACKEND_VPP
    {
        int rv = vpp_sdk_laguard_register_alert_cb(cb ? lag_sdk_alert_cb : NULL,
                                                   NULL);

        lag_log("alert_register cb=%s rv=%d", cb ? "set" : "clear", rv);
        return rv ? HSAI_LAGUARD_ERR_SDK : HSAI_LAGUARD_OK;
    }
#else
    lag_log("alert_register (asic backend stub)");
    return HSAI_LAGUARD_OK;
#endif
}

int hsai_laguard_alert_poll(void)
{
    if (!lag_inited || !lag_available)
        return HSAI_LAGUARD_OK;

#if LAG_BACKEND_VPP
    /* 非阻塞分发：SDK 事件回调把数据交给 lag_sdk_alert_cb。 */
    (void)vpp_sdk_laguard_poll(0);
#endif
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_stats_get(const char *ifname, uint8_t attack,
                           uint64_t *packets)
{
    if (!packets)
        return HSAI_LAGUARD_ERR_PARAM;
    *packets = 0;

    if (!lag_inited || !lag_available)
        return HSAI_LAGUARD_ERR_NOTSUP;

#if LAG_BACKEND_VPP
    {
        struct vpp_sdk_laguard_stat stats[32];
        size_t n = 0;
        int rv, i;

        rv = vpp_sdk_laguard_get_stats(0, attack, stats, &n);
        if (rv)
            return HSAI_LAGUARD_ERR_SDK;
        for (i = 0; i < (int)n; i++)
            if (stats[i].attack == attack) {
                *packets = stats[i].packets;
                break;
            }
    }
#endif
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_stats_get_all(uint64_t *packets)
{
    if (!packets)
        return HSAI_LAGUARD_ERR_PARAM;
    memset(packets, 0, sizeof(uint64_t) * HSAI_LAGUARD_ATTACK_MAX);

    if (!lag_inited || !lag_available)
        return HSAI_LAGUARD_ERR_NOTSUP;

#if LAG_BACKEND_VPP
    {
        struct vpp_sdk_laguard_stat stats[64];
        size_t n = 0;
        int rv, i;

        /*
         * sw_if_index = ~0（全部接口）、attack = -1（SDK 内部转成 NONE）。
         * 插件的计数本来就是按攻击全局汇总的，因此这里不区分接口。
         */
        rv = vpp_sdk_laguard_get_stats(~0u, -1, stats, &n);
        if (rv)
            return HSAI_LAGUARD_ERR_SDK;
        for (i = 0; i < (int)n && i < (int)(sizeof(stats) / sizeof(stats[0]));
             i++)
            if (stats[i].attack < HSAI_LAGUARD_ATTACK_MAX)
                packets[stats[i].attack] = stats[i].packets;
    }
#endif
    return HSAI_LAGUARD_OK;
}

int hsai_laguard_available(void)
{
#if LAG_BACKEND_VPP
    return vpp_sdk_laguard_available() ? 0 : HSAI_LAGUARD_ERR_NOTSUP;
#else
    return lag_available ? 0 : HSAI_LAGUARD_ERR_NOTSUP;
#endif
}
