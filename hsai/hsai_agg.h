// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsai_agg.h - HSAI 链路聚合（linkagg / LAG）边界（后端无关）。
 *
 * 分层：
 *   zebra / HSL（hsl_lag_*）
 *     -> hsl_sdk_ctc_lag_*（HSL 的 HSAI 边界，hsl/hsl_sdk_ctc.c）
 *       -> hsai_agg_*（本文件，后端分发 hsai.c）
 *         -> hsai_vpp_agg_*（VPP 后端，hsai/hsai_vpp_agg.c -> vpp_sdk_bond_*）
 *         -> 板卡 HSAI xnt_tl_linkagg_*（xnt_app/hsai，现有实现）
 *
 * 设计原则（与 hsai_if / hsai_nbr / hsai_route 一致）：
 *   - 参数只用中性类型（tid、gport、MAC、枚举）；
 *   - 接口幂等：重复添加=覆盖，重复删除=成功；
 *   - 返回值统一 HSAI_STATUS_*；
 *   - 后端不可用返回 HSAI_STATUS_NOTSUP。
 *
 * 与板卡 agg API（xnt_app/hsai/include/hsai_agg.h）对齐：
 *   - tid       : 聚合组 ID，1..64（与 CTC tid 语义一致）；
 *   - gport     : 转发面句柄（VPP = bond 的 sw_if_index；板卡 = LAG logic_port）；
 *   - port_index: 板卡 HSAI 的合成 LAG port index（VPP 后端不使用，填 0）；
 *   - mode      : 静态 / LACP；
 *   - load_balance : 与板卡 hsai_agg_load_balance_t 数值一致。
 *
 * 设计文档：~/opencode/vpp-sdk/linkagg/01、02
 */

#ifndef HSAI_AGG_H
#define HSAI_AGG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hsai/hsai.h"

/* 聚合组数量上限（与 HSL_LAG_MAX_GROUPS / 板卡 tid 1..64 一致）。 */
#define HSAI_AGG_MAX_GROUPS 64
/* 单组最大成员数（VPP_SDK_BOND_MAX_MEMBERS=32，板卡 16，取 32 上限）。 */
#define HSAI_AGG_MAX_MEMBERS 32
/* 接口名长度（含 NUL）。 */
#define HSAI_AGG_NAME_LEN 64

/* 聚合组模式（与 HSL hsl_lag_mode 对齐）。 */
enum hsai_agg_mode {
	HSAI_AGG_MODE_STATIC = 0,	/* 静态聚合（全成员转发） */
	HSAI_AGG_MODE_LACP = 1,		/* LACP（VPP 由 lacp 插件选成员） */
};

/*
 * 负载均衡算法（与板卡 hsai_agg_load_balance_t / HSL hsl_lag_hash 数值一致）。
 *
 * 注意：VPP bond 只有 3 档 lb（L2/L34/L23），后端会把 10 种映射成 3 档，
 * 实际生效值见 hsai_agg_group_info.load_balance。
 */
enum hsai_agg_load_balance {
	HSAI_AGG_LB_DST_MAC = 0,
	HSAI_AGG_LB_SRC_MAC,
	HSAI_AGG_LB_SRC_DST_MAC,
	HSAI_AGG_LB_SRC_IP,
	HSAI_AGG_LB_DST_IP,
	HSAI_AGG_LB_SRC_DST_IP,
	HSAI_AGG_LB_IPV6_FLOW_LABEL,
	HSAI_AGG_LB_L3_PROTOCOL,
	HSAI_AGG_LB_L4_SRC_PORT,
	HSAI_AGG_LB_L4_DST_PORT,
	HSAI_AGG_LB_MAX,
};

/* 聚合组信息（hsai_agg_group_get 回填）。 */
struct hsai_agg_group_info {
	uint8_t tid;			/* 聚合组 ID（1..64） */
	uint8_t mode;			/* enum hsai_agg_mode */
	uint8_t load_balance;		/* 实际生效的 lb（enum hsai_agg_load_balance） */
	uint8_t pad;
	uint32_t gport;			/* 组句柄（VPP = bond sw_if_index） */
	uint32_t port_index;		/* 板卡 port_index；VPP 填 0 */
	uint16_t member_count;		/* 配置成员数 */
	uint16_t active_count;		/* 当前 active 成员数 */
	uint32_t mtu;			/* 组 MTU（0 未知） */
	char name[HSAI_AGG_NAME_LEN];	/* 接口名（VPP: BondEthernetN） */
};

/* 成员信息（hsai_agg_group_member_dump 回调）。 */
struct hsai_agg_member_info {
	uint32_t gport;			/* 成员 gport（VPP = sw_if_index） */
	uint8_t port_index;		/* 板卡 port_index；VPP 填 0 */
	bool selected;			/* 是否参与转发（VPP: active 成员） */
	bool is_passive;		/* LACP 被动（VPP 原生） */
	bool is_long_timeout;		/* LACP 慢超时（VPP 原生） */
	uint32_t weight;		/* active-backup 权重 */
	char name[HSAI_AGG_NAME_LEN];	/* 成员接口名 */
};

/* 成员遍历回调：返回 false 停止遍历。 */
typedef bool (*hsai_agg_member_cb)(const struct hsai_agg_member_info *m,
				   void *arg);

/* ---- 初始化 / 能力 ---- */

/** 聚合模块初始化。返回 HSAI_STATUS_*。 */
int hsai_agg_module_init(void);

/*
 * 探测后端是否支持 LACP（VPP：lacp 插件是否加载）。
 * 板卡后端恒为 true（CTC 无 LACP 状态机，由 FRR lacpd 负责）。
 */
bool hsai_agg_lacp_supported(void);

/* ---- 聚合组 ---- */

/*
 * 创建聚合组。
 *
 * @param tid         聚合组 ID（1..64）；
 * @param mode        聚合模式（enum hsai_agg_mode）；
 * @param load_balance 负载均衡算法（enum hsai_agg_load_balance）；
 * @param port_index  输出：板卡合成 port_index（VPP 填 0，可为 NULL）；
 * @param gport       输出：组句柄（VPP = bond sw_if_index，必需）。
 *
 * 幂等：同一 tid 已存在则返回已有 gport。
 * @return HSAI_STATUS_OK / INVALID / EXIST / NOTSUP / SDK。
 */
int hsai_agg_group_create_ex(uint8_t tid, uint8_t mode,
			     uint8_t load_balance, uint8_t *port_index,
			     uint32_t *gport);

/** 删除聚合组。不存在视为成功（幂等）。 */
int hsai_agg_group_destroy(uint8_t tid);

/** 查询聚合组信息。 */
int hsai_agg_group_get(uint8_t tid, struct hsai_agg_group_info *out);

/** 查询聚合组句柄（gport）。 */
int hsai_agg_group_gport_get(uint8_t tid, uint32_t *gport);

/* ---- 成员 ---- */

/*
 * 添加成员。
 * @param tid   聚合组 ID；
 * @param gport 成员 gport（VPP = sw_if_index）。
 */
int hsai_agg_group_member_port_add(uint8_t tid, uint32_t gport);

/*
 * 添加成员（带 LACP 属性，VPP 原生）。
 * @param passive      LACP 被动；
 * @param long_timeout LACP 慢超时。
 */
int hsai_agg_group_member_port_add_ex(uint8_t tid, uint32_t gport,
				      bool passive, bool long_timeout);

/** 删除成员（成员不在组内视为成功）。 */
int hsai_agg_group_member_port_del(uint8_t tid, uint32_t gport);

/*
 * 原子替换成员集合（对齐 CTC agg replace_ports）。
 * @param gports 成员 gport 数组；count=0 表示清空成员。
 */
int hsai_agg_group_replace_ports(uint8_t tid, const uint32_t *gports,
				 uint16_t count);

/*
 * 读取当前成员集合。
 * @param gports 输出数组；@param count 输入容量/输出实际数量。
 */
int hsai_agg_group_get_ports(uint8_t tid, uint32_t *gports,
			     uint16_t *count);

/** 遍历成员信息。 */
int hsai_agg_group_member_dump(uint8_t tid, hsai_agg_member_cb cb,
			       void *arg);

/* ---- 属性 ---- */

/** 设置聚合组 MTU。 */
int hsai_agg_group_mtu_set(uint8_t tid, uint32_t mtu);

/** 设置成员权重（active-backup，VPP 原生）。 */
int hsai_agg_group_member_weight_set(uint8_t tid, uint32_t gport,
				     uint32_t weight);

/** 设置聚合组 MAC。 */
int hsai_agg_group_mac_set(uint8_t tid, const uint8_t mac[6]);

/*
 * 设置单组负载均衡。
 * 注意：VPP 无运行期改 lb API，返回 HSAI_STATUS_NOTSUP。
 */
int hsai_agg_group_load_balance_set(uint8_t tid, uint8_t load_balance);

/** 读取单组负载均衡（实际生效值）。 */
int hsai_agg_group_load_balance_get(uint8_t tid, uint8_t *load_balance);

/*
 * 设置全局默认负载均衡（VPP 无全局 API：记录默认值供后续 create 使用）。
 */
int hsai_agg_group_global_load_balance_set(uint8_t load_balance);
int hsai_agg_group_global_load_balance_get(uint8_t *load_balance);

/** 查询最大成员数。 */
int hsai_agg_group_get_max_members(uint16_t *max_members);

/*
 * 设置聚合口（LLG 组对应的接口，VPP=BondEthernetN）的管理状态 up/down。
 *
 * 为什么需要：VPP bond_create 创建的 BondEthernetN 接口默认 admin down，
 * 即使成员已 selected 也不会转发；HSL 在 LAG 组握手完成（group up）后
 * 需把聚合口拉起（L3 口配 IP 后 connected 路由才会生效）。
 */
int hsai_agg_group_set_admin(uint8_t tid, bool up);

#endif /* HSAI_AGG_H */
