/*
 * vpp_sdk_stats_internal.h - stats 模块内部定义（不对外暴露）
 *
 * 设计依据：~/opencode/vpp-sdk/stats/01-方案设计.md v1.6
 *
 * 关键约束（均来自实测/源码核对）：
 *   N-1  stat_segment_dump_entry_r() 对 index 无边界检查，
 *        越界会读越界内存（Release 构建实测段错误）；
 *        SDK 必须先校验 index < vec_len(directory_vector)。
 *   N-3  段布局版本定义在 vlib/stats/stats.h:16，不在 stat_client.h；
 *        本模块自持常量，VPP 升级需核对。
 *   Q-1  clib_mem_init() 不可重复调用，先检测 clib_mem_main.main_heap。
 *   N-5  ACL 重建会改变规则下标语义，快照需携带 generation。
 */

#ifndef VPP_SDK_STATS_INTERNAL_H
#define VPP_SDK_STATS_INTERNAL_H

#include <pthread.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>

#include <vpp-api/client/stat_client.h>

#include "vpp_sdk.h"	/* vpp_sdk_counter_t / vpp_sdk_stat_value_t */

/*
 * 段布局版本（N-3）。
 * 来源：src/vlib/stats/stats.h:16  #define STAT_SEGMENT_VERSION 2
 * 注意：这不是客户端库版本（STAT_VERSION_MAJOR/MINOR，见 stat_client.h:10-11）。
 *       VPP 升级若改变段布局，必须同步修改本常量。
 */
#define VPP_SDK_STATS_SEGMENT_VERSION 2u

/* 内部目录缓存容量（只需缓存 ACL / policer / sys 等少量前缀）。 */
#define VPP_SDK_STATS_MAX_DIR 4096

/* 一次 epoch 重试次数上限。 */
#define VPP_SDK_STATS_EPOCH_RETRY 3

/* 目录缓存项：名字 -> stat_segment 目录索引。 */
struct vpp_sdk_stats_dir {
	char *name;		/* strdup，fini 时释放 */
	uint32_t index;		/* stat_segment_ls_r 返回的索引 */
	uint32_t hash;		/* FNV-1a，查找用 */
};

/*
 * stats 实例。
 *
 * 单例设计（v1.3 P1-5）：
 *   - 进程内唯一实例（vpp_stats_global()），因为 clib_mem_main 是进程级；
 *   - sm 由 stat_client_get() 创建，独立于库内全局 stat_client_main；
 *   - 所有内部调用使用 *_r 变体；
 *   - lock 为【递归锁】，把同一实例的读取串行化（libapiclient 非线程安全），
 *     且 read_entry/read_vector 可被已持锁的 walk/policer 重入（v1.6 P1-1）。
 */
struct vpp_sdk_stats {
	stat_client_main_t *sm;
	char socket[128];
	/* P1-5：原子状态，避免 is_ready 与 init/fini 并发读写 */
	_Atomic bool connected;

	/* Q-1：clib_mem_init 是否由本模块完成 */
	bool own_clib_heap;

	/* P0-4：目录缓存及对应的 epoch */
	uint64_t cached_epoch;
	struct vpp_sdk_stats_dir dir[VPP_SDK_STATS_MAX_DIR];
	uint32_t ndir;
	/* P1-8：目录超过 MAX_DIR 时被截断，lookup 未命中需报 -E2BIG 而非 -ENOENT */
	bool dir_truncated;

	/* 并发保护 */
	pthread_mutex_t lock;
};

/* ---- 内部工具（vpp_sdk_stats.c） ---- */

/* 取得进程内唯一实例（P1-5 单例）。 */
struct vpp_sdk_stats *vpp_stats_global(void);

/* FNV-1a 32bit。 */
uint32_t vpp_stats_hash(const char *s);

/*
 * N-1：校验目录索引是否可安全传给 stat_segment_dump_entry_r()。
 * 返回 true 表示 index < vec_len(directory_vector)。
 */
bool vpp_stats_index_valid(struct vpp_sdk_stats *st, uint32_t index);

/*
 * 名字 -> 目录索引查找；未命中返回 -ENOENT。
 * 内部会按需重建缓存（epoch 变化时）。
 */
int vpp_stats_lookup(struct vpp_sdk_stats *st, const char *name,
		     uint32_t *index);

/* 正则预校验（P0-3）：非法返回 -EINVAL。 */
int vpp_stats_validate_pattern(const char *pattern);

/* ---- 内部读取（vpp_sdk_stats_read.c） ---- */

/*
 * 读取单个目录项并按线程求和。
 *
 * 调用前必须已通过 vpp_stats_index_valid()（N-1）；
 * 本函数内部仍会再校验一次，防止被误调用。
 */
int vpp_stats_read_entry(struct vpp_sdk_stats *st, uint32_t index,
			 uint64_t *packets, uint64_t *bytes, uint32_t *n_elem,
			 uint32_t *n_threads, int *type);

/*
 * 一次 dump 读取整个向量，按元素汇总到 out[]（P0-B）。
 * 返回 0 / -ENOENT / -EFAULT / -EAGAIN / -ENOMEM。
 * 成功时 *out 由调用方 free()。
 */
int vpp_stats_read_vector(struct vpp_sdk_stats *st, const char *name,
			  vpp_sdk_counter_t **out, uint32_t *n_elem);

/* 读取向量中第 elem 项（固定 index，遍历线程）。自加锁。 */
int vpp_stats_read_elem_locked(struct vpp_sdk_stats *st, uint32_t index,
			       uint32_t elem, uint64_t *packets,
			       uint64_t *bytes, uint32_t *n_elem,
			       int *type_out);

/* 读取向量中第 elem 项（固定 index，遍历线程）。 */
int vpp_stats_read_elem(struct vpp_sdk_stats *st, uint32_t index,
			uint32_t elem, uint64_t *packets, uint64_t *bytes,
			uint32_t *n_elem, int *type_out);

/*
 * 记录对象被本 SDK 写入一次（P1-1）。
 * 由 ACL / policer 模块在完成写操作后调用。
 */
int vpp_sdk_stats_note_write(bool is_policer, uint32_t index);

/* P1-3：新 VPP 会话建立时清空 revision/独占白名单。 */
void vpp_sdk_stats_reset_revisions(void);

#endif /* VPP_SDK_STATS_INTERNAL_H */
