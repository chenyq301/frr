/*
 * vpp_sdk_stats_read.c - stat segment 取值与求和
 *
 * 设计依据：~/opencode/vpp-sdk/stats/01-方案设计.md v1.6 §3.3
 *
 * 数据布局（stat_client.h:25-38）：
 *   SCALAR                  : double scalar_value
 *   COUNTER_VECTOR_SIMPLE   : counter_t **simple_counter_vec[thread][elem]
 *   COUNTER_VECTOR_COMBINED : vlib_counter_t **combined_counter_vec[thread][elem]
 *
 * 求和规则：固定 elem，遍历所有线程累加（评审 P0-2 / N-1）。
 */

#include "vpp_sdk_stats_internal.h"

#include <errno.h>
#include <string.h>

#include <vppinfra/vec.h>

#include "vpp_sdk.h"

/* 从 data 中取出类型码，供上层填充 vpp_sdk_stat_value_t.type。 */
static int
vpp_stats_type_of(const stat_segment_data_t *d)
{
	if (!d)
		return -EINVAL;
	if (d->type == STAT_DIR_TYPE_SCALAR_INDEX)
		return VPP_SDK_STAT_SCALAR;
	if (d->type == STAT_DIR_TYPE_COUNTER_VECTOR_SIMPLE)
		return VPP_SDK_STAT_COUNTER;
	if (d->type == STAT_DIR_TYPE_COUNTER_VECTOR_COMBINED)
		return VPP_SDK_STAT_COMBINED;
	return VPP_SDK_STAT_SCALAR;
}

/*
 * 读取整个向量并求和（v1.6 P1-1：持递归锁调用）。
 *
 * N-1：调用 dump_entry_r 前必须通过边界校验；此处再校验一次，
 *      防止被内部其他路径误调用。
 */
int
vpp_stats_read_entry(struct vpp_sdk_stats *st, uint32_t index,
		     uint64_t *packets, uint64_t *bytes, uint32_t *n_elem,
		     uint32_t *n_threads, int *type)
{
	stat_segment_data_t *d;
	uint64_t pkts = 0, byt = 0;
	uint32_t nelem = 0, nthr = 0;
	int rv = 0;

	if (!st || !st->connected || !packets || !bytes)
		return -EINVAL;

	/* P1-1：与 get/walk/fini 共用同一把递归锁 */
	pthread_mutex_lock(&st->lock);

	if (!vpp_stats_index_valid(st, index)) {
		rv = -EFAULT;
		goto out;
	}

	d = stat_segment_dump_entry_r(index, st->sm);
	if (!d) {
		rv = -EAGAIN;
		goto out;
	}

	if (type)
		*type = vpp_stats_type_of(d);

	switch (d->type) {
	case STAT_DIR_TYPE_SCALAR_INDEX:
		pkts = (uint64_t) d->scalar_value;
		break;

	case STAT_DIR_TYPE_COUNTER_VECTOR_SIMPLE:
		if (d->simple_counter_vec) {
			nthr = (uint32_t) vec_len(d->simple_counter_vec);
			if (nthr)
				nelem = (uint32_t) vec_len(d->simple_counter_vec[0]);
			for (uint32_t t = 0; t < nthr; t++) {
				counter_t *c = d->simple_counter_vec[t];
				uint32_t n = (uint32_t) vec_len(c);
				for (uint32_t i = 0; i < n; i++)
					pkts += c[i];
			}
		}
		break;

	case STAT_DIR_TYPE_COUNTER_VECTOR_COMBINED:
		if (d->combined_counter_vec) {
			nthr = (uint32_t) vec_len(d->combined_counter_vec);
			if (nthr)
				nelem = (uint32_t) vec_len(d->combined_counter_vec[0]);
			for (uint32_t t = 0; t < nthr; t++) {
				vlib_counter_t *c = d->combined_counter_vec[t];
				uint32_t n = (uint32_t) vec_len(c);
				for (uint32_t i = 0; i < n; i++) {
					pkts += c[i].packets;
					byt += c[i].bytes;
				}
			}
		}
		break;

	default:
		stat_segment_data_free(d);
		rv = -ENOTSUP;
		goto out;
	}

	if (n_elem)
		*n_elem = nelem;
	if (n_threads)
		*n_threads = nthr;
	*packets = pkts;
	*bytes = byt;
	stat_segment_data_free(d);
out:
	pthread_mutex_unlock(&st->lock);
	return rv;
}

/*
 * 读取向量中第 elem 项（固定 elem，遍历线程求和）。
 *
 * 错误码（N-6）：
 *   -EFAULT  目录索引越界（内部错误，N-1）
 *   -ERANGE  元素索引超出向量长度（用户错误）
 */
/*
 * 已持锁版本：调用方必须已持有 st->lock。
 *
 * P1-2：锁所有权必须严格单一——
 *   vpp_stats_read_elem()        = 自己 lock/unlock（供外部直接调用）
 *   vpp_stats_read_elem_locked() = 不加锁（供 get_index 等已持锁调用方）
 * 严禁"不 lock 却 unlock"或"外层 lock 后被内层 unlock"。
 */
int
vpp_stats_read_elem_locked(struct vpp_sdk_stats *st, uint32_t index,
			   uint32_t elem, uint64_t *packets, uint64_t *bytes,
			   uint32_t *n_elem, int *type_out)
{
	stat_segment_data_t *d;
	uint64_t pkts = 0, byt = 0;
	uint32_t nelem = 0;
	int rv = 0;

	if (!st || !st->connected || !packets || !bytes)
		return -EINVAL;

	/* N-1：目录索引越界 */
	if (!vpp_stats_index_valid(st, index)) {
		rv = -EFAULT;
		goto out;
	}

	d = stat_segment_dump_entry_r(index, st->sm);
	if (!d) {
		rv = -EAGAIN;
		goto out;
	}

	/* P2-2：回传真实类型，不再由调用方硬编码 */
	if (type_out)
		*type_out = vpp_stats_type_of(d);

	/* 注意：dump_entry_r 不支持按元素取值（index2 仅用于 symlink），
	 * 因此必须取整个向量后自行挑（N-1 的边界在下方逐线程检查）。 */
	switch (d->type) {
	case STAT_DIR_TYPE_SCALAR_INDEX:
		if (elem != 0) {
			rv = -ERANGE;
			break;
		}
		pkts = (uint64_t) d->scalar_value;
		nelem = 1;
		break;

	case STAT_DIR_TYPE_COUNTER_VECTOR_SIMPLE:
		if (!d->simple_counter_vec) {
			rv = -ENOTSUP;
			break;
		}
		if ((uint32_t) vec_len(d->simple_counter_vec))
			nelem = (uint32_t) vec_len(d->simple_counter_vec[0]);
		if (elem >= nelem) {
			rv = -ERANGE;
			break;
		}
		for (uint32_t t = 0; t < (uint32_t) vec_len(d->simple_counter_vec);
		     t++) {
			counter_t *c = d->simple_counter_vec[t];
			if (elem < (uint32_t) vec_len(c))
				pkts += c[elem];
		}
		break;

	case STAT_DIR_TYPE_COUNTER_VECTOR_COMBINED:
		if (!d->combined_counter_vec) {
			rv = -ENOTSUP;
			break;
		}
		if ((uint32_t) vec_len(d->combined_counter_vec))
			nelem = (uint32_t) vec_len(d->combined_counter_vec[0]);
		if (elem >= nelem) {
			rv = -ERANGE;
			break;
		}
		for (uint32_t t = 0;
		     t < (uint32_t) vec_len(d->combined_counter_vec); t++) {
			vlib_counter_t *c = d->combined_counter_vec[t];
			if (elem < (uint32_t) vec_len(c)) {
				pkts += c[elem].packets;
				byt += c[elem].bytes;
			}
		}
		break;

	default:
		rv = -ENOTSUP;
		break;
	}

	if (n_elem)
		*n_elem = nelem;
	if (rv == 0) {
		*packets = pkts;
		*bytes = byt;
	}
	stat_segment_data_free(d);
out:
	return rv;
}

/* 自加锁包装：外部无锁调用入口 */
int
vpp_stats_read_elem(struct vpp_sdk_stats *st, uint32_t index, uint32_t elem,
		    uint64_t *packets, uint64_t *bytes, uint32_t *n_elem,
		    int *type_out)
{
	int rv;

	if (!st)
		return -EINVAL;
	pthread_mutex_lock(&st->lock);
	rv = vpp_stats_read_elem_locked(st, index, elem, packets, bytes,
					n_elem, type_out);
	pthread_mutex_unlock(&st->lock);
	return rv;
}

/*
 * 一次 dump 读取整个向量，按元素汇总（P0-B）。
 *
 * 与 read_elem 的区别：本函数只做一次 ls+dump，得到【全部元素】的
 * 计数，避免 N 条规则产生 N 次全量读取（跨时刻拼接）。
 *
 * out：成功时分配为 n_elem 项的数组，调用方 free()。
 */
int
vpp_stats_read_vector(struct vpp_sdk_stats *st, const char *name,
		      vpp_sdk_counter_t **out, uint32_t *n_elem)
{
	stat_segment_data_t *d;
	uint32_t dir_idx = 0;
	uint32_t n = 0;
	vpp_sdk_counter_t *res;
	int rv;

	if (!st || !st->connected || !name || !out || !n_elem)
		return -EINVAL;
	*out = NULL;
	*n_elem = 0;

	/* P1-1：lookup + dump 必须与 get/walk 共用同一把锁 */
	pthread_mutex_lock(&st->lock);

	/* 通过名字拿到目录索引（lookup 已含 P0-A 的 epoch 校验） */
	rv = vpp_stats_lookup(st, name, &dir_idx);
	if (rv) {
		pthread_mutex_unlock(&st->lock);
		return rv;
	}

	/* N-1：越界防护 */
	if (!vpp_stats_index_valid(st, dir_idx)) {
		pthread_mutex_unlock(&st->lock);
		return -EFAULT;
	}

	d = stat_segment_dump_entry_r(dir_idx, st->sm);
	if (!d) {
		pthread_mutex_unlock(&st->lock);
		return -EAGAIN;
	}

	switch (d->type) {
	case STAT_DIR_TYPE_COUNTER_VECTOR_COMBINED:
		if (!d->combined_counter_vec) {
			rv = -ENOTSUP;
			break;
		}
		if ((uint32_t) vec_len(d->combined_counter_vec))
			n = (uint32_t) vec_len(d->combined_counter_vec[0]);
		res = calloc(n ? n : 1, sizeof(*res));
		if (!res) {
			rv = -ENOMEM;
			break;
		}
		for (uint32_t t = 0;
		     t < (uint32_t) vec_len(d->combined_counter_vec); t++) {
			vlib_counter_t *c = d->combined_counter_vec[t];
			uint32_t m = (uint32_t) vec_len(c);

			for (uint32_t i = 0; i < m && i < n; i++) {
				res[i].packets += c[i].packets;
				res[i].bytes += c[i].bytes;
			}
		}
		*out = res;
		*n_elem = n;
		rv = 0;
		break;

	case STAT_DIR_TYPE_COUNTER_VECTOR_SIMPLE:
		if (!d->simple_counter_vec) {
			rv = -ENOTSUP;
			break;
		}
		if ((uint32_t) vec_len(d->simple_counter_vec))
			n = (uint32_t) vec_len(d->simple_counter_vec[0]);
		res = calloc(n ? n : 1, sizeof(*res));
		if (!res) {
			rv = -ENOMEM;
			break;
		}
		for (uint32_t t = 0;
		     t < (uint32_t) vec_len(d->simple_counter_vec); t++) {
			counter_t *c = d->simple_counter_vec[t];
			uint32_t m = (uint32_t) vec_len(c);

			for (uint32_t i = 0; i < m && i < n; i++)
				res[i].packets += c[i];
		}
		*out = res;
		*n_elem = n;
		rv = 0;
		break;

	case STAT_DIR_TYPE_SCALAR_INDEX:
		res = calloc(1, sizeof(*res));
		if (!res) {
			rv = -ENOMEM;
			break;
		}
		res[0].packets = (uint64_t) d->scalar_value;
		*out = res;
		*n_elem = 1;
		rv = 0;
		break;

	default:
		rv = -ENOTSUP;
		break;
	}

	stat_segment_data_free(d);
	pthread_mutex_unlock(&st->lock);
	return rv;
}
