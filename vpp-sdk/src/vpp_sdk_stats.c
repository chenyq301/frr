/*
 * vpp_sdk_stats.c - stat segment 读取模块
 *
 * 设计依据：~/opencode/vpp-sdk/stats/01-方案设计.md v1.6
 *
 * 为什么存在：
 *   ACL 每规则命中数、policer 三色计数在 VPP 中真实存在，但
 *   **没有 binary API 返回**。只能通过 stat segment（共享内存）读取。
 *
 * 依赖：
 *   - libvppapiclient（stat_segment_* 共 20 个符号）；
 *   - 注意不是 libvapiclient（只有 vapi_*，没有 stat_segment_*）。
 *
 * 关键实现点（逐条对应评审编号）：
 *   P0-1  （v1.5）目录缓存按 epoch 失效；
 *   P0-3  正则预校验；
 *   P0-4  目录缓存以 shared_header->epoch 失效 + 重试；
 *   P1-1  clib_mem_init 先检测 main_heap；
 *   N-1   所有 dump 前校验索引边界（越界实测段错误）；
 *   N-3   段布局版本使用本模块常量；
 *   N-9   容器/路径参数化。
 *
 * v1.6 评审整改（00m）：
 *   P1-1  递归锁，read/rlookup/dump 统一串行化；
 *   P1-6  mutex 只初始化一次（g_stats_mutex_inited）；
 *   P1-7  connect errno 以 connect 结果为准，含 EACCES/EPERM；
 *   P1-8  目录缓存截断标记 dir_truncated，未命中报 -E2BIG；
 *   P2-2  标准 FNV-1a 64 常量 + canonical 小端编码；
 *   P2-5  补回 walk_impl 返回类型。
 */

#include "vpp_sdk_stats_internal.h"

#include <errno.h>
#include <stdatomic.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <vppinfra/mem.h>

#include "vpp_sdk.h"

/* ------------------------------------------------------------------ */
/* 基础工具                                                            */
/* ------------------------------------------------------------------ */

uint32_t
vpp_stats_hash(const char *s)
{
	uint32_t h = 2166136261u;	/* FNV-1a offset basis */

	while (s && *s) {
		h ^= (uint8_t) *s++;
		h *= 16777619u;		/* FNV prime */
	}
	return h;
}

/*
 * N-1：索引边界校验。
 *
 * stat_segment_dump_entry_r() 内部使用 vec_elt_at_index()，它只有
 * ASSERT 而无运行时检查；Release 构建下越界会读越界内存（实测
 * 段错误）。因此 SDK 必须在调用前自行校验。
 *
 * directory_vector 是 stat_client_main_t 的公开字段（stat_client.h:45），
 * 已由库转换为进程内有效地址，可直接 vec_len()。
 */
bool
vpp_stats_index_valid(struct vpp_sdk_stats *st, uint32_t index)
{
	if (!st || !st->sm || !st->sm->directory_vector)
		return false;
	return index < (uint32_t) vec_len(st->sm->directory_vector);
}

/* P0-3：正则预校验。ls_r 在 regcomp 失败时返回 NULL 且只打 stderr，
 * 无法与"无匹配（返回空 vec）"区分，所以这里主动校验。 */
int
vpp_stats_validate_pattern(const char *pattern)
{
	regex_t re;
	int rv;

	if (!pattern)
		return -EINVAL;
	rv = regcomp(&re, pattern, 0);
	if (rv != 0)
		return -EINVAL;
	regfree(&re);
	return 0;
}

/* ------------------------------------------------------------------ */
/* 目录缓存（P0-4）                                                    */
/* ------------------------------------------------------------------ */

static void
vpp_stats_dir_clear(struct vpp_sdk_stats *st)
{
	for (uint32_t i = 0; i < st->ndir; i++)
		free(st->dir[i].name);
	st->ndir = 0;
}

/*
 * 用给定正则枚举匹配项并写入缓存。
 *
 * 返回 0 成功；-EINVAL 正则非法；-EAGAIN epoch 持续变化。
 */
static int
vpp_stats_dir_build(struct vpp_sdk_stats *st, const char *pattern)
{
	uint8_t **pats = 0;
	uint32_t *ids = 0;
	int rv;

	rv = vpp_stats_validate_pattern(pattern);
	if (rv)
		return rv;

	vpp_stats_dir_clear(st);
	st->ndir = 0;
	st->dir_truncated = false;

	/*
	 * P0-A：先取 epoch 快照，再 ls。
	 * 若 ls 期间目录又变化，cached_epoch 会记录「旧值」，
	 * 下一次 lookup 能看到不一致并重建，不会把旧目录当成新目录。
	 */
	{
		uint64_t epoch_before = st->sm->shared_header->epoch;

	pats = stat_segment_string_vector(pats, pattern);
	ids = stat_segment_ls_r(pats, st->sm);
	if (!ids) {
		/* NULL = 正则错误或内部失败（P0-3 结论） */
		rv = -EINVAL;
		goto done;
	}

	for (uint32_t i = 0; i < (uint32_t) vec_len(ids); i++) {
		char *name;

		/* N-1：ls 返回的索引理论合法，仍防御性校验 */
		if (!vpp_stats_index_valid(st, ids[i]))
			continue;
		/* P1-8：容量满时标记截断，不能静默当作"目录完整" */
		if (st->ndir >= VPP_SDK_STATS_MAX_DIR) {
			st->dir_truncated = true;
			break;
		}

		name = stat_segment_index_to_name_r(ids[i], st->sm);
		if (!name)
			continue;

		st->dir[st->ndir].name = strdup(name);
		st->dir[st->ndir].index = ids[i];
		st->dir[st->ndir].hash = vpp_stats_hash(name);
		if (st->dir[st->ndir].name)
			st->ndir++;
		free(name);
	}
	st->cached_epoch = epoch_before;
	rv = 0;

done:
	stat_segment_vec_free(ids);
	stat_segment_vec_free(pats);
	return rv;
	}
}

/*
 * 名字 -> 索引（P0-4 + N-1）。
 *
 * 缓存失效条件：shared_header->epoch 变化。
 * 这是必须的——ACL 新增后目录会追加条目，旧索引全部失效；
 * stat_segment_dump_r() 在 epoch 不符时直接返回 NULL（stat_client.c:428）。
 */
int
vpp_stats_lookup(struct vpp_sdk_stats *st, const char *name, uint32_t *index)
{
	uint32_t h;
	int attempt;

	if (!st || !st->connected || !name || !index)
		return -ENODEV;

	h = vpp_stats_hash(name);

	/*
	 * P0-A：入口必须先校验 epoch。
	 *
	 * ACL 删除/重排后，目录条目索引会整体移动；缓存里的旧索引
	 * 可能仍在合法范围内，却指向另一个统计条目（"错位"）。
	 * 边界检查只防越界，防不住错位。而且 dump_entry_r 只比较
	 * sm->current_epoch，而它会被任意一次 ls 更新，因此错位可能
	 * 静默发生、不返回 NULL。
	 */
	for (attempt = 0; attempt < VPP_SDK_STATS_EPOCH_RETRY; attempt++) {
		uint64_t cur_epoch = st->sm->shared_header->epoch;

		if (st->cached_epoch != cur_epoch) {
			/* 目录已变：旧索引全部作废 */
			vpp_stats_dir_clear(st);
			st->ndir = 0;
		}

		/* 命中检查（精确字符串比较，P2-1 不拼正则） */
		for (uint32_t i = 0; i < st->ndir; i++) {
			if (st->dir[i].hash != h)
				continue;
			if (strcmp(st->dir[i].name, name) != 0)
				continue;
			if (!vpp_stats_index_valid(st, st->dir[i].index))
				break;
			*index = st->dir[i].index;
			return 0;
		}

		/*
		 * 未命中：重建目录缓存。
		 * 用 "^" 取全量目录后精确比较，避免用名字拼正则
		 * 导致的元字符误匹配（P2-1）。
		 */
		if (vpp_stats_dir_build(st, "^") != 0)
			return -EAGAIN;

		/* 重建后精确查找 */
		{
			int found = 0;

			for (uint32_t i = 0; i < st->ndir; i++) {
				if (st->dir[i].hash != h)
					continue;
				if (strcmp(st->dir[i].name, name) != 0)
					continue;
				if (!vpp_stats_index_valid(st, st->dir[i].index))
					continue;
				*index = st->dir[i].index;
				found = 1;
				break;
			}
			if (found)
				return 0;
		}

		/* 目录在重建期间又变了 → 重试 */
		if (st->cached_epoch != st->sm->shared_header->epoch)
			continue;
		/* P1-8：缓存被截断时，未命中不能断言"不存在" */
		if (st->dir_truncated)
			return -E2BIG;
		return -ENOENT;
	}
	return -EAGAIN;
}

/* ------------------------------------------------------------------ */
/* 生命周期                                                            */
/* ------------------------------------------------------------------ */

static struct vpp_sdk_stats g_stats;	/* 全局便捷实例 */
static bool g_stats_mutex_inited;	/* P1-6：mutex 只初始化一次 */

/* 内部访问器：供 stats 其他编译单元（acl/read）使用单例。 */
struct vpp_sdk_stats *
vpp_stats_global(void)
{
	return &g_stats;
}
/* P2-6：原子标志，避免 is_ready 与 fini 并发时的未定义行为 */
static _Atomic bool g_stats_inited;

/*
 * P1-1 / Q-1：按需初始化 vppinfra 堆。
 *
 * clib_mem_init() 不可重复调用：Debug 构建 ASSERT(main_heap == 0)
 * 会 abort；Release 构建虽不 abort，但会新建堆导致旧堆泄漏。
 */
static void
vpp_stats_ensure_heap(struct vpp_sdk_stats *st)
{
	if (!clib_mem_main.main_heap) {
		clib_mem_init(NULL, 64 << 20);
		st->own_clib_heap = true;
	}
}

/*
 * P1-1：连接并映射错误码。
 *
 * stat_segment_connect_r() 的返回值：
 *   -1 socket()   -2 connect()   -3 收 fd   -4 fstat()   -5 mmap()
 * 它不映射 errno，故本函数先预检，再按返回值细化。
 */
static int
vpp_stats_connect_map(const char *path, stat_client_main_t *sm)
{
	struct stat stbuf;
	int rv;

	/* 路径超长：UNIX_PATH_MAX=108（含 NUL），拒绝而非截断 */
	if (strlen(path) >= sizeof(((struct sockaddr_un *) 0)->sun_path))
		return -ENAMETOOLONG;

	if (stat(path, &stbuf) != 0)
		return (errno == ENOENT) ? -ENOENT : -EIO;
	if (!S_ISSOCK(stbuf.st_mode))
		return -ENOTSOCK;
	/*
	 * P2-3：Unix pathname socket 的连接授权只看【写权限】，
	 * 额外要求 R_OK 会误拒"可连接但不可读"的合法 socket。
	 * access() 用真实 UID 且有 TOCTOU，仅作快速失败提示；
	 * 最终以 connect() 的 errno 为准。
	 */
	if (access(path, W_OK) != 0)
		return (errno == EACCES) ? -EACCES : -EIO;

	errno = 0;
	rv = stat_segment_connect_r(path, sm);
	switch (rv) {
	case 0:
		return 0;
	case -1:		/* socket() 失败 */
		return (errno == EACCES) ? -EACCES : -EIO;
	case -2:		/* connect() 失败：以 connect 的真实 errno 为准 */
		if (errno == ECONNREFUSED)
			return -ECONNREFUSED;
		if (errno == ENOENT)
			return -ENOENT;
		/* P1-7：可读但不可写/无权限，connect() 报 EACCES */
		if (errno == EACCES || errno == EPERM)
			return -EACCES;
		return -EIO;
	case -3:		/* 收 fd */
	case -4:		/* fstat */
	case -5:		/* mmap */
	default:
		return -EIO;	/* 内部错误：不臆造 errno */
	}
}

/*
 * 内部初始化（P1-5：不对公共头暴露，故 static）。
 * 公共入口只有 vpp_sdk_stats_init()，模块为进程内单例。
 */
static int
stats_init_impl(const char *socket_path, struct vpp_sdk_stats *st)
{
	const char *path = socket_path;
	int rv;

	if (!st)
		return -EINVAL;

	if (!path)
		path = getenv("VPP_SDK_STATS_SOCKET");
	if (!path)
		path = "/run/vpp/stats.sock";

	if (st->connected)
		return 0;	/* 幂等 */

	vpp_stats_ensure_heap(st);

	/*
	 * P1-1：递归锁。
	 * vpp_stats_read_entry/read_vector 自身加锁，policer/walk 等
	 * 已持锁的调用方可重入，无需区分"已持锁 helper"。
	 *
	 * P1-6：mutex 只初始化一次（g_stats_mutex_inited）。连接失败
	 * 后重试不会对已初始化 mutex 再次 pthread_mutex_init。
	 */
	if (!g_stats_mutex_inited) {
		pthread_mutexattr_t attr;
		int mrv;

		if (pthread_mutexattr_init(&attr) != 0)
			return -EIO;
		if (pthread_mutexattr_settype(&attr,
					      PTHREAD_MUTEX_RECURSIVE) != 0) {
			pthread_mutexattr_destroy(&attr);
			return -EIO;
		}
		mrv = pthread_mutex_init(&st->lock, &attr);
		pthread_mutexattr_destroy(&attr);
		if (mrv != 0)
			return -EIO;
		g_stats_mutex_inited = true;
	}
	snprintf(st->socket, sizeof(st->socket), "%s", path);

	st->sm = stat_client_get();
	if (!st->sm)
		return -ENOMEM;

	/*
	 * P1-1：连接错误按设计 §3.2 映射，不能一律 -ENOENT。
	 * stat_segment_connect_r() 不透出 errno（返回 -1..-5），
	 * 因此先做文件级预检，再按库返回值 + errno 细化。
	 */
	rv = vpp_stats_connect_map(path, st->sm);
	if (rv) {
		stat_client_free(st->sm);
		st->sm = NULL;
		return rv;
	}

	/* N-3：校验段布局版本 */
	if (stat_segment_version_r(st->sm) != VPP_SDK_STATS_SEGMENT_VERSION) {
		stat_segment_disconnect_r(st->sm);
		stat_client_free(st->sm);
		st->sm = NULL;
		return -EPROTO;
	}

	st->connected = true;
	st->cached_epoch = 0;
	st->ndir = 0;

	/*
	 * P1-3：每次成功建立连接都视为新会话，清空 revision/白名单。
	 * 首次 init 与 VPP 重启后的 init 都覆盖；
	 * fini 后再 init 也覆盖（保守：让调用方重新 claim）。
	 */
	vpp_sdk_stats_reset_revisions();
	return 0;
}

int
vpp_sdk_stats_init(const char *socket_path)
{
	int rv;

	if (g_stats_inited)
		return 0;
	rv = stats_init_impl(socket_path, &g_stats);
	if (rv == 0)
		g_stats_inited = true;
	return rv;
}

void
vpp_sdk_stats_fini(void)
{
	if (!g_stats_inited)
		return;
	pthread_mutex_lock(&g_stats.lock);
	vpp_stats_dir_clear(&g_stats);
	if (g_stats.sm) {
		stat_segment_disconnect_r(g_stats.sm);
		stat_client_free(g_stats.sm);
		g_stats.sm = NULL;
	}
	g_stats.connected = false;
	pthread_mutex_unlock(&g_stats.lock);
	/*
	 * P1-6：不销毁 mutex。它是单例的生命周期资源，
	 * 销毁后再次 init 需要重新初始化，而失败路径可能未走到这里。
	 * 保留 mutex，仅复位连接状态。
	 */
	g_stats_inited = false;
}

bool
vpp_sdk_stats_is_ready(void)
{
	return g_stats_inited && g_stats.connected;
}

int
vpp_sdk_stats_refresh(void)
{
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;
	pthread_mutex_lock(&g_stats.lock);
	g_stats.cached_epoch = 0;	/* 强制下次重建 */
	pthread_mutex_unlock(&g_stats.lock);
	return 0;
}

/* ------------------------------------------------------------------ */
/* 对外读取                                                            */
/* ------------------------------------------------------------------ */

int
vpp_sdk_stats_get(const char *name, vpp_sdk_stat_value_t *out)
{
	uint32_t index;
	uint64_t pkts = 0, bytes = 0;
	uint32_t n_elem = 0, n_thr = 0;
	int type = 0, rv;

	if (!name || !out)
		return -EINVAL;
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	pthread_mutex_lock(&g_stats.lock);
	rv = vpp_stats_lookup(&g_stats, name, &index);
	if (rv == 0)
		rv = vpp_stats_read_entry(&g_stats, index, &pkts, &bytes,
					  &n_elem, &n_thr, &type);
	pthread_mutex_unlock(&g_stats.lock);
	if (rv)
		return rv;

	memset(out, 0, sizeof(*out));
	out->type = (vpp_sdk_stat_type_t) type;
	out->packets = pkts;
	out->bytes = bytes;
	out->n_threads = n_thr;
	out->n_elements = n_elem;
	return 0;
}

int
vpp_sdk_stats_get_index(const char *name, uint32_t index,
			vpp_sdk_stat_value_t *out)
{
	uint32_t dir_idx;
	uint64_t pkts = 0, bytes = 0;
	uint32_t n_elem = 0;
	int rv;

	if (!name || !out)
		return -EINVAL;
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	pthread_mutex_lock(&g_stats.lock);
	rv = vpp_stats_lookup(&g_stats, name, &dir_idx);
	if (rv) {
		pthread_mutex_unlock(&g_stats.lock);
		return rv;
	}
	/* -ERANGE：用户层索引越界（N-6） */
	{
		int type = 0;

		/* P1-2：外层已持锁，必须用 _locked 版本，避免重复 lock/unlock */
		rv = vpp_stats_read_elem_locked(&g_stats, dir_idx, index,
						&pkts, &bytes, &n_elem,
						&type);
		pthread_mutex_unlock(&g_stats.lock);
		if (rv)
			return rv;

		memset(out, 0, sizeof(*out));
		/* P2-2：回传真实类型；非 COMBINED 时 bytes 无意义 */
		out->type = (vpp_sdk_stat_type_t) type;
		out->packets = pkts;
		out->bytes = bytes;
		out->n_elements = n_elem;
		out->n_threads = 0;
	}
	return 0;
}

/* P2-5：补回返回类型（此前缺失，编译器按旧式隐式 int 处理） */
static int
walk_impl(const char *prefix, vpp_sdk_stats_cb cb, void *arg,
	  uint32_t *arg2)
{
	/*
	 * P1-6：先收集、后回调。
	 *
	 * 若在遍历中直接回调，而 epoch 在读完若干项后变化导致 dump 失败，
	 * 重试时已回调的项会被重复触发。因此先收集全部结果，
	 * 成功后统一回调；重试期间不触发任何回调。
	 */
	struct walk_item {
		char *name;
		vpp_sdk_stat_value_t v;
	} *items = NULL;
	uint32_t n_items = 0, cap = 0, *skipped = arg2;
	uint32_t round_skipped = 0;	/* P2-5：每轮独立计数，成功轮才提交 */
	uint8_t **pats = 0;
	uint32_t *ids = 0;
	int attempt;
	int rv = -EAGAIN;

	if (!prefix || !cb)
		return -EINVAL;
	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;
	if (skipped)
		*skipped = 0;

	rv = vpp_stats_validate_pattern(prefix);
	if (rv)
		return rv;

	pthread_mutex_lock(&g_stats.lock);

	for (attempt = 0; attempt < VPP_SDK_STATS_EPOCH_RETRY; attempt++) {
		/* 清空上一轮结果 */
		for (uint32_t i = 0; i < n_items; i++)
			free(items[i].name);
		n_items = 0;
		/* P2-5：重试轮不得继承上一轮的跳过数 */
		round_skipped = 0;

		pats = stat_segment_string_vector(0, prefix);
		ids = stat_segment_ls_r(pats, g_stats.sm);
		if (!ids) {
			stat_segment_vec_free(pats);
			rv = -EINVAL;
			break;
		}

		rv = 0;
		for (uint32_t i = 0; i < (uint32_t) vec_len(ids); i++) {
			uint64_t pkts = 0, bytes = 0;
			uint32_t n_elem = 0, n_thr = 0;
			int type = 0, pr;
			char *name;

			/*
			 * N-1 + P1-2：单项越界只跳过并计数，
			 * 不中断整次遍历（大前缀下任一瞬时失效不应导致整体失败）。
			 */
			if (!vpp_stats_index_valid(&g_stats, ids[i])) {
				round_skipped++;
				continue;
			}

			pr = vpp_stats_read_entry(&g_stats, ids[i], &pkts,
						  &bytes, &n_elem, &n_thr,
						  &type);
			if (pr == -EAGAIN) {
				/* epoch 变化：整轮重来 */
				rv = -EAGAIN;
				goto next_attempt;
			}
			if (pr)
				continue;

			name = stat_segment_index_to_name_r(ids[i], g_stats.sm);
			if (!name)
				continue;

			if (n_items == cap) {
				uint32_t ncap = cap ? cap * 2 : 64;
				struct walk_item *ni = realloc(
					items, ncap * sizeof(*items));

				if (!ni) {
					free(name);
					rv = -ENOMEM;
					goto next_attempt;
				}
				items = ni;
				cap = ncap;
			}
			items[n_items].name = name;	/* 接管所有权 */
			memset(&items[n_items].v, 0, sizeof(vpp_sdk_stat_value_t));
			items[n_items].v.type = (vpp_sdk_stat_type_t) type;
			items[n_items].v.packets = pkts;
			items[n_items].v.bytes = bytes;
			items[n_items].v.n_threads = n_thr;
			items[n_items].v.n_elements = n_elem;
			n_items++;
		}
next_attempt:
		stat_segment_vec_free(ids);
		stat_segment_vec_free(pats);
		ids = NULL;
		pats = NULL;
		if (rv != -EAGAIN)
			break;		/* 成功或确定性错误：不再重试 */
		/* epoch 变化：强制重建目录后重试 */
		g_stats.cached_epoch = 0;
	}

	if (rv == 0) {
		/* P2-5：只有最终成功轮次的跳过数才提交给调用方 */
		if (skipped)
			*skipped = round_skipped;

		/* 收集成功：一次性回调（不被重试打断） */
		for (uint32_t i = 0; i < n_items; i++)
			cb(items[i].name, 0, &items[i].v, arg);
	}

	for (uint32_t i = 0; i < n_items; i++)
		free(items[i].name);
	free(items);
	pthread_mutex_unlock(&g_stats.lock);
	return rv;
}

/*
 * 公开入口（P1-2）：
 *   vpp_sdk_stats_walk()    不关心跳过数
 *   vpp_sdk_stats_walk_ex() 返回被跳过的越界目录项数
 */
int
vpp_sdk_stats_walk(const char *prefix, vpp_sdk_stats_cb cb, void *arg)
{
	return walk_impl(prefix, cb, arg, NULL);
}

int
vpp_sdk_stats_walk_ex(const char *prefix, vpp_sdk_stats_cb cb, void *arg,
		      uint32_t *skipped)
{
	return walk_impl(prefix, cb, arg, skipped);
}


/* ------------------------------------------------------------------ */
/* ACL / policer 便捷封装                                              */
/* ------------------------------------------------------------------ */

int
vpp_sdk_stats_policer(uint32_t policer_idx, uint64_t conform[2],
		      uint64_t exceed[2], uint64_t violate[2])
{
	/*
	 * P0-2 修复：必须取【指定 policer_idx 的元素】，不能取向量总和。
	 *
	 * 每个 /net/policer/<color> 是 COMBINED 向量，元素 i 对应
	 * policer i，线程 t 的分量在 vec[t][i]。用 read_vector 一次
	 * dump 得到按元素汇总后的数组，再下标取 policer_idx。
	 *
	 * P2-3：三种颜色仍在同一把锁内连续读取（同一调用窗口）。
	 */
	static const char *const names[3] = {
		"/net/policer/conform",
		"/net/policer/exceed",
		"/net/policer/violate",
	};
	uint64_t *out[3] = { conform, exceed, violate };
	int rv = 0;

	if (!vpp_sdk_stats_is_ready())
		return -ENODEV;

	pthread_mutex_lock(&g_stats.lock);

	for (int k = 0; k < 3; k++) {
		vpp_sdk_counter_t *arr = NULL;
		uint32_t n = 0;

		rv = vpp_stats_read_vector(&g_stats, names[k], &arr, &n);
		if (rv) {
			free(arr);
			rv = (rv == -EAGAIN) ? -EAGAIN : rv;
			goto done;
		}
		if (policer_idx >= n) {
			free(arr);
			rv = -ERANGE;	/* 该 policer 不存在 */
			goto done;
		}
		if (out[k]) {
			out[k][0] = arr[policer_idx].packets;
			out[k][1] = arr[policer_idx].bytes;
		}
		free(arr);
	}

done:
	pthread_mutex_unlock(&g_stats.lock);
	return rv;
}


