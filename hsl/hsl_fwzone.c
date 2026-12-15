// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * hsl_fwzone.c - 防火墙 profile / zone 共享对象层实现。
 *
 * 设计要点：
 *   1. profile/zone 对象与接口归属保存在本模块，作为共享对象权威副本；
 *   2. 接口通过全局归属表保证“一个接口只属于一个 zone”；
 *   3. 所有会改变展开结果的写操作（zone add/del if、bind/unbind、delete）
 *      均在更新对象状态后调用已注册模块钩子；钩子返回错误时对象状态保留；
 *   4. 单个线程（zebra 主线程）访问，不加锁。
 */
#include "hsl/hsl_fwzone.h"

#include <string.h>

#define FW_MAX_MODULES 4

#define FW_LOG(fmt, ...) HSL_LOG(HSL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)
#define FW_ENTER(fmt, ...) HSL_ENTER(HSL_DBG_SCANGUARD, fmt, ##__VA_ARGS__)

struct fw_profile {
	bool used;
	char name[HSL_FWZONE_NAME_LEN];
	char desc[HSL_FWZONE_DESC_LEN];
	uint16_t refcount;
};

struct fw_zone {
	bool used;
	char name[HSL_FWZONE_NAME_LEN];
	uint16_t priority;
	char interfaces[HSL_FWZONE_MAX_ZONE_IFS][HSL_FWZONE_IFNAME_LEN];
	uint16_t if_count;
	int profile; /* profile 下标；-1 未绑定 */
};

/* 全局接口归属表：保证接口只属于一个 zone。 */
struct fw_if_owner {
	bool used;
	char ifname[HSL_FWZONE_IFNAME_LEN];
	int zone;
};

static struct {
	bool inited;
	struct fw_profile profiles[HSL_FWZONE_MAX_PROFILES];
	struct fw_zone zones[HSL_FWZONE_MAX_ZONES];
	struct fw_if_owner ifs[HSL_FWZONE_MAX_IFS];
	const struct hsl_fwzone_module_ops *modules[FW_MAX_MODULES];
} fw;

/* ---------------- 基础工具 ---------------- */

static bool fw_name_ok(const char *name)
{
	size_t len;

	if (!name)
		return false;
	len = strlen(name);
	return len >= 1 && len < HSL_FWZONE_NAME_LEN;
}

static bool fw_desc_ok(const char *desc)
{
	size_t len;

	if (!desc)
		return true;
	len = strlen(desc);
	return len < HSL_FWZONE_DESC_LEN;
}

static bool fw_ifname_ok(const char *ifname)
{
	size_t len;

	if (!ifname)
		return false;
	len = strlen(ifname);
	return len >= 1 && len < HSL_FWZONE_IFNAME_LEN;
}

static int fw_profile_idx(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < HSL_FWZONE_MAX_PROFILES; i++) {
		if (fw.profiles[i].used &&
		    strcmp(fw.profiles[i].name, name) == 0)
			return i;
	}
	return -1;
}

static int fw_zone_idx(const char *name)
{
	int i;

	if (!name)
		return -1;
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++) {
		if (fw.zones[i].used && strcmp(fw.zones[i].name, name) == 0)
			return i;
	}
	return -1;
}

static int fw_if_zone(const char *ifname)
{
	int i;

	for (i = 0; i < HSL_FWZONE_MAX_IFS; i++) {
		if (fw.ifs[i].used &&
		    strcmp(fw.ifs[i].ifname, ifname) == 0)
			return fw.ifs[i].zone;
	}
	return -1;
}

static bool fw_if_add(const char *ifname, int zone_idx)
{
	int i;

	for (i = 0; i < HSL_FWZONE_MAX_IFS; i++) {
		if (!fw.ifs[i].used) {
			fw.ifs[i].used = true;
			snprintf(fw.ifs[i].ifname, sizeof(fw.ifs[i].ifname),
				 "%s", ifname);
			fw.ifs[i].zone = zone_idx;
			return true;
		}
	}
	return false;
}

static void fw_if_del(const char *ifname)
{
	int i;

	for (i = 0; i < HSL_FWZONE_MAX_IFS; i++) {
		if (fw.ifs[i].used &&
		    strcmp(fw.ifs[i].ifname, ifname) == 0) {
			memset(&fw.ifs[i], 0, sizeof(fw.ifs[i]));
			return;
		}
	}
}

static int fw_zone_find_if(int zidx, const char *ifname)
{
	int i;
	struct fw_zone *z = &fw.zones[zidx];

	for (i = 0; i < z->if_count; i++) {
		if (strcmp(z->interfaces[i], ifname) == 0)
			return i;
	}
	return -1;
}

/* ---------------- 模块钩子调度 ---------------- */

static int fw_call_zone_apply(int zone_idx)
{
	int i, first = 0, fails = 0;

	for (i = 0; i < FW_MAX_MODULES; i++) {
		const struct hsl_fwzone_module_ops *ops = fw.modules[i];
		int rv;

		if (!ops || !ops->zone_apply)
			continue;
		rv = ops->zone_apply(zone_idx);
		if (rv) {
			if (!first)
				first = rv;
			fails++;
		}
	}
	if (!fails)
		return HSL_OK;
	return fails > 1 ? HSL_ERR_PARTIAL : first;
}

static int fw_call_zone_revoke(int zone_idx)
{
	int i, first = 0, fails = 0;

	for (i = 0; i < FW_MAX_MODULES; i++) {
		const struct hsl_fwzone_module_ops *ops = fw.modules[i];
		int rv;

		if (!ops || !ops->zone_revoke)
			continue;
		rv = ops->zone_revoke(zone_idx);
		if (rv) {
			if (!first)
				first = rv;
			fails++;
		}
	}
	if (!fails)
		return HSL_OK;
	return fails > 1 ? HSL_ERR_PARTIAL : first;
}

static int fw_call_profile_changed(int profile_idx)
{
	int i, first = 0, fails = 0;

	for (i = 0; i < FW_MAX_MODULES; i++) {
		const struct hsl_fwzone_module_ops *ops = fw.modules[i];
		int rv;

		if (!ops || !ops->profile_changed)
			continue;
		rv = ops->profile_changed(profile_idx);
		if (rv) {
			if (!first)
				first = rv;
			fails++;
		}
	}
	if (!fails)
		return HSL_OK;
	return fails > 1 ? HSL_ERR_PARTIAL : first;
}

static void fw_call_profile_deleted(int profile_idx)
{
	int i;

	for (i = 0; i < FW_MAX_MODULES; i++) {
		const struct hsl_fwzone_module_ops *ops = fw.modules[i];

		if (ops && ops->profile_deleted)
			ops->profile_deleted(profile_idx);
	}
}

static void fw_call_zone_deleted(int zone_idx)
{
	int i;

	for (i = 0; i < FW_MAX_MODULES; i++) {
		const struct hsl_fwzone_module_ops *ops = fw.modules[i];

		if (ops && ops->zone_deleted)
			ops->zone_deleted(zone_idx);
	}
}

/* ---------------- 生命周期 ---------------- */

void hsl_fwzone_init(void)
{
	int i;

	FW_ENTER("init");
	memset(&fw, 0, sizeof(fw));
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++)
		fw.zones[i].profile = -1;
	fw.inited = true;
}

void hsl_fwzone_fini(void)
{
	FW_ENTER("fini");
	memset(&fw, 0, sizeof(fw));
}

/* ---------------- 模块钩子注册 ---------------- */

int hsl_fwzone_module_register(const struct hsl_fwzone_module_ops *ops)
{
	int i, free_slot = -1;

	FW_ENTER("module_register name=%s", ops && ops->name ? ops->name : "(null)");
	if (!fw.inited)
		return HSL_ERR_INVAL;
	if (!ops || !ops->name || !ops->name[0])
		return HSL_ERR_INVAL;
	for (i = 0; i < FW_MAX_MODULES; i++) {
		if (fw.modules[i] && fw.modules[i]->name &&
		    strcmp(fw.modules[i]->name, ops->name) == 0)
			return HSL_ERR_EXIST;
		if (!fw.modules[i] && free_slot < 0)
			free_slot = i;
	}
	if (free_slot < 0)
		return HSL_ERR_NOSPC;
	fw.modules[free_slot] = ops;
	return HSL_OK;
}

int hsl_fwzone_module_unregister(const char *name)
{
	int i;

	FW_ENTER("module_unregister name=%s", name ? name : "(null)");
	if (!fw.inited || !name)
		return HSL_ERR_INVAL;
	for (i = 0; i < FW_MAX_MODULES; i++) {
		if (fw.modules[i] && fw.modules[i]->name &&
		    strcmp(fw.modules[i]->name, name) == 0) {
			fw.modules[i] = NULL;
			return HSL_OK;
		}
	}
	return HSL_ERR_NOENT;
}

/* ---------------- profile ---------------- */

int hsl_fwzone_profile_create(const char *name)
{
	int i, idx;

	FW_ENTER("profile_create name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name))
		return HSL_ERR_INVAL;
	idx = fw_profile_idx(name);
	if (idx >= 0)
		return HSL_OK;
	for (i = 0; i < HSL_FWZONE_MAX_PROFILES; i++) {
		if (!fw.profiles[i].used) {
			memset(&fw.profiles[i], 0, sizeof(fw.profiles[i]));
			fw.profiles[i].used = true;
			snprintf(fw.profiles[i].name,
				 sizeof(fw.profiles[i].name), "%s", name);
			return HSL_OK;
		}
	}
	return HSL_ERR_NOSPC;
}

int hsl_fwzone_profile_delete(const char *name)
{
	int idx;

	FW_ENTER("profile_delete name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name))
		return HSL_ERR_INVAL;
	idx = fw_profile_idx(name);
	if (idx < 0)
		return HSL_ERR_NOENT;
	if (fw.profiles[idx].refcount > 0)
		return HSL_ERR_BUSY;
	memset(&fw.profiles[idx], 0, sizeof(fw.profiles[idx]));
	fw_call_profile_deleted(idx);
	return HSL_OK;
}

int hsl_fwzone_profile_set_desc(const char *name, const char *desc)
{
	int idx;

	FW_ENTER("profile_set_desc name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name) || !fw_desc_ok(desc))
		return HSL_ERR_INVAL;
	idx = fw_profile_idx(name);
	if (idx < 0)
		return HSL_ERR_NOENT;
	if (desc)
		snprintf(fw.profiles[idx].desc,
			 sizeof(fw.profiles[idx].desc), "%s", desc);
	else
		fw.profiles[idx].desc[0] = '\0';
	return HSL_OK;
}

int hsl_fwzone_profile_find(const char *name)
{
	if (!fw.inited)
		return -1;
	return fw_profile_idx(name);
}

int hsl_fwzone_profile_dump(hsl_fwzone_profile_cb cb, void *arg)
{
	int i;

	FW_ENTER("profile_dump");
	if (!fw.inited || !cb)
		return HSL_ERR_INVAL;
	for (i = 0; i < HSL_FWZONE_MAX_PROFILES; i++) {
		struct hsl_fwzone_profile_row row;

		if (!fw.profiles[i].used)
			continue;
		memset(&row, 0, sizeof(row));
		snprintf(row.name, sizeof(row.name), "%s",
			 fw.profiles[i].name);
		snprintf(row.desc, sizeof(row.desc), "%s",
			 fw.profiles[i].desc);
		row.refcount = fw.profiles[i].refcount;
		cb(&row, arg);
	}
	return HSL_OK;
}

/* ---------------- zone ---------------- */

int hsl_fwzone_zone_create(const char *name)
{
	int i, idx;

	FW_ENTER("zone_create name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name))
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(name);
	if (idx >= 0)
		return HSL_OK;
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++) {
		if (!fw.zones[i].used) {
			memset(&fw.zones[i], 0, sizeof(fw.zones[i]));
			fw.zones[i].used = true;
			snprintf(fw.zones[i].name, sizeof(fw.zones[i].name),
				 "%s", name);
			fw.zones[i].priority = HSL_FWZONE_PRIO_DEFAULT;
			fw.zones[i].profile = -1;
			return HSL_OK;
		}
	}
	return HSL_ERR_NOSPC;
}

int hsl_fwzone_zone_delete(const char *name)
{
	int idx, i;
	struct fw_zone *z;
	int rv;

	FW_ENTER("zone_delete name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name))
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(name);
	if (idx < 0)
		return HSL_ERR_NOENT;
	z = &fw.zones[idx];

	/* 先记录/解除接口归属与 profile 引用，再通知模块撤销。 */
	for (i = 0; i < z->if_count; i++)
		fw_if_del(z->interfaces[i]);
	if (z->profile >= 0 && z->profile < HSL_FWZONE_MAX_PROFILES &&
	    fw.profiles[z->profile].used &&
	    fw.profiles[z->profile].refcount > 0)
		fw.profiles[z->profile].refcount--;
	memset(z, 0, sizeof(*z));
	z->profile = -1;

	rv = fw_call_zone_revoke(idx);
	fw_call_zone_deleted(idx);
	return rv;
}

int hsl_fwzone_zone_set_priority(const char *name, uint16_t prio)
{
	int idx;

	FW_ENTER("zone_set_priority name=%s prio=%u", name ? name : "(null)",
		 prio);
	if (!fw.inited || !fw_name_ok(name))
		return HSL_ERR_INVAL;
	if (prio < HSL_FWZONE_PRIO_MIN || prio > HSL_FWZONE_PRIO_MAX)
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(name);
	if (idx < 0)
		return HSL_ERR_NOENT;
	fw.zones[idx].priority = prio;
	return HSL_OK;
}

int hsl_fwzone_zone_add_if(const char *zone, const char *ifname)
{
	int idx, existing, pos;
	struct fw_zone *z;

	FW_ENTER("zone_add_if zone=%s if=%s",
		 zone ? zone : "(null)", ifname ? ifname : "(null)");
	if (!fw.inited || !fw_name_ok(zone) || !fw_ifname_ok(ifname))
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(zone);
	if (idx < 0)
		return HSL_ERR_NOENT;
	existing = fw_if_zone(ifname);
	if (existing >= 0) {
		if (existing == idx)
			return HSL_OK; /* 幂等 */
		return HSL_ERR_EXIST;
	}
	z = &fw.zones[idx];
	if (z->if_count >= HSL_FWZONE_MAX_ZONE_IFS)
		return HSL_ERR_NOSPC;
	if (!fw_if_add(ifname, idx))
		return HSL_ERR_NOSPC;
	pos = z->if_count++;
	snprintf(z->interfaces[pos], sizeof(z->interfaces[pos]), "%s",
		 ifname);
	return fw_call_zone_apply(idx);
}

int hsl_fwzone_zone_del_if(const char *zone, const char *ifname)
{
	int idx, i, pos;
	struct fw_zone *z;

	FW_ENTER("zone_del_if zone=%s if=%s",
		 zone ? zone : "(null)", ifname ? ifname : "(null)");
	if (!fw.inited || !fw_name_ok(zone) || !fw_ifname_ok(ifname))
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(zone);
	if (idx < 0)
		return HSL_ERR_NOENT;
	z = &fw.zones[idx];
	pos = fw_zone_find_if(idx, ifname);
	if (pos < 0)
		return HSL_ERR_NOENT;

	for (i = pos; i + 1 < z->if_count; i++)
		memcpy(z->interfaces[i], z->interfaces[i + 1],
		       sizeof(z->interfaces[i]));
	if (z->if_count > 0) {
		z->if_count--;
		z->interfaces[z->if_count][0] = '\0';
	}
	fw_if_del(ifname);
	return fw_call_zone_apply(idx);
}

int hsl_fwzone_zone_bind_profile(const char *zone, const char *profile)
{
	int zidx, pidx;
	struct fw_zone *z;

	FW_ENTER("zone_bind_profile zone=%s profile=%s",
		 zone ? zone : "(null)", profile ? profile : "(null)");
	if (!fw.inited || !fw_name_ok(zone) || !fw_name_ok(profile))
		return HSL_ERR_INVAL;
	zidx = fw_zone_idx(zone);
	if (zidx < 0)
		return HSL_ERR_NOENT;
	pidx = fw_profile_idx(profile);
	if (pidx < 0)
		return HSL_ERR_NOENT;
	z = &fw.zones[zidx];
	if (z->profile == pidx)
		return HSL_OK;
	if (z->profile >= 0 && z->profile < HSL_FWZONE_MAX_PROFILES &&
	    fw.profiles[z->profile].refcount > 0)
		fw.profiles[z->profile].refcount--;
	z->profile = pidx;
	fw.profiles[pidx].refcount++;
	return fw_call_zone_apply(zidx);
}

int hsl_fwzone_zone_unbind_profile(const char *zone)
{
	int zidx;
	struct fw_zone *z;

	FW_ENTER("zone_unbind_profile zone=%s", zone ? zone : "(null)");
	if (!fw.inited || !fw_name_ok(zone))
		return HSL_ERR_INVAL;
	zidx = fw_zone_idx(zone);
	if (zidx < 0)
		return HSL_ERR_NOENT;
	z = &fw.zones[zidx];
	if (z->profile >= 0 && z->profile < HSL_FWZONE_MAX_PROFILES &&
	    fw.profiles[z->profile].refcount > 0)
		fw.profiles[z->profile].refcount--;
	z->profile = -1;
	return fw_call_zone_apply(zidx);
}

int hsl_fwzone_zone_find(const char *name)
{
	if (!fw.inited)
		return -1;
	return fw_zone_idx(name);
}

static void fw_fill_zone_row(int idx, struct hsl_fwzone_zone_row *row)
{
	struct fw_zone *z = &fw.zones[idx];
	int i;

	memset(row, 0, sizeof(*row));
	snprintf(row->name, sizeof(row->name), "%s", z->name);
	row->priority = z->priority;
	if (z->profile >= 0 && z->profile < HSL_FWZONE_MAX_PROFILES &&
	    fw.profiles[z->profile].used)
		snprintf(row->profile, sizeof(row->profile), "%s",
			 fw.profiles[z->profile].name);
	row->if_count = z->if_count;
	for (i = 0; i < z->if_count && i < HSL_FWZONE_MAX_ZONE_IFS; i++)
		snprintf(row->interfaces[i], sizeof(row->interfaces[i]),
			 "%s", z->interfaces[i]);
}

int hsl_fwzone_zone_dump(hsl_fwzone_zone_cb cb, void *arg)
{
	int i;

	FW_ENTER("zone_dump");
	if (!fw.inited || !cb)
		return HSL_ERR_INVAL;
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++) {
		struct hsl_fwzone_zone_row row;

		if (!fw.zones[i].used)
			continue;
		fw_fill_zone_row(i, &row);
		cb(&row, arg);
	}
	return HSL_OK;
}

int hsl_fwzone_zone_get(const char *name, struct hsl_fwzone_zone_row *out)
{
	int idx;

	FW_ENTER("zone_get name=%s", name ? name : "(null)");
	if (!fw.inited || !fw_name_ok(name) || !out)
		return HSL_ERR_INVAL;
	idx = fw_zone_idx(name);
	if (idx < 0)
		return HSL_ERR_NOENT;
	fw_fill_zone_row(idx, out);
	return HSL_OK;
}

/* ---------------- HSL 内部辅助 ---------------- */

int hsl_fwzone_profile_changed(int profile_idx)
{
	FW_ENTER("profile_changed profile_idx=%d", profile_idx);
	if (!fw.inited)
		return HSL_ERR_INVAL;
	if (profile_idx < 0 || profile_idx >= HSL_FWZONE_MAX_PROFILES ||
	    !fw.profiles[profile_idx].used)
		return HSL_ERR_NOENT;
	return fw_call_profile_changed(profile_idx);
}

int hsl_fwzone_apply_all(void)
{
	int i, total = 0, fails = 0, first = 0;

	FW_ENTER("apply_all");
	if (!fw.inited)
		return HSL_ERR_INVAL;
	for (i = 0; i < HSL_FWZONE_MAX_ZONES; i++) {
		int rv;

		if (!fw.zones[i].used || fw.zones[i].profile < 0)
			continue;
		total++;
		rv = fw_call_zone_apply(i);
		if (rv) {
			if (!first)
				first = rv;
			fails++;
		}
	}
	if (!fails)
		return HSL_OK;
	return (fails < total) ? HSL_ERR_PARTIAL : first;
}

int hsl_fwzone_zone_if_foreach(int zone_idx,
			       void (*fn)(const char *, void *), void *arg)
{
	struct fw_zone *z;
	int i;

	if (!fw.inited || !fn)
		return HSL_ERR_INVAL;
	if (zone_idx < 0 || zone_idx >= HSL_FWZONE_MAX_ZONES ||
	    !fw.zones[zone_idx].used)
		return HSL_ERR_NOENT;
	z = &fw.zones[zone_idx];
	/* 先拷贝一份接口名，避免回调期间外部变更导致迭代失效。 */
	for (i = 0; i < z->if_count; i++) {
		char ifname[HSL_FWZONE_IFNAME_LEN];

		snprintf(ifname, sizeof(ifname), "%s", z->interfaces[i]);
		fn(ifname, arg);
	}
	return HSL_OK;
}

int hsl_fwzone_zone_profile_idx(int zone_idx)
{
	if (!fw.inited || zone_idx < 0 || zone_idx >= HSL_FWZONE_MAX_ZONES ||
	    !fw.zones[zone_idx].used)
		return -1;
	return fw.zones[zone_idx].profile;
}
