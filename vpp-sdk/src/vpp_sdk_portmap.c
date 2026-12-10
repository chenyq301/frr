// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vpp_sdk_portmap.c - 端口映射：port-mapping.json + vpp-port-map.json +
 *                     sw_interface_dump 三方配对。
 *
 * 背景（本次问题的根因）：
 *   旧实现只信任 /etc/frr/vpp-port-map.json 中手工写的 vpp_name，
 *   文件不存在时退化为 "host-<linux>" 前缀规则；端口清单完全来自
 *   sw_interface_dump。后果：
 *     1) 静态端口集合（port-mapping.json）从未被 SDK 读取；
 *     2) HSL 用 ifindex -> logic_port 建表，而 SDK 用 ifname 查表，
 *        两套映射互不知情，名字不同（p1 vs host-p1）就查不到；
 *     3) VPP 重启后 af_packet 接口消失，dump 结果为空，
 *        所有 port_apply 返回 -ENODEV；
 *     4) 物理口/DPDK 口的 VPP 名与 Linux 名不一致时无映射手段。
 *
 * 本文件提供三层映射：
 *   第 1 层 静态端口清单：/etc/frr/port-mapping.json（与 HSL 共用）
 *            { "ports":[ {"logic_port":"0x0001","ifindex":1,"name":"p1"} ] }
 *            → linux_name / linux_ifindex / logic_port
 *   第 2 层 显式 VPP 名（可选）：/etc/frr/vpp-port-map.json
 *            { "ports":[ {"ifname":"p1","vpp_name":"GigabitEthernet0/8/0"} ] }
 *            → 指定该 Linux 口在 VPP 里叫什么
 *   第 3 层 运行时绑定：sw_interface_dump 返回的顶层接口
 *            → 按 显式名 > host-<linux> > 名字去 host- 前缀 > ifindex
 *              优先级配对，写入 sw_if_index
 *
 * 生命周期：
 *   vpp_sdk_port_map_load()  读文件（幂等，只读一次）；
 *   vpp_sdk_port_map_bind()  每次 dump 后调用，刷新 sw_if_index；
 *   vpp_sdk_port_map_reset() 断开连接/进程退出时清空。
 *
 * 注意：本文件不发送任何 VPP binary API，只做命名与索引映射。
 */

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/*
 * 单元测试模式：不包含 vapi/vlib 头文件（本文件不发 binary API），
 * 改用 tests/vpp_sdk_portmap_testcfg.h 中的同构结构体定义。
 * 正常运行走上面的 vpp_sdk_internal.h。
 */
#ifdef VPP_SDK_PORTMAP_UNIT_TEST
#include "../tests/vpp_sdk_portmap_testcfg.h"
#else
#include "vpp_sdk_internal.h"
#endif

/* HSL 侧同时使用的静态映射文件（候选项，按顺序探测）。 */
static const char *const portmap_json_paths[] = {
	"/etc/frr/port-mapping.json",
	"/etc/port-mapping.json",
	/* VPP 版型模板（hardware_model=docker-vpp），优先于 vendor 模板。 */
	"/usr/share/frr/hsai/port-mapping.json",
	"/fw/usr/share/frr/hsai/port-mapping.json",
	"hsai/port-mapping.json",
	/* 非 VPP 版型（vendor）模板。 */
	"/usr/share/frr/xnt_app/hsai/port-mapping.json",
	"xnt_app/hsai/port-mapping.json",
};

/* 显式 VPP 名映射文件（可选）。 */
static const char *const explicit_map_paths[] = {
	"/etc/frr/vpp-port-map.json",
	"/etc/frr/vpp-port-map.conf",
};

static struct vpp_sdk_portmap map;
static bool map_loaded;
static char map_source[128];

/* 测试可见的映射条目数（单元测试读取，避免依赖函数返回值）。 */
int vpp_sdk_portmap_selftest_count;

/* ---------------------------------------------------------------- */
/* 基础工具                                                          */
/* ---------------------------------------------------------------- */

/* 释放映射项上动态分配的 VPP 名。 */
static void portmap_entry_free(struct vpp_sdk_portmap_entry *e)
{
	free(e->vpp_name);
	e->vpp_name = NULL;
}

void vpp_sdk_port_map_reset(void)
{
	for (int i = 0; i < map.count; i++)
		portmap_entry_free(&map.entries[i]);
	memset(&map, 0, sizeof(map));
	map_loaded = false;
	map_source[0] = '\0';
}

/*
 * 追加映射项。
 *
 * 返回：
 *   >0 新增成功；0 同名条目已存在（去重）；<0 失败。
 * 注意：已存在时直接复用原条目，保留其显式 vpp_name。
 */
static struct vpp_sdk_portmap_entry *portmap_upsert(const char *linux_name,
						    uint32_t ifindex,
						    uint32_t logic_port,
						    int *created)
{
	struct vpp_sdk_portmap_entry *e;

	*created = 0;
	if (!linux_name || !linux_name[0])
		return NULL;
	for (int i = 0; i < map.count; i++)
		if (!strcmp(map.entries[i].linux_name, linux_name))
			return &map.entries[i];
	if (map.count >= VPP_SDK_MAX_PORTS) {
		vpp_sdk_warn("port-mapping: too many entries (>%d)",
			     VPP_SDK_MAX_PORTS);
		return NULL;
	}

	e = &map.entries[map.count++];
	memset(e, 0, sizeof(*e));
	snprintf(e->linux_name, sizeof(e->linux_name), "%s", linux_name);
	e->linux_ifindex = ifindex;
	e->logic_port = logic_port;
	*created = 1;
	return e;
}

/* 兼容旧调用点：只关心是否新增。 */
static struct vpp_sdk_portmap_entry *portmap_add(const char *linux_name,
						 uint32_t ifindex,
						 uint32_t logic_port)
{
	int created;

	return portmap_upsert(linux_name, ifindex, logic_port, &created);
}

/* 读整个文件到内存；超过 1MB 或读失败返回 NULL。 */
static char *portmap_read_file(const char *path)
{
	FILE *fp;
	long size;
	char *buf;
	size_t n;

	fp = fopen(path, "r");
	if (!fp)
		return NULL;
	if (fseek(fp, 0, SEEK_END) != 0 || (size = ftell(fp)) <= 0 ||
	    size > (1024 * 1024)) {
		fclose(fp);
		return NULL;
	}
	if (fseek(fp, 0, SEEK_SET) != 0) {
		fclose(fp);
		return NULL;
	}
	buf = malloc((size_t)size + 1);
	if (!buf) {
		fclose(fp);
		return NULL;
	}
	n = fread(buf, 1, (size_t)size, fp);
	fclose(fp);
	buf[n] = '\0';
	return buf;
}

/*
 * 从 JSON 对象中读取字符串键值。
 *
 * 只实现本项目固定 schema，不引入 JSON 库（zebra 不应多一个依赖）。
 * 返回 1 找到，0 未找到，-1 括号/引号不配对。
 */
static int portmap_json_str(const char *obj, const char *end, const char *key,
			    char *out, size_t outlen)
{
	char pattern[48];
	size_t keylen;
	const char *p;

	out[0] = '\0';
	snprintf(pattern, sizeof(pattern), "\"%s\"", key);
	keylen = strlen(pattern);

	for (p = obj; p + keylen <= end; p++) {
		const char *v;

		if (memcmp(p, pattern, keylen) != 0)
			continue;
		/*
		 * 精确键匹配：pattern 已经带首尾引号，但 "ifname" 里的
		 * "name" 子串也会命中 pattern "\"name\"" 的后半段，
		 * 因此要求 p 之前不能是标识符字符。
		 */
		if (p > obj && (isalnum((unsigned char)p[-1]) || p[-1] == '_'))
			continue;
		v = p + keylen;
		while (v < end && (*v == ' ' || *v == '\t' || *v == '\n'))
			v++;
		if (v >= end || *v != ':')
			return 0;
		v++;
		while (v < end && (*v == ' ' || *v == '\t' || *v == '\n'))
			v++;
		if (v >= end || *v != '"')
			return 0;
		v++;
		p = v;
		while (v < end && *v != '"') {
			if ((size_t)(v - p) + 1 >= outlen)
				return -1;
			out[v - p] = *v;
			v++;
		}
		if (v >= end)
			return -1;
		out[v - p] = '\0';
		return 1;
	}
	return 0;
}

/*
 * 从 JSON 对象中读取 u32（支持 12 或 "0x0c" 两种写法）。
 * 返回 1 找到，0 未找到，-1 数字过长。
 */
static int portmap_json_u32(const char *obj, const char *end, const char *key,
			    uint32_t *out)
{
	char pattern[48];
	size_t keylen;
	const char *p;

	snprintf(pattern, sizeof(pattern), "\"%s\"", key);
	keylen = strlen(pattern);

	for (p = obj; p + keylen <= end; p++) {
		const char *v;
		char tmp[32];
		size_t n = 0;

		if (memcmp(p, pattern, keylen) != 0)
			continue;
		v = p + keylen;
		while (v < end && (*v == ' ' || *v == '\t' || *v == '\n'))
			v++;
		if (v >= end || *v != ':')
			return 0;
		v++;
		while (v < end && (*v == ' ' || *v == '\t' || *v == '\n'))
			v++;
		if (v >= end)
			return 0;
		if (*v == '"') {
			v++;
			while (v < end && *v != '"') {
				if (n + 1 >= sizeof(tmp))
					return -1;
				tmp[n++] = *v++;
			}
		} else {
			while (v < end && *v != ',' && *v != '}' &&
			       *v != '\n' && *v != '\r') {
				if (n + 1 >= sizeof(tmp))
					return -1;
				tmp[n++] = *v++;
			}
		}
		tmp[n] = '\0';
		*out = (uint32_t)strtoul(tmp, NULL, 0);
		return 1;
	}
	return 0;
}

/* ---------------------------------------------------------------- */
/* 第 1 层：port-mapping.json                                        */
/* ---------------------------------------------------------------- */

/*
 * 解析 port-mapping.json 的 "ports" 数组。
 *
 * 字段：
 *   logic_port : 转发面 gport（HSAI 侧使用，SDK 只记录）；
 *   ifindex    : Linux ifindex（容器/netns 重建后会变，因此 name 优先）；
 *   name       : Linux 接口名，本文件的主要键；
 *   type       : PHY / AGG 等，仅日志用。
 *
 * 与 hsl_port_map.c 保持一致：
 *   - name 存在且 if_nametoindex(name) 成功，用解析结果覆盖 ifindex；
 *   - logic_port 为 0 时按 ifindex 兜底。
 * 这样 HSL 的 gport 与 SDK 的端口映射指向同一个 Linux 接口。
 */
/*
 * 取 JSON 对象中某个对象数组的第 index 个元素（如 "ports": [ {...} ]）。
 *
 * 返回 1 找到（obj_out/obj_end_out 为对象区间），0 没有更多元素，
 * -1 格式错误。
 *
 * 为什么单独实现：port-mapping.json（name/logic_port）与
 * vpp-port-map.json（ifname/vpp_name）schema 不同，不能共用
 * vpp_sdk_port_map_parse_json() 的键。
 */
static int portmap_json_object(const char *json, const char *array_key,
			       int index, const char **obj_out,
			       const char **obj_end_out)
{
	char pattern[48];
	const char *end = json + strlen(json);
	const char *p;
	int idx = 0;

	snprintf(pattern, sizeof(pattern), "\"%s\"", array_key);
	p = strstr(json, pattern);
	if (!p)
		return 0;
	p = strchr(p, '[');
	if (!p)
		return -1;
	p++;

	for (;;) {
		int depth = 0;
		bool in_string = false, escape = false;
		const char *obj;

		while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' ||
				   *p == '\r' || *p == ','))
			p++;
		if (p >= end)
			return -1;
		if (*p == ']')
			return 0;
		if (*p != '{')
			return -1;
		obj = p;
		for (; p < end; p++) {
			char c = *p;

			if (in_string) {
				if (escape)
					escape = false;
				else if (c == '\\')
					escape = true;
				else if (c == '"')
					in_string = false;
				continue;
			}
			if (c == '"')
				in_string = true;
			else if (c == '{')
				depth++;
			else if (c == '}') {
				depth--;
				if (depth == 0) {
					p++;
					break;
				}
			}
		}
		if (depth != 0)
			return -1;
		if (idx == index) {
			*obj_out = obj;
			*obj_end_out = p;
			return 1;
		}
		idx++;
	}
}


/*
 * 轻量端口映射解析：{"ports":[{"ifname":"to-h1","vpp_name":"host-to-h1"}]}
 *
 * 为什么需要：
 *   - 实验室/容器环境常用这种紧凑 schema，而标准 port-mapping.json
 *   使用 {logic_port, ifindex, name}；
 *   - 两种 schema 可能同时存在于部署中（/etc/frr/port-mapping.json
 *   被现场替换过），标准解析得到 0 条时回退到这里。
 *
 * 语义：
 *   - ifname 是 Linux 接口名，必须能在本机解析成 ifindex；
 *   - vpp_name 作为显式绑定提示，填入 entry->vpp_name，后续 bind 优先使用。
 */
static int portmap_load_light(const char *buf, const char *path)
{
	const char *end = buf + strlen(buf);
	const char *p = buf;
	int parsed = 0;

	while ((p = strstr(p, "\"ifname\"")) != NULL && p < end) {
		const char *obj = p;
		const char *obj_end;
		int depth = 0;
		bool in_string = false, escape = false;
		char linux_name[IFNAMSIZ] = "";
		char vpp[64] = "";
		uint32_t idx;

		/* 回到对象起始的 '{'。 */
		while (obj > buf && *obj != '{')
			obj--;

		/* 配对到对象结束的 '}'。 */
		for (obj_end = obj; obj_end < end; obj_end++) {
			char c = *obj_end;

			if (in_string) {
				if (escape)
					escape = false;
				else if (c == '\\')
					escape = true;
				else if (c == '"')
					in_string = false;
				continue;
			}
			if (c == '"')
				in_string = true;
			else if (c == '{')
				depth++;
			else if (c == '}') {
				depth--;
				if (depth == 0) {
					obj_end++;
					break;
				}
			}
		}
		if (depth != 0)
			break;

		(void)portmap_json_str(obj, obj_end, "ifname", linux_name,
				       sizeof(linux_name));
		(void)portmap_json_str(obj, obj_end, "vpp_name", vpp,
				       sizeof(vpp));
		p = obj_end;

		if (!linux_name[0])
			continue;
		idx = if_nametoindex(linux_name);
		if (!idx) {
			vpp_sdk_dbg("port-mapping(light): skip %s (no ifindex)",
				    linux_name);
			continue;
		}

		{
			struct vpp_sdk_portmap_entry *e;
			int created = 0;

			e = portmap_upsert(linux_name, idx, idx, &created);
			if (!e)
				continue;
			if (vpp[0]) {
				free(e->vpp_name);
				e->vpp_name = strdup(vpp);
			}
			parsed += created;
		}
	}

	if (!parsed)
		return 0;

	vpp_sdk_log("port-mapping(light) %s: %d port(s)", path, parsed);
	return parsed;
}

static int portmap_load_json(const char *buf, const char *path)
{
	const char *obj, *obj_end;
	int parsed = 0;

	for (int i = 0;; i++) {
		int rc = portmap_json_object(buf, "ports", i, &obj, &obj_end);
		uint32_t ifindex = 0, logic_port = 0, named;
		char name[IFNAMSIZ] = "";
		char type[16] = "PHY";
		int created = 0;

		if (rc == 0)
			break;
		if (rc < 0) {
			vpp_sdk_warn("port-mapping %s: invalid JSON", path);
			return -EINVAL;
		}

		(void)portmap_json_u32(obj, obj_end, "ifindex", &ifindex);
		(void)portmap_json_u32(obj, obj_end, "logic_port",
				       &logic_port);
		(void)portmap_json_str(obj, obj_end, "name", name, sizeof(name));
		(void)portmap_json_str(obj, obj_end, "type", type, sizeof(type));

		/*
		 * 端口有效性判定：
		 *   1) name 能解析成 ifindex：以 name 为准（netns 重建后
		 *      ifindex 会变，文件里的 name 才是稳定键）；
		 *   2) name 解析失败但 ifindex 有效且能反查出名字：按
		 *      ifindex 反查结果收录（硬件口名可能改成 ens* 等）；
		 *   3) 两者都不成立：跳过（接口当前不在本机）。
		 */
		named = name[0] ? if_nametoindex(name) : 0;
		if (named) {
			ifindex = named;
		} else if (ifindex && if_indextoname(ifindex, name)) {
			/* 使用反查到的真实名字 */
		} else {
			continue;
		}

		if (logic_port == 0)
			logic_port = ifindex;
		/* 只统计新增条目；重复条目静默去重。 */
		(void)portmap_upsert(name, ifindex, logic_port, &created);
		parsed += created;
	}
	return parsed;
}

/* ---------------------------------------------------------------- */
/* 第 2 层：显式 VPP 名                                              */
/* ---------------------------------------------------------------- */

/*
 * 读取 /etc/frr/vpp-port-map.json（或文本格式）。
 *
 * 作用：在 port-mapping.json 给出的 Linux 名之上，指定 VPP 侧名字。
 * 典型场景：DPDK 口在 VPP 里叫 GigabitEthernet0/8/0，而 Linux 侧叫 p1。
 *
 * 支持：
 *   {"ports":[{"ifname":"p1","vpp_name":"GigabitEthernet0/8/0"}]}
 *   p1 GigabitEthernet0/8/0     （一行一对，支持 # 注释）
 */
static void portmap_load_explicit(const char *path)
{
	struct {
		char linux_name[IFNAMSIZ];
		char vpp_name[64];
	} ent[VPP_SDK_MAX_PORTS];
	int n = 0;
	char *buf = portmap_read_file(path);

	if (!buf)
		return;

	const char *p = buf;

	while (*p == ' ' || *p == '\t' || *p == '\n')
		p++;

	if (*p == '{' || *p == '[') {
		for (int i = 0;; i++) {
			char linux_name[IFNAMSIZ] = "";
			char vpp_name[64] = "";
			int rc = vpp_sdk_port_map_parse_json(
				buf, i, linux_name, sizeof(linux_name),
				vpp_name, sizeof(vpp_name));

			if (rc == 0)
				break;
			if (rc < 0) {
				vpp_sdk_warn("vpp-port-map %s: invalid entry",
					     path);
				break;
			}
			if (n >= VPP_SDK_MAX_PORTS)
				break;
			snprintf(ent[n].linux_name, sizeof(ent[n].linux_name),
				 "%s", linux_name);
			snprintf(ent[n].vpp_name, sizeof(ent[n].vpp_name), "%s",
				 vpp_name);
			n++;
		}
	} else {
		char *save = NULL, *line;

		for (line = strtok_r(buf, "\n", &save); line;
		     line = strtok_r(NULL, "\n", &save)) {
			char linux_name[IFNAMSIZ] = "";
			char vpp_name[64] = "";
			int rc = vpp_sdk_port_map_parse(
				line, linux_name, sizeof(linux_name), vpp_name,
				sizeof(vpp_name));

			if (rc <= 0 || n >= VPP_SDK_MAX_PORTS)
				continue;
			snprintf(ent[n].linux_name, sizeof(ent[n].linux_name),
				 "%s", linux_name);
			snprintf(ent[n].vpp_name, sizeof(ent[n].vpp_name), "%s",
				 vpp_name);
			n++;
		}
	}
	free(buf);

	/*
	 * 显式名既可能落在 port-mapping.json 已有的条目上（覆盖），
	 * 也可能补充一个 Linux 名（例如只有 vpp-port-map.json 的环境）。
	 */
	for (int i = 0; i < n; i++) {
		struct vpp_sdk_portmap_entry *e;
		uint32_t ifindex = if_nametoindex(ent[i].linux_name);

		e = portmap_add(ent[i].linux_name, ifindex,
				ifindex ? ifindex : 0);
		if (!e)
			continue;
		free(e->vpp_name);
		e->vpp_name = strdup(ent[i].vpp_name);
	}
	vpp_sdk_log("vpp-port-map %s: %d explicit name(s)", path, n);
}

/* ---------------------------------------------------------------- */
/* 载入                                                              */
/* ---------------------------------------------------------------- */

/* 显式映射载入函数的前置声明（定义在 load 之后）。 */
static void vpp_sdk_port_map_load_explicit(void);

int vpp_sdk_port_map_load(void)
{
	const char *env;
	const char *path = NULL;
	char *buf;
	int rc;

	/* 每次调用都重新读取：VPP 重连、测试修改文件后都能生效。 */
	vpp_sdk_port_map_reset();
	(void)map_loaded;
	(void)map_source;

	/* 测试可强制指定 port-mapping.json 路径。 */
	env = getenv("VPP_SDK_PORTMAPPING_FILE");
	if (env && env[0])
		path = env;
	else
		for (size_t i = 0; i < sizeof(portmap_json_paths) /
					   sizeof(portmap_json_paths[0]);
		     i++)
			if (access(portmap_json_paths[i], F_OK) == 0) {
				path = portmap_json_paths[i];
				break;
			}

	if (!path)
		vpp_sdk_warn("port-mapping: file not found; "
			     "using dump-only port table");

	if (path && (buf = portmap_read_file(path))) {
		rc = portmap_load_json(buf, path);
		if (rc == 0)
			rc = portmap_load_light(buf, path);
		free(buf);
		if (rc >= 0) {
			snprintf(map_source, sizeof(map_source), "%s", path);
			vpp_sdk_log("port-mapping %s: %d port(s), %d valid",
				    path, map.count, rc);
		} else {
			vpp_sdk_warn("port-mapping %s: parse failed (%d)",
				     path, rc);
		}
	}

	/* 第 2 层：显式 VPP 名，覆盖上面已有的同名条目。 */
	vpp_sdk_port_map_load_explicit();
	vpp_sdk_portmap_selftest_count = map.count;
	return map.count;
}
/* 显式 VPP 名二次载入（VPP_SDK_PORT_MAP > /etc/frr/vpp-port-map.*）。
 * 注意：必须在 port-mapping.json 之后执行，才能覆盖已有条目。 */
static void vpp_sdk_port_map_load_explicit(void)
{
	const char *env = getenv("VPP_SDK_PORT_MAP");
	const char *path = NULL;

	if (env && env[0])
		path = env;
	else
		for (size_t i = 0; i < sizeof(explicit_map_paths) /
					   sizeof(explicit_map_paths[0]);
		     i++)
			if (access(explicit_map_paths[i], F_OK) == 0) {
				path = explicit_map_paths[i];
				break;
			}
	if (path)
		portmap_load_explicit(path);
}

/* ---------------------------------------------------------------- */
/* 第 3 层：运行时绑定                                                */
/* ---------------------------------------------------------------- */

struct vpp_sdk_portmap_entry *vpp_sdk_port_map_find(const char *linux_name)
{
	if (!linux_name)
		return NULL;
	for (int i = 0; i < map.count; i++)
		if (!strcmp(map.entries[i].linux_name, linux_name))
			return &map.entries[i];
	return NULL;
}

/*
 * 在 dump 结果中为一条映射项找 VPP 接口。
 *
 * 优先级：
 *   1) 显式 vpp_name（vpp-port-map.json）；
 *   2) "host-<linux>"（af_packet host-interface 的默认命名）；
 *   3) VPP 名去掉 "host-" 后与 Linux 名相同（改名/重建后自愈）；
 *   4) 非 host- 接口（DPDK / bond）名字包含 Linux 名。
 *
 * occupied[] 保证一个 VPP 接口只绑定一个映射项。
 */
static const struct vpp_port *portmap_match(const struct vpp_sdk_portmap_entry *e,
					    const bool *occupied)
{
	char host_name[64];

	/*
	 * 映射表为空时（没有 port-mapping.json）由 bind 的 dump-only
	 * 分支处理，这里不会执行。
	 */

	/* 1) 显式 VPP 名。 */
	if (e->vpp_name) {
		for (int i = 0; i < vpp_sdk.nports; i++)
			if (!occupied[i] &&
			    !strcmp(vpp_sdk.ports[i].vpp_name, e->vpp_name))
				return &vpp_sdk.ports[i];
	}

	/* 2) af_packet 默认命名 host-<linux>。 */
	snprintf(host_name, sizeof(host_name), "host-%s", e->linux_name);
	for (int i = 0; i < vpp_sdk.nports; i++)
		if (!occupied[i] &&
		    !strcmp(vpp_sdk.ports[i].vpp_name, host_name))
			return &vpp_sdk.ports[i];

	/* 3) 去掉 host- 后同名。 */
	for (int i = 0; i < vpp_sdk.nports; i++) {
		const char *v = vpp_sdk.ports[i].vpp_name;

		if (occupied[i])
			continue;
		if (!strncmp(v, "host-", 5))
			v += 5;
		if (!strcmp(v, e->linux_name))
			return &vpp_sdk.ports[i];
	}

	/* 4) DPDK / bond 等接口：VPP 名里包含 Linux 名。 */
	for (int i = 0; i < vpp_sdk.nports; i++) {
		if (occupied[i])
			continue;
		if (strstr(vpp_sdk.ports[i].vpp_name, e->linux_name))
			return &vpp_sdk.ports[i];
	}

	return NULL;
}

/*
 * 把当前 sw_interface_dump 的结果绑定到映射项。
 *
 * 调用时机：vpp_sdk_reload_ports_locked() 在 dump 完成后调用。
 * 返回就绪端口数。必须在持锁状态下调用。
 */
int vpp_sdk_port_map_bind(void)
{
	bool occupied[VPP_SDK_MAX_PORTS] = {false};
	int ready = 0;

	/* 没有静态映射：保持旧行为（dump 到什么映射什么）。 */
	if (map.count == 0)
		return vpp_sdk.nports;

	for (int i = 0; i < map.count; i++) {
		struct vpp_sdk_portmap_entry *e = &map.entries[i];
		const struct vpp_port *p = portmap_match(e, occupied);
		uint32_t ifindex = e->linux_ifindex;

		if (e->linux_name[0]) {
			uint32_t idx = if_nametoindex(e->linux_name);

			if (idx)
				ifindex = idx;
		}

		if (!p) {
			if (e->sw_if_index)
				vpp_sdk_warn("port-mapping: %s -> %s lost "
					     "(vpp sw_if_index %u gone)",
					     e->linux_name,
					     e->vpp_name ? e->vpp_name : "-",
					     e->sw_if_index);
			e->sw_if_index = 0;
			e->bound = false;
			continue;
		}

		for (int k = 0; k < vpp_sdk.nports; k++)
			if (&vpp_sdk.ports[k] == p) {
				occupied[k] = true;
				break;
			}

		if (!e->vpp_name || strcmp(e->vpp_name, p->vpp_name)) {
			free(e->vpp_name);
			e->vpp_name = strdup(p->vpp_name);
		}
		e->sw_if_index = p->sw_if_index;
		e->linux_ifindex = ifindex;
		e->link_up = !!(p->parent_flags & 0x1);
		e->bound = true;
		ready++;
	}

	if (ready != map.count)
		vpp_sdk_warn("port-mapping: %d/%d port(s) bound to VPP",
			     ready, map.count);
	else
		vpp_sdk_log("port-mapping: all %d port(s) bound to VPP", ready);
	return ready;
}

/* ---------------------------------------------------------------- */
/* 查询与调试                                                        */
/* ---------------------------------------------------------------- */

uint32_t vpp_sdk_port_map_sw_if_index(const char *linux_name)
{
	struct vpp_sdk_portmap_entry *e = vpp_sdk_port_map_find(linux_name);

	if (!e || !e->bound)
		return 0;
	return e->sw_if_index;
}

const char *vpp_sdk_port_map_vpp_name(const char *linux_name)
{
	struct vpp_sdk_portmap_entry *e = vpp_sdk_port_map_find(linux_name);

	return e ? e->vpp_name : NULL;
}

const char *vpp_sdk_port_map_linux_by_vpp_name(const char *vpp_name)
{
	for (int i = 0; i < map.count; i++)
		if (map.entries[i].vpp_name &&
		    !strcmp(map.entries[i].vpp_name, vpp_name))
			return map.entries[i].linux_name;
	return NULL;
}

int vpp_sdk_port_map_count(void)
{
	return map.count;
}

void vpp_sdk_port_map_dump(void)
{
	vpp_sdk_log("port-mapping: %d entr%s, source=%s", map.count,
		    map.count == 1 ? "y" : "ies",
		    map_source[0] ? map_source : "(dump-only)");
	for (int i = 0; i < map.count; i++) {
		const struct vpp_sdk_portmap_entry *e = &map.entries[i];

		vpp_sdk_log("  %-12s ifindex=%-4u logic_port=0x%04x -> "
			    "%-24s sw_if_index=%-4u %s",
			    e->linux_name, e->linux_ifindex, e->logic_port,
			    e->vpp_name ? e->vpp_name : "-", e->sw_if_index,
			    e->bound ? "ready" : "NOT READY");
	}
}
