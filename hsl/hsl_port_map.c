// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL port mapping loader.
 *
 * This is a deliberately small JSON reader for the fixed
 * /etc/frr/port-mapping.json schema.  It avoids pulling a JSON library into
 * the HSL layer and keeps the board/host behavior identical.
 */

#include "hsl_port_map.h"
#include "hsl_if.h"
#include "hsl_lag.h"
#include "hsl_packet.h"

#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HSL_PORT_MAP_PATH_LEN 256
#define HSL_PORT_MAP_DEFAULT_FILE "/etc/frr/port-mapping.json"
#define HSL_PORT_MAP_MAX_PORTS 512
/* 端口重绑定临时 ifindex 区段（避开 SVI 0x80000000 与 AGG 0x80010000）。 */
#define HSL_PORT_MAP_TEMP_IFINDEX_BASE 0x90000000u

/*
 * 端口清单：记录 port-mapping.json 解析出的端口元数据，供 zebra 启动时
 * 同步创建内核 netdev、以及内核创建完成后的 ifindex 重绑定使用。
 */
struct hsl_port_map_entry {
	bool used;
	char name[HSL_IFNAME_LEN];
	uint32_t ifindex;
	uint32_t logic_port;
	bool explicit_name;
};

static struct hsl_port_map_entry port_entries[HSL_PORT_MAP_MAX_PORTS];

/*
 * 板型 FLAG：port-mapping.json 的编译期默认路径。
 *
 * 改动背景：
 *   - 原先候选列表只有 xnt_app/hsai/port-mapping.json（v26.06 vendor 参考树）；
 *   - VPP 版型（docker-vpp）的端口映射模板放在 src/hsai/port-mapping.json，
 *     与 HSL/HSAI 的 VPP 后端同目录维护；
 *   - 两种板型的 port-mapping schema 完全一致，只靠 hardware_model
 *     区分（"docker" vs "docker-vpp"），因此 HSL 行为不变。
 *
 * 优先级：
 *   1) 环境变量 HSL_PORT_MAPPING_FILE（测试/现场覆盖）；
 *   2) /etc/frr/port-mapping.json（安装后由 manifest 复制，最高）；
 *   3) 编译期 FLAG 指定的模板：
 *        -DHSL_PORT_MAP_TPL_VPP    → src/hsai/port-mapping.json
 *        -DHSL_PORT_MAP_TPL_VENDOR → xnt_app/hsai/port-mapping.json（默认）
 *   4) 其余运行时候选路径（安装树/源码树/固件）。
 *
 * 注意：候选列表顺序即“板型判断”的结果；构建侧（zebra/subdir.am）
 * 通过 --enable-vpp-sdk 或 HSL_USE_VPP_SDK 打开 VPP 板型 FLAG。
 */
#ifdef HSL_PORT_MAP_TPL_VPP
#define HSL_PORT_MAP_TPL_PATH \
	"/usr/share/frr/hsai/port-mapping.json"
#else
#define HSL_PORT_MAP_TPL_PATH \
	"/usr/share/frr/xnt_app/hsai/port-mapping.json"
#endif

static const char *hsl_port_map_candidates[] = {
	HSL_PORT_MAP_TPL_PATH,                    /* 编译期板型模板 */
#ifdef HSL_PORT_MAP_TPL_VPP
	"/fw" HSL_PORT_MAP_TPL_PATH,              /* 只读固件层 */
	"hsai/port-mapping.json",                 /* 源码树直接运行 */
#endif
	"/usr/share/frr/xnt_app/hsai/port-mapping.json",
	"/fw/usr/share/frr/xnt_app/hsai/port-mapping.json",
	"/src/xnt_app/hsai/port-mapping.json",
	"xnt_app/hsai/port-mapping.json",
	NULL,
};

/* 编译期选择的板型（用于日志和 show 命令）。 */
const char *hsl_port_map_board(void)
{
#ifdef HSL_PORT_MAP_TPL_VPP
	return "vpp";
#else
	return "vendor";
#endif
}

static char loaded_path[HSL_PORT_MAP_PATH_LEN];
static unsigned int loaded_count;
static enum hsl_switch_mode switch_mode = HSL_SWITCH_MODE_LINUX;

const char *hsl_port_map_default_path(void)
{
	const char *env = getenv(HSL_PORT_MAP_ENV);

	if (env && env[0])
		return env;

	if (access(HSL_PORT_MAP_DEFAULT_FILE, R_OK) == 0)
		return HSL_PORT_MAP_DEFAULT_FILE;

	for (size_t i = 0; hsl_port_map_candidates[i]; i++)
		if (access(hsl_port_map_candidates[i], R_OK) == 0)
			return hsl_port_map_candidates[i];

	return NULL;
}

const char *hsl_port_map_loaded_path(void)
{
	return loaded_path[0] ? loaded_path : NULL;
}

unsigned int hsl_port_map_count(void)
{
	return loaded_count;
}

/*
 * 板型运行模式（linux / asic）与当前加载的端口数量。
 * switch_mode 由 port-mapping.json 的 "switch_mode" 字段决定，默认 linux。
 */
enum hsl_switch_mode hsl_port_map_switch_mode(void)
{
	return switch_mode;
}

const char *hsl_port_map_switch_mode_str(void)
{
	return switch_mode == HSL_SWITCH_MODE_ASIC ? "asic" : "linux";
}

static bool parse_hex_u32(const char *s, uint32_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (!s || !out)
		return false;
	while (*s && isspace((unsigned char)*s))
		s++;
	if (*s == '"')
		s++;
	errno = 0;
	v = strtoul(s, &end, 0);
	if (errno || end == s || v > 0xffffffffUL)
		return false;
	*out = (uint32_t)v;
	return true;
}

static bool parse_dec_u32(const char *s, uint32_t *out)
{
	char *end = NULL;
	unsigned long v;

	if (!s || !out)
		return false;
	while (*s && isspace((unsigned char)*s))
		s++;
	errno = 0;
	v = strtoul(s, &end, 10);
	if (errno || end == s || v > 0xffffffffUL)
		return false;
	*out = (uint32_t)v;
	return true;
}

static void hsl_port_map_add(uint32_t ifindex, uint32_t logic_port,
			     const char *type, const char *json_name)
{
	char ifname[HSL_IFNAME_LEN];
	const char *name = NULL;
	int ret;

	if (!ifindex) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: skip entry with ifindex=0 logic_port=0x%x",
			logic_port);
		return;
	}

	/*
	 * 名字优先级：port-mapping.json 里的 name/ifname 优先，其次是内核
	 * 反查名，最后退化为 if<ifindex>。
	 *
	 * 说明：容器/VPP 场景下 JSON 中的逻辑端口名（如 p1..p6）不一定
	 * 在容器 netns 中有同名 netdev；此时不能拿 if_indextoname(ifindex)
	 * 反查到的其它接口名（例如 lo）覆盖掉配置里的逻辑口名。
	 */
	if (json_name && json_name[0]) {
		name = json_name;
	} else if (if_indextoname(ifindex, ifname)) {
		name = ifname;
	} else {
		snprintf(ifname, sizeof(ifname), "if%u", ifindex);
		name = ifname;
	}

	ret = hsl_if_map_add(HSL_IF_TYPE_PORT, ifindex, logic_port, 0, 0,
			     name);
	if (ret != HSL_OK && ret != HSL_ERR_EXIST) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: hsl_if_map_add ifindex=%u failed: %s",
			ifindex, hsl_status_str(ret));
		return;
	}

	ret = hsl_lag_port_map_add(name, ifindex, ifindex, logic_port);
	if (ret != HSL_OK && ret != HSL_ERR_EXIST) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: hsl_lag_port_map_add ifindex=%u failed: %s",
			ifindex, hsl_status_str(ret));
		return;
	}

	/* 记录端口清单（同名条目前次加载残留时覆盖更新）。 */
	{
		struct hsl_port_map_entry *slot = NULL;

		for (size_t i = 0; i < HSL_PORT_MAP_MAX_PORTS; i++) {
			if (port_entries[i].used &&
			    !strcmp(port_entries[i].name, name)) {
				slot = &port_entries[i];
				break;
			}
			if (!port_entries[i].used && !slot)
				slot = &port_entries[i];
		}
		if (slot) {
			memset(slot, 0, sizeof(*slot));
			slot->used = true;
			snprintf(slot->name, sizeof(slot->name), "%s", name);
			slot->ifindex = ifindex;
			slot->logic_port = logic_port;
			slot->explicit_name = json_name && json_name[0];
		}
	}

	loaded_count++;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
		"PORT-MAP: ifindex=%u ifname=%s logic_port=0x%x type=%s",
		ifindex, name, logic_port, type && type[0] ? type : "PHY");
}

/*
 * 在当前 JSON 对象范围 [obj, end) 内精确查找键名（带引号）。
 *
 * 为什么不能用 strstr(obj, "\"name\"")：
 *   - "ifname" 里也包含子串 "name"，必须做精确键匹配；
 *   - 不限制 end 时会误命中下一个对象里的同名字段。
 */
static const char *json_member(const char *obj, const char *end,
			       const char *key)
{
	char pattern[48];
	size_t keylen;
	const char *p;

	if (!obj || !end || !key || obj >= end)
		return NULL;
	snprintf(pattern, sizeof(pattern), "\"%s\"", key);
	keylen = strlen(pattern);
	for (p = obj; p + keylen <= end; p++) {
		if (p > obj &&
		    (isalnum((unsigned char)p[-1]) || p[-1] == '_'))
			continue;
		if (memcmp(p, pattern, keylen) == 0)
			return p;
	}
	return NULL;
}

/*
 * 读取 member 冒号后的标量值（字符串或未加引号的数字）。
 *
 * 数值字段（如 ifindex）在 JSON 里是不带引号的整数，原先用
 * json_next_string() 去找下一个引号，会误把后续 "name" 字段的键名
 * 当成 ifindex，导致 if_nametoindex() 失败后所有端口被静默跳过。
 * 这里统一按“冒号后逗号/右括号/空白之前”取值，兼容带引号与不带
 * 引号两种写法。
 */
static bool json_value_text(const char *member, const char *end, char *out,
			    size_t outlen)
{
	const char *p;
	size_t n = 0;

	if (!out || !outlen)
		return false;
	out[0] = '\0';
	if (!member || !end || member >= end)
		return false;
	p = memchr(member, ':', (size_t)(end - member));
	if (!p)
		return false;
	p++;
	while (p < end && isspace((unsigned char)*p))
		p++;
	if (p >= end)
		return false;
	if (*p == '"') {
		p++;
		while (p < end && *p != '"') {
			if (n + 1 >= outlen)
				return false;
			if (*p == '\\' && p + 1 < end)
				p++;
			out[n++] = *p++;
		}
		if (p >= end)
			return false;
	} else {
		while (p < end && *p != ',' && *p != '}' && *p != ']' &&
		       !isspace((unsigned char)*p)) {
			if (n + 1 >= outlen)
				return false;
			out[n++] = *p++;
		}
	}
	out[n] = '\0';
	return n > 0;
}

/*
 * 解析 port-mapping.json。
 *
 * 支持两种 schema：
 *   1) 标准（与板卡/HSL 共用）：
 *        { "logic_port": "0x0001", "ifindex": 1, "name": "p1", "type": "PHY" }
 *   2) 轻量（实验室 / vpp 版型）：{ "ifname": "to-h1", "vpp_name": "host-to-h1" }
 *
 * 解析策略：
 *   - 不依赖顶层 "ports" 数组（兼容两种 schema），按对象逐个扫描；
 *   - 每个对象以 '{' 开始、配对 '}' 结束；
 *   - 优先取 "name"，其次取 "ifname" 作为接口名；
 *   - 名字优先用 if_nametoindex() 解析（容器/netns 重建后 ifindex 可能
 *     变化）；解析失败时回退到 JSON 中的数值 "ifindex"（VPP 容器内
 *     p1..p6 没有同名 netdev，只能靠 JSON ifindex 建立逻辑映射）；
 *   - 名字和 ifindex 都无法得到时才跳过该条，并通过 HSL_DBG_API
 *     输出告警，默认 mask 下可见。
 *
 * @return HSL_OK 成功（可能 0 条），HSL_ERR_* 失败。
 */
static int port_map_parse(const char *path, char *buf)
{
	const char *p = buf;
	const char *end = buf + strlen(buf);
	unsigned int parsed = 0;

	/*
	 * 定位到 "ports" 数组；没有时从头扫描（兼容裸数组/单对象）。
	 */
	{
		const char *ports = strstr(buf, "\"ports\"");

		if (ports && (p = strchr(ports, '[')) != NULL)
			p++;
	}

	while (p < end) {
		const char *obj;
		const char *obj_end;
		int depth = 0;
		bool in_string = false, escape = false;
		char name[HSL_IFNAME_LEN] = "";
		char logic_str[32] = "";
		char ifindex_str[16] = "";
		char type[16] = "PHY";
		uint32_t ifindex = 0;
		uint32_t logic_port = 0;
		bool have_logic_port = false;

		/* 跳过空白、逗号与数组结束。 */
		while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' ||
				   *p == '\r' || *p == ','))
			p++;
		if (p >= end || *p == ']')
			break;
		if (*p != '{') {
			p++;
			continue;
		}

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
			return HSL_ERR_INVAL;
		obj_end = p;

		(void)json_value_text(json_member(obj, obj_end, "name"),
				      obj_end, name, sizeof(name));
		if (!name[0])
			(void)json_value_text(
				json_member(obj, obj_end, "ifname"), obj_end,
				name, sizeof(name));
		(void)json_value_text(json_member(obj, obj_end, "logic_port"),
				      obj_end, logic_str, sizeof(logic_str));
		(void)json_value_text(json_member(obj, obj_end, "type"),
				      obj_end, type, sizeof(type));

		/* logic_port 可能是 "0x..." 也可能是十进制。 */
		if (logic_str[0] &&
		    parse_hex_u32(logic_str, &logic_port))
			have_logic_port = true;

		/* ifindex 字段（标准 schema，JSON 数值不带引号）。 */
		if (json_value_text(json_member(obj, obj_end, "ifindex"),
				    obj_end, ifindex_str,
				    sizeof(ifindex_str)))
			(void)parse_dec_u32(ifindex_str, &ifindex);

		/* name 优先：容器/netns 重建后 ifindex 会变。 */
		if (name[0]) {
			unsigned int idx = if_nametoindex(name);

			if (idx)
				ifindex = idx;
			else if (!ifindex) {
				/* 名字解析失败且没有 ifindex：跳过该条。 */
				HSL_LOG(HSL_DBG_IF | HSL_DBG_API,
					"PORT-MAP: skip %s (no ifindex)",
					name);
				continue;
			}
		}
		if (!ifindex)
			continue;

		/*
		 * logic_port 显式为 0（如 "0x0000"）是合法 gport，不能
		 * 当成“未配置”覆盖成 ifindex；只有字段缺失/非法时才兜底。
		 */
		if (!have_logic_port)
			logic_port = ifindex;

		hsl_port_map_add(ifindex, logic_port,
				 type[0] ? type : "PHY",
				 name[0] ? name : NULL);
		parsed++;
	}

	if (!parsed) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: no ports parsed from %s", path);
		return HSL_ERR_NOENT;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
		"PORT-MAP: loaded %u ports from %s", parsed, path);
	return HSL_OK;
}

int hsl_port_map_load(const char *path)
{
	FILE *fp;
	long size;
	char *buf = NULL;

	if (!path || !path[0])
		return HSL_ERR_INVAL;

	fp = fopen(path, "r");
	if (!fp) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: cannot open %s: %s", path,
			strerror(errno));
		return HSL_ERR_NOENT;
	}

	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return HSL_ERR_INVAL;
	}
	size = ftell(fp);
	if (size < 0 || size > (1 << 20)) {
		fclose(fp);
		return HSL_ERR_INVAL;
	}
	rewind(fp);

	buf = calloc(1, (size_t)size + 1);
	if (!buf) {
		fclose(fp);
		return HSL_ERR_NOMEM;
	}
	if (fread(buf, 1, (size_t)size, fp) != (size_t)size) {
		free(buf);
		fclose(fp);
		return HSL_ERR_INVAL;
	}
	fclose(fp);

	loaded_count = 0;
	memset(port_entries, 0, sizeof(port_entries));
	switch_mode = HSL_SWITCH_MODE_LINUX;
	snprintf(loaded_path, sizeof(loaded_path), "%s", path);
	/*
	 * 板型校验（只告警，不阻断）：
	 *   - 用编译期 FLAG 选中的 port-mapping 时，hardware_model 应
	 *     与板型匹配（VPP 板型期望 docker-vpp）；
	 *   - 现场手工替换文件导致不一致时打印告警，便于定位。
	 */
	{
		char model[32] = "";
		const char *buf_end = buf + strlen(buf);

		if (json_value_text(
			    json_member(buf, buf_end, "hardware_model"),
			    buf_end, model, sizeof(model))) {
#ifdef HSL_PORT_MAP_TPL_VPP
			if (strcmp(model, "docker-vpp") != 0)
				HSL_LOG(HSL_DBG_IF,
					"PORT-MAP: %s hardware_model=%s, "
					"expected docker-vpp", path, model);
#else
			(void)model;
#endif
		}
	}

	/* VLAN 模式（asic/linux）：只取第一个 "switch_mode"。 */
	{
		char mode[16] = "";
		const char *buf_end = buf + strlen(buf);

		if (json_value_text(json_member(buf, buf_end, "switch_mode"),
				    buf_end, mode, sizeof(mode)) &&
		    !strcmp(mode, "asic"))
			switch_mode = HSL_SWITCH_MODE_ASIC;
	}

	/* 端口条目解析（支持标准/轻量两种 schema）。 */
	{
		int ret = port_map_parse(path, buf);

		free(buf);
		return ret;
	}
}

int hsl_port_map_load_default(void)
{
	const char *path = hsl_port_map_default_path();
	int ret;

	if (!path) {
		HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
			"PORT-MAP: no port-mapping.json found; using runtime ifindex mapping");
		return HSL_OK;
	}

	ret = hsl_port_map_load(path);
	if (ret != HSL_OK)
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API,
			"PORT-MAP: load %s failed: %s", path,
			hsl_status_str(ret));
	else
		HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
			"PORT-MAP: board=%s path=%s ports=%u", hsl_port_map_board(),
			path, loaded_count);
	return ret;
}

/*
 * 端口按名字查找（HSL 侧）。
 *
 * 用途：
 *   - zebra 的 shutdown/no shutdown、CLI show、MTU/地址下发需要把接口名
 *     换成 ifindex 与 gport；
 *   - 查找顺序：先按 HSL 对象名查找（覆盖无内核 netdev 的逻辑端口名），
 *     再用 if_nametoindex() 把名字解析成内核 ifindex 后查 HSL 映射表。
 *
 * 返回值：找到返回 0，未找到返回 HSL_ERR_NOENT。
 */
int hsl_port_map_lookup_by_name(const char *name, uint32_t *ifindex,
				uint32_t *gport)
{
	struct hsl_if_entry *e;
	uint32_t idx;

	if (!name || !name[0])
		return HSL_ERR_INVAL;

	/*
	 * 先按 HSL 对象名直接查找：port-mapping.json 中的逻辑端口名
	 * （如 p1..p6）在容器 netns 里可能没有同名 netdev，仅靠
	 * if_nametoindex() 会找不到映射。再回退到内核现场查找。
	 */
	e = hsl_if_lookup_by_name(name);
	if (e) {
		if (ifindex)
			*ifindex = e->ifindex;
		if (gport)
			*gport = e->gport;
		return HSL_OK;
	}

	idx = if_nametoindex(name);
	if (idx) {
		e = hsl_if_lookup_ifindex(idx);
		if (e) {
			if (ifindex)
				*ifindex = e->ifindex;
			if (gport)
				*gport = e->gport;
			return HSL_OK;
		}
	}

	if (gport)
		*gport = 0;
	if (ifindex)
		*ifindex = idx;
	return idx ? HSL_OK : HSL_ERR_NOENT;
}

void hsl_port_map_walk(
	void (*cb)(const struct hsl_port_map_entry_info *info, void *arg),
	void *arg)
{
	if (!cb)
		return;
	for (size_t i = 0; i < HSL_PORT_MAP_MAX_PORTS; i++) {
		struct hsl_port_map_entry_info info;

		if (!port_entries[i].used)
			continue;
		info.name = port_entries[i].name;
		info.ifindex = port_entries[i].ifindex;
		info.logic_port = port_entries[i].logic_port;
		info.explicit_name = port_entries[i].explicit_name;
		cb(&info, arg);
	}
}

/* 临时 ifindex 必须同时避开 hsl_if / packet / lag 三处已占用的键。 */
static bool port_map_ifindex_in_use(uint32_t ifindex)
{
	if (hsl_if_lookup_ifindex(ifindex))
		return true;
	if (hsl_packet_port_lookup(ifindex))
		return true;
	if (hsl_lag_gport_by_ifindex(ifindex) != HSL_LAG_INVALID_GPORT)
		return true;
	return false;
}

static uint32_t port_map_temp_ifindex(void)
{
	static uint32_t next_temp = HSL_PORT_MAP_TEMP_IFINDEX_BASE;

	for (uint32_t tries = 0; tries < 0x100000; tries++) {
		uint32_t candidate = next_temp++;

		if (next_temp < HSL_PORT_MAP_TEMP_IFINDEX_BASE)
			next_temp = HSL_PORT_MAP_TEMP_IFINDEX_BASE;
		if (!candidate || port_map_ifindex_in_use(candidate))
			continue;
		return candidate;
	}
	return 0;
}

/*
 * 同步迁移单个端口的 hsl_if / packet / lag 映射。
 * 失败时回滚 hsl_if，保证三处 ifindex 不出现半迁移状态。
 */
static int port_map_entry_rekey(struct hsl_port_map_entry *entry,
				uint32_t new_ifindex)
{
	uint32_t old_ifindex;
	int ret;
	int rollback;

	if (!entry || !entry->used || !entry->name[0] || !new_ifindex)
		return HSL_ERR_INVAL;
	old_ifindex = entry->ifindex;
	if (old_ifindex == new_ifindex)
		return HSL_OK;

	ret = hsl_if_map_rekey_ifindex(entry->name, new_ifindex);
	if (ret != HSL_OK) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_IF,
			"PORT-MAP: rekey %s ifindex %u->%u failed: %s",
			entry->name, old_ifindex, new_ifindex,
			hsl_status_str(ret));
		return ret;
	}
	ret = hsl_lag_port_map_rekey(entry->name, new_ifindex);
	if (ret != HSL_OK) {
		HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_LAG,
			"PORT-MAP: LAG rekey %s ifindex %u->%u failed: %s",
			entry->name, old_ifindex, new_ifindex,
			hsl_status_str(ret));
		rollback = hsl_if_map_rekey_ifindex(entry->name, old_ifindex);
		if (rollback != HSL_OK)
			HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_IF,
				"PORT-MAP: rekey rollback %s -> %u failed: %s",
				entry->name, old_ifindex,
				hsl_status_str(rollback));
		return ret;
	}
	entry->ifindex = new_ifindex;
	return HSL_OK;
}

int hsl_port_map_sync_kernel_ifindexes(void)
{
	bool need_sync = false;
	unsigned int managed = 0;
	int result = HSL_OK;

	/*
	 * 先判断是否已有内核真实 ifindex 与当前映射不一致；全部对齐时
	 * 直接返回，保证重复调用幂等且不产生无意义的临时迁移/规则下发。
	 */
	for (size_t i = 0; i < HSL_PORT_MAP_MAX_PORTS; i++) {
		struct hsl_port_map_entry *e = &port_entries[i];
		unsigned int idx;

		if (!e->used || !e->explicit_name || !e->name[0])
			continue;
		managed++;
		idx = if_nametoindex(e->name);
		if (idx && (uint32_t)idx != e->ifindex)
			need_sync = true;
	}

	if (!managed)
		return HSL_OK;
	if (!need_sync) {
		HSL_LOG(HSL_DBG_API | HSL_DBG_IF,
			"PORT-MAP: kernel sync already aligned (%u ports)",
			managed);
		return HSL_OK;
	}

	/*
	 * Phase 1：把所有显式命名端口迁到临时合成 ifindex，释放 JSON 旧
	 * ifindex，避免后续真实 ifindex 与旧占位值交叉冲突（例如 JSON
	 * p1..p6=1..6、内核真实 ifindex 恰好为 6..11）。
	 */
	for (size_t i = 0; i < HSL_PORT_MAP_MAX_PORTS; i++) {
		struct hsl_port_map_entry *e = &port_entries[i];
		uint32_t temp;
		int ret;

		if (!e->used || !e->explicit_name || !e->name[0])
			continue;
		temp = port_map_temp_ifindex();
		if (!temp) {
			HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_IF,
				"PORT-MAP: no temp ifindex for %s",
				e->name);
			result = HSL_ERR_NOSPC;
			continue;
		}
		ret = port_map_entry_rekey(e, temp);
		if (ret != HSL_OK && result == HSL_OK)
			result = HSL_ERR_PARTIAL;
	}

	/*
	 * Phase 2：按名字查询内核真实 ifindex 并落到最终映射。
	 * 内核中仍不存在同名 netdev 的端口保留临时/原映射，仅告警。
	 */
	for (size_t i = 0; i < HSL_PORT_MAP_MAX_PORTS; i++) {
		struct hsl_port_map_entry *e = &port_entries[i];
		unsigned int idx;
		int ret;

		if (!e->used || !e->explicit_name || !e->name[0])
			continue;
		idx = if_nametoindex(e->name);
		if (!idx) {
			HSL_LOG(HSL_DBG_ERROR | HSL_DBG_API | HSL_DBG_IF,
				"PORT-MAP: %s has no kernel ifindex, keep hsl ifindex=%u",
				e->name, e->ifindex);
			continue;
		}
		if ((uint32_t)idx == e->ifindex)
			continue;
		ret = port_map_entry_rekey(e, (uint32_t)idx);
		if (ret != HSL_OK && result == HSL_OK)
			result = HSL_ERR_PARTIAL;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
		"PORT-MAP: kernel sync done (%u ports, result=%s)", managed,
		hsl_status_str(result));
	return result;
}
