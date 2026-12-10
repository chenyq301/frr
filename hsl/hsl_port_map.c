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

#include <ctype.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define HSL_PORT_MAP_PATH_LEN 256
#define HSL_PORT_MAP_DEFAULT_FILE "/etc/frr/port-mapping.json"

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

static char *json_value_after(char *obj, const char *key)
{
	char *p = strstr(obj, key);

	if (!p)
		return NULL;
	p = strchr(p + strlen(key), ':');
	if (!p)
		return NULL;
	return p + 1;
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
			     const char *type)
{
	char ifname[HSL_IFNAME_LEN];
	const char *name = NULL;
	int ret;

	if (!ifindex) {
		HSL_LOG(HSL_DBG_ERROR,
			"PORT-MAP: skip entry with ifindex=0 logic_port=0x%x",
			logic_port);
		return;
	}

	if (if_indextoname(ifindex, ifname))
		name = ifname;
	else
		snprintf(ifname, sizeof(ifname), "if%u", ifindex), name = ifname;

	ret = hsl_if_map_add(HSL_IF_TYPE_PORT, ifindex, logic_port, 0, 0,
			     name);
	if (ret != HSL_OK && ret != HSL_ERR_EXIST) {
		HSL_LOG(HSL_DBG_ERROR,
			"PORT-MAP: hsl_if_map_add ifindex=%u failed: %s",
			ifindex, hsl_status_str(ret));
		return;
	}

	ret = hsl_lag_port_map_add(name, ifindex, ifindex, logic_port);
	if (ret != HSL_OK && ret != HSL_ERR_EXIST) {
		HSL_LOG(HSL_DBG_ERROR,
			"PORT-MAP: hsl_lag_port_map_add ifindex=%u failed: %s",
			ifindex, hsl_status_str(ret));
		return;
	}

	loaded_count++;
	HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
		"PORT-MAP: ifindex=%u ifname=%s logic_port=0x%x type=%s",
		ifindex, name, logic_port, type && type[0] ? type : "PHY");
}

/*
 * 解析 JSON 字符串值（位置 p 指向 key 之后，返回第一个 "..." 的内容）。
 * 简化实现：只处理本项目用到的固定 schema。
 */
static bool json_next_string(const char *p, const char *end, char *out,
			     size_t outlen)
{
	const char *q;
	const char *s;

	out[0] = '\0';
	if (!p)
		return false;
	q = strchr(p, ':');
	if (!q || q >= end)
		return false;
	s = strchr(q, '"');
	if (!s || s >= end)
		return false;
	s++;
	q = strchr(s, '"');
	if (!q || q >= end || (size_t)(q - s) >= outlen)
		return false;
	memcpy(out, s, (size_t)(q - s));
	out[q - s] = '\0';
	return true;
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
 *   - 优先取 "name"，其次取 "ifname" 作为 Linux 接口名；
 *   - 名字必须能在本机解析成 ifindex，否则跳过（避免 stale 条目）。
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

		(void)json_next_string(strstr(obj, "\"name\""), obj_end, name,
				       sizeof(name));
		if (!name[0])
			(void)json_next_string(strstr(obj, "\"ifname\""), obj_end,
					       name, sizeof(name));
		(void)json_next_string(strstr(obj, "\"logic_port\""), obj_end,
				       logic_str, sizeof(logic_str));
		(void)json_next_string(strstr(obj, "\"type\""), obj_end, type,
				       sizeof(type));

		/* logic_port 可能是 "0x..." 也可能是十进制。 */
		if (logic_str[0])
			(void)parse_hex_u32(logic_str, &logic_port);

		/* ifindex 字段（标准 schema）。 */
		if (json_next_string(strstr(obj, "\"ifindex\""), obj_end,
				     ifindex_str, sizeof(ifindex_str)))
			(void)parse_dec_u32(ifindex_str, &ifindex);

		/* name 优先：容器/netns 重建后 ifindex 会变。 */
		if (name[0]) {
			unsigned int idx = if_nametoindex(name);

			if (idx)
				ifindex = idx;
			else if (!ifindex) {
				/* 名字解析失败且没有 ifindex：跳过该条。 */
				HSL_LOG(HSL_DBG_IF,
					"PORT-MAP: skip %s (no ifindex)", name);
				continue;
			}
		}
		if (!ifindex)
			continue;

		if (!logic_port)
			logic_port = ifindex;

		hsl_port_map_add(ifindex, logic_port, type[0] ? type : "PHY");
		parsed++;
	}

	if (!parsed) {
		HSL_LOG(HSL_DBG_ERROR, "PORT-MAP: no ports parsed from %s",
			path);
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
	char *p;
	unsigned int parsed = 0;

	if (!path || !path[0])
		return HSL_ERR_INVAL;

	fp = fopen(path, "r");
	if (!fp) {
		HSL_LOG(HSL_DBG_ERROR, "PORT-MAP: cannot open %s: %s", path,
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

		if (json_next_string(strstr(buf, "\"hardware_model\""), buf + strlen(buf),
				     model, sizeof(model))) {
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

		if (json_next_string(strstr(buf, "\"switch_mode\""), buf + strlen(buf),
				     mode, sizeof(mode)) &&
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
		HSL_LOG(HSL_DBG_ERROR,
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
 *   - zebra 的 shutdown/no shutdown、CLI show 需要把 ifindex 换成
 *     gport/port_index；
 *   - 查找顺序：先按 ifindex 精确匹配（物理口），再按同名 SVI。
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
