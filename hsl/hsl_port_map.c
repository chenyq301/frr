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
	 * Optional global mode.  The tiny JSON reader only needs the first
	 * "switch_mode" string; port entries are parsed below as before.
	 */
	{
		char *mode_key = strstr(buf, "\"switch_mode\"");
		char *colon;
		char *start;
		char *end;

		if (mode_key && (colon = strchr(mode_key, ':')) != NULL &&
		    (start = strchr(colon, '"')) != NULL) {
			start++;
			end = strchr(start, '"');
			if (end && (size_t)(end - start) < 16) {
				char mode[16] = {0};

				memcpy(mode, start, (size_t)(end - start));
				if (!strcmp(mode, "asic"))
					switch_mode = HSL_SWITCH_MODE_ASIC;
				else
					switch_mode = HSL_SWITCH_MODE_LINUX;
			}
		}

	/*
	 * 板型校验（只告警，不阻断）：
	 *   - 用编译期 FLAG 选中的 port-mapping 时，hardware_model 应
	 *     与板型匹配（VPP 板型期望 docker-vpp）；
	 *   - 现场手工替换文件导致不一致时打印告警，便于定位。
	 */
	{
		char *hw_key = strstr(buf, "\"hardware_model\"");
		char *hw_colon;
		char *hw_start;
		char *hw_end;

		if (hw_key && (hw_colon = strchr(hw_key, ':')) != NULL &&
		    (hw_start = strchr(hw_colon, '"')) != NULL) {
			hw_start++;
			hw_end = strchr(hw_start, '"');
			if (hw_end && (size_t)(hw_end - hw_start) < 32) {
				char model[32] = {0};

				memcpy(model, hw_start,
				       (size_t)(hw_end - hw_start));
#ifdef HSL_PORT_MAP_TPL_VPP
				if (strcmp(model, "docker-vpp") != 0)
					HSL_LOG(HSL_DBG_IF, "PORT-MAP: %s "
						"hardware_model=%s, expected "
						"docker-vpp", path, model);
#else
				(void)model;
#endif
			}
		}
	}
	}

	p = buf;
	while ((p = strstr(p, "\"logic_port\"")) != NULL) {
		char *logic_val = json_value_after(p, "\"logic_port\"");
		char *ifindex_key;
		char *ifindex_val;
		uint32_t logic_port = 0;
		uint32_t ifindex = 0;
		char type_buf[16] = "PHY";
		char name_buf[HSL_IFNAME_LEN] = "";
		const char *type = type_buf;

		if (!logic_val || !parse_hex_u32(logic_val, &logic_port))
			break;

		ifindex_key = strstr(logic_val, "\"ifindex\"");
		if (!ifindex_key)
			break;
		ifindex_val = json_value_after(ifindex_key, "\"ifindex\"");
		if (!ifindex_val || !parse_dec_u32(ifindex_val, &ifindex))
			break;

		/*
		 * Optional "name" lets a portable mapping refer to a stable
		 * interface name (p1/p2/...) instead of a Linux ifindex that
		 * changes when veth/netns interfaces are recreated.  If the
		 * name is present and currently exists, it wins; otherwise
		 * the JSON ifindex remains the fallback.
		 */
		{
			char *name_key = strstr(logic_val, "\"name\"");

			if (name_key) {
				char *q = strchr(name_key, ':');
				char *start;
				char *end;

				if (q && (start = strchr(q, '"')) != NULL) {
					start++;
					end = strchr(start, '"');
					if (end && (size_t)(end - start) <
							   sizeof(name_buf)) {
						memcpy(name_buf, start,
						       (size_t)(end - start));
						name_buf[end - start] = '\0';
					}
				}
			}
		}
		if (name_buf[0]) {
			unsigned int named_ifindex = if_nametoindex(name_buf);

			if (named_ifindex)
				ifindex = named_ifindex;
		}

		{
			char *type_key = strstr(ifindex_val, "\"type\"");
			if (type_key) {
				char *q = strchr(type_key, ':');
				char *start;
				char *end;

				if (q) {
					start = strchr(q, '"');
					if (start) {
						start++;
						end = strchr(start, '"');
						if (end && (size_t)(end - start) <
								   sizeof(type_buf)) {
							memcpy(type_buf, start,
							       (size_t)(end - start));
							type_buf[end - start] = '\0';
						}
					}
				}
			}
		}

		hsl_port_map_add(ifindex, logic_port, type);
		parsed++;
		p = ifindex_val;
	}

	free(buf);

	if (!parsed) {
		HSL_LOG(HSL_DBG_ERROR,
			"PORT-MAP: no ports parsed from %s", path);
		return HSL_ERR_NOENT;
	}

	HSL_LOG(HSL_DBG_API | HSL_DBG_IF | HSL_DBG_LAG,
		"PORT-MAP: loaded %u ports from %s", parsed, path);
	return HSL_OK;
}

enum hsl_switch_mode hsl_port_map_switch_mode(void)
{
	return switch_mode;
}

const char *hsl_port_map_switch_mode_str(void)
{
	return switch_mode == HSL_SWITCH_MODE_ASIC ? "asic" : "linux";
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
