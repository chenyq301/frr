/*
 * vpp_sdk_util.c - 纯逻辑工具实现（参数校验、端口映射解析）。
 *
 * 本文件不包含任何 vapi 头文件，不调用 VPP API，便于单元测试。
 */
#include "vpp_sdk_util.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

/* 校验 switchport 参数；规则见 vpp_sdk_util.h。 */
enum vpp_sdk_swport_err vpp_sdk_validate_switchport(bool enabled, bool trunk,
						    uint16_t access_vlan,
						    uint16_t native_vlan,
						    const uint8_t *allow_map)
{
	if (!enabled)
		return VPP_SDK_SWPORT_OK;

	if (!trunk) {
		if (access_vlan < VPP_SDK_VLAN_MIN ||
		    access_vlan > VPP_SDK_VLAN_MAX)
			return VPP_SDK_SWPORT_BAD_ACCESS;
		return VPP_SDK_SWPORT_OK;
	}

	/* trunk：native 0 表示无；非 0 时必须在 1..4094。 */
	if (native_vlan > VPP_SDK_VLAN_MAX)
		return VPP_SDK_SWPORT_BAD_NATIVE;
	if (native_vlan &&
	    VPP_SDK_BITMAP_TEST(allow_map, native_vlan))
		return VPP_SDK_SWPORT_NATIVE_CONFLICT;

	return VPP_SDK_SWPORT_OK;
}

/*
 * 解析一行端口映射。
 *
 * 实现说明：
 *   - 先复制到本地缓冲区，避免修改调用方字符串；
 *   - 去掉 # 注释后再按空白切分；
 *   - 只接受恰好两个字段，防止把错误配置当成映射。
 */
int vpp_sdk_port_map_parse(const char *line, char *linux_name,
			   size_t linux_len, char *vpp_name, size_t vpp_len)
{
	char buf[256];
	char *hash, *save = NULL, *tok;
	int n = 0;

	if (!line || !linux_name || !linux_len || !vpp_name || !vpp_len)
		return -EINVAL;

	snprintf(buf, sizeof(buf), "%s", line);

	hash = strchr(buf, '#');
	if (hash)
		*hash = '\0';

	for (tok = strtok_r(buf, " \t\r\n", &save); tok;
	     tok = strtok_r(NULL, " \t\r\n", &save)) {
		if (n == 0) {
			if (strlen(tok) >= linux_len)
				return -EINVAL;	/* 名字过长，拒绝截断 */
			snprintf(linux_name, linux_len, "%s", tok);
		} else if (n == 1) {
			if (strlen(tok) >= vpp_len)
				return -EINVAL;
			snprintf(vpp_name, vpp_len, "%s", tok);
		} else {
			return -EINVAL;	/* 多于两个字段 */
		}
		n++;
	}

	if (n == 0) {
		linux_name[0] = '\0';
		vpp_name[0] = '\0';
		return 0;	/* 空行/注释 */
	}
	if (n != 2)
		return -EINVAL;
	return 1;
}


/* JSON 解析辅助：跳过空白。 */
static const char *json_skip_ws(const char *p)
{
	while (p && *p && isspace((unsigned char)*p))
		p++;
	return p;
}

/* 在 [obj, end) 内查找 "key" 后的冒号位置；返回冒号后的指针。 */
static const char *json_find_key(const char *obj, const char *end,
				 const char *key)
{
	char pattern[64];
	const char *p = obj;
	size_t plen;

	snprintf(pattern, sizeof(pattern), "\"%s\"", key);
	plen = strlen(pattern);

	while (p < end && (p = strstr(p, pattern)) != NULL) {
		const char *q;

		if (p >= end)
			break;
		q = json_skip_ws(p + plen);
		if (q < end && *q == ':')
			return q + 1;
		p += plen;
	}
	return NULL;
}

/* 读取 JSON 字符串值，支持常见转义；成功返回 1。 */
static int json_read_string(const char *p, const char *end, char *out,
			    size_t outlen)
{
	size_t n = 0;

	p = json_skip_ws(p);
	if (!p || p >= end || *p != '"')
		return -EINVAL;
	p++;

	while (p < end && *p != '"') {
		char c = *p++;

		if (c == '\\' && p < end) {
			c = *p++;
			switch (c) {
			case 'n':
				c = '\n';
				break;
			case 't':
				c = '\t';
				break;
			case 'r':
				c = '\r';
				break;
			case 'b':
				c = '\b';
				break;
			case 'f':
				c = '\f';
				break;
			default:
				break;
			}
		}
		if (n + 1 >= outlen)
			return -EINVAL;	/* 名字过长，拒绝截断 */
		out[n++] = c;
	}
	if (p >= end || *p != '"')
		return -EINVAL;
	out[n] = '\0';
	return 1;
}

/*
 * 解析 JSON 端口映射中的第 index 个对象。
 *
 * 说明：
 *   - 只实现本项目需要的固定 schema，不引入 JSON 库；
 *   - 扫描 "ports" 数组，逐个提取 {} 对象；
 *   - 字符串内的 { } [ ] 通过 in_string 状态跳过。
 */
int vpp_sdk_port_map_parse_json(const char *json, int index,
				char *linux_name, size_t linux_len,
				char *vpp_name, size_t vpp_len)
{
	const char *p, *end, *ports;
	int idx = 0;

	if (!json || index < 0 || !linux_name || !linux_len || !vpp_name ||
	    !vpp_len)
		return -EINVAL;

	end = json + strlen(json);
	ports = strstr(json, "\"ports\"");
	if (ports) {
		p = strchr(ports, '[');
		if (!p)
			return -EINVAL;
	} else {
		p = json_skip_ws(json);
		if (p >= end || *p != '[')
			return 0;	/* 没有 ports 数组：视为空 */
	}
	p++;

	for (;;) {
		const char *obj, *obj_end, *v;
		int depth = 0;
		bool in_string = false, escape = false;
		int rc;

		p = json_skip_ws(p);
		if (p >= end)
			return -EINVAL;
		if (*p == ']')
			return 0;
		if (*p != '{')
			return -EINVAL;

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
			return -EINVAL;
		obj_end = p;

		if (idx == index) {
			v = json_find_key(obj, obj_end, "ifname");
			if (!v)
				v = json_find_key(obj, obj_end, "linux");
			if (!v)
				v = json_find_key(obj, obj_end, "linux_name");
			if (!v)
				return -EINVAL;
			rc = json_read_string(v, obj_end, linux_name,
					      linux_len);
			if (rc < 0)
				return rc;

			v = json_find_key(obj, obj_end, "vpp_name");
			if (!v)
				v = json_find_key(obj, obj_end, "vpp");
			if (!v)
				return -EINVAL;
			return json_read_string(v, obj_end, vpp_name, vpp_len);
		}

		idx++;
		p = json_skip_ws(p);
		if (p < end && *p == ',') {
			p++;
			continue;
		}
		if (p < end && *p == ']')
			return 0;
		return -EINVAL;
	}
}
