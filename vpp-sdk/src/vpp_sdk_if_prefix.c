/*
 * vpp_sdk_if_prefix.c - if 模块的纯逻辑工具：地址文本 <-> 前缀。
 *
 * 为什么单独成文件：
 *   - 这部分不接触 vapi，可被单元测试直接链接；
 *   - vpp_sdk_if.c 里的 binary API 封装依赖它，但测试不需要 VPP 运行时。
 *
 * 支持的格式：
 *   IPv4: "10.0.0.1/24"、"10.0.0.1"（默认 /32）
 *   IPv6: "2001:db8::1/64"、"::1"（默认 /128）
 *
 * 不支持：主机名、带 zone 的 "%eth0"、非规格化写法（如 010.0.0.1）。
 */
#include "vpp_sdk_if.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * 解析文本前缀。
 *
 * 实现说明：
 *   - 先按 '/' 切出地址和长度；
 *   - 用 inet_pton(AF_INET) 判断是否为 IPv4；失败再试 AF_INET6；
 *   - 长度缺省时：IPv4 用 32，IPv6 用 128；
 *   - 长度越界直接报 -EINVAL，不做静默截断。
 */
int vpp_sdk_if_parse_prefix(const char *text, struct vpp_sdk_if_prefix *out)
{
	char addr_part[64];
	const char *slash;
	size_t addr_len;
	long plen = -1;
	char *end = NULL;

	if (!text || !out)
		return -EINVAL;

	memset(out, 0, sizeof(*out));

	slash = strchr(text, '/');
	addr_len = slash ? (size_t)(slash - text) : strlen(text);
	if (addr_len == 0 || addr_len >= sizeof(addr_part))
		return -EINVAL;
	memcpy(addr_part, text, addr_len);
	addr_part[addr_len] = '\0';

	if (slash) {
		errno = 0;
		plen = strtol(slash + 1, &end, 10);
		if (errno || end == slash + 1 || *end != '\0')
			return -EINVAL;
	}

	/* 先尝试 IPv4：点分十进制。 */
	if (inet_pton(AF_INET, addr_part, out->addr) == 1) {
		out->af = 0;
		if (plen < 0)
			plen = 32;
		if (plen > 32)
			return -EINVAL;
		out->len = (uint8_t)plen;
		return 0;
	}

	/* 再尝试 IPv6。 */
	memset(out->addr, 0, sizeof(out->addr));
	if (inet_pton(AF_INET6, addr_part, out->addr) == 1) {
		out->af = 1;
		if (plen < 0)
			plen = 128;
		if (plen > 128)
			return -EINVAL;
		out->len = (uint8_t)plen;
		return 0;
	}

	return -EINVAL;
}

/*
 * 前缀 -> 文本。
 *
 * 输出示例："10.0.0.1/24"、"2001:db8::1/64"。
 * 缓冲区不足时返回 -1 并保证 buf 以 0 结尾。
 */
int vpp_sdk_if_format_prefix(const struct vpp_sdk_if_prefix *pfx, char *buf,
			     size_t len)
{
	char tmp[INET6_ADDRSTRLEN];
	int n;

	if (!pfx || !buf || len == 0)
		return -1;

	if (pfx->af == 0) {
		if (!inet_ntop(AF_INET, pfx->addr, tmp, sizeof(tmp)))
			return -1;
		n = snprintf(buf, len, "%s/%u", tmp, pfx->len);
	} else {
		if (!inet_ntop(AF_INET6, pfx->addr, tmp, sizeof(tmp)))
			return -1;
		n = snprintf(buf, len, "%s/%u", tmp, pfx->len);
	}

	if (n < 0 || (size_t)n >= len) {
		buf[0] = '\0';
		return -1;
	}
	return n;
}
