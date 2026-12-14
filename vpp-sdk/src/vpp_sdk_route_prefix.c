/*
 * vpp_sdk_route_prefix.c - route 模块的纯逻辑工具：地址文本 <-> 前缀。
 *
 * 为什么单独成文件：
 *   - 这部分不接触 vapi，可被单元测试直接链接（tests/test_route.c）；
 *   - vpp_sdk_route.c 的 binary API 封装依赖它，但测试不需要 VPP 运行时。
 *
 * 与其他模块的关系：
 *   - if 模块的 vpp_sdk_if_parse_prefix() 允许主机位非 0（接口地址需要）；
 *   - 本文件用于"路由前缀"，额外要求主机位为 0，避免 VPP 静默归一
 *     导致用户误以为配置生效的是另一个前缀。
 */
#include "vpp_sdk_route.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * 前 len 位之外是否有 1（即主机位是否非 0）。
 *
 * 实现：逐字节检查。
 *   - 完整字节（idx < len/8）：必须为 0；
 *   - 跨字节（idx == len/8 且 len%8 != 0）：低 (8-len%8) 位必须为 0；
 *   - 之后的字节：必须为 0。
 */
static bool prefix_has_host_bits(const uint8_t *addr, uint8_t len,
				  size_t total)
{
	size_t whole = len / 8;
	uint8_t rem = len % 8;
	size_t i;

	for (i = whole; i < total; i++) {
		uint8_t b = addr[i];

		if (i == whole && rem) {
			/* 掩码未覆盖的低位必须为 0。 */
			if (b & (uint8_t)(0xffu >> rem))
				return true;
			continue;
		}
		if (b)
			return true;
	}
	return false;
}

/*
 * 解析前缀文本，并要求主机位为 0。
 *
 * 流程：
 *   1) 按 '/' 切分；无 '/' 时按主机路由（IPv4 /32、IPv6 /128）；
 *   2) 先试 IPv4（点分十进制），再试 IPv6；
 *   3) 校验长度范围；
 *   4) 校验主机位（关键差异点，见文件头说明）。
 */
int vpp_route_parse_prefix(const char *text, struct vpp_route_addr *out)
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
		if (errno || end == slash + 1 || *end != '\0' || plen < 0)
			return -EINVAL;
	}

	/* 先尝试 IPv4。 */
	if (inet_pton(AF_INET, addr_part, out->addr) == 1) {
		out->af = VPP_ROUTE_AF4;
		if (plen < 0)
			plen = 32;
		if (plen > 32)
			return -EINVAL;
		out->len = (uint8_t)plen;
		if (prefix_has_host_bits(out->addr, out->len, 4))
			return -EINVAL;
		return 0;
	}

	/* 再尝试 IPv6。 */
	memset(out->addr, 0, sizeof(out->addr));
	if (inet_pton(AF_INET6, addr_part, out->addr) == 1) {
		out->af = VPP_ROUTE_AF6;
		if (plen < 0)
			plen = 128;
		if (plen > 128)
			return -EINVAL;
		out->len = (uint8_t)plen;
		if (prefix_has_host_bits(out->addr, out->len, 16))
			return -EINVAL;
		return 0;
	}

	return -EINVAL;
}

/*
 * 解析单个地址（不带 '/'）。
 *
 * 注意：这里**不**做主机位校验——下一跳/邻居地址天然可以是非 0 主机位。
 * 若文本里带了 '/'，直接拒绝（调用方用错函数时尽早暴露）。
 */
int vpp_route_parse_addr(const char *text, bool ipv6,
			 struct vpp_route_addr *out)
{
	if (!text || !out)
		return -EINVAL;
	if (strchr(text, '/'))
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	out->af = ipv6 ? VPP_ROUTE_AF6 : VPP_ROUTE_AF4;

	if (inet_pton(ipv6 ? AF_INET6 : AF_INET, text, out->addr) != 1)
		return -EINVAL;

	out->len = ipv6 ? 128 : 32;
	return 0;
}

/* 前缀 -> 文本。IPv4 输出 "a.b.c.d/len"，IPv6 输出 "x:x::x/len"。 */
int vpp_route_format_prefix(const struct vpp_route_addr *a, char *buf,
			    size_t buflen)
{
	char addr[64];
	int n;

	if (!a || !buf || !buflen)
		return -EINVAL;

	if (!inet_ntop(a->af == VPP_ROUTE_AF6 ? AF_INET6 : AF_INET, a->addr,
		       addr, sizeof(addr)))
		return -EINVAL;

	n = snprintf(buf, buflen, "%s/%u", addr, a->len);
	if (n < 0 || (size_t)n >= buflen)
		return -1;
	return n;
}

/* 单地址 -> 文本（不带长度）。 */
int vpp_route_format_addr(bool ipv6, const uint8_t addr[16], char *buf,
			  size_t buflen)
{
	if (!addr || !buf || !buflen)
		return -EINVAL;

	if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, addr, buf, buflen))
		return -EINVAL;
	return (int)strlen(buf);
}

/* 地址比较：按 AF 决定比较字节数（IPv4 只比 4 字节）。 */
bool vpp_route_addr_equal(const struct vpp_route_addr *a,
			  const struct vpp_route_addr *b)
{
	size_t n;

	if (!a || !b || a->af != b->af)
		return false;
	n = a->af == VPP_ROUTE_AF6 ? 16 : 4;
	return memcmp(a->addr, b->addr, n) == 0;
}
