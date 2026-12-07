// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Render port-mapping interfaces in mgmtd's running-config output.
 */

#include <zebra.h>

#include <ctype.h>
#include <errno.h>
#include <net/if.h>

#include "log.h"
#include "northbound.h"
#include "vty.h"
#include "yang.h"

#include "mgmtd/mgmt_port_map.h"

#define MGMT_PORT_MAP_FILE "/etc/frr/port-mapping.json"
#define MGMT_PORT_MAP_MAX 128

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

static void parse_quoted(char *s, char *out, size_t out_len)
{
	char *start;
	char *end;
	size_t n;

	if (!s || !out || !out_len)
		return;
	out[0] = '\0';
	start = strchr(s, '"');
	if (!start)
		return;
	start++;
	end = strchr(start, '"');
	if (!end)
		return;
	n = (size_t)(end - start);
	if (n >= out_len)
		n = out_len - 1;
	memcpy(out, start, n);
	out[n] = '\0';
}

static bool name_seen(char seen[][IFNAMSIZ], size_t count, const char *name)
{
	for (size_t i = 0; i < count; i++)
		if (!strcmp(seen[i], name))
			return true;
	return false;
}

void mgmt_port_map_config_write(struct vty *vty)
{
	FILE *fp;
	long size;
	char *buf;
	char *p;
	char seen[MGMT_PORT_MAP_MAX][IFNAMSIZ] = {};
	size_t seen_count = 0;

	if (!vty || !running_config || !running_config->dnode)
		return;

	fp = fopen(MGMT_PORT_MAP_FILE, "r");
	if (!fp) {
		zlog_debug("PORT-MAP: cannot open %s: %s", MGMT_PORT_MAP_FILE,
			   strerror(errno));
		return;
	}
	if (fseek(fp, 0, SEEK_END) != 0) {
		fclose(fp);
		return;
	}
	size = ftell(fp);
	if (size < 0 || size > (1 << 20)) {
		fclose(fp);
		return;
	}
	rewind(fp);
	buf = calloc(1, (size_t)size + 1);
	if (!buf) {
		fclose(fp);
		return;
	}
	if (fread(buf, 1, (size_t)size, fp) != (size_t)size) {
		free(buf);
		fclose(fp);
		return;
	}
	fclose(fp);

	for (p = buf; (p = strstr(p, "\"logic_port\"")) != NULL; p++) {
		char name[IFNAMSIZ] = "";
		char xpath[XPATH_MAXLEN];
		char *logic_val = json_value_after(p, "\"logic_port\"");
		char *ifindex_key;
		char *ifindex_val;
		char *name_key;
		uint32_t ifindex = 0;
		bool have_ifindex = false;

		if (!logic_val)
			break;

		ifindex_key = strstr(logic_val, "\"ifindex\"");
		if (ifindex_key) {
			ifindex_val = json_value_after(ifindex_key, "\"ifindex\"");
			if (ifindex_val &&
			    parse_dec_u32(ifindex_val, &ifindex))
				have_ifindex = true;
		}

		name_key = strstr(logic_val, "\"name\"");
		if (name_key) {
			char *colon = strchr(name_key, ':');

			if (colon)
				parse_quoted(colon, name, sizeof(name));
		}

		if (!name[0] && have_ifindex) {
			if (!if_indextoname(ifindex, name))
				snprintf(name, sizeof(name), "if%u", ifindex);
		}

		if (!name[0] || if_nametoindex(name) == 0)
			continue;
		if (name_seen(seen, seen_count, name))
			continue;
		if (seen_count < MGMT_PORT_MAP_MAX)
			snprintf(seen[seen_count++], IFNAMSIZ, "%s", name);

		snprintf(xpath, sizeof(xpath),
			 "/frr-interface:lib/interface[name='%s']", name);
		if (yang_dnode_exists(running_config->dnode, xpath))
			continue;

		vty_out(vty, "!\n");
		vty_out(vty, "interface %s\n", name);
		vty_out(vty, "exit\n");
	}

	free(buf);
}
