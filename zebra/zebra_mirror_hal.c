// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra port mirroring HAL: program tc clsact/matchall/mirred.
 *
 * This is intentionally kept in a separate file from the switch HAL so the
 * mirror logic can be replaced by a netlink/ASIC backend later without
 * touching the CLI or northbound code.
 */

#include <zebra.h>

#include <sys/wait.h>
#include <unistd.h>

#include "json.h"
#include "log.h"
#include "vrf.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_mirror.h"

#define MIRROR_TC_CANDIDATES "/usr/sbin/tc", "/sbin/tc", "/usr/bin/tc", "tc"
#define MIRROR_IP_CANDIDATES "/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip", "ip"

static const char *mirror_find_tool(const char *const *candidates, size_t n)
{
	for (size_t i = 0; i < n; i++)
		if (candidates[i][0] == '/' && access(candidates[i], X_OK) == 0)
			return candidates[i];

	return candidates[n - 1];
}

static const char *mirror_tc(void)
{
	static const char *const candidates[] = {MIRROR_TC_CANDIDATES};
	static const char *tc;

	if (!tc)
		tc = mirror_find_tool(candidates,
				      sizeof(candidates) / sizeof(candidates[0]));
	return tc;
}

static const char *mirror_ip(void)
{
	static const char *const candidates[] = {MIRROR_IP_CANDIDATES};
	static const char *ip;

	if (!ip)
		ip = mirror_find_tool(candidates,
				      sizeof(candidates) / sizeof(candidates[0]));
	return ip;
}

static bool mirror_name_ok(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return false;

	len = strlen(name);
	if (len >= IFNAMSIZ)
		return false;

	for (size_t i = 0; i < len; i++) {
		unsigned char c = name[i];

		if (!(isalnum(c) || c == '_' || c == '-' || c == '.'))
			return false;
	}

	return true;
}

static int mirror_run(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;
	int ret;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	if (IS_ZEBRA_DEBUG_MIRROR)
		zlog_debug("MIRROR-HAL: %s", cmd);

	ret = system(cmd);
	if (ret == -1)
		return -errno;
	if (!WIFEXITED(ret))
		return -EIO;

	return WEXITSTATUS(ret);
}

static int mirror_read_cmd(const char *fmt, char *buf, size_t len, ...)
{
	char cmd[1024];
	va_list ap;
	FILE *fp;
	size_t used = 0;
	int ret;

	va_start(ap, len);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	if (IS_ZEBRA_DEBUG_MIRROR)
		zlog_debug("MIRROR-HAL: %s", cmd);

	fp = popen(cmd, "r");
	if (!fp)
		return -errno;

	while (used + 1 < len) {
		size_t n = fread(buf + used, 1, len - used - 1, fp);

		if (n == 0)
			break;
		used += n;
	}
	buf[used] = '\0';

	ret = pclose(fp);
	if (ret == -1)
		return -errno;
	if (!WIFEXITED(ret))
		return -EIO;

	return WEXITSTATUS(ret);
}

int zebra_mirror_hal_clsact_ensure(const char *ifname)
{
	if (!mirror_name_ok(ifname))
		return -EINVAL;

	/* Adding an existing clsact returns an error; that is fine. */
	(void)mirror_run("%s qdisc add dev %s clsact >/dev/null 2>&1",
			 mirror_tc(), ifname);

	return 0;
}

int zebra_mirror_hal_filter_add(const char *ifname, bool ingress,
				uint16_t pref, const char *dest)
{
	const char *dir = ingress ? "ingress" : "egress";

	if (!mirror_name_ok(ifname) || !mirror_name_ok(dest))
		return -EINVAL;

	/*
	 * Delete first so re-applying a session is idempotent and a destination
	 * change cannot leave two filters with the same pref.
	 */
	(void)mirror_run("%s filter del dev %s %s pref %u >/dev/null 2>&1",
			 mirror_tc(), ifname, dir, pref);

	return mirror_run(
		"%s filter add dev %s %s protocol all pref %u matchall action mirred egress mirror dev %s",
		mirror_tc(), ifname, dir, pref, dest);
}

int zebra_mirror_hal_filter_del(const char *ifname, bool ingress, uint16_t pref)
{
	const char *dir = ingress ? "ingress" : "egress";

	if (!mirror_name_ok(ifname))
		return -EINVAL;

	return mirror_run("%s filter del dev %s %s pref %u >/dev/null 2>&1",
			  mirror_tc(), ifname, dir, pref);
}

int zebra_mirror_hal_nomaster(const char *ifname)
{
	if (!mirror_name_ok(ifname))
		return -EINVAL;

	return mirror_run("%s link set dev %s nomaster >/dev/null 2>&1",
			  mirror_ip(), ifname);
}

static int mirror_stats_one(const char *json, uint16_t pref, uint64_t *packets,
			    uint64_t *bytes)
{
	struct json_object *root, *obj, *jpref, *opts, *actions, *action, *stats;
	struct json_object *jpkt, *jbytes;
	size_t count;
	int ret = -ENOENT;

	root = json_tokener_parse(json);
	if (!root)
		return -EINVAL;

	if (!json_object_is_type(root, json_type_array)) {
		json_object_put(root);
		return -EINVAL;
	}

	count = json_object_array_length(root);
	for (size_t i = 0; i < count; i++) {
		obj = json_object_array_get_idx(root, i);
		if (!obj || !json_object_is_type(obj, json_type_object))
			continue;
		if (!json_object_object_get_ex(obj, "pref", &jpref))
			continue;
		if (json_object_get_int(jpref) != (int)pref)
			continue;
		if (!json_object_object_get_ex(obj, "options", &opts))
			continue;
		if (!json_object_object_get_ex(opts, "actions", &actions))
			continue;
		if (!json_object_is_type(actions, json_type_array) ||
		    json_object_array_length(actions) == 0)
			continue;
		action = json_object_array_get_idx(actions, 0);
		if (!action ||
		    !json_object_object_get_ex(action, "stats", &stats))
			continue;
		if (!json_object_object_get_ex(stats, "packets", &jpkt) ||
		    !json_object_object_get_ex(stats, "bytes", &jbytes))
			continue;

		*packets = (uint64_t)json_object_get_int64(jpkt);
		*bytes = (uint64_t)json_object_get_int64(jbytes);
		ret = 0;
		break;
	}

	json_object_put(root);
	return ret;
}

int zebra_mirror_hal_stats(const char *ifname, bool ingress, uint16_t pref,
			   uint64_t *packets, uint64_t *bytes)
{
	char buf[128 * 1024];
	int ret;

	if (!mirror_name_ok(ifname) || !packets || !bytes)
		return -EINVAL;

	*packets = 0;
	*bytes = 0;

	ret = mirror_read_cmd("%s -j -s filter show dev %s %s", buf, sizeof(buf),
			      mirror_tc(), ifname,
			      ingress ? "ingress" : "egress");
	if (ret != 0)
		return -ENOENT;

	return mirror_stats_one(buf, pref, packets, bytes);
}

static void mirror_sweep_filter(const char *ifname, bool ingress)
{
	char buf[128 * 1024];
	struct json_object *root, *obj, *jpref;
	size_t count;

	if (mirror_read_cmd("%s -j filter show dev %s %s", buf, sizeof(buf),
			    mirror_tc(), ifname,
			    ingress ? "ingress" : "egress") != 0)
		return;

	root = json_tokener_parse(buf);
	if (!root || !json_object_is_type(root, json_type_array)) {
		if (root)
			json_object_put(root);
		return;
	}

	count = json_object_array_length(root);
	for (size_t i = 0; i < count; i++) {
		int pref;

		obj = json_object_array_get_idx(root, i);
		if (!obj || !json_object_is_type(obj, json_type_object))
			continue;
		if (!json_object_object_get_ex(obj, "pref", &jpref))
			continue;
		pref = json_object_get_int(jpref);
		if (pref < ZEBRA_MIRROR_PREF_BASE ||
		    pref > ZEBRA_MIRROR_PREF_MAX)
			continue;
		(void)zebra_mirror_hal_filter_del(ifname, ingress, pref);
	}
	json_object_put(root);
}

void zebra_mirror_hal_startup_sweep(void)
{
	struct vrf *vrf;
	struct interface *ifp;

	vrf = vrf_lookup_by_id(VRF_DEFAULT);
	if (!vrf)
		return;

	FOR_ALL_INTERFACES (vrf, ifp) {
		mirror_sweep_filter(ifp->name, true);
		mirror_sweep_filter(ifp->name, false);
	}
}
