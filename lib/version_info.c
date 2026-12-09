// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Product version information for show version.
 */

#include <zebra.h>

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "json.h"
#include "log.h"
#include "version_info.h"

/*
 * 选择产品信息文件：
 *   1) FRR_VERSION_INFO_FILE 环境变量；
 *   2) /etc/frr/port-mapping.json（安装后按板型生成）；
 *   3) 板型模板 /usr/share/frr[/xnt_app]/hsai/port-mapping.json。
 *
 * 这样在只有共享库、没有安装配置的实验容器里，show version 也能
 * 显示正确的 hardware_model（VPP 版型为 docker-vpp）。
 */
static const char *frr_version_info_path(void)
{
	const char *env = getenv(FRR_VERSION_INFO_ENV);

	if (env && env[0])
		return env;

	if (access(FRR_VERSION_INFO_FILE, R_OK) == 0)
		return FRR_VERSION_INFO_FILE;

	if (access(FRR_VERSION_INFO_TPL, R_OK) == 0)
		return FRR_VERSION_INFO_TPL;

	return FRR_VERSION_INFO_FILE;
}

static void frr_version_info_copy(struct json_object *root, const char *key,
				  char *dst, size_t len)
{
	struct json_object *value = NULL;
	const char *str;

	if (!root || !json_object_object_get_ex(root, key, &value))
		return;

	str = json_object_get_string(value);
	if (str && str[0])
		snprintf(dst, len, "%s", str);
}

void frr_version_info_load(struct frr_version_info *info)
{
	const char *path = frr_version_info_path();
	struct json_object *root;

	if (!info)
		return;

	snprintf(info->company, sizeof(info->company), "%s",
		 FRR_VERSION_INFO_COMPANY_DEFAULT);
	snprintf(info->software_version, sizeof(info->software_version), "%s",
		 FRR_VERSION_INFO_SOFTWARE_VERSION_DEFAULT);
	snprintf(info->hardware_model, sizeof(info->hardware_model), "%s",
		 FRR_VERSION_INFO_HARDWARE_MODEL_DEFAULT);

	root = json_object_from_file(path);
	if (!root) {
		zlog_debug("VERSION-INFO: cannot read %s, using defaults", path);
		return;
	}

	frr_version_info_copy(root, "company", info->company,
			      sizeof(info->company));
	frr_version_info_copy(root, "software_version", info->software_version,
			      sizeof(info->software_version));
	frr_version_info_copy(root, "hardware_model", info->hardware_model,
			      sizeof(info->hardware_model));

	json_object_put(root);
}

bool frr_system_boot_uptime(uint64_t *seconds)
{
#ifdef CLOCK_BOOTTIME
	struct timespec ts;

	if (clock_gettime(CLOCK_BOOTTIME, &ts) == 0) {
		*seconds = (uint64_t)ts.tv_sec;
		return true;
	}
#endif

	FILE *fp = fopen("/proc/uptime", "r");
	double uptime;

	if (!fp)
		return false;

	if (fscanf(fp, "%lf", &uptime) != 1) {
		fclose(fp);
		return false;
	}
	fclose(fp);
	*seconds = (uint64_t)uptime;
	return true;
}

void frr_format_uptime(uint64_t seconds, char *buf, size_t len)
{
	uint64_t days = seconds / 86400;
	uint64_t hours = (seconds % 86400) / 3600;
	uint64_t minutes = (seconds % 3600) / 60;

	snprintf(buf, len, "%llu days, %llu hours, %llu minutes",
		 (unsigned long long)days, (unsigned long long)hours,
		 (unsigned long long)minutes);
}

void frr_format_boot_time(uint64_t uptime_seconds, char *buf, size_t len)
{
	time_t now = time(NULL);
	time_t boot = now - (time_t)uptime_seconds;
	struct tm tm;

	if (!localtime_r(&boot, &tm)) {
		snprintf(buf, len, "unknown");
		return;
	}

	if (strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm) == 0)
		snprintf(buf, len, "unknown");
}
