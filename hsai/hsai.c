// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSAI 后端调度层。
 *
 * 职责：
 *   - 对上层（hsl/）暴露与后端无关的 hsai_* 接口；
 *   - 在内部把调用分派到具体后端实现；
 *   - 统一错误码转换（后端负 errno -> HSAI_STATUS_*）。
 *
 * 当前后端：
 *   - VPP（默认）：hsai_vpp_vlan_*，见 hsai/hsai_vpp_vlan.c；
 *   - CTC：预留，后续在 hsai/ 下新增 hsai_ctc_*.c 并在此选择。
 *
 * 后端选择方式：
 *   - 编译期：-DHSL_USE_VPP_SDK 启用 VPP 后端（当前唯一实现）；
 *   - 运行期：环境变量 HSAI_BACKEND=vpp|ctc 可覆盖，便于同二进制切换。
 *
 * 为什么不在 hsl/ 里直接选后端：
 *   hsl/ 是通用行为层，不应包含任何厂商头文件或编译开关；后端差异
 *   全部收敛在 hsai/ 目录内。
 */

#include "hsai/hsai.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "hsai/hsai_vpp_vlan.h"

/* 当前后端标识。 */
enum hsai_backend {
	HSAI_BACKEND_NONE = 0,
	HSAI_BACKEND_VPP,
	HSAI_BACKEND_CTC,
};

static enum hsai_backend hsai_selected = HSAI_BACKEND_NONE;

/*
 * 解析运行期后端选择。
 *
 * 规则：
 *   - HSAI_BACKEND=ctc 时选择 CTC（未实现，返回 NONE）；
 *   - HSAI_BACKEND=vpp 或未设置时选择 VPP；
 *   - VPP 后端未编译进来时也返回 NONE，由上层回退。
 */
static enum hsai_backend hsai_pick_backend(void)
{
	const char *env = getenv("HSAI_BACKEND");

	if (env && strcmp(env, "ctc") == 0)
		return HSAI_BACKEND_CTC;
#ifdef HSL_USE_VPP_SDK
	return HSAI_BACKEND_VPP;
#else
	return HSAI_BACKEND_NONE;
#endif
}

static enum hsai_backend hsai_backend(void)
{
	if (hsai_selected == HSAI_BACKEND_NONE)
		hsai_selected = hsai_pick_backend();
	return hsai_selected;
}

const char *hsai_backend_name(void)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return "vpp";
	case HSAI_BACKEND_CTC:
		return "ctc";
	default:
		return "none";
	}
}

bool hsai_backend_available(void)
{
	if (hsai_backend() != HSAI_BACKEND_VPP)
		return false;
	return hsai_vpp_ready() == 0;
}

/*
 * 把后端返回的负 errno 统一成 HSAI_STATUS_*。
 *
 * 约定：
 *   -ENODEV  -> NOTSUP（后端不可用，上层可回退）
 *   -EINVAL  -> INVALID
 *   -EEXIST  -> EXIST
 *   -ENOENT  -> NOT_EXIST
 *   其他负值 -> SDK
 */
static int hsai_map_rc(int rc)
{
	if (rc == 0)
		return HSAI_STATUS_OK;
	switch (rc) {
	case -ENODEV:
		return HSAI_STATUS_NOTSUP;
	case -EINVAL:
		return HSAI_STATUS_INVALID;
	case -EEXIST:
		return HSAI_STATUS_EXIST;
	case -ENOENT:
		return HSAI_STATUS_NOT_EXIST;
	default:
		return HSAI_STATUS_SDK;
	}
}

int hsai_vlan_create(uint16_t vlan)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_create(vlan));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_delete(uint16_t vlan)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_delete(vlan));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_port_apply(uint32_t ifindex, bool enabled, bool trunk,
			 uint16_t access_vlan, uint16_t native_vlan,
			 const uint8_t *allow_map)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_port_apply(
			ifindex, enabled, trunk, access_vlan, native_vlan,
			allow_map));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}

int hsai_vlan_probe(uint16_t vlan, bool *exists, bool *owned)
{
	switch (hsai_backend()) {
	case HSAI_BACKEND_VPP:
		return hsai_map_rc(hsai_vpp_vlan_probe(vlan, exists, owned));
	default:
		return HSAI_STATUS_NOTSUP;
	}
}
