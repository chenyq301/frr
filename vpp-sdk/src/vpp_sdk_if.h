/*
 * vpp_sdk_if.h - if 模块（port / subif / svi）的私有数据结构。
 *
 * 本头文件只在 src/ 内部使用，不对外暴露；公共 API 见 include/vpp_sdk.h。
 *
 * 设计要点（对应 ~/opencode/vpp-sdk/if/01-方案设计.md）：
 *   1. 三个模块的“逻辑键”分别是：
 *        port  : Linux 接口名（如 to-h1）
 *        subif : (父口 Linux 名, sub_id)
 *        svi   : VLAN（1..4094）
 *      VPP 的 sw_if_index 只作为缓存，VPP 重启后可能变化，必须能按
 *      逻辑名重新解析。
 *   2. 影子表只缓存“索引”和“是否已下发”，不做完整 desired 状态；
 *      重连后的重建仍由 vpp_sdk_desired / reconcile 负责。
 *   3. 所有结构体都不能包含 vapi 类型，保证可以被单元测试包含。
 */
#ifndef VPP_SDK_IF_H
#define VPP_SDK_IF_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

#include "vpp_sdk.h"

/* 影子表容量：端口与映射表同量级，子接口按端口×每口上限。 */
#define VPP_SDK_IF_MAX_PORTS 128
#define VPP_SDK_IF_MAX_SUBIF 512
#define VPP_SDK_IF_MAX_SVI 512
/* 单个父口下最多缓存的子接口数（用于反查）。 */
#define VPP_SDK_IF_SUBIF_PER_PORT 32

/*
 * 子接口影子项。
 *
 * 用途：
 *   - 创建成功后缓存 sw_if_index，重复 create 直接返回；
 *   - 删除时按 (parent, sub_id) 找到索引，避免再 dump。
 */
struct vpp_sdk_if_subif_shadow {
	bool used;
	char parent_name[IFNAMSIZ];	/* 父口 Linux 名 */
	uint32_t parent_sw_if_index;	/* 父口索引（缓存） */
	uint32_t sub_id;
	uint8_t tag_mode;		/* enum vpp_sdk_subif_tag_mode */
	uint16_t outer_vid;
	uint16_t inner_vid;
	uint32_t sw_if_index;		/* 子接口索引 */
};

/*
 * SVI 影子项。
 *
 * 用途：
 *   - 记录 VLAN -> BVI 索引，避免每次 svi 操作都 dump BD；
 *   - 记录 BVI 是否已加入 BD 的 BVI 角色（重复 create 幂等）。
 */
struct vpp_sdk_if_svi_shadow {
	bool used;
	uint16_t vlan;
	uint32_t bvi_sw_if_index;
	bool bvi_in_bd;
};

/*
 * 端口影子项（供 port_get/dump 填充 is_l2/bd_id）。
 *
 * 说明：
 *   - port-create 成功的端口记录一次；
 *   - VPP 重启后索引会变化，需按 Linux 名重新绑定。
 */
struct vpp_sdk_if_port_shadow {
	bool used;
	char linux_name[IFNAMSIZ];
	uint32_t sw_if_index;
	uint32_t mtu;			/* 最近一次设置的 MTU */
	bool admin_up;
};

/* 影子表整体。 */
struct vpp_sdk_if_shadow {
	struct vpp_sdk_if_port_shadow port[VPP_SDK_IF_MAX_PORTS];
	int nport;
	struct vpp_sdk_if_subif_shadow subif[VPP_SDK_IF_MAX_SUBIF];
	int nsubif;
	struct vpp_sdk_if_svi_shadow svi[VPP_SDK_IF_MAX_SVI];
	int nsvi;
};

/* 分配（首次使用时懒分配）并返回影子表；分配失败返回 NULL。 */
struct vpp_sdk_if_shadow *vpp_sdk_if_shadow_get(void);
/* 清空影子表（VPP 重启/重连/回滚时调用）。 */
void vpp_sdk_if_shadow_reset(void);

/* 端口影子：查找 / 分配（按 Linux 名）。 */
struct vpp_sdk_if_port_shadow *vpp_sdk_if_port_shadow_find(const char *name);
struct vpp_sdk_if_port_shadow *vpp_sdk_if_port_shadow_alloc(const char *name);
void vpp_sdk_if_port_shadow_free(struct vpp_sdk_if_port_shadow *s);

/* 子接口影子：查找 / 分配（按 parent_name + sub_id）。 */
struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_find(const char *parent_name, uint32_t sub_id);
struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_alloc(const char *parent_name, uint32_t sub_id);
/* 按子接口 sw_if_index 反查；找不到返回 NULL。 */
struct vpp_sdk_if_subif_shadow *
vpp_sdk_if_subif_shadow_by_index(uint32_t sw_if_index);
/* 释放一个影子项（used=false）。 */
void vpp_sdk_if_subif_shadow_free(struct vpp_sdk_if_subif_shadow *s);
/* 释放某父口下的全部子接口影子。 */
void vpp_sdk_if_subif_shadow_free_parent(const char *parent_name);

/* SVI 影子：查找 / 分配。 */
struct vpp_sdk_if_svi_shadow *vpp_sdk_if_svi_shadow_find(uint16_t vlan);
struct vpp_sdk_if_svi_shadow *vpp_sdk_if_svi_shadow_alloc(uint16_t vlan);
void vpp_sdk_if_svi_shadow_free(struct vpp_sdk_if_svi_shadow *s);

/* 把 "a.b.c.d/len" 或 "x:x::x/len" 解析成 VPP 前缀（内部使用）。 */
struct vpp_sdk_if_prefix {
	uint8_t af;		/* 0 = IPv4，1 = IPv6 */
	uint8_t len;
	uint8_t addr[16];	/* IPv4 只用前 4 字节 */
};

/* 内部实现使用的短名字（与 vpp_sdk_if_vapi.h 声明一致）。 */
typedef struct vpp_sdk_if_prefix vpp_if_prefix;

/*
 * 文本地址 -> 前缀。
 * @return 0 成功；-EINVAL 格式错误。
 */
int vpp_sdk_if_parse_prefix(const char *text, struct vpp_sdk_if_prefix *out);

/*
 * 前缀 -> 文本（"a.b.c.d/len"）。
 * @return 写入的字符数（不含结尾 0）。
 */
int vpp_sdk_if_format_prefix(const struct vpp_sdk_if_prefix *pfx, char *buf,
			     size_t len);

#endif /* VPP_SDK_IF_H */
