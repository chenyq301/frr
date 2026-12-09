/*
 * mock_vpp_sdk.h - mock 后端对外声明（仅测试使用）。
 */
#ifndef MOCK_VPP_SDK_H
#define MOCK_VPP_SDK_H

#include <stdbool.h>
#include <stdint.h>

#define MOCK_MAX_CALLS 256

/* 一次 mock 调用记录。 */
struct mock_call {
	const char *op;		/* 操作名 */
	int a;			/* 主参数 */
	int b;			/* 次参数 */
	int c;			/* 附加参数 */
};

/* mock 全局状态。 */
struct mock_state {
	bool ready;
	int create_fail;
	int mtu_fail;
	int up_fail;
	int l2_fail;
	int l2_fail_at;		/* 1-based set_l2_bridge call number to fail; 0=all */
	int l2_calls;		/* set_l2_bridge 调用计数 */
	int lookup_fail;
	int pvid_fail;		/* 模拟 sw_interface_set_pvid 失败 */
	bool parent_down_strict;	/* 模拟 VPP_SDK_PARENT_DOWN_STRICT=1 */
	uint32_t next_index;

	/* laguard mock：记录最近一次下发的 enabled/actions 与调用次数。 */
	int lag_calls;
	int lag_last_enabled[27];
	uint16_t lag_last_actions[27];

	struct mock_call calls[MOCK_MAX_CALLS];
	int ncalls;
	char last_error[256];
};

extern struct mock_state mock;

void mock_reset(void);

/* 预置 eth0..eth9 端口映射（laguard 单元测试用）。 */
void mock_lag_setup_ports(void);

/* laguard mock 访问器（避免测试直接依赖 mock 内部结构体名）。 */
extern int mock_lag_calls;
extern int mock_lag_last_enabled[27];
int mock_count(const char *op);
const struct mock_call *mock_get(const char *op, int n);

#endif /* MOCK_VPP_SDK_H */
