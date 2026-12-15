# libvppsdk.so 构建文件。
#
# 设计说明：
#   - VPP_ROOT 必须指向与目标 VPP 二进制同版本的安装树：
#       ~/vpp/code/vpp-26.10/build-root/install-vpp-native/vpp
#   - include 路径必须是安装树的 include 根目录，而不是 include/vapi：
#     vapi/vapi.h 还会包含 <vppinfra/types.h>、<vlibapi/api_types.h>、
#     <svm/queue.h>，这些都在 include/ 下。
#   - 本库只链接 VPP 的客户端库：
#       libvapiclient（vapi_* 传输层）+ libvppinfra（基础类型/工具）
#     libvlibapi/libsvm 由 libvapiclient 的 DT_NEEDED 带入，无需重复链接。
#     不链接 libvlib/libvnet（那是 VPP 进程内插件用的）。
#
# 典型用法（在 vpp-build:24.04 容器内，安装树挂到 /vpp）：
#   make VPP_ROOT=/vpp
#   make VPP_ROOT=/vpp test
VPP_ROOT ?= /vpp
CC       ?= cc

# -fPIC：生成位置无关代码，供 zebra 动态加载；
# -Wall/-Wextra：保持与 VPP/FRR 代码相近的告警级别；
# -Wno-unused-parameter：vapi 回调里有未使用的 ctx/is_last 参数。
CFLAGS   ?= -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter -pthread
# VPP_API_INCLUDE：VPP 生成的 vapi 头目录。
#   安装树里通常有 include/vapi；若安装树不完整，用 CMakeFiles/vpp-api。
#   两者必须与目标 VPP 二进制同版本（26.10），不要混用 24.04 归档。
VPP_API_INCLUDE ?= $(VPP_ROOT)/include
INCLUDES  = -Iinclude -I$(VPP_ROOT)/include -I$(VPP_API_INCLUDE)

# 运行时 rpath：默认测试容器的 VPP 安装路径；打包时可用
# VPP_LIB_DIR=/usr/lib/x86_64-linux-gnu 覆盖，避免写死 /opt/vpp。
VPP_LIB_DIR ?= /opt/vpp/lib/x86_64-linux-gnu

# SONAME 带主版本，允许后续 ABI 升级时并存。
SONAME    = libvppsdk.so.1

# -shared：生成 libvppsdk.so；
# -rpath-link：链接时解析 libvapiclient 的间接依赖；
# -rpath：运行时在测试容器中从 VPP_LIB_DIR 找 VPP 库。
LDFLAGS   = -shared -pthread -L$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-rpath-link,$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-soname,$(SONAME) \
            -Wl,-rpath,$(VPP_LIB_DIR)

# 客户端库顺序：先 vapiclient，再它的依赖。
# stats 模块需要 libvppapiclient（含 stat_segment_* 符号）；
# libvapiclient 只有 vapi_*，不含 stats。
LDLIBS    = -lvppapiclient -lvapiclient -lvppinfra

# srcpolicy 后端：默认编入 sgcore vapi 后端（正式纳入 SDK 编译）。
#   - sgcore.api.vapi.h 由 VPP 构建（VPP_PLUGINS 含 sgcore）生成并安装到
#     $(VPP_ROOT)/include/vapi；
#   - 如需临时关闭（无 sgcore vapi 头的环境）：VPP_SDK_ENABLE_SRCPOLICY=0。
VPP_SDK_ENABLE_SRCPOLICY ?= 1
ifeq ($(VPP_SDK_ENABLE_SRCPOLICY),1)
SRCPOLICY_BE = src/vpp_sdk_srcpolicy_vapi.c
SRCPOLICY_DEFS = -DVPP_SDK_ENABLE_SRCPOLICY
else
SRCPOLICY_BE = src/vpp_sdk_srcpolicy_be.c
SRCPOLICY_DEFS =
endif

# scanguard 后端：默认编入（正式纳入 SDK 编译）。
#   - scanguard.api.vapi.h 由 VPP 构建（VPP_PLUGINS 含 scanguard）生成并安装到
#     $(VPP_ROOT)/include/vapi；zebra 的 hsai_scanguard.c 依赖
#     vpp_sdk_scanguard_* 符号，libvppsdk.so 必须包含该后端；
#   - 如需临时关闭：VPP_SDK_ENABLE_SCANGUARD=0。
VPP_SDK_ENABLE_SCANGUARD ?= 1
ifeq ($(VPP_SDK_ENABLE_SCANGUARD),1)
SCANGUARD_SRCS = src/vpp_sdk_scanguard.c src/vpp_sdk_scanguard_be.c
SCANGUARD_DEFS = -DVPP_SDK_ENABLE_SCANGUARD
else
SCANGUARD_SRCS =
SCANGUARD_DEFS =
endif

SRCS = src/vpp_sdk.c src/vpp_sdk_vlan.c src/vpp_sdk_laguard.c src/vpp_sdk_ddosguard.c src/vpp_sdk_util.c \
       src/vpp_sdk_portmap.c src/vpp_sdk_if.c src/vpp_sdk_if_prefix.c \
       src/vpp_sdk_route.c src/vpp_sdk_route_prefix.c src/vpp_sdk_route_shadow.c \
       src/vpp_sdk_packet.c src/vpp_sdk_packet_util.c \
       src/vpp_sdk_bond.c src/vpp_sdk_bond_util.c \
       src/vpp_sdk_punt_policy.c \
       src/vpp_sdk_stats.c src/vpp_sdk_stats_read.c src/vpp_sdk_stats_acl.c \
       $(SCANGUARD_SRCS) \
       src/vpp_sdk_srcpolicy.c $(SRCPOLICY_BE) \
       src/vpp_sdk_stats_delta.c
OBJS = $(SRCS:.c=.o)
LIB  = libvppsdk.so

# 单元测试：
#   test_util 只链接纯逻辑，不需要 VPP 运行时；
#   test_vlan_mock 用 mock_vpp_sdk.c 替换真实后端，验证 VLAN 状态机。
TEST_UTIL = tests/test_util
TEST_VLAN = tests/test_vlan_mock
TEST_LAGUARD = tests/test_laguard_mock
TEST_DDOSGUARD = tests/test_ddosguard_mock
TEST_PUNT_POLICY = tests/test_punt_policy_mock
TEST_PORTMAP = tests/test_portmap
TEST_IF_LIVE = tests/test_if_live
TEST_ROUTE_LIVE = tests/test_route_live
TEST_PACKET_LIVE = tests/test_packet_live
TEST_SCANGUARD = tests/test_scanguard_mock
TEST_STATS = tests/test_stats_delta
TEST_ROUTE = tests/test_route
TEST_PACKET = tests/test_packet
TEST_BOND = tests/test_bond
TEST_BOND_LIVE = tests/test_bond_live
TEST_SRCPOLICY_TYPES = tests/test_srcpolicy_types
TEST_SRCPOLICY_MOCK = tests/test_srcpolicy_mock
TEST_SCANGUARD_LIVE = tests/test_scanguard_live
TEST_SRCPOLICY_LIVE = tests/test_srcpolicy_live

all: $(LIB)

$(LIB): $(SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) $(VPP_SDK_DEFS) $(SCANGUARD_DEFS) $(SRCPOLICY_DEFS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(TEST_UTIL): tests/test_util.c src/vpp_sdk_util.c src/vpp_sdk_util.h
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ tests/test_util.c src/vpp_sdk_util.c

$(TEST_VLAN): tests/test_vlan_mock.c tests/mock_vpp_sdk.c \
	      src/vpp_sdk_vlan.c src/vpp_sdk_util.c \
	      src/vpp_sdk_srcpolicy.c src/vpp_sdk_srcpolicy_be.c \
	      src/vpp_sdk_internal.h src/vpp_sdk_util.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -Isrc \
		-DVAPI_EMIT_TYPES_ONLY -o $@ \
		tests/test_vlan_mock.c tests/mock_vpp_sdk.c \
		src/vpp_sdk_vlan.c src/vpp_sdk_util.c \
		src/vpp_sdk_srcpolicy.c src/vpp_sdk_srcpolicy_be.c

# laguard 单元测试：只链接业务层 + mock，不依赖 VPP 运行时。
# 注意：laguard.api.vapi.h 是 VPP 源码生成的插件头，可能不在安装树中，
# 需要 VPP_SDK_EXTRA_INCLUDES 指向 build-vpp-native/vpp/CMakeFiles/vpp-api。
$(TEST_LAGUARD): tests/test_laguard_mock.c tests/mock_vpp_sdk.c \
		 src/vpp_sdk_laguard.c src/vpp_sdk_util.c \
		 src/vpp_sdk_internal.h src/vpp_sdk_util.h include/vpp_sdk.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -Isrc \
		-DVAPI_EMIT_TYPES_ONLY -o $@ \
		tests/test_laguard_mock.c tests/mock_vpp_sdk.c \
		src/vpp_sdk_laguard.c src/vpp_sdk_util.c

# packet 模块 live 测试：需要 VPP 运行时 + l2-punt 插件。
$(TEST_PACKET_LIVE): tests/test_packet_live.c $(LIB) include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/test_packet_live.c \
		-L. -lvppsdk -Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR) \
		-Wl,-rpath-link,$(VPP_ROOT)/lib/x86_64-linux-gnu \
		-Wl,--allow-shlib-undefined

# route 模块 live 测试：需要 VPP 运行时。
$(TEST_ROUTE_LIVE): tests/test_route_live.c $(LIB) include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/test_route_live.c \
		-L. -lvppsdk -Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR)

# bond 模块 live 测试：需要 VPP 运行时（VPP 不启用 lacp 插件，LACP 在 lacpd）。
$(TEST_BOND_LIVE): tests/test_bond_live.c $(LIB) include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/test_bond_live.c \
		-L. -lvppsdk -Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR)

# bond 模块单元测试：只链接纯逻辑（mode/lb 校验、成员 diff、影子表），不依赖 VPP。
$(TEST_BOND): tests/test_bond.c src/vpp_sdk_bond_util.c \
		src/vpp_sdk_bond.h include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ \
		tests/test_bond.c src/vpp_sdk_bond_util.c

# packet 模块单元测试：只链接纯逻辑（punt 解析），不依赖 VPP。
$(TEST_PACKET): tests/test_packet.c src/vpp_sdk_packet_util.c \
		src/vpp_sdk_packet.h include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ \
		tests/test_packet.c src/vpp_sdk_packet_util.c

# route 模块单元测试：只链接纯逻辑（前缀解析 + 影子表），不依赖 VPP。
$(TEST_ROUTE): tests/test_route.c src/vpp_sdk_route_prefix.c \
	       src/vpp_sdk_route_shadow.c src/vpp_sdk_route.h include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ \
		tests/test_route.c src/vpp_sdk_route_prefix.c \
		src/vpp_sdk_route_shadow.c

# 端口映射单元测试：只链接 portmap + util + 桩，不依赖 VPP 运行时。
# portmap.c 用 -DVPP_SDK_PORTMAP_UNIT_TEST 编译，改用 tests/ 下的
# 同构结构体定义，从而不需要 vapi/vlib 头文件。
$(TEST_PORTMAP): tests/test_portmap.c src/vpp_sdk_portmap.c src/vpp_sdk_util.c \
		 tests/vpp_sdk_portmap_testcfg.h include/vpp_sdk.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -Iinclude -Isrc -Itests \
		-DVPP_SDK_PORTMAP_UNIT_TEST -o $@ \
		tests/test_portmap.c src/vpp_sdk_portmap.c src/vpp_sdk_util.c

# ddosguard 单元测试：业务层 + mock，不依赖 VPP 运行时。
$(TEST_DDOSGUARD): tests/test_ddosguard_mock.c tests/mock_vpp_sdk.c \
		   src/vpp_sdk_ddosguard.c src/vpp_sdk_util.c \
		   src/vpp_sdk_internal.h src/vpp_sdk_util.h include/vpp_sdk.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -Isrc \
		-DVAPI_EMIT_TYPES_ONLY -o $@ \
		tests/test_ddosguard_mock.c tests/mock_vpp_sdk.c \
		src/vpp_sdk_ddosguard.c src/vpp_sdk_util.c

# scanguard 单元测试（v3.5）：业务层 + mock 后端（tests/mock_scanguard.c），不依赖 VPP 运行时。
# 真实 vapi 后端 src/vpp_sdk_scanguard_be.c 仅在 VPP_SDK_ENABLE_SCANGUARD=1 时编入 libvppsdk。
# P2-1：单测直接链接产品实现 src/vpp_sdk_stats_delta.c
$(TEST_STATS): tests/test_stats_delta.c src/vpp_sdk_stats_delta.c \
	       src/vpp_sdk_stats_delta.h include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -Isrc -o $@ \
		tests/test_stats_delta.c src/vpp_sdk_stats_delta.c

$(TEST_SCANGUARD): tests/test_scanguard_mock.c tests/mock_scanguard.c \
		   tests/mock_scanguard.h src/vpp_sdk_scanguard.c \
		   src/vpp_sdk_scanguard_internal.h include/vpp_sdk_scanguard.h \
		   include/vpp_sdk_types.h \
		   src/vpp_sdk_util.c src/vpp_sdk_internal.h src/vpp_sdk_util.h \
		   include/vpp_sdk.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -DVPP_SDK_SCANGUARD_TEST -Isrc -Itests \
		-o $@ \
		tests/test_scanguard_mock.c tests/mock_scanguard.c tests/scanguard_be_stub.c \
		src/vpp_sdk_scanguard.c src/vpp_sdk_util.c

# srcpolicy 类型测试（T-1/T-2）：只包含 vpp_sdk_types.h，不依赖 VPP、不链接 libvppsdk。
$(TEST_SRCPOLICY_TYPES): tests/test_srcpolicy_types.c include/vpp_sdk_types.h
	$(CC) $(CFLAGS) -Iinclude -std=c11 -Wpedantic -Werror -o $@ tests/test_srcpolicy_types.c

# srcpolicy 业务层单元测试：业务层 + 内存后端 mock，不依赖 VPP 运行时。
$(TEST_SRCPOLICY_MOCK): tests/test_srcpolicy_mock.c tests/mock_srcpolicy.c tests/mock_srcpolicy.h \
		src/vpp_sdk_srcpolicy.c src/vpp_sdk_srcpolicy_be.c \
		src/vpp_sdk_srcpolicy_internal.h include/vpp_sdk_srcpolicy.h include/vpp_sdk_types.h
	$(CC) $(CFLAGS) -DVPP_SDK_SRCPOLICY_TEST -Iinclude -Isrc -Itests -std=c11 -o $@ \
		tests/test_srcpolicy_mock.c tests/mock_srcpolicy.c \
		src/vpp_sdk_srcpolicy.c src/vpp_sdk_srcpolicy_be.c

# if 模块 live 测试：链接真实 libvppsdk，需要 VPP 运行时（不参加 make test）。
# scanguard 在线联调（需要运行中的 VPP，加载 sgcore 与 scanguard 插件；需 VPP_SDK_ENABLE_SCANGUARD=1）。
# srcpolicy 在线联调（需要运行中的 VPP，加载 sgcore 插件；需 VPP_SDK_ENABLE_SRCPOLICY=1）。
$(TEST_SRCPOLICY_LIVE): tests/test_srcpolicy_live.c $(LIB) include/vpp_sdk.h include/vpp_sdk_srcpolicy.h
	$(CC) $(CFLAGS) -Iinclude $(VPP_SDK_EXTRA_INCLUDES) -o $@ tests/test_srcpolicy_live.c \
		-L. -L$(VPP_LIB_DIR) \
		-Wl,--allow-shlib-undefined \
		-Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR) \
		-lvppsdk -lvapiclient -lvlibapi -lsvm -lvppinfra

$(TEST_SCANGUARD_LIVE): tests/test_scanguard_live.c $(LIB) include/vpp_sdk.h include/vpp_sdk_scanguard.h
	$(CC) $(CFLAGS) -Iinclude $(VPP_SDK_EXTRA_INCLUDES) -o $@ tests/test_scanguard_live.c \
		-L. -L$(VPP_LIB_DIR) \
		-Wl,--allow-shlib-undefined \
		-Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR) \
		-lvppsdk -lvapiclient -lvlibapi -lsvm -lvppinfra

$(TEST_IF_LIVE): tests/test_if_live.c $(LIB) include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/test_if_live.c \
		-L. -L$(VPP_LIB_DIR) \
		-Wl,--allow-shlib-undefined \
		-Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR) \
		-lvppsdk -lvapiclient -lvlibapi -lsvm -lvppinfra

test: $(TEST_UTIL) $(TEST_VLAN) $(TEST_LAGUARD) $(TEST_PORTMAP) $(TEST_DDOSGUARD) $(TEST_SCANGUARD) $(TEST_STATS) $(TEST_SRCPOLICY_TYPES) $(TEST_SRCPOLICY_MOCK)
	./$(TEST_UTIL)
	./$(TEST_VLAN)
	./$(TEST_LAGUARD)
	./$(TEST_PORTMAP)
	./$(TEST_DDOSGUARD)
	./$(TEST_SCANGUARD)
	./$(TEST_STATS)
	./$(TEST_SRCPOLICY_TYPES)
	./$(TEST_SRCPOLICY_MOCK)

clean:
	rm -f $(LIB) $(OBJS) $(TEST_UTIL) $(TEST_VLAN) $(TEST_LAGUARD) \
		$(TEST_PORTMAP) $(TEST_IF_LIVE) $(TEST_DDOSGUARD) $(TEST_SCANGUARD)

.PHONY: all clean test


# punt_policy 单元测试：业务层 + mock（不依赖 VPP 运行时）。
$(TEST_PUNT_POLICY): tests/test_punt_policy_mock.c tests/mock_vpp_sdk.c \
		     src/vpp_sdk_punt_policy.c src/vpp_sdk_util.c \
		     src/vpp_sdk_internal.h src/vpp_sdk_util.h include/vpp_sdk.h
	$(CC) $(CFLAGS) $(INCLUDES) $(VPP_SDK_EXTRA_INCLUDES) -Isrc \
		-DVAPI_EMIT_TYPES_ONLY -o $@ \
		tests/test_punt_policy_mock.c tests/mock_vpp_sdk.c \
		src/vpp_sdk_punt_policy.c src/vpp_sdk_util.c


# punt_policy live 测试：需要 VPP 运行时 + punt-policy/l2-punt 插件。
TEST_PUNT_POLICY_LIVE = tests/test_punt_policy_live
$(TEST_PUNT_POLICY_LIVE): tests/test_punt_policy_live.c $(LIB) include/vpp_sdk.h
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/test_punt_policy_live.c \
		-L. -lvppsdk -Wl,-rpath,'$$ORIGIN/..' -Wl,-rpath,$(VPP_LIB_DIR)
