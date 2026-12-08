# libvppsdk.so 构建文件。
#
# 设计说明：
#   - VPP_ROOT 必须指向与目标 VPP 二进制同版本的安装树：
#       ~/vpp/code/vpp-26.10/build-root/install-vpp-native/vpp
#   - include 路径必须是安装树的 include 根目录，而不是 include/vapi：
#     vapi/vapi.h 还会包含 <vppinfra/types.h>、<vlibapi/api_types.h>、
#     <svm/queue.h>，这些都在 include/ 下。
#   - 本库只链接 VPP 的客户端库：
#       libvapiclient（vapi_* 传输层）
#       libvlibapi / libsvm / libvppinfra（libvapiclient 的依赖）
#     不链接 libvlib/libvnet（那是 VPP 进程内插件用的）。
#
# 典型用法（在 vpp-build:24.04 容器内，安装树挂到 /vpp）：
#   make VPP_ROOT=/vpp
VPP_ROOT ?= /vpp
CC       ?= cc

# -fPIC：生成位置无关代码，供 zebra 动态加载；
# -Wall/-Wextra：保持与 VPP/FRR 代码相近的告警级别；
# -Wno-unused-parameter：vapi 回调里有未使用的 ctx/is_last 参数。
CFLAGS   ?= -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter
INCLUDES  = -Iinclude -I$(VPP_ROOT)/include

# -shared：生成 libvppsdk.so；
# -rpath-link：链接时解析 libvapiclient 的间接依赖；
# -rpath：运行时在测试容器中从 /opt/vpp/lib/... 找 VPP 库。
LDFLAGS   = -shared -L$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-rpath-link,$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-rpath,/opt/vpp/lib/x86_64-linux-gnu

# 客户端库顺序：先 vapiclient，再它的依赖。
LDLIBS    = -lvapiclient -lvlibapi -lsvm -lvppinfra

SRCS = src/vpp_sdk.c src/vpp_sdk_vlan.c
OBJS = $(SRCS:.c=.o)
LIB  = libvppsdk.so

all: $(LIB)

$(LIB): $(SRCS)
	$(CC) $(CFLAGS) $(INCLUDES) $(LDFLAGS) -o $@ $^ $(LDLIBS)

clean:
	rm -f $(LIB) $(OBJS)

.PHONY: all clean
