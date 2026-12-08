# Build libvppsdk.so against a VPP install tree.
#
# Typical use (inside the VPP build container, where the install tree is
# mounted at /vpp):
#   make VPP_ROOT=/vpp
#
# On the host, point VPP_ROOT at
#   ~/vpp/code/vpp-26.10/build-root/install-vpp-native/vpp
VPP_ROOT ?= /vpp
CC       ?= cc
CFLAGS   ?= -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter
INCLUDES  = -Iinclude -I$(VPP_ROOT)/include
LDFLAGS   = -shared -L$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-rpath-link,$(VPP_ROOT)/lib/x86_64-linux-gnu \
            -Wl,-rpath,/opt/vpp/lib/x86_64-linux-gnu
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
