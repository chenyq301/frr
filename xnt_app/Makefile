ifeq ($(strip $(targetbase)),linux)

include $(MK_DIR)/sys.mk
OBJ_DIR=$(OBJ_BASE_DIR)/xnt_app

LIB = xnt

SRCS += $(wildcard hsai/*.c)
SRCS += $(wildcard hsai/src/*.c)
SRCS += $(wildcard xnt_app_cli.c)

CPPFLAGS += -I$(SDK_DIR)/sal/include
CPPFLAGS += -I$(SDK_DIR)/core/api/include
CPPFLAGS += -I$(SDK_DIR)/core/common/include
CPPFLAGS += -I$(SDK_DIR)/core
CPPFLAGS += -I$(SDK_DIR)/phy_drv/include
CPPFLAGS += -I$(SDK_DIR)/libctccli/include
CPPFLAGS += -I$(SDK_DIR)/ctccli/sdkcli
CPPFLAGS += -I$(SDK_DIR)/app
CPPFLAGS += -I$(SDK_DIR)/app/config
CPPFLAGS += -I$(SDK_DIR)/app/usr
CPPFLAGS += -I$(SDK_DIR)/app/sample
CPPFLAGS += -I$(SDK_DIR)/../../xnt_app/hsai/include
CPPFLAGS += -I$(SDK_DIR)/../../xnt_app/hsai
CPPFLAGS += -I$(SDK_DIR)/dkits
CPPFLAGS += -I$(SDK_DIR)/dkits/common
CPPFLAGS += $(foreach n, $(chipname), -I$(SDK_DIR)/ctccli/sdkcli/$(n))

include $(MK_DIR)/lib.mk
endif
