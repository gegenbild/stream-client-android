LOCAL_PATH := $(call my-dir)
MOONLIGHT_COMMON_C := ../../../../../../../third_party/moonlight-common-c

ifeq ($(ARTEMIS_QUIC),1)

include $(CLEAR_VARS)
LOCAL_MODULE := artemis-quic

ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
LOCAL_SRC_FILES := native_quic_client.cpp \
                   native_quic_audio_receiver.cpp \
                   native_quic_security.cpp \
                   native_quic_video_reassembler.cpp \
                   $(MOONLIGHT_COMMON_C)/src/protocol/control.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/input.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/media.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/mic.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/wire.c
LOCAL_CPP_FEATURES := exceptions
LOCAL_CPPFLAGS := -std=c++20 -Wall -Wextra -Werror -Wno-missing-braces \
                  -fvisibility=hidden -fvisibility-inlines-hidden
LOCAL_CFLAGS := -std=c11 -Wall -Wextra -Werror -fvisibility=hidden
LOCAL_C_INCLUDES := $(LOCAL_PATH) \
                    $(LOCAL_PATH)/$(MOONLIGHT_COMMON_C)/include
LOCAL_SHARED_LIBRARIES := msquic
LOCAL_STATIC_LIBRARIES := libopus
LOCAL_LDFLAGS += -Wl,--exclude-libs,ALL
else
LOCAL_SRC_FILES := native_quic_unsupported.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror
endif

LOCAL_BRANCH_PROTECTION := standard
include $(BUILD_SHARED_LIBRARY)

endif
