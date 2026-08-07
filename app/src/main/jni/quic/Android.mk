LOCAL_PATH := $(call my-dir)

ifeq ($(ARTEMIS_QUIC),1)

include $(CLEAR_VARS)
LOCAL_MODULE := artemis-quic

ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
LOCAL_SRC_FILES := native_quic_client.cpp \
                   native_quic_audio_receiver.cpp \
                   native_quic_security.cpp \
                   native_quic_video_reassembler.cpp \
                   ../moonlight-core/moonlight-common-c/src/protocol/control.c \
                   ../moonlight-core/moonlight-common-c/src/protocol/input.c \
                   ../moonlight-core/moonlight-common-c/src/protocol/media.c \
                   ../moonlight-core/moonlight-common-c/src/protocol/mic.c \
                   ../moonlight-core/moonlight-common-c/src/protocol/wire.c
LOCAL_CPP_FEATURES := exceptions
LOCAL_CPPFLAGS := -std=c++20 -Wall -Wextra -Werror -Wno-missing-braces \
                  -fvisibility=hidden -fvisibility-inlines-hidden
LOCAL_CFLAGS := -std=c11 -Wall -Wextra -Werror -fvisibility=hidden
LOCAL_C_INCLUDES := $(LOCAL_PATH) \
                    $(LOCAL_PATH)/../moonlight-core/moonlight-common-c/include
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
