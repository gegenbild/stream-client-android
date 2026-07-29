LOCAL_PATH := $(call my-dir)

ifeq ($(ARTEMIS_QUIC),1)

include $(CLEAR_VARS)
LOCAL_MODULE := artemis-quic

ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
LOCAL_SRC_FILES := native_quic_client.cpp \
                   native_quic_security.cpp
LOCAL_CPP_FEATURES := exceptions
LOCAL_CPPFLAGS := -std=c++20 -Wall -Wextra -Werror -Wno-missing-braces \
                  -fvisibility=hidden -fvisibility-inlines-hidden
LOCAL_C_INCLUDES := $(LOCAL_PATH)
LOCAL_SHARED_LIBRARIES := msquic
LOCAL_STATIC_LIBRARIES := libcrypto
LOCAL_LDFLAGS := -Wl,--exclude-libs,ALL
else
LOCAL_SRC_FILES := native_quic_unsupported.cpp
LOCAL_CPPFLAGS := -Wall -Wextra -Werror
endif

LOCAL_BRANCH_PROTECTION := standard
include $(BUILD_SHARED_LIBRARY)

endif
