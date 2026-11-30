LOCAL_PATH := $(call my-dir)
MOONLIGHT_COMMON_C := ../../../../../../../third_party/moonlight-common-c

STREAM_WIRE_DIR := $(abspath $(LOCAL_PATH)/../../../../../../../network/stream-wire)
QUICHE_TRANSPORT_DIR := $(abspath $(LOCAL_PATH)/../../../../../quiche-transport)
QUICHE_ROOT := $(abspath $(STREAM_WIRE_DIR)/../../third_party/quiche)
QUICHE_TRANSPORT_TARGET := $(abspath $(NDK_OUT)/quiche-transport)
QUICHE_TRANSPORT_ARCHIVE := $(QUICHE_TRANSPORT_TARGET)/aarch64-linux-android/release/libartemis_quiche_transport.a
QUICHE_TRANSPORT_SOURCES := $(shell find "$(QUICHE_TRANSPORT_DIR)/src" "$(QUICHE_ROOT)/quiche/src" "$(QUICHE_ROOT)/octets/src" -name '*.rs')
$(QUICHE_TRANSPORT_ARCHIVE): PRIVATE_QUICHE_ABI := $(TARGET_ARCH_ABI)
$(QUICHE_TRANSPORT_ARCHIVE): $(QUICHE_TRANSPORT_DIR)/Cargo.toml $(QUICHE_TRANSPORT_DIR)/Cargo.lock \
    $(QUICHE_TRANSPORT_DIR)/build-android.sh $(wildcard $(STREAM_WIRE_DIR)/src/*.rs $(STREAM_WIRE_DIR)/src/*/*.rs) $(STREAM_WIRE_DIR)/Cargo.toml \
    $(QUICHE_ROOT)/Cargo.toml $(QUICHE_ROOT)/quiche/Cargo.toml $(QUICHE_ROOT)/octets/Cargo.toml $(QUICHE_TRANSPORT_SOURCES)
	ARTEMIS_NDK_DEBUG="$(NDK_DEBUG)" "$(QUICHE_TRANSPORT_DIR)/build-android.sh" \
	    "$(NDK_ROOT)" "$(APP_PLATFORM)" "$(QUICHE_TRANSPORT_TARGET)" "$(PRIVATE_QUICHE_ABI)"

include $(CLEAR_VARS)
LOCAL_MODULE := artemis-quiche-transport
LOCAL_SRC_FILES := $(QUICHE_TRANSPORT_ARCHIVE)
LOCAL_EXPORT_C_INCLUDES := $(QUICHE_TRANSPORT_DIR)/include
LOCAL_ALLOW_MISSING_PREBUILT := true
include $(PREBUILT_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := artemis-quic
LOCAL_SRC_FILES := protocol_v1_jni.c OpusEncoder.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/catalog.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/client_proof.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/control.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/input.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/media.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/mic.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/pairing.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/session.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/wire.c
LOCAL_STATIC_LIBRARIES := artemis-quiche-transport libopus
LOCAL_C_INCLUDES := $(LOCAL_PATH)/$(MOONLIGHT_COMMON_C)/include
LOCAL_LDLIBS := -ldl -llog -lm

LOCAL_SRC_FILES += native_quic_client.cpp \
                   native_quic_audio_receiver.cpp \
                   native_quic_security.cpp \
                   native_quic_video_reassembler.cpp
LOCAL_CPP_FEATURES := exceptions
LOCAL_CPPFLAGS := -std=c++20 -Wall -Wextra -Werror -Wno-missing-braces \
                  -fvisibility=hidden -fvisibility-inlines-hidden
LOCAL_CFLAGS := -DMOONLIGHT_STREAM_WIRE -std=c11 -Wall -Wextra -Werror -fvisibility=hidden
LOCAL_C_INCLUDES += $(STREAM_WIRE_DIR)/include
LOCAL_LDFLAGS := -Wl,--version-script,$(LOCAL_PATH)/exports.map
LOCAL_ADDITIONAL_DEPENDENCIES := $(LOCAL_PATH)/exports.map
LOCAL_BRANCH_PROTECTION := standard
include $(BUILD_SHARED_LIBRARY)
