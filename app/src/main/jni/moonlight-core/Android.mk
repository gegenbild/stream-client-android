# Android.mk for moonlight-core and binding
MY_LOCAL_PATH := $(call my-dir)

include $(call all-subdir-makefiles)

LOCAL_PATH := $(MY_LOCAL_PATH)
THIRD_PARTY := ../../../../../../../third_party
MOONLIGHT_COMMON_C := $(THIRD_PARTY)/moonlight-common-c
ENET := $(THIRD_PARTY)/enet
NANORS := $(THIRD_PARTY)/nanors

include $(CLEAR_VARS)
LOCAL_MODULE    := moonlight-core

LOCAL_SRC_FILES := $(MOONLIGHT_COMMON_C)/src/AudioStream.c \
                   $(MOONLIGHT_COMMON_C)/src/ByteBuffer.c \
                   $(MOONLIGHT_COMMON_C)/src/Connection.c \
                   $(MOONLIGHT_COMMON_C)/src/ConnectionTester.c \
                   $(MOONLIGHT_COMMON_C)/src/ControlStream.c \
                   $(MOONLIGHT_COMMON_C)/src/FakeCallbacks.c \
                   $(MOONLIGHT_COMMON_C)/src/InputStream.c \
                   $(MOONLIGHT_COMMON_C)/src/LinkedBlockingQueue.c \
                   $(MOONLIGHT_COMMON_C)/src/Misc.c \
                   $(MOONLIGHT_COMMON_C)/src/Platform.c \
                   $(MOONLIGHT_COMMON_C)/src/PlatformCrypto.c \
                   $(MOONLIGHT_COMMON_C)/src/PlatformSockets.c \
                   $(MOONLIGHT_COMMON_C)/src/RtpAudioQueue.c \
                   $(MOONLIGHT_COMMON_C)/src/RtpVideoQueue.c \
                   $(MOONLIGHT_COMMON_C)/src/RtspConnection.c \
                   $(MOONLIGHT_COMMON_C)/src/RtspParser.c \
                   $(MOONLIGHT_COMMON_C)/src/SdpGenerator.c \
                   $(MOONLIGHT_COMMON_C)/src/SimpleStun.c \
                   $(MOONLIGHT_COMMON_C)/src/VideoDepacketizer.c \
                   $(MOONLIGHT_COMMON_C)/src/VideoStream.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/catalog.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/client_proof.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/control.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/input.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/media.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/mic.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/pairing.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/session.c \
                   $(MOONLIGHT_COMMON_C)/src/protocol/wire.c \
                   $(NANORS)/rs.c \
                   $(NANORS)/deps/obl/oblas_common.c \
                   $(NANORS)/deps/obl/oblas_lite.c \
                   $(ENET)/callbacks.c \
                   $(ENET)/compress.c \
                   $(ENET)/host.c \
                   $(ENET)/list.c \
                   $(ENET)/packet.c \
                   $(ENET)/peer.c \
                   $(ENET)/protocol.c \
                   $(ENET)/unix.c \
                   $(ENET)/win32.c \
                   simplejni.c \
                   protocol_v1_jni.c \
                   OpusEncoder.c \
                   callbacks.c \
                   minisdl.c \


LOCAL_C_INCLUDES := $(LOCAL_PATH)/$(ENET)/include \
                    $(LOCAL_PATH)/$(MOONLIGHT_COMMON_C)/include \
                    $(LOCAL_PATH)/$(NANORS) \
                    $(LOCAL_PATH)/$(NANORS)/deps \
                    $(LOCAL_PATH)/$(NANORS)/deps/obl \
                    $(LOCAL_PATH)/$(MOONLIGHT_COMMON_C)/src \

LOCAL_CFLAGS := -DHAS_SOCKLEN_T=1 \
                -DLC_ANDROID \
                -DHAVE_CLOCK_GETTIME=1 \
                -DOPENSSL_API_COMPAT=30500 \
                -DOPENSSL_NO_DEPRECATED

ifeq ($(NDK_DEBUG),1)
LOCAL_CFLAGS += -DLC_DEBUG
endif

LOCAL_LDLIBS := -llog

LOCAL_STATIC_LIBRARIES := libopus libcrypto cpufeatures
ifeq ($(ARTEMIS_QUIC):$(TARGET_ARCH_ABI),1:arm64-v8a)
LOCAL_STATIC_LIBRARIES += stream-wire
LOCAL_C_INCLUDES += $(LOCAL_PATH)/../../../../../../../network/stream-wire/include
LOCAL_CFLAGS += -DMOONLIGHT_STREAM_WIRE
endif
LOCAL_LDFLAGS += -Wl,--exclude-libs,ALL

LOCAL_BRANCH_PROTECTION := standard

include $(BUILD_SHARED_LIBRARY)

$(call import-module,android/cpufeatures)
