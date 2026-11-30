LOCAL_PATH := $(call my-dir)

ifeq ($(ARTEMIS_QUIC),1)
ifeq ($(TARGET_ARCH_ABI),arm64-v8a)

include $(CLEAR_VARS)
LOCAL_MODULE := msquic
LOCAL_SRC_FILES := ../../../nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so
LOCAL_EXPORT_C_INCLUDES := $(LOCAL_PATH)/../../../../../../../third_party/msquic/src/inc
include $(PREBUILT_SHARED_LIBRARY)

endif
endif
