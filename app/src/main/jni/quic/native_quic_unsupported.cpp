/**
 * @file native_quic_unsupported.cpp
 * @brief Fail-closed JNI surface for Artemis QUIC builds on unsupported ABIs.
 *
 * The first production dependency is pinned and validated only for Android
 * arm64. Gradle still configures every legacy split ABI, so those variants
 * receive a loadable stub that cannot create a native handle. No transport
 * operation can silently fall back to an unvalidated implementation.
 */

#include <jni.h>

/**
 * @brief Reject native context creation on an unsupported ABI.
 *
 * @return Always zero.
 */
extern "C" JNIEXPORT jlong JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeCreate(
    JNIEnv *, jclass, jobject, jlong) {
  return 0;
}

/**
 * @brief Reject connection start on an unsupported ABI.
 *
 * @return Always false.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeStart(
    JNIEnv *, jclass, jlong, jstring, jint, jint, jbyteArray) {
  return JNI_FALSE;
}

/**
 * @brief Reject stream send on an unsupported ABI.
 *
 * @return Always false.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeSendStream0(
    JNIEnv *, jclass, jlong, jbyteArray, jboolean, jlong) {
  return JNI_FALSE;
}

/**
 * @brief Reject promotion on an unsupported ABI.
 *
 * @return Always false.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativePromote(
    JNIEnv *, jclass, jlong) {
  return JNI_FALSE;
}

/**
 * @brief Reject H.264 receiver configuration on an unsupported ABI.
 *
 * @return Always false.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeConfigureH264VideoReceiver(
    JNIEnv *, jclass, jlong, jlong, jlong, jint, jint, jlong, jint) {
  return JNI_FALSE;
}

/**
 * @brief Ignore close because no native handle can exist on an unsupported ABI.
 */
extern "C" JNIEXPORT void JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeClose(
    JNIEnv *, jclass, jlong, jlong) {}

/**
 * @brief Ignore release because no native handle can exist on an unsupported
 * ABI.
 */
extern "C" JNIEXPORT void JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeRelease(
    JNIEnv *, jclass, jlong) {}
