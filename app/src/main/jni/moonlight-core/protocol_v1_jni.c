#include <jni.h>
#include <moonlight/protocol/client_proof.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/**
 * @brief Throws a Java IllegalArgumentException for one failed native codec operation.
 *
 * @param env JNI environment.
 * @param message Stable failure description.
 */
static void throw_illegal_argument(JNIEnv *env, const char *message) {
    jclass exception_class = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
    if (exception_class != NULL) {
        (*env)->ThrowNew(env, exception_class, message);
    }
}

/**
 * @brief Throws a Java IllegalArgumentException containing a protocol result code.
 *
 * @param env JNI environment.
 * @param operation Stable codec operation name.
 * @param result Failed codec result.
 */
static void throw_protocol_result(
        JNIEnv *env,
        const char *operation,
        MoonlightProtocolResult result) {
    char message[128];
    int written = snprintf(
            message,
            sizeof(message),
            "%s rejected protocol-v1 value with result %d",
            operation,
            (int) result);
    if (written < 0 || (size_t) written >= sizeof(message)) {
        throw_illegal_argument(env, "Protocol-v1 codec rejected a value");
        return;
    }
    throw_illegal_argument(env, message);
}

/**
 * @brief Clears security-sensitive storage without dead-store elimination.
 *
 * @param value Storage to clear.
 * @param value_size Number of bytes to overwrite.
 */
static void secure_clear(void *value, size_t value_size) {
    volatile uint8_t *cursor = (volatile uint8_t *) value;
    while (value_size > 0) {
        *cursor++ = 0;
        --value_size;
    }
}

/**
 * @brief Copies one exact Java byte array into native storage.
 *
 * @param env JNI environment.
 * @param source Java byte array.
 * @param destination Exact-size native destination.
 * @param expected_size Required byte count.
 * @param field_name Stable field name for exceptions.
 * @return True when copied without a pending Java exception.
 */
static bool copy_exact(
        JNIEnv *env,
        jbyteArray source,
        uint8_t *destination,
        size_t expected_size,
        const char *field_name) {
    if (source == NULL ||
            (*env)->GetArrayLength(env, source) != (jsize) expected_size) {
        throw_illegal_argument(env, field_name);
        return false;
    }
    (*env)->GetByteArrayRegion(
            env,
            source,
            0,
            (jsize) expected_size,
            (jbyte *) destination);
    return !(*env)->ExceptionCheck(env);
}

/**
 * @brief Copies one bounded Java byte array into native storage.
 *
 * @param env JNI environment.
 * @param source Java byte array.
 * @param destination Bounded native destination.
 * @param capacity Destination capacity.
 * @param copied_size Receives copied byte count.
 * @param field_name Stable field name for exceptions.
 * @return True when copied without a pending Java exception.
 */
static bool copy_bounded(
        JNIEnv *env,
        jbyteArray source,
        uint8_t *destination,
        size_t capacity,
        size_t *copied_size,
        const char *field_name) {
    if (source == NULL) {
        throw_illegal_argument(env, field_name);
        return false;
    }
    jsize source_size = (*env)->GetArrayLength(env, source);
    if (source_size < 0 || (size_t) source_size > capacity) {
        throw_illegal_argument(env, field_name);
        return false;
    }
    (*env)->GetByteArrayRegion(
            env,
            source,
            0,
            source_size,
            (jbyte *) destination);
    if ((*env)->ExceptionCheck(env)) {
        return false;
    }
    *copied_size = (size_t) source_size;
    return true;
}

/**
 * @brief Creates a Java byte array from exact native bytes.
 *
 * @param env JNI environment.
 * @param source Complete native bytes.
 * @param source_size Number of bytes.
 * @return New Java byte array, or null with an exception pending.
 */
static jbyteArray create_byte_array(
        JNIEnv *env,
        const uint8_t *source,
        size_t source_size) {
    jbyteArray result = (*env)->NewByteArray(env, (jsize) source_size);
    if (result == NULL) {
        return NULL;
    }
    (*env)->SetByteArrayRegion(
            env,
            result,
            0,
            (jsize) source_size,
            (const jbyte *) source);
    return (*env)->ExceptionCheck(env) ? NULL : result;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeBuildPairingProofTranscript(
        JNIEnv *env,
        jclass clazz,
        jbyteArray exporter,
        jbyteArray host_id,
        jbyteArray host_identity,
        jint credential_scheme,
        jbyteArray credential_digest,
        jbyteArray admission_hash) {
    MoonlightProtocolV1PairingProofTranscript transcript;
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_PAIRING_PROOF_TRANSCRIPT_SIZE];
    (void) clazz;
    memset(&transcript, 0, sizeof(transcript));
    transcript.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
    transcript.credential_scheme = (MoonlightProtocolV1CredentialScheme) credential_scheme;
    if (!copy_exact(
                env,
                exporter,
                transcript.exporter,
                sizeof(transcript.exporter),
                "exporter must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                host_id,
                transcript.host_id,
                sizeof(transcript.host_id),
                "hostId must contain exactly 16 bytes") ||
            !copy_exact(
                env,
                host_identity,
                transcript.host_identity,
                sizeof(transcript.host_identity),
                "hostIdentity must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                credential_digest,
                transcript.credential_digest,
                sizeof(transcript.credential_digest),
                "credentialDigest must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                admission_hash,
                transcript.admission_hash,
                sizeof(transcript.admission_hash),
                "admissionHash must contain exactly 32 bytes")) {
        secure_clear(&transcript, sizeof(transcript));
        secure_clear(encoded, sizeof(encoded));
        return NULL;
    }

    MoonlightProtocolResult result = MoonlightProtocolV1BuildPairingProofTranscript(
            &transcript,
            encoded,
            sizeof(encoded));
    secure_clear(&transcript, sizeof(transcript));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        secure_clear(encoded, sizeof(encoded));
        throw_protocol_result(env, "Pairing Proof transcript", result);
        return NULL;
    }
    jbyteArray output = create_byte_array(env, encoded, sizeof(encoded));
    secure_clear(encoded, sizeof(encoded));
    return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeBuildStreamingProofTranscript(
        JNIEnv *env,
        jclass clazz,
        jbyteArray exporter,
        jbyteArray host_id,
        jbyteArray host_identity,
        jbyteArray principal_id,
        jlong credential_epoch,
        jlong authorization_generation,
        jint credential_scheme,
        jbyteArray credential_digest,
        jbyteArray admission_hash) {
    MoonlightProtocolV1StreamingProofTranscript transcript;
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_STREAMING_PROOF_TRANSCRIPT_SIZE];
    (void) clazz;
    memset(&transcript, 0, sizeof(transcript));
    transcript.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
    transcript.credential_epoch = (uint64_t) credential_epoch;
    transcript.observed_authorization_generation =
            (uint64_t) authorization_generation;
    transcript.credential_scheme = (MoonlightProtocolV1CredentialScheme) credential_scheme;
    if (!copy_exact(
                env,
                exporter,
                transcript.exporter,
                sizeof(transcript.exporter),
                "exporter must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                host_id,
                transcript.host_id,
                sizeof(transcript.host_id),
                "hostId must contain exactly 16 bytes") ||
            !copy_exact(
                env,
                host_identity,
                transcript.host_identity,
                sizeof(transcript.host_identity),
                "hostIdentity must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                principal_id,
                transcript.principal_id,
                sizeof(transcript.principal_id),
                "principalId must contain exactly 16 bytes") ||
            !copy_exact(
                env,
                credential_digest,
                transcript.credential_digest,
                sizeof(transcript.credential_digest),
                "credentialDigest must contain exactly 32 bytes") ||
            !copy_exact(
                env,
                admission_hash,
                transcript.admission_hash,
                sizeof(transcript.admission_hash),
                "admissionHash must contain exactly 32 bytes")) {
        secure_clear(&transcript, sizeof(transcript));
        secure_clear(encoded, sizeof(encoded));
        return NULL;
    }

    MoonlightProtocolResult result = MoonlightProtocolV1BuildStreamingProofTranscript(
            &transcript,
            encoded,
            sizeof(encoded));
    secure_clear(&transcript, sizeof(transcript));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        secure_clear(encoded, sizeof(encoded));
        throw_protocol_result(env, "Streaming Proof transcript", result);
        return NULL;
    }
    jbyteArray output = create_byte_array(env, encoded, sizeof(encoded));
    secure_clear(encoded, sizeof(encoded));
    return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePairingClientProof(
        JNIEnv *env,
        jclass clazz,
        jint credential_scheme,
        jbyteArray credential_spki,
        jbyteArray admission_hash,
        jbyteArray signature) {
    MoonlightProtocolV1PairingClientProofRequest request;
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_PAIRING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX];
    size_t encoded_size = 0;
    (void) clazz;
    memset(&request, 0, sizeof(request));
    request.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
    request.credential_scheme = (MoonlightProtocolV1CredentialScheme) credential_scheme;
    if (!copy_bounded(
                env,
                credential_spki,
                request.credential_spki,
                sizeof(request.credential_spki),
                &request.credential_spki_size,
                "credentialSpki exceeds the protocol maximum") ||
            !copy_exact(
                env,
                admission_hash,
                request.admission_hash,
                sizeof(request.admission_hash),
                "admissionHash must contain exactly 32 bytes") ||
            !copy_bounded(
                env,
                signature,
                request.signature,
                sizeof(request.signature),
                &request.signature_size,
                "signature exceeds the protocol maximum")) {
        secure_clear(&request, sizeof(request));
        secure_clear(encoded, sizeof(encoded));
        return NULL;
    }

    MoonlightProtocolResult result = MoonlightProtocolV1EncodePairingClientProofRequest(
            &request,
            encoded,
            sizeof(encoded),
            &encoded_size);
    secure_clear(&request, sizeof(request));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        secure_clear(encoded, sizeof(encoded));
        throw_protocol_result(env, "Pairing CLIENT_PROOF", result);
        return NULL;
    }
    jbyteArray output = create_byte_array(env, encoded, encoded_size);
    secure_clear(encoded, sizeof(encoded));
    return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeStreamingClientProof(
        JNIEnv *env,
        jclass clazz,
        jbyteArray principal_id,
        jlong credential_epoch,
        jlong authorization_generation,
        jbyteArray admission_hash,
        jbyteArray signature,
        jint credential_scheme) {
    MoonlightProtocolV1StreamingClientProofRequest request;
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_STREAMING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX];
    size_t encoded_size = 0;
    (void) clazz;
    memset(&request, 0, sizeof(request));
    request.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
    request.credential_epoch = (uint64_t) credential_epoch;
    request.observed_authorization_generation =
            (uint64_t) authorization_generation;
    if (!copy_exact(
                env,
                principal_id,
                request.principal_id,
                sizeof(request.principal_id),
                "principalId must contain exactly 16 bytes") ||
            !copy_exact(
                env,
                admission_hash,
                request.admission_hash,
                sizeof(request.admission_hash),
                "admissionHash must contain exactly 32 bytes") ||
            !copy_bounded(
                env,
                signature,
                request.signature,
                sizeof(request.signature),
                &request.signature_size,
                "signature exceeds the protocol maximum")) {
        secure_clear(&request, sizeof(request));
        secure_clear(encoded, sizeof(encoded));
        return NULL;
    }

    MoonlightProtocolResult result = MoonlightProtocolV1EncodeStreamingClientProofRequest(
            &request,
            (MoonlightProtocolV1CredentialScheme) credential_scheme,
            encoded,
            sizeof(encoded),
            &encoded_size);
    secure_clear(&request, sizeof(request));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        secure_clear(encoded, sizeof(encoded));
        throw_protocol_result(env, "Streaming CLIENT_PROOF", result);
        return NULL;
    }
    jbyteArray output = create_byte_array(env, encoded, encoded_size);
    secure_clear(encoded, sizeof(encoded));
    return output;
}

JNIEXPORT void JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeValidateCredentialSpki(
        JNIEnv *env,
        jclass clazz,
        jint credential_scheme,
        jbyteArray credential_spki) {
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_RSA2048_CREDENTIAL_SPKI_SIZE];
    size_t encoded_size = 0;
    (void) clazz;
    if (!copy_bounded(
                env,
                credential_spki,
                encoded,
                sizeof(encoded),
                &encoded_size,
                "credentialSpki exceeds the protocol maximum")) {
        secure_clear(encoded, sizeof(encoded));
        return;
    }
    MoonlightProtocolResult result = MoonlightProtocolV1ValidateCredentialSpki(
            (MoonlightProtocolV1CredentialScheme) credential_scheme,
            encoded,
            encoded_size);
    secure_clear(encoded, sizeof(encoded));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        throw_protocol_result(env, "Client Credential SPKI", result);
    }
}

JNIEXPORT void JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeValidateProofSignature(
        JNIEnv *env,
        jclass clazz,
        jint credential_scheme,
        jbyteArray signature) {
    uint8_t encoded[MOONLIGHT_PROTOCOL_V1_RSA2048_SIGNATURE_SIZE];
    size_t encoded_size = 0;
    (void) clazz;
    if (!copy_bounded(
                env,
                signature,
                encoded,
                sizeof(encoded),
                &encoded_size,
                "signature exceeds the protocol maximum")) {
        secure_clear(encoded, sizeof(encoded));
        return;
    }
    MoonlightProtocolResult result = MoonlightProtocolV1ValidateProofSignature(
            (MoonlightProtocolV1CredentialScheme) credential_scheme,
            encoded,
            encoded_size);
    secure_clear(encoded, sizeof(encoded));
    if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
        throw_protocol_result(env, "Client Proof signature", result);
    }
}
