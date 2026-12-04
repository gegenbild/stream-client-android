#include <jni.h>
#include <stream_wire.h>
#include <moonlight/protocol/client_proof.h>
#include <moonlight/protocol/control.h>
#include <moonlight/protocol/input.h>
#include <moonlight/protocol/mic.h>
#include <moonlight/protocol/pairing.h>
#include <moonlight/protocol/session.h>
#include <moonlight/protocol/wire.h>
#include "artemis_quiche_transport.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * @brief Native selector for the Pairing ALPN and Pair Control Lane.
 */
#define PROTOCOL_PROFILE_PAIRING 1

/**
 * @brief Native selector for the Streaming ALPN and Control Lane.
 */
#define PROTOCOL_PROFILE_STREAMING 2

/**
 * @brief First Streaming response is canonical CLIENT_PROOF success.
 */
#define STREAMING_ADMISSION_FIRST_PROOF 1

/**
 * @brief First Streaming response is canonical CLIENT_HELLO success.
 */
#define STREAMING_ADMISSION_FIRST_HELLO 2

/**
 * @brief First Client request correlation identifier on stream zero.
 */
#define CLIENT_PROOF_CORRELATION_ID UINT64_C(1)

/**
 * @brief Second Client request correlation identifier on stream zero.
 */
#define ADMISSION_CORRELATION_ID UINT64_C(2)

/**
 * @brief First correlation identifier available after proof-first admission.
 */
#define POST_READY_CORRELATION_ID_MIN INT64_C(3)

/**
 * @brief Largest complete preface-free post-READY Control frame.
 */
#define POST_READY_CONTROL_FRAME_MAX                                           \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX)

/**
 * @brief Minimum complete preface-free GET_HOST_INFO success response.
 */
#define HOST_INFO_RESPONSE_FRAME_MIN                                           \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_HOST_INFO_RESPONSE_PAYLOAD_MIN)

/**
 * @brief Maximum complete preface-free GET_HOST_INFO success response.
 */
#define HOST_INFO_RESPONSE_FRAME_MAX                                           \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_HOST_INFO_RESPONSE_PAYLOAD_MAX)

/**
 * @brief Minimum complete preface-free GET_DISPLAY_LIST success response.
 */
#define GET_DISPLAY_LIST_RESPONSE_FRAME_MIN                                    \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_TLV_HEADER_SIZE + 8u)

/**
 * @brief Maximum complete preface-free GET_DISPLAY_LIST success response.
 */
#define GET_DISPLAY_LIST_RESPONSE_FRAME_MAX                                    \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_GET_DISPLAY_LIST_RESPONSE_PAYLOAD_MAX)

/**
 * @brief Exact complete preface-free successful START_SESSION response.
 */
#define START_SESSION_RESPONSE_FRAME_SIZE                                      \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_START_SESSION_RESPONSE_PAYLOAD_SIZE)

/**
 * @brief Smallest complete preface-free START_SESSION request.
 */
#define START_SESSION_REQUEST_FRAME_MIN                                        \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_START_SESSION_REQUEST_PAYLOAD_MIN)

/**
 * @brief Largest complete preface-free START_SESSION request.
 */
#define START_SESSION_REQUEST_FRAME_MAX                                        \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_START_SESSION_REQUEST_PAYLOAD_MAX)

/**
 * @brief Exact complete preface-free SESSION_READY request.
 */
#define SESSION_READY_REQUEST_FRAME_SIZE                                       \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_SESSION_READY_REQUEST_PAYLOAD_SIZE)

/**
 * @brief Exact complete successful replacement preparation response.
 */
#define PREPARE_SESSION_REPLACEMENT_RESPONSE_FRAME_SIZE                        \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_PREPARE_SESSION_REPLACEMENT_RESPONSE_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free successful REQUEST_IDR response.
 */
#define REQUEST_IDR_RESPONSE_FRAME_SIZE                                        \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_REQUEST_IDR_RESPONSE_PAYLOAD_SIZE)

/**
 * @brief Maximum raw token carried by a PING request or response.
 */
#define PING_TOKEN_MAX 32u

/**
 * @brief Largest canonical admission envelope and payload.
 */
#define ADMISSION_REQUEST_MAX                                                  \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_PAIR_REQUEST_PAYLOAD_MAX)

/**
 * @brief Largest proof-first Pairing stream-zero batch.
 */
#define PROOF_FIRST_ADMISSION_MAX                                              \
  (MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE +                                   \
   MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_PAIRING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX +            \
   ADMISSION_REQUEST_MAX)

/**
 * @brief Exact successful Pairing reverse admission byte count.
 */
#define PAIRING_ADMISSION_RESPONSE_SIZE                                        \
  (2u * MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                          \
   MOONLIGHT_PROTOCOL_V1_PAIR_RESPONSE_PAYLOAD_SIZE)

/**
 * @brief Exact successful Streaming reverse admission byte count.
 */
#define STREAMING_ADMISSION_RESPONSE_SIZE                                      \
  (2u * MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                          \
   MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_RESPONSE_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free reliable KEY_EDGE notification size.
 */
#define KEY_EDGE_NOTIFICATION_SIZE                                             \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_KEY_EDGE_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free reliable POINTER_SCROLL notification size.
 */
#define POINTER_SCROLL_NOTIFICATION_SIZE                                      \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free reliable POINTER_BUTTON notification size.
 */
#define POINTER_BUTTON_NOTIFICATION_SIZE                                      \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_POINTER_BUTTON_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free reliable POINTER_SCROLL_AT notification size.
 */
#define POINTER_SCROLL_AT_NOTIFICATION_SIZE                                   \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_AT_PAYLOAD_SIZE)

/**
 * @brief Exact complete preface-free reliable TOUCH_EDGE notification size.
 */
#define TOUCH_EDGE_NOTIFICATION_SIZE                                           \
  (MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +                               \
   MOONLIGHT_PROTOCOL_V1_TOUCH_EDGE_PAYLOAD_SIZE)

/**
 * @brief Throws a Java IllegalArgumentException for one failed native codec
 * operation.
 *
 * @param env JNI environment.
 * @param message Stable failure description.
 */
static void throw_illegal_argument(JNIEnv *env, const char *message) {
  jclass exception_class =
      (*env)->FindClass(env, "java/lang/IllegalArgumentException");
  if (exception_class != NULL) {
    (*env)->ThrowNew(env, exception_class, message);
  }
}

/**
 * @brief Throws a Java IllegalStateException for one impossible JNI collection
 * result.
 *
 * @param env JNI environment.
 * @param message Stable failure description.
 */
static void throw_illegal_state(JNIEnv *env, const char *message) {
  jclass exception_class =
      (*env)->FindClass(env, "java/lang/IllegalStateException");
  if (exception_class != NULL) {
    (*env)->ThrowNew(env, exception_class, message);
  }
}

/**
 * @brief Throws a Java OutOfMemoryError for one failed native allocation.
 *
 * @param env JNI environment.
 * @param message Stable failure description.
 */
static void throw_out_of_memory(JNIEnv *env, const char *message) {
  jclass exception_class = (*env)->FindClass(env, "java/lang/OutOfMemoryError");
  if (exception_class != NULL) {
    (*env)->ThrowNew(env, exception_class, message);
  }
}

/**
 * @brief Throws a Java IllegalArgumentException containing a protocol result
 * code.
 *
 * @param env JNI environment.
 * @param operation Stable codec operation name.
 * @param result Failed codec result.
 */
static void throw_protocol_result(JNIEnv *env, const char *operation,
                                  MoonlightProtocolResult result) {
  char message[128];
  int written = snprintf(message, sizeof(message),
                         "%s rejected protocol-v1 value with result %d",
                         operation, (int)result);
  if (written < 0 || (size_t)written >= sizeof(message)) {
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
  volatile uint8_t *cursor = (volatile uint8_t *)value;
  while (value_size > 0) {
    *cursor++ = 0;
    --value_size;
  }
}

/**
 * @brief Compare two exact byte strings without data-dependent early exit.
 *
 * @param left First value.
 * @param right Second value.
 * @param value_size Exact byte count.
 * @return True only when every byte is equal.
 */
static bool constant_time_equal(const uint8_t *left, const uint8_t *right,
                                size_t value_size) {
  uint8_t difference = 0;
  size_t offset;
  for (offset = 0; offset < value_size; ++offset) {
    difference |= (uint8_t)(left[offset] ^ right[offset]);
  }
  return difference == 0;
}

/**
 * @brief Scrubs and releases one optional heap byte string.
 *
 * @param value Allocated bytes, or null.
 * @param value_size Allocation byte count.
 */
static void clear_and_free(uint8_t *value, size_t value_size) {
  if (value != NULL) {
    secure_clear(value, value_size);
    free(value);
  }
}

static jbyteArray create_byte_array(JNIEnv *env, const uint8_t *source,
                                    size_t source_size);

/**
 * @brief Encodes one complete preface-free post-READY Control frame.
 *
 * @param env JNI environment.
 * @param message_type Exact allowlisted message type.
 * @param flags Request or successful-response envelope flags.
 * @param correlation_id Exact nonzero correlation identifier bits.
 * @param payload Complete copied payload, or null when empty.
 * @param payload_size Exact payload size.
 * @return Owned Java frame, or null with a pending Java exception.
 */
static jbyteArray encode_post_ready_control_frame(
    JNIEnv *env, MoonlightProtocolV1MessageType message_type, uint16_t flags,
    uint64_t correlation_id, const uint8_t *payload, size_t payload_size) {
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolResult result;
  const size_t encoded_size =
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE + payload_size;
  uint8_t *encoded;
  jbyteArray output = NULL;

  if (encoded_size > POST_READY_CONTROL_FRAME_MAX) {
    throw_illegal_argument(env, "Control frame exceeds the protocol maximum");
    return NULL;
  }
  encoded = (uint8_t *)malloc(encoded_size);
  if (encoded == NULL) {
    throw_out_of_memory(env, "Unable to allocate native Control frame");
    return NULL;
  }
  memset(encoded, 0, encoded_size);
  memset(&envelope, 0, sizeof(envelope));
  envelope.message_type = message_type;
  envelope.flags = flags;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = correlation_id;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  secure_clear(&envelope, sizeof(envelope));
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Post-READY Control envelope", result);
    goto cleanup;
  }
  if (payload_size != 0) {
    memcpy(encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE, payload,
           payload_size);
  }
  output = create_byte_array(env, encoded, encoded_size);

cleanup:
  clear_and_free(encoded, encoded_size);
  return output;
}

/**
 * @brief Decode the exact empty proof response followed by one successful
 * admission response.
 *
 * @param env JNI environment.
 * @param input Complete preface-free reverse stream bytes.
 * @param input_size Exact expected byte count.
 * @param admission_type Expected Pairing or Streaming message type.
 * @param admission_payload_size Exact successful response payload size.
 * @param payload_limit Active lane payload limit.
 * @return True only when both envelopes match the proof-first request
 * correlation sequence.
 */
static bool decode_success_response_envelopes(
    JNIEnv *env, const uint8_t *input, size_t input_size,
    MoonlightProtocolV1MessageType admission_type,
    uint32_t admission_payload_size, uint32_t payload_limit) {
  MoonlightProtocolV1MessageEnvelope proof_envelope;
  MoonlightProtocolV1MessageEnvelope admission_envelope;
  MoonlightProtocolResult result;
  memset(&proof_envelope, 0, sizeof(proof_envelope));
  memset(&admission_envelope, 0, sizeof(admission_envelope));

  if (input_size != 2u * MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +
                        admission_payload_size) {
    throw_illegal_argument(env,
                           "Admission response has an unexpected byte count");
    return false;
  }

  result = MoonlightProtocolV1DecodeMessageEnvelope(
      input, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE, payload_limit,
      &proof_envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "CLIENT_PROOF response envelope", result);
    return false;
  }
  if (proof_envelope.message_type !=
          MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_PROOF ||
      proof_envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      proof_envelope.payload_length != 0 ||
      proof_envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      proof_envelope.correlation_id != CLIENT_PROOF_CORRELATION_ID) {
    throw_illegal_argument(
        env, "Admission response does not begin with proof success");
    return false;
  }

  result = MoonlightProtocolV1DecodeMessageEnvelope(
      input + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE, payload_limit,
      &admission_envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Admission response envelope", result);
    return false;
  }
  if (admission_envelope.message_type != admission_type ||
      admission_envelope.flags !=
          MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      admission_envelope.payload_length != admission_payload_size ||
      admission_envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      admission_envelope.correlation_id != ADMISSION_CORRELATION_ID) {
    throw_illegal_argument(
        env, "Admission response does not match the bound request");
    return false;
  }
  return true;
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
static bool copy_exact(JNIEnv *env, jbyteArray source, uint8_t *destination,
                       size_t expected_size, const char *field_name) {
  if (source == NULL ||
      (*env)->GetArrayLength(env, source) != (jsize)expected_size) {
    throw_illegal_argument(env, field_name);
    return false;
  }
  (*env)->GetByteArrayRegion(env, source, 0, (jsize)expected_size,
                             (jbyte *)destination);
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
static bool copy_bounded(JNIEnv *env, jbyteArray source, uint8_t *destination,
                         size_t capacity, size_t *copied_size,
                         const char *field_name) {
  if (source == NULL) {
    throw_illegal_argument(env, field_name);
    return false;
  }
  jsize source_size = (*env)->GetArrayLength(env, source);
  if (source_size < 0 || (size_t)source_size > capacity) {
    throw_illegal_argument(env, field_name);
    return false;
  }
  (*env)->GetByteArrayRegion(env, source, 0, source_size, (jbyte *)destination);
  if ((*env)->ExceptionCheck(env)) {
    return false;
  }
  *copied_size = (size_t)source_size;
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
static jbyteArray create_byte_array(JNIEnv *env, const uint8_t *source,
                                    size_t source_size) {
  jbyteArray result = (*env)->NewByteArray(env, (jsize)source_size);
  if (result == NULL) {
    return NULL;
  }
  (*env)->SetByteArrayRegion(env, result, 0, (jsize)source_size,
                             (const jbyte *)source);
  if ((*env)->ExceptionCheck(env)) {
    (*env)->DeleteLocalRef(env, result);
    return NULL;
  }
  return result;
}

/**
 * @brief Decode one canonical standalone START_SESSION request for nested
 * reuse.
 *
 * @param env JNI environment.
 * @param frame_input Complete preface-free START_SESSION request frame.
 * @param correlation_id Exact outer replacement request correlation.
 * @param request Receives the decoded immutable-schema request.
 * @return True when the complete frame and payload are canonical.
 */
static bool decode_embedded_start_session_request(
    JNIEnv *env, jbyteArray frame_input, uint64_t correlation_id,
    MoonlightProtocolV1StartSessionRequest *request) {
  uint8_t frame[START_SESSION_REQUEST_FRAME_MAX];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1StartSessionRequest decoded;
  size_t frame_size = 0;
  MoonlightProtocolResult result;
  bool accepted = false;
  memset(frame, 0, sizeof(frame));
  memset(&envelope, 0, sizeof(envelope));
  memset(&decoded, 0, sizeof(decoded));

  if (!copy_bounded(env, frame_input, frame, sizeof(frame), &frame_size,
                    "successor START_SESSION frame exceeds protocol limits")) {
    goto cleanup;
  }
  if (frame_size < START_SESSION_REQUEST_FRAME_MIN) {
    throw_illegal_argument(
        env, "successor START_SESSION frame is below protocol limits");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      frame, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "successor START_SESSION envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_START_SESSION ||
      envelope.flags != 0 ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id != correlation_id ||
      envelope.payload_length !=
          frame_size - MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(
        env,
        "successor START_SESSION frame does not match replacement request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeStartSessionRequest(
      frame + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      envelope.payload_length, &decoded);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "successor START_SESSION payload", result);
    goto cleanup;
  }
  *request = decoded;
  accepted = true;

cleanup:
  secure_clear(&decoded, sizeof(decoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(frame, sizeof(frame));
  return accepted;
}

/**
 * @brief Decode one canonical standalone SESSION_READY request for nested
 * reuse.
 *
 * @param env JNI environment.
 * @param frame_input Complete preface-free SESSION_READY request frame.
 * @param correlation_id Exact outer replacement request correlation.
 * @param request Receives the decoded immutable-schema request.
 * @return True when the complete frame and payload are canonical.
 */
static bool decode_embedded_session_ready_request(
    JNIEnv *env, jbyteArray frame_input, uint64_t correlation_id,
    MoonlightProtocolV1SessionReadyRequest *request) {
  uint8_t frame[SESSION_READY_REQUEST_FRAME_SIZE];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1SessionReadyRequest decoded;
  MoonlightProtocolResult result;
  bool accepted = false;
  memset(frame, 0, sizeof(frame));
  memset(&envelope, 0, sizeof(envelope));
  memset(&decoded, 0, sizeof(decoded));

  if (!copy_exact(env, frame_input, frame, sizeof(frame),
                  "successor SESSION_READY frame has the wrong size")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      frame, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "successor SESSION_READY envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_SESSION_READY ||
      envelope.flags != 0 ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id != correlation_id ||
      envelope.payload_length !=
          MOONLIGHT_PROTOCOL_V1_SESSION_READY_REQUEST_PAYLOAD_SIZE) {
    throw_illegal_argument(
        env,
        "successor SESSION_READY frame does not match replacement request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeSessionReadyRequest(
      frame + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_SESSION_READY_REQUEST_PAYLOAD_SIZE, &decoded);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "successor SESSION_READY payload", result);
    goto cleanup;
  }
  *request = decoded;
  accepted = true;

cleanup:
  secure_clear(&decoded, sizeof(decoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(frame, sizeof(frame));
  return accepted;
}

/**
 * @brief Construct one immutable Kotlin START_SESSION response from native
 * data.
 *
 * @param env JNI environment.
 * @param correlation_id Positive owning Control request correlation.
 * @param response Strict decoded response record.
 * @return New Kotlin response, or null with an exception pending.
 */
static jobject create_start_session_response(
    JNIEnv *env, uint64_t correlation_id,
    const MoonlightProtocolV1StartSessionResponse *response) {
  jclass video_class = NULL;
  jclass response_class = NULL;
  jmethodID video_constructor = NULL;
  jmethodID response_constructor = NULL;
  jbyteArray session_id = NULL;
  jobject video = NULL;
  jobject output = NULL;

  video_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/AcceptedVideoConfiguration");
  if (video_class == NULL) {
    goto cleanup;
  }
  response_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/StartSessionResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  video_constructor =
      (*env)->GetMethodID(env, video_class, "<init>", "(IIIIIIIJJJIJII)V");
  if (video_constructor == NULL) {
    goto cleanup;
  }
  response_constructor = (*env)->GetMethodID(
      env, response_class, "<init>",
      "(J[BJJIILcom/limelight/nvstream/quic/AcceptedVideoConfiguration;)V");
  if (response_constructor == NULL) {
    goto cleanup;
  }
  session_id = create_byte_array(env, response->session_id,
                                 sizeof(response->session_id));
  if (session_id == NULL) {
    goto cleanup;
  }
  video = (*env)->NewObject(
      env, video_class, video_constructor, (jint)response->video.codec,
      (jint)response->video.profile, (jint)response->video.bit_depth,
      (jint)response->video.chroma, (jint)response->video.dynamic_range,
      (jint)response->video.width, (jint)response->video.height,
      (jlong)response->video.frame_rate_numerator,
      (jlong)response->video.frame_rate_denominator,
      (jlong)response->video.bitrate_kbps,
      (jint)response->video.initial_fec_percentage,
      (jlong)response->video.codec_configuration_generation,
      (jint)response->video.minimum_fec_percentage,
      (jint)response->video.maximum_fec_percentage);
  if (video == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(
      env, response_class, response_constructor, (jlong)correlation_id,
      session_id, (jlong)response->session_wire_id,
      (jlong)response->media_epoch, (jint)response->maximum_complete_datagram,
      (jint)response->maximum_video_shard, video);
  if (output == NULL && !(*env)->ExceptionCheck(env)) {
    throw_illegal_state(env,
                        "Unable to construct decoded START_SESSION response");
  }

cleanup:
  if (video != NULL) {
    (*env)->DeleteLocalRef(env, video);
  }
  if (session_id != NULL) {
    (*env)->DeleteLocalRef(env, session_id);
  }
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  if (video_class != NULL) {
    (*env)->DeleteLocalRef(env, video_class);
  }
  return output;
}

/**
 * @brief Encodes one fixed-type empty post-READY Client Control request.
 *
 * @param env JNI environment.
 * @param message_type Compile-time-selected request type.
 * @param correlation_id Positive non-reserved correlation identifier.
 * @return Owned preface-free frame, or null with an exception pending.
 */
static jbyteArray encode_empty_post_ready_control_request(
    JNIEnv *env, MoonlightProtocolV1MessageType message_type,
    jlong correlation_id) {
  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    return NULL;
  }
  return encode_post_ready_control_frame(env, message_type, 0,
                                         (uint64_t)correlation_id, NULL, 0);
}

/**
 * @brief Encodes one strict empty post-READY GET_HOST_INFO Client request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved correlation identifier.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyGetHostInfoRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id) {
  (void)clazz;
  return encode_empty_post_ready_control_request(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_GET_HOST_INFO, correlation_id);
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_encodePostReadyPingRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id) {
  (void)clazz;
  return encode_empty_post_ready_control_request(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_PING, correlation_id);
}

/**
 * @brief Encodes one strict empty post-READY GET_DISPLAY_LIST Client request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved correlation identifier.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyGetDisplayListRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id) {
  (void)clazz;
  return encode_empty_post_ready_control_request(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_GET_DISPLAY_LIST, correlation_id);
}

/**
 * @brief Encodes one strict post-READY START_SESSION Client request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param display_id_input Exact opaque Display identifier.
 * @param catalog_revision Exact nonzero opaque catalog revision bits.
 * @param width Requested Video width.
 * @param height Requested Video height.
 * @param frame_rate_numerator Positive unsigned frame-rate numerator.
 * @param frame_rate_denominator Positive unsigned frame-rate denominator.
 * @param bitrate_kbps Positive unsigned Video bitrate ceiling.
 * @param codec_preferences_input Ordered unique codec registry values.
 * @param dynamic_range Requested dynamic-range registry value.
 * @param chroma Requested chroma-sampling registry value.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyStartSessionRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray display_id_input, jlong catalog_revision, jint width,
    jint height, jlong frame_rate_numerator, jlong frame_rate_denominator,
    jlong bitrate_kbps, jintArray codec_preferences_input, jint dynamic_range,
    jint chroma) {
  MoonlightProtocolV1StartSessionRequest request;
  uint8_t payload[MOONLIGHT_PROTOCOL_V1_START_SESSION_REQUEST_PAYLOAD_MAX];
  jint codec_preferences[MOONLIGHT_PROTOCOL_V1_VIDEO_CODEC_PREFERENCE_MAX];
  jsize codec_preference_count;
  size_t payload_size = 0;
  size_t index;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));
  memset(codec_preferences, 0, sizeof(codec_preferences));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, display_id_input, request.display_id,
                  sizeof(request.display_id),
                  "displayId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  if (catalog_revision == 0 || width < 0 || width > (jint)UINT16_MAX ||
      height < 0 || height > (jint)UINT16_MAX || frame_rate_numerator <= 0 ||
      (uint64_t)frame_rate_numerator > UINT32_MAX ||
      frame_rate_denominator <= 0 ||
      (uint64_t)frame_rate_denominator > UINT32_MAX || bitrate_kbps <= 0 ||
      (uint64_t)bitrate_kbps > UINT32_MAX) {
    throw_illegal_argument(
        env, "START_SESSION numeric field is outside its wire range");
    goto cleanup;
  }
  if (codec_preferences_input == NULL) {
    throw_illegal_argument(env, "codecPreferences is required");
    goto cleanup;
  }
  codec_preference_count = (*env)->GetArrayLength(env, codec_preferences_input);
  if (codec_preference_count < 1 ||
      codec_preference_count >
          (jsize)MOONLIGHT_PROTOCOL_V1_VIDEO_CODEC_PREFERENCE_MAX) {
    throw_illegal_argument(
        env, "codecPreferences must contain between 1 and 3 entries");
    goto cleanup;
  }
  (*env)->GetIntArrayRegion(env, codec_preferences_input, 0,
                            codec_preference_count, codec_preferences);
  if ((*env)->ExceptionCheck(env)) {
    goto cleanup;
  }

  request.catalog_revision = (uint64_t)catalog_revision;
  request.width = (uint16_t)width;
  request.height = (uint16_t)height;
  request.frame_rate_numerator = (uint32_t)frame_rate_numerator;
  request.frame_rate_denominator = (uint32_t)frame_rate_denominator;
  request.bitrate_kbps = (uint32_t)bitrate_kbps;
  request.codec_preference_count = (size_t)codec_preference_count;
  for (index = 0; index < request.codec_preference_count; ++index) {
    request.codec_preferences[index] =
        (MoonlightProtocolV1VideoCodec)codec_preferences[index];
  }
  request.dynamic_range = (MoonlightProtocolV1VideoDynamicRange)dynamic_range;
  request.chroma = (MoonlightProtocolV1VideoChroma)chroma;
  result = MoonlightProtocolV1EncodeStartSessionRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "START_SESSION request payload", result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_START_SESSION, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(codec_preferences, sizeof(codec_preferences));
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encodes one strict post-READY SESSION_READY Client request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param session_id_input Exact opaque Stream Session UUID.
 * @param session_wire_id Nonzero unsigned short session identifier.
 * @param media_epoch Initial unsigned Media Epoch.
 * @param complete_datagram Client-selected complete-DATAGRAM limit.
 * @param video_shard Client-selected exact Video coding-shard size.
 * @param maximum_video_access_unit_bytes Client-owned complete Video
 * access-unit ceiling.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadySessionReadyRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray session_id_input, jlong session_wire_id, jlong media_epoch,
    jint complete_datagram, jint video_shard,
    jint maximum_video_access_unit_bytes) {
  MoonlightProtocolV1SessionReadyRequest request;
  uint8_t payload[MOONLIGHT_PROTOCOL_V1_SESSION_READY_REQUEST_PAYLOAD_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, session_id_input, request.session_id,
                  sizeof(request.session_id),
                  "sessionId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  if (session_wire_id <= 0 || (uint64_t)session_wire_id > UINT32_MAX ||
      media_epoch <= 0 || (uint64_t)media_epoch > UINT32_MAX ||
      complete_datagram < 0 || complete_datagram > (jint)UINT16_MAX ||
      video_shard < 0 || video_shard > (jint)UINT16_MAX ||
      maximum_video_access_unit_bytes < 0) {
    throw_illegal_argument(
        env, "SESSION_READY numeric field is outside its wire range");
    goto cleanup;
  }
  request.session_wire_id = (uint32_t)session_wire_id;
  request.media_epoch = (uint32_t)media_epoch;
  request.complete_datagram = (uint16_t)complete_datagram;
  request.video_shard = (uint16_t)video_shard;
  request.maximum_video_access_unit_bytes =
      (uint32_t)maximum_video_access_unit_bytes;
  result = MoonlightProtocolV1EncodeSessionReadyRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "SESSION_READY request payload", result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_SESSION_READY, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encode one strict post-READY replacement preparation request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param predecessor_session_id_input Exact active predecessor UUID.
 * @param predecessor_session_wire_id Exact active predecessor wire identifier.
 * @param successor_frame_input Canonical standalone START_SESSION request.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyPrepareSessionReplacementRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray predecessor_session_id_input, jlong predecessor_session_wire_id,
    jbyteArray successor_frame_input) {
  MoonlightProtocolV1PrepareSessionReplacementRequest request;
  uint8_t payload
      [MOONLIGHT_PROTOCOL_V1_PREPARE_SESSION_REPLACEMENT_REQUEST_PAYLOAD_MAX];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, predecessor_session_id_input,
                  request.predecessor_session_id,
                  sizeof(request.predecessor_session_id),
                  "predecessorSessionId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  if (predecessor_session_wire_id <= 0 ||
      (uint64_t)predecessor_session_wire_id > UINT32_MAX) {
    throw_illegal_argument(
        env,
        "predecessorSessionWireId must be a nonzero unsigned 32-bit value");
    goto cleanup;
  }
  request.predecessor_session_wire_id = (uint32_t)predecessor_session_wire_id;
  if (!decode_embedded_start_session_request(env, successor_frame_input,
                                             (uint64_t)correlation_id,
                                             &request.successor)) {
    goto cleanup;
  }
  result = MoonlightProtocolV1EncodePrepareSessionReplacementRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "PREPARE_SESSION_REPLACEMENT request payload",
                          result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_PREPARE_SESSION_REPLACEMENT, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encode one strict post-READY replacement commit request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param replacement_id_input Exact prepared replacement UUID.
 * @param predecessor_session_id_input Exact active predecessor UUID.
 * @param successor_frame_input Canonical standalone SESSION_READY request.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyCommitSessionReplacementRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray replacement_id_input, jbyteArray predecessor_session_id_input,
    jbyteArray successor_frame_input) {
  MoonlightProtocolV1CommitSessionReplacementRequest request;
  uint8_t payload
      [MOONLIGHT_PROTOCOL_V1_COMMIT_SESSION_REPLACEMENT_REQUEST_PAYLOAD_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, replacement_id_input, request.replacement_id,
                  sizeof(request.replacement_id),
                  "replacementId must contain exactly 16 bytes") ||
      !copy_exact(env, predecessor_session_id_input,
                  request.predecessor_session_id,
                  sizeof(request.predecessor_session_id),
                  "predecessorSessionId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  if (!decode_embedded_session_ready_request(env, successor_frame_input,
                                             (uint64_t)correlation_id,
                                             &request.successor)) {
    goto cleanup;
  }
  result = MoonlightProtocolV1EncodeCommitSessionReplacementRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "COMMIT_SESSION_REPLACEMENT request payload",
                          result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_COMMIT_SESSION_REPLACEMENT, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encode one strict post-READY replacement cancellation request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param replacement_id_input Exact prepared replacement UUID.
 * @param predecessor_session_id_input Exact active predecessor UUID.
 * @param successor_session_id_input Exact dormant successor UUID.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyCancelSessionReplacementRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray replacement_id_input, jbyteArray predecessor_session_id_input,
    jbyteArray successor_session_id_input) {
  MoonlightProtocolV1CancelSessionReplacementRequest request;
  uint8_t payload
      [MOONLIGHT_PROTOCOL_V1_CANCEL_SESSION_REPLACEMENT_REQUEST_PAYLOAD_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, replacement_id_input, request.replacement_id,
                  sizeof(request.replacement_id),
                  "replacementId must contain exactly 16 bytes") ||
      !copy_exact(env, predecessor_session_id_input,
                  request.predecessor_session_id,
                  sizeof(request.predecessor_session_id),
                  "predecessorSessionId must contain exactly 16 bytes") ||
      !copy_exact(env, successor_session_id_input, request.successor_session_id,
                  sizeof(request.successor_session_id),
                  "successorSessionId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1EncodeCancelSessionReplacementRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "CANCEL_SESSION_REPLACEMENT request payload",
                          result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_CANCEL_SESSION_REPLACEMENT, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encodes one strict post-READY REQUEST_IDR Client request.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Positive non-reserved Client correlation identifier.
 * @param session_id_input Exact opaque active Stream Session UUID.
 * @param highest_complete_video_frame Zero or latest decoder-accepted Video
 * frame identifier.
 * @param preferred_repair Defined Video repair registry value.
 * @return Owned preface-free frame, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyRequestIdrRequest(
    JNIEnv *env, jclass clazz, jlong correlation_id,
    jbyteArray session_id_input, jlong highest_complete_video_frame,
    jint preferred_repair) {
  MoonlightProtocolV1RequestIdrRequest request;
  uint8_t payload[MOONLIGHT_PROTOCOL_V1_REQUEST_IDR_REQUEST_PAYLOAD_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(payload, 0, sizeof(payload));

  if (correlation_id < POST_READY_CORRELATION_ID_MIN) {
    throw_illegal_argument(
        env,
        "correlationId must be positive and greater than reserved IDs 1 and 2");
    goto cleanup;
  }
  if (!copy_exact(env, session_id_input, request.session_id,
                  sizeof(request.session_id),
                  "sessionId must contain exactly 16 bytes")) {
    goto cleanup;
  }
  if (highest_complete_video_frame < 0 ||
      highest_complete_video_frame > INT32_MAX || preferred_repair < 0 ||
      preferred_repair > UINT8_MAX) {
    throw_illegal_argument(
        env, "REQUEST_IDR numeric field is outside its wire range");
    goto cleanup;
  }
  request.highest_complete_video_frame = (uint32_t)highest_complete_video_frame;
  request.preferred_repair = (MoonlightProtocolV1VideoRepair)preferred_repair;
  result = MoonlightProtocolV1EncodeRequestIdrRequest(
      &request, payload, sizeof(payload), &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "REQUEST_IDR request payload", result);
    goto cleanup;
  }
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_REQUEST_IDR, 0,
      (uint64_t)correlation_id, payload, payload_size);

cleanup:
  secure_clear(payload, sizeof(payload));
  secure_clear(&request, sizeof(request));
  return output;
}

/**
 * @brief Encodes one canonical successful post-READY PING response.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param correlation_id Exact nonzero Host request correlation identifier bits.
 * @param token_input Raw token to echo, or an empty Java array when absent.
 * @return Owned preface-free PING response, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePostReadyPingResponse(
    JNIEnv *env, jclass clazz, jlong correlation_id, jbyteArray token_input) {
  uint8_t token[PING_TOKEN_MAX];
  uint8_t payload[MOONLIGHT_PROTOCOL_V1_TLV_HEADER_SIZE + PING_TOKEN_MAX];
  size_t token_size = 0;
  size_t payload_size = 0;
  MoonlightProtocolV1TlvWriter writer;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(token, 0, sizeof(token));
  memset(payload, 0, sizeof(payload));
  memset(&writer, 0, sizeof(writer));

  if (correlation_id == 0) {
    throw_illegal_argument(env, "PING response correlationId must be nonzero");
    goto cleanup;
  }
  if (!copy_bounded(env, token_input, token, sizeof(token), &token_size,
                    "token must contain between 0 and 32 bytes")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1TlvWriterInitialize(&writer, payload,
                                                  sizeof(payload), 0);
  if (result == MOONLIGHT_PROTOCOL_RESULT_OK && token_size != 0) {
    result =
        MoonlightProtocolV1TlvWriterAppend(&writer, 1, 0, token, token_size);
  }
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "PING response token", result);
    goto cleanup;
  }
  payload_size = MoonlightProtocolV1TlvWriterSize(&writer);
  output = encode_post_ready_control_frame(
      env, MOONLIGHT_PROTOCOL_V1_MESSAGE_PING,
      MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE, (uint64_t)correlation_id,
      payload, payload_size);

cleanup:
  secure_clear(&writer, sizeof(writer));
  secure_clear(payload, sizeof(payload));
  secure_clear(token, sizeof(token));
  return output;
}

/**
 * @brief Test whether Java touch geometry fits the canonical wire scalars.
 *
 * @param x Normalized horizontal coordinate.
 * @param y Normalized vertical coordinate.
 * @param pressure Normalized pressure.
 * @param major Normalized major contact axis.
 * @param minor Normalized minor contact axis.
 * @param rotation_centidegrees Signed contact rotation.
 * @return True only when every value fits its exact wire integer.
 */
static bool touch_geometry_is_in_range(jint x, jint y, jint pressure,
                                       jint major, jint minor,
                                       jint rotation_centidegrees) {
  return x >= 0 && x <= (jint)UINT16_MAX && y >= 0 && y <= (jint)UINT16_MAX &&
         pressure >= 0 && pressure <= (jint)UINT16_MAX && major >= 0 &&
         major <= (jint)UINT16_MAX && minor >= 0 && minor <= (jint)UINT16_MAX &&
         rotation_centidegrees >= (jint)INT16_MIN &&
         rotation_centidegrees <= (jint)INT16_MAX;
}

/**
 * @brief Test whether Java pointer coordinates fit canonical wire scalars.
 *
 * @param x Normalized horizontal coordinate.
 * @param y Normalized vertical coordinate.
 * @return True only when both values fit unsigned 16-bit fields.
 */
static bool pointer_position_is_in_range(jint x, jint y) {
  return x >= 0 && x <= (jint)UINT16_MAX && y >= 0 &&
         y <= (jint)UINT16_MAX;
}

/**
 * @brief Encode one canonical reliable direct-display KEY_EDGE notification.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param input_sequence Nonzero unsigned 32-bit shared input sequence.
 * @param usage_page Nonzero USB HID usage page.
 * @param usage Nonzero usage within the page.
 * @param pressed Whether this is a press edge.
 * @param modifiers Post-edge USB HID boot-keyboard modifier state.
 * @return Complete preface-free notification, or null with an exception
 * pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputKeyEdge(
    JNIEnv *env, jclass clazz, jlong input_sequence, jint usage_page,
    jint usage, jboolean pressed, jint modifiers) {
  MoonlightProtocolV1KeyEdge edge;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[KEY_EDGE_NOTIFICATION_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&edge, 0, sizeof(edge));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      usage_page <= 0 || usage_page > (jint)UINT16_MAX ||
      usage <= 0 || usage > (jint)UINT16_MAX ||
      modifiers < 0 || modifiers > (jint)UINT8_MAX) {
    throw_illegal_argument(
        env, "KEY_EDGE numeric field is outside its wire range");
    goto cleanup;
  }

  edge.input_sequence = (uint32_t)input_sequence;
  edge.usage_page = (uint16_t)usage_page;
  edge.usage = (uint16_t)usage;
  edge.pressed = pressed == JNI_FALSE ? 0u : 1u;
  edge.modifiers = (uint8_t)modifiers;
  result = MoonlightProtocolV1EncodeKeyEdgePayload(
      &edge, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_KEY_EDGE_PAYLOAD_SIZE, &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "KEY_EDGE payload", result);
    goto cleanup;
  }
  if (payload_size != MOONLIGHT_PROTOCOL_V1_KEY_EDGE_PAYLOAD_SIZE) {
    throw_illegal_state(env, "KEY_EDGE encoder returned a noncanonical size");
    goto cleanup;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE;
  envelope.flags = MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = 0;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "KEY_EDGE notification envelope", result);
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&edge, sizeof(edge));
  return output;
}

/**
 * @brief Encode one canonical reliable direct-display POINTER_SCROLL notification.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param input_sequence Nonzero unsigned 32-bit shared input sequence.
 * @param vertical Signed high-resolution vertical wheel units.
 * @param horizontal Signed high-resolution horizontal wheel units.
 * @return Complete preface-free notification, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputPointerScroll(
    JNIEnv *env, jclass clazz, jlong input_sequence, jint vertical,
    jint horizontal) {
  MoonlightProtocolV1PointerScroll scroll;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[POINTER_SCROLL_NOTIFICATION_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&scroll, 0, sizeof(scroll));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      vertical < (jint)INT16_MIN || vertical > (jint)INT16_MAX ||
      horizontal < (jint)INT16_MIN || horizontal > (jint)INT16_MAX) {
    throw_illegal_argument(
        env, "POINTER_SCROLL numeric field is outside its wire range");
    goto cleanup;
  }

  scroll.input_sequence = (uint32_t)input_sequence;
  scroll.vertical = (int16_t)vertical;
  scroll.horizontal = (int16_t)horizontal;
  result = MoonlightProtocolV1EncodePointerScrollPayload(
      &scroll, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_PAYLOAD_SIZE, &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_SCROLL payload", result);
    goto cleanup;
  }
  if (payload_size != MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_PAYLOAD_SIZE) {
    throw_illegal_state(
        env, "POINTER_SCROLL encoder returned a noncanonical size");
    goto cleanup;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE;
  envelope.flags = MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = 0;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_SCROLL notification envelope", result);
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&scroll, sizeof(scroll));
  return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_encodeDirectInputPointerDelta(
    JNIEnv *env, jclass clazz, jlong sequence, jint dx, jint dy) {
  (void)clazz;
  uint8_t frame[STREAM_WIRE_POINTER_DELTA_SIZE] = {0};
  if (sequence <= 0 || sequence > UINT32_MAX ||
      !stream_wire_encode_pointer_delta((uint32_t)sequence, dx, dy, frame)) {
    throw_illegal_argument(env, "Invalid captured pointer delta");
    return NULL;
  }
  return create_byte_array(env, frame, sizeof(frame));
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_encodeDirectInputViewPointerDelta(
    JNIEnv *env, jclass clazz, jlong sequence, jint dx, jint dy) {
  (void)clazz;
  uint8_t frame[STREAM_WIRE_POINTER_DELTA_SIZE] = {0};
  if (sequence <= 0 || sequence > UINT32_MAX ||
      !stream_wire_encode_view_pointer_delta((uint32_t)sequence, dx, dy, frame)) {
    throw_illegal_argument(env, "Invalid view-relative pointer delta");
    return NULL;
  }
  return create_byte_array(env, frame, sizeof(frame));
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_encodeDirectInputCapturedButton(
    JNIEnv *env, jclass clazz, jlong sequence, jint button, jboolean pressed) {
  (void)clazz;
  uint8_t frame[STREAM_WIRE_CAPTURED_BUTTON_SIZE] = {0};
  if (sequence <= 0 || sequence > UINT32_MAX || button < 1 || button > UINT8_MAX ||
      !stream_wire_encode_captured_button((uint32_t)sequence, (uint8_t)button,
                                          pressed != JNI_FALSE, frame)) {
    throw_illegal_argument(env, "Invalid captured pointer button");
    return NULL;
  }
  return create_byte_array(env, frame, sizeof(frame));
}

/**
 * @brief Encode one positioned reliable pointer-button edge.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputPointerButton(
    JNIEnv *env, jclass clazz, jlong input_sequence, jint x, jint y,
    jint button, jboolean pressed) {
  MoonlightProtocolV1PointerButtonEdge edge;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[POINTER_BUTTON_NOTIFICATION_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&edge, 0, sizeof(edge));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      !pointer_position_is_in_range(x, y) ||
      button < MOONLIGHT_PROTOCOL_V1_POINTER_BUTTON_LEFT ||
      button > MOONLIGHT_PROTOCOL_V1_POINTER_BUTTON_X2) {
    throw_illegal_argument(
        env, "POINTER_BUTTON numeric field is outside its wire range");
    goto cleanup;
  }

  edge.input_sequence = (uint32_t)input_sequence;
  edge.x = (uint16_t)x;
  edge.y = (uint16_t)y;
  edge.button = (MoonlightProtocolV1PointerButton)button;
  edge.pressed = pressed == JNI_FALSE ? 0u : 1u;
  result = MoonlightProtocolV1EncodePointerButtonPayload(
      &edge, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_POINTER_BUTTON_PAYLOAD_SIZE, &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_BUTTON payload", result);
    goto cleanup;
  }
  if (payload_size != MOONLIGHT_PROTOCOL_V1_POINTER_BUTTON_PAYLOAD_SIZE) {
    throw_illegal_state(
        env, "POINTER_BUTTON encoder returned a noncanonical size");
    goto cleanup;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE;
  envelope.flags = MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = 0;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_BUTTON notification envelope", result);
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&edge, sizeof(edge));
  return output;
}

/**
 * @brief Encode one positioned reliable pointer-scroll update.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputPointerScrollAt(
    JNIEnv *env, jclass clazz, jlong input_sequence, jint x, jint y,
    jint vertical, jint horizontal) {
  MoonlightProtocolV1PointerScrollAt scroll;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[POINTER_SCROLL_AT_NOTIFICATION_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&scroll, 0, sizeof(scroll));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      !pointer_position_is_in_range(x, y) ||
      vertical < (jint)INT16_MIN || vertical > (jint)INT16_MAX ||
      horizontal < (jint)INT16_MIN || horizontal > (jint)INT16_MAX) {
    throw_illegal_argument(
        env, "POINTER_SCROLL_AT numeric field is outside its wire range");
    goto cleanup;
  }

  scroll.input_sequence = (uint32_t)input_sequence;
  scroll.x = (uint16_t)x;
  scroll.y = (uint16_t)y;
  scroll.vertical = (int16_t)vertical;
  scroll.horizontal = (int16_t)horizontal;
  result = MoonlightProtocolV1EncodePointerScrollAtPayload(
      &scroll, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_AT_PAYLOAD_SIZE, &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_SCROLL_AT payload", result);
    goto cleanup;
  }
  if (payload_size != MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_AT_PAYLOAD_SIZE) {
    throw_illegal_state(
        env, "POINTER_SCROLL_AT encoder returned a noncanonical size");
    goto cleanup;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE;
  envelope.flags = MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = 0;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(
        env, "POINTER_SCROLL_AT notification envelope", result);
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&scroll, sizeof(scroll));
  return output;
}


/**
 * @brief Encode one canonical reliable direct-display TOUCH_EDGE notification.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param input_sequence Nonzero unsigned 32-bit shared input sequence.
 * @param contact_id Unsigned 32-bit contact identifier.
 * @param event Defined reliable touch lifecycle event.
 * @param x Normalized horizontal coordinate.
 * @param y Normalized vertical coordinate.
 * @param pressure Normalized pressure.
 * @param major Normalized major contact axis.
 * @param minor Normalized minor contact axis.
 * @param rotation_centidegrees Signed rotation from screen vertical.
 * @return Complete preface-free notification, or null with an exception
 * pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputTouchEdge(
    JNIEnv *env, jclass clazz, jlong input_sequence, jlong contact_id,
    jint event, jint x, jint y, jint pressure, jint major, jint minor,
    jint rotation_centidegrees) {
  MoonlightProtocolV1TouchEdge edge;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[TOUCH_EDGE_NOTIFICATION_SIZE];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&edge, 0, sizeof(edge));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      contact_id < 0 || (uint64_t)contact_id > UINT32_MAX ||
      !touch_geometry_is_in_range(x, y, pressure, major, minor,
                                  rotation_centidegrees)) {
    throw_illegal_argument(
        env, "TOUCH_EDGE numeric field is outside its wire range");
    goto cleanup;
  }

  edge.input_sequence = (uint32_t)input_sequence;
  edge.contact = (uint32_t)contact_id;
  edge.event = (MoonlightProtocolV1TouchEvent)event;
  edge.x = (uint16_t)x;
  edge.y = (uint16_t)y;
  edge.pressure = (uint16_t)pressure;
  edge.major = (uint16_t)major;
  edge.minor = (uint16_t)minor;
  edge.rotation_centidegrees = (int16_t)rotation_centidegrees;
  result = MoonlightProtocolV1EncodeTouchEdgePayload(
      &edge, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_TOUCH_EDGE_PAYLOAD_SIZE, &payload_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "TOUCH_EDGE payload", result);
    goto cleanup;
  }
  if (payload_size != MOONLIGHT_PROTOCOL_V1_TOUCH_EDGE_PAYLOAD_SIZE) {
    throw_illegal_state(env, "TOUCH_EDGE encoder returned a noncanonical size");
    goto cleanup;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE;
  envelope.flags = MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = 0;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "TOUCH_EDGE notification envelope", result);
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&edge, sizeof(edge));
  return output;
}

/**
 * @brief Encode one canonical direct-display TOUCH_MOVE DATAGRAM.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param session_wire_id Exact nonzero active Stream Session identifier.
 * @param input_sequence Nonzero unsigned 32-bit shared input sequence.
 * @param contact_id Unsigned 32-bit contact identifier.
 * @param x Normalized horizontal coordinate.
 * @param y Normalized vertical coordinate.
 * @param pressure Normalized pressure.
 * @param major Normalized major contact axis.
 * @param minor Normalized minor contact axis.
 * @param rotation_centidegrees Signed rotation from screen vertical.
 * @return Complete canonical DATAGRAM, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputTouchMove(
    JNIEnv *env, jclass clazz, jlong session_wire_id, jlong input_sequence,
    jlong contact_id, jint x, jint y, jint pressure, jint major, jint minor,
    jint rotation_centidegrees) {
  MoonlightProtocolV1TouchMove move;
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_TOUCH_MOVE_DATAGRAM_SIZE];
  size_t encoded_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&move, 0, sizeof(move));
  memset(encoded, 0, sizeof(encoded));

  if (session_wire_id <= 0 || (uint64_t)session_wire_id > UINT32_MAX ||
      input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      contact_id < 0 || (uint64_t)contact_id > UINT32_MAX ||
      !touch_geometry_is_in_range(x, y, pressure, major, minor,
                                  rotation_centidegrees)) {
    throw_illegal_argument(
        env, "TOUCH_MOVE numeric field is outside its wire range");
    goto cleanup;
  }

  move.input_sequence = (uint32_t)input_sequence;
  move.contact = (uint32_t)contact_id;
  move.x = (uint16_t)x;
  move.y = (uint16_t)y;
  move.pressure = (uint16_t)pressure;
  move.major = (uint16_t)major;
  move.minor = (uint16_t)minor;
  move.rotation_centidegrees = (int16_t)rotation_centidegrees;
  result = MoonlightProtocolV1EncodeTouchMoveDatagram(
      (uint32_t)session_wire_id, &move, encoded, sizeof(encoded),
      &encoded_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "TOUCH_MOVE DATAGRAM", result);
    goto cleanup;
  }
  if (encoded_size != sizeof(encoded)) {
    throw_illegal_state(env, "TOUCH_MOVE encoder returned a noncanonical size");
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&move, sizeof(move));
  return output;
}

/**
 * @brief Encode one real-time absolute pointer position DATAGRAM.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectInputPointerAbsolute(
    JNIEnv *env, jclass clazz, jlong session_wire_id, jlong input_sequence,
    jint x, jint y) {
  MoonlightProtocolV1PointerAbsolute position;
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_POINTER_ABSOLUTE_DATAGRAM_SIZE];
  size_t encoded_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(&position, 0, sizeof(position));
  memset(encoded, 0, sizeof(encoded));

  if (session_wire_id <= 0 || (uint64_t)session_wire_id > UINT32_MAX ||
      input_sequence <= 0 || (uint64_t)input_sequence > UINT32_MAX ||
      !pointer_position_is_in_range(x, y)) {
    throw_illegal_argument(
        env, "POINTER_ABSOLUTE numeric field is outside its wire range");
    goto cleanup;
  }

  position.input_sequence = (uint32_t)input_sequence;
  position.x = (uint16_t)x;
  position.y = (uint16_t)y;
  result = MoonlightProtocolV1EncodePointerAbsoluteDatagram(
      (uint32_t)session_wire_id, &position, encoded, sizeof(encoded),
      &encoded_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "POINTER_ABSOLUTE DATAGRAM", result);
    goto cleanup;
  }
  if (encoded_size != sizeof(encoded)) {
    throw_illegal_state(
        env, "POINTER_ABSOLUTE encoder returned a noncanonical size");
    goto cleanup;
  }
  output = create_byte_array(env, encoded, sizeof(encoded));

cleanup:
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&position, sizeof(position));
  return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeDirectMicDatagram(
    JNIEnv *env, jclass clazz, jlong session_wire_id, jlong mic_sequence,
    jbyteArray opus_input) {
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
                  MOONLIGHT_PROTOCOL_V1_MIC_MAX_PAYLOAD_SIZE];
  jsize opus_size = 0;
  jbyte *opus_bytes = NULL;
  size_t encoded_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(encoded, 0, sizeof(encoded));

  if (session_wire_id <= 0 || (uint64_t)session_wire_id > UINT32_MAX ||
      mic_sequence <= 0 || (uint64_t)mic_sequence > UINT32_MAX ||
      opus_input == NULL) {
    throw_illegal_argument(env, "MIC DATAGRAM numeric field is outside its wire range");
    goto cleanup;
  }
  opus_size = (*env)->GetArrayLength(env, opus_input);
  if (opus_size <= 0 ||
      (size_t)opus_size > MOONLIGHT_PROTOCOL_V1_MIC_MAX_PAYLOAD_SIZE) {
    throw_illegal_argument(env, "MIC DATAGRAM opus payload is outside its wire range");
    goto cleanup;
  }
  opus_bytes = (*env)->GetByteArrayElements(env, opus_input, NULL);
  if (opus_bytes == NULL) {
    goto cleanup;
  }

  result = MoonlightProtocolV1EncodeMicDatagram(
      (uint32_t)session_wire_id, (uint32_t)mic_sequence,
      (const uint8_t *)opus_bytes, (size_t)opus_size, encoded,
      sizeof(encoded), &encoded_size);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "MIC DATAGRAM", result);
    goto cleanup;
  }
  if (encoded_size != MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
                          (size_t)opus_size) {
    throw_illegal_state(env, "MIC encoder returned a noncanonical size");
    goto cleanup;
  }
  output = create_byte_array(env, encoded, encoded_size);

cleanup:
  if (opus_bytes != NULL) {
    (*env)->ReleaseByteArrayElements(env, opus_input, opus_bytes, JNI_ABORT);
  }
  secure_clear(encoded, sizeof(encoded));
  return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeBuildPairingProofTranscript(
    JNIEnv *env, jclass clazz, jbyteArray exporter, jbyteArray host_id,
    jbyteArray host_identity, jint credential_scheme,
    jbyteArray credential_digest, jbyteArray admission_hash) {
  MoonlightProtocolV1PairingProofTranscript transcript;
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_PAIRING_PROOF_TRANSCRIPT_SIZE];
  (void)clazz;
  memset(&transcript, 0, sizeof(transcript));
  transcript.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
  transcript.credential_scheme =
      (MoonlightProtocolV1CredentialScheme)credential_scheme;
  if (!copy_exact(env, exporter, transcript.exporter,
                  sizeof(transcript.exporter),
                  "exporter must contain exactly 32 bytes") ||
      !copy_exact(env, host_id, transcript.host_id, sizeof(transcript.host_id),
                  "hostId must contain exactly 16 bytes") ||
      !copy_exact(env, host_identity, transcript.host_identity,
                  sizeof(transcript.host_identity),
                  "hostIdentity must contain exactly 32 bytes") ||
      !copy_exact(env, credential_digest, transcript.credential_digest,
                  sizeof(transcript.credential_digest),
                  "credentialDigest must contain exactly 32 bytes") ||
      !copy_exact(env, admission_hash, transcript.admission_hash,
                  sizeof(transcript.admission_hash),
                  "admissionHash must contain exactly 32 bytes")) {
    secure_clear(&transcript, sizeof(transcript));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  MoonlightProtocolResult result =
      MoonlightProtocolV1BuildPairingProofTranscript(&transcript, encoded,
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
    JNIEnv *env, jclass clazz, jbyteArray exporter, jbyteArray host_id,
    jbyteArray host_identity, jbyteArray principal_id, jlong credential_epoch,
    jlong authorization_generation, jint credential_scheme,
    jbyteArray credential_digest, jbyteArray admission_hash) {
  MoonlightProtocolV1StreamingProofTranscript transcript;
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_STREAMING_PROOF_TRANSCRIPT_SIZE];
  (void)clazz;
  memset(&transcript, 0, sizeof(transcript));
  transcript.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
  transcript.credential_epoch = (uint64_t)credential_epoch;
  transcript.observed_authorization_generation =
      (uint64_t)authorization_generation;
  transcript.credential_scheme =
      (MoonlightProtocolV1CredentialScheme)credential_scheme;
  if (!copy_exact(env, exporter, transcript.exporter,
                  sizeof(transcript.exporter),
                  "exporter must contain exactly 32 bytes") ||
      !copy_exact(env, host_id, transcript.host_id, sizeof(transcript.host_id),
                  "hostId must contain exactly 16 bytes") ||
      !copy_exact(env, host_identity, transcript.host_identity,
                  sizeof(transcript.host_identity),
                  "hostIdentity must contain exactly 32 bytes") ||
      !copy_exact(env, principal_id, transcript.principal_id,
                  sizeof(transcript.principal_id),
                  "principalId must contain exactly 16 bytes") ||
      !copy_exact(env, credential_digest, transcript.credential_digest,
                  sizeof(transcript.credential_digest),
                  "credentialDigest must contain exactly 32 bytes") ||
      !copy_exact(env, admission_hash, transcript.admission_hash,
                  sizeof(transcript.admission_hash),
                  "admissionHash must contain exactly 32 bytes")) {
    secure_clear(&transcript, sizeof(transcript));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  MoonlightProtocolResult result =
      MoonlightProtocolV1BuildStreamingProofTranscript(
          &transcript, encoded, sizeof(encoded));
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
    JNIEnv *env, jclass clazz, jint credential_scheme,
    jbyteArray credential_spki, jbyteArray admission_hash,
    jbyteArray signature) {
  MoonlightProtocolV1PairingClientProofRequest request;
  uint8_t
      encoded[MOONLIGHT_PROTOCOL_V1_PAIRING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX];
  size_t encoded_size = 0;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  request.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
  request.credential_scheme =
      (MoonlightProtocolV1CredentialScheme)credential_scheme;
  if (!copy_bounded(env, credential_spki, request.credential_spki,
                    sizeof(request.credential_spki),
                    &request.credential_spki_size,
                    "credentialSpki exceeds the protocol maximum") ||
      !copy_exact(env, admission_hash, request.admission_hash,
                  sizeof(request.admission_hash),
                  "admissionHash must contain exactly 32 bytes") ||
      !copy_bounded(env, signature, request.signature,
                    sizeof(request.signature), &request.signature_size,
                    "signature exceeds the protocol maximum")) {
    secure_clear(&request, sizeof(request));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  MoonlightProtocolResult result =
      MoonlightProtocolV1EncodePairingClientProofRequest(
          &request, encoded, sizeof(encoded), &encoded_size);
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
    JNIEnv *env, jclass clazz, jbyteArray principal_id, jlong credential_epoch,
    jlong authorization_generation, jbyteArray admission_hash,
    jbyteArray signature, jint credential_scheme) {
  MoonlightProtocolV1StreamingClientProofRequest request;
  uint8_t
      encoded[MOONLIGHT_PROTOCOL_V1_STREAMING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX];
  size_t encoded_size = 0;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  request.proof_format = MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_FORMAT;
  request.credential_epoch = (uint64_t)credential_epoch;
  request.observed_authorization_generation =
      (uint64_t)authorization_generation;
  if (!copy_exact(env, principal_id, request.principal_id,
                  sizeof(request.principal_id),
                  "principalId must contain exactly 16 bytes") ||
      !copy_exact(env, admission_hash, request.admission_hash,
                  sizeof(request.admission_hash),
                  "admissionHash must contain exactly 32 bytes") ||
      !copy_bounded(env, signature, request.signature,
                    sizeof(request.signature), &request.signature_size,
                    "signature exceeds the protocol maximum")) {
    secure_clear(&request, sizeof(request));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  MoonlightProtocolResult result =
      MoonlightProtocolV1EncodeStreamingClientProofRequest(
          &request, (MoonlightProtocolV1CredentialScheme)credential_scheme,
          encoded, sizeof(encoded), &encoded_size);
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

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodePairingAdmission(
    JNIEnv *env, jclass clazz, jbyteArray host_id, jbyteArray token_id,
    jbyteArray invitation_secret, jbyteArray client_name_utf8) {
  MoonlightProtocolV1PairRequest request;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[ADMISSION_REQUEST_MAX];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));

  if (!copy_exact(env, host_id, request.host_id, sizeof(request.host_id),
                  "hostId must contain exactly 16 bytes") ||
      !copy_exact(env, token_id, request.token_id, sizeof(request.token_id),
                  "tokenId must contain exactly 16 bytes") ||
      !copy_exact(env, invitation_secret, request.invitation_secret,
                  sizeof(request.invitation_secret),
                  "invitationSecret must contain exactly 32 bytes") ||
      !copy_bounded(env, client_name_utf8, request.client_name,
                    sizeof(request.client_name), &request.client_name_size,
                    "clientNameUtf8 exceeds the protocol maximum")) {
    secure_clear(&request, sizeof(request));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  result = MoonlightProtocolV1EncodePairRequest(
      &request, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_PAIR_REQUEST_PAYLOAD_MAX, &payload_size);
  secure_clear(&request, sizeof(request));
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    secure_clear(encoded, sizeof(encoded));
    throw_protocol_result(env, "PAIR_REQUEST admission", result);
    return NULL;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_PAIR_REQUEST;
  envelope.flags = 0;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = ADMISSION_CORRELATION_ID;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_PAIR_CONTROL_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    secure_clear(encoded, sizeof(encoded));
    throw_protocol_result(env, "PAIR_REQUEST envelope", result);
    return NULL;
  }

  jbyteArray output = create_byte_array(
      env, encoded, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE + payload_size);
  secure_clear(encoded, sizeof(encoded));
  return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeEncodeStreamingAdmission(
    JNIEnv *env, jclass clazz, jlong capability_bits,
    jbyteArray software_version_utf8) {
  MoonlightProtocolV1ClientHelloRequest request;
  MoonlightProtocolV1MessageEnvelope envelope;
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +
                  MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_REQUEST_PAYLOAD_MAX];
  size_t payload_size = 0;
  MoonlightProtocolResult result;
  (void)clazz;
  memset(&request, 0, sizeof(request));
  memset(&envelope, 0, sizeof(envelope));
  memset(encoded, 0, sizeof(encoded));
  request.protocol_minor = MOONLIGHT_PROTOCOL_V1_STREAMING_MINOR;
  request.capability_bits = (uint64_t)capability_bits;

  if (!copy_bounded(env, software_version_utf8, request.software_version,
                    sizeof(request.software_version),
                    &request.software_version_size,
                    "softwareVersionUtf8 exceeds the protocol maximum")) {
    secure_clear(&request, sizeof(request));
    secure_clear(encoded, sizeof(encoded));
    return NULL;
  }

  result = MoonlightProtocolV1EncodeClientHelloRequest(
      &request, encoded + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_REQUEST_PAYLOAD_MAX, &payload_size);
  secure_clear(&request, sizeof(request));
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    secure_clear(encoded, sizeof(encoded));
    throw_protocol_result(env, "CLIENT_HELLO admission", result);
    return NULL;
  }

  envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO;
  envelope.flags = 0;
  envelope.payload_length = (uint32_t)payload_size;
  envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  envelope.correlation_id = ADMISSION_CORRELATION_ID;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &envelope, MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, encoded,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    secure_clear(encoded, sizeof(encoded));
    throw_protocol_result(env, "CLIENT_HELLO envelope", result);
    return NULL;
  }

  jbyteArray output = create_byte_array(
      env, encoded, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE + payload_size);
  secure_clear(encoded, sizeof(encoded));
  return output;
}

/**
 * @brief Assemble one exact Control-prefaced Streaming Early Hello.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param admission_request_input Canonical preface-free CLIENT_HELLO request.
 * @return Newly owned exact Early Hello, or null with an exception pending.
 */
JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeAssembleEarlyStreamingHello(
    JNIEnv *env, jclass clazz, jbyteArray admission_request_input) {
  uint8_t admission_request
      [MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +
       MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_REQUEST_PAYLOAD_MAX];
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_EARLY_HELLO_SIZE_MAX];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1ClientHelloRequest request;
  MoonlightProtocolV1LanePreface preface;
  size_t admission_request_size = 0;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;
  memset(admission_request, 0, sizeof(admission_request));
  memset(encoded, 0, sizeof(encoded));
  memset(&envelope, 0, sizeof(envelope));
  memset(&request, 0, sizeof(request));
  memset(&preface, 0, sizeof(preface));

  if (!copy_bounded(env, admission_request_input, admission_request,
                    sizeof(admission_request), &admission_request_size,
                    "CLIENT_HELLO exceeds the Early Hello maximum")) {
    goto cleanup;
  }
  if (admission_request_size < MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(env, "CLIENT_HELLO is truncated");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      admission_request, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK ||
      envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO ||
      envelope.flags != 0 || envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id != ADMISSION_CORRELATION_ID ||
      envelope.payload_length != admission_request_size -
                                     MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(env,
                           "Early Hello must contain canonical CLIENT_HELLO");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeClientHelloRequest(
      admission_request + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      envelope.payload_length, &request);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Early CLIENT_HELLO payload", result);
    goto cleanup;
  }

  preface.kind = MOONLIGHT_PROTOCOL_V1_LANE_CONTROL;
  result = MoonlightProtocolV1EncodeLanePreface(
      &preface, encoded, MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Early Hello Control preface", result);
    goto cleanup;
  }
  memcpy(encoded + MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE,
         admission_request, admission_request_size);
  output = create_byte_array(
      env, encoded,
      MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE + admission_request_size);

cleanup:
  secure_clear(admission_request, sizeof(admission_request));
  secure_clear(encoded, sizeof(encoded));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&request, sizeof(request));
  secure_clear(&preface, sizeof(preface));
  return output;
}

JNIEXPORT jbyteArray JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeAssembleProofFirstAdmission(
    JNIEnv *env, jclass clazz, jint profile, jint credential_scheme,
    jbyteArray proof_payload_input, jbyteArray admission_request_input) {
  MoonlightProtocolV1MessageEnvelope admission_envelope;
  MoonlightProtocolV1MessageEnvelope proof_envelope;
  MoonlightProtocolV1LanePreface preface;
  MoonlightProtocolV1PairingClientProofRequest pairing_proof;
  MoonlightProtocolV1StreamingClientProofRequest streaming_proof;
  MoonlightProtocolV1PairRequest pairing_admission;
  MoonlightProtocolV1ClientHelloRequest streaming_admission;
  uint8_t proof_payload
      [MOONLIGHT_PROTOCOL_V1_PAIRING_CLIENT_PROOF_REQUEST_PAYLOAD_MAX];
  uint8_t admission_request[ADMISSION_REQUEST_MAX];
  uint8_t admission_hash[MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_SHA256_SIZE];
  uint8_t proof_admission_hash[MOONLIGHT_PROTOCOL_V1_CLIENT_PROOF_SHA256_SIZE];
  uint8_t encoded[PROOF_FIRST_ADMISSION_MAX];
  size_t proof_payload_size = 0;
  size_t admission_request_size = 0;
  size_t encoded_size;
  uint32_t payload_limit;
  MoonlightProtocolV1MessageType expected_admission_type;
  MoonlightProtocolResult result;
  jbyteArray output = NULL;
  (void)clazz;

  memset(&admission_envelope, 0, sizeof(admission_envelope));
  memset(&proof_envelope, 0, sizeof(proof_envelope));
  memset(&preface, 0, sizeof(preface));
  memset(&pairing_proof, 0, sizeof(pairing_proof));
  memset(&streaming_proof, 0, sizeof(streaming_proof));
  memset(&pairing_admission, 0, sizeof(pairing_admission));
  memset(&streaming_admission, 0, sizeof(streaming_admission));
  memset(proof_payload, 0, sizeof(proof_payload));
  memset(admission_request, 0, sizeof(admission_request));
  memset(admission_hash, 0, sizeof(admission_hash));
  memset(proof_admission_hash, 0, sizeof(proof_admission_hash));
  memset(encoded, 0, sizeof(encoded));

  if (profile == PROTOCOL_PROFILE_PAIRING) {
    preface.kind = MOONLIGHT_PROTOCOL_V1_LANE_PAIR_CONTROL;
    expected_admission_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_PAIR_REQUEST;
    payload_limit = MOONLIGHT_PROTOCOL_V1_PAIR_CONTROL_PAYLOAD_MAX;
  } else if (profile == PROTOCOL_PROFILE_STREAMING) {
    preface.kind = MOONLIGHT_PROTOCOL_V1_LANE_CONTROL;
    expected_admission_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO;
    payload_limit = MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX;
  } else {
    throw_illegal_argument(env, "Unknown protocol-v1 profile");
    goto cleanup;
  }
  preface.session_wire_id = 0;

  if (!copy_bounded(env, proof_payload_input, proof_payload,
                    sizeof(proof_payload), &proof_payload_size,
                    "proofPayload exceeds the protocol maximum") ||
      !copy_bounded(env, admission_request_input, admission_request,
                    sizeof(admission_request), &admission_request_size,
                    "admissionRequest exceeds the protocol maximum")) {
    goto cleanup;
  }
  if (admission_request_size < MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(env, "admissionRequest is truncated");
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodeMessageEnvelope(
      admission_request, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      payload_limit, &admission_envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK ||
      admission_envelope.message_type != expected_admission_type ||
      admission_envelope.flags != 0 ||
      admission_envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      admission_envelope.correlation_id != ADMISSION_CORRELATION_ID ||
      admission_envelope.payload_length !=
          admission_request_size -
              MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(
        env, "admissionRequest is not the canonical bound request");
    goto cleanup;
  }

  if (profile == PROTOCOL_PROFILE_PAIRING) {
    result = MoonlightProtocolV1DecodePairRequest(
        admission_request + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
        admission_envelope.payload_length, &pairing_admission);
  } else {
    result = MoonlightProtocolV1DecodeClientHelloRequest(
        admission_request + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
        admission_envelope.payload_length, &streaming_admission);
  }
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Admission request payload", result);
    goto cleanup;
  }

  if (profile == PROTOCOL_PROFILE_PAIRING) {
    result = MoonlightProtocolV1DecodePairingClientProofRequest(
        proof_payload, proof_payload_size, &pairing_proof);
    if (result == MOONLIGHT_PROTOCOL_RESULT_OK &&
        pairing_proof.credential_scheme !=
            (MoonlightProtocolV1CredentialScheme)credential_scheme) {
      result = MOONLIGHT_PROTOCOL_RESULT_CONTEXT_MISMATCH;
    }
    if (result == MOONLIGHT_PROTOCOL_RESULT_OK) {
      memcpy(proof_admission_hash, pairing_proof.admission_hash,
             sizeof(proof_admission_hash));
    }
  } else {
    result = MoonlightProtocolV1DecodeStreamingClientProofRequest(
        proof_payload, proof_payload_size,
        (MoonlightProtocolV1CredentialScheme)credential_scheme,
        &streaming_proof);
    if (result == MOONLIGHT_PROTOCOL_RESULT_OK) {
      memcpy(proof_admission_hash, streaming_proof.admission_hash,
             sizeof(proof_admission_hash));
    }
  }
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "CLIENT_PROOF payload", result);
    goto cleanup;
  }

  if (!aq_sha256(admission_request, admission_request_size, admission_hash) ||
      !constant_time_equal(admission_hash, proof_admission_hash,
                           sizeof(admission_hash))) {
    throw_illegal_argument(
        env, "CLIENT_PROOF admission hash does not match admissionRequest");
    goto cleanup;
  }

  result = MoonlightProtocolV1EncodeLanePreface(
      &preface, encoded, MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Stream-zero lane preface", result);
    goto cleanup;
  }

  proof_envelope.message_type = MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_PROOF;
  proof_envelope.flags = 0;
  proof_envelope.payload_length = (uint32_t)proof_payload_size;
  proof_envelope.status = MOONLIGHT_PROTOCOL_V1_STATUS_OK;
  proof_envelope.correlation_id = CLIENT_PROOF_CORRELATION_ID;
  result = MoonlightProtocolV1EncodeMessageEnvelope(
      &proof_envelope, payload_limit,
      encoded + MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE,
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "CLIENT_PROOF envelope", result);
    goto cleanup;
  }

  encoded_size = MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE +
                 MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE;
  memcpy(encoded + encoded_size, proof_payload, proof_payload_size);
  encoded_size += proof_payload_size;
  memcpy(encoded + encoded_size, admission_request, admission_request_size);
  encoded_size += admission_request_size;
  output = create_byte_array(env, encoded, encoded_size);

cleanup:
  secure_clear(&pairing_proof, sizeof(pairing_proof));
  secure_clear(&streaming_proof, sizeof(streaming_proof));
  secure_clear(&pairing_admission, sizeof(pairing_admission));
  secure_clear(&streaming_admission, sizeof(streaming_admission));
  secure_clear(proof_payload, sizeof(proof_payload));
  secure_clear(admission_request, sizeof(admission_request));
  secure_clear(admission_hash, sizeof(admission_hash));
  secure_clear(proof_admission_hash, sizeof(proof_admission_hash));
  secure_clear(encoded, sizeof(encoded));
  return output;
}

JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePairingAdmissionResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[PAIRING_ADMISSION_RESPONSE_SIZE];
  MoonlightProtocolV1PairResponse response;
  jclass response_class = NULL;
  jmethodID constructor = NULL;
  jbyteArray principal_id = NULL;
  jbyteArray host_id = NULL;
  jobject output = NULL;
  MoonlightProtocolResult result;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&response, 0, sizeof(response));

  if (!copy_exact(
          env, response_bytes_input, response_bytes, sizeof(response_bytes),
          "Pairing response must have the exact successful byte count")) {
    goto cleanup;
  }
  if (!decode_success_response_envelopes(
          env, response_bytes, sizeof(response_bytes),
          MOONLIGHT_PROTOCOL_V1_MESSAGE_PAIR_REQUEST,
          MOONLIGHT_PROTOCOL_V1_PAIR_RESPONSE_PAYLOAD_SIZE,
          MOONLIGHT_PROTOCOL_V1_PAIR_CONTROL_PAYLOAD_MAX)) {
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodePairResponse(
      response_bytes + 2u * MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_PAIR_RESPONSE_PAYLOAD_SIZE, &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "PAIR_REQUEST response payload", result);
    goto cleanup;
  }

  response_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/PairingAdmissionResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  constructor =
      (*env)->GetMethodID(env, response_class, "<init>", "([B[BJJJI)V");
  if (constructor == NULL) {
    goto cleanup;
  }
  principal_id = create_byte_array(env, response.client_principal_id,
                                   sizeof(response.client_principal_id));
  if (principal_id == NULL) {
    goto cleanup;
  }
  host_id = create_byte_array(env, response.host_id, sizeof(response.host_id));
  if (host_id == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(
      env, response_class, constructor, principal_id, host_id,
      (jlong)response.granted_acl_permission_bits,
      (jlong)response.authorization_generation,
      (jlong)response.credential_epoch, (jint)response.instance_visibility);

cleanup:
  if (principal_id != NULL) {
    (*env)->DeleteLocalRef(env, principal_id);
  }
  if (host_id != NULL) {
    (*env)->DeleteLocalRef(env, host_id);
  }
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  secure_clear(response_bytes, sizeof(response_bytes));
  secure_clear(&response, sizeof(response));
  return output;
}

/**
 * @brief Classify the exact first Streaming admission response envelope.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param envelope_input Exact 24-byte preface-free response envelope.
 * @return Proof-first or Hello-first selector, or zero with an exception pending.
 */
JNIEXPORT jint JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeClassifyStreamingAdmissionFirstEnvelope(
    JNIEnv *env, jclass clazz, jbyteArray envelope_input) {
  uint8_t envelope_bytes[MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolResult result;
  jint classification = 0;
  (void)clazz;
  memset(envelope_bytes, 0, sizeof(envelope_bytes));
  memset(&envelope, 0, sizeof(envelope));

  if (!copy_exact(env, envelope_input, envelope_bytes, sizeof(envelope_bytes),
                  "Streaming response prefix must be one exact envelope")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      envelope_bytes, sizeof(envelope_bytes),
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Streaming response prefix", result);
    goto cleanup;
  }
  if (envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK) {
    throw_illegal_argument(env,
                           "Streaming response prefix is not a success response");
    goto cleanup;
  }
  if (envelope.message_type == MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_PROOF &&
      envelope.payload_length == 0 &&
      envelope.correlation_id == CLIENT_PROOF_CORRELATION_ID) {
    classification = STREAMING_ADMISSION_FIRST_PROOF;
  } else if (
      envelope.message_type == MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO &&
      envelope.payload_length ==
          MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_RESPONSE_PAYLOAD_SIZE &&
      envelope.correlation_id == ADMISSION_CORRELATION_ID) {
    classification = STREAMING_ADMISSION_FIRST_HELLO;
  } else {
    throw_illegal_argument(env,
                           "Streaming response prefix has an invalid admission order");
  }

cleanup:
  secure_clear(envelope_bytes, sizeof(envelope_bytes));
  secure_clear(&envelope, sizeof(envelope));
  return classification;
}

JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodeStreamingAdmissionResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[STREAMING_ADMISSION_RESPONSE_SIZE];
  MoonlightProtocolV1ClientHelloResponse response;
  jclass response_class = NULL;
  jmethodID constructor = NULL;
  jbyteArray host_id = NULL;
  jobject output = NULL;
  MoonlightProtocolResult result;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&response, 0, sizeof(response));

  if (!copy_exact(
          env, response_bytes_input, response_bytes, sizeof(response_bytes),
          "Streaming response must have the exact successful byte count")) {
    goto cleanup;
  }
  if (!decode_success_response_envelopes(
          env, response_bytes, sizeof(response_bytes),
          MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO,
          MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_RESPONSE_PAYLOAD_SIZE,
          MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX)) {
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodeClientHelloResponse(
      response_bytes + 2u * MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CLIENT_HELLO_RESPONSE_PAYLOAD_SIZE, &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "CLIENT_HELLO response payload", result);
    goto cleanup;
  }

  if (response.protocol_minor != MOONLIGHT_PROTOCOL_V1_STREAMING_MINOR) {
    throw_illegal_argument(env, "Host did not echo the signed Streaming minor");
    goto cleanup;
  }
  response_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/StreamingAdmissionResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  constructor = (*env)->GetMethodID(env, response_class, "<init>", "(J[BII)V");
  if (constructor == NULL) {
    goto cleanup;
  }
  host_id = create_byte_array(env, response.host_id, sizeof(response.host_id));
  if (host_id == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(env, response_class, constructor,
                             (jlong)response.capability_bits, host_id,
                             (jint)response.maximum_control_payload,
                             (jint)response.maximum_bulk_payload);

cleanup:
  if (host_id != NULL) {
    (*env)->DeleteLocalRef(env, host_id);
  }
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  secure_clear(response_bytes, sizeof(response_bytes));
  secure_clear(&response, sizeof(response));
  return output;
}

/**
 * @brief Decodes one complete successful post-READY START_SESSION response
 * frame.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param response_bytes_input Complete preface-free response frame.
 * @return Immutable Kotlin START_SESSION response, or null with an exception
 * pending.
 */
JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePostReadyStartSessionResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[START_SESSION_RESPONSE_FRAME_SIZE];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1StartSessionResponse response;
  MoonlightProtocolResult result;
  jobject output = NULL;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&envelope, 0, sizeof(envelope));
  memset(&response, 0, sizeof(response));

  if (!copy_exact(
          env, response_bytes_input, response_bytes, sizeof(response_bytes),
          "START_SESSION response must have the exact successful byte count")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      response_bytes, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "START_SESSION response envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_START_SESSION ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id < (uint64_t)POST_READY_CORRELATION_ID_MIN ||
      envelope.correlation_id > (uint64_t)INT64_MAX ||
      envelope.payload_length !=
          MOONLIGHT_PROTOCOL_V1_START_SESSION_RESPONSE_PAYLOAD_SIZE) {
    throw_illegal_argument(
        env,
        "START_SESSION response does not match a post-READY Client request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeStartSessionResponse(
      response_bytes + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_START_SESSION_RESPONSE_PAYLOAD_SIZE, &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "START_SESSION response payload", result);
    goto cleanup;
  }

  output =
      create_start_session_response(env, envelope.correlation_id, &response);

cleanup:
  secure_clear(&response, sizeof(response));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(response_bytes, sizeof(response_bytes));
  return output;
}

/**
 * @brief Decode one complete successful replacement preparation response.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param response_bytes_input Complete preface-free response frame.
 * @return Immutable Kotlin preparation response, or null with an exception
 * pending.
 */
JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePostReadyPrepareSessionReplacementResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[PREPARE_SESSION_REPLACEMENT_RESPONSE_FRAME_SIZE];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1PrepareSessionReplacementResponse response;
  MoonlightProtocolResult result;
  jclass response_class = NULL;
  jmethodID response_constructor = NULL;
  jbyteArray replacement_id = NULL;
  jobject successor = NULL;
  jobject output = NULL;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&envelope, 0, sizeof(envelope));
  memset(&response, 0, sizeof(response));

  if (!copy_exact(env, response_bytes_input, response_bytes,
                  sizeof(response_bytes),
                  "PREPARE_SESSION_REPLACEMENT response has the wrong size")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      response_bytes, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "PREPARE_SESSION_REPLACEMENT response envelope",
                          result);
    goto cleanup;
  }
  if (envelope.message_type !=
          MOONLIGHT_PROTOCOL_V1_MESSAGE_PREPARE_SESSION_REPLACEMENT ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id < (uint64_t)POST_READY_CORRELATION_ID_MIN ||
      envelope.correlation_id > (uint64_t)INT64_MAX ||
      envelope.payload_length !=
          MOONLIGHT_PROTOCOL_V1_PREPARE_SESSION_REPLACEMENT_RESPONSE_PAYLOAD_SIZE) {
    throw_illegal_argument(env, "PREPARE_SESSION_REPLACEMENT response does not "
                                "match a post-READY request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodePrepareSessionReplacementResponse(
      response_bytes + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_PREPARE_SESSION_REPLACEMENT_RESPONSE_PAYLOAD_SIZE,
      &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "PREPARE_SESSION_REPLACEMENT response payload",
                          result);
    goto cleanup;
  }

  response_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/PrepareSessionReplacementResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  response_constructor = (*env)->GetMethodID(
      env, response_class, "<init>",
      "(J[BLcom/limelight/nvstream/quic/StartSessionResponse;J)V");
  if (response_constructor == NULL) {
    goto cleanup;
  }
  replacement_id = create_byte_array(env, response.replacement_id,
                                     sizeof(response.replacement_id));
  if (replacement_id == NULL) {
    goto cleanup;
  }
  successor = create_start_session_response(env, envelope.correlation_id,
                                            &response.successor);
  if (successor == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(
      env, response_class, response_constructor, (jlong)envelope.correlation_id,
      replacement_id, successor, (jlong)response.commit_lifetime_milliseconds);
  if (output == NULL && !(*env)->ExceptionCheck(env)) {
    throw_illegal_state(
        env, "Unable to construct decoded replacement preparation response");
  }

cleanup:
  if (successor != NULL) {
    (*env)->DeleteLocalRef(env, successor);
  }
  if (replacement_id != NULL) {
    (*env)->DeleteLocalRef(env, replacement_id);
  }
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  secure_clear(&response, sizeof(response));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(response_bytes, sizeof(response_bytes));
  return output;
}

/**
 * @brief Decodes one complete successful post-READY REQUEST_IDR response frame.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param response_bytes_input Complete preface-free response frame.
 * @return Immutable Kotlin REQUEST_IDR response, or null with an exception
 * pending.
 */
JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePostReadyRequestIdrResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[REQUEST_IDR_RESPONSE_FRAME_SIZE];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1RequestIdrResponse response;
  MoonlightProtocolResult result;
  jclass response_class = NULL;
  jmethodID response_constructor = NULL;
  jobject output = NULL;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&envelope, 0, sizeof(envelope));
  memset(&response, 0, sizeof(response));

  if (!copy_exact(
          env, response_bytes_input, response_bytes, sizeof(response_bytes),
          "REQUEST_IDR response must have the exact successful byte count")) {
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeMessageEnvelope(
      response_bytes, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "REQUEST_IDR response envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_REQUEST_IDR ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id < (uint64_t)POST_READY_CORRELATION_ID_MIN ||
      envelope.correlation_id > (uint64_t)INT64_MAX ||
      envelope.payload_length !=
          MOONLIGHT_PROTOCOL_V1_REQUEST_IDR_RESPONSE_PAYLOAD_SIZE) {
    throw_illegal_argument(
        env, "REQUEST_IDR response does not match a post-READY Client request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeRequestIdrResponse(
      response_bytes + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_REQUEST_IDR_RESPONSE_PAYLOAD_SIZE, &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "REQUEST_IDR response payload", result);
    goto cleanup;
  }

  response_class =
      (*env)->FindClass(env, "com/limelight/nvstream/quic/RequestIdrResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  response_constructor =
      (*env)->GetMethodID(env, response_class, "<init>", "(JI)V");
  if (response_constructor == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(env, response_class, response_constructor,
                             (jlong)envelope.correlation_id,
                             (jint)response.selected_repair);
  if (output == NULL && !(*env)->ExceptionCheck(env)) {
    throw_illegal_state(env,
                        "Unable to construct decoded REQUEST_IDR response");
  }

cleanup:
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  secure_clear(&response, sizeof(response));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(response_bytes, sizeof(response_bytes));
  return output;
}

/**
 * @brief Decodes one complete successful post-READY GET_HOST_INFO response
 * frame.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param response_bytes_input Complete preface-free response frame.
 * @return Immutable Java Host information, or null with an exception pending.
 */
JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePostReadyHostInfoResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t response_bytes[HOST_INFO_RESPONSE_FRAME_MAX];
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolV1HostInfoResponse response;
  jclass response_class = NULL;
  jmethodID constructor = NULL;
  jbyteArray host_id = NULL;
  jbyteArray display_name = NULL;
  jbyteArray software_version = NULL;
  jobject output = NULL;
  MoonlightProtocolResult result;
  jsize response_size;
  (void)clazz;
  memset(response_bytes, 0, sizeof(response_bytes));
  memset(&envelope, 0, sizeof(envelope));
  memset(&response, 0, sizeof(response));

  if (response_bytes_input == NULL) {
    throw_illegal_argument(env, "GET_HOST_INFO response frame is required");
    goto cleanup;
  }
  response_size = (*env)->GetArrayLength(env, response_bytes_input);
  if (response_size < (jsize)HOST_INFO_RESPONSE_FRAME_MIN ||
      response_size > (jsize)HOST_INFO_RESPONSE_FRAME_MAX) {
    throw_illegal_argument(
        env, "GET_HOST_INFO response has an unexpected byte count");
    goto cleanup;
  }
  (*env)->GetByteArrayRegion(env, response_bytes_input, 0, response_size,
                             (jbyte *)response_bytes);
  if ((*env)->ExceptionCheck(env)) {
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodeMessageEnvelope(
      response_bytes, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "GET_HOST_INFO response envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_GET_HOST_INFO ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id < (uint64_t)POST_READY_CORRELATION_ID_MIN ||
      envelope.correlation_id > (uint64_t)INT64_MAX ||
      envelope.payload_length !=
          (uint32_t)response_size -
              MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(
        env,
        "GET_HOST_INFO response does not match a post-READY Client request");
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodeHostInfoResponse(
      response_bytes + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      envelope.payload_length, &response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "GET_HOST_INFO response payload", result);
    goto cleanup;
  }

  response_class =
      (*env)->FindClass(env, "com/limelight/nvstream/quic/HostInfoResponse");
  if (response_class == NULL) {
    goto cleanup;
  }
  constructor =
      (*env)->GetMethodID(env, response_class, "<init>", "(J[B[B[BIJIIJJI)V");
  if (constructor == NULL) {
    goto cleanup;
  }
  host_id = create_byte_array(env, response.host_id, sizeof(response.host_id));
  if (host_id == NULL) {
    goto cleanup;
  }
  display_name =
      create_byte_array(env, response.display_name, response.display_name_size);
  if (display_name == NULL) {
    goto cleanup;
  }
  software_version = create_byte_array(env, response.software_version,
                                       response.software_version_size);
  if (software_version == NULL) {
    goto cleanup;
  }
  output = (*env)->NewObject(
      env, response_class, constructor, (jlong)envelope.correlation_id, host_id,
      display_name, software_version, (jint)response.configured_quic_port,
      (jlong)response.capability_bits,
      (jint)response.maximum_active_stream_sessions,
      (jint)response.available_stream_session_slots,
      (jlong)response.acl_permission_bits,
      (jlong)response.authorization_generation,
      (jint)response.instance_visibility);

cleanup:
  if (host_id != NULL) {
    (*env)->DeleteLocalRef(env, host_id);
  }
  if (display_name != NULL) {
    (*env)->DeleteLocalRef(env, display_name);
  }
  if (software_version != NULL) {
    (*env)->DeleteLocalRef(env, software_version);
  }
  if (response_class != NULL) {
    (*env)->DeleteLocalRef(env, response_class);
  }
  secure_clear(response_bytes, sizeof(response_bytes));
  secure_clear(&envelope, sizeof(envelope));
  secure_clear(&response, sizeof(response));
  return output;
}

/**
 * @brief Decodes one complete successful post-READY GET_DISPLAY_LIST response
 * frame.
 *
 * @param env JNI environment.
 * @param clazz Ignored declaring class.
 * @param response_bytes_input Complete preface-free response frame.
 * @return Immutable Kotlin Display Catalog snapshot, or null with an exception
 * pending.
 */
JNIEXPORT jobject JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeDecodePostReadyGetDisplayListResponse(
    JNIEnv *env, jclass clazz, jbyteArray response_bytes_input) {
  uint8_t *response_bytes = NULL;
  MoonlightProtocolV1GetDisplayListResponse *response = NULL;
  MoonlightProtocolV1MessageEnvelope envelope;
  MoonlightProtocolResult result;
  jclass display_class = NULL;
  jclass list_class = NULL;
  jclass snapshot_class = NULL;
  jmethodID display_constructor = NULL;
  jmethodID list_constructor = NULL;
  jmethodID list_add = NULL;
  jmethodID snapshot_constructor = NULL;
  jobject displays = NULL;
  jobject output = NULL;
  jsize response_size = 0;
  size_t index;
  (void)clazz;
  memset(&envelope, 0, sizeof(envelope));

  if (response_bytes_input == NULL) {
    throw_illegal_argument(env, "GET_DISPLAY_LIST response frame is required");
    goto cleanup;
  }
  response_size = (*env)->GetArrayLength(env, response_bytes_input);
  if (response_size < (jsize)GET_DISPLAY_LIST_RESPONSE_FRAME_MIN ||
      response_size > (jsize)GET_DISPLAY_LIST_RESPONSE_FRAME_MAX) {
    throw_illegal_argument(
        env, "GET_DISPLAY_LIST response has an unexpected byte count");
    goto cleanup;
  }
  response_bytes = (uint8_t *)malloc((size_t)response_size);
  response =
      (MoonlightProtocolV1GetDisplayListResponse *)calloc(1, sizeof(*response));
  if (response_bytes == NULL || response == NULL) {
    throw_out_of_memory(
        env, "Unable to allocate native GET_DISPLAY_LIST decode storage");
    goto cleanup;
  }
  (*env)->GetByteArrayRegion(env, response_bytes_input, 0, response_size,
                             (jbyte *)response_bytes);
  if ((*env)->ExceptionCheck(env)) {
    goto cleanup;
  }

  result = MoonlightProtocolV1DecodeMessageEnvelope(
      response_bytes, MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX, &envelope);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "GET_DISPLAY_LIST response envelope", result);
    goto cleanup;
  }
  if (envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_GET_DISPLAY_LIST ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_RESPONSE ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id < (uint64_t)POST_READY_CORRELATION_ID_MIN ||
      envelope.correlation_id > (uint64_t)INT64_MAX ||
      envelope.payload_length !=
          (uint32_t)response_size -
              MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    throw_illegal_argument(
        env,
        "GET_DISPLAY_LIST response does not match a post-READY Client request");
    goto cleanup;
  }
  result = MoonlightProtocolV1DecodeGetDisplayListResponse(
      response_bytes + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
      envelope.payload_length, response);
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "GET_DISPLAY_LIST response payload", result);
    goto cleanup;
  }
  if (response->entry_count > MOONLIGHT_PROTOCOL_V1_DISPLAY_LIST_MAX_ENTRIES) {
    throw_illegal_argument(
        env, "GET_DISPLAY_LIST decoder returned too many Displays");
    goto cleanup;
  }

  display_class =
      (*env)->FindClass(env, "com/limelight/nvstream/quic/QuicDisplayTarget");
  if (display_class == NULL) {
    goto cleanup;
  }
  list_class = (*env)->FindClass(env, "java/util/ArrayList");
  if (list_class == NULL) {
    goto cleanup;
  }
  snapshot_class = (*env)->FindClass(
      env, "com/limelight/nvstream/quic/DisplayCatalogSnapshot");
  if (snapshot_class == NULL) {
    goto cleanup;
  }
  display_constructor =
      (*env)->GetMethodID(env, display_class, "<init>", "([B[BJJJJIII)V");
  if (display_constructor == NULL) {
    goto cleanup;
  }
  list_constructor = (*env)->GetMethodID(env, list_class, "<init>", "(I)V");
  if (list_constructor == NULL) {
    goto cleanup;
  }
  list_add =
      (*env)->GetMethodID(env, list_class, "add", "(Ljava/lang/Object;)Z");
  if (list_add == NULL) {
    goto cleanup;
  }
  snapshot_constructor = (*env)->GetMethodID(env, snapshot_class, "<init>",
                                             "(JJLjava/util/List;)V");
  if (snapshot_constructor == NULL) {
    goto cleanup;
  }
  displays = (*env)->NewObject(env, list_class, list_constructor,
                               (jint)response->entry_count);
  if (displays == NULL) {
    goto cleanup;
  }

  for (index = 0; index < response->entry_count; ++index) {
    MoonlightProtocolV1DisplayRecord *record = &response->entries[index];
    jbyteArray display_id = NULL;
    jbyteArray label = NULL;
    jobject display = NULL;
    jboolean added = JNI_FALSE;

    display_id =
        create_byte_array(env, record->display_id, sizeof(record->display_id));
    if (display_id == NULL) {
      goto cleanup;
    }
    label = create_byte_array(env, record->label, record->label_size);
    if (label == NULL) {
      (*env)->DeleteLocalRef(env, display_id);
      goto cleanup;
    }
    display = (*env)->NewObject(
        env, display_class, display_constructor, display_id, label,
        (jlong)record->width, (jlong)record->height,
        (jlong)record->refresh_rate_numerator,
        (jlong)record->refresh_rate_denominator, (jint)record->origin_x,
        (jint)record->origin_y, (jint)record->flags);
    if (display == NULL) {
      (*env)->DeleteLocalRef(env, label);
      (*env)->DeleteLocalRef(env, display_id);
      goto cleanup;
    }
    added = (*env)->CallBooleanMethod(env, displays, list_add, display);
    if (!(*env)->ExceptionCheck(env) && added != JNI_TRUE) {
      throw_illegal_state(
          env, "ArrayList rejected a decoded GET_DISPLAY_LIST Display");
    }
    (*env)->DeleteLocalRef(env, display);
    (*env)->DeleteLocalRef(env, label);
    (*env)->DeleteLocalRef(env, display_id);
    if ((*env)->ExceptionCheck(env) || added != JNI_TRUE) {
      goto cleanup;
    }
  }

  output = (*env)->NewObject(env, snapshot_class, snapshot_constructor,
                             (jlong)envelope.correlation_id,
                             (jlong)response->catalog_revision, displays);
  if (output == NULL && !(*env)->ExceptionCheck(env)) {
    throw_illegal_state(
        env, "Unable to construct decoded GET_DISPLAY_LIST snapshot");
  }

cleanup:
  if (displays != NULL) {
    (*env)->DeleteLocalRef(env, displays);
  }
  if (snapshot_class != NULL) {
    (*env)->DeleteLocalRef(env, snapshot_class);
  }
  if (list_class != NULL) {
    (*env)->DeleteLocalRef(env, list_class);
  }
  if (display_class != NULL) {
    (*env)->DeleteLocalRef(env, display_class);
  }
  clear_and_free((uint8_t *)response, response == NULL ? 0 : sizeof(*response));
  clear_and_free(response_bytes, response_size < 0 ? 0 : (size_t)response_size);
  secure_clear(&envelope, sizeof(envelope));
  return output;
}

JNIEXPORT void JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeValidateCredentialSpki(
    JNIEnv *env, jclass clazz, jint credential_scheme,
    jbyteArray credential_spki) {
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_RSA2048_CREDENTIAL_SPKI_SIZE];
  size_t encoded_size = 0;
  (void)clazz;
  if (!copy_bounded(env, credential_spki, encoded, sizeof(encoded),
                    &encoded_size,
                    "credentialSpki exceeds the protocol maximum")) {
    secure_clear(encoded, sizeof(encoded));
    return;
  }
  MoonlightProtocolResult result = MoonlightProtocolV1ValidateCredentialSpki(
      (MoonlightProtocolV1CredentialScheme)credential_scheme, encoded,
      encoded_size);
  secure_clear(encoded, sizeof(encoded));
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Client Credential SPKI", result);
  }
}

JNIEXPORT void JNICALL
Java_com_limelight_nvstream_jni_ProtocolV1Bridge_nativeValidateProofSignature(
    JNIEnv *env, jclass clazz, jint credential_scheme, jbyteArray signature) {
  uint8_t encoded[MOONLIGHT_PROTOCOL_V1_RSA2048_SIGNATURE_SIZE];
  size_t encoded_size = 0;
  (void)clazz;
  if (!copy_bounded(env, signature, encoded, sizeof(encoded), &encoded_size,
                    "signature exceeds the protocol maximum")) {
    secure_clear(encoded, sizeof(encoded));
    return;
  }
  MoonlightProtocolResult result = MoonlightProtocolV1ValidateProofSignature(
      (MoonlightProtocolV1CredentialScheme)credential_scheme, encoded,
      encoded_size);
  secure_clear(encoded, sizeof(encoded));
  if (result != MOONLIGHT_PROTOCOL_RESULT_OK) {
    throw_protocol_result(env, "Client Proof signature", result);
  }
}
