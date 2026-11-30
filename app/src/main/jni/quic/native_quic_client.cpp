/**
 * @file native_quic_client.cpp
 * @brief Instance-owned MsQuic client and JNI boundary for Artemis protocol v1.
 *
 * This file deliberately does not use MoonBridge or the legacy process-global
 * callback state. Every handle owns one callback proxy, one MsQuic connection,
 * and one monotonically increasing event sequence. Java ownership may be
 * released immediately after requesting close: a native callback cookie and
 * cleanup worker retain the instance until MsQuic callback rundown completes.
 */

/**
 * @brief Enable the pinned MsQuic v2.6 regular TLS exporter declaration.
 */
#define QUIC_API_ENABLE_PREVIEW_FEATURES 1

#include <jni.h>
#include <msquic.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <moonlight/protocol/input.h>
#include <moonlight/protocol/mic.h>
#include <moonlight/protocol/control.h>
#include <moonlight/protocol/wire.h>

#include "native_quic_audio_receiver.h"
#include "native_quic_security.h"
#include "native_quic_send_budget.h"
#include "native_quic_video_reassembler.h"

namespace artemis::quic {

namespace {

constexpr std::int32_t PROFILE_PAIRING = 0; ///< Pairing ALPN profile.
constexpr std::int32_t PROFILE_STREAMING =
    1; ///< Authenticated streaming ALPN profile.
constexpr std::int32_t STATUS_SUCCESS = 0; ///< Successful native operation.
constexpr std::int32_t STATUS_TRANSPORT_FAILURE =
    -1; ///< MsQuic or local transport failure.
constexpr std::int32_t STATUS_HOST_IDENTITY_MISMATCH =
    -2; ///< Pinned Host identity mismatch.
constexpr std::int32_t STATUS_TLS_FAILURE =
    -3; ///< TLS admission or exporter failure.
constexpr std::int32_t STATUS_PROTOCOL_FAILURE =
    -4; ///< Protocol invariant violation.
constexpr std::int32_t STATUS_CANCELLED =
    -5; ///< Send cancelled during shutdown.
constexpr std::int32_t INPUT_TRANSITION_REJECTED =
    0; ///< Input replacement left the predecessor unchanged.
constexpr std::int32_t INPUT_TRANSITION_READY =
    1; ///< Successor input binding became ready synchronously.
constexpr std::int32_t INPUT_TRANSITION_RETIRING =
    2; ///< Predecessor lane retirement will complete asynchronously.
constexpr std::uint64_t MAX_QUIC_APPLICATION_CODE =
    (std::uint64_t{1} << 62) - 1; ///< RFC 9000 variable-length integer ceiling.
constexpr std::uint64_t MAX_QUIC_STREAM_ID =
    MAX_QUIC_APPLICATION_CODE; ///< Largest RFC 9000 stream identifier.
constexpr std::uint64_t APP_CODE_NONE =
    0; ///< No protocol-v1 application close reason.
constexpr std::uint64_t APP_CODE_NORMAL =
    0x1000; ///< Normal local application shutdown.
constexpr std::uint64_t APP_CODE_PROTOCOL_FAILURE =
    0x1001; ///< Protocol invariant rejection.
constexpr std::uint64_t APP_CODE_RESOURCE_LIMIT =
    0x1004; ///< Java callback resource rejection.
constexpr std::size_t EXPORTER_SIZE =
    32; ///< Protocol-v1 regular exporter size.
constexpr std::size_t MAX_HOST_BYTES =
    1024; ///< Defensive JNI Host input limit.
constexpr std::size_t MAX_CERTIFICATE_BYTES =
    64 * 1024; ///< Portable leaf DER input cap.
constexpr std::size_t MAX_RESUMPTION_TICKET_BYTES =
    16 * 1024; ///< Volatile opaque client ticket copy ceiling.
constexpr std::size_t MAX_NATIVE_HANDLES =
    64; ///< Process-wide Java-owned connection cap.
constexpr std::size_t MAX_RETIRED_MEDIA_GENERATIONS =
    8; ///< Bounded stale-DATAGRAM wire-ID retirement fence.
constexpr std::size_t MIN_RELIABLE_INPUT_FRAME_BYTES =
    MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +
    MOONLIGHT_PROTOCOL_V1_POINTER_SCROLL_PAYLOAD_SIZE; ///< Exact preface-free
                                                        ///< POINTER_SCROLL notification.
constexpr std::size_t MAX_RELIABLE_INPUT_FRAME_BYTES =
    MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE +
    MOONLIGHT_PROTOCOL_V1_TOUCH_EDGE_PAYLOAD_SIZE; ///< Exact preface-free
                                                   ///< TOUCH_EDGE notification.
constexpr std::size_t MIN_INPUT_DATAGRAM_BYTES =
    MOONLIGHT_PROTOCOL_V1_POINTER_ABSOLUTE_DATAGRAM_SIZE; ///< Smallest exact
                                                         ///< input DATAGRAM.
constexpr std::size_t MAX_INPUT_DATAGRAM_BYTES =
    MOONLIGHT_PROTOCOL_V1_TOUCH_MOVE_DATAGRAM_SIZE; ///< Largest exact input
                                                    ///< DATAGRAM.
constexpr std::size_t MAX_OUTSTANDING_INPUT_DATAGRAM_SENDS =
    8; ///< Maximum coalescible MOVE sends retained by MsQuic.
constexpr std::size_t MAX_OUTSTANDING_INPUT_DATAGRAM_SEND_BYTES =
    MAX_OUTSTANDING_INPUT_DATAGRAM_SENDS *
    MAX_INPUT_DATAGRAM_BYTES; ///< Aggregate real-time input ownership ceiling.
constexpr std::size_t MIC_DATAGRAM_MIN_BYTES =
    MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
    MOONLIGHT_PROTOCOL_V1_MIC_MIN_PAYLOAD_SIZE; ///< Smallest MIC DATAGRAM.
constexpr std::size_t MIC_DATAGRAM_MAX_BYTES =
    MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
    MOONLIGHT_PROTOCOL_V1_MIC_MAX_PAYLOAD_SIZE; ///< Largest MIC DATAGRAM.
constexpr std::size_t MAX_OUTSTANDING_MIC_DATAGRAM_SENDS =
    32; ///< Maximum queued MIC sends retained by MsQuic.
constexpr std::size_t MAX_OUTSTANDING_MIC_DATAGRAM_SEND_BYTES =
    MAX_OUTSTANDING_MIC_DATAGRAM_SENDS * MIC_DATAGRAM_MAX_BYTES;
                                     ///< Aggregate MIC ownership ceiling.
constexpr char PAIRING_ALPN[] =
    "sunshine-pair/1"; ///< Pairing protocol-v1 ALPN.
constexpr char STREAMING_ALPN[] =
    "sunshine-stream/1"; ///< Streaming protocol-v1 ALPN.
constexpr char REGULAR_EXPORTER_LABEL[] =
    "EXPORTER-Sunshine-Client-Auth-v1"; ///< Exact regular TLS exporter label.
constexpr char PINNED_MSQUIC_GIT_HASH[] =
    "5895bf3e1bc35a4f0701b4054b7bc3369ca4dd95"; ///< Validated exporter and
                                                ///< resumption ABI
                                                ///< build.
constexpr QUIC_REGISTRATION_CONFIG REGISTRATION_CONFIG{
    "Artemis",
    QUIC_EXECUTION_PROFILE_LOW_LATENCY,
}; ///< MsQuic registration configuration.

static_assert(sizeof(REGULAR_EXPORTER_LABEL) == 33);
static_assert(sizeof(PINNED_MSQUIC_GIT_HASH) == 41);
static_assert(MIN_RELIABLE_INPUT_FRAME_BYTES == 58);
static_assert(MAX_RELIABLE_INPUT_FRAME_BYTES == 72);
static_assert(MIN_INPUT_DATAGRAM_BYTES == 28);
static_assert(MAX_INPUT_DATAGRAM_BYTES == 40);

/**
 * @brief Native connection lifecycle states.
 */
enum class phase_e {
  created,     ///< Java handle exists but native transport has not started.
  starting,    ///< MsQuic resources or the initial connection attempt are being
               ///< created.
  handshaking, ///< ConnectionStart succeeded and TLS admission is pending.
  awaiting_promotion, ///< Handshake event was accepted; only client stream 0 is
                      ///< usable.
  promoted,           ///< Post-proof coordinator promoted the connection.
  closing,            ///< Shutdown was requested or reported.
  closed, ///< Native handles completed callback rundown and were destroyed.
};

/**
 * @brief Result of validating and dispatching one stream receive indication.
 */
enum class receive_result_e {
  accepted,         ///< The contiguous bytes were accepted by the Java callback
                    ///< boundary.
  protocol_failure, ///< MsQuic supplied data that violated stream-0 invariants.
  resource_rejected, ///< The bounded Java callback boundary rejected valid
                     ///< data.
};

/**
 * @brief Owns every native receive object for one immutable Stream Session.
 */
struct media_receive_generation_t {
  std::uint32_t session_wire_id{}; ///< Exact nonzero generation selector.
  std::unique_ptr<video_reassembler_t>
      video; ///< Independent bounded Video reassembly state.
  std::unique_ptr<audio_receiver_t>
      audio; ///< Independent Opus/FEC state when Audio is negotiated.

  /**
   * @brief Drop all retained media while preserving the immutable generation.
   */
  void reset() noexcept {
    video->reset();
    if (audio) {
      audio->reset();
    }
  }
};

/**
 * @brief Classifies a DATAGRAM's receive-generation selector.
 */
enum class media_generation_route_e {
  active,   ///< Route into the currently published predecessor or successor.
  prepared, ///< Route into the dormant successor before correlated commit.
  retired,  ///< Silently drop against a bounded retirement tombstone.
  unknown,  ///< Fail closed because no known generation owns the selector.
};

/**
 * @brief Cached callback method identifiers for one CallbackProxy class.
 */
struct callback_methods_t {
  jmethodID verify_certificate{}; ///< `verifyPeerCertificate(byte[], byte[])`.
  jmethodID handshake{}; ///< `onHandshakeComplete(int, byte[], byte[], bool,
                         ///< long)`.
  jmethodID resumption_ticket{}; ///< `onResumptionTicket(byte[], long)`.
  jmethodID
      stream_data{}; ///< `onStream0Data(long, byte[], boolean, boolean, long)`.
  jmethodID video_access_unit{}; ///< `onVideoAccessUnit(byte[], long, boolean,
                                 ///< long, long, long)`.
  jmethodID video_recovery_required{}; ///< `onVideoRecoveryRequired(long, int,
                                       ///< long)`.
  jmethodID audio_pcm_block{};   ///< `onAudioPcmBlock(short[], long, long, int,
                                 ///< int, long)`.
  jmethodID input_sender_ready{}; ///< `onDirectInputSenderReady(long, long)`.
  jmethodID send_complete{};     ///< `onStream0SendComplete(long, int, long)`.
  jmethodID closed{};            ///< `onClosed(int, long, long)`.
};

/**
 * @brief Identifies the asynchronous operation owning one send context.
 */
enum class send_kind_e {
  early_hello,    ///< Sole pre-start Streaming Early Hello.
  control,        ///< Bidirectional Control Lane stream send.
  reliable_input, ///< Unidirectional Reliable Input Lane stream send.
  input_datagram, ///< Coalescible real-time input DATAGRAM send.
  mic_datagram,   ///< Real-time client microphone DATAGRAM send.
};

/**
 * @brief Send storage retained until MsQuic reports `SEND_COMPLETE`.
 */
struct send_context_t {
  std::vector<std::uint8_t>
      storage;          ///< Caller bytes owned for the complete async send.
  QUIC_BUFFER buffer{}; ///< Stable descriptor referencing `storage`.
  std::int64_t tag{};   ///< Opaque Java correlation tag.
  std::size_t
      reserved_bytes{}; ///< Connection budget returned with send ownership.
  send_kind_e kind{
      send_kind_e::control}; ///< Completion routing for this owned send.

  /**
   * @brief Erase the owned payload before releasing its allocation.
   */
  ~send_context_t() {
    if (!storage.empty()) {
      secure_erase(storage);
    }
  }
};

/**
 * @brief One already-burned pre-start Streaming resumption attempt.
 */
struct early_admission_start_t {
  std::vector<std::uint8_t> ticket; ///< Opaque MsQuic TLS ticket.
  std::vector<std::uint8_t> hello;  ///< Exact Control preface and CLIENT_HELLO.

  /** @brief Construct empty startup ownership. */
  early_admission_start_t() = default;

  /** @brief Move sole startup ownership. */
  early_admission_start_t(early_admission_start_t &&) noexcept = default;

  /** @brief Move sole startup ownership. */
  early_admission_start_t &
  operator=(early_admission_start_t &&) noexcept = default;

  /** @brief Early ticket ownership cannot be copied. */
  early_admission_start_t(const early_admission_start_t &) = delete;

  /** @brief Early ticket ownership cannot be copied. */
  early_admission_start_t &
  operator=(const early_admission_start_t &) = delete;

  /** @brief Overwrite ticket and Hello bytes when startup releases them. */
  ~early_admission_start_t() {
    secure_erase(ticket);
    secure_erase(hello);
  }
};

class native_connection_t;

/**
 * @brief Remove a terminal connection's registry lease if it still names that
 * instance.
 *
 * @param handle Opaque registry handle captured by the connection.
 * @param expected Connection that must still own the handle.
 */
void unregister_terminal_handle(std::int64_t handle,
                                const native_connection_t *expected) noexcept;

/**
 * @brief MsQuic callback cookie retaining the connection through native handle
 * close.
 */
struct callback_cookie_t {
  std::shared_ptr<native_connection_t>
      owner; ///< Connection retained through callback rundown.
};

/**
 * @brief Attach the current native callback thread to the JVM for one dispatch.
 */
class scoped_jni_env_t {
public:
  /**
   * @brief Acquire a `JNIEnv` for the current thread.
   *
   * @param vm Process Java VM captured by `nativeCreate`.
   */
  explicit scoped_jni_env_t(JavaVM *vm) noexcept : vm_{vm} {
    if (!vm_) {
      return;
    }
    void *raw = nullptr;
    const jint status = vm_->GetEnv(&raw, JNI_VERSION_1_6);
    if (status == JNI_OK) {
      env_ = static_cast<JNIEnv *>(raw);
    } else if (status == JNI_EDETACHED) {
#if defined(__ANDROID__)
      if (vm_->AttachCurrentThread(&env_, nullptr) == JNI_OK) {
        attached_ = true;
      }
#else
      void *attached_env = nullptr;
      if (vm_->AttachCurrentThread(&attached_env, nullptr) == JNI_OK) {
        env_ = static_cast<JNIEnv *>(attached_env);
        attached_ = true;
      }
#endif
    }
  }

  /**
   * @brief Detach a thread attached by this guard.
   */
  ~scoped_jni_env_t() {
    if (attached_) {
      vm_->DetachCurrentThread();
    }
  }

  scoped_jni_env_t(const scoped_jni_env_t &) = delete;
  scoped_jni_env_t &operator=(const scoped_jni_env_t &) = delete;

  /**
   * @brief Return the current thread environment.
   *
   * @return Environment, or null when attachment failed.
   */
  JNIEnv *get() const noexcept { return env_; }

private:
  JavaVM *vm_{};    ///< Process Java VM.
  JNIEnv *env_{};   ///< Thread-local JNI environment.
  bool attached_{}; ///< Whether this guard attached the thread.
};

/**
 * @brief Own one local JNI byte-array reference and conditionally erase its
 * storage.
 */
class scoped_jbyte_array_t {
public:
  /**
   * @brief Adopt one local byte-array reference.
   *
   * @param env Current JNI environment.
   * @param array Local array reference to erase and delete.
   */
  scoped_jbyte_array_t(JNIEnv *env, jbyteArray array) noexcept
      : env_{env}, array_{array} {}

  /**
   * @brief Transfer byte ownership to Java while retaining local-reference
   * cleanup.
   *
   * The destructor still deletes the JNI local reference, but the adopted array
   * remains untouched for the bounded Java event owner.
   */
  void relinquish_bytes() noexcept { erase_bytes_ = false; }

  /**
   * @brief Conditionally clear Java storage, then always release its local
   * reference.
   */
  ~scoped_jbyte_array_t() {
    if (!env_ || !array_) {
      return;
    }
    if (env_->ExceptionCheck()) {
      env_->ExceptionClear();
    }
    if (erase_bytes_) {
      const jsize length = env_->GetArrayLength(array_);
      static constexpr std::array<jbyte, 256> zeros{};
      for (jsize offset = 0; offset < length;) {
        const jsize chunk =
            std::min<jsize>(length - offset, static_cast<jsize>(zeros.size()));
        env_->SetByteArrayRegion(array_, offset, chunk, zeros.data());
        if (env_->ExceptionCheck()) {
          env_->ExceptionClear();
          break;
        }
        offset += chunk;
      }
    }
    env_->DeleteLocalRef(array_);
  }

  scoped_jbyte_array_t(const scoped_jbyte_array_t &) = delete;
  scoped_jbyte_array_t &operator=(const scoped_jbyte_array_t &) = delete;

private:
  JNIEnv *env_{};          ///< Environment owning the local reference.
  jbyteArray array_{};     ///< Adopted local array.
  bool erase_bytes_{true}; ///< Whether the Java storage remains native-owned.
};

/**
 * @brief Own one local JNI short-array reference and conditionally erase its
 * storage.
 */
class scoped_jshort_array_t {
public:
  /**
   * @brief Adopt one local short-array reference.
   *
   * @param env Current JNI environment.
   * @param array Local array reference to erase and delete.
   */
  scoped_jshort_array_t(JNIEnv *env, jshortArray array) noexcept
      : env_{env}, array_{array} {}

  /**
   * @brief Transfer sample ownership to Java while retaining local-reference
   * cleanup.
   */
  void relinquish_values() noexcept { erase_values_ = false; }

  /**
   * @brief Conditionally clear Java sample storage, then release its reference.
   */
  ~scoped_jshort_array_t() {
    if (!env_ || !array_) {
      return;
    }
    if (env_->ExceptionCheck()) {
      env_->ExceptionClear();
    }
    if (erase_values_) {
      const jsize length = env_->GetArrayLength(array_);
      static constexpr std::array<jshort, 128> zeros{};
      for (jsize offset = 0; offset < length;) {
        const jsize chunk =
            std::min<jsize>(length - offset, static_cast<jsize>(zeros.size()));
        env_->SetShortArrayRegion(array_, offset, chunk, zeros.data());
        if (env_->ExceptionCheck()) {
          env_->ExceptionClear();
          break;
        }
        offset += chunk;
      }
    }
    env_->DeleteLocalRef(array_);
  }

  scoped_jshort_array_t(const scoped_jshort_array_t &) = delete;
  scoped_jshort_array_t &operator=(const scoped_jshort_array_t &) = delete;

private:
  JNIEnv *env_{};           ///< Environment owning the local reference.
  jshortArray array_{};     ///< Adopted local array.
  bool erase_values_{true}; ///< Whether Java owns the decoded sample values.
};

/**
 * @brief Erase a byte container when leaving its scope.
 *
 * @tparam Container Contiguous container exposing `data()` and `size()`.
 */
template <class Container> class cleanse_guard_t {
public:
  /**
   * @brief Bind a container to erase.
   *
   * @param bytes Container erased by the destructor.
   */
  explicit cleanse_guard_t(Container &bytes) noexcept : bytes_{bytes} {}

  /**
   * @brief Erase all bytes in the bound container.
   */
  ~cleanse_guard_t() {
    if (!bytes_.empty()) {
      secure_erase(std::span<std::uint8_t>{
          bytes_.data(),
          bytes_.size(),
      });
    }
  }

  cleanse_guard_t(const cleanse_guard_t &) = delete;
  cleanse_guard_t &operator=(const cleanse_guard_t &) = delete;

private:
  Container &bytes_; ///< Borrowed container.
};

/**
 * @brief Verify that the loaded preview API is the exact exporter-tested MsQuic
 * build.
 *
 * @param api Open MsQuic API table.
 * @return Whether the exact v2.6 build and exporter function are present.
 */
bool supports_pinned_exporter(const QUIC_API_TABLE &api) noexcept {
  std::array<std::uint32_t, 4> version{};
  std::uint32_t version_size = sizeof(version);
  if (api.GetParam(nullptr, QUIC_PARAM_GLOBAL_LIBRARY_VERSION, &version_size,
                   version.data()) != QUIC_STATUS_SUCCESS ||
      version_size != sizeof(version) || version[0] != 2 || version[1] != 6) {
    return false;
  }

  std::array<char, 64> git_hash{};
  std::uint32_t hash_size = sizeof(git_hash);
  if (api.GetParam(nullptr, QUIC_PARAM_GLOBAL_LIBRARY_GIT_HASH, &hash_size,
                   git_hash.data()) != QUIC_STATUS_SUCCESS ||
      hash_size != sizeof(PINNED_MSQUIC_GIT_HASH) ||
      !std::equal(std::begin(PINNED_MSQUIC_GIT_HASH),
                  std::end(PINNED_MSQUIC_GIT_HASH), git_hash.begin())) {
    return false;
  }
  return api.ConnectionExportKeyingMaterial != nullptr;
}

/**
 * @brief Build conservative client settings with peer-created streams disabled.
 *
 * @param profile Pairing or Streaming ALPN profile.
 * @return Settings suitable for the exact protocol-v1 connection profile.
 */
QUIC_SETTINGS make_client_settings(std::int32_t profile) noexcept {
  QUIC_SETTINGS settings{};
  settings.HandshakeIdleTimeoutMs = 10'000;
  settings.IsSet.HandshakeIdleTimeoutMs = TRUE;
  settings.IdleTimeoutMs = 30'000;
  settings.IsSet.IdleTimeoutMs = TRUE;
  settings.KeepAliveIntervalMs = 5'000;
  settings.IsSet.KeepAliveIntervalMs = TRUE;
  settings.PeerBidiStreamCount = 0;
  settings.IsSet.PeerBidiStreamCount = TRUE;
  settings.PeerUnidiStreamCount = 0;
  settings.IsSet.PeerUnidiStreamCount = TRUE;
  settings.DatagramReceiveEnabled = profile == PROFILE_STREAMING ? TRUE : FALSE;
  settings.IsSet.DatagramReceiveEnabled = TRUE;
  return settings;
}

/**
 * @brief Convert a protocol profile to its only permitted ALPN token.
 *
 * @param profile Kotlin profile value.
 * @return ALPN token, or an empty view for an unsupported profile.
 */
std::string_view alpn_for_profile(std::int32_t profile) noexcept {
  if (profile == PROFILE_PAIRING) {
    return PAIRING_ALPN;
  }
  if (profile == PROFILE_STREAMING) {
    return STREAMING_ALPN;
  }
  return {};
}

/**
 * @brief Validate the JNI Host text before passing it to MsQuic.
 *
 * @param host Modified UTF-8 bytes copied from the Java string.
 * @return Whether the value is a bounded printable ASCII DNS name or IP
 * literal.
 */
bool valid_host_text(std::string_view host) noexcept {
  if (host.empty() || host.size() > MAX_HOST_BYTES) {
    return false;
  }
  return std::all_of(host.begin(), host.end(), [](unsigned char byte) {
    return byte >= 0x21 && byte <= 0x7e;
  });
}

/**
 * @brief Validate one complete preface-free Reliable Input notification.
 *
 * @param frame Candidate canonical envelope and payload.
 * @return Whether the frame is exactly one bounded INPUT_RELIABLE notification.
 */
bool valid_reliable_input_frame(std::span<const std::uint8_t> frame) noexcept {
  if (frame.size() < MIN_RELIABLE_INPUT_FRAME_BYTES ||
      frame.size() > MAX_RELIABLE_INPUT_FRAME_BYTES) {
    return false;
  }
  MoonlightProtocolV1MessageEnvelope envelope{};
  if (MoonlightProtocolV1DecodeMessageEnvelope(
          frame.data(), frame.size(),
          MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_PAYLOAD_MAX,
          &envelope) != MOONLIGHT_PROTOCOL_RESULT_OK ||
      envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_INPUT_RELIABLE ||
      envelope.flags != MOONLIGHT_PROTOCOL_V1_ENVELOPE_FLAG_NOTIFICATION ||
      envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id != 0) {
    return false;
  }
  if (
      frame.size() !=
      MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE + envelope.payload_length
  ) {
    return false;
  }
  const auto *payload =
      frame.data() + MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE;
  MoonlightProtocolV1ReliableInputSubtype subtype{};
  if (MoonlightProtocolV1DecodeReliableInputSubtype(
          payload, envelope.payload_length,
          &subtype) != MOONLIGHT_PROTOCOL_RESULT_OK) {
    return false;
  }
  switch (subtype) {
  case MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_KEY_EDGE: {
    MoonlightProtocolV1KeyEdge edge{};
    return MoonlightProtocolV1DecodeKeyEdgePayload(
               payload, envelope.payload_length, &edge) ==
           MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  case MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_POINTER_SCROLL: {
    MoonlightProtocolV1PointerScroll scroll{};
    return MoonlightProtocolV1DecodePointerScrollPayload(
               payload, envelope.payload_length, &scroll) ==
           MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  case MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_TOUCH_EDGE: {
    MoonlightProtocolV1TouchEdge edge{};
    return MoonlightProtocolV1DecodeTouchEdgePayload(
               payload, envelope.payload_length, &edge) ==
           MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  case MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_POINTER_BUTTON: {
    MoonlightProtocolV1PointerButtonEdge edge{};
    return MoonlightProtocolV1DecodePointerButtonPayload(
               payload, envelope.payload_length, &edge) ==
           MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  case MOONLIGHT_PROTOCOL_V1_RELIABLE_INPUT_POINTER_SCROLL_AT: {
    MoonlightProtocolV1PointerScrollAt scroll{};
    return MoonlightProtocolV1DecodePointerScrollAtPayload(
               payload, envelope.payload_length, &scroll) ==
           MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  }
  return false;
}

/**
 * @brief Validate one complete canonical real-time input DATAGRAM.
 *
 * @param session_wire_id Exact configured active Stream Session.
 * @param datagram Candidate complete real-time input DATAGRAM.
 * @return Whether the common codec accepts one exact session-bound subtype.
 */
bool valid_realtime_input_datagram(
    std::uint32_t session_wire_id,
    std::span<const std::uint8_t> datagram) noexcept {
  if (datagram.size() < MIN_INPUT_DATAGRAM_BYTES ||
      datagram.size() > MAX_INPUT_DATAGRAM_BYTES) {
    return false;
  }
  MoonlightProtocolV1RealtimeInputSubtype subtype{};
  if (MoonlightProtocolV1DecodeRealtimeInputSubtype(
          session_wire_id, datagram.data(), datagram.size(),
          &subtype) != MOONLIGHT_PROTOCOL_RESULT_OK) {
    return false;
  }
  switch (subtype) {
  case MOONLIGHT_PROTOCOL_V1_REALTIME_INPUT_POINTER_ABSOLUTE: {
    MoonlightProtocolV1PointerAbsolute position{};
    return MoonlightProtocolV1DecodePointerAbsoluteDatagram(
               session_wire_id, datagram.data(), datagram.size(),
               &position) == MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  case MOONLIGHT_PROTOCOL_V1_REALTIME_INPUT_TOUCH_MOVE: {
    MoonlightProtocolV1TouchMove move{};
    return MoonlightProtocolV1DecodeTouchMoveDatagram(
               session_wire_id, datagram.data(), datagram.size(),
               &move) == MOONLIGHT_PROTOCOL_RESULT_OK;
  }
  }
  return false;
}

/**
 * @brief Validate the sole exact pre-start Streaming Early Hello shape.
 *
 * @param bytes Candidate Control preface plus one complete CLIENT_HELLO.
 * @return Whether shared codecs accept the exact bounded canonical sequence.
 */
bool valid_early_hello(std::span<const std::uint8_t> bytes) noexcept {
  if (bytes.size() < MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE +
                         MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE ||
      bytes.size() > MOONLIGHT_PROTOCOL_V1_EARLY_HELLO_SIZE_MAX) {
    return false;
  }
  MoonlightProtocolV1LanePreface preface{};
  if (MoonlightProtocolV1DecodeLanePreface(
          bytes.data(), MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE,
          &preface) != MOONLIGHT_PROTOCOL_RESULT_OK ||
      preface.kind != MOONLIGHT_PROTOCOL_V1_LANE_CONTROL ||
      preface.session_wire_id != 0) {
    return false;
  }
  const std::size_t envelope_offset = MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE;
  MoonlightProtocolV1MessageEnvelope envelope{};
  if (MoonlightProtocolV1DecodeMessageEnvelope(
          bytes.data() + envelope_offset,
          MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
          MOONLIGHT_PROTOCOL_V1_CONTROL_PAYLOAD_MAX,
          &envelope) != MOONLIGHT_PROTOCOL_RESULT_OK ||
      envelope.message_type != MOONLIGHT_PROTOCOL_V1_MESSAGE_CLIENT_HELLO ||
      envelope.flags != 0 || envelope.status != MOONLIGHT_PROTOCOL_V1_STATUS_OK ||
      envelope.correlation_id != 2 ||
      envelope.payload_length != bytes.size() - envelope_offset -
                                     MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE) {
    return false;
  }
  MoonlightProtocolV1ClientHelloRequest hello{};
  return MoonlightProtocolV1DecodeClientHelloRequest(
             bytes.data() + envelope_offset +
                 MOONLIGHT_PROTOCOL_V1_MESSAGE_ENVELOPE_SIZE,
             envelope.payload_length, &hello) == MOONLIGHT_PROTOCOL_RESULT_OK;
}

/**
 * @brief Ask the kernel which local address it would now send from to reach
 * `remote`.
 *
 * Connecting a UDP socket sends nothing; it only resolves the route, so the
 * answer follows the current default network and any VPN routes the way the
 * connection's own packets would.
 */
bool routed_source_address(const QUIC_ADDR &remote, QUIC_ADDR &source) noexcept {
  const bool ipv6 = QuicAddrGetFamily(&remote) == QUIC_ADDRESS_FAMILY_INET6;
  const int fd = socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  const socklen_t remote_length =
      ipv6 ? sizeof(remote.Ipv6) : sizeof(remote.Ipv4);
  socklen_t source_length = sizeof(source);
  const bool resolved =
      connect(fd, &remote.Ip, remote_length) == 0 &&
      getsockname(fd, &source.Ip, &source_length) == 0;
  ::close(fd);
  return resolved;
}

/**
 * @brief One instance-owned native MsQuic client.
 */
class native_connection_t
    : public std::enable_shared_from_this<native_connection_t> {
public:
  /**
   * @brief Adopt one global Java callback reference.
   *
   * @param vm Process Java VM.
   * @param callback Global callback proxy reference.
   * @param methods Cached callback methods.
   * @param generation Opaque owner generation retained for lifetime
   * diagnostics.
   */
  native_connection_t(JavaVM *vm, jobject callback, callback_methods_t methods,
                      std::int64_t generation) noexcept
      : vm_{vm}, callback_{callback}, methods_{methods},
        generation_{generation} {}

  native_connection_t(const native_connection_t &) = delete;
  native_connection_t &operator=(const native_connection_t &) = delete;

  /**
   * @brief Bind the process registry handle before this instance can start.
   *
   * @param handle Positive opaque handle assigned by `register_handle`.
   */
  void bind_registry_handle(std::int64_t handle) noexcept {
    std::lock_guard lg{state_lock_};
    if (handle <= 0 || registry_handle_ != 0) {
      std::terminate();
    }
    registry_handle_ = handle;
  }

  /**
   * @brief Release the callback reference after every native owner is gone.
   */
  ~native_connection_t() {
    if (callback_) {
      scoped_jni_env_t scope{vm_};
      if (JNIEnv *env = scope.get()) {
        env->DeleteGlobalRef(callback_);
      }
      callback_ = nullptr;
    }
    secure_erase(expected_spki_);
    secure_erase(peer_spki_);
  }

  /**
   * @brief Start one fresh QUIC connection with a Host SPKI pin and no Client
   * TLS certificate.
   *
   * @param host Printable ASCII DNS name or IP literal.
   * @param port UDP destination port.
   * @param profile Pairing or streaming profile.
   * @param expected_spki Exact Host SPKI SHA-256 pin.
   * @param early_admission Burned Streaming ticket and exact Early Hello, when
   * attempting resumption.
   * @return Whether MsQuic accepted the asynchronous connection attempt.
   */
  bool start(std::string host, std::uint16_t port, std::int32_t profile,
             const spki_sha256_t &expected_spki,
             std::optional<early_admission_start_t> early_admission) noexcept {
    {
      std::lock_guard lg{state_lock_};
      if (phase_ != phase_e::created || released_) {
        return false;
      }
      phase_ = phase_e::starting;
      profile_ = profile;
      expected_spki_ = expected_spki;
    }

    const std::string_view alpn = alpn_for_profile(profile);
    if (!valid_host_text(host) || port == 0 || alpn.empty() ||
        (early_admission.has_value() &&
         (profile != PROFILE_STREAMING || early_admission->ticket.empty() ||
          early_admission->ticket.size() > MAX_RESUMPTION_TICKET_BYTES ||
          !valid_early_hello(early_admission->hello)))) {
      fail_unstarted();
      return false;
    }

    const QUIC_API_TABLE *api = nullptr;
    if (QUIC_FAILED(MsQuicOpen2(&api)) || !api) {
      fail_unstarted();
      return false;
    }
    {
      std::lock_guard lg{state_lock_};
      api_ = api;
    }
    if (!supports_pinned_exporter(*api)) {
      fail_unstarted();
      return false;
    }

    HQUIC registration = nullptr;
    if (QUIC_FAILED(
            api->RegistrationOpen(&REGISTRATION_CONFIG, &registration))) {
      fail_unstarted();
      return false;
    }
    {
      std::lock_guard lg{state_lock_};
      registration_ = registration;
    }

    const QUIC_SETTINGS settings = make_client_settings(profile);
    QUIC_BUFFER alpn_buffer{
        static_cast<std::uint32_t>(alpn.size()),
        reinterpret_cast<std::uint8_t *>(const_cast<char *>(alpn.data())),
    };
    HQUIC configuration = nullptr;
    if (QUIC_FAILED(api->ConfigurationOpen(registration, &alpn_buffer, 1,
                                           &settings, sizeof(settings), nullptr,
                                           &configuration))) {
      fail_unstarted();
      return false;
    }
    {
      std::lock_guard lg{state_lock_};
      configuration_ = configuration;
    }

    QUIC_CREDENTIAL_CONFIG credentials{};
    credentials.Type = QUIC_CREDENTIAL_TYPE_NONE;
    credentials.Flags = QUIC_CREDENTIAL_FLAG_CLIENT |
                        QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED |
                        QUIC_CREDENTIAL_FLAG_NO_CERTIFICATE_VALIDATION |
                        QUIC_CREDENTIAL_FLAG_USE_PORTABLE_CERTIFICATES;
    if (QUIC_FAILED(
            api->ConfigurationLoadCredential(configuration, &credentials))) {
      fail_unstarted();
      return false;
    }

    const auto callback_owner = weak_from_this().lock();
    auto *cookie = callback_owner ? new (std::nothrow)
                                        callback_cookie_t{callback_owner}
                                  : nullptr;
    if (!cookie) {
      fail_unstarted();
      return false;
    }
    HQUIC connection = nullptr;
    if (QUIC_FAILED(api->ConnectionOpen(registration, connection_callback,
                                        cookie, &connection))) {
      delete cookie;
      fail_unstarted();
      return false;
    }
    {
      std::lock_guard lg{state_lock_};
      callback_cookie_ = cookie;
      connection_ = connection;
      ++active_native_calls_;
    }

    if (early_admission.has_value()) {
      if (QUIC_FAILED(api->SetParam(
              connection, QUIC_PARAM_CONN_RESUMPTION_TICKET,
              static_cast<std::uint32_t>(early_admission->ticket.size()),
              early_admission->ticket.data()))) {
        fail_open_without_worker();
        return false;
      }

      HQUIC early_stream = nullptr;
      if (QUIC_FAILED(api->StreamOpen(connection, QUIC_STREAM_OPEN_FLAG_0_RTT,
                                      stream_callback, cookie,
                                      &early_stream)) ||
          !early_stream) {
        fail_open_without_worker();
        return false;
      }
      std::unique_ptr<send_context_t> early_context{
          new (std::nothrow) send_context_t};
      if (!early_context) {
        api->StreamClose(early_stream);
        fail_open_without_worker();
        return false;
      }
      early_context->storage = std::move(early_admission->hello);
      early_context->buffer.Length =
          static_cast<std::uint32_t>(early_context->storage.size());
      early_context->buffer.Buffer = early_context->storage.data();
      early_context->kind = send_kind_e::early_hello;
      {
        std::lock_guard lg{state_lock_};
        stream0_ = early_stream;
        stream0_opened_ = true;
        early_admission_attempted_ = true;
      }
      send_context_t *const submitted = early_context.release();
      const QUIC_STATUS early_status = api->StreamSend(
          early_stream, &submitted->buffer, 1,
          QUIC_SEND_FLAG_ALLOW_0_RTT | QUIC_SEND_FLAG_START, submitted);
      if (QUIC_FAILED(early_status)) {
        std::unique_ptr<send_context_t> rejected{submitted};
        {
          std::lock_guard lg{state_lock_};
          stream0_ = nullptr;
        }
        api->StreamClose(early_stream);
        fail_open_without_worker();
        return false;
      }
    }

    try {
      std::thread([self = shared_from_this()] {
        self->cleanup_worker();
      }).detach();
    } catch (...) {
      fail_open_without_worker();
      return false;
    }

    bool cancelled_before_start = false;
    {
      std::lock_guard lg{state_lock_};
      cancelled_before_start = close_requested_ || released_;
      if (!cancelled_before_start) {
        phase_ = phase_e::handshaking;
      }
    }

    QUIC_STATUS start_status = QUIC_STATUS_ABORTED;
    if (!cancelled_before_start) {
      start_status =
          api->ConnectionStart(connection, configuration,
                               QUIC_ADDRESS_FAMILY_UNSPEC, host.c_str(), port);
    }

    bool request_shutdown_after_start = false;
    bool released_during_start = false;
    std::int32_t shutdown_status = STATUS_SUCCESS;
    std::uint64_t shutdown_code = 0;
    {
      std::lock_guard lg{state_lock_};
      --active_native_calls_;
      start_call_returned_ = true;
      start_accepted_ = !QUIC_FAILED(start_status);
      released_during_start = released_;
      if (QUIC_FAILED(start_status)) {
        phase_ = phase_e::closing;
        close_status_ =
            cancelled_before_start ? STATUS_SUCCESS : STATUS_TRANSPORT_FAILURE;
        cleanup_requested_ = true;
      } else if (close_requested_) {
        request_shutdown_after_start = true;
        shutdown_status = close_status_;
        shutdown_code = close_app_code_;
      }
    }
    state_changed_.notify_all();

    if (request_shutdown_after_start) {
      begin_shutdown(shutdown_status, shutdown_code);
    }
    return !QUIC_FAILED(start_status) && !released_during_start;
  }

  /**
   * @brief Send one owned buffer on the sole client-initiated bidirectional
   * stream 0.
   *
   * @param payload Bytes copied from Java.
   * @param fin Whether this send closes the local stream direction.
   * @param tag Opaque completion tag.
   * @return Whether MsQuic accepted ownership of the send context.
   */
  bool send_stream0(std::vector<std::uint8_t> payload, bool fin,
                    std::int64_t tag) noexcept {
    cleanse_guard_t payload_guard{payload};
    if (!valid_stream_send_chunk_size(payload.size())) {
      return false;
    }

    std::lock_guard send_lg{send_lock_};
    const QUIC_API_TABLE *api = nullptr;
    HQUIC stream = nullptr;
    if (!acquire_stream_call(api, stream, fin)) {
      return false;
    }
    native_call_release_t release{*this};

    if (!stream) {
      HQUIC opened = nullptr;
      if (QUIC_FAILED(
              api->StreamOpen(connection_snapshot(), QUIC_STREAM_OPEN_FLAG_NONE,
                              stream_callback, callback_cookie_, &opened))) {
        return false;
      }
      bool reject_opened = false;
      {
        std::lock_guard lg{state_lock_};
        if (cleanup_started_ || phase_ == phase_e::closing ||
            phase_ == phase_e::closed) {
          reject_opened = true;
        } else {
          stream0_ = opened;
          stream0_opened_ = true;
          stream = opened;
        }
      }
      if (reject_opened) {
        api->StreamClose(opened);
        return false;
      }
      const QUIC_STATUS start_status =
          api->StreamStart(stream, QUIC_STREAM_START_FLAG_IMMEDIATE |
                                       QUIC_STREAM_START_FLAG_SHUTDOWN_ON_FAIL);
      if (QUIC_FAILED(start_status)) {
        {
          std::lock_guard lg{state_lock_};
          if (stream0_ == stream) {
            stream0_ = nullptr;
          }
          if (!retired_stream0_) {
            retired_stream0_ = stream;
          }
        }
        begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return false;
      }
    }

    std::unique_ptr<send_context_t> context{new (std::nothrow) send_context_t};
    if (!context) {
      return false;
    }
    context->storage = std::move(payload);
    context->buffer.Length =
        static_cast<std::uint32_t>(context->storage.size());
    context->buffer.Buffer =
        context->storage.empty() ? nullptr : context->storage.data();
    context->tag = tag;
    context->reserved_bytes = context->storage.size();
    if (!reserve_outbound_send(context->reserved_bytes)) {
      return false;
    }
    const QUIC_SEND_FLAGS flags =
        fin ? QUIC_SEND_FLAG_FIN : QUIC_SEND_FLAG_NONE;
    send_context_t *const send_context = context.release();
    const QUIC_STATUS send_status =
        api->StreamSend(stream, &send_context->buffer, 1, flags, send_context);
    if (QUIC_FAILED(send_status)) {
      release_outbound_send(send_context->reserved_bytes);
      std::unique_ptr<send_context_t> rejected_context{send_context};
      return false;
    }
    if (fin) {
      std::lock_guard lg{state_lock_};
      local_fin_submitted_ = true;
    }
    return true;
  }

  /**
   * @brief Promote a proof-admitted connection beyond the stream-0-only
   * barrier.
   *
   * The current minimum JNI surface intentionally exposes no media stream
   * methods. Promotion is still recorded here so future stream APIs have a
   * native fail-closed admission gate.
   *
   * @return Whether this call performed the sole valid promotion.
   */
  bool promote() noexcept {
    std::lock_guard lg{state_lock_};
    if (phase_ != phase_e::awaiting_promotion || cleanup_started_) {
      return false;
    }
    phase_ = phase_e::promoted;
    return true;
  }

  /**
   * @brief Atomically install the first Stream Session receive generation.
   *
   * @param session_wire_id Exact nonzero Stream Session wire identifier.
   * @param media_epoch Exact nonzero active Media Epoch.
   * @param complete_datagram Exact selected complete-DATAGRAM limit.
   * @param video_shard Exact selected Video coding-shard size.
   * @param codec_generation Exact nonzero H.264 configuration generation.
   * @param maximum_access_unit_bytes Exact Client-selected access-unit ceiling.
   * @param audio_enabled Whether this generation owns fixed-profile Opus Audio.
   * @param maximum_audio_packet_bytes Exact selected Opus packet ceiling, or
   * zero when Audio is disabled.
   * @return Whether the complete generation became active exactly once.
   */
  bool install_initial_media_receive_generation(
      std::uint32_t session_wire_id, std::uint32_t media_epoch,
      std::uint16_t complete_datagram, std::uint16_t video_shard,
      std::uint32_t codec_generation, std::uint32_t maximum_access_unit_bytes,
      std::uint8_t maximum_fec_percentage, bool frame_scoped_shards,
      bool audio_enabled, std::uint16_t maximum_audio_packet_bytes) noexcept {
    auto generation = create_media_receive_generation(
        session_wire_id, media_epoch, complete_datagram, video_shard,
        codec_generation, maximum_access_unit_bytes, maximum_fec_percentage,
        frame_scoped_shards, audio_enabled, maximum_audio_packet_bytes);
    if (!generation) {
      return false;
    }

    std::lock_guard media_lg{media_lock_};
    std::lock_guard state_lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_) {
      return false;
    }
    if (active_media_generation_ || prepared_media_generation_) {
      return false;
    }
    active_media_generation_ = std::move(generation);
    return true;
  }

  /**
   * @brief Atomically install one dormant successor receive generation.
   *
   * @param session_wire_id Exact fresh successor wire identifier.
   * @param media_epoch Exact fresh successor Media Epoch.
   * @param complete_datagram Exact selected complete-DATAGRAM limit.
   * @param video_shard Exact selected Video coding-shard size.
   * @param codec_generation Exact nonzero H.264 configuration generation.
   * @param maximum_access_unit_bytes Exact Client-selected access-unit ceiling.
   * @param audio_enabled Whether this generation owns fixed-profile Opus Audio.
   * @param maximum_audio_packet_bytes Exact selected Opus packet ceiling, or
   * zero when Audio is disabled.
   * @return Whether the sole prepared slot adopted the complete generation.
   */
  bool prepare_media_receive_generation(
      std::uint32_t session_wire_id, std::uint32_t media_epoch,
      std::uint16_t complete_datagram, std::uint16_t video_shard,
      std::uint32_t codec_generation, std::uint32_t maximum_access_unit_bytes,
      std::uint8_t maximum_fec_percentage, bool frame_scoped_shards,
      bool audio_enabled, std::uint16_t maximum_audio_packet_bytes) noexcept {
    auto generation = create_media_receive_generation(
        session_wire_id, media_epoch, complete_datagram, video_shard,
        codec_generation, maximum_access_unit_bytes, maximum_fec_percentage,
        frame_scoped_shards, audio_enabled, maximum_audio_packet_bytes);
    if (!generation) {
      return false;
    }

    std::lock_guard media_lg{media_lock_};
    std::lock_guard state_lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_) {
      return false;
    }
    if (!active_media_generation_ || prepared_media_generation_ ||
        active_media_generation_->session_wire_id == session_wire_id ||
        is_retired_media_wire_id_locked(session_wire_id)) {
      return false;
    }
    prepared_media_generation_ = std::move(generation);
    return true;
  }

  /**
   * @brief Promote one exact prepared successor and retire its predecessor.
   *
   * @param session_wire_id Exact prepared successor wire identifier.
   * @return Whether the active/prepared pointer swap completed atomically.
   */
  bool promote_prepared_media_receive_generation(
      std::uint32_t session_wire_id) noexcept {
    std::lock_guard media_lg{media_lock_};
    std::lock_guard state_lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_) {
      return false;
    }
    if (!active_media_generation_ || !prepared_media_generation_ ||
        prepared_media_generation_->session_wire_id != session_wire_id) {
      return false;
    }
    retire_media_wire_id_locked(active_media_generation_->session_wire_id);
    active_media_generation_ = std::move(prepared_media_generation_);
    return true;
  }

  /**
   * @brief Destroy one exact prepared successor without changing active media.
   *
   * @param session_wire_id Exact prepared successor wire identifier.
   * @return Whether the prepared generation was cancelled.
   */
  bool cancel_prepared_media_receive_generation(
      std::uint32_t session_wire_id) noexcept {
    std::lock_guard media_lg{media_lock_};
    std::lock_guard state_lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_) {
      return false;
    }
    if (!prepared_media_generation_ ||
        prepared_media_generation_->session_wire_id != session_wire_id) {
      return false;
    }
    retire_media_wire_id_locked(session_wire_id);
    prepared_media_generation_.reset();
    return true;
  }

  /**
   * @brief Reset retained Video, Audio, FEC, and decoder state for one active
   * generation.
   *
   * @param session_wire_id Exact active generation wire identifier.
   * @return Whether the exact active generation was reset.
   */
  bool reset_active_media_receive_generation(
      std::uint32_t session_wire_id) noexcept {
    std::lock_guard media_lg{media_lock_};
    std::lock_guard state_lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_) {
      return false;
    }
    if (!active_media_generation_ ||
        active_media_generation_->session_wire_id != session_wire_id) {
      return false;
    }
    active_media_generation_->reset();
    return true;
  }

  /**
   * @brief Bind one direct-display input sender after SESSION_READY succeeds.
   *
   * @param session_wire_id Exact active Stream Session wire identifier.
   * @param realtime_input_enabled Whether real-time input DATAGRAMs were
   * negotiated.
   * @return Whether the sender binding was installed exactly once.
   */
  bool configure_direct_input_sender(std::uint32_t session_wire_id,
                                     bool realtime_input_enabled) noexcept {
    std::lock_guard lg{state_lock_};
    if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
        cleanup_started_ || close_requested_ || session_wire_id == 0 ||
        input_sender_configured_ || pending_input_session_wire_id_ != 0 ||
        !realtime_input_enabled || !datagram_send_enabled_ ||
        datagram_max_send_length_ < MAX_INPUT_DATAGRAM_BYTES) {
      return false;
    }
    input_session_wire_id_ = session_wire_id;
    realtime_input_enabled_ = realtime_input_enabled;
    input_sender_configured_ = true;
    return true;
  }

  /**
   * @brief Fence one predecessor input generation and bind its successor.
   *
   * <p>An unopened predecessor requires no QUIC retirement and is replaced
   * synchronously. An opened Reliable Input Lane is gracefully finished; its
   * SHUTDOWN_COMPLETE callback binds the successor and publishes readiness.
   *
   * @param predecessor_session_wire_id Exact active predecessor identifier.
   * @param successor_session_wire_id Exact fresh successor identifier.
   * @param realtime_input_enabled Whether the successor negotiated the atomic
   * reliable-edge and real-time-move capability pair.
   * @return Rejected, ready, or retiring stable transition value.
   */
  std::int32_t
  replace_direct_input_sender(std::uint32_t predecessor_session_wire_id,
                              std::uint32_t successor_session_wire_id,
                              bool realtime_input_enabled) noexcept {
    if (predecessor_session_wire_id == 0 || successor_session_wire_id == 0 ||
        predecessor_session_wire_id == successor_session_wire_id ||
        !realtime_input_enabled) {
      return INPUT_TRANSITION_REJECTED;
    }

    std::lock_guard send_lg{send_lock_};
    const QUIC_API_TABLE *api = nullptr;
    HQUIC stream = nullptr;
    {
      std::lock_guard state_lg{state_lock_};
      if (profile_ != PROFILE_STREAMING || phase_ != phase_e::promoted ||
          cleanup_started_ || close_requested_ || !api_ ||
          !input_sender_configured_ ||
          input_session_wire_id_ != predecessor_session_wire_id ||
          pending_input_session_wire_id_ != 0 || !datagram_send_enabled_ ||
          datagram_max_send_length_ < MAX_INPUT_DATAGRAM_BYTES) {
        return INPUT_TRANSITION_REJECTED;
      }
      if (!input_stream_) {
        if (input_stream_opened_) {
          return INPUT_TRANSITION_REJECTED;
        }
        input_session_wire_id_ = successor_session_wire_id;
        input_preface_submitted_ = false;
        realtime_input_enabled_ = true;
        return INPUT_TRANSITION_READY;
      }

      api = api_;
      stream = input_stream_;
      pending_input_session_wire_id_ = successor_session_wire_id;
      input_sender_configured_ = false;
      realtime_input_enabled_ = false;
      ++active_native_calls_;
    }
    native_call_release_t release{*this};

    const QUIC_STATUS status =
        api->StreamShutdown(stream, QUIC_STREAM_SHUTDOWN_FLAG_GRACEFUL, 0);
    if (!QUIC_FAILED(status)) {
      return INPUT_TRANSITION_RETIRING;
    }

    {
      std::lock_guard state_lg{state_lock_};
      if (!cleanup_started_ && !close_requested_ && input_stream_ == stream &&
          pending_input_session_wire_id_ == successor_session_wire_id) {
        pending_input_session_wire_id_ = 0;
        input_sender_configured_ = true;
        realtime_input_enabled_ = true;
      }
    }
    return INPUT_TRANSITION_REJECTED;
  }

  /**
   * @brief Send one complete Reliable Input notification.
   *
   * The first accepted send prepends the exact session-bound lane preface. The
   * stream is opened only after input sender configuration, which itself is
   * permitted only after SESSION_READY success.
   *
   * @param frame Complete preface-free notification copied from Java.
   * @return Whether MsQuic retained the entire reliable record.
   */
  bool send_direct_input_reliable(std::vector<std::uint8_t> frame) noexcept {
    cleanse_guard_t frame_guard{frame};
    if (!valid_reliable_input_frame(frame)) {
      return false;
    }

    std::lock_guard send_lg{send_lock_};
    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    HQUIC stream = nullptr;
    std::uint32_t session_wire_id = 0;
    {
      std::lock_guard lg{state_lock_};
      if (cleanup_started_ || close_requested_ || phase_ != phase_e::promoted ||
          !connection_ || !api_ || !input_sender_configured_ ||
          (input_stream_opened_ && !input_stream_)) {
        return false;
      }
      api = api_;
      connection = connection_;
      stream = input_stream_;
      session_wire_id = input_session_wire_id_;
      ++active_native_calls_;
    }
    native_call_release_t release{*this};

    if (!stream) {
      HQUIC opened = nullptr;
      if (QUIC_FAILED(api->StreamOpen(
              connection, QUIC_STREAM_OPEN_FLAG_UNIDIRECTIONAL,
              input_stream_callback, callback_cookie_, &opened))) {
        return false;
      }
      bool reject_opened = false;
      {
        std::lock_guard lg{state_lock_};
        if (cleanup_started_ || close_requested_ ||
            phase_ != phase_e::promoted || input_stream_opened_) {
          reject_opened = true;
        } else {
          input_stream_ = opened;
          input_stream_opened_ = true;
          active_input_stream_id_ = next_input_stream_id_;
          stream = opened;
        }
      }
      if (reject_opened) {
        api->StreamClose(opened);
        return false;
      }
      const std::uint16_t priority = std::numeric_limits<std::uint16_t>::max();
      if (QUIC_FAILED(api->SetParam(stream, QUIC_PARAM_STREAM_PRIORITY,
                                    sizeof(priority), &priority))) {
        begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return false;
      }
      const QUIC_STATUS start_status =
          api->StreamStart(stream, QUIC_STREAM_START_FLAG_IMMEDIATE |
                                       QUIC_STREAM_START_FLAG_SHUTDOWN_ON_FAIL);
      if (QUIC_FAILED(start_status)) {
        {
          std::lock_guard lg{state_lock_};
          if (input_stream_ == stream) {
            input_stream_ = nullptr;
          }
          if (!retired_input_stream_) {
            retired_input_stream_ = stream;
          }
        }
        begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return false;
      }
    }

    const bool include_preface = !input_preface_submitted_;
    std::vector<std::uint8_t> storage;
    try {
      storage.resize(
          frame.size() +
          (include_preface ? MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE : 0));
    } catch (...) {
      return false;
    }
    cleanse_guard_t storage_guard{storage};
    std::size_t offset = 0;
    if (include_preface) {
      const MoonlightProtocolV1LanePreface preface{
          .kind = MOONLIGHT_PROTOCOL_V1_LANE_RELIABLE_INPUT,
          .session_wire_id = session_wire_id,
      };
      if (MoonlightProtocolV1EncodeLanePreface(&preface, storage.data(),
                                               storage.size()) !=
          MOONLIGHT_PROTOCOL_RESULT_OK) {
        return false;
      }
      offset = MOONLIGHT_PROTOCOL_V1_LANE_PREFACE_SIZE;
    }
    std::copy(frame.begin(), frame.end(), storage.begin() + offset);

    std::unique_ptr<send_context_t> context{new (std::nothrow) send_context_t};
    if (!context) {
      return false;
    }
    context->storage = std::move(storage);
    context->buffer.Length =
        static_cast<std::uint32_t>(context->storage.size());
    context->buffer.Buffer = context->storage.data();
    context->reserved_bytes = context->storage.size();
    context->kind = send_kind_e::reliable_input;
    if (!reserve_outbound_send(context->reserved_bytes)) {
      return false;
    }
    send_context_t *const send_context = context.release();
    const QUIC_STATUS send_status = api->StreamSend(
        stream, &send_context->buffer, 1, QUIC_SEND_FLAG_NONE, send_context);
    if (QUIC_FAILED(send_status)) {
      release_outbound_send(send_context->reserved_bytes);
      std::unique_ptr<send_context_t> rejected_context{send_context};
      return false;
    }
    input_preface_submitted_ = true;
    return true;
  }

  /**
   * @brief Send one coalescible real-time input DATAGRAM.
   *
   * @param datagram Complete canonical input DATAGRAM copied from Java.
   * @return Whether MsQuic retained the payload for one send attempt.
   */
  bool send_direct_input_datagram(std::vector<std::uint8_t> datagram) noexcept {
    cleanse_guard_t datagram_guard{datagram};
    if (datagram.size() < MIN_INPUT_DATAGRAM_BYTES ||
        datagram.size() > MAX_INPUT_DATAGRAM_BYTES) {
      return false;
    }

    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    std::uint32_t session_wire_id = 0;
    {
      std::lock_guard lg{state_lock_};
      if (cleanup_started_ || close_requested_ || phase_ != phase_e::promoted ||
          !connection_ || !api_ || !input_sender_configured_ ||
          !realtime_input_enabled_ || !datagram_send_enabled_ ||
          datagram_max_send_length_ < datagram.size()) {
        return false;
      }
      api = api_;
      connection = connection_;
      session_wire_id = input_session_wire_id_;
      ++active_native_calls_;
    }
    native_call_release_t release{*this};
    if (!valid_realtime_input_datagram(session_wire_id, datagram)) {
      return false;
    }

    std::unique_ptr<send_context_t> context{new (std::nothrow) send_context_t};
    if (!context) {
      return false;
    }
    context->storage = std::move(datagram);
    context->buffer.Length =
        static_cast<std::uint32_t>(context->storage.size());
    context->buffer.Buffer = context->storage.data();
    context->reserved_bytes = context->storage.size();
    context->kind = send_kind_e::input_datagram;
    if (!reserve_input_datagram_send(context->reserved_bytes)) {
      return false;
    }
    send_context_t *const send_context = context.release();
    const QUIC_STATUS send_status =
        api->DatagramSend(connection, &send_context->buffer, 1,
                          QUIC_SEND_FLAG_CANCEL_ON_BLOCKED, send_context);
    if (QUIC_FAILED(send_status)) {
      release_input_datagram_send(send_context->reserved_bytes);
      std::unique_ptr<send_context_t> rejected_context{send_context};
      return false;
    }
    return true;
  }

  /**
   * @brief Send one canonical MIC DATAGRAM (common header plus opus payload).
   *
   * Mirrors the real-time input path but accepts the variable opus payload
   * and skips the touch-move validation.
   */
  bool send_direct_mic_datagram(std::vector<std::uint8_t> datagram) noexcept {
    cleanse_guard_t datagram_guard{datagram};
    if (datagram.size() < MIC_DATAGRAM_MIN_BYTES ||
        datagram.size() > MIC_DATAGRAM_MAX_BYTES) {
      return false;
    }

    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    {
      std::lock_guard lg{state_lock_};
      if (cleanup_started_ || close_requested_ || phase_ != phase_e::promoted ||
          !connection_ || !api_ || !input_sender_configured_ ||
          !realtime_input_enabled_ || !datagram_send_enabled_ ||
          datagram_max_send_length_ < datagram.size()) {
        return false;
      }
      api = api_;
      connection = connection_;
      ++active_native_calls_;
    }
    native_call_release_t release{*this};

    std::unique_ptr<send_context_t> context{new (std::nothrow) send_context_t};
    if (!context) {
      return false;
    }
    context->storage = std::move(datagram);
    context->buffer.Length =
        static_cast<std::uint32_t>(context->storage.size());
    context->buffer.Buffer = context->storage.data();
    context->reserved_bytes = context->storage.size();
    context->kind = send_kind_e::mic_datagram;
    if (!reserve_mic_datagram_send(context->reserved_bytes)) {
      return false;
    }
    send_context_t *const send_context = context.release();
    const QUIC_STATUS send_status =
        api->DatagramSend(connection, &send_context->buffer, 1,
                          QUIC_SEND_FLAG_CANCEL_ON_BLOCKED, send_context);
    if (QUIC_FAILED(send_status)) {
      release_mic_datagram_send(send_context->reserved_bytes);
      std::unique_ptr<send_context_t> rejected_context{send_context};
      return false;
    }
    return true;
  }

  /**
   * @brief Move the connection to the local address the system now routes to
   * the Host from.
   *
   * After the device changes networks its old address is gone, but MsQuic
   * keeps sending from it until the idle timeout closes the connection.
   * Rebinding to the routed address makes MsQuic migrate instead: the Host
   * validates the new path in one round trip and the session continues. A
   * connection through a VPN keeps its tunnel address and is left alone.
   *
   * @return Whether the connection moved to a new local address.
   */
  bool follow_current_route() noexcept {
    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    {
      std::lock_guard lg{state_lock_};
      if (cleanup_started_ || close_requested_ || phase_ != phase_e::promoted ||
          !connection_ || !api_) {
        return false;
      }
      api = api_;
      connection = connection_;
      ++active_native_calls_;
    }
    native_call_release_t release{*this};

    QUIC_ADDR remote{};
    QUIC_ADDR local{};
    std::uint32_t remote_size = sizeof(remote);
    std::uint32_t local_size = sizeof(local);
    QUIC_ADDR routed{};
    if (QUIC_FAILED(api->GetParam(connection, QUIC_PARAM_CONN_REMOTE_ADDRESS,
                                  &remote_size, &remote)) ||
        QUIC_FAILED(api->GetParam(connection, QUIC_PARAM_CONN_LOCAL_ADDRESS,
                                  &local_size, &local)) ||
        !routed_source_address(remote, routed) ||
        QuicAddrCompareIp(&routed, &local)) {
      return false;
    }
    QuicAddrSetPort(&routed, 0);
    return QUIC_SUCCEEDED(api->SetParam(connection,
                                        QUIC_PARAM_CONN_LOCAL_ADDRESS,
                                        sizeof(routed), &routed));
  }

  /**
   * @brief Request idempotent application shutdown.
   *
   * @param application_code Protocol-v1 application close code.
   */
  void close(std::uint64_t application_code) noexcept {
    begin_shutdown(STATUS_SUCCESS, application_code);
  }

  /**
   * @brief Drop the Java-owner lease without invalidating callback-owned native
   * memory.
   */
  void release_java_owner() noexcept {
    bool needs_shutdown = false;
    {
      std::lock_guard lg{state_lock_};
      released_ = true;
      needs_shutdown = !close_requested_;
    }
    if (needs_shutdown) {
      begin_shutdown(STATUS_SUCCESS, APP_CODE_NORMAL);
    }
  }

private:
  /**
   * @brief Allocate one complete independent media receive generation.
   *
   * @param session_wire_id Exact nonzero Stream Session wire identifier.
   * @param media_epoch Exact nonzero Video Media Epoch.
   * @param complete_datagram Exact selected complete-DATAGRAM limit.
   * @param video_shard Exact selected Video coding-shard size.
   * @param codec_generation Exact H.264 configuration generation.
   * @param maximum_access_unit_bytes Exact complete access-unit ceiling.
   * @param audio_enabled Whether fixed-profile Audio is negotiated.
   * @param maximum_audio_packet_bytes Exact selected Opus packet ceiling, or
   * zero when Audio is disabled.
   * @return Complete owned generation, or null without partial publication.
   */
  std::unique_ptr<media_receive_generation_t> create_media_receive_generation(
      std::uint32_t session_wire_id, std::uint32_t media_epoch,
      std::uint16_t complete_datagram, std::uint16_t video_shard,
      std::uint32_t codec_generation, std::uint32_t maximum_access_unit_bytes,
      std::uint8_t maximum_fec_percentage, bool frame_scoped_shards,
      bool audio_enabled, std::uint16_t maximum_audio_packet_bytes) noexcept {
    if (session_wire_id == 0 ||
        audio_enabled != (maximum_audio_packet_bytes != 0)) {
      return nullptr;
    }

    auto generation = std::unique_ptr<media_receive_generation_t>{
        new (std::nothrow) media_receive_generation_t};
    if (!generation) {
      return nullptr;
    }
    generation->session_wire_id = session_wire_id;
    generation->video = video_reassembler_t::create({
        .context =
            {
                .session_wire_id = session_wire_id,
                .media_epoch = media_epoch,
                .complete_datagram_limit = complete_datagram,
                .coding_shard_bytes = video_shard,
                .enabled_channels = static_cast<std::uint8_t>(
                    MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA |
                    (maximum_fec_percentage
                         ? MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_PARITY
                         : 0)),
                .reference_recovery_enabled = false,
            },
        .codec_configuration_generation = codec_generation,
        .maximum_access_unit_bytes = maximum_access_unit_bytes,
        .maximum_fec_percentage = maximum_fec_percentage,
        .frame_scoped_shards = frame_scoped_shards,
    });
    if (!generation->video) {
      return nullptr;
    }
    if (!audio_enabled) {
      return generation;
    }

    try {
      generation->audio = audio_receiver_t::create(
          {
              .context =
                  {
                      .session_wire_id = session_wire_id,
                      .complete_datagram_limit = complete_datagram,
                      .maximum_packet_bytes = maximum_audio_packet_bytes,
                      .enabled_channels =
                          MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_DATA |
                          MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_PARITY,
                  },
          },
          [this,
           session_wire_id](const decoded_audio_block_view_t &block) noexcept {
            return dispatch_audio_pcm_block(session_wire_id, block);
          });
    } catch (...) {
      return nullptr;
    }
    if (!generation->audio) {
      return nullptr;
    }
    return generation;
  }

  /**
   * @brief Test the bounded stale-DATAGRAM fence for one wire identifier.
   *
   * @param session_wire_id Candidate exact Stream Session wire identifier.
   * @return Whether the identifier belongs to a recently retired generation.
   */
  bool is_retired_media_wire_id_locked(
      std::uint32_t session_wire_id) const noexcept {
    return std::find(retired_media_wire_ids_.begin(),
                     retired_media_wire_ids_.end(),
                     session_wire_id) != retired_media_wire_ids_.end();
  }

  /**
   * @brief Add one wire identifier to the bounded retirement ring.
   *
   * @param session_wire_id Exact nonzero retired Stream Session identifier.
   */
  void retire_media_wire_id_locked(std::uint32_t session_wire_id) noexcept {
    if (session_wire_id == 0 ||
        is_retired_media_wire_id_locked(session_wire_id)) {
      return;
    }
    retired_media_wire_ids_[next_retired_media_wire_id_] = session_wire_id;
    next_retired_media_wire_id_ =
        (next_retired_media_wire_id_ + 1) % retired_media_wire_ids_.size();
  }

  /**
   * @brief Resolve one decoded DATAGRAM selector under `media_lock_`.
   *
   * @param session_wire_id Exact decoded Stream Session wire identifier.
   * @param generation Receives the active or prepared generation when routed.
   * @return Active, prepared, retired, or unknown disposition.
   */
  media_generation_route_e route_media_generation_locked(
      std::uint32_t session_wire_id,
      media_receive_generation_t *&generation) noexcept {
    generation = nullptr;
    if (active_media_generation_ &&
        active_media_generation_->session_wire_id == session_wire_id) {
      generation = active_media_generation_.get();
      return media_generation_route_e::active;
    }
    if (prepared_media_generation_ &&
        prepared_media_generation_->session_wire_id == session_wire_id) {
      generation = prepared_media_generation_.get();
      return media_generation_route_e::prepared;
    }
    return is_retired_media_wire_id_locked(session_wire_id)
               ? media_generation_route_e::retired
               : media_generation_route_e::unknown;
  }

  /**
   * @brief RAII release for a public MsQuic API call counted against cleanup.
   */
  class native_call_release_t {
  public:
    /**
     * @brief Bind a counted call.
     *
     * @param owner Connection whose call counter is released.
     */
    explicit native_call_release_t(native_connection_t &owner) noexcept
        : owner_{owner} {}

    /**
     * @brief Publish completion of the public call.
     */
    ~native_call_release_t() { owner_.release_native_call(); }

    native_call_release_t(const native_call_release_t &) = delete;
    native_call_release_t &operator=(const native_call_release_t &) = delete;

  private:
    native_connection_t &owner_; ///< Counted connection.
  };

  /**
   * @brief Return the current connection handle while a counted call is held.
   *
   * @return Current connection handle.
   */
  HQUIC connection_snapshot() noexcept {
    std::lock_guard lg{state_lock_};
    return connection_;
  }

  /**
   * @brief Admit one stream send and count it against cleanup.
   *
   * @param api Receives the stable API table.
   * @param stream Receives the current stream handle, possibly null before
   * first send.
   * @param fin Whether this call will submit FIN.
   * @return Whether the connection can accept this operation.
   */
  bool acquire_stream_call(const QUIC_API_TABLE *&api, HQUIC &stream,
                           bool fin) noexcept {
    (void)fin;
    std::lock_guard lg{state_lock_};
    if (cleanup_started_ || !connection_ || !handshake_delivered_ ||
        (phase_ != phase_e::awaiting_promotion &&
         phase_ != phase_e::promoted) ||
        local_fin_submitted_ || (stream0_opened_ && !stream0_)) {
      return false;
    }
    api = api_;
    stream = stream0_;
    if (!api) {
      return false;
    }
    ++active_native_calls_;
    return true;
  }

  /**
   * @brief Release one public call and wake native cleanup.
   */
  void release_native_call() noexcept {
    {
      std::lock_guard lg{state_lock_};
      if (active_native_calls_ == 0) {
        std::terminate();
      }
      --active_native_calls_;
    }
    state_changed_.notify_all();
  }

  /**
   * @brief Reserve bounded ownership immediately before submitting an
   * asynchronous send.
   *
   * @param bytes Payload bytes retained by the send context.
   * @return Whether the connection is live and both outstanding-send limits
   * have capacity.
   */
  bool reserve_outbound_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (cleanup_started_ || close_requested_ || phase_ == phase_e::closing ||
        phase_ == phase_e::closed) {
      return false;
    }
    return outbound_send_budget_.reserve(bytes);
  }

  /**
   * @brief Return one accepted send's count and byte reservation exactly once.
   *
   * @param bytes Exact payload bytes stored in the completed send context.
   */
  void release_outbound_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (!outbound_send_budget_.release(bytes)) {
      std::terminate();
    }
  }

  /**
   * @brief Reserve bounded ownership for one coalescible input DATAGRAM.
   *
   * This budget is independent from reliable Control and input-edge sends, so
   * retained or blocked MOVE updates cannot prevent an UP or CANCEL edge.
   *
   * @param bytes Exact canonical input DATAGRAM size.
   * @return Whether the connection and real-time input budget admitted it.
   */
  bool reserve_input_datagram_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (cleanup_started_ || close_requested_ || phase_ == phase_e::closing ||
        phase_ == phase_e::closed || !datagram_send_enabled_ ||
        datagram_max_send_length_ < bytes) {
      return false;
    }
    return input_datagram_send_budget_.reserve(bytes);
  }

  /**
   * @brief Return one terminal input DATAGRAM reservation exactly once.
   *
   * @param bytes Exact payload bytes retained by the completed send context.
   */
  void release_input_datagram_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (!input_datagram_send_budget_.release(bytes)) {
      std::terminate();
    }
  }

  /**
   * @brief Reserve MIC DATAGRAM ownership within the independent mic budget.
   *
   * @param bytes Exact payload bytes retained by the pending send.
   * @return True when the reservation was admitted.
   */
  bool reserve_mic_datagram_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (cleanup_started_ || close_requested_ || phase_ == phase_e::closing ||
        phase_ == phase_e::closed || !datagram_send_enabled_ ||
        datagram_max_send_length_ < bytes) {
      return false;
    }
    return mic_datagram_send_budget_.reserve(bytes);
  }

  /**
   * @brief Return one terminal MIC DATAGRAM reservation exactly once.
   *
   * @param bytes Exact payload bytes retained by the completed send context.
   */
  void release_mic_datagram_send(std::size_t bytes) noexcept {
    std::lock_guard lg{state_lock_};
    if (!mic_datagram_send_budget_.release(bytes)) {
      std::terminate();
    }
  }

  /**
   * @brief Shut down an admitted connection exactly once.
   *
   * @param status Closed-event status retained unless an earlier failure won.
   * @param application_code Bounded local application close code. Zero is
   * normalized to a protocol failure because protocol v1 does not define
   * application close code zero.
   */
  void begin_shutdown(std::int32_t status,
                      std::uint64_t application_code) noexcept {
    const std::uint64_t shutdown_code =
        application_code == APP_CODE_NONE ||
                application_code > MAX_QUIC_APPLICATION_CODE
            ? APP_CODE_PROTOCOL_FAILURE
            : application_code;
    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    {
      std::lock_guard lg{state_lock_};
      close_requested_ = true;
      if (close_status_ == STATUS_SUCCESS && status != STATUS_SUCCESS) {
        close_status_ = status;
        close_app_code_ = shutdown_code;
      } else if (close_status_ == STATUS_SUCCESS && close_app_code_ == 0 &&
                 shutdown_code <= MAX_QUIC_APPLICATION_CODE) {
        close_app_code_ = shutdown_code;
      }
      if (phase_ == phase_e::created) {
        phase_ = phase_e::closed;
        cleanup_requested_ = true;
        start_call_returned_ = true;
        state_changed_.notify_all();
        return;
      }
      if (phase_ != phase_e::closed) {
        phase_ = phase_e::closing;
      }
      if (connection_ && start_accepted_ && !shutdown_sent_ &&
          !cleanup_started_) {
        shutdown_sent_ = true;
        ++active_native_calls_;
        api = api_;
        connection = connection_;
      }
    }
    if (api && connection) {
      api->ConnectionShutdown(connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                              shutdown_code);
      release_native_call();
    }
  }

  /**
   * @brief Close partially initialized resources before ConnectionStart owns
   * callbacks.
   */
  void fail_unstarted() noexcept {
    const QUIC_API_TABLE *api = nullptr;
    HQUIC configuration = nullptr;
    HQUIC registration = nullptr;
    std::int64_t registry_handle = 0;
    {
      std::lock_guard lg{state_lock_};
      phase_ = phase_e::closed;
      close_status_ = STATUS_TRANSPORT_FAILURE;
      start_call_returned_ = true;
      api = api_;
      configuration = std::exchange(configuration_, nullptr);
      registration = std::exchange(registration_, nullptr);
      registry_handle = registry_handle_;
      api_ = nullptr;
    }
    if (api) {
      if (configuration) {
        api->ConfigurationClose(configuration);
      }
      if (registration) {
        api->RegistrationClose(registration);
      }
      MsQuicClose(api);
    }
    unregister_terminal_handle(registry_handle, this);
  }

  /**
   * @brief Close a never-started connection when cleanup-thread creation fails.
   *
   * No MsQuic callback can have run before `ConnectionStart`, so this
   * exceptional path may synchronously close the handle and break the
   * callback-cookie ownership cycle.
   */
  void fail_open_without_worker() noexcept {
    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    HQUIC configuration = nullptr;
    HQUIC registration = nullptr;
    callback_cookie_t *cookie = nullptr;
    std::int64_t registry_handle = 0;
    {
      std::lock_guard lg{state_lock_};
      if (active_native_calls_ == 0) {
        std::terminate();
      }
      --active_native_calls_;
      cleanup_started_ = true;
      start_call_returned_ = true;
      phase_ = phase_e::closed;
      close_status_ = STATUS_TRANSPORT_FAILURE;
      api = api_;
      connection = std::exchange(connection_, nullptr);
      configuration = std::exchange(configuration_, nullptr);
      registration = std::exchange(registration_, nullptr);
      cookie = std::exchange(callback_cookie_, nullptr);
      registry_handle = registry_handle_;
      api_ = nullptr;
    }
    if (api) {
      if (connection) {
        api->ConnectionClose(connection);
      }
      delete cookie;
      if (configuration) {
        api->ConfigurationClose(configuration);
      }
      if (registration) {
        api->RegistrationClose(registration);
      }
      MsQuicClose(api);
    } else {
      delete cookie;
    }
    unregister_terminal_handle(registry_handle, this);
  }

  /**
   * @brief Wait for terminal callback rundown and destroy native handles in
   * dependency order.
   */
  void cleanup_worker() noexcept {
    const QUIC_API_TABLE *api = nullptr;
    HQUIC connection = nullptr;
    HQUIC control_stream = nullptr;
    HQUIC input_stream = nullptr;
    HQUIC configuration = nullptr;
    HQUIC registration = nullptr;
    callback_cookie_t *cookie = nullptr;
    std::int64_t registry_handle = 0;
    {
      std::unique_lock lk{state_lock_};
      state_changed_.wait(
          lk, [this] { return cleanup_requested_ && start_call_returned_; });
      cleanup_started_ = true;
      state_changed_.wait(lk, [this] { return active_native_calls_ == 0; });
      api = api_;
      connection = std::exchange(connection_, nullptr);
      if (stream0_ && retired_stream0_ && stream0_ != retired_stream0_) {
        std::terminate();
      }
      control_stream = retired_stream0_ ? retired_stream0_ : stream0_;
      stream0_ = nullptr;
      retired_stream0_ = nullptr;
      if (input_stream_ && retired_input_stream_ &&
          input_stream_ != retired_input_stream_) {
        std::terminate();
      }
      input_stream =
          retired_input_stream_ ? retired_input_stream_ : input_stream_;
      input_stream_ = nullptr;
      retired_input_stream_ = nullptr;
      configuration = std::exchange(configuration_, nullptr);
      registration = std::exchange(registration_, nullptr);
      cookie = callback_cookie_;
      registry_handle = registry_handle_;
    }

    if (api) {
      if (input_stream) {
        api->StreamClose(input_stream);
      }
      if (control_stream) {
        api->StreamClose(control_stream);
      }
      if (connection) {
        api->ConnectionClose(connection);
      }
      {
        std::lock_guard lg{state_lock_};
        callback_cookie_ = nullptr;
        api_ = nullptr;
      }
      delete cookie;
      if (configuration) {
        api->ConfigurationClose(configuration);
      }
      if (registration) {
        api->RegistrationClose(registration);
      }
      MsQuicClose(api);
    } else {
      {
        std::lock_guard lg{state_lock_};
        callback_cookie_ = nullptr;
        api_ = nullptr;
      }
      delete cookie;
    }

    {
      std::lock_guard lg{state_lock_};
      if (!outbound_send_budget_.empty() ||
          !input_datagram_send_budget_.empty() ||
          !mic_datagram_send_budget_.empty()) {
        std::terminate();
      }
      phase_ = phase_e::closed;
    }
    unregister_terminal_handle(registry_handle, this);
    secure_erase(expected_spki_);
    secure_erase(peer_spki_);
  }

  /**
   * @brief Record a failure without overwriting an earlier, more specific
   * failure.
   *
   * @param status Failure status.
   * @param application_code Local application code.
   */
  void record_failure(std::int32_t status,
                      std::uint64_t application_code) noexcept {
    std::lock_guard lg{state_lock_};
    if (close_status_ == STATUS_SUCCESS) {
      close_status_ = status;
      close_app_code_ = application_code;
    }
  }

  /**
   * @brief Ask the platform X.509 provider to verify one exact Host SPKI pin.
   *
   * @param certificate_der Complete portable DER leaf supplied by MsQuic.
   * @return Success, Host identity mismatch, or TLS failure.
   */
  std::int32_t dispatch_peer_certificate_validation(
      std::span<const std::uint8_t> certificate_der) noexcept {
    if (certificate_der.empty() ||
        certificate_der.size() > MAX_CERTIFICATE_BYTES ||
        certificate_der.size() >
            static_cast<std::size_t>(std::numeric_limits<jsize>::max())) {
      return STATUS_TLS_FAILURE;
    }

    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env) {
      return STATUS_TLS_FAILURE;
    }
    jbyteArray certificate_array =
        env->NewByteArray(static_cast<jsize>(certificate_der.size()));
    if (!certificate_array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(certificate_array);
      return STATUS_TLS_FAILURE;
    }
    scoped_jbyte_array_t certificate_guard{env, certificate_array};
    jbyteArray expected_spki_array =
        env->NewByteArray(static_cast<jsize>(expected_spki_.size()));
    if (!expected_spki_array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(expected_spki_array);
      return STATUS_TLS_FAILURE;
    }
    scoped_jbyte_array_t expected_spki_guard{env, expected_spki_array};
    env->SetByteArrayRegion(
        certificate_array, 0, static_cast<jsize>(certificate_der.size()),
        reinterpret_cast<const jbyte *>(certificate_der.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return STATUS_TLS_FAILURE;
    }
    env->SetByteArrayRegion(
        expected_spki_array, 0, static_cast<jsize>(expected_spki_.size()),
        reinterpret_cast<const jbyte *>(expected_spki_.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return STATUS_TLS_FAILURE;
    }

    jint verdict = STATUS_TLS_FAILURE;
    bool callback_failed = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (closed_dispatched_) {
        callback_failed = true;
      } else {
        verdict = env->CallIntMethod(callback_, methods_.verify_certificate,
                                     certificate_array, expected_spki_array);
        callback_failed = env->ExceptionCheck();
        if (callback_failed) {
          env->ExceptionClear();
        }
      }
    }
    if (callback_failed) {
      return STATUS_TLS_FAILURE;
    }
    if (verdict == STATUS_SUCCESS || verdict == STATUS_HOST_IDENTITY_MISMATCH ||
        verdict == STATUS_TLS_FAILURE) {
      return verdict;
    }
    return STATUS_TLS_FAILURE;
  }

  /**
   * @brief Dispatch one handshake event through the serialized Java callback
   * boundary.
   *
   * @param exporter Exact regular exporter bytes.
   * @param peer_spki Certificate-verified or PSK-bound expected peer identity.
   * @param resumed Whether the Host-bound PSK authenticated TLS.
   * @return Whether the CallbackProxy accepted the event.
   */
  bool
  dispatch_handshake(const std::array<std::uint8_t, EXPORTER_SIZE> &exporter,
                     const spki_sha256_t &peer_spki, bool resumed) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env) {
      return false;
    }
    jbyteArray exporter_array =
        env->NewByteArray(static_cast<jsize>(exporter.size()));
    jbyteArray spki_array =
        env->NewByteArray(static_cast<jsize>(peer_spki.size()));
    if (!exporter_array || !spki_array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(exporter_array);
      env->DeleteLocalRef(spki_array);
      return false;
    }
    env->SetByteArrayRegion(exporter_array, 0,
                            static_cast<jsize>(exporter.size()),
                            reinterpret_cast<const jbyte *>(exporter.data()));
    env->SetByteArrayRegion(spki_array, 0, static_cast<jsize>(peer_spki.size()),
                            reinterpret_cast<const jbyte *>(peer_spki.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(exporter_array);
      env->DeleteLocalRef(spki_array);
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted = env->CallBooleanMethod(callback_, methods_.handshake,
                                          static_cast<jint>(STATUS_SUCCESS),
                                          exporter_array, spki_array,
                                          resumed ? JNI_TRUE : JNI_FALSE,
                                          sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    env->DeleteLocalRef(exporter_array);
    env->DeleteLocalRef(spki_array);
    return accepted;
  }

  /**
   * @brief Copy and dispatch one bounded opaque client resumption ticket.
   *
   * @param ticket MsQuic callback bytes valid only for the current callback.
   * @return Whether the serialized CallbackProxy accepted ownership.
   */
  bool dispatch_resumption_ticket(
      std::span<const std::uint8_t> ticket) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env || ticket.empty() ||
        ticket.size() > MAX_RESUMPTION_TICKET_BYTES ||
        ticket.size() >
            static_cast<std::size_t>(std::numeric_limits<jsize>::max())) {
      return false;
    }
    jbyteArray array = env->NewByteArray(static_cast<jsize>(ticket.size()));
    if (!array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(array);
      return false;
    }
    scoped_jbyte_array_t array_guard{env, array};
    env->SetByteArrayRegion(array, 0, static_cast<jsize>(ticket.size()),
                            reinterpret_cast<const jbyte *>(ticket.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted = env->CallBooleanMethod(callback_, methods_.resumption_ticket,
                                          array, sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    if (accepted) {
      array_guard.relinquish_bytes();
    }
    return accepted;
  }

  /**
   * @brief Dispatch one stream-0 receive event.
   *
   * @param offset Absolute stream offset.
   * @param bytes Contiguous copied receive bytes.
   * @param fin Whether the peer ended its send direction.
   * @param early_data Whether MsQuic marked the bytes as 0-RTT.
   * @return Whether the CallbackProxy accepted the event.
   */
  bool dispatch_stream_data(std::uint64_t offset,
                            std::span<const std::uint8_t> bytes, bool fin,
                            bool early_data) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env || bytes.size() > static_cast<std::size_t>(
                                   std::numeric_limits<jsize>::max())) {
      return false;
    }
    jbyteArray array = env->NewByteArray(static_cast<jsize>(bytes.size()));
    if (!array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(array);
      return false;
    }
    if (!bytes.empty()) {
      env->SetByteArrayRegion(array, 0, static_cast<jsize>(bytes.size()),
                              reinterpret_cast<const jbyte *>(bytes.data()));
    }
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(array);
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted = env->CallBooleanMethod(callback_, methods_.stream_data,
                                          static_cast<jlong>(offset), array,
                                          fin ? JNI_TRUE : JNI_FALSE,
                                          early_data ? JNI_TRUE : JNI_FALSE,
                                          sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    env->DeleteLocalRef(array);
    return accepted;
  }

  /**
   * @brief Dispatch one complete native-reassembled H.264 access unit.
   *
   * @param session_wire_id Exact receive generation that owns the frame.
   * @param access_unit Complete independently owned frame and metadata.
   * @return Whether the bounded CallbackProxy accepted the event.
   */
  bool dispatch_video_access_unit(
      std::uint32_t session_wire_id,
      const reassembled_video_access_unit_t &access_unit) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env || access_unit.bytes.empty() ||
        access_unit.bytes.size() > MAX_VIDEO_ACCESS_UNIT_BYTES ||
        access_unit.bytes.size() >
            static_cast<std::size_t>(std::numeric_limits<jsize>::max())) {
      return false;
    }

    jbyteArray array =
        env->NewByteArray(static_cast<jsize>(access_unit.bytes.size()));
    if (!array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(array);
      return false;
    }
    scoped_jbyte_array_t array_guard{env, array};
    env->SetByteArrayRegion(
        array, 0, static_cast<jsize>(access_unit.bytes.size()),
        reinterpret_cast<const jbyte *>(access_unit.bytes.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted =
            env->CallBooleanMethod(
                callback_, methods_.video_access_unit, array,
                static_cast<jlong>(session_wire_id),
                access_unit.key_frame ? JNI_TRUE : JNI_FALSE,
                static_cast<jlong>(access_unit.frame_id),
                static_cast<jlong>(access_unit.codec_configuration_generation),
                sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    if (accepted) {
      array_guard.relinquish_bytes();
    }
    return accepted;
  }

  /**
   * @brief Dispatch one exact fixed-profile decoded Opus Audio block.
   *
   * @param session_wire_id Exact receive generation that owns the block.
   * @param block Borrowed native PCM and its ordered recovery metadata.
   * @return Whether the bounded CallbackProxy accepted Java ownership.
   */
  bool
  dispatch_audio_pcm_block(std::uint32_t session_wire_id,
                           const decoded_audio_block_view_t &block) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env ||
        block.interleaved_samples.size() != AUDIO_PCM_VALUES_PER_BLOCK ||
        block.first_pcm_sample_index >
            static_cast<std::uint64_t>(std::numeric_limits<jlong>::max())) {
      return false;
    }

    jshortArray array =
        env->NewShortArray(static_cast<jsize>(AUDIO_PCM_VALUES_PER_BLOCK));
    if (!array || env->ExceptionCheck()) {
      env->ExceptionClear();
      env->DeleteLocalRef(array);
      return false;
    }
    scoped_jshort_array_t array_guard{env, array};
    env->SetShortArrayRegion(
        array, 0, static_cast<jsize>(AUDIO_PCM_VALUES_PER_BLOCK),
        reinterpret_cast<const jshort *>(block.interleaved_samples.data()));
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted = env->CallBooleanMethod(
                       callback_, methods_.audio_pcm_block, array,
                       static_cast<jlong>(session_wire_id),
                       static_cast<jlong>(block.first_pcm_sample_index),
                       static_cast<jint>(block.recovered_packet_count),
                       static_cast<jint>(block.concealed_packet_count),
                       sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    if (accepted) {
      array_guard.relinquish_values();
    }
    return accepted;
  }

  /**
   * @brief Dispatch one coalesced bounded-reassembly recovery request.
   *
   * @param session_wire_id Exact receive generation requiring recovery.
   * @param reason Stable reason supplied by the two-frame receiver.
   * @return Whether the bounded CallbackProxy accepted the event.
   */
  bool
  dispatch_video_recovery_required(std::uint32_t session_wire_id,
                                   video_recovery_reason_e reason) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env) {
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted = env->CallBooleanMethod(
                       callback_, methods_.video_recovery_required,
                       static_cast<jlong>(session_wire_id),
                       static_cast<jint>(reason), sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    return accepted;
  }

  /**
   * @brief Publish readiness of one successor per-session input sender.
   *
   * @param session_wire_id Exact successor Stream Session wire identifier.
   * @return Whether the bounded CallbackProxy accepted the transition event.
   */
  bool dispatch_input_sender_ready(std::uint32_t session_wire_id) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env || session_wire_id == 0) {
      return false;
    }

    bool accepted = false;
    {
      std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
      if (!closed_dispatched_) {
        const jlong sequence = next_event_sequence_++;
        accepted =
            env->CallBooleanMethod(callback_, methods_.input_sender_ready,
                                   static_cast<jlong>(session_wire_id),
                                   sequence) == JNI_TRUE;
        if (env->ExceptionCheck()) {
          env->ExceptionClear();
          accepted = false;
        }
      }
    }
    return accepted;
  }

  /**
   * @brief Dispatch one terminal send ownership event.
   *
   * @param tag Opaque caller tag.
   * @param status Success, failure, or cancellation.
   * @return Whether the CallbackProxy accepted the event.
   */
  bool dispatch_send_complete(std::int64_t tag, std::int32_t status) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env) {
      return false;
    }
    std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
    if (closed_dispatched_) {
      return false;
    }
    const jlong sequence = next_event_sequence_++;
    const bool accepted =
        env->CallBooleanMethod(callback_, methods_.send_complete,
                               static_cast<jlong>(tag),
                               static_cast<jint>(status), sequence) == JNI_TRUE;
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
      return false;
    }
    return accepted;
  }

  /**
   * @brief Dispatch the sole terminal connection event.
   *
   * @param status Connection result category.
   * @param application_code Peer or local application code.
   */
  void dispatch_closed(std::int32_t status,
                       std::uint64_t application_code) noexcept {
    scoped_jni_env_t scope{vm_};
    JNIEnv *const env = scope.get();
    if (!env) {
      return;
    }
    std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
    if (closed_dispatched_) {
      return;
    }
    closed_dispatched_ = true;
    const jlong sequence = next_event_sequence_++;
    (void)env->CallBooleanMethod(
        callback_, methods_.closed, static_cast<jint>(status),
        static_cast<jlong>(application_code), sequence);
    if (env->ExceptionCheck()) {
      env->ExceptionClear();
    }
  }

  /**
   * @brief Verify and retain the portable peer leaf certificate identity.
   *
   * @param portable_certificate MsQuic portable DER certificate buffer.
   * @return Success to continue TLS or a certificate error to abort it.
   */
  QUIC_STATUS
  handle_peer_certificate(const QUIC_BUFFER *portable_certificate) noexcept {
    if (!portable_certificate || !portable_certificate->Buffer ||
        portable_certificate->Length == 0) {
      record_failure(STATUS_TLS_FAILURE, APP_CODE_NONE);
      return QUIC_STATUS_CERT_NO_CERT;
    }
    if (portable_certificate->Length > MAX_CERTIFICATE_BYTES) {
      record_failure(STATUS_TLS_FAILURE, APP_CODE_NONE);
      return QUIC_STATUS_BAD_CERTIFICATE;
    }
    const std::int32_t verdict =
        dispatch_peer_certificate_validation(std::span<const std::uint8_t>{
            portable_certificate->Buffer,
            portable_certificate->Length,
        });
    if (verdict == STATUS_HOST_IDENTITY_MISMATCH) {
      record_failure(STATUS_HOST_IDENTITY_MISMATCH, APP_CODE_NONE);
      return QUIC_STATUS_BAD_CERTIFICATE;
    }
    if (verdict != STATUS_SUCCESS) {
      record_failure(STATUS_TLS_FAILURE, APP_CODE_NONE);
      return QUIC_STATUS_BAD_CERTIFICATE;
    }
    {
      std::lock_guard lg{state_lock_};
      if (peer_certificate_verified_) {
        if (!constant_time_identity_equal(peer_spki_, expected_spki_)) {
          if (close_status_ == STATUS_SUCCESS) {
            close_status_ = STATUS_PROTOCOL_FAILURE;
            close_app_code_ = APP_CODE_PROTOCOL_FAILURE;
          }
          return QUIC_STATUS_BAD_CERTIFICATE;
        }
        return QUIC_STATUS_SUCCESS;
      }
      peer_spki_ = expected_spki_;
      peer_certificate_verified_ = true;
    }
    return QUIC_STATUS_SUCCESS;
  }

  /**
   * @brief Capture the exact regular TLS exporter synchronously in CONNECTED.
   *
   * @param connection Connected MsQuic handle.
   * @param output Receives 32 exporter bytes.
   * @return Whether the pinned exporter API succeeded.
   */
  bool
  capture_exporter(HQUIC connection,
                   std::array<std::uint8_t, EXPORTER_SIZE> &output) noexcept {
    const QUIC_KEYING_MATERIAL_CONFIG config{
        .Label = REGULAR_EXPORTER_LABEL,
        .ContextLength = 0,
        .Context = nullptr,
        .OutputLength = static_cast<std::uint32_t>(output.size()),
    };
    return api_ && api_->ConnectionExportKeyingMaterial(connection, &config,
                                                        output.data()) ==
                       QUIC_STATUS_SUCCESS;
  }

  /**
   * @brief Process a successful TLS connection notification.
   *
   * @param connection Connected native handle.
   * @param connected MsQuic connected event fields.
   */
  void handle_connected(
      HQUIC connection,
      const decltype(QUIC_CONNECTION_EVENT{}.CONNECTED) &connected) noexcept {
    // Hold the shared callback gate from the beginning of CONNECTED processing
    // until the accepted Handshake event and its receive/ticket barrier are
    // committed. Stream callbacks may run concurrently with connection
    // callbacks; without this gate they could publish Data ahead of Handshake.
    std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
    const std::string_view expected_alpn = alpn_for_profile(profile_);
    const bool resumed = connected.SessionResumed != FALSE;
    if (connected.NegotiatedAlpnLength != expected_alpn.size() ||
        !connected.NegotiatedAlpn ||
        !std::equal(expected_alpn.begin(), expected_alpn.end(),
                    connected.NegotiatedAlpn)) {
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }

    spki_sha256_t peer_spki{};
    bool invalid_state = false;
    {
      std::lock_guard lg{state_lock_};
      invalid_state =
          phase_ == phase_e::closing || phase_ == phase_e::closed ||
          connection_ != connection || handshake_exporter_attempted_ ||
          (resumed &&
           (profile_ != PROFILE_STREAMING || !early_admission_attempted_)) ||
          (!resumed && !peer_certificate_verified_);
      if (!invalid_state) {
        handshake_exporter_attempted_ = true;
        peer_spki = resumed ? expected_spki_ : peer_spki_;
      }
    }
    if (invalid_state) {
      begin_shutdown(STATUS_TLS_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }

    std::array<std::uint8_t, EXPORTER_SIZE> exporter{};
    cleanse_guard_t exporter_guard{exporter};
    if (!capture_exporter(connection, exporter)) {
      begin_shutdown(STATUS_TLS_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }
    {
      std::lock_guard lg{state_lock_};
      if (phase_ == phase_e::closing || phase_ == phase_e::closed ||
          connection_ != connection) {
        return;
      }
      phase_ = phase_e::awaiting_promotion;
      handshake_delivered_ = true;
    }
    if (!dispatch_handshake(exporter, peer_spki, resumed)) {
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
    }
  }

  /**
   * @brief Parse, reassemble, and conditionally publish one received DATAGRAM.
   *
   * @param buffer Atomic MsQuic DATAGRAM payload valid for this callback only.
   */
  void handle_datagram_received(const QUIC_BUFFER *buffer) noexcept {
    if (!buffer || !buffer->Buffer || buffer->Length == 0) {
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }

    const auto payload = std::span<const std::uint8_t>{
        buffer->Buffer,
        buffer->Length,
    };
    MoonlightProtocolV1DatagramHeader header{};
    if (MoonlightProtocolV1DecodeDatagramHeader(
            payload.data(), payload.size(),
            MOONLIGHT_PROTOCOL_DIRECTION_HOST_TO_CLIENT,
            &header) != MOONLIGHT_PROTOCOL_RESULT_OK) {
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }

    switch (header.channel) {
    case MOONLIGHT_PROTOCOL_V1_CHANNEL_VIDEO_DATA:
    case MOONLIGHT_PROTOCOL_V1_CHANNEL_VIDEO_PARITY: {
      video_reassembly_result_t result;
      media_generation_route_e route = media_generation_route_e::unknown;
      {
        std::lock_guard media_lg{media_lock_};
        media_receive_generation_t *generation = nullptr;
        route =
            route_media_generation_locked(header.session_wire_id, generation);
        if (route == media_generation_route_e::retired) {
          return;
        }
        if (!generation || !generation->video) {
          result.status = video_reassembly_status_e::protocol_failure;
        } else {
          result = generation->video->consume(payload);
        }
      }

      switch (result.status) {
      case video_reassembly_status_e::accepted:
      case video_reassembly_status_e::dropped:
        return;
      case video_reassembly_status_e::access_unit_ready: {
        bool accepted = result.access_unit_count != 0 &&
                        result.access_unit_count <= result.access_units.size();
        for (std::size_t index = 0; index < result.access_unit_count &&
                                    index < result.access_units.size();
             ++index) {
          if (accepted &&
              !dispatch_video_access_unit(header.session_wire_id,
                                          result.access_units[index])) {
            accepted = false;
          }
          secure_erase(result.access_units[index].bytes);
        }
        if (!accepted) {
          begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
        }
        return;
      }
      case video_reassembly_status_e::recovery_required:
        if (!dispatch_video_recovery_required(header.session_wire_id,
                                              result.recovery_reason)) {
          begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
        }
        return;
      case video_reassembly_status_e::protocol_failure:
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return;
      case video_reassembly_status_e::resource_failure:
      default:
        begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_RESOURCE_LIMIT);
        return;
      }
    }

    case MOONLIGHT_PROTOCOL_V1_CHANNEL_AUDIO_DATA:
    case MOONLIGHT_PROTOCOL_V1_CHANNEL_AUDIO_PARITY: {
      audio_receive_result_t result;
      {
        std::lock_guard media_lg{media_lock_};
        media_receive_generation_t *generation = nullptr;
        const auto route =
            route_media_generation_locked(header.session_wire_id, generation);
        if (route == media_generation_route_e::retired) {
          return;
        }
        if (!generation || !generation->audio) {
          result.status = audio_receive_status_e::protocol_failure;
        } else {
          result = generation->audio->consume(payload);
        }
      }

      switch (result.status) {
      case audio_receive_status_e::accepted:
      case audio_receive_status_e::dropped:
      case audio_receive_status_e::pcm_emitted:
        return;
      case audio_receive_status_e::protocol_failure:
      case audio_receive_status_e::codec_failure:
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return;
      case audio_receive_status_e::invalid_argument:
      case audio_receive_status_e::output_rejected:
      case audio_receive_status_e::resource_failure:
      default:
        begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_RESOURCE_LIMIT);
        return;
      }
    }

    default:
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }
  }

  /**
   * @brief Cache the peer-negotiated DATAGRAM send state.
   *
   * @param send_enabled Whether MsQuic currently permits DATAGRAM submission.
   * @param max_send_length Current maximum complete DATAGRAM payload.
   */
  void handle_datagram_state_changed(bool send_enabled,
                                     std::uint16_t max_send_length) noexcept {
    std::lock_guard lg{state_lock_};
    datagram_send_enabled_ = send_enabled;
    datagram_max_send_length_ = send_enabled ? max_send_length : 0;
  }

  /**
   * @brief Release one outbound input DATAGRAM on its terminal send state.
   *
   * @param client_context Exact send context passed to MsQuic.
   * @param state Native DATAGRAM delivery state.
   */
  void handle_datagram_send_state(void *client_context,
                                  QUIC_DATAGRAM_SEND_STATE state) noexcept {
    switch (state) {
    case QUIC_DATAGRAM_SEND_ACKNOWLEDGED:
    case QUIC_DATAGRAM_SEND_ACKNOWLEDGED_SPURIOUS:
    case QUIC_DATAGRAM_SEND_LOST_DISCARDED:
    case QUIC_DATAGRAM_SEND_CANCELED: {
      std::unique_ptr<send_context_t> context{
          static_cast<send_context_t *>(client_context)};
      if (!context) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return;
      }
      switch (context->kind) {
      case send_kind_e::mic_datagram:
        release_mic_datagram_send(context->reserved_bytes);
        return;
      case send_kind_e::input_datagram:
        release_input_datagram_send(context->reserved_bytes);
        return;
      default:
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        return;
      }
    }
    case QUIC_DATAGRAM_SEND_UNKNOWN:
    case QUIC_DATAGRAM_SEND_SENT:
    case QUIC_DATAGRAM_SEND_LOST_SUSPECT:
      return;
    default:
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      return;
    }
  }

  /**
   * @brief Process one MsQuic connection event.
   *
   * @param connection Native connection handle.
   * @param event Event supplied by MsQuic.
   * @return Event-specific MsQuic result.
   */
  QUIC_STATUS on_connection_event(HQUIC connection,
                                  QUIC_CONNECTION_EVENT &event) {
    switch (event.Type) {
    case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
      return handle_peer_certificate(reinterpret_cast<const QUIC_BUFFER *>(
          event.PEER_CERTIFICATE_RECEIVED.Certificate));

    case QUIC_CONNECTION_EVENT_CONNECTED:
      handle_connected(connection, event.CONNECTED);
      break;

    case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED:
      api_->SetCallbackHandler(
          event.PEER_STREAM_STARTED.Stream,
          reinterpret_cast<void *>(rejected_stream_callback), callback_cookie_);
      api_->StreamShutdown(event.PEER_STREAM_STARTED.Stream,
                           QUIC_STREAM_SHUTDOWN_FLAG_ABORT,
                           APP_CODE_PROTOCOL_FAILURE);
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      break;

    case QUIC_CONNECTION_EVENT_RESUMPTION_TICKET_RECEIVED: {
      bool valid_ticket_event = false;
      bool accepted = false;
      {
        // Serialize the barrier test with Handshake publication so a ticket can
        // never consume an earlier event sequence or race this state field.
        std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
        {
          std::lock_guard state_lg{state_lock_};
          valid_ticket_event =
              profile_ == PROFILE_STREAMING && handshake_delivered_ &&
              phase_ != phase_e::closing && phase_ != phase_e::closed;
        }
        valid_ticket_event =
            valid_ticket_event &&
            event.RESUMPTION_TICKET_RECEIVED.ResumptionTicket &&
            event.RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength != 0 &&
            event.RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength <=
                MAX_RESUMPTION_TICKET_BYTES;
        if (valid_ticket_event) {
          accepted = dispatch_resumption_ticket(std::span<const std::uint8_t>{
              event.RESUMPTION_TICKET_RECEIVED.ResumptionTicket,
              event.RESUMPTION_TICKET_RECEIVED.ResumptionTicketLength,
          });
        }
      }
      if (!valid_ticket_event) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        break;
      }
      if (!accepted) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
      }
      break;
    }

    case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
      handle_datagram_state_changed(event.DATAGRAM_STATE_CHANGED.SendEnabled !=
                                        FALSE,
                                    event.DATAGRAM_STATE_CHANGED.MaxSendLength);
      break;

    case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
      handle_datagram_received(event.DATAGRAM_RECEIVED.Buffer);
      break;

    case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
      handle_datagram_send_state(
          event.DATAGRAM_SEND_STATE_CHANGED.ClientContext,
          event.DATAGRAM_SEND_STATE_CHANGED.State);
      break;

    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT: {
      std::lock_guard lg{state_lock_};
      phase_ = phase_e::closing;
      close_requested_ = true;
      if (close_status_ == STATUS_SUCCESS) {
        close_status_ = handshake_delivered_ ? STATUS_TRANSPORT_FAILURE
                                             : STATUS_TLS_FAILURE;
        close_app_code_ = 0;
      }
    } break;

    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER: {
      std::lock_guard lg{state_lock_};
      phase_ = phase_e::closing;
      close_requested_ = true;
      if (close_status_ == STATUS_SUCCESS) {
        close_app_code_ = event.SHUTDOWN_INITIATED_BY_PEER.ErrorCode;
      }
    } break;

    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE: {
      std::int32_t status = STATUS_TRANSPORT_FAILURE;
      std::uint64_t application_code = 0;
      {
        std::lock_guard lg{state_lock_};
        phase_ = phase_e::closing;
        close_requested_ = true;
        status = close_status_;
        application_code = close_app_code_;
      }
      dispatch_closed(status, application_code);
      {
        std::lock_guard lg{state_lock_};
        cleanup_requested_ = true;
      }
      state_changed_.notify_all();
    } break;

    default:
      break;
    }
    return QUIC_STATUS_SUCCESS;
  }

  /**
   * @brief Process a contiguous receive callback after validating MsQuic buffer
   * accounting.
   *
   * @param event Receive event.
   * @return Whether the event was accepted, malformed, or resource-rejected.
   */
  receive_result_e
  handle_receive(decltype(QUIC_STREAM_EVENT{}.RECEIVE) &event) {
    if ((event.BufferCount != 0 && !event.Buffers) ||
        event.TotalBufferLength > MAX_STREAM_RECEIVE_CALLBACK_BYTES ||
        event.TotalBufferLength >
            static_cast<std::uint64_t>(
                std::numeric_limits<std::size_t>::max()) ||
        event.AbsoluteOffset > std::numeric_limits<std::uint64_t>::max() -
                                   event.TotalBufferLength) {
      return receive_result_e::protocol_failure;
    }

    std::size_t summed = 0;
    for (std::uint32_t i = 0; i < event.BufferCount; ++i) {
      const QUIC_BUFFER &buffer = event.Buffers[i];
      const std::size_t total =
          static_cast<std::size_t>(event.TotalBufferLength);
      if ((buffer.Length != 0 && !buffer.Buffer) || summed > total ||
          buffer.Length > total - summed) {
        return receive_result_e::protocol_failure;
      }
      summed += buffer.Length;
    }
    if (summed != event.TotalBufferLength) {
      return receive_result_e::protocol_failure;
    }

    // CONNECTED and every post-handshake callback share this outer gate. The
    // recursive dispatch lock below therefore cannot assign Data an event
    // sequence until Handshake was accepted and the state barrier was opened.
    std::lock_guard<std::recursive_mutex> callback_lg{callback_lock_};
    const bool fin = (event.Flags & QUIC_RECEIVE_FLAG_FIN) != 0;
    const bool early_data = (event.Flags & QUIC_RECEIVE_FLAG_0_RTT) != 0;
    {
      std::lock_guard lg{state_lock_};
      if (!handshake_delivered_ || phase_ == phase_e::closing ||
          phase_ == phase_e::closed || cleanup_started_ ||
          stream0_receive_fin_delivered_ ||
          event.AbsoluteOffset != stream0_next_receive_offset_) {
        return receive_result_e::protocol_failure;
      }
      stream0_next_receive_offset_ =
          event.AbsoluteOffset + event.TotalBufferLength;
      if (fin) {
        stream0_receive_fin_delivered_ = true;
      }
    }

    std::vector<std::uint8_t> bytes(summed);
    cleanse_guard_t bytes_guard{bytes};
    std::size_t cursor = 0;
    for (std::uint32_t i = 0; i < event.BufferCount; ++i) {
      const QUIC_BUFFER &buffer = event.Buffers[i];
      if (buffer.Length != 0) {
        std::copy_n(buffer.Buffer, buffer.Length, bytes.data() + cursor);
      }
      cursor += buffer.Length;
    }
    return dispatch_stream_data(event.AbsoluteOffset, bytes, fin, early_data)
               ? receive_result_e::accepted
               : receive_result_e::resource_rejected;
  }

  /**
   * @brief Process one MsQuic stream-0 event.
   *
   * @param stream Native stream handle.
   * @param event Event supplied by MsQuic.
   * @return Success after consuming the event.
   */
  QUIC_STATUS on_stream_event(HQUIC stream, QUIC_STREAM_EVENT &event) {
    switch (event.Type) {
    case QUIC_STREAM_EVENT_START_COMPLETE:
      if (QUIC_FAILED(event.START_COMPLETE.Status) ||
          event.START_COMPLETE.ID != 0) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      }
      break;

    case QUIC_STREAM_EVENT_RECEIVE:
      switch (handle_receive(event.RECEIVE)) {
      case receive_result_e::accepted:
        break;
      case receive_result_e::protocol_failure:
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        break;
      case receive_result_e::resource_rejected:
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
        break;
      }
      break;

    case QUIC_STREAM_EVENT_SEND_COMPLETE: {
      std::unique_ptr<send_context_t> context{
          static_cast<send_context_t *>(event.SEND_COMPLETE.ClientContext)};
      if (!context) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        break;
      }
      if (context->kind == send_kind_e::early_hello) {
        // The pre-start logical Hello has no actor-visible send tag. MsQuic
        // retransmits the same STREAM range with 1-RTT protection when early
        // data is rejected, so completion must never trigger an application
        // resend or masquerade as Client Proof completion.
        break;
      }
      if (context->kind != send_kind_e::control) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        break;
      }
      release_outbound_send(context->reserved_bytes);
      const std::int32_t status =
          event.SEND_COMPLETE.Canceled ? STATUS_CANCELLED : STATUS_SUCCESS;
      if (!dispatch_send_complete(context->tag, status)) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
      }
    } break;

    case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN: {
      std::uint64_t offset = 0;
      bool need_fin = false;
      {
        std::lock_guard lg{state_lock_};
        if (!stream0_receive_fin_delivered_) {
          stream0_receive_fin_delivered_ = true;
          offset = stream0_next_receive_offset_;
          need_fin = true;
        }
      }
      if (need_fin &&
          !dispatch_stream_data(offset, std::span<const std::uint8_t>{}, true,
                                false)) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
      }
    } break;

    case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
    case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
      begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      break;

    case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE: {
      bool shutdown_connection = false;
      std::int32_t shutdown_status = STATUS_SUCCESS;
      std::uint64_t shutdown_code = APP_CODE_NORMAL;
      {
        std::lock_guard lg{state_lock_};
        if (!cleanup_started_) {
          if (stream0_ == stream) {
            stream0_ = nullptr;
          }
          if (!retired_stream0_) {
            retired_stream0_ = stream;
          } else if (retired_stream0_ != stream &&
                     close_status_ == STATUS_SUCCESS) {
            close_status_ = STATUS_PROTOCOL_FAILURE;
            close_app_code_ = APP_CODE_PROTOCOL_FAILURE;
          }
          shutdown_connection =
              !close_requested_ && !event.SHUTDOWN_COMPLETE.ConnectionShutdown;
          if (shutdown_connection) {
            if (QUIC_FAILED(event.SHUTDOWN_COMPLETE.ConnectionCloseStatus)) {
              shutdown_status = STATUS_TRANSPORT_FAILURE;
              shutdown_code = APP_CODE_PROTOCOL_FAILURE;
            } else if (!local_fin_submitted_ ||
                       !stream0_receive_fin_delivered_) {
              shutdown_status = STATUS_PROTOCOL_FAILURE;
              shutdown_code = APP_CODE_PROTOCOL_FAILURE;
            }
          }
        }
      }
      if (shutdown_connection) {
        begin_shutdown(shutdown_status, shutdown_code);
      }
    } break;

    default:
      break;
    }
    return QUIC_STATUS_SUCCESS;
  }

  /**
   * @brief Process one client-initiated Reliable Input Lane event.
   *
   * @param stream Native unidirectional stream.
   * @param event Event supplied by MsQuic.
   * @return Success after consuming the event.
   */
  QUIC_STATUS on_input_stream_event(HQUIC stream,
                                    QUIC_STREAM_EVENT &event) noexcept {
    switch (event.Type) {
    case QUIC_STREAM_EVENT_START_COMPLETE: {
      bool invalid = false;
      {
        std::lock_guard lg{state_lock_};
        invalid = input_stream_ != stream ||
                  QUIC_FAILED(event.START_COMPLETE.Status) ||
                  active_input_stream_id_ == 0 ||
                  event.START_COMPLETE.ID != active_input_stream_id_;
      }
      if (invalid) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      }
    } break;

    case QUIC_STREAM_EVENT_SEND_COMPLETE: {
      std::unique_ptr<send_context_t> context{
          static_cast<send_context_t *>(event.SEND_COMPLETE.ClientContext)};
      if (!context || context->kind != send_kind_e::reliable_input) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        break;
      }
      release_outbound_send(context->reserved_bytes);
      if (event.SEND_COMPLETE.Canceled) {
        bool cancellation_expected = false;
        {
          std::lock_guard lg{state_lock_};
          cancellation_expected = close_requested_ || cleanup_started_ ||
                                  pending_input_session_wire_id_ != 0;
        }
        if (!cancellation_expected) {
          begin_shutdown(STATUS_TRANSPORT_FAILURE, APP_CODE_PROTOCOL_FAILURE);
        }
      }
    } break;

    case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED: {
      bool retiring = false;
      {
        std::lock_guard lg{state_lock_};
        retiring =
            input_stream_ == stream && pending_input_session_wire_id_ != 0;
      }
      if (!retiring) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      }
    } break;

    case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE: {
      bool shutdown_connection = false;
      bool close_retired_stream = false;
      bool replacement_exhausted = false;
      std::uint32_t successor_session_wire_id = 0;
      const QUIC_API_TABLE *api = nullptr;
      {
        std::lock_guard lg{state_lock_};
        if (!cleanup_started_) {
          const bool replacement_retirement =
              input_stream_ == stream && pending_input_session_wire_id_ != 0 &&
              !close_requested_ && !event.SHUTDOWN_COMPLETE.ConnectionShutdown;
          if (replacement_retirement && api_ &&
              active_input_stream_id_ <= MAX_QUIC_STREAM_ID - 4) {
            successor_session_wire_id = pending_input_session_wire_id_;
            pending_input_session_wire_id_ = 0;
            input_stream_ = nullptr;
            input_stream_opened_ = false;
            input_preface_submitted_ = false;
            next_input_stream_id_ = active_input_stream_id_ + 4;
            active_input_stream_id_ = 0;
            input_session_wire_id_ = successor_session_wire_id;
            input_sender_configured_ = true;
            realtime_input_enabled_ = true;
            api = api_;
            close_retired_stream = api != nullptr;
          } else if (replacement_retirement) {
            replacement_exhausted = true;
          } else {
            if (input_stream_ == stream) {
              input_stream_ = nullptr;
              active_input_stream_id_ = 0;
            }
            if (!retired_input_stream_) {
              retired_input_stream_ = stream;
            } else if (retired_input_stream_ != stream &&
                       close_status_ == STATUS_SUCCESS) {
              close_status_ = STATUS_PROTOCOL_FAILURE;
              close_app_code_ = APP_CODE_PROTOCOL_FAILURE;
            }
            shutdown_connection = !close_requested_ &&
                                  !event.SHUTDOWN_COMPLETE.ConnectionShutdown;
          }
        }
      }
      if (close_retired_stream) {
        api->StreamClose(stream);
      }
      if (successor_session_wire_id != 0 &&
          !dispatch_input_sender_ready(successor_session_wire_id)) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_RESOURCE_LIMIT);
      }
      if (replacement_exhausted) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      }
      if (shutdown_connection) {
        begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      }
    } break;

    case QUIC_STREAM_EVENT_RECEIVE:
      event.RECEIVE.TotalBufferLength = 0;
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      break;

    case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
    case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
      begin_shutdown(STATUS_PROTOCOL_FAILURE, APP_CODE_PROTOCOL_FAILURE);
      break;

    default:
      break;
    }
    return QUIC_STATUS_SUCCESS;
  }

  /**
   * @brief Contain all exceptions at the MsQuic connection callback boundary.
   *
   * @param connection Native connection handle.
   * @param context Callback cookie.
   * @param event Native event.
   * @return Event-specific status or an internal failure.
   */
  static QUIC_STATUS QUIC_API connection_callback(
      HQUIC connection, void *context, QUIC_CONNECTION_EVENT *event) noexcept {
    auto *cookie = static_cast<callback_cookie_t *>(context);
    if (!cookie || !cookie->owner || !event) {
      return QUIC_STATUS_INVALID_PARAMETER;
    }
    try {
      return cookie->owner->on_connection_event(connection, *event);
    } catch (...) {
      cookie->owner->record_failure(STATUS_TRANSPORT_FAILURE,
                                    APP_CODE_PROTOCOL_FAILURE);
      if (event->Type == QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED) {
        return QUIC_STATUS_BAD_CERTIFICATE;
      }
      cookie->owner->begin_shutdown(STATUS_TRANSPORT_FAILURE,
                                    APP_CODE_PROTOCOL_FAILURE);
      return QUIC_STATUS_SUCCESS;
    }
  }

  /**
   * @brief Contain all exceptions at the MsQuic stream callback boundary.
   *
   * @param stream Native stream handle.
   * @param context Shared connection callback cookie.
   * @param event Native event.
   * @return Event-specific status.
   */
  static QUIC_STATUS QUIC_API stream_callback(
      HQUIC stream, void *context, QUIC_STREAM_EVENT *event) noexcept {
    auto *cookie = static_cast<callback_cookie_t *>(context);
    if (!cookie || !cookie->owner || !event) {
      return QUIC_STATUS_INVALID_PARAMETER;
    }
    try {
      return cookie->owner->on_stream_event(stream, *event);
    } catch (...) {
      cookie->owner->begin_shutdown(STATUS_TRANSPORT_FAILURE,
                                    APP_CODE_PROTOCOL_FAILURE);
      return QUIC_STATUS_SUCCESS;
    }
  }

  /**
   * @brief Contain Reliable Input callback exceptions at the native boundary.
   *
   * @param stream Native unidirectional input stream.
   * @param context Shared connection callback cookie.
   * @param event Native event.
   * @return Event-specific status.
   */
  static QUIC_STATUS QUIC_API input_stream_callback(
      HQUIC stream, void *context, QUIC_STREAM_EVENT *event) noexcept {
    auto *cookie = static_cast<callback_cookie_t *>(context);
    if (!cookie || !cookie->owner || !event) {
      return QUIC_STATUS_INVALID_PARAMETER;
    }
    try {
      return cookie->owner->on_input_stream_event(stream, *event);
    } catch (...) {
      cookie->owner->begin_shutdown(STATUS_TRANSPORT_FAILURE,
                                    APP_CODE_PROTOCOL_FAILURE);
      return QUIC_STATUS_SUCCESS;
    }
  }

  /**
   * @brief Drain and close a forbidden peer-created stream safely.
   *
   * @param stream Rejected native stream.
   * @param context Shared connection callback cookie.
   * @param event Native stream event.
   * @return Success after refusing receive ownership.
   */
  static QUIC_STATUS QUIC_API rejected_stream_callback(
      HQUIC stream, void *context, QUIC_STREAM_EVENT *event) noexcept {
    auto *cookie = static_cast<callback_cookie_t *>(context);
    if (cookie && cookie->owner && event &&
        event->Type == QUIC_STREAM_EVENT_RECEIVE) {
      event->RECEIVE.TotalBufferLength = 0;
    }
    if (cookie && cookie->owner && event &&
        event->Type == QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE &&
        !event->SHUTDOWN_COMPLETE.AppCloseInProgress) {
      const QUIC_API_TABLE *api = cookie->owner->api_;
      if (api) {
        api->StreamClose(stream);
      }
    }
    return QUIC_STATUS_SUCCESS;
  }

  JavaVM *vm_{};       ///< Process Java VM.
  jobject callback_{}; ///< Instance-owned global CallbackProxy reference.
  callback_methods_t methods_{}; ///< Cached CallbackProxy methods.
  [[maybe_unused]] std::int64_t generation_{}; ///< Opaque owner generation.

  std::mutex state_lock_; ///< Native state and handle lock.
  std::condition_variable
      state_changed_; ///< Cleanup and public-call drain notification.
  std::mutex
      send_lock_; ///< Serializes stream creation, FIN, and send submission.
  std::mutex media_lock_; ///< Serializes active/prepared routing, reassembly,
                          ///< decode, promotion, reset, and retirement.
  std::recursive_mutex
      callback_lock_; ///< Serializes all Java event types, including reentry.
  phase_e phase_{phase_e::created}; ///< Current lifecycle phase.
  const QUIC_API_TABLE *api_{};     ///< Open pinned MsQuic API table.
  HQUIC registration_{};            ///< MsQuic client registration.
  HQUIC configuration_{};           ///< One-ALPN client configuration.
  HQUIC connection_{};              ///< Active native connection.
  HQUIC stream0_{}; ///< Sole client-initiated bidirectional control stream.
  HQUIC retired_stream0_{}; ///< Terminal stream awaiting public-call rundown.
  HQUIC input_stream_{}; ///< Sole client-initiated unidirectional input stream.
  HQUIC retired_input_stream_{}; ///< Terminal input stream awaiting cleanup.
  callback_cookie_t
      *callback_cookie_{};        ///< Cookie deleted after `ConnectionClose`.
  spki_sha256_t expected_spki_{}; ///< Exact Host identity pin.
  spki_sha256_t peer_spki_{};     ///< Verified Host identity delivered to Java.
  std::int32_t profile_{-1};      ///< Pairing or streaming profile.
  std::int32_t close_status_{STATUS_SUCCESS}; ///< First terminal status.
  std::uint64_t close_app_code_{}; ///< Peer or local application close code.
  std::uint64_t
      stream0_next_receive_offset_{}; ///< Next expected ordered receive offset.
  std::uint32_t
      input_session_wire_id_{}; ///< Exact configured direct-display session.
  std::uint32_t pending_input_session_wire_id_{}; ///< Successor awaiting
                                                  ///< predecessor lane retire.
  std::uint64_t next_input_stream_id_{2};  ///< Next protocol Reliable Input
                                           ///< client-unidirectional lane ID.
  std::uint64_t active_input_stream_id_{}; ///< Open lane's exact QUIC stream
                                           ///< identifier before retirement.
  std::uint64_t next_event_sequence_{
      1}; ///< Shared strictly increasing Java event sequence.
  std::size_t active_native_calls_{}; ///< Public calls that cleanup must drain.
  std::int64_t registry_handle_{};    ///< Opaque lease removed automatically at
                                      ///< terminal cleanup.
  send_budget_t outbound_send_budget_{
      MAX_OUTSTANDING_STREAM_SENDS,
      MAX_OUTSTANDING_STREAM_SEND_BYTES,
  }; ///< Outstanding MsQuic send ownership protected by `state_lock_`.
  send_budget_t input_datagram_send_budget_{
      MAX_OUTSTANDING_INPUT_DATAGRAM_SENDS,
      MAX_OUTSTANDING_INPUT_DATAGRAM_SEND_BYTES,
  }; ///< Independent coalescible MOVE ownership protected by `state_lock_`.
  send_budget_t mic_datagram_send_budget_{
      MAX_OUTSTANDING_MIC_DATAGRAM_SENDS,
      MAX_OUTSTANDING_MIC_DATAGRAM_SEND_BYTES,
  }; ///< Independent MIC DATAGRAM ownership protected by `state_lock_`.
  std::unique_ptr<media_receive_generation_t>
      active_media_generation_; ///< Sole currently active receive generation.
  std::unique_ptr<media_receive_generation_t>
      prepared_media_generation_; ///< Sole dormant successor generation.
  std::array<std::uint32_t, MAX_RETIRED_MEDIA_GENERATIONS>
      retired_media_wire_ids_{}; ///< Bounded recently retired selector ring.
  std::size_t next_retired_media_wire_id_{}; ///< Next retirement ring slot.
  bool released_{};    ///< Java-owner lease was dropped.
  bool close_requested_{};     ///< Any local or peer close was observed.
  bool shutdown_sent_{};       ///< `ConnectionShutdown` was invoked.
  bool start_call_returned_{}; ///< `ConnectionStart` can no longer race close.
  bool start_accepted_{};      ///< `ConnectionStart` accepted the asynchronous
                               ///< attempt.
  bool cleanup_requested_{};   ///< Worker may close the native handle.
  bool cleanup_started_{};     ///< New public native calls are forbidden.
  bool peer_certificate_verified_{}; ///< Portable leaf exactly matched the Host
                                     ///< pin.
  bool handshake_exporter_attempted_{}; ///< Regular exporter has its single
                                        ///< allowed attempt.
  bool handshake_delivered_{}; ///< Handshake callback admission barrier opened.
  bool early_admission_attempted_{}; ///< Ticket and Early Hello were staged
                                     ///< before ConnectionStart.
  bool stream0_opened_{}; ///< Stream 0 was allocated and cannot be recreated.
  bool input_stream_opened_{};     ///< Reliable Input Lane was allocated once.
  bool input_preface_submitted_{}; ///< First input send included its preface.
  bool input_sender_configured_{}; ///< SESSION_READY bound the input sender.
  bool realtime_input_enabled_{}; ///< Input DATAGRAM capability was negotiated.
  bool datagram_send_enabled_{};  ///< MsQuic currently permits DATAGRAM sends.
  std::uint16_t
      datagram_max_send_length_{}; ///< Current peer-negotiated payload ceiling.
  bool local_fin_submitted_{};     ///< No additional local sends are allowed.
  bool stream0_receive_fin_delivered_{}; ///< Peer FIN was delivered exactly
                                         ///< once.
  bool closed_dispatched_{}; ///< Closed callback was attempted exactly once.
};

std::mutex registry_lock; ///< Protects process-wide opaque handle resolution.
std::unordered_map<std::int64_t, std::shared_ptr<native_connection_t>>
    registry;                 ///< Java owner leases by opaque handle.
std::int64_t next_handle = 1; ///< Next positive opaque handle candidate.

void unregister_terminal_handle(std::int64_t handle,
                                const native_connection_t *expected) noexcept {
  if (handle <= 0 || !expected) {
    return;
  }
  try {
    std::lock_guard lg{registry_lock};
    const auto pos = registry.find(handle);
    if (pos != registry.end() && pos->second.get() == expected) {
      registry.erase(pos);
    }
  } catch (...) {
    // A terminal cleanup path cannot surface allocation or runtime failures to
    // Java.
  }
}

/**
 * @brief Resolve an opaque Java handle to a temporary native lease.
 *
 * @param handle Opaque positive handle.
 * @return Strong native lease, or null when released or forged.
 */
std::shared_ptr<native_connection_t>
resolve_handle(std::int64_t handle) noexcept {
  try {
    std::lock_guard lg{registry_lock};
    const auto pos = registry.find(handle);
    return pos == registry.end() ? nullptr : pos->second;
  } catch (...) {
    return nullptr;
  }
}

/**
 * @brief Insert a new Java-owner lease into the bounded handle registry.
 *
 * @param connection Native connection to own.
 * @return Positive opaque handle, or zero when the registry is full.
 */
std::int64_t
register_handle(std::shared_ptr<native_connection_t> connection) noexcept {
  try {
    std::lock_guard lg{registry_lock};
    if (registry.size() >= MAX_NATIVE_HANDLES) {
      return 0;
    }
    for (std::size_t attempt = 0; attempt <= MAX_NATIVE_HANDLES; ++attempt) {
      const std::int64_t candidate = next_handle;
      next_handle = next_handle == std::numeric_limits<std::int64_t>::max()
                        ? 1
                        : next_handle + 1;
      if (!registry.contains(candidate)) {
        native_connection_t *const registered = connection.get();
        registry.emplace(candidate, std::move(connection));
        registered->bind_registry_handle(candidate);
        return candidate;
      }
    }
  } catch (...) {
    return 0;
  }
  return 0;
}

/**
 * @brief Remove and return the sole Java-owner lease for a handle.
 *
 * @param handle Opaque handle.
 * @return Removed strong lease, or null when release already occurred.
 */
std::shared_ptr<native_connection_t>
unregister_handle(std::int64_t handle) noexcept {
  try {
    std::lock_guard lg{registry_lock};
    const auto pos = registry.find(handle);
    if (pos == registry.end()) {
      return nullptr;
    }
    auto result = std::move(pos->second);
    registry.erase(pos);
    return result;
  } catch (...) {
    return nullptr;
  }
}

/**
 * @brief Validate one Kotlin media-generation configuration before narrowing.
 *
 * @param session_wire_id Candidate unsigned Stream Session wire identifier.
 * @param media_epoch Candidate unsigned Video Media Epoch.
 * @param complete_datagram Candidate unsigned complete-DATAGRAM limit.
 * @param video_shard Candidate unsigned Video coding-shard size.
 * @param codec_generation Candidate unsigned codec configuration generation.
 * @param maximum_access_unit_bytes Candidate complete access-unit ceiling.
 * @param audio_enabled Candidate strict JNI boolean.
 * @param maximum_audio_packet_bytes Candidate Opus packet ceiling, or zero.
 * @return Whether every value can be narrowed into one native generation.
 */
bool valid_media_receive_generation_arguments(
    jlong session_wire_id, jlong media_epoch, jint complete_datagram,
    jint video_shard, jlong codec_generation, jint maximum_access_unit_bytes,
    jint maximum_fec_percentage, jboolean frame_scoped_shards,
    jboolean audio_enabled, jint maximum_audio_packet_bytes) noexcept {
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  constexpr jint MAX_UNSIGNED_SHORT =
      static_cast<jint>(std::numeric_limits<std::uint16_t>::max());
  if (session_wire_id <= 0 || session_wire_id > MAX_UNSIGNED_INT ||
      media_epoch <= 0 || media_epoch > MAX_UNSIGNED_INT ||
      complete_datagram <= 0 || complete_datagram > MAX_UNSIGNED_SHORT ||
      video_shard <= 0 || video_shard > MAX_UNSIGNED_SHORT ||
      maximum_fec_percentage < 0 ||
      maximum_fec_percentage >
          static_cast<jint>(MOONLIGHT_PROTOCOL_V1_VIDEO_FEC_MAX) ||
      (frame_scoped_shards != JNI_FALSE && frame_scoped_shards != JNI_TRUE) ||
      codec_generation <= 0 || codec_generation > MAX_UNSIGNED_INT ||
      maximum_access_unit_bytes <
          static_cast<jint>(MIN_VIDEO_ACCESS_UNIT_BYTES) ||
      maximum_access_unit_bytes >
          static_cast<jint>(MAX_VIDEO_ACCESS_UNIT_BYTES) ||
      (audio_enabled != JNI_FALSE && audio_enabled != JNI_TRUE)) {
    return false;
  }
  if (audio_enabled == JNI_FALSE) {
    return maximum_audio_packet_bytes == 0;
  }
  return maximum_audio_packet_bytes > 0 &&
         maximum_audio_packet_bytes <=
             static_cast<jint>(MOONLIGHT_PROTOCOL_V1_AUDIO_PACKET_MAX);
}

/**
 * @brief Throw `IllegalArgumentException` if no Java exception is pending.
 *
 * @param env Current JNI environment.
 * @param message Stable diagnostic message.
 */
void throw_illegal_argument(JNIEnv *env, const char *message) noexcept {
  if (env->ExceptionCheck()) {
    return;
  }
  jclass type = env->FindClass("java/lang/IllegalArgumentException");
  if (type) {
    env->ThrowNew(type, message);
    env->DeleteLocalRef(type);
  }
}

} // namespace

} // namespace artemis::quic

using artemis::quic::spki_sha256_t;

/**
 * @brief Create an instance-owned Artemis native QUIC context.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param callback NativeQuicTransport CallbackProxy instance.
 * @param generation Opaque Java connection generation retained by this context.
 * @return Positive opaque handle, or zero after throwing on invalid input or
 * allocation failure.
 */
extern "C" JNIEXPORT jlong JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeCreate(
    JNIEnv *env, jclass clazz, jobject callback, jlong generation) {
  (void)clazz;
  using namespace artemis::quic;
  if (!callback) {
    throw_illegal_argument(env, "callback must not be null");
    return 0;
  }

  JavaVM *vm = nullptr;
  if (env->GetJavaVM(&vm) != JNI_OK || !vm) {
    return 0;
  }
  jclass callback_class = env->GetObjectClass(callback);
  if (!callback_class) {
    return 0;
  }
  callback_methods_t methods{
      env->GetMethodID(callback_class, "verifyPeerCertificate", "([B[B)I"),
      env->GetMethodID(callback_class, "onHandshakeComplete", "(I[B[BZJ)Z"),
      env->GetMethodID(callback_class, "onResumptionTicket", "([BJ)Z"),
      env->GetMethodID(callback_class, "onStream0Data", "(J[BZZJ)Z"),
      env->GetMethodID(callback_class, "onVideoAccessUnit", "([BJZJJJ)Z"),
      env->GetMethodID(callback_class, "onVideoRecoveryRequired", "(JIJ)Z"),
      env->GetMethodID(callback_class, "onAudioPcmBlock", "([SJJIIJ)Z"),
      env->GetMethodID(callback_class, "onDirectInputSenderReady", "(JJ)Z"),
      env->GetMethodID(callback_class, "onStream0SendComplete", "(JIJ)Z"),
      env->GetMethodID(callback_class, "onClosed", "(IJJ)Z"),
  };
  env->DeleteLocalRef(callback_class);
  if (env->ExceptionCheck() || !methods.verify_certificate ||
      !methods.handshake || !methods.stream_data ||
      !methods.resumption_ticket || !methods.video_access_unit ||
      !methods.video_recovery_required || !methods.audio_pcm_block ||
      !methods.input_sender_ready || !methods.send_complete ||
      !methods.closed) {
    return 0;
  }

  jobject global_callback = env->NewGlobalRef(callback);
  if (!global_callback) {
    return 0;
  }
  std::shared_ptr<native_connection_t> connection;
  try {
    connection = std::make_shared<native_connection_t>(
        vm, global_callback, methods, static_cast<std::int64_t>(generation));
  } catch (...) {
    env->DeleteGlobalRef(global_callback);
    return 0;
  }

  const std::int64_t handle = register_handle(std::move(connection));
  if (handle == 0) {
    return 0;
  }
  return static_cast<jlong>(handle);
}

/**
 * @brief Start a native connection with one exact Host SPKI pin.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param host DNS name or IP literal.
 * @param port UDP destination port in the range 1 through 65535.
 * @param profile Pairing zero or streaming one.
 * @param expected_spki_sha256 Exact 32-byte Host SPKI identity.
 * @param resumption_ticket Optional burned opaque Streaming ticket.
 * @param early_hello Optional exact Control preface and CLIENT_HELLO paired
 * with `resumption_ticket`.
 * @return Whether the asynchronous MsQuic attempt was accepted.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeStart(
    JNIEnv *env, jclass clazz, jlong handle, jstring host, jint port,
    jint profile, jbyteArray expected_spki_sha256, jbyteArray resumption_ticket,
    jbyteArray early_hello) {
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (!connection || !host || !expected_spki_sha256 || port <= 0 ||
      port > 65'535 ||
      env->GetArrayLength(expected_spki_sha256) !=
          static_cast<jsize>(SPKI_SHA256_SIZE)) {
    return JNI_FALSE;
  }
  const bool has_early_admission = resumption_ticket != nullptr;
  if (has_early_admission != (early_hello != nullptr) ||
      (has_early_admission && profile != PROFILE_STREAMING)) {
    return JNI_FALSE;
  }

  std::optional<early_admission_start_t> early_admission;
  if (has_early_admission) {
    const jsize ticket_size = env->GetArrayLength(resumption_ticket);
    const jsize hello_size = env->GetArrayLength(early_hello);
    if (ticket_size <= 0 ||
        ticket_size > static_cast<jsize>(MAX_RESUMPTION_TICKET_BYTES) ||
        hello_size <= 0 ||
        hello_size >
            static_cast<jsize>(MOONLIGHT_PROTOCOL_V1_EARLY_HELLO_SIZE_MAX)) {
      return JNI_FALSE;
    }
    try {
      early_admission.emplace();
      early_admission->ticket.resize(static_cast<std::size_t>(ticket_size));
      early_admission->hello.resize(static_cast<std::size_t>(hello_size));
    } catch (...) {
      return JNI_FALSE;
    }
    env->GetByteArrayRegion(
        resumption_ticket, 0, ticket_size,
        reinterpret_cast<jbyte *>(early_admission->ticket.data()));
    env->GetByteArrayRegion(
        early_hello, 0, hello_size,
        reinterpret_cast<jbyte *>(early_admission->hello.data()));
    if (env->ExceptionCheck() || !valid_early_hello(early_admission->hello)) {
      return JNI_FALSE;
    }
  }

  spki_sha256_t pin{};
  cleanse_guard_t pin_guard{pin};
  env->GetByteArrayRegion(expected_spki_sha256, 0,
                          static_cast<jsize>(pin.size()),
                          reinterpret_cast<jbyte *>(pin.data()));
  if (env->ExceptionCheck()) {
    return JNI_FALSE;
  }

  const jsize host_length = env->GetStringUTFLength(host);
  if (host_length <= 0 || host_length > static_cast<jsize>(MAX_HOST_BYTES)) {
    return JNI_FALSE;
  }
  const char *host_chars = env->GetStringUTFChars(host, nullptr);
  if (!host_chars) {
    return JNI_FALSE;
  }
  std::string host_copy;
  try {
    host_copy.assign(host_chars, static_cast<std::size_t>(host_length));
  } catch (...) {
    env->ReleaseStringUTFChars(host, host_chars);
    return JNI_FALSE;
  }
  env->ReleaseStringUTFChars(host, host_chars);
  return connection->start(std::move(host_copy),
                           static_cast<std::uint16_t>(port),
                           static_cast<std::int32_t>(profile), pin,
                           std::move(early_admission))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Copy and asynchronously send bytes on client bidirectional stream 0.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param payload Bytes copied before returning.
 * @param fin Whether to finish the local stream direction.
 * @param tag Opaque completion correlation tag.
 * @return Whether MsQuic accepted the owned send context.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeSendStream0(
    JNIEnv *env, jclass clazz, jlong handle, jbyteArray payload, jboolean fin,
    jlong tag) {
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (!connection || !payload) {
    return JNI_FALSE;
  }
  const jsize length = env->GetArrayLength(payload);
  if (length < 0 ||
      !valid_stream_send_chunk_size(static_cast<std::size_t>(length))) {
    return JNI_FALSE;
  }

  std::vector<std::uint8_t> bytes;
  try {
    bytes.resize(static_cast<std::size_t>(length));
  } catch (...) {
    return JNI_FALSE;
  }
  cleanse_guard_t bytes_guard{bytes};
  if (length != 0) {
    env->GetByteArrayRegion(payload, 0, length,
                            reinterpret_cast<jbyte *>(bytes.data()));
    if (env->ExceptionCheck()) {
      return JNI_FALSE;
    }
  }
  return connection->send_stream0(std::move(bytes), fin == JNI_TRUE,
                                  static_cast<std::int64_t>(tag))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Promote a connection after proof admission.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @return Whether the native admission barrier changed to promoted.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativePromote(
    JNIEnv *env, jclass clazz, jlong handle) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->promote() ? JNI_TRUE : JNI_FALSE;
}

/**
 * @brief Atomically install the first Stream Session receive generation.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact nonzero unsigned Stream Session wire identifier.
 * @param media_epoch Exact nonzero unsigned Video Media Epoch.
 * @param complete_datagram Exact selected complete-DATAGRAM limit.
 * @param video_shard Exact selected Video coding-shard size.
 * @param codec_generation Exact nonzero H.264 configuration generation.
 * @param maximum_access_unit_bytes Exact Client-selected access-unit ceiling.
 * @param audio_enabled Whether fixed-profile Audio is negotiated.
 * @param maximum_audio_packet_bytes Exact selected Opus packet ceiling, or
 * zero when Audio is disabled.
 * @return Whether the complete generation became active exactly once.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeInstallInitialMediaReceiveGeneration(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id,
    jlong media_epoch, jint complete_datagram, jint video_shard,
    jlong codec_generation, jint maximum_access_unit_bytes,
    jint maximum_fec_percentage, jboolean frame_scoped_shards,
    jboolean audio_enabled, jint maximum_audio_packet_bytes) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  if (!valid_media_receive_generation_arguments(
          session_wire_id, media_epoch, complete_datagram, video_shard,
          codec_generation, maximum_access_unit_bytes, maximum_fec_percentage,
          frame_scoped_shards, audio_enabled, maximum_audio_packet_bytes)) {
    return JNI_FALSE;
  }

  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection &&
                 connection->install_initial_media_receive_generation(
                     static_cast<std::uint32_t>(session_wire_id),
                     static_cast<std::uint32_t>(media_epoch),
                     static_cast<std::uint16_t>(complete_datagram),
                     static_cast<std::uint16_t>(video_shard),
                     static_cast<std::uint32_t>(codec_generation),
                     static_cast<std::uint32_t>(maximum_access_unit_bytes),
                     static_cast<std::uint8_t>(maximum_fec_percentage),
                     frame_scoped_shards == JNI_TRUE, audio_enabled == JNI_TRUE,
                     static_cast<std::uint16_t>(maximum_audio_packet_bytes))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Atomically install one dormant successor receive generation.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact fresh successor wire identifier.
 * @param media_epoch Exact fresh successor Video Media Epoch.
 * @param complete_datagram Exact selected complete-DATAGRAM limit.
 * @param video_shard Exact selected Video coding-shard size.
 * @param codec_generation Exact nonzero H.264 configuration generation.
 * @param maximum_access_unit_bytes Exact Client-selected access-unit ceiling.
 * @param audio_enabled Whether fixed-profile Audio is negotiated.
 * @param maximum_audio_packet_bytes Exact selected Opus packet ceiling, or
 * zero when Audio is disabled.
 * @return Whether the complete generation entered the prepared slot.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativePrepareMediaReceiveGeneration(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id,
    jlong media_epoch, jint complete_datagram, jint video_shard,
    jlong codec_generation, jint maximum_access_unit_bytes,
    jint maximum_fec_percentage, jboolean frame_scoped_shards,
    jboolean audio_enabled, jint maximum_audio_packet_bytes) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  if (!valid_media_receive_generation_arguments(
          session_wire_id, media_epoch, complete_datagram, video_shard,
          codec_generation, maximum_access_unit_bytes, maximum_fec_percentage,
          frame_scoped_shards, audio_enabled, maximum_audio_packet_bytes)) {
    return JNI_FALSE;
  }

  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection &&
                 connection->prepare_media_receive_generation(
                     static_cast<std::uint32_t>(session_wire_id),
                     static_cast<std::uint32_t>(media_epoch),
                     static_cast<std::uint16_t>(complete_datagram),
                     static_cast<std::uint16_t>(video_shard),
                     static_cast<std::uint32_t>(codec_generation),
                     static_cast<std::uint32_t>(maximum_access_unit_bytes),
                     static_cast<std::uint8_t>(maximum_fec_percentage),
                     frame_scoped_shards == JNI_TRUE, audio_enabled == JNI_TRUE,
                     static_cast<std::uint16_t>(maximum_audio_packet_bytes))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Promote one exact prepared successor receive generation.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact prepared successor wire identifier.
 * @return Whether native atomically promoted the successor.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativePromotePreparedMediaReceiveGeneration(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  if (session_wire_id <= 0 || session_wire_id > MAX_UNSIGNED_INT) {
    return JNI_FALSE;
  }
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->promote_prepared_media_receive_generation(
                           static_cast<std::uint32_t>(session_wire_id))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Cancel one exact prepared successor receive generation.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact prepared successor wire identifier.
 * @return Whether native destroyed only the prepared generation.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeCancelPreparedMediaReceiveGeneration(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  if (session_wire_id <= 0 || session_wire_id > MAX_UNSIGNED_INT) {
    return JNI_FALSE;
  }
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->cancel_prepared_media_receive_generation(
                           static_cast<std::uint32_t>(session_wire_id))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Reset retained state in one exact active receive generation.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact active generation wire identifier.
 * @return Whether native reset both configured media receivers.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeResetActiveMediaReceiveGeneration(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  if (session_wire_id <= 0 || session_wire_id > MAX_UNSIGNED_INT) {
    return JNI_FALSE;
  }
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->reset_active_media_receive_generation(
                           static_cast<std::uint32_t>(session_wire_id))
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Bind one direct-display input sender after SESSION_READY success.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param session_wire_id Exact nonzero active Stream Session identifier.
 * @param realtime_input_enabled Whether the input DATAGRAM capability was
 * negotiated.
 * @return Whether native installed the binding exactly once.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeConfigureDirectInputSender(
    JNIEnv *env, jclass clazz, jlong handle, jlong session_wire_id,
    jboolean realtime_input_enabled) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  if (session_wire_id <= 0 || session_wire_id > MAX_UNSIGNED_INT) {
    return JNI_FALSE;
  }
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->configure_direct_input_sender(
                           static_cast<std::uint32_t>(session_wire_id),
                           realtime_input_enabled == JNI_TRUE)
             ? JNI_TRUE
             : JNI_FALSE;
}

/**
 * @brief Fence one predecessor Reliable Input Lane and bind its successor.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param predecessor_session_wire_id Exact active predecessor identifier.
 * @param successor_session_wire_id Exact fresh successor identifier.
 * @param realtime_input_enabled Whether the successor negotiated the atomic
 * reliable-edge and real-time-move capability pair.
 * @return Zero when rejected, one when synchronously ready, or two while the
 * predecessor lane retires asynchronously.
 */
extern "C" JNIEXPORT jint JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeReplaceDirectInputSender(
    JNIEnv *env, jclass clazz, jlong handle, jlong predecessor_session_wire_id,
    jlong successor_session_wire_id, jboolean realtime_input_enabled) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  constexpr jlong MAX_UNSIGNED_INT =
      static_cast<jlong>(std::numeric_limits<std::uint32_t>::max());
  if (predecessor_session_wire_id <= 0 ||
      predecessor_session_wire_id > MAX_UNSIGNED_INT ||
      successor_session_wire_id <= 0 ||
      successor_session_wire_id > MAX_UNSIGNED_INT ||
      predecessor_session_wire_id == successor_session_wire_id ||
      realtime_input_enabled != JNI_TRUE) {
    return INPUT_TRANSITION_REJECTED;
  }
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection
             ? connection->replace_direct_input_sender(
                   static_cast<std::uint32_t>(predecessor_session_wire_id),
                   static_cast<std::uint32_t>(successor_session_wire_id), true)
             : INPUT_TRANSITION_REJECTED;
}

/**
 * @brief Copy and submit one Reliable Input notification.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param frame Complete preface-free notification.
 * @return Whether native retained the complete record.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeSendDirectInputReliable(
    JNIEnv *env, jclass clazz, jlong handle, jbyteArray frame) {
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (!connection || !frame) {
    return JNI_FALSE;
  }
  const jsize length = env->GetArrayLength(frame);
  if (static_cast<std::size_t>(length) < MIN_RELIABLE_INPUT_FRAME_BYTES ||
      static_cast<std::size_t>(length) > MAX_RELIABLE_INPUT_FRAME_BYTES) {
    return JNI_FALSE;
  }
  std::vector<std::uint8_t> bytes;
  try {
    bytes.resize(static_cast<std::size_t>(length));
  } catch (...) {
    return JNI_FALSE;
  }
  cleanse_guard_t bytes_guard{bytes};
  env->GetByteArrayRegion(frame, 0, length,
                          reinterpret_cast<jbyte *>(bytes.data()));
  if (env->ExceptionCheck()) {
    return JNI_FALSE;
  }
  return connection->send_direct_input_reliable(std::move(bytes)) ? JNI_TRUE
                                                                  : JNI_FALSE;
}

/**
 * @brief Copy and submit one real-time input DATAGRAM.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param datagram Complete canonical input DATAGRAM.
 * @return Whether native retained the complete payload.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeSendDirectInputDatagram(
    JNIEnv *env, jclass clazz, jlong handle, jbyteArray datagram) {
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (!connection || !datagram) {
    return JNI_FALSE;
  }
  const jsize length = env->GetArrayLength(datagram);
  if (static_cast<std::size_t>(length) < MIN_INPUT_DATAGRAM_BYTES ||
      static_cast<std::size_t>(length) > MAX_INPUT_DATAGRAM_BYTES) {
    return JNI_FALSE;
  }
  std::vector<std::uint8_t> bytes;
  try {
    bytes.resize(static_cast<std::size_t>(length));
  } catch (...) {
    return JNI_FALSE;
  }
  cleanse_guard_t bytes_guard{bytes};
  env->GetByteArrayRegion(datagram, 0, length,
                          reinterpret_cast<jbyte *>(bytes.data()));
  if (env->ExceptionCheck()) {
    return JNI_FALSE;
  }
  return connection->send_direct_input_datagram(std::move(bytes)) ? JNI_TRUE
                                                                  : JNI_FALSE;
}

/**
 * @brief Copy and submit one real-time MIC DATAGRAM.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param datagram Complete canonical MIC DATAGRAM.
 * @return Whether native retained the complete payload.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeSendDirectMicDatagram(
    JNIEnv *env, jclass clazz, jlong handle, jbyteArray datagram) {
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (!connection || !datagram) {
    return JNI_FALSE;
  }
  const jsize length = env->GetArrayLength(datagram);
  if (static_cast<std::size_t>(length) < MIC_DATAGRAM_MIN_BYTES ||
      static_cast<std::size_t>(length) > MIC_DATAGRAM_MAX_BYTES) {
    return JNI_FALSE;
  }
  std::vector<std::uint8_t> bytes;
  try {
    bytes.resize(static_cast<std::size_t>(length));
  } catch (...) {
    return JNI_FALSE;
  }
  cleanse_guard_t bytes_guard{bytes};
  env->GetByteArrayRegion(datagram, 0, length,
                          reinterpret_cast<jbyte *>(bytes.data()));
  if (env->ExceptionCheck()) {
    return JNI_FALSE;
  }
  return connection->send_direct_mic_datagram(std::move(bytes)) ? JNI_TRUE
                                                                : JNI_FALSE;
}

/**
 * @brief Move a promoted connection to the currently routed local address.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @return Whether the connection moved to a new local address.
 */
extern "C" JNIEXPORT jboolean JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeFollowCurrentRoute(
    JNIEnv *env, jclass clazz, jlong handle) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  return connection && connection->follow_current_route() ? JNI_TRUE
                                                          : JNI_FALSE;
}

/**
 * @brief Request idempotent native application shutdown.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 * @param application_code QUIC variable-length application code.
 */
extern "C" JNIEXPORT void JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeClose(
    JNIEnv *env, jclass clazz, jlong handle, jlong application_code) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  auto connection = resolve_handle(static_cast<std::int64_t>(handle));
  if (connection) {
    const std::uint64_t code =
        application_code < 0 || static_cast<std::uint64_t>(application_code) >
                                    MAX_QUIC_APPLICATION_CODE
            ? APP_CODE_PROTOCOL_FAILURE
            : static_cast<std::uint64_t>(application_code);
    connection->close(code);
  }
}

/**
 * @brief Release the Java-owner lease while native callbacks drain
 * asynchronously.
 *
 * @param env Current JNI environment.
 * @param clazz NativeQuicTransport class.
 * @param handle Opaque native handle.
 */
extern "C" JNIEXPORT void JNICALL
Java_com_limelight_nvstream_quic_transport_NativeQuicTransport_nativeRelease(
    JNIEnv *env, jclass clazz, jlong handle) {
  (void)env;
  (void)clazz;
  using namespace artemis::quic;
  auto connection = unregister_handle(static_cast<std::int64_t>(handle));
  if (connection) {
    connection->release_java_owner();
  }
}
