/**
 * @file native_quic_video_reassembler.h
 * @brief Declares bounded protocol-v1 H.264 DATAGRAM reassembly.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <moonlight/protocol/session.h>
#include <span>
#include <stream_wire_video.h>
#include <vector>

namespace artemis::quic {

/**
 * @brief Number of Video frames whose shards may be retained concurrently.
 */
constexpr std::size_t MAX_IN_FLIGHT_VIDEO_FRAMES = 2U;

/** @brief Smallest negotiable complete H.264 access-unit ceiling. */
constexpr std::size_t MIN_VIDEO_ACCESS_UNIT_BYTES =
    MOONLIGHT_PROTOCOL_V1_VIDEO_ACCESS_UNIT_MIN;

/** @brief Default protocol-v1 complete H.264 access-unit ceiling. */
constexpr std::size_t DEFAULT_VIDEO_ACCESS_UNIT_BYTES = 8U * 1024U * 1024U;

/** @brief Largest negotiable complete H.264 access-unit ceiling. */
constexpr std::size_t MAX_VIDEO_ACCESS_UNIT_BYTES =
    MOONLIGHT_PROTOCOL_V1_VIDEO_ACCESS_UNIT_MAX;

static_assert(std::numeric_limits<std::size_t>::max() >=
                  MOONLIGHT_PROTOCOL_V1_VIDEO_ACCESS_UNIT_MAX,
              "protocol Video access-unit ceilings must fit size_t");

/**
 * @brief Exact immutable context for one initial-profile H.264 receiver.
 */
struct video_reassembler_config_t {
  std::uint32_t session_wire_id{};
  std::uint32_t media_epoch{};
  std::uint16_t complete_datagram_limit{};
  std::uint16_t coding_shard_bytes{};
  std::uint32_t codec_configuration_generation{}; ///< Exact nonzero active
                                                  ///< H.264 generation.
  std::size_t maximum_access_unit_bytes{
      DEFAULT_VIDEO_ACCESS_UNIT_BYTES}; ///< Exact Client-selected complete
                                        ///< access-unit ceiling.
  std::uint8_t maximum_fec_percentage{};
};

/**
 * @brief One complete independently owned Annex-B access unit.
 */
struct reassembled_video_access_unit_t {
  std::vector<std::uint8_t> bytes; ///< Complete nonempty Annex-B bytes.
  std::uint32_t frame_id{};        ///< Protocol frame identifier.
  std::uint32_t codec_configuration_generation{}; ///< Exact codec generation.
  bool key_frame{}; ///< Whether every shard marked this frame independently
                    ///< decodable.
};

/**
 * @brief Stable reason that bounded reassembly requires a fresh key frame.
 */
enum class video_recovery_reason_e : std::uint32_t {
  /// A third ordinary frame exceeded the two-frame window.
  window_exhausted = STREAM_WIRE_VIDEO_WINDOW,
  /// Individually valid shards disagreed within one frame.
  conflicting_shard = STREAM_WIRE_VIDEO_CONFLICT,
  /// Complete bytes were not a canonical Annex-B access unit.
  invalid_access_unit = STREAM_WIRE_VIDEO_INVALID_ACCESS_UNIT,
  /// Predicted Video arrived before any complete key frame.
  key_frame_missing = STREAM_WIRE_VIDEO_MISSING_KEY,
};

/**
 * @brief Classifies one received DATAGRAM reassembly attempt.
 */
enum class video_reassembly_status_e : std::int32_t {
  accepted = STREAM_WIRE_VIDEO_ACCEPTED,
  dropped = STREAM_WIRE_VIDEO_DROPPED,
  access_unit_ready = STREAM_WIRE_VIDEO_READY,
  recovery_required = STREAM_WIRE_VIDEO_REQUEST_IDR,
  protocol_failure = STREAM_WIRE_VIDEO_PROTOCOL,
  resource_failure = STREAM_WIRE_VIDEO_RESOURCE,
};

/**
 * @brief Result of consuming one complete QUIC DATAGRAM payload.
 */
struct video_reassembly_result_t {
  video_reassembly_status_e status{
      video_reassembly_status_e::dropped}; ///< Exact terminal disposition for
                                           ///< this payload.
  std::array<reassembled_video_access_unit_t, MAX_IN_FLIGHT_VIDEO_FRAMES>
      access_units{}; ///< Ordered complete access units; unused entries are
                      ///< empty.
  std::size_t
      access_unit_count{}; ///< Number of populated entries in [access_units].
  video_recovery_reason_e recovery_reason{
      video_recovery_reason_e::window_exhausted}; ///< Meaningful only for
                                                  ///< `recovery_required`.
};

/**
 * @brief Reassemble two in-flight H.264 frames with strict bounded ownership.
 *
 * The receiver accepts arbitrary shard ordering within and across two
 * monotonically numbered frames, ignores byte-identical duplicates, and
 * publishes completed frames in increasing frame-ID order. Frame IDs never
 * wrap: protocol v1 ends the Stream Session before `0x80000000`.
 *
 * A newer key frame supersedes incomplete older state. A third ordinary
 * frame is dropped and enters key-frame recovery rather than growing the
 * window. Retained shard bytes never exceed two times the explicitly
 * negotiated [video_reassembler_config_t::maximum_access_unit_bytes].
 */
class video_reassembler_t final {
public:
  /**
   * @brief Validate an initial-profile configuration and allocate a receiver.
   *
   * @param config Exact active context and codec generation.
   * @return Receiver, or null when the configuration is unsupported or
   * allocation fails.
   */
  static std::unique_ptr<video_reassembler_t>
  create(video_reassembler_config_t config) noexcept;

  /**
   * @brief Securely overwrite retained shard bytes before destruction.
   */
  ~video_reassembler_t() noexcept;

  /**
   * @brief Parse and consume one atomic QUIC DATAGRAM payload.
   *
   * @param payload Complete payload borrowed only for this call.
   * @return Exact drop, failure, incomplete, or ordered completed-access-unit
   * result.
   */
  video_reassembly_result_t
  consume(std::span<const std::uint8_t> payload) noexcept;

  /** @brief Consume a borrowed packet from stream_wire_decode_media. */
  video_reassembly_result_t
  consume_packet(const StreamWireMediaPacket *packet) noexcept;

  /**
   * @brief Securely overwrite and drop every retained shard.
   */
  void reset() noexcept;

private:
  explicit video_reassembler_t(video_reassembler_config_t config) noexcept;
  std::uint32_t generation_;
  StreamWireVideoReceiver *receiver_{};
};
} // namespace artemis::quic
