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
#include <moonlight/protocol/media.h>
#include <moonlight/protocol/session.h>
#include <span>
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
  MoonlightProtocolV1VideoContext
      context{}; ///< Exact active session, epoch, and shard limits.
  std::uint32_t codec_configuration_generation{}; ///< Exact nonzero active
                                                  ///< H.264 generation.
  std::size_t maximum_access_unit_bytes{
      DEFAULT_VIDEO_ACCESS_UNIT_BYTES}; ///< Exact Client-selected complete
                                        ///< access-unit ceiling.
  std::uint8_t maximum_fec_percentage{};
  bool frame_scoped_shards{};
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
  window_exhausted =
      1, ///< A third ordinary frame exceeded the two-frame window.
  conflicting_shard =
      2, ///< Individually valid shards disagreed within one frame.
  invalid_access_unit =
      3, ///< Complete bytes were not a canonical Annex-B access unit.
  key_frame_missing =
      4, ///< Predicted Video arrived before any complete key frame.
};

/**
 * @brief Classifies one received DATAGRAM reassembly attempt.
 */
enum class video_reassembly_status_e {
  accepted, ///< A valid shard was retained or an identical duplicate was
            ///< ignored.
  dropped,  ///< A stale or bounded-window shard was discarded without closing.
  access_unit_ready, ///< The result owns one or two ordered complete access
                     ///< units.
  recovery_required, ///< One coalesced fresh-key-frame request must be sent.
  protocol_failure,  ///< Peer input violated the active protocol context.
  resource_failure,  ///< A bounded allocation failed.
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

  /**
   * @brief Securely overwrite and drop every retained shard.
   */
  void reset() noexcept;

private:
  /**
   * @brief Storage for one data shard in wire row order.
   */
  struct stored_shard_t {
    std::vector<std::uint8_t>
        bytes;      ///< Meaningful codec bytes, empty until received.
    bool present{}; ///< Distinguishes an absent row from impossible empty codec
                    ///< data.
  };

  /**
   * @brief Lazily initialized storage for one systematic Reed-Solomon block.
   */
  struct block_t {
    std::vector<stored_shard_t>
        shards; ///< Systematic rows followed by parity rows.
    std::uint16_t
        data_shard_count{}; ///< Stable count copied from the first block shard.
    std::uint16_t received_data{};
    std::uint16_t received_parity{};
    bool initialized{}; ///< Whether this block's shape has been observed.
  };

  /**
   * @brief One independently shaped in-flight Video frame.
   */
  struct frame_t {
    std::vector<block_t>
        blocks;               ///< At most 64 independently shaped FEC blocks.
    std::uint32_t frame_id{}; ///< Nonzero monotonic Stream-Session frame ID.
    std::uint16_t coding_shard_bytes{};
    std::size_t parity_bytes{};
    std::uint16_t initialized_blocks{}; ///< Number of observed block shapes.
    std::size_t retained_bytes{};       ///< Aggregate meaningful codec bytes.
    bool key_frame{}; ///< Stable key-frame flag for every shard.
  };

  /**
   * @brief Adopt one already validated immutable receiver configuration.
   *
   * @param config Exact receiver configuration.
   */
  explicit video_reassembler_t(video_reassembler_config_t config) noexcept;

  /**
   * @brief Begin retaining one new frame at a sorted window position.
   *
   * @param view Parsed shard used to establish immutable frame fields.
   * @param index Insertion index in `[0, frame_count_]`.
   * @return Whether bounded block metadata allocation succeeded.
   */
  bool begin_frame(const MoonlightProtocolV1VideoDatagramView &view,
                   std::size_t index) noexcept;

  /**
   * @brief Classifies one outer Video-data sequence.
   */
  enum class sequence_admission_e {
    fresh, ///< Previously unseen serial inside or ahead of the reorder window.
    duplicate, ///< Exact serial already has a retained descriptor.
    expired,   ///< Serial is at least 256 positions behind the newest
               ///< observation.
  };

  /**
   * @brief Bounded descriptor retained for duplicate consistency checks.
   */
  struct sequence_record_t {
    std::uint32_t sequence{};         ///< Exact outer sequence serial.
    std::uint32_t frame_id{};         ///< Inner frame identifier.
    std::uint32_t codec_generation{}; ///< Inner codec configuration generation.
    std::uint16_t parity_shard_count{};
    std::uint16_t coding_shard_bytes{};
    std::uint16_t block_index{};      ///< Inner FEC block index.
    std::uint16_t block_count{};      ///< Inner FEC block count.
    std::uint16_t shard_index{};      ///< Inner systematic row index.
    std::uint16_t data_shard_count{}; ///< Inner systematic row count.
    std::uint16_t
        meaningful_bytes{}; ///< Canonical meaningful codec byte count.
    std::uint8_t flags{};   ///< Exact outer Video flags.
    bool present{};         ///< Whether this ring slot contains [sequence].
  };

  /**
   * @brief Admit or identify one sequence in a fixed 256-entry reorder ring.
   *
   * @param view Fully parsed candidate DATAGRAM.
   * @return Fresh, duplicate, or expired classification.
   */
  sequence_admission_e
  admit_sequence(const MoonlightProtocolV1VideoDatagramView &view) noexcept;

  /**
   * @brief Test duplicate metadata against its exact retained sequence
   * descriptor.
   *
   * @param view Fully parsed duplicate candidate.
   * @return Whether every non-payload field is byte-semantically identical.
   */
  bool duplicate_metadata_matches(
      const MoonlightProtocolV1VideoDatagramView &view) const noexcept;

  /**
   * @brief Test duplicate payload against a retained frame shard.
   *
   * @param view Fully parsed duplicate candidate.
   * @return Whether retained storage contains identical meaningful bytes.
   */
  bool duplicate_payload_matches(
      const MoonlightProtocolV1VideoDatagramView &view) const noexcept;

  /**
   * @brief Test immutable fields shared by every shard in one retained frame.
   *
   * @param frame Retained frame.
   * @param view Parsed candidate shard.
   * @return Whether the candidate belongs to the exact frame shape.
   */
  bool matches_frame(
      const frame_t &frame,
      const MoonlightProtocolV1VideoDatagramView &view) const noexcept;

  /**
   * @brief Test whether all declared systematic rows are present.
   *
   * @param frame Candidate retained frame.
   * @return Whether the frame is complete and canonically delimited.
   */
  bool frame_is_complete(const frame_t &frame) const noexcept;

  /**
   * @brief Copy one complete frame into a contiguous Annex-B access unit.
   *
   * @param frame Complete retained frame.
   * @param access_unit Destination access-unit owner.
   * @return Ready, dropped for invalid Annex-B, or resource failure.
   */
  video_reassembly_status_e
  finish_frame(const frame_t &frame,
               reassembled_video_access_unit_t &access_unit) noexcept;

  /**
   * @brief Emit consecutive complete frames from the oldest window edge.
   *
   * @return Ordered ready access units, incomplete acceptance, or failure.
   */
  video_reassembly_result_t drain_completed_frames() noexcept;

  /**
   * @brief Find one retained frame by exact identifier.
   *
   * @param frame_id Candidate nonzero identifier.
   * @return Window index or [MAX_IN_FLIGHT_VIDEO_FRAMES] when absent.
   */
  std::size_t find_frame(std::uint32_t frame_id) const noexcept;

  /**
   * @brief Overwrite and remove one retained frame.
   *
   * @param index Existing window index.
   * @param retire Whether this frame becomes the highest retired identifier.
   */
  void remove_frame(std::size_t index, bool retire) noexcept;

  /**
   * @brief Overwrite every retained frame and enter key-frame recovery.
   *
   * @param retire Whether removed frame identifiers become retired.
   */
  void abandon_window(bool retire) noexcept;

  /**
   * @brief Abandon a failed window and enter the appropriate recovery
   * generation.
   *
   * When the abandoned window contains an in-progress repair key frame, its
   * failure starts a new generation so the Client emits one fresh recovery
   * request instead of coalescing it into the request that initiated the failed
   * repair.
   *
   * @param reason Exact bounded-reassembly failure.
   * @param retire Whether removed frame identifiers become retired.
   * @return First recovery notification for the resulting generation or a
   * coalesced ordinary drop.
   */
  video_reassembly_result_t abandon_for_recovery(video_recovery_reason_e reason,
                                                 bool retire) noexcept;

  /**
   * @brief Enter recovery and emit at most one notification until a key frame
   * completes.
   *
   * @param reason Exact bounded-reassembly failure.
   * @return First recovery notification or a coalesced ordinary drop.
   */
  video_reassembly_result_t
  enter_recovery(video_recovery_reason_e reason) noexcept;

  video_reassembly_status_e recover_block(frame_t &frame,
                                          block_t &block) noexcept;

  video_reassembler_config_t config_; ///< Immutable active protocol context.
  std::array<frame_t, MAX_IN_FLIGHT_VIDEO_FRAMES>
      frames_{};              ///< Increasing frame-ID reassembly window.
  std::size_t frame_count_{}; ///< Number of populated entries in [frames_].
  std::size_t total_retained_bytes_{}; ///< Meaningful bytes across both frames.
  std::uint32_t
      highest_retired_frame_id_{}; ///< Highest completed or abandoned ID.
  std::uint32_t
      highest_observed_frame_id_{}; ///< Highest valid frame ID ever observed.
  struct channel_sequences_t {
    std::array<sequence_record_t, 256> records{};
    std::uint32_t highest{};
    bool initialized{};
  };
  std::array<channel_sequences_t, 2> sequences_{};
  bool awaiting_key_frame_{
      true}; ///< Whether ordinary predicted frames must be dropped.
  bool recovery_notified_{}; ///< Whether the current recovery interval was
                             ///< reported.
};

} // namespace artemis::quic
