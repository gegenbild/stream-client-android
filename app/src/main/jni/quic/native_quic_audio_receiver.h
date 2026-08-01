/**
 * @file native_quic_audio_receiver.h
 * @brief Declares bounded protocol-v1 Opus Audio DATAGRAM reception.
 */
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <moonlight/protocol/media.h>
#include <opus_multistream.h>
#include <span>

namespace artemis::quic {

/** @brief Fixed protocol-v1 Audio sample rate in hertz. */
constexpr std::uint32_t AUDIO_SAMPLE_RATE = 48000U;

/** @brief Fixed protocol-v1 interleaved PCM channel count. */
constexpr std::size_t AUDIO_CHANNEL_COUNT = 2U;

/** @brief Per-channel samples represented by one fixed 5 ms Opus packet. */
constexpr std::size_t AUDIO_PACKET_SAMPLES =
    MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES /
    MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;

/** @brief Interleaved signed samples delivered for every 20 ms Audio block. */
constexpr std::size_t AUDIO_PCM_VALUES_PER_BLOCK =
    MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES * AUDIO_CHANNEL_COUNT;

/** @brief Number of adjacent Audio FEC blocks retained concurrently. */
constexpr std::size_t MAX_IN_FLIGHT_AUDIO_BLOCKS = 2U;

/** @brief Maximum wholly absent blocks concealed before a timeline reset. */
constexpr std::size_t MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS = 2U;

/**
 * @brief Immutable inputs for one fixed-profile Audio receiver.
 */
struct audio_receiver_config_t {
  MoonlightProtocolV1AudioContext
      context{}; ///< Exact active Stream Session and Audio limits.
};

/**
 * @brief Borrowed decoded output for one exact 20 ms Audio interval.
 *
 * The sample span is valid only during the synchronous callback. It always
 * contains [AUDIO_PCM_VALUES_PER_BLOCK] signed, interleaved stereo values.
 */
struct decoded_audio_block_view_t {
  std::uint64_t first_pcm_sample_index{}; ///< First per-channel PCM sample.
  std::span<const std::int16_t>
      interleaved_samples; ///< Exact 48 kHz stereo signed PCM block.
  std::uint8_t recovered_packet_count{}; ///< Data packets reconstructed by FEC.
  std::uint8_t concealed_packet_count{}; ///< Five-millisecond intervals using
                                         ///< Opus packet-loss concealment.
};

/**
 * @brief Classifies one Audio receiver operation.
 */
enum class audio_receive_status_e {
  invalid_argument, ///< A local playout-deadline argument was invalid.
  accepted,         ///< A valid shard was retained without producing PCM.
  dropped,     ///< A stale, expired, or identical duplicate shard was ignored.
  pcm_emitted, ///< One or more ordered 20 ms PCM blocks were delivered.
  protocol_failure, ///< A received DATAGRAM violated the active wire context.
  codec_failure,    ///< Reed-Solomon or Opus rejected otherwise bounded media.
  output_rejected,  ///< The synchronous PCM consumer rejected one output block.
  resource_failure, ///< Allocation or a throwing output callback failed.
};

/**
 * @brief Aggregate outcome of one consume or playout-expiry operation.
 */
struct audio_receive_result_t {
  audio_receive_status_e status{
      audio_receive_status_e::dropped}; ///< Exact terminal disposition.
  std::size_t emitted_block_count{};    ///< Successfully delivered PCM blocks.
  std::size_t recovered_packet_count{}; ///< FEC-recovered packets delivered.
  std::size_t concealed_packet_count{}; ///< Five-millisecond PLC intervals.
  bool decoder_reset{}; ///< Whether a bounded large-gap reset occurred.
};

/**
 * @brief Receive, recover, decode, and synchronously deliver protocol-v1 Audio.
 *
 * One instance is confined to a single transport thread. It owns its Opus
 * decoder and keeps at most two fixed 4+2 FEC blocks. Complete blocks drain in
 * increasing PCM-sample order. Window pressure or an explicit playout expiry
 * finalizes missing packets with Opus PLC. A large discontinuity emits at most
 * [MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS] wholly concealed blocks before resetting
 * the decoder and anchoring to the newer sample index.
 */
class audio_receiver_t final {
public:
  /**
   * @brief Synchronous PCM delivery callback.
   *
   * A true return means the callee consumed or copied the borrowed PCM before
   * returning. The callback may not retain the sample span.
   */
  using pcm_callback_t =
      std::function<bool(const decoded_audio_block_view_t &)>;

  /**
   * @brief Validate a full fixed Audio profile and allocate its decoder.
   *
   * Both Audio data and parity channels must be enabled. The decoder is fixed
   * to 48 kHz stereo with one coupled Opus stream and 240 samples per packet.
   *
   * @param config Exact active Stream Session and Audio limits.
   * @param callback Synchronous owning PCM handoff.
   * @return Receiver, or null for invalid configuration or allocation failure.
   */
  static std::unique_ptr<audio_receiver_t>
  create(audio_receiver_config_t config, pcm_callback_t callback) noexcept;

  /**
   * @brief Destroy the instance-owned Opus decoder and retained blocks.
   */
  ~audio_receiver_t() noexcept;

  /** @brief Audio receivers cannot share decoder or reassembly ownership. */
  audio_receiver_t(const audio_receiver_t &) = delete;

  /** @brief Audio receivers cannot share decoder or reassembly ownership. */
  audio_receiver_t &operator=(const audio_receiver_t &) = delete;

  /**
   * @brief Parse and consume one complete atomic QUIC DATAGRAM payload.
   *
   * @param payload Complete payload borrowed only for this call.
   * @return Exact drop, failure, retention, recovery, and output counts.
   */
  audio_receive_result_t
  consume(std::span<const std::uint8_t> payload) noexcept;

  /**
   * @brief Finalize every interval through one inclusive playout deadline.
   *
   * Retained valid packets are decoded, recoverable packets use FEC, and any
   * remaining 5 ms intervals use Opus PLC. A deadline discontinuity remains
   * bounded by [MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS] before a decoder reset.
   *
   * @param first_pcm_sample_index Inclusive aligned block start now due.
   * @return Exact output counts or a local media/output failure.
   */
  audio_receive_result_t
  expire_through(std::uint64_t first_pcm_sample_index) noexcept;

  /**
   * @brief Drop all retained state and reset the instance-owned Opus decoder.
   */
  void reset() noexcept;

private:
  /** @brief Total fixed rows in one 4+2 Audio FEC block. */
  static constexpr std::size_t AUDIO_TOTAL_SHARDS =
      MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS +
      MOONLIGHT_PROTOCOL_V1_AUDIO_PARITY_SHARDS;

  /**
   * @brief Bounded storage for one canonical coding shard.
   */
  struct stored_shard_t {
    std::array<std::uint8_t, MOONLIGHT_PROTOCOL_V1_AUDIO_CODING_SHARD_MAX>
        bytes{};    ///< Exact coding bytes in the prefix selected by the block.
    bool present{}; ///< Whether this wire row has been received.
  };

  /**
   * @brief One independently shaped fixed 4+2 Audio FEC block.
   */
  struct block_t {
    std::array<stored_shard_t, AUDIO_TOTAL_SHARDS>
        shards{}; ///< Six wire-row-ordered bounded coding shards.
    std::uint64_t first_pcm_sample_index{}; ///< Chronological block authority.
    std::uint32_t fec_block_id{}; ///< Redundant wrapping wire block serial.
    std::uint16_t coding_shard_bytes{};  ///< Exact per-block coding size.
    std::uint8_t received_shard_count{}; ///< Distinct retained wire rows.
    bool invalid{};     ///< Whether a conflicting shard invalidated this block.
    bool initialized{}; ///< Whether immutable block metadata is populated.
  };

  /**
   * @brief Per-channel duplicate admission classification.
   */
  enum class sequence_admission_e {
    fresh,     ///< Previously unseen serial inside or ahead of the window.
    duplicate, ///< Exact serial already has a retained descriptor.
    expired,   ///< Serial is at least 256 positions behind the newest value.
  };

  /**
   * @brief Bounded descriptor for one outer Audio channel sequence.
   */
  struct sequence_record_t {
    std::uint64_t first_pcm_sample_index{}; ///< Inner chronological authority.
    std::uint32_t sequence{};               ///< Exact per-channel outer serial.
    std::uint32_t fec_block_id{};           ///< Inner wrapping block serial.
    std::uint16_t shard_index{};            ///< Inner fixed 4+2 wire row.
    std::uint16_t coding_shard_bytes{};     ///< Inner per-block coding size.
    bool present{}; ///< Whether this ring entry names [sequence].
  };

  /**
   * @brief One independent per-channel 256-sequence reorder window.
   */
  struct sequence_window_t {
    std::array<sequence_record_t, 256>
        records{}; ///< Sequence-indexed duplicate descriptor ring.
    std::uint32_t highest_sequence{}; ///< Newest serial observed.
    bool initialized{}; ///< Whether [highest_sequence] is meaningful.
  };

  /**
   * @brief Adopt already validated configuration and decoder ownership.
   *
   * @param config Exact active Audio context.
   * @param callback Synchronous PCM consumer.
   * @param decoder Created instance-owned Opus decoder.
   */
  audio_receiver_t(audio_receiver_config_t config, pcm_callback_t callback,
                   OpusMSDecoder *decoder) noexcept;

  /**
   * @brief Select the independent sequence window for a parsed channel.
   *
   * @param is_parity Whether the DATAGRAM belongs to Audio parity.
   * @return Mutable exact per-channel sequence window.
   */
  sequence_window_t &sequence_window(bool is_parity) noexcept;

  /**
   * @brief Admit or identify one parsed per-channel sequence.
   *
   * @param view Fully validated Audio DATAGRAM view.
   * @return Fresh, duplicate, or expired classification.
   */
  sequence_admission_e
  admit_sequence(const MoonlightProtocolV1AudioDatagramView &view) noexcept;

  /**
   * @brief Test a duplicate against its retained non-payload descriptor.
   *
   * @param view Fully validated duplicate candidate.
   * @return Whether every recorded header field is identical.
   */
  bool duplicate_metadata_matches(
      const MoonlightProtocolV1AudioDatagramView &view) const noexcept;

  /**
   * @brief Find a retained block by exact PCM sample authority.
   *
   * @param first_pcm_sample_index Candidate aligned block start.
   * @return Window index or [MAX_IN_FLIGHT_AUDIO_BLOCKS] when absent.
   */
  std::size_t find_block(std::uint64_t first_pcm_sample_index) const noexcept;

  /**
   * @brief Insert one empty block at a sorted bounded window position.
   *
   * @param view First parsed shard establishing immutable block metadata.
   * @param index Insertion index in `[0, block_count_]`.
   */
  void begin_block(const MoonlightProtocolV1AudioDatagramView &view,
                   std::size_t index) noexcept;

  /**
   * @brief Overwrite and remove one retained block.
   *
   * @param index Existing sorted window index.
   */
  void remove_block(std::size_t index) noexcept;

  /**
   * @brief Drop every retained FEC block.
   */
  void clear_blocks() noexcept;

  /**
   * @brief Test whether a block can be decoded or conclusively concealed.
   *
   * @param block Candidate retained block.
   * @return Whether FEC has four survivors or the block is invalid.
   */
  static bool block_is_ready(const block_t &block) noexcept;

  /**
   * @brief Decode and synchronously deliver one retained or wholly absent
   * block.
   *
   * @param block Retained block, or null for four wholly absent intervals.
   * @param first_pcm_sample_index Exact chronological output position.
   * @param result Aggregate operation result to update.
   * @return Whether decode and callback delivery succeeded.
   */
  bool emit_block(block_t *block, std::uint64_t first_pcm_sample_index,
                  audio_receive_result_t &result) noexcept;

  /**
   * @brief Drain consecutive ready blocks from the chronological window edge.
   *
   * @param result Aggregate operation result to update.
   * @return Whether every attempted output succeeded.
   */
  bool drain_ready(audio_receive_result_t &result) noexcept;

  /**
   * @brief Advance an initialized timeline until a new block fits two
   * intervals.
   *
   * @param newer_first_pcm_sample_index Newer block start requiring room.
   * @param result Aggregate operation result to update.
   * @return Whether bounded PLC and callbacks succeeded.
   */
  bool make_room_for(std::uint64_t newer_first_pcm_sample_index,
                     audio_receive_result_t &result) noexcept;

  /**
   * @brief Reset only the Opus predictive decoder state.
   *
   * @return Whether libopus accepted the reset request.
   */
  bool reset_decoder() noexcept;

  /**
   * @brief Reset receiver state after a terminal local output or codec failure.
   */
  void reset_after_failure() noexcept;

  audio_receiver_config_t config_; ///< Immutable active protocol context.
  pcm_callback_t callback_;        ///< Synchronous PCM consumer.
  OpusMSDecoder *decoder_{}; ///< Instance-owned fixed stereo Opus decoder.
  std::array<std::uint8_t, 8>
      coefficient_storage_{}; ///< Canonical fixed 4+2 Cauchy coefficients.
  MoonlightProtocolV1RsContext
      rs_context_{}; ///< Immutable fixed 4+2 Reed-Solomon context.
  std::array<block_t, MAX_IN_FLIGHT_AUDIO_BLOCKS>
      blocks_{};              ///< Increasing PCM-index reassembly window.
  std::size_t block_count_{}; ///< Number of populated [blocks_].
  std::array<sequence_window_t, 2>
      sequence_windows_{}; ///< Independent data and parity serial windows.
  std::array<std::int16_t, AUDIO_PCM_VALUES_PER_BLOCK>
      pcm_scratch_{};                     ///< Reused exact callback PCM block.
  std::uint64_t next_pcm_sample_index_{}; ///< Next chronological block start,
                                          ///< initially protocol-defined zero.
};

} // namespace artemis::quic
