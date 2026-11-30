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
#include <stream_wire_audio.h>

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
  audio_receiver_t(audio_receiver_config_t config, pcm_callback_t callback,
                   OpusMSDecoder *decoder) noexcept;
  static std::int32_t playout(void *user, std::uint64_t sample,
                              const StreamWireAudioPacket *packets,
                              std::uint8_t recovered) noexcept;
  audio_receive_result_t finish(StreamWireAudioOutcome outcome) noexcept;
  audio_receiver_config_t config_;
  pcm_callback_t callback_;
  OpusMSDecoder *decoder_;
  StreamWireAudioReceiver *receiver_;
  std::array<std::int16_t,
             AUDIO_CHANNEL_COUNT * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES>
      pcm_scratch_{};
  bool in_playout_{};
  bool reset_pending_{};
};
} // namespace artemis::quic
