/**
 * @file native_quic_audio_receiver.cpp
 * @brief Implements bounded protocol-v1 Opus Audio DATAGRAM reception.
 */

#include "native_quic_audio_receiver.h"

#include <algorithm>
#include <limits>
#include <new>
#include <utility>

namespace artemis::quic {

namespace {

/** @brief Complete header bytes preceding an Audio coding shard. */
constexpr std::size_t AUDIO_HEADER_BYTES =
    MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
    MOONLIGHT_PROTOCOL_V1_AUDIO_SHARD_HEADER_SIZE;

/** @brief Every channel bit required by the fixed full Audio profile. */
constexpr std::uint8_t AUDIO_CHANNELS =
    MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_DATA |
    MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_PARITY;

/**
 * @brief Test every invariant needed by the fixed Audio receiver.
 *
 * @param config Candidate immutable receiver configuration.
 * @return Whether common parsing and bounded allocation are safe.
 */
bool config_is_valid(const audio_receiver_config_t &config) noexcept {
  const auto &context = config.context;
  if (context.session_wire_id == 0 ||
      context.complete_datagram_limit <
          AUDIO_HEADER_BYTES + MOONLIGHT_PROTOCOL_V1_CODING_SHARD_MIN ||
      context.maximum_packet_bytes == 0 ||
      context.maximum_packet_bytes > MOONLIGHT_PROTOCOL_V1_AUDIO_PACKET_MAX ||
      context.enabled_channels != AUDIO_CHANNELS) {
    return false;
  }

  const std::size_t coding_capacity =
      (static_cast<std::size_t>(context.complete_datagram_limit) -
       AUDIO_HEADER_BYTES) /
      16U * 16U;
  return coding_capacity >= MOONLIGHT_PROTOCOL_V1_CODING_SHARD_MIN &&
         context.maximum_packet_bytes <= coding_capacity - 2U;
}

} // namespace

audio_receiver_t::audio_receiver_t(audio_receiver_config_t config,
                                   pcm_callback_t callback,
                                   OpusMSDecoder *decoder) noexcept
    : config_{config}, callback_{std::move(callback)}, decoder_{decoder},
      receiver_{stream_wire_audio_new(config.context.maximum_packet_bytes)} {}

audio_receiver_t::~audio_receiver_t() noexcept {
  stream_wire_audio_free(receiver_);
  std::fill(pcm_scratch_.begin(), pcm_scratch_.end(), std::int16_t{0});
  if (decoder_ != nullptr) {
    opus_multistream_decoder_destroy(decoder_);
    decoder_ = nullptr;
  }
}

std::unique_ptr<audio_receiver_t>
audio_receiver_t::create(audio_receiver_config_t config,
                         pcm_callback_t callback) noexcept {
  if (!config_is_valid(config) || !callback) {
    return nullptr;
  }

  constexpr std::array<unsigned char, AUDIO_CHANNEL_COUNT> mapping{0, 1};
  int opus_error = OPUS_OK;
  OpusMSDecoder *const decoder = opus_multistream_decoder_create(
      AUDIO_SAMPLE_RATE, static_cast<int>(AUDIO_CHANNEL_COUNT), 1, 1,
      mapping.data(), &opus_error);
  // GCOVR_EXCL_START: libopus allocation failure cannot be injected portably.
  if (decoder == nullptr || opus_error != OPUS_OK) {
    if (decoder != nullptr) {
      opus_multistream_decoder_destroy(decoder);
    }
    return nullptr;
  }
  // GCOVR_EXCL_STOP

  auto *const allocated =
      new (std::nothrow) audio_receiver_t{config, std::move(callback), decoder};
  // GCOVR_EXCL_START: allocator failure cannot be injected portably.
  if (allocated == nullptr) {
    opus_multistream_decoder_destroy(decoder);
    return nullptr;
  }
  // GCOVR_EXCL_STOP
  auto receiver = std::unique_ptr<audio_receiver_t>{allocated};
  if (!receiver->receiver_)
    return nullptr;
  return receiver;
}

std::int32_t audio_receiver_t::playout(void *user, std::uint64_t sample,
                                       const StreamWireAudioPacket *packets,
                                       std::uint8_t recovered) noexcept {
  auto &self = *static_cast<audio_receiver_t *>(user);
  if (!packets)
    return opus_multistream_decoder_ctl(self.decoder_, OPUS_RESET_STATE) ==
                   OPUS_OK
               ? 0
               : static_cast<int>(audio_receive_status_e::codec_failure);
  std::uint8_t concealed = 0;
  for (std::size_t i = 0; i < MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS; ++i) {
    if (!packets[i].data)
      ++concealed;
    const int samples = opus_multistream_decode(
        self.decoder_, packets[i].data, static_cast<opus_int32>(packets[i].len),
        self.pcm_scratch_.data() +
            i * AUDIO_PACKET_SAMPLES * AUDIO_CHANNEL_COUNT,
        AUDIO_PACKET_SAMPLES, 0);
    if (samples != static_cast<int>(AUDIO_PACKET_SAMPLES))
      return static_cast<int>(audio_receive_status_e::codec_failure);
  }
  try {
    return self.callback_({.first_pcm_sample_index = sample,
                           .interleaved_samples = self.pcm_scratch_,
                           .recovered_packet_count = recovered,
                           .concealed_packet_count = concealed})
               ? 0
               : static_cast<int>(audio_receive_status_e::output_rejected);
  } catch (...) {
    return static_cast<int>(audio_receive_status_e::resource_failure);
  }
}

audio_receive_result_t
audio_receiver_t::finish(StreamWireAudioOutcome out) noexcept {
  in_playout_ = false;
  auto status = static_cast<audio_receive_status_e>(out.status);
  if (reset_pending_ || status == audio_receive_status_e::codec_failure ||
      status == audio_receive_status_e::output_rejected ||
      status == audio_receive_status_e::resource_failure)
    reset();
  return {.status = status,
          .emitted_block_count = out.emitted,
          .recovered_packet_count = out.repaired,
          .concealed_packet_count = out.concealed,
          .decoder_reset = out.decoder_reset != 0};
}
audio_receive_result_t
audio_receiver_t::consume(std::span<const std::uint8_t> payload) noexcept {
  if (payload.empty()) {
    return {
        .status = audio_receive_status_e::protocol_failure,
    };
  }

  MoonlightProtocolV1AudioDatagramView view{};
  const MoonlightProtocolResult parse_result =
      MoonlightProtocolV1ParseAudioDatagram(&config_.context, payload.data(),
                                            payload.size(), &view);
  switch (MoonlightProtocolV1ClassifyReceivedDatagramResult(parse_result)) {
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_ACCEPT:
    break;
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_DROP_STALE:
    return {
        .status = audio_receive_status_e::dropped,
    };
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_PROTOCOL_VIOLATION:
    return {
        .status = audio_receive_status_e::protocol_failure,
    };
  // Correct local pointers and the validated immutable context cannot produce
  // a local parser API error.
  // GCOVR_EXCL_START
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_LOCAL_ERROR:
  default:
    return {
        .status = audio_receive_status_e::resource_failure,
    };
    // GCOVR_EXCL_STOP
  }
  if (in_playout_)
    return {.status = audio_receive_status_e::resource_failure};
  const StreamWireAudioShard shard{.sample = view.shard.first_pcm_sample_index,
                                   .sequence = view.datagram.sequence,
                                   .block = view.shard.fec_block_id,
                                   .row = view.shard.shard_index,
                                   .size = view.shard.coding_shard_bytes};
  in_playout_ = true;
  return finish(stream_wire_audio_push(receiver_, &shard, view.coding_shard,
                                       view.coding_shard_size, playout, this));
}

audio_receive_result_t audio_receiver_t::expire_through(
    std::uint64_t first_pcm_sample_index) noexcept {
  if (in_playout_)
    return {.status = audio_receive_status_e::resource_failure};
  in_playout_ = true;
  return finish(stream_wire_audio_expire(receiver_, first_pcm_sample_index,
                                         playout, this));
}

void audio_receiver_t::reset() noexcept {
  if (in_playout_) {
    reset_pending_ = true;
    return;
  }
  reset_pending_ = false;
  stream_wire_audio_reset(receiver_);
  static_cast<void>(opus_multistream_decoder_ctl(decoder_, OPUS_RESET_STATE));
  std::fill(pcm_scratch_.begin(), pcm_scratch_.end(), std::int16_t{0});
}
} // namespace artemis::quic
