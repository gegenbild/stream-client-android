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

/** @brief Largest fixed 4+2 reconstruction workspace. */
constexpr std::size_t AUDIO_RS_WORKSPACE_BYTES = 12U;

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

/**
 * @brief Test that one aligned Audio block can advance without wrapping `u64`.
 *
 * @param first_pcm_sample_index Candidate block start.
 * @return Whether the complete 20 ms interval fits the session timeline.
 */
bool block_start_is_bounded(std::uint64_t first_pcm_sample_index) noexcept {
  return first_pcm_sample_index % MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES ==
             0 &&
         first_pcm_sample_index <=
             std::numeric_limits<std::uint64_t>::max() -
                 MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES;
}

/**
 * @brief Advance one already bounded aligned Audio block start.
 *
 * @param first_pcm_sample_index Current block start.
 * @return Next aligned block start.
 */
std::uint64_t next_block_start(std::uint64_t first_pcm_sample_index) noexcept {
  return first_pcm_sample_index + MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES;
}

} // namespace

audio_receiver_t::audio_receiver_t(audio_receiver_config_t config,
                                   pcm_callback_t callback,
                                   OpusMSDecoder *decoder) noexcept
    : config_{config}, callback_{std::move(callback)}, decoder_{decoder} {}

audio_receiver_t::~audio_receiver_t() noexcept {
  clear_blocks();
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
  // The immutable fixed counts and exact eight-byte storage make failure
  // unreachable after construction.
  // GCOVR_EXCL_START
  if (MoonlightProtocolV1RsInitialize(&receiver->rs_context_,
                                      MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS,
                                      MOONLIGHT_PROTOCOL_V1_AUDIO_PARITY_SHARDS,
                                      receiver->coefficient_storage_.data(),
                                      receiver->coefficient_storage_.size()) !=
      MOONLIGHT_PROTOCOL_RESULT_OK) {
    return nullptr;
  }
  // GCOVR_EXCL_STOP
  return receiver;
}

audio_receiver_t::sequence_window_t &
audio_receiver_t::sequence_window(bool is_parity) noexcept {
  return sequence_windows_[is_parity ? 1U : 0U];
}

audio_receiver_t::sequence_admission_e audio_receiver_t::admit_sequence(
    const MoonlightProtocolV1AudioDatagramView &view) noexcept {
  sequence_window_t &window = sequence_window(view.is_parity);
  const std::uint32_t sequence = view.datagram.sequence;
  if (!window.initialized) {
    window.initialized = true;
    window.highest_sequence = sequence;
  } else {
    const std::uint32_t forward = sequence - window.highest_sequence;
    if (forward != 0 && forward < (std::uint32_t{1} << 31U)) {
      window.highest_sequence = sequence;
    } else {
      const std::uint32_t age = window.highest_sequence - sequence;
      if (age >= window.records.size()) {
        return sequence_admission_e::expired;
      }
    }
  }

  sequence_record_t &record = window.records[sequence % window.records.size()];
  if (record.present && record.sequence == sequence) {
    return sequence_admission_e::duplicate;
  }
  record = {
      .first_pcm_sample_index = view.shard.first_pcm_sample_index,
      .sequence = sequence,
      .fec_block_id = view.shard.fec_block_id,
      .shard_index = view.shard.shard_index,
      .coding_shard_bytes = view.shard.coding_shard_bytes,
      .present = true,
  };
  return sequence_admission_e::fresh;
}

bool audio_receiver_t::duplicate_metadata_matches(
    const MoonlightProtocolV1AudioDatagramView &view) const noexcept {
  const sequence_window_t &window = sequence_windows_[view.is_parity ? 1U : 0U];
  const sequence_record_t &record =
      window.records[view.datagram.sequence % window.records.size()];
  return record.present && record.sequence == view.datagram.sequence &&
         record.first_pcm_sample_index == view.shard.first_pcm_sample_index &&
         record.fec_block_id == view.shard.fec_block_id &&
         record.shard_index == view.shard.shard_index &&
         record.coding_shard_bytes == view.shard.coding_shard_bytes;
}

std::size_t audio_receiver_t::find_block(
    std::uint64_t first_pcm_sample_index) const noexcept {
  for (std::size_t index = 0; index < block_count_; ++index) {
    if (blocks_[index].first_pcm_sample_index == first_pcm_sample_index) {
      return index;
    }
  }
  return MAX_IN_FLIGHT_AUDIO_BLOCKS;
}

void audio_receiver_t::begin_block(
    const MoonlightProtocolV1AudioDatagramView &view,
    std::size_t index) noexcept {
  for (std::size_t move_index = block_count_; move_index > index;
       --move_index) {
    blocks_[move_index] = std::move(blocks_[move_index - 1U]);
  }
  blocks_[index] = {
      .first_pcm_sample_index = view.shard.first_pcm_sample_index,
      .fec_block_id = view.shard.fec_block_id,
      .coding_shard_bytes = view.shard.coding_shard_bytes,
      .initialized = true,
  };
  ++block_count_;
}

void audio_receiver_t::remove_block(std::size_t index) noexcept {
  // Every caller obtains an index from the populated bounded window.
  // GCOVR_EXCL_START
  if (index >= block_count_) {
    return;
  }
  // GCOVR_EXCL_STOP
  blocks_[index] = {};
  for (std::size_t move_index = index; move_index + 1U < block_count_;
       ++move_index) {
    blocks_[move_index] = std::move(blocks_[move_index + 1U]);
  }
  blocks_[block_count_ - 1U] = {};
  --block_count_;
}

void audio_receiver_t::clear_blocks() noexcept {
  for (auto &block : blocks_) {
    block = {};
  }
  block_count_ = 0;
}

bool audio_receiver_t::block_is_ready(const block_t &block) noexcept {
  return block.invalid ||
         block.received_shard_count >= MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;
}

bool audio_receiver_t::emit_block(block_t *block,
                                  std::uint64_t first_pcm_sample_index,
                                  audio_receive_result_t &result) noexcept {
  std::array<MoonlightProtocolV1DataShardView,
             MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS>
      packet_views{};
  std::array<bool, MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS> packet_available{};
  std::uint8_t recovered_packets = 0;
  bool conceal_entire_block = block == nullptr || block->invalid;
  const std::size_t maximum_packet_bytes =
      block == nullptr
          ? 0U
          : std::min<std::size_t>(config_.context.maximum_packet_bytes,
                                  block->coding_shard_bytes - 2U);

  if (!conceal_entire_block && block != nullptr &&
      block->received_shard_count >= MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS) {
    std::array<std::uint8_t, AUDIO_TOTAL_SHARDS> marks{};
    std::array<std::uint8_t *, AUDIO_TOTAL_SHARDS> shard_pointers{};
    for (std::size_t index = 0; index < AUDIO_TOTAL_SHARDS; ++index) {
      marks[index] = block->shards[index].present ? 0U : 1U;
      shard_pointers[index] = block->shards[index].bytes.data();
    }

    std::size_t workspace_size = 0;
    const MoonlightProtocolResult workspace_result =
        MoonlightProtocolV1RsReconstructWorkspaceSize(
            &rs_context_, marks.data(), marks.size(), &workspace_size);
    // Four survivors, fixed 4+2 coefficients, and bounded scratch make these
    // local FEC API failures unreachable.
    // GCOVR_EXCL_START
    if (workspace_result != MOONLIGHT_PROTOCOL_RESULT_OK ||
        workspace_size > AUDIO_RS_WORKSPACE_BYTES) {
      result.status = audio_receive_status_e::codec_failure;
      reset_after_failure();
      return false;
    }
    // GCOVR_EXCL_STOP
    std::array<std::uint8_t, AUDIO_RS_WORKSPACE_BYTES> workspace{};
    // GCOVR_EXCL_START
    if (MoonlightProtocolV1RsReconstructData(
            &rs_context_, block->coding_shard_bytes, shard_pointers.data(),
            shard_pointers.size(), marks.data(), marks.size(), workspace.data(),
            workspace_size) != MOONLIGHT_PROTOCOL_RESULT_OK) {
      result.status = audio_receive_status_e::codec_failure;
      reset_after_failure();
      return false;
    }
    // GCOVR_EXCL_STOP

    for (std::size_t index = 0; index < MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;
         ++index) {
      if (marks[index] != 0) {
        ++recovered_packets;
      }
      if (MoonlightProtocolV1ParseDataCodingShard(
              block->shards[index].bytes.data(), block->coding_shard_bytes,
              maximum_packet_bytes,
              &packet_views[index]) != MOONLIGHT_PROTOCOL_RESULT_OK) {
        conceal_entire_block = true;
        recovered_packets = 0;
        break;
      }
      packet_available[index] = true;
    }
  } else if (!conceal_entire_block && block != nullptr) {
    for (std::size_t index = 0; index < MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;
         ++index) {
      if (!block->shards[index].present) {
        continue;
      }
      // Direct data rows were already parsed before immutable bounded storage.
      // GCOVR_EXCL_START
      if (MoonlightProtocolV1ParseDataCodingShard(
              block->shards[index].bytes.data(), block->coding_shard_bytes,
              maximum_packet_bytes,
              &packet_views[index]) != MOONLIGHT_PROTOCOL_RESULT_OK) {
        conceal_entire_block = true;
        break;
      }
      // GCOVR_EXCL_STOP
      packet_available[index] = true;
    }
  }

  if (conceal_entire_block) {
    packet_available.fill(false);
  }
  std::uint8_t concealed_packets = 0;
  for (std::size_t index = 0; index < MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;
       ++index) {
    const unsigned char *packet = nullptr;
    opus_int32 packet_size = 0;
    if (packet_available[index]) {
      packet = packet_views[index].bytes;
      packet_size = packet_views[index].meaningful_bytes;
    } else {
      ++concealed_packets;
    }
    const int decoded_samples = opus_multistream_decode(
        decoder_, packet, packet_size,
        pcm_scratch_.data() +
            index * AUDIO_PACKET_SAMPLES * AUDIO_CHANNEL_COUNT,
        static_cast<int>(AUDIO_PACKET_SAMPLES), 0);
    if (decoded_samples != static_cast<int>(AUDIO_PACKET_SAMPLES)) {
      result.status = audio_receive_status_e::codec_failure;
      reset_after_failure();
      return false;
    }
  }

  const decoded_audio_block_view_t output{
      .first_pcm_sample_index = first_pcm_sample_index,
      .interleaved_samples = pcm_scratch_,
      .recovered_packet_count = recovered_packets,
      .concealed_packet_count = concealed_packets,
  };
  bool accepted = false;
  try {
    accepted = callback_(output);
  } catch (...) {
    result.status = audio_receive_status_e::resource_failure;
    reset_after_failure();
    return false;
  }
  if (!accepted) {
    result.status = audio_receive_status_e::output_rejected;
    reset_after_failure();
    return false;
  }

  ++result.emitted_block_count;
  result.recovered_packet_count += recovered_packets;
  result.concealed_packet_count += concealed_packets;
  result.status = audio_receive_status_e::pcm_emitted;
  return true;
}

bool audio_receiver_t::drain_ready(audio_receive_result_t &result) noexcept {
  while (block_count_ != 0) {
    if (blocks_[0].first_pcm_sample_index != next_pcm_sample_index_ ||
        !block_is_ready(blocks_[0])) {
      break;
    }
    const std::uint64_t emitted_index = next_pcm_sample_index_;
    if (!emit_block(&blocks_[0], emitted_index, result)) {
      return false;
    }
    remove_block(0);
    next_pcm_sample_index_ = next_block_start(emitted_index);
  }
  return true;
}

bool audio_receiver_t::make_room_for(std::uint64_t newer_first_pcm_sample_index,
                                     audio_receive_result_t &result) noexcept {
  std::size_t forced_blocks = 0;
  while (newer_first_pcm_sample_index > next_pcm_sample_index_ &&
         (newer_first_pcm_sample_index - next_pcm_sample_index_) /
                 MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES >=
             MAX_IN_FLIGHT_AUDIO_BLOCKS) {
    if (forced_blocks == MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS) {
      // A live instance-owned decoder always accepts OPUS_RESET_STATE.
      // GCOVR_EXCL_START
      if (!reset_decoder()) {
        result.status = audio_receive_status_e::codec_failure;
        reset_after_failure();
        return false;
      }
      // GCOVR_EXCL_STOP
      clear_blocks();
      next_pcm_sample_index_ = newer_first_pcm_sample_index;
      result.decoder_reset = true;
      return true;
    }

    const std::size_t current_block = find_block(next_pcm_sample_index_);
    const std::uint64_t emitted_index = next_pcm_sample_index_;
    block_t *const block = current_block == MAX_IN_FLIGHT_AUDIO_BLOCKS
                               ? nullptr
                               : &blocks_[current_block];
    if (!emit_block(block, emitted_index, result)) {
      return false;
    }
    if (current_block != MAX_IN_FLIGHT_AUDIO_BLOCKS) {
      remove_block(current_block);
    }
    next_pcm_sample_index_ = next_block_start(emitted_index);
    ++forced_blocks;
  }
  return true;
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
  if (!block_start_is_bounded(view.shard.first_pcm_sample_index)) {
    return {
        .status = audio_receive_status_e::protocol_failure,
    };
  }
  // The decoded timeline is the primary freshness authority. A valid shard
  // for an interval that has already left the playout window must not mutate
  // the independent outer-sequence replay window.
  if (view.shard.first_pcm_sample_index < next_pcm_sample_index_) {
    return {
        .status = audio_receive_status_e::dropped,
    };
  }

  const sequence_admission_e sequence_admission = admit_sequence(view);
  if (sequence_admission == sequence_admission_e::expired) {
    return {
        .status = audio_receive_status_e::dropped,
    };
  }
  if (sequence_admission == sequence_admission_e::duplicate) {
    if (!duplicate_metadata_matches(view)) {
      const sequence_window_t &window =
          sequence_windows_[view.is_parity ? 1U : 0U];
      const sequence_record_t &record =
          window.records[view.datagram.sequence % window.records.size()];
      if (record.first_pcm_sample_index == view.shard.first_pcm_sample_index &&
          record.fec_block_id == view.shard.fec_block_id &&
          record.shard_index == view.shard.shard_index) {
        const std::size_t conflicting_block =
            find_block(view.shard.first_pcm_sample_index);
        if (conflicting_block == MAX_IN_FLIGHT_AUDIO_BLOCKS) {
          return {
              .status = audio_receive_status_e::dropped,
          };
        }
        blocks_[conflicting_block].invalid = true;
        audio_receive_result_t result{
            .status = audio_receive_status_e::accepted,
        };
        static_cast<void>(drain_ready(result));
        return result;
      }
      return {
          .status = audio_receive_status_e::protocol_failure,
      };
    }
    const std::size_t block_index =
        find_block(view.shard.first_pcm_sample_index);
    if (block_index == MAX_IN_FLIGHT_AUDIO_BLOCKS) {
      return {
          .status = audio_receive_status_e::dropped,
      };
    }
    block_t &block = blocks_[block_index];
    const stored_shard_t &stored = block.shards[view.shard.shard_index];
    // A retained sequence descriptor is installed atomically with its row.
    // GCOVR_EXCL_START
    if (!stored.present) {
      return {
          .status = audio_receive_status_e::dropped,
      };
    }
    // GCOVR_EXCL_STOP
    if (std::equal(stored.bytes.begin(),
                   stored.bytes.begin() + block.coding_shard_bytes,
                   view.coding_shard)) {
      return {
          .status = audio_receive_status_e::dropped,
      };
    }
    block.invalid = true;
    audio_receive_result_t result{
        .status = audio_receive_status_e::accepted,
    };
    static_cast<void>(drain_ready(result));
    return result;
  }

  audio_receive_result_t result{
      .status = audio_receive_status_e::accepted,
  };
  std::size_t block_index = find_block(view.shard.first_pcm_sample_index);
  if (block_index == MAX_IN_FLIGHT_AUDIO_BLOCKS) {
    if (!make_room_for(view.shard.first_pcm_sample_index, result)) {
      return result;
    }

    std::size_t insertion_index = 0;
    while (insertion_index < block_count_ &&
           blocks_[insertion_index].first_pcm_sample_index <
               view.shard.first_pcm_sample_index) {
      ++insertion_index;
    }
    // Logical two-interval admission above guarantees a free physical slot.
    // GCOVR_EXCL_START
    if (block_count_ == MAX_IN_FLIGHT_AUDIO_BLOCKS) {
      result.status = audio_receive_status_e::dropped;
      return result;
    }
    // GCOVR_EXCL_STOP
    begin_block(view, insertion_index);
    block_index = insertion_index;
  }

  block_t &block = blocks_[block_index];
  if (block.fec_block_id != view.shard.fec_block_id ||
      block.coding_shard_bytes != view.shard.coding_shard_bytes) {
    block.invalid = true;
    static_cast<void>(drain_ready(result));
    return result;
  }
  if (block.invalid) {
    static_cast<void>(drain_ready(result));
    return result;
  }

  stored_shard_t &stored = block.shards[view.shard.shard_index];
  if (stored.present) {
    block.invalid = true;
    static_cast<void>(drain_ready(result));
    return result;
  }
  std::copy(view.coding_shard,
            view.coding_shard + view.shard.coding_shard_bytes,
            stored.bytes.begin());
  stored.present = true;
  ++block.received_shard_count;
  static_cast<void>(drain_ready(result));
  return result;
}

audio_receive_result_t audio_receiver_t::expire_through(
    std::uint64_t first_pcm_sample_index) noexcept {
  if (!block_start_is_bounded(first_pcm_sample_index)) {
    return {
        .status = audio_receive_status_e::invalid_argument,
    };
  }

  audio_receive_result_t result{
      .status = audio_receive_status_e::dropped,
  };
  if (first_pcm_sample_index < next_pcm_sample_index_) {
    return result;
  }

  std::size_t forced_blocks = 0;
  while (next_pcm_sample_index_ <= first_pcm_sample_index) {
    if (forced_blocks == MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS) {
      // A live instance-owned decoder always accepts OPUS_RESET_STATE.
      // GCOVR_EXCL_START
      if (!reset_decoder()) {
        result.status = audio_receive_status_e::codec_failure;
        reset_after_failure();
        return result;
      }
      // GCOVR_EXCL_STOP
      next_pcm_sample_index_ = next_block_start(first_pcm_sample_index);
      clear_blocks();
      result.decoder_reset = true;
      return result;
    }

    const std::size_t block_index = find_block(next_pcm_sample_index_);
    const std::uint64_t emitted_index = next_pcm_sample_index_;
    block_t *const block = block_index == MAX_IN_FLIGHT_AUDIO_BLOCKS
                               ? nullptr
                               : &blocks_[block_index];
    if (!emit_block(block, emitted_index, result)) {
      return result;
    }
    if (block_index != MAX_IN_FLIGHT_AUDIO_BLOCKS) {
      remove_block(block_index);
    }
    next_pcm_sample_index_ = next_block_start(emitted_index);
    ++forced_blocks;
  }
  return result;
}

bool audio_receiver_t::reset_decoder() noexcept {
  return decoder_ != nullptr &&
         opus_multistream_decoder_ctl(decoder_, OPUS_RESET_STATE) == OPUS_OK;
}

void audio_receiver_t::reset_after_failure() noexcept {
  clear_blocks();
  sequence_windows_ = {};
  next_pcm_sample_index_ = 0;
  static_cast<void>(reset_decoder());
}

void audio_receiver_t::reset() noexcept {
  reset_after_failure();
  std::fill(pcm_scratch_.begin(), pcm_scratch_.end(), std::int16_t{0});
}

} // namespace artemis::quic
