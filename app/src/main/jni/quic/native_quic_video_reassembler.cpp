/**
 * @file native_quic_video_reassembler.cpp
 * @brief Implements bounded protocol-v1 H.264 DATAGRAM reassembly.
 */

#include "native_quic_video_reassembler.h"

#include "native_quic_security.h"

#include <algorithm>
#include <climits>
#include <limits>
#include <new>
#include <utility>

namespace artemis::quic {

namespace {

/**
 * @brief Test every invariant of the initial Video-only receive profile.
 *
 * @param config Candidate immutable configuration.
 * @return Whether the shared parser can safely use the configuration.
 */
bool config_is_valid(const video_reassembler_config_t &config) noexcept {
  const auto &context = config.context;
  const unsigned channels =
      MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA |
      (config.maximum_fec_percentage != 0
           ? MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_PARITY
           : 0);
  return config.maximum_fec_percentage <= MOONLIGHT_PROTOCOL_V1_VIDEO_FEC_MAX &&
         context.session_wire_id != 0 && context.media_epoch != 0 &&
         context.complete_datagram_limit >=
             MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
                 MOONLIGHT_PROTOCOL_V1_VIDEO_SHARD_HEADER_SIZE +
                 MOONLIGHT_PROTOCOL_V1_VIDEO_CODING_SHARD_MIN &&
         context.coding_shard_bytes >=
             MOONLIGHT_PROTOCOL_V1_VIDEO_CODING_SHARD_MIN &&
         context.coding_shard_bytes <=
             MOONLIGHT_PROTOCOL_V1_VIDEO_CODING_SHARD_MAX &&
         context.coding_shard_bytes % 16U == 0 &&
         static_cast<std::uint32_t>(context.coding_shard_bytes) +
                 MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
                 MOONLIGHT_PROTOCOL_V1_VIDEO_SHARD_HEADER_SIZE <=
             context.complete_datagram_limit &&
         context.enabled_channels == channels &&
         !context.reference_recovery_enabled &&
         config.codec_configuration_generation != 0 &&
         config.maximum_access_unit_bytes >= MIN_VIDEO_ACCESS_UNIT_BYTES &&
         config.maximum_access_unit_bytes <= MAX_VIDEO_ACCESS_UNIT_BYTES;
}

/**
 * @brief Test the required first Annex-B start code.
 *
 * @param bytes Complete nonempty codec access unit.
 * @return Whether the bytes start with a three- or four-byte Annex-B prefix.
 */
bool has_annex_b_prefix(std::span<const std::uint8_t> bytes) noexcept {
  return bytes.size() >= 4U && bytes[0] == 0 && bytes[1] == 0 &&
         (bytes[2] == 1 || (bytes[2] == 0 && bytes[3] == 1));
}

/**
 * @brief Overwrite one byte vector before releasing its storage.
 *
 * @param bytes Owned codec bytes.
 */
void clear_bytes(std::vector<std::uint8_t> &bytes) noexcept {
  secure_erase(std::span<std::uint8_t>{bytes});
  bytes.clear();
}

std::span<const std::uint8_t>
payload_bytes(const MoonlightProtocolV1VideoDatagramView &view) {
  if (view.is_parity) {
    return {view.coding_shard, view.shard.coding_shard_bytes};
  }
  return {view.data.bytes, view.data.meaningful_bytes};
}

} // namespace

video_reassembler_t::video_reassembler_t(
    video_reassembler_config_t config) noexcept
    : config_{config} {}

video_reassembler_t::~video_reassembler_t() noexcept { reset(); }

std::unique_ptr<video_reassembler_t>
video_reassembler_t::create(video_reassembler_config_t config) noexcept {
  if (!config_is_valid(config)) {
    return nullptr;
  }
  try {
    return std::unique_ptr<video_reassembler_t>{
        new video_reassembler_t{config},
    };
  } catch (...) {
    return nullptr;
  }
}

void video_reassembler_t::reset() noexcept {
  abandon_window(false);
  awaiting_key_frame_ = true;
  recovery_notified_ = false;
}

video_reassembler_t::sequence_admission_e video_reassembler_t::admit_sequence(
    const MoonlightProtocolV1VideoDatagramView &view) noexcept {
  const std::uint32_t sequence = view.datagram.sequence;
  auto &channel = sequences_[view.is_parity ? 1 : 0];
  if (!channel.initialized) {
    channel.initialized = true;
    channel.highest = sequence;
  } else {
    const std::uint32_t forward = sequence - channel.highest;
    if (forward != 0 && forward < (std::uint32_t{1} << 31U)) {
      channel.highest = sequence;
    } else {
      const std::uint32_t age = channel.highest - sequence;
      if (age >= channel.records.size()) {
        return sequence_admission_e::expired;
      }
    }
  }

  sequence_record_t &record =
      channel.records[sequence % channel.records.size()];
  if (record.present && record.sequence == sequence) {
    return sequence_admission_e::duplicate;
  }
  record = {
      .sequence = sequence,
      .frame_id = view.shard.frame_id,
      .codec_generation = view.shard.codec_configuration_generation,
      .parity_shard_count = view.shard.parity_shard_count,
      .coding_shard_bytes = view.shard.coding_shard_bytes,
      .block_index = view.shard.fec_block_index,
      .block_count = view.shard.fec_block_count,
      .shard_index = view.shard.shard_index,
      .data_shard_count = view.shard.data_shard_count,
      .meaningful_bytes = view.data.meaningful_bytes,
      .flags = view.datagram.flags,
      .present = true,
  };
  return sequence_admission_e::fresh;
}

bool video_reassembler_t::duplicate_metadata_matches(
    const MoonlightProtocolV1VideoDatagramView &view) const noexcept {
  const auto &channel = sequences_[view.is_parity ? 1 : 0];
  const sequence_record_t &record =
      channel.records[view.datagram.sequence % channel.records.size()];
  return record.present && record.sequence == view.datagram.sequence &&
         record.frame_id == view.shard.frame_id &&
         record.codec_generation == view.shard.codec_configuration_generation &&
         record.parity_shard_count == view.shard.parity_shard_count &&
         record.coding_shard_bytes == view.shard.coding_shard_bytes &&
         record.block_index == view.shard.fec_block_index &&
         record.block_count == view.shard.fec_block_count &&
         record.shard_index == view.shard.shard_index &&
         record.data_shard_count == view.shard.data_shard_count &&
         record.meaningful_bytes == view.data.meaningful_bytes &&
         record.flags == view.datagram.flags;
}

std::size_t
video_reassembler_t::find_frame(std::uint32_t frame_id) const noexcept {
  for (std::size_t index = 0; index < frame_count_; ++index) {
    if (frames_[index].frame_id == frame_id) {
      return index;
    }
  }
  return MAX_IN_FLIGHT_VIDEO_FRAMES;
}

bool video_reassembler_t::duplicate_payload_matches(
    const MoonlightProtocolV1VideoDatagramView &view) const noexcept {
  const std::size_t frame_index = find_frame(view.shard.frame_id);
  if (frame_index == MAX_IN_FLIGHT_VIDEO_FRAMES ||
      view.shard.fec_block_index >= frames_[frame_index].blocks.size()) {
    return false;
  }
  const block_t &block =
      frames_[frame_index].blocks[view.shard.fec_block_index];
  if (!block.initialized || view.shard.shard_index >= block.shards.size()) {
    return false;
  }
  const stored_shard_t &stored = block.shards[view.shard.shard_index];
  const auto bytes = payload_bytes(view);
  return stored.present && std::ranges::equal(stored.bytes, bytes);
}

void video_reassembler_t::remove_frame(std::size_t index,
                                       bool retire) noexcept {
  if (index >= frame_count_) {
    return;
  }
  frame_t &removed = frames_[index];
  if (retire) {
    highest_retired_frame_id_ =
        std::max(highest_retired_frame_id_, removed.frame_id);
  }
  const std::size_t removed_bytes = removed.retained_bytes;
  for (auto &block : removed.blocks) {
    for (auto &shard : block.shards) {
      clear_bytes(shard.bytes);
    }
  }
  removed = {};
  for (std::size_t move_index = index; move_index + 1U < frame_count_;
       ++move_index) {
    frames_[move_index] = std::move(frames_[move_index + 1U]);
  }
  frames_[frame_count_ - 1U] = {};
  --frame_count_;
  if (removed_bytes > total_retained_bytes_) {
    total_retained_bytes_ = 0;
  } else {
    total_retained_bytes_ -= removed_bytes;
  }
}

void video_reassembler_t::abandon_window(bool retire) noexcept {
  while (frame_count_ != 0) {
    remove_frame(0, retire);
  }
  total_retained_bytes_ = 0;
}

video_reassembly_result_t
video_reassembler_t::abandon_for_recovery(video_recovery_reason_e reason,
                                          bool retire) noexcept {
  const bool failed_repair_key =
      awaiting_key_frame_ && frame_count_ != 0 && frames_[0].key_frame;
  abandon_window(retire);
  if (failed_repair_key) {
    recovery_notified_ = false;
  }
  return enter_recovery(reason);
}

video_reassembly_result_t
video_reassembler_t::enter_recovery(video_recovery_reason_e reason) noexcept {
  awaiting_key_frame_ = true;
  if (recovery_notified_) {
    return {
        .status = video_reassembly_status_e::dropped,
    };
  }
  recovery_notified_ = true;
  return {
      .status = video_reassembly_status_e::recovery_required,
      .recovery_reason = reason,
  };
}

bool video_reassembler_t::begin_frame(
    const MoonlightProtocolV1VideoDatagramView &view,
    std::size_t index) noexcept {
  if (frame_count_ >= MAX_IN_FLIGHT_VIDEO_FRAMES || index > frame_count_) {
    return false;
  }
  frame_t frame;
  try {
    frame.blocks.resize(view.shard.fec_block_count);
  } catch (...) {
    return false;
  }
  frame.frame_id = view.shard.frame_id;
  frame.coding_shard_bytes = view.shard.coding_shard_bytes;
  frame.key_frame =
      (view.datagram.flags & MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME) != 0;

  for (std::size_t move_index = frame_count_; move_index > index;
       --move_index) {
    frames_[move_index] = std::move(frames_[move_index - 1U]);
  }
  frames_[index] = std::move(frame);
  ++frame_count_;
  return true;
}

bool video_reassembler_t::matches_frame(
    const frame_t &frame,
    const MoonlightProtocolV1VideoDatagramView &view) const noexcept {
  const bool key_frame =
      (view.datagram.flags & MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME) != 0;
  return view.shard.frame_id == frame.frame_id &&
         view.shard.fec_block_count == frame.blocks.size() &&
         view.shard.codec_configuration_generation ==
             config_.codec_configuration_generation &&
         view.shard.coding_shard_bytes == frame.coding_shard_bytes &&
         key_frame == frame.key_frame;
}

bool video_reassembler_t::frame_is_complete(
    const frame_t &frame) const noexcept {
  if (frame.frame_id == 0 || frame.initialized_blocks != frame.blocks.size()) {
    return false;
  }
  return std::all_of(frame.blocks.begin(), frame.blocks.end(),
                     [](const block_t &block) {
                       return block.initialized &&
                              block.received_data == block.data_shard_count;
                     });
}

video_reassembly_status_e
video_reassembler_t::recover_block(frame_t &frame, block_t &block) noexcept {
  const std::size_t data_count = block.data_shard_count;
  const std::size_t coding_size = frame.coding_shard_bytes;
  const auto parity_count =
      static_cast<std::uint16_t>(block.shards.size() - data_count);
  if ((data_count - 1) * (coding_size - 2) + 1 >
      config_.maximum_access_unit_bytes) {
    return video_reassembly_status_e::protocol_failure;
  }
  try {
    // Rebuild canonical rows only on loss. In the no-loss path data shards
    // retain only their meaningful bytes, including the short final shard.
    std::vector<std::uint8_t> systematic(data_count * coding_size);
    std::array<std::uint8_t *, MOONLIGHT_PROTOCOL_V1_FEC_SHARD_MAX> rows{};
    std::array<std::uint8_t, MOONLIGHT_PROTOCOL_V1_FEC_SHARD_MAX> missing{};
    for (std::size_t i = 0; i < block.shards.size(); ++i) {
      auto &shard = block.shards[i];
      missing[i] = shard.present ? 0 : 1;
      if (i >= data_count) {
        rows[i] = shard.bytes.data();
        continue;
      }
      rows[i] = systematic.data() + i * coding_size;
      if (shard.present) {
        rows[i][0] = static_cast<std::uint8_t>(shard.bytes.size() >> 8);
        rows[i][1] = static_cast<std::uint8_t>(shard.bytes.size());
        std::copy(shard.bytes.begin(), shard.bytes.end(), rows[i] + 2);
      }
    }
    std::vector<std::uint8_t> coefficients(data_count * parity_count);
    MoonlightProtocolV1RsContext rs{};
    if (MoonlightProtocolV1RsInitialize(
            &rs, block.data_shard_count, parity_count, coefficients.data(),
            coefficients.size()) != MOONLIGHT_PROTOCOL_RESULT_OK) {
      return video_reassembly_status_e::resource_failure;
    }
    std::size_t scratch_bytes = 0;
    if (MoonlightProtocolV1RsReconstructWorkspaceSize(
            &rs, missing.data(), block.shards.size(), &scratch_bytes) !=
        MOONLIGHT_PROTOCOL_RESULT_OK) {
      return video_reassembly_status_e::resource_failure;
    }
    std::vector<std::uint8_t> scratch(scratch_bytes);
    if (MoonlightProtocolV1RsReconstructData(
            &rs, coding_size, rows.data(), block.shards.size(), missing.data(),
            block.shards.size(), scratch.data(),
            scratch.size()) != MOONLIGHT_PROTOCOL_RESULT_OK) {
      return video_reassembly_status_e::resource_failure;
    }
    for (std::size_t i = 0; i < data_count; ++i) {
      if (!missing[i]) {
        continue;
      }
      const bool final_row =
          &block == &frame.blocks.back() && i + 1 == data_count;
      MoonlightProtocolV1DataShardView decoded{};
      if (MoonlightProtocolV1ParseDataCodingShard(rows[i], coding_size,
                                                  coding_size - 2, &decoded) !=
              MOONLIGHT_PROTOCOL_RESULT_OK ||
          (!final_row && decoded.meaningful_bytes != coding_size - 2) ||
          decoded.meaningful_bytes >
              config_.maximum_access_unit_bytes - frame.retained_bytes) {
        return video_reassembly_status_e::protocol_failure;
      }
      block.shards[i].bytes.assign(decoded.bytes,
                                   decoded.bytes + decoded.meaningful_bytes);
      block.shards[i].present = true;
      ++block.received_data;
      frame.retained_bytes += decoded.meaningful_bytes;
      total_retained_bytes_ += decoded.meaningful_bytes;
    }
    return video_reassembly_status_e::accepted;
  } catch (...) {
    return video_reassembly_status_e::resource_failure;
  }
}

video_reassembly_status_e video_reassembler_t::finish_frame(
    const frame_t &frame,
    reassembled_video_access_unit_t &access_unit) noexcept {
  try {
    access_unit.bytes.resize(frame.retained_bytes);
  } catch (...) {
    return video_reassembly_status_e::resource_failure;
  }

  std::size_t output_offset = 0;
  for (const auto &block : frame.blocks) {
    for (std::size_t i = 0; i < block.data_shard_count; ++i) {
      const auto &shard = block.shards[i];
      if (!shard.present || output_offset > access_unit.bytes.size() ||
          shard.bytes.size() > access_unit.bytes.size() - output_offset) {
        clear_bytes(access_unit.bytes);
        return video_reassembly_status_e::resource_failure;
      }
      std::copy(shard.bytes.begin(), shard.bytes.end(),
                access_unit.bytes.begin() +
                    static_cast<std::ptrdiff_t>(output_offset));
      output_offset += shard.bytes.size();
    }
  }
  if (output_offset != access_unit.bytes.size()) {
    clear_bytes(access_unit.bytes);
    return video_reassembly_status_e::resource_failure;
  }
  if (!has_annex_b_prefix(access_unit.bytes)) {
    clear_bytes(access_unit.bytes);
    return video_reassembly_status_e::dropped;
  }

  access_unit.frame_id = frame.frame_id;
  access_unit.codec_configuration_generation =
      config_.codec_configuration_generation;
  access_unit.key_frame = frame.key_frame;
  return video_reassembly_status_e::access_unit_ready;
}

video_reassembly_result_t
video_reassembler_t::drain_completed_frames() noexcept {
  video_reassembly_result_t result{
      .status = video_reassembly_status_e::accepted,
  };
  while (frame_count_ != 0 &&
         result.access_unit_count < result.access_units.size() &&
         frame_is_complete(frames_[0])) {
    auto &output = result.access_units[result.access_unit_count];
    const auto finish_status = finish_frame(frames_[0], output);
    if (finish_status == video_reassembly_status_e::resource_failure) {
      for (std::size_t index = 0; index < result.access_unit_count; ++index) {
        clear_bytes(result.access_units[index].bytes);
      }
      abandon_window(false);
      return {
          .status = video_reassembly_status_e::resource_failure,
      };
    }
    if (finish_status == video_reassembly_status_e::dropped) {
      for (std::size_t index = 0; index < result.access_unit_count; ++index) {
        clear_bytes(result.access_units[index].bytes);
      }
      return abandon_for_recovery(video_recovery_reason_e::invalid_access_unit,
                                  true);
    }

    const bool completed_key_frame = frames_[0].key_frame;
    ++result.access_unit_count;
    remove_frame(0, true);
    if (completed_key_frame) {
      awaiting_key_frame_ = false;
      recovery_notified_ = false;
    }
  }
  if (result.access_unit_count != 0) {
    result.status = video_reassembly_status_e::access_unit_ready;
  }
  return result;
}

video_reassembly_result_t
video_reassembler_t::consume(std::span<const std::uint8_t> payload) noexcept {
  if (payload.empty()) {
    return {
        .status = video_reassembly_status_e::protocol_failure,
    };
  }
  MoonlightProtocolV1VideoDatagramView view{};
  auto context = config_.context;
  constexpr auto headers = MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
                           MOONLIGHT_PROTOCOL_V1_VIDEO_SHARD_HEADER_SIZE;
  if (config_.frame_scoped_shards &&
      payload.size() >=
          headers + MOONLIGHT_PROTOCOL_V1_VIDEO_CODING_SHARD_MIN &&
      payload.size() <= headers + context.coding_shard_bytes &&
      (payload.size() - headers) % 16 == 0) {
    context.coding_shard_bytes =
        static_cast<std::uint16_t>(payload.size() - headers);
  }
  const MoonlightProtocolResult parse_result =
      MoonlightProtocolV1ParseVideoDatagram(&context, payload.data(),
                                            payload.size(), &view);
  switch (MoonlightProtocolV1ClassifyReceivedDatagramResult(parse_result)) {
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_ACCEPT:
    break;
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_DROP_STALE:
    return {
        .status = video_reassembly_status_e::dropped,
    };
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_PROTOCOL_VIOLATION:
    return {
        .status = video_reassembly_status_e::protocol_failure,
    };
  case MOONLIGHT_PROTOCOL_V1_DATAGRAM_DISPOSITION_LOCAL_ERROR:
  default:
    return {
        .status = video_reassembly_status_e::resource_failure,
    };
  }

  const unsigned max_parity =
      (view.shard.data_shard_count * config_.maximum_fec_percentage + 99U) /
      100U;
  if (view.shard.parity_shard_count > max_parity ||
      view.shard.codec_configuration_generation !=
          config_.codec_configuration_generation) {
    return {
        .status = video_reassembly_status_e::protocol_failure,
    };
  }
  const sequence_admission_e sequence_admission = admit_sequence(view);
  if (sequence_admission == sequence_admission_e::expired) {
    return {
        .status = video_reassembly_status_e::dropped,
    };
  }
  if (sequence_admission == sequence_admission_e::duplicate) {
    const std::size_t duplicate_frame = find_frame(view.shard.frame_id);
    if (duplicate_frame != MAX_IN_FLIGHT_VIDEO_FRAMES &&
        (!duplicate_metadata_matches(view) ||
         !duplicate_payload_matches(view))) {
      return abandon_for_recovery(video_recovery_reason_e::conflicting_shard,
                                  true);
    }
    return {
        .status = video_reassembly_status_e::dropped,
    };
  }

  if (highest_observed_frame_id_ == static_cast<std::uint32_t>(INT32_MAX) &&
      view.shard.frame_id == 1U) {
    return {
        .status = video_reassembly_status_e::protocol_failure,
    };
  }
  highest_observed_frame_id_ =
      std::max(highest_observed_frame_id_, view.shard.frame_id);
  if (view.shard.frame_id <= highest_retired_frame_id_) {
    return {
        .status = video_reassembly_status_e::dropped,
    };
  }

  const bool key_frame =
      (view.datagram.flags & MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME) != 0;
  std::size_t frame_index = find_frame(view.shard.frame_id);
  if (frame_index == MAX_IN_FLIGHT_VIDEO_FRAMES) {
    const bool newer_than_window =
        frame_count_ == 0 ||
        view.shard.frame_id > frames_[frame_count_ - 1U].frame_id;
    if (key_frame && newer_than_window) {
      abandon_window(true);
      if (!begin_frame(view, 0)) {
        return {
            .status = video_reassembly_status_e::resource_failure,
        };
      }
      frame_index = 0;
    } else {
      const bool recovery_frame_active =
          frame_count_ != 0 && frames_[0].key_frame;
      if (awaiting_key_frame_ && (!recovery_frame_active ||
                                  view.shard.frame_id <= frames_[0].frame_id)) {
        return enter_recovery(video_recovery_reason_e::key_frame_missing);
      }

      std::size_t insertion_index = 0;
      while (insertion_index < frame_count_ &&
             frames_[insertion_index].frame_id < view.shard.frame_id) {
        ++insertion_index;
      }
      if (frame_count_ == MAX_IN_FLIGHT_VIDEO_FRAMES) {
        return abandon_for_recovery(video_recovery_reason_e::window_exhausted,
                                    true);
      }
      if (!begin_frame(view, insertion_index)) {
        return {
            .status = video_reassembly_status_e::resource_failure,
        };
      }
      frame_index = insertion_index;
    }
  }

  frame_t &frame = frames_[frame_index];
  if (!matches_frame(frame, view)) {
    return abandon_for_recovery(video_recovery_reason_e::conflicting_shard,
                                true);
  }

  block_t &block = frame.blocks[view.shard.fec_block_index];
  if (!block.initialized) {
    try {
      block.shards.resize(view.shard.data_shard_count +
                          view.shard.parity_shard_count);
    } catch (...) {
      abandon_window(false);
      return {
          .status = video_reassembly_status_e::resource_failure,
      };
    }
    block.data_shard_count = view.shard.data_shard_count;
    block.initialized = true;
    ++frame.initialized_blocks;
  } else if (block.data_shard_count != view.shard.data_shard_count ||
             block.shards.size() !=
                 block.data_shard_count + view.shard.parity_shard_count) {
    return abandon_for_recovery(video_recovery_reason_e::conflicting_shard,
                                true);
  }

  stored_shard_t &stored = block.shards[view.shard.shard_index];
  const auto meaningful = payload_bytes(view);
  if (stored.present) {
    if (stored.bytes.size() != meaningful.size() ||
        !std::equal(stored.bytes.begin(), stored.bytes.end(),
                    meaningful.begin())) {
      return abandon_for_recovery(video_recovery_reason_e::conflicting_shard,
                                  true);
    }
    return {
        .status = video_reassembly_status_e::accepted,
    };
  }

  const std::size_t frame_limit = config_.maximum_access_unit_bytes;
  const std::size_t total_limit = frame_limit * MAX_IN_FLIGHT_VIDEO_FRAMES;
  // Keep parity separately bounded even for out-of-order, heavily padded
  // blocks.
  const auto parity_limit =
      frame_limit + frame.blocks.size() * frame.coding_shard_bytes;
  if (view.is_parity
          ? meaningful.size() > parity_limit - frame.parity_bytes
          : (meaningful.size() > frame_limit - frame.retained_bytes ||
             meaningful.size() > total_limit - total_retained_bytes_)) {
    abandon_window(true);
    return {
        .status = video_reassembly_status_e::protocol_failure,
    };
  }
  try {
    stored.bytes.assign(meaningful.begin(), meaningful.end());
  } catch (...) {
    abandon_window(false);
    return {
        .status = video_reassembly_status_e::resource_failure,
    };
  }
  stored.present = true;
  if (view.is_parity) {
    ++block.received_parity;
    frame.parity_bytes += meaningful.size();
  } else {
    ++block.received_data;
    frame.retained_bytes += meaningful.size();
    total_retained_bytes_ += meaningful.size();
  }
  if (block.received_data < block.data_shard_count &&
      block.received_data + block.received_parity >= block.data_shard_count) {
    const auto status = recover_block(frame, block);
    if (status != video_reassembly_status_e::accepted) {
      abandon_window(true);
      return {.status = status};
    }
  }
  return drain_completed_frames();
}

} // namespace artemis::quic
