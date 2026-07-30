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
  return context.session_wire_id != 0 && context.media_epoch != 0 &&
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
         context.enabled_channels ==
             MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA &&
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
  if (!sequence_initialized_) {
    sequence_initialized_ = true;
    highest_sequence_ = sequence;
  } else {
    const std::uint32_t forward = sequence - highest_sequence_;
    if (forward != 0 && forward < (std::uint32_t{1} << 31U)) {
      highest_sequence_ = sequence;
    } else {
      const std::uint32_t age = highest_sequence_ - sequence;
      if (age >= sequence_records_.size()) {
        return sequence_admission_e::expired;
      }
    }
  }

  sequence_record_t &record =
      sequence_records_[sequence % sequence_records_.size()];
  if (record.present && record.sequence == sequence) {
    return sequence_admission_e::duplicate;
  }
  record = {
      .sequence = sequence,
      .frame_id = view.shard.frame_id,
      .codec_generation = view.shard.codec_configuration_generation,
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
  const sequence_record_t &record =
      sequence_records_[view.datagram.sequence % sequence_records_.size()];
  return record.present && record.sequence == view.datagram.sequence &&
         record.frame_id == view.shard.frame_id &&
         record.codec_generation == view.shard.codec_configuration_generation &&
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
  return stored.present && stored.bytes.size() == view.data.meaningful_bytes &&
         std::equal(stored.bytes.begin(), stored.bytes.end(), view.data.bytes);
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
         view.shard.parity_shard_count == 0 && !view.is_parity &&
         key_frame == frame.key_frame;
}

bool video_reassembler_t::frame_is_complete(
    const frame_t &frame) const noexcept {
  if (frame.frame_id == 0 || !frame.saw_start || !frame.saw_end ||
      frame.initialized_blocks != frame.blocks.size()) {
    return false;
  }
  return std::all_of(frame.blocks.begin(), frame.blocks.end(),
                     [](const block_t &block) {
                       return block.initialized &&
                              block.received_shards == block.data_shard_count;
                     });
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
    for (const auto &shard : block.shards) {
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
  const MoonlightProtocolResult parse_result =
      MoonlightProtocolV1ParseVideoDatagram(&config_.context, payload.data(),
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

  if (view.is_parity || view.shard.parity_shard_count != 0 ||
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
      block.shards.resize(view.shard.data_shard_count);
    } catch (...) {
      abandon_window(false);
      return {
          .status = video_reassembly_status_e::resource_failure,
      };
    }
    block.data_shard_count = view.shard.data_shard_count;
    block.initialized = true;
    ++frame.initialized_blocks;
  } else if (block.data_shard_count != view.shard.data_shard_count) {
    return abandon_for_recovery(video_recovery_reason_e::conflicting_shard,
                                true);
  }

  stored_shard_t &stored = block.shards[view.shard.shard_index];
  const std::span<const std::uint8_t> meaningful{
      view.data.bytes,
      view.data.meaningful_bytes,
  };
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
  if (meaningful.size() > frame_limit - frame.retained_bytes ||
      meaningful.size() > total_limit - total_retained_bytes_) {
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
  ++block.received_shards;
  frame.retained_bytes += stored.bytes.size();
  total_retained_bytes_ += stored.bytes.size();
  frame.saw_start =
      frame.saw_start || (view.datagram.flags &
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME) != 0;
  frame.saw_end =
      frame.saw_end || (view.datagram.flags &
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME) != 0;

  return drain_completed_frames();
}

} // namespace artemis::quic
