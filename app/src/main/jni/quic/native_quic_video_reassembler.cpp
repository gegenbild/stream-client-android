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
#include <stream_wire_video.h>
#include <utility>

namespace artemis::quic {

namespace {

struct output_context {
  video_reassembly_result_t result;
  std::uint32_t generation;
};

std::uint8_t *allocate_access_unit(void *user, std::uint32_t id,
                                   std::uint8_t key,
                                   std::size_t size) noexcept {
  auto &ctx = *static_cast<output_context *>(user);
  if (ctx.result.access_unit_count == ctx.result.access_units.size())
    return nullptr;
  auto &unit = ctx.result.access_units[ctx.result.access_unit_count];
  try {
    unit.bytes.resize(size);
  } catch (...) {
    return nullptr;
  }
  unit.frame_id = id;
  unit.key_frame = key != 0;
  unit.codec_configuration_generation = ctx.generation;
  ++ctx.result.access_unit_count;
  return unit.bytes.data();
}

} // namespace

video_reassembler_t::video_reassembler_t(
    video_reassembler_config_t config) noexcept
    : generation_{config.codec_configuration_generation},
      receiver_{stream_wire_video_new(
          config.context.session_wire_id, config.context.media_epoch,
          config.context.complete_datagram_limit,
          config.context.coding_shard_bytes, config.maximum_access_unit_bytes,
          config.codec_configuration_generation,
          config.maximum_fec_percentage)} {}

video_reassembler_t::~video_reassembler_t() noexcept {
  stream_wire_video_free(receiver_);
}

std::unique_ptr<video_reassembler_t>
video_reassembler_t::create(video_reassembler_config_t config) noexcept {
  const unsigned channels =
      MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA |
      (config.maximum_fec_percentage
           ? MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_PARITY
           : 0);
  if (config.context.enabled_channels != channels ||
      config.context.reference_recovery_enabled) {
    return nullptr;
  }
  auto receiver = std::unique_ptr<video_reassembler_t>{
      new (std::nothrow) video_reassembler_t{config}};
  if (!receiver || !receiver->receiver_)
    return nullptr;
  return receiver;
}

void video_reassembler_t::reset() noexcept {
  stream_wire_video_reset(receiver_);
}

video_reassembly_result_t
video_reassembler_t::consume(std::span<const std::uint8_t> payload) noexcept {
  output_context ctx{.result = {},
                     .generation = generation_};
  const auto outcome = stream_wire_video_push(
      receiver_, payload.data(), payload.size(), allocate_access_unit, &ctx);
  ctx.result.status = static_cast<video_reassembly_status_e>(outcome.status);
  ctx.result.recovery_reason =
      static_cast<video_recovery_reason_e>(outcome.recovery_reason);
  if (ctx.result.status != video_reassembly_status_e::access_unit_ready) {
    for (auto &unit : ctx.result.access_units)
      secure_erase(unit.bytes);
    ctx.result.access_unit_count = 0;
  }
  return std::move(ctx.result);
}
} // namespace artemis::quic
