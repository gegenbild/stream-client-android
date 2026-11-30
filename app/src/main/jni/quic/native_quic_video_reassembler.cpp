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
    : config_{config},
      receiver_{stream_wire_video_new(config.maximum_access_unit_bytes,
                                      config.codec_configuration_generation,
                                      config.maximum_fec_percentage)} {}

video_reassembler_t::~video_reassembler_t() noexcept {
  stream_wire_video_free(receiver_);
}

std::unique_ptr<video_reassembler_t>
video_reassembler_t::create(video_reassembler_config_t config) noexcept {
  if (!config_is_valid(config)) {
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

  StreamWireVideoShard shard{
      .sequence = view.datagram.sequence,
      .frame_id = view.shard.frame_id,
      .generation = view.shard.codec_configuration_generation,
      .block = view.shard.fec_block_index,
      .blocks = view.shard.fec_block_count,
      .row = view.shard.shard_index,
      .data = view.shard.data_shard_count,
      .parity = view.shard.parity_shard_count,
      .size = view.shard.coding_shard_bytes,
      .flags = view.datagram.flags,
  };
  output_context ctx{.result = {},
                     .generation = config_.codec_configuration_generation};
  const auto outcome = stream_wire_video_push(
      receiver_, &shard, view.is_parity ? view.coding_shard : view.data.bytes,
      view.is_parity ? view.coding_shard_size : view.data.meaningful_bytes,
      allocate_access_unit, &ctx);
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
