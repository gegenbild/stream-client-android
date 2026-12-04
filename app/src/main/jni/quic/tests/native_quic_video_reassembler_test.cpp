/**
 * @file native_quic_video_reassembler_test.cpp
 * @brief Host tests for bounded protocol-v1 H.264 DATAGRAM reassembly.
 */

#include "native_quic_video_reassembler.h"

#include "native_quic_security.h"

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <moonlight/protocol/media.h>
#include <span>
#include <type_traits>
#include <vector>

namespace {

constexpr std::uint16_t TEST_SHARD_BYTES =
    512; ///< Smallest Video coding shard.
constexpr std::size_t TEST_MEANINGFUL_BYTES =
    TEST_SHARD_BYTES - 2U; ///< Full nonterminal codec capacity.

const MoonlightProtocolV1VideoContext TEST_CONTEXT{
    .session_wire_id = 0x11223344,
    .media_epoch = 1,
    .complete_datagram_limit = 552,
    .coding_shard_bytes = TEST_SHARD_BYTES,
    .enabled_channels = MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA,
    .reference_recovery_enabled = false,
}; ///< Exact initial-profile test context.

/**
 * @brief Require a condition without depending on assertions being enabled.
 *
 * @param condition Condition to test.
 * @param line Source line returned on failure.
 * @return Zero on success or the failing source line.
 */
int require(bool condition, int line) noexcept { return condition ? 0 : line; }

artemis::quic::video_reassembler_config_t
receiver_config(const MoonlightProtocolV1VideoContext &context) {
  return {
      .session_wire_id = context.session_wire_id,
      .media_epoch = context.media_epoch,
      .complete_datagram_limit = context.complete_datagram_limit,
      .coding_shard_bytes = context.coding_shard_bytes,
      .codec_configuration_generation = 7,
  };
}

/**
 * @brief Allocate one receiver for an exact Video context.
 *
 * @param context Exact negotiated Video context.
 * @param maximum_bytes Exact Client-selected access-unit ceiling.
 * @return Valid receiver.
 */
std::unique_ptr<artemis::quic::video_reassembler_t>
make_receiver(const MoonlightProtocolV1VideoContext &context = TEST_CONTEXT,
              std::size_t maximum_bytes =
                  artemis::quic::DEFAULT_VIDEO_ACCESS_UNIT_BYTES) {
  auto config = receiver_config(context);
  config.maximum_access_unit_bytes = maximum_bytes;
  return artemis::quic::video_reassembler_t::create(config);
}

/**
 * @brief Encode one canonical FEC-zero Video data DATAGRAM.
 *
 * @param frame_id Frame identifier.
 * @param block_index Zero-based block index.
 * @param block_count Total frame blocks.
 * @param shard_index Zero-based systematic row.
 * @param data_shards Systematic rows in this block.
 * @param codec_bytes Nonempty meaningful codec bytes.
 * @param flags Canonical Video flags for this row.
 * @param sequence Video-data channel sequence.
 * @param codec_generation Codec configuration generation.
 * @param parity_shards Declared parity rows, normally zero.
 * @param context Exact encoding context.
 * @return Complete canonical DATAGRAM, or empty after an unexpected codec
 * failure.
 */
std::vector<std::uint8_t>
encode_datagram(std::uint32_t frame_id, std::uint16_t block_index,
                std::uint16_t block_count, std::uint16_t shard_index,
                std::uint16_t data_shards,
                std::span<const std::uint8_t> codec_bytes, std::uint8_t flags,
                std::uint32_t sequence, std::uint32_t codec_generation = 7,
                std::uint16_t parity_shards = 0,
                const MoonlightProtocolV1VideoContext &context = TEST_CONTEXT) {
  std::vector<std::uint8_t> coding_shard(context.coding_shard_bytes);
  if (MoonlightProtocolV1BuildDataCodingShard(
          codec_bytes.data(), codec_bytes.size(), coding_shard.data(),
          coding_shard.size()) != MOONLIGHT_PROTOCOL_RESULT_OK) {
    return {};
  }

  const MoonlightProtocolV1DatagramHeader datagram{
      .channel = MOONLIGHT_PROTOCOL_V1_CHANNEL_VIDEO_DATA,
      .flags = flags,
      .session_wire_id = context.session_wire_id,
      .media_epoch = context.media_epoch,
      .sequence = sequence,
  };
  const MoonlightProtocolV1VideoShardHeader shard{
      .frame_id = frame_id,
      .fec_block_index = block_index,
      .fec_block_count = block_count,
      .shard_index = shard_index,
      .data_shard_count = data_shards,
      .parity_shard_count = parity_shards,
      .coding_shard_bytes = context.coding_shard_bytes,
      .codec_configuration_generation = codec_generation,
  };
  std::vector<std::uint8_t> encoded(
      MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_VIDEO_SHARD_HEADER_SIZE + coding_shard.size());
  std::size_t encoded_size = 0;
  if (MoonlightProtocolV1EncodeVideoDatagram(
          &context, &datagram, &shard, coding_shard.data(), coding_shard.size(),
          encoded.data(), encoded.size(),
          &encoded_size) != MOONLIGHT_PROTOCOL_RESULT_OK ||
      encoded_size != encoded.size()) {
    return {};
  }
  return encoded;
}

/**
 * @brief Build deterministic bytes with an Annex-B prefix when requested.
 *
 * @param size Nonzero output size.
 * @param seed Byte pattern seed.
 * @param annex_b Whether to write a four-byte Annex-B prefix.
 * @return Patterned codec bytes.
 */
std::vector<std::uint8_t> codec_bytes(std::size_t size, std::uint8_t seed,
                                      bool annex_b = false) {
  std::vector<std::uint8_t> bytes(size);
  for (std::size_t index = 0; index < bytes.size(); ++index) {
    bytes[index] = static_cast<std::uint8_t>(seed + index);
  }
  if (annex_b && bytes.size() >= 4U) {
    bytes[0] = 0;
    bytes[1] = 0;
    bytes[2] = 0;
    bytes[3] = 1;
  }
  return bytes;
}

/**
 * @brief Exercise receiver configuration boundaries.
 *
 * @return Zero on success or a failing source line.
 */
int test_configuration() {
  if (const int failure = require(make_receiver() != nullptr, __LINE__)) {
    return failure;
  }
  auto config = receiver_config(TEST_CONTEXT);
  config.session_wire_id = 0;
  if (const int failure =
          require(artemis::quic::video_reassembler_t::create(config) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config = receiver_config(TEST_CONTEXT);
  --config.complete_datagram_limit;
  if (const int failure =
          require(artemis::quic::video_reassembler_t::create(config) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config = receiver_config(TEST_CONTEXT);
  config.codec_configuration_generation = 0;
  if (const int failure =
          require(artemis::quic::video_reassembler_t::create(config) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.codec_configuration_generation = 7;
  config.maximum_access_unit_bytes =
      artemis::quic::MIN_VIDEO_ACCESS_UNIT_BYTES - 1U;
  if (const int failure =
          require(artemis::quic::video_reassembler_t::create(config) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.maximum_access_unit_bytes =
      artemis::quic::MAX_VIDEO_ACCESS_UNIT_BYTES + 1U;
  return require(artemis::quic::video_reassembler_t::create(config) == nullptr,
                 __LINE__);
}

/**
 * @brief Exercise arbitrary in-frame ordering and byte-identical duplicates.
 *
 * @return Zero on success or a failing source line.
 */
int test_reorder_duplicate_and_complete() {
  auto receiver = make_receiver();
  if (const int failure = require(receiver != nullptr, __LINE__)) {
    return failure;
  }
  const auto first = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  const auto middle = codec_bytes(TEST_MEANINGFUL_BYTES, 2);
  const auto last = codec_bytes(5, 3);
  const auto datagram0 =
      encode_datagram(10, 0, 1, 0, 3, first,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      0);
  const auto datagram1 = encode_datagram(
      10, 0, 1, 1, 3, middle, MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME, 2);
  const auto datagram2 =
      encode_datagram(10, 0, 1, 2, 3, last,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      1);
  if (const int failure = require(!datagram0.empty() && !datagram1.empty() &&
                                      !datagram2.empty(),
                                  __LINE__)) {
    return failure;
  }

  using artemis::quic::video_reassembly_status_e;
  if (const int failure = require(receiver->consume(datagram1).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure = require(receiver->consume(datagram1).status ==
                                      video_reassembly_status_e::dropped,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure = require(receiver->consume(datagram0).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  auto result = receiver->consume(datagram2);
  if (const int failure =
          require(result.status == video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  std::vector<std::uint8_t> expected;
  expected.insert(expected.end(), first.begin(), first.end());
  expected.insert(expected.end(), middle.begin(), middle.end());
  expected.insert(expected.end(), last.begin(), last.end());
  if (const int failure = require(result.access_unit_count == 1 &&
                                      result.access_units[0].bytes == expected,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure = require(
          result.access_units[0].frame_id == 10 &&
              result.access_units[0].codec_configuration_generation == 7 &&
              result.access_units[0].key_frame,
          __LINE__)) {
    return failure;
  }
  return require(receiver->consume(datagram2).status ==
                     video_reassembly_status_e::dropped,
                 __LINE__);
}

/**
 * @brief Exercise forward-only supersession and a late older start shard.
 *
 * @return Zero on success or a failing source line.
 */
int test_new_frame_supersedes_partial() {
  auto receiver = make_receiver();
  const auto first = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  const auto last = codec_bytes(4, 2);
  const auto old_start =
      encode_datagram(1, 0, 1, 0, 2, first,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      1);
  const auto new_start =
      encode_datagram(2, 0, 1, 0, 2, first,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      3);
  const auto new_end =
      encode_datagram(2, 0, 1, 1, 2, last,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      2);
  const auto late_old_start = encode_datagram(
      1, 0, 1, 0, 2, first, MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME, 4);
  using artemis::quic::video_reassembly_status_e;
  if (const int failure = require(receiver->consume(old_start).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure = require(receiver->consume(new_end).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure = require(receiver->consume(late_old_start).status ==
                                      video_reassembly_status_e::dropped,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(new_start).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  return 0;
}

/**
 * @brief Exercise ordered reconstruction across independently declared blocks.
 *
 * @return Zero on success or a failing source line.
 */
int test_multi_block_order() {
  auto receiver = make_receiver();
  const auto first = codec_bytes(TEST_MEANINGFUL_BYTES, 9, true);
  const auto last = codec_bytes(7, 33);
  const auto block0 =
      encode_datagram(3, 0, 2, 0, 1, first,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      1);
  const auto block1 =
      encode_datagram(3, 1, 2, 0, 1, last,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      2);
  using artemis::quic::video_reassembly_status_e;
  if (const int failure = require(receiver->consume(block1).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  auto result = receiver->consume(block0);
  if (const int failure =
          require(result.status == video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  return require(result.access_unit_count == 1 &&
                     std::equal(first.begin(), first.end(),
                                result.access_units[0].bytes.begin()) &&
                     std::equal(last.begin(), last.end(),
                                result.access_units[0].bytes.begin() +
                                    static_cast<std::ptrdiff_t>(first.size())),
                 __LINE__);
}

/**
 * @brief Exercise ordered publication when the next frame completes first.
 *
 * @return Zero on success or a failing source line.
 */
int test_cross_frame_reorder() {
  auto receiver = make_receiver();
  const auto key_head = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  const auto key_tail = codec_bytes(7, 2);
  const auto predicted_head = codec_bytes(TEST_MEANINGFUL_BYTES, 3, true);
  const auto predicted_tail = codec_bytes(9, 4);
  const auto frame10_head =
      encode_datagram(10, 0, 1, 0, 2, key_head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      1);
  const auto frame10_tail =
      encode_datagram(10, 0, 1, 1, 2, key_tail,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      4);
  const auto frame11_head =
      encode_datagram(11, 0, 1, 0, 2, predicted_head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME, 2);
  const auto frame11_tail =
      encode_datagram(11, 0, 1, 1, 2, predicted_tail,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME, 3);
  using artemis::quic::video_reassembly_status_e;
  if (const int failure = require(receiver->consume(frame10_head).status ==
                                          video_reassembly_status_e::accepted &&
                                      receiver->consume(frame11_head).status ==
                                          video_reassembly_status_e::accepted &&
                                      receiver->consume(frame11_tail).status ==
                                          video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  auto result = receiver->consume(frame10_tail);
  if (const int failure = require(
          result.status == video_reassembly_status_e::access_unit_ready &&
              result.access_unit_count == 2,
          __LINE__)) {
    return failure;
  }
  if (const int failure = require(result.access_units[0].frame_id == 10 &&
                                      result.access_units[0].key_frame &&
                                      result.access_units[1].frame_id == 11 &&
                                      !result.access_units[1].key_frame,
                                  __LINE__)) {
    return failure;
  }
  return require(result.access_units[0].bytes.size() ==
                         key_head.size() + key_tail.size() &&
                     result.access_units[1].bytes.size() ==
                         predicted_head.size() + predicted_tail.size(),
                 __LINE__);
}

/**
 * @brief Exercise one-shot recovery for every distinct third non-key frame.
 *
 * @return Zero on success or a failing source line.
 */
int test_window_recovery_and_reset() {
  auto receiver = make_receiver();
  const auto head = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  const auto partial = [&head](std::uint32_t frame_id, std::uint32_t sequence,
                               bool key_frame) {
    std::uint8_t flags = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME;
    if (key_frame) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    }
    return encode_datagram(frame_id, 0, 1, 0, 2, head, flags, sequence);
  };
  const auto complete_key = [&head](std::uint32_t frame_id,
                                    std::uint32_t sequence) {
    return encode_datagram(frame_id, 0, 1, 0, 1, head,
                           MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                           sequence);
  };

  using artemis::quic::video_reassembly_status_e;
  using artemis::quic::video_recovery_reason_e;
  if (const int failure =
          require(receiver->consume(partial(1, 1, true)).status ==
                          video_reassembly_status_e::accepted &&
                      receiver->consume(partial(3, 2, false)).status ==
                          video_reassembly_status_e::accepted,
                  __LINE__)) {
    return failure;
  }
  auto recovery = receiver->consume(partial(2, 3, false));
  if (const int failure = require(
          recovery.status == video_reassembly_status_e::recovery_required &&
              recovery.recovery_reason ==
                  video_recovery_reason_e::window_exhausted,
          __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(partial(4, 4, false)).status ==
                          video_reassembly_status_e::dropped &&
                      receiver->consume(complete_key(5, 5)).status ==
                          video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(partial(6, 6, true)).status ==
                          video_reassembly_status_e::accepted &&
                      receiver->consume(partial(8, 7, false)).status ==
                          video_reassembly_status_e::accepted,
                  __LINE__)) {
    return failure;
  }
  recovery = receiver->consume(partial(7, 8, false));
  return require(
      recovery.status == video_reassembly_status_e::recovery_required &&
          recovery.recovery_reason == video_recovery_reason_e::window_exhausted,
      __LINE__);
}

/**
 * @brief Exercise explicit retained-shard reset and noexcept destruction.
 *
 * @return Zero on success or a failing source line.
 */
int test_explicit_reset_and_noexcept_destruction() {
  static_assert(
      std::is_nothrow_destructible_v<artemis::quic::video_reassembler_t>);

  const auto head = codec_bytes(TEST_MEANINGFUL_BYTES, 17, true);
  const auto tail = codec_bytes(5, 33);
  const auto partial_start =
      encode_datagram(10, 0, 1, 0, 2, head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      1);
  const auto orphaned_end =
      encode_datagram(10, 0, 1, 1, 2, tail,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      2);
  const auto replacement =
      encode_datagram(11, 0, 1, 0, 1, head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      3);
  if (const int failure =
          require(!partial_start.empty() && !orphaned_end.empty() &&
                      !replacement.empty(),
                  __LINE__)) {
    return failure;
  }

  using artemis::quic::video_reassembly_status_e;
  auto receiver = make_receiver();
  if (const int failure = require(receiver != nullptr &&
                                      receiver->consume(partial_start).status ==
                                          video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  receiver->reset();
  receiver->reset();
  if (const int failure = require(receiver->consume(orphaned_end).status ==
                                      video_reassembly_status_e::accepted,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(replacement).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }

  {
    auto destruction_receiver = make_receiver();
    if (const int failure =
            require(destruction_receiver != nullptr &&
                        destruction_receiver->consume(partial_start).status ==
                            video_reassembly_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
  }
  return 0;
}

/**
 * @brief Verify the volatile-store erase primitive used by reassembly cleanup.
 *
 * @return Zero on success or a failing source line.
 */
int test_secure_erase() {
  std::array<std::uint8_t, 4> bytes{1, 2, 3, 4};
  artemis::quic::secure_erase(bytes);
  return require(std::all_of(bytes.begin(), bytes.end(),
                             [](std::uint8_t byte) { return byte == 0; }),
                 __LINE__);
}

/**
 * @brief Request recovery when a key frame is abandoned by window exhaustion.
 *
 * @return Zero on success or a failing source line.
 */
int test_key_window_exhaustion_requests_recovery() {
  auto receiver = make_receiver();
  const auto head = codec_bytes(TEST_MEANINGFUL_BYTES, 41, true);
  const auto initial_key =
      encode_datagram(1, 0, 1, 0, 1, head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      1);
  const auto partial = [&head](std::uint32_t frame_id, std::uint32_t sequence,
                               bool key_frame) {
    std::uint8_t flags = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME;
    if (key_frame) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    }
    return encode_datagram(frame_id, 0, 1, 0, 2, head, flags, sequence);
  };

  using artemis::quic::video_reassembly_status_e;
  using artemis::quic::video_recovery_reason_e;
  const auto initial = receiver->consume(initial_key);
  if (const int failure = require(
          initial.status == video_reassembly_status_e::access_unit_ready &&
              receiver->consume(partial(2, 2, true)).status ==
                  video_reassembly_status_e::accepted &&
              receiver->consume(partial(3, 3, false)).status ==
                  video_reassembly_status_e::accepted,
          __LINE__)) {
    return failure;
  }
  const auto recovery = receiver->consume(partial(4, 4, false));
  if (const int failure = require(
          recovery.status == video_reassembly_status_e::recovery_required &&
              recovery.recovery_reason ==
                  video_recovery_reason_e::window_exhausted,
          __LINE__)) {
    return failure;
  }
  return require(receiver->consume(partial(5, 5, false)).status ==
                     video_reassembly_status_e::dropped,
                 __LINE__);
}

/**
 * @brief Request recovery when a key frame contains a conflicting shard.
 *
 * @return Zero on success or a failing source line.
 */
int test_key_conflict_requests_recovery() {
  auto receiver = make_receiver();
  const auto head = codec_bytes(TEST_MEANINGFUL_BYTES, 51, true);
  const auto changed = codec_bytes(TEST_MEANINGFUL_BYTES, 52, true);
  const auto initial_key =
      encode_datagram(1, 0, 1, 0, 1, head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      1);
  const auto repair_start =
      encode_datagram(2, 0, 1, 0, 2, head,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      2);
  const auto conflicting_start =
      encode_datagram(2, 0, 1, 0, 2, changed,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      3);

  using artemis::quic::video_reassembly_status_e;
  using artemis::quic::video_recovery_reason_e;
  if (const int failure =
          require(receiver->consume(initial_key).status ==
                          video_reassembly_status_e::access_unit_ready &&
                      receiver->consume(repair_start).status ==
                          video_reassembly_status_e::accepted,
                  __LINE__)) {
    return failure;
  }
  const auto recovery = receiver->consume(conflicting_start);
  return require(recovery.status ==
                         video_reassembly_status_e::recovery_required &&
                     recovery.recovery_reason ==
                         video_recovery_reason_e::conflicting_shard,
                 __LINE__);
}

/**
 * @brief Request recovery when a complete key frame is not canonical Annex-B.
 *
 * @return Zero on success or a failing source line.
 */
int test_invalid_key_access_unit_requests_recovery() {
  auto receiver = make_receiver();
  const auto valid = codec_bytes(8, 61, true);
  const auto invalid = codec_bytes(8, 62);
  const auto initial_key =
      encode_datagram(1, 0, 1, 0, 1, valid,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      1);
  const auto invalid_repair =
      encode_datagram(2, 0, 1, 0, 1, invalid,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      2);

  using artemis::quic::video_reassembly_status_e;
  using artemis::quic::video_recovery_reason_e;
  if (const int failure =
          require(receiver->consume(initial_key).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  const auto recovery = receiver->consume(invalid_repair);
  return require(recovery.status ==
                         video_reassembly_status_e::recovery_required &&
                     recovery.recovery_reason ==
                         video_recovery_reason_e::invalid_access_unit,
                 __LINE__);
}

/**
 * @brief Request one fresh key frame when the initial key frame was wholly
 * lost.
 *
 * @return Zero on success or a failing source line.
 */
int test_missing_initial_key_frame_recovery() {
  auto receiver = make_receiver();
  const auto bytes = codec_bytes(8, 7, true);
  const auto complete = [&bytes](std::uint32_t frame_id, std::uint32_t sequence,
                                 bool key_frame) {
    std::uint8_t flags = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                         MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME;
    if (key_frame) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    }
    return encode_datagram(frame_id, 0, 1, 0, 1, bytes, flags, sequence);
  };

  using artemis::quic::video_reassembly_status_e;
  using artemis::quic::video_recovery_reason_e;
  const auto recovery = receiver->consume(complete(2, 1, false));
  if (const int failure = require(
          recovery.status == video_reassembly_status_e::recovery_required &&
              recovery.recovery_reason ==
                  video_recovery_reason_e::key_frame_missing,
          __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(3, 2, false)).status ==
                          video_reassembly_status_e::dropped &&
                      receiver->consume(complete(4, 3, true)).status ==
                          video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  return require(receiver->consume(complete(5, 4, false)).status ==
                     video_reassembly_status_e::access_unit_ready,
                 __LINE__);
}

/**
 * @brief Exercise the non-wrapping frame-ID terminal boundary.
 *
 * @return Zero on success or a failing source line.
 */
int test_frame_ids_do_not_wrap() {
  auto receiver = make_receiver();
  const auto bytes = codec_bytes(8, 7, true);
  const auto complete = [&bytes](std::uint32_t frame_id,
                                 std::uint32_t sequence) {
    return encode_datagram(frame_id, 0, 1, 0, 1, bytes,
                           MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                           sequence);
  };
  constexpr std::uint32_t maximum_frame_id =
      static_cast<std::uint32_t>(INT32_MAX);
  using artemis::quic::video_reassembly_status_e;
  if (const int failure = require(
          receiver->consume(complete(maximum_frame_id, 1)).status ==
                  video_reassembly_status_e::access_unit_ready &&
              receiver->consume(complete(maximum_frame_id - 1U, 2)).status ==
                  video_reassembly_status_e::dropped,
          __LINE__)) {
    return failure;
  }
  return require(receiver->consume(complete(1, 3)).status ==
                     video_reassembly_status_e::protocol_failure,
                 __LINE__);
}

/**
 * @brief Exercise unsigned sequence wrap, duplicate suppression, and the
 * 256-entry window.
 *
 * @return Zero on success or a failing source line.
 */
int test_sequence_window() {
  auto receiver = make_receiver();
  const auto bytes = codec_bytes(8, 7, true);
  const auto complete = [&bytes](std::uint32_t frame_id,
                                 std::uint32_t sequence) {
    return encode_datagram(frame_id, 0, 1, 0, 1, bytes,
                           MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                               MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                           sequence);
  };
  constexpr std::uint32_t maximum = std::numeric_limits<std::uint32_t>::max();
  using artemis::quic::video_reassembly_status_e;
  if (const int failure =
          require(receiver->consume(complete(1, maximum - 1U)).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(2, maximum)).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(3, 0)).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(4, maximum)).status ==
                      video_reassembly_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(4, maximum - 300U)).status ==
                      video_reassembly_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(complete(4, 1)).status ==
                      video_reassembly_status_e::access_unit_ready,
                  __LINE__)) {
    return failure;
  }
  return require(receiver->consume(complete(2, 2)).status ==
                     video_reassembly_status_e::dropped,
                 __LINE__);
}

/**
 * @brief Exercise strict generation, parity, duplicate, and Annex-B rejection.
 *
 * @return Zero on success or a failing source line.
 */
int test_protocol_failures() {
  using artemis::quic::video_reassembly_status_e;
  const auto full = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  const auto changed = codec_bytes(TEST_MEANINGFUL_BYTES, 2, true);

  {
    auto receiver = make_receiver();
    const auto wrong_generation =
        encode_datagram(1, 0, 1, 0, 1, full,
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                        1, 8);
    if (const int failure =
            require(receiver->consume(wrong_generation).status ==
                        video_reassembly_status_e::protocol_failure,
                    __LINE__)) {
      return failure;
    }
  }
  {
    auto receiver = make_receiver();
    const auto parity_declared =
        encode_datagram(1, 0, 1, 0, 1, full,
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                        1, 7, 1);
    if (const int failure =
            require(receiver->consume(parity_declared).status ==
                        video_reassembly_status_e::protocol_failure,
                    __LINE__)) {
      return failure;
    }
  }
  {
    auto receiver = make_receiver();
    const auto first =
        encode_datagram(2, 0, 1, 0, 2, full,
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                        1);
    const auto inconsistent_duplicate =
        encode_datagram(2, 0, 1, 0, 2, changed,
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                        1);
    if (const int failure = require(receiver->consume(first).status ==
                                        video_reassembly_status_e::accepted,
                                    __LINE__)) {
      return failure;
    }
    if (const int failure =
            require(receiver->consume(inconsistent_duplicate).status ==
                        video_reassembly_status_e::recovery_required,
                    __LINE__)) {
      return failure;
    }
    const auto later_shard =
        encode_datagram(2, 0, 1, 1, 2, codec_bytes(4, 9),
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME, 2);
    if (const int failure = require(receiver->consume(later_shard).status ==
                                        video_reassembly_status_e::dropped,
                                    __LINE__)) {
      return failure;
    }
  }
  {
    auto receiver = make_receiver();
    const auto not_annex_b = codec_bytes(8, 4);
    const auto complete =
        encode_datagram(3, 0, 1, 0, 1, not_annex_b,
                        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                            MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                        1);
    if (const int failure =
            require(receiver->consume(complete).status ==
                        video_reassembly_status_e::recovery_required,
                    __LINE__)) {
      return failure;
    }
  }
  {
    auto receiver = make_receiver();
    const std::array<std::uint8_t, 3> truncated{1, 2, 3};
    if (const int failure =
            require(receiver->consume(truncated).status ==
                        video_reassembly_status_e::protocol_failure,
                    __LINE__)) {
      return failure;
    }
  }
  return 0;
}

/**
 * @brief Exercise stale-context drops and the aggregate meaningful-byte
 * ceiling.
 *
 * @return Zero on success or a failing source line.
 */
int test_stale_and_resource_limits() {
  using artemis::quic::video_reassembly_status_e;
  auto stale_context = TEST_CONTEXT;
  stale_context.session_wire_id += 1;
  const auto complete = codec_bytes(8, 1, true);
  const auto stale =
      encode_datagram(1, 0, 1, 0, 1, complete,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      1, 7, 0, stale_context);
  auto receiver = make_receiver();
  if (const int failure = require(receiver->consume(stale).status ==
                                      video_reassembly_status_e::dropped,
                                  __LINE__)) {
    return failure;
  }

  receiver =
      make_receiver(TEST_CONTEXT, artemis::quic::MIN_VIDEO_ACCESS_UNIT_BYTES);
  const auto full = codec_bytes(TEST_MEANINGFUL_BYTES, 1, true);
  for (std::uint16_t shard = 0; shard < 129U; ++shard) {
    std::uint8_t flags = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    if (shard == 0) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME;
    }
    if (shard == 128U) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME;
    }
    const auto datagram =
        encode_datagram(2, 0, 1, shard, 129, full, flags,
                        static_cast<std::uint32_t>(shard + 1U));
    const auto result = receiver->consume(datagram);
    const auto expected = shard == 128U
                              ? video_reassembly_status_e::protocol_failure
                              : video_reassembly_status_e::accepted;
    if (const int failure = require(result.status == expected, __LINE__)) {
      return failure;
    }
  }
  return 0;
}

/**
 * @brief Exercise a legal access unit larger than the removed private 4 MiB
 * cap.
 *
 * @return Zero on success or a failing source line.
 */
int test_access_unit_larger_than_four_mib() {
  constexpr std::size_t target_bytes = 4U * 1024U * 1024U + 17U;
  constexpr std::size_t coding_shard_bytes = 1152U;
  constexpr std::size_t meaningful_per_full_shard = coding_shard_bytes - 2U;
  constexpr std::size_t shards_per_block = MOONLIGHT_PROTOCOL_V1_FEC_SHARD_MAX;
  constexpr std::size_t shard_count =
      (target_bytes + meaningful_per_full_shard - 1U) /
      meaningful_per_full_shard;
  constexpr std::size_t block_count =
      (shard_count + shards_per_block - 1U) / shards_per_block;
  static_assert(block_count <= MOONLIGHT_PROTOCOL_V1_VIDEO_FEC_BLOCK_MAX);

  const MoonlightProtocolV1VideoContext context{
      .session_wire_id = TEST_CONTEXT.session_wire_id,
      .media_epoch = TEST_CONTEXT.media_epoch,
      .complete_datagram_limit = 1200,
      .coding_shard_bytes = static_cast<std::uint16_t>(coding_shard_bytes),
      .enabled_channels = MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_DATA,
      .reference_recovery_enabled = false,
  };
  auto receiver =
      make_receiver(context, artemis::quic::DEFAULT_VIDEO_ACCESS_UNIT_BYTES);
  if (const int failure = require(receiver != nullptr, __LINE__)) {
    return failure;
  }

  artemis::quic::video_reassembly_result_t final_result;
  std::size_t emitted_bytes = 0;
  for (std::size_t shard_number = 0; shard_number < shard_count;
       ++shard_number) {
    const std::size_t block_index = shard_number / shards_per_block;
    const std::size_t block_start = block_index * shards_per_block;
    const std::size_t data_shards =
        std::min(shards_per_block, shard_count - block_start);
    const std::size_t meaningful_bytes =
        std::min(meaningful_per_full_shard, target_bytes - emitted_bytes);
    const auto bytes =
        codec_bytes(meaningful_bytes, static_cast<std::uint8_t>(shard_number),
                    shard_number == 0);
    std::uint8_t flags = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    if (shard_number == 0) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME;
    }
    if (shard_number + 1U == shard_count) {
      flags |= MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME;
    }
    const auto datagram = encode_datagram(
        1, static_cast<std::uint16_t>(block_index),
        static_cast<std::uint16_t>(block_count),
        static_cast<std::uint16_t>(shard_number - block_start),
        static_cast<std::uint16_t>(data_shards), bytes, flags,
        static_cast<std::uint32_t>(shard_number + 1U), 7, 0, context);
    if (const int failure = require(!datagram.empty(), __LINE__)) {
      return failure;
    }
    final_result = receiver->consume(datagram);
    const auto expected =
        shard_number + 1U == shard_count
            ? artemis::quic::video_reassembly_status_e::access_unit_ready
            : artemis::quic::video_reassembly_status_e::accepted;
    if (const int failure =
            require(final_result.status == expected, __LINE__)) {
      return failure;
    }
    emitted_bytes += meaningful_bytes;
  }

  return require(
      emitted_bytes == target_bytes && final_result.access_unit_count == 1 &&
          final_result.access_units[0].bytes.size() == target_bytes &&
          final_result.access_units[0].bytes[0] == 0 &&
          final_result.access_units[0].bytes[3] == 1,
      __LINE__);
}

// Five data rows and two parity rows. Drop both ends of the IDR and deliver
// parity first, including a duplicate. Data and parity sequences intentionally
// overlap.
int test_recover_short_final_and_missing_first_row() {
  using artemis::quic::video_reassembly_status_e;
  auto context = TEST_CONTEXT;
  context.enabled_channels |= MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_VIDEO_PARITY;
  auto config = receiver_config(context);
  config.maximum_fec_percentage = 25;
  auto receiver = artemis::quic::video_reassembler_t::create(config);
  if (!receiver)
    return __LINE__;
  constexpr std::size_t k = 5, m = 2;
  std::array<std::vector<std::uint8_t>, k + m> packets;
  std::array<const std::uint8_t *, k> data{};
  std::array<std::uint8_t *, m> parity{};
  std::vector<std::uint8_t> expected;
  for (std::size_t i = 0; i < k; ++i) {
    const auto bytes =
        codec_bytes(i + 1 == k ? 17 : TEST_MEANINGFUL_BYTES, i, i == 0);
    expected.insert(expected.end(), bytes.begin(), bytes.end());
    packets[i] = encode_datagram(
        1, 0, 1, i, k, bytes,
        MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
            (i == 0 ? MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME : 0) |
            (i + 1 == k ? MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME : 0),
        i, 7, m, context);
    if (packets[i].size() != 40 + TEST_SHARD_BYTES)
      return __LINE__;
    data[i] = packets[i].data() + 40;
  }
  for (std::size_t i = 0; i < m; ++i) {
    auto &packet = packets[k + i];
    packet = packets[i];
    packet[0] = MOONLIGHT_PROTOCOL_V1_CHANNEL_VIDEO_PARITY;
    packet[1] = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME;
    packet[25] = static_cast<std::uint8_t>(k + i);
    parity[i] = packet.data() + 40;
  }
  MoonlightProtocolV1RsContext rs{};
  std::array<std::uint8_t, k * m> coefficients{};
  if (MoonlightProtocolV1RsInitialize(&rs, k, m, coefficients.data(),
                                      coefficients.size()) !=
          MOONLIGHT_PROTOCOL_RESULT_OK ||
      MoonlightProtocolV1RsEncode(&rs, TEST_SHARD_BYTES, data.data(), k,
                                  parity.data(),
                                  m) != MOONLIGHT_PROTOCOL_RESULT_OK)
    return __LINE__;
  for (auto i : {6, 5, 2, 3}) {
    if (receiver->consume(packets[i]).status !=
        video_reassembly_status_e::accepted)
      return __LINE__;
  }
  if (receiver->consume(packets[5]).status !=
      video_reassembly_status_e::dropped)
    return __LINE__;
  auto result = receiver->consume(packets[1]);
  if (result.status != video_reassembly_status_e::access_unit_ready ||
      result.access_unit_count != 1 || !result.access_units[0].key_frame ||
      result.access_units[0].bytes != expected)
    return __LINE__;
  // A reordered late original is harmless after recovery.
  return require(receiver->consume(packets[0]).status ==
                     video_reassembly_status_e::dropped,
                 __LINE__);
}

int test_frame_scoped_shard_size() {
  using artemis::quic::video_reassembly_status_e;
  auto wide = TEST_CONTEXT;
  wide.coding_shard_bytes = 640;
  wide.complete_datagram_limit = 680;
  auto dynamic = make_receiver(wide);
  auto narrow = make_receiver();
  if (!dynamic || !narrow)
    return __LINE__;
  const auto bytes = codec_bytes(12, 1, true);
  const auto both = MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                    MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME |
                    MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME;
  const auto first = encode_datagram(1, 0, 1, 0, 1, bytes, both, 1, 7, 0, wide);
  const auto small = encode_datagram(2, 0, 1, 0, 1, bytes, both, 2);
  if (dynamic->consume(first).status !=
          video_reassembly_status_e::access_unit_ready ||
      dynamic->consume(small).status !=
          video_reassembly_status_e::access_unit_ready ||
      narrow->consume(first).status !=
          video_reassembly_status_e::protocol_failure)
    return __LINE__;
  // A second size inside a frame cannot splice bytes into the AU.
  const auto wide_head =
      encode_datagram(3, 0, 1, 0, 2, codec_bytes(638, 1, true),
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_START_OF_FRAME,
                      3, 7, 0, wide);
  const auto small_tail =
      encode_datagram(3, 0, 1, 1, 2, bytes,
                      MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_KEY_FRAME |
                          MOONLIGHT_PROTOCOL_V1_VIDEO_FLAG_END_OF_FRAME,
                      4);
  if (dynamic->consume(wide_head).status != video_reassembly_status_e::accepted)
    return __LINE__;
  return require(dynamic->consume(small_tail).status ==
                     video_reassembly_status_e::recovery_required,
                 __LINE__);
}

} // namespace

/**
 * @brief Run every native Video reassembler test.
 *
 * @return Zero when every test passes or the first failing source line.
 */
int main() {
  if (int n = test_recover_short_final_and_missing_first_row())
    return n;
  if (int n = test_frame_scoped_shard_size())
    return n;
  if (const int failure = test_configuration()) {
    return failure;
  }
  if (const int failure = test_reorder_duplicate_and_complete()) {
    return failure;
  }
  if (const int failure = test_new_frame_supersedes_partial()) {
    return failure;
  }
  if (const int failure = test_multi_block_order()) {
    return failure;
  }
  if (const int failure = test_cross_frame_reorder()) {
    return failure;
  }
  if (const int failure = test_window_recovery_and_reset()) {
    return failure;
  }
  if (const int failure = test_explicit_reset_and_noexcept_destruction()) {
    return failure;
  }
  if (const int failure = test_secure_erase()) {
    return failure;
  }
  if (const int failure = test_key_window_exhaustion_requests_recovery()) {
    return failure;
  }
  if (const int failure = test_key_conflict_requests_recovery()) {
    return failure;
  }
  if (const int failure = test_invalid_key_access_unit_requests_recovery()) {
    return failure;
  }
  if (const int failure = test_missing_initial_key_frame_recovery()) {
    return failure;
  }
  if (const int failure = test_frame_ids_do_not_wrap()) {
    return failure;
  }
  if (const int failure = test_sequence_window()) {
    return failure;
  }
  if (const int failure = test_protocol_failures()) {
    return failure;
  }
  if (const int failure = test_stale_and_resource_limits()) {
    return failure;
  }
  return test_access_unit_larger_than_four_mib();
}
