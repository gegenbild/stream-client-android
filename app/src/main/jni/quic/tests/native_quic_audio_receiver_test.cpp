/**
 * @file native_quic_audio_receiver_test.cpp
 * @brief Host tests for bounded protocol-v1 Opus Audio DATAGRAM reception.
 */

#include "native_quic_audio_receiver.h"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <moonlight/protocol/media.h>
#include <opus_multistream.h>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

/** @brief Fixed full-profile test Audio context. */
constexpr MoonlightProtocolV1AudioContext TEST_CONTEXT{
    .session_wire_id = 0x11223344,
    .complete_datagram_limit = 1200,
    .maximum_packet_bytes = MOONLIGHT_PROTOCOL_V1_AUDIO_PACKET_MAX,
    .enabled_channels = MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_DATA |
                        MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_PARITY,
};

/** @brief Total fixed Audio FEC rows. */
constexpr std::size_t TEST_TOTAL_SHARDS =
    MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS +
    MOONLIGHT_PROTOCOL_V1_AUDIO_PARITY_SHARDS;

/**
 * @brief One captured synchronous PCM callback.
 */
struct captured_audio_block_t {
  std::vector<std::int16_t> samples;      ///< Independently copied PCM values.
  std::uint64_t first_pcm_sample_index{}; ///< Exact callback timeline position.
  std::uint8_t recovered_packet_count{};  ///< Callback FEC recovery count.
  std::uint8_t concealed_packet_count{};  ///< Callback PLC interval count.
};

/**
 * @brief Complete encoded fixture for one fixed 4+2 Audio block.
 */
struct encoded_audio_block_t {
  std::array<std::vector<std::uint8_t>, TEST_TOTAL_SHARDS>
      coding_shards; ///< Six canonical wire-row coding shards.
  std::array<std::vector<std::uint8_t>, TEST_TOTAL_SHARDS>
      datagrams; ///< Six canonical complete Audio DATAGRAMs.
  std::array<std::vector<std::uint8_t>,
             MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS>
      opus_packets; ///< Four chronological complete Opus packets.
  std::uint64_t first_pcm_sample_index{}; ///< Exact block timeline position.
  std::uint16_t coding_shard_bytes{};     ///< Exact aligned per-block size.
};

/**
 * @brief Require a condition without depending on disabled assertions.
 *
 * @param condition Condition to test.
 * @param line Source line returned on failure.
 * @return Zero on success or the failing source line.
 */
int require(bool condition, int line) noexcept {
  if (!condition) {
    std::fprintf(stderr, "native audio test failed at line %d\n", line);
  }
  return condition ? 0 : line;
}

/**
 * @brief Encode four deterministic stereo Opus packets.
 *
 * @param frame_samples Per-channel samples represented by every packet.
 * @param seed Deterministic PCM pattern seed.
 * @return Four nonempty packets, or four empty packets after codec failure.
 */
std::array<std::vector<std::uint8_t>, MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS>
encode_opus_packets(std::size_t frame_samples, std::int16_t seed) {
  std::array<std::vector<std::uint8_t>, MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS>
      packets;
  constexpr std::array<unsigned char, artemis::quic::AUDIO_CHANNEL_COUNT>
      mapping{0, 1};
  int error = OPUS_OK;
  OpusMSEncoder *const encoder = opus_multistream_encoder_create(
      artemis::quic::AUDIO_SAMPLE_RATE,
      static_cast<int>(artemis::quic::AUDIO_CHANNEL_COUNT), 1, 1,
      mapping.data(), OPUS_APPLICATION_RESTRICTED_LOWDELAY, &error);
  if (encoder == nullptr || error != OPUS_OK) {
    if (encoder != nullptr) {
      opus_multistream_encoder_destroy(encoder);
    }
    return packets;
  }

  std::vector<opus_int16> pcm(frame_samples *
                              artemis::quic::AUDIO_CHANNEL_COUNT);
  for (std::size_t packet_index = 0; packet_index < packets.size();
       ++packet_index) {
    for (std::size_t index = 0; index < pcm.size(); ++index) {
      const int patterned = static_cast<int>(seed) +
                            static_cast<int>(packet_index * 71U) +
                            static_cast<int>((index * 29U) % 997U) - 498;
      pcm[index] = static_cast<opus_int16>(patterned * 8);
    }
    packets[packet_index].resize(TEST_CONTEXT.maximum_packet_bytes);
    const int encoded = opus_multistream_encode(
        encoder, pcm.data(), static_cast<int>(frame_samples),
        packets[packet_index].data(),
        static_cast<opus_int32>(packets[packet_index].size()));
    if (encoded <= 0) {
      for (auto &packet : packets) {
        packet.clear();
      }
      break;
    }
    packets[packet_index].resize(static_cast<std::size_t>(encoded));
  }
  opus_multistream_encoder_destroy(encoder);
  return packets;
}

/**
 * @brief Encode one complete canonical Audio DATAGRAM from a coding row.
 *
 * @param context Exact encoding context.
 * @param first_pcm_sample_index Aligned block start.
 * @param shard_index Fixed 4+2 wire row.
 * @param coding_shard Complete canonical data or parity row.
 * @param sequence Exact per-channel outer serial.
 * @return Complete DATAGRAM, or empty after an unexpected codec failure.
 */
std::vector<std::uint8_t>
encode_datagram(const MoonlightProtocolV1AudioContext &context,
                std::uint64_t first_pcm_sample_index, std::size_t shard_index,
                std::span<const std::uint8_t> coding_shard,
                std::uint32_t sequence) {
  const bool parity = shard_index >= MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS;
  const MoonlightProtocolV1DatagramHeader datagram{
      .channel = parity ? MOONLIGHT_PROTOCOL_V1_CHANNEL_AUDIO_PARITY
                        : MOONLIGHT_PROTOCOL_V1_CHANNEL_AUDIO_DATA,
      .flags = 0,
      .session_wire_id = context.session_wire_id,
      .media_epoch = 0,
      .sequence = sequence,
  };
  const MoonlightProtocolV1AudioShardHeader shard{
      .fec_block_id = static_cast<std::uint32_t>(
          first_pcm_sample_index / MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES),
      .shard_index = static_cast<std::uint16_t>(shard_index),
      .coding_shard_bytes = static_cast<std::uint16_t>(coding_shard.size()),
      .first_pcm_sample_index = first_pcm_sample_index,
  };
  std::vector<std::uint8_t> encoded(
      MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_AUDIO_SHARD_HEADER_SIZE + coding_shard.size());
  std::size_t encoded_size = 0;
  if (MoonlightProtocolV1EncodeAudioDatagram(
          &context, &datagram, &shard, coding_shard.data(), coding_shard.size(),
          encoded.data(), encoded.size(),
          &encoded_size) != MOONLIGHT_PROTOCOL_RESULT_OK ||
      encoded_size != encoded.size()) {
    return {};
  }
  return encoded;
}

/**
 * @brief Build one deterministic fixed 4+2 Audio block fixture.
 *
 * @param first_pcm_sample_index Aligned chronological block start.
 * @param data_sequence First Audio-data channel serial.
 * @param parity_sequence First Audio-parity channel serial.
 * @param seed Deterministic encoder input seed.
 * @param frame_samples Per-packet Opus duration, normally 240.
 * @param context Exact encoding context.
 * @return Complete fixture, or one with empty DATAGRAMs on codec failure.
 */
encoded_audio_block_t
build_block(std::uint64_t first_pcm_sample_index, std::uint32_t data_sequence,
            std::uint32_t parity_sequence, std::int16_t seed,
            std::size_t frame_samples = artemis::quic::AUDIO_PACKET_SAMPLES,
            const MoonlightProtocolV1AudioContext &context = TEST_CONTEXT) {
  encoded_audio_block_t block{
      .coding_shards = {},
      .datagrams = {},
      .opus_packets = encode_opus_packets(frame_samples, seed),
      .first_pcm_sample_index = first_pcm_sample_index,
      .coding_shard_bytes = 0,
  };
  std::size_t maximum_packet_bytes = 0;
  for (const auto &packet : block.opus_packets) {
    maximum_packet_bytes = std::max(maximum_packet_bytes, packet.size());
  }
  const std::size_t coding_shard_bytes =
      (maximum_packet_bytes + 2U + 15U) / 16U * 16U;
  block.coding_shard_bytes = static_cast<std::uint16_t>(coding_shard_bytes);
  for (std::size_t index = 0; index < block.opus_packets.size(); ++index) {
    block.coding_shards[index].resize(coding_shard_bytes);
    if (block.opus_packets[index].empty() ||
        MoonlightProtocolV1BuildDataCodingShard(
            block.opus_packets[index].data(), block.opus_packets[index].size(),
            block.coding_shards[index].data(),
            coding_shard_bytes) != MOONLIGHT_PROTOCOL_RESULT_OK) {
      return block;
    }
  }

  std::array<std::uint8_t, 8> coefficients{};
  MoonlightProtocolV1RsContext rs_context{};
  if (MoonlightProtocolV1RsInitialize(
          &rs_context, MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS,
          MOONLIGHT_PROTOCOL_V1_AUDIO_PARITY_SHARDS, coefficients.data(),
          coefficients.size()) != MOONLIGHT_PROTOCOL_RESULT_OK) {
    return block;
  }
  std::array<const std::uint8_t *, MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS>
      data_shards{};
  for (std::size_t index = 0; index < data_shards.size(); ++index) {
    data_shards[index] = block.coding_shards[index].data();
  }
  std::array<std::uint8_t *, MOONLIGHT_PROTOCOL_V1_AUDIO_PARITY_SHARDS>
      parity_shards{};
  for (std::size_t index = 0; index < parity_shards.size(); ++index) {
    auto &coding_shard =
        block.coding_shards[MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS + index];
    coding_shard.resize(coding_shard_bytes);
    parity_shards[index] = coding_shard.data();
  }
  if (MoonlightProtocolV1RsEncode(&rs_context, coding_shard_bytes,
                                  data_shards.data(), data_shards.size(),
                                  parity_shards.data(), parity_shards.size()) !=
      MOONLIGHT_PROTOCOL_RESULT_OK) {
    return block;
  }

  for (std::size_t index = 0; index < block.datagrams.size(); ++index) {
    const std::uint32_t sequence =
        index < MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS
            ? data_sequence + static_cast<std::uint32_t>(index)
            : parity_sequence +
                  static_cast<std::uint32_t>(
                      index - MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS);
    block.datagrams[index] =
        encode_datagram(context, first_pcm_sample_index, index,
                        block.coding_shards[index], sequence);
  }
  return block;
}

/**
 * @brief Test whether every fixture DATAGRAM is nonempty.
 *
 * @param block Candidate complete fixture.
 * @return Whether all six DATAGRAMs were encoded.
 */
bool block_is_valid(const encoded_audio_block_t &block) noexcept {
  return std::all_of(block.datagrams.begin(), block.datagrams.end(),
                     [](const auto &datagram) { return !datagram.empty(); });
}

/**
 * @brief Allocate one receiver that independently captures every callback.
 *
 * @param outputs Destination callback records.
 * @param callback_result Whether the callback accepts each block.
 * @param context Exact receiver context.
 * @return Receiver, or null after unexpected setup failure.
 */
std::unique_ptr<artemis::quic::audio_receiver_t>
make_receiver(std::vector<captured_audio_block_t> &outputs,
              bool callback_result = true,
              const MoonlightProtocolV1AudioContext &context = TEST_CONTEXT) {
  return artemis::quic::audio_receiver_t::create(
      {.context = context},
      [&outputs, callback_result](
          const artemis::quic::decoded_audio_block_view_t &block) {
        outputs.push_back({
            .samples =
                std::vector<std::int16_t>(block.interleaved_samples.begin(),
                                          block.interleaved_samples.end()),
            .first_pcm_sample_index = block.first_pcm_sample_index,
            .recovered_packet_count = block.recovered_packet_count,
            .concealed_packet_count = block.concealed_packet_count,
        });
        return callback_result;
      });
}

/**
 * @brief Exercise fixed-profile configuration validation.
 *
 * @return Zero on success or a failing source line.
 */
int test_configuration() {
  std::vector<captured_audio_block_t> outputs;
  if (const int failure =
          require(make_receiver(outputs) != nullptr, __LINE__)) {
    return failure;
  }

  auto config = artemis::quic::audio_receiver_config_t{.context = TEST_CONTEXT};
  config.context.session_wire_id = 0;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  config.context.complete_datagram_limit =
      MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_AUDIO_SHARD_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_CODING_SHARD_MIN - 1U;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  config.context.maximum_packet_bytes = 0;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  config.context.maximum_packet_bytes =
      MOONLIGHT_PROTOCOL_V1_AUDIO_PACKET_MAX + 1U;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  config.context.enabled_channels =
      MOONLIGHT_PROTOCOL_V1_MEDIA_CHANNEL_AUDIO_DATA;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  config.context.complete_datagram_limit =
      MOONLIGHT_PROTOCOL_V1_DATAGRAM_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_AUDIO_SHARD_HEADER_SIZE +
      MOONLIGHT_PROTOCOL_V1_CODING_SHARD_MIN;
  if (const int failure =
          require(artemis::quic::audio_receiver_t::create(
                      config, [](const auto &) { return true; }) == nullptr,
                  __LINE__)) {
    return failure;
  }
  config.context = TEST_CONTEXT;
  return require(artemis::quic::audio_receiver_t::create(config, {}) == nullptr,
                 __LINE__);
}

/**
 * @brief Exercise every four-survivor subset of the canonical 4+2 block.
 *
 * @return Zero on success or a failing source line.
 */
int test_all_four_shard_recovery_sets() {
  const auto block = build_block(0, 100, 200, 9);
  if (const int failure = require(block_is_valid(block), __LINE__)) {
    return failure;
  }
  constexpr std::array<std::size_t, TEST_TOTAL_SHARDS> arrival_order{5, 1, 4,
                                                                     0, 3, 2};
  std::vector<std::int16_t> reference_pcm;
  std::size_t tested_sets = 0;
  for (unsigned int mask = 0; mask < (1U << TEST_TOTAL_SHARDS); ++mask) {
    if (std::popcount(mask) != MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS) {
      continue;
    }
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure = require(receiver != nullptr, __LINE__)) {
      return failure;
    }
    artemis::quic::audio_receive_result_t result;
    for (const std::size_t index : arrival_order) {
      if ((mask & (1U << index)) != 0) {
        result = receiver->consume(block.datagrams[index]);
      }
    }
    const std::size_t present_data = std::popcount(
        mask & ((1U << MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS) - 1U));
    if (const int failure = require(
            result.status ==
                    artemis::quic::audio_receive_status_e::pcm_emitted &&
                result.emitted_block_count == 1 &&
                result.recovered_packet_count ==
                    MOONLIGHT_PROTOCOL_V1_AUDIO_DATA_SHARDS - present_data &&
                result.concealed_packet_count == 0 && outputs.size() == 1 &&
                outputs[0].samples.size() ==
                    artemis::quic::AUDIO_PCM_VALUES_PER_BLOCK &&
                outputs[0].first_pcm_sample_index == 0,
            __LINE__)) {
      return failure;
    }
    if (reference_pcm.empty()) {
      reference_pcm = outputs[0].samples;
    } else if (const int failure =
                   require(outputs[0].samples == reference_pcm, __LINE__)) {
      return failure;
    }
    ++tested_sets;
  }
  return require(tested_sets == 15, __LINE__);
}

/**
 * @brief Exercise reconstructed-coding validation before Opus sees a packet.
 *
 * @return Zero on success or a failing source line.
 */
int test_invalid_reconstructed_shard_conceals_block() {
  const auto block = build_block(0, 10, 20, 11);
  if (const int failure = require(
          block_is_valid(block) &&
              block.opus_packets[2].size() < block.coding_shard_bytes - 2U &&
              block.opus_packets[3].size() < block.coding_shard_bytes - 2U,
          __LINE__)) {
    return failure;
  }
  auto corrupt_parity = block.coding_shards[4];
  corrupt_parity.back() ^= 1U;
  const auto corrupt_datagram =
      encode_datagram(TEST_CONTEXT, 0, 4, corrupt_parity, 20);

  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  static_cast<void>(receiver->consume(block.datagrams[0]));
  static_cast<void>(receiver->consume(block.datagrams[1]));
  static_cast<void>(receiver->consume(corrupt_datagram));
  const auto result = receiver->consume(block.datagrams[5]);
  return require(result.status ==
                         artemis::quic::audio_receive_status_e::pcm_emitted &&
                     result.emitted_block_count == 1 &&
                     result.recovered_packet_count == 0 &&
                     result.concealed_packet_count == 4 && outputs.size() == 1,
                 __LINE__);
}

/**
 * @brief Exercise cross-block ordering and exact duplicate suppression.
 *
 * @return Zero on success or a failing source line.
 */
int test_ordering_and_duplicates() {
  const auto first = build_block(0, 10, 30, 1);
  const auto second =
      build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 14, 32, 2);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure =
          require(receiver != nullptr && block_is_valid(first) &&
                      block_is_valid(second),
                  __LINE__)) {
    return failure;
  }
  using artemis::quic::audio_receive_status_e;
  for (std::size_t index = 0; index < 3; ++index) {
    if (const int failure =
            require(receiver->consume(first.datagrams[index]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
  }
  if (const int failure =
          require(receiver->consume(first.datagrams[1]).status ==
                      audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  for (std::size_t index = 0; index < 4; ++index) {
    const auto status = receiver->consume(second.datagrams[index]).status;
    if (const int failure =
            require(status == audio_receive_status_e::accepted, __LINE__)) {
      return failure;
    }
  }
  if (const int failure = require(outputs.empty(), __LINE__)) {
    return failure;
  }
  const auto result = receiver->consume(first.datagrams[3]);
  if (const int failure =
          require(result.status == audio_receive_status_e::pcm_emitted &&
                      result.emitted_block_count == 2 && outputs.size() == 2 &&
                      outputs[0].first_pcm_sample_index == 0 &&
                      outputs[1].first_pcm_sample_index ==
                          MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(first.datagrams[3]).status ==
                      audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  const auto late_fresh = build_block(0, 100, 100, 13);
  if (const int failure =
          require(receiver->consume(late_fresh.datagrams[0]).status ==
                      audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  std::vector<std::uint8_t> retired_shape(first.coding_shard_bytes + 16U);
  if (const int failure =
          require(MoonlightProtocolV1BuildDataCodingShard(
                      first.opus_packets[0].data(),
                      first.opus_packets[0].size(), retired_shape.data(),
                      retired_shape.size()) == MOONLIGHT_PROTOCOL_RESULT_OK,
                  __LINE__)) {
    return failure;
  }
  const auto retired_metadata_conflict =
      encode_datagram(TEST_CONTEXT, 0, 0, retired_shape, 10);
  if (const int failure =
          require(receiver->consume(retired_metadata_conflict).status ==
                      audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }

  outputs.clear();
  receiver = make_receiver(outputs);
  for (std::size_t index = 0; index < 4; ++index) {
    static_cast<void>(receiver->consume(second.datagrams[index]));
  }
  if (const int failure = require(outputs.empty(), __LINE__)) {
    return failure;
  }
  artemis::quic::audio_receive_result_t reordered_result;
  for (std::size_t index = 0; index < 4; ++index) {
    reordered_result = receiver->consume(first.datagrams[index]);
  }
  return require(
      reordered_result.status == audio_receive_status_e::pcm_emitted &&
          reordered_result.emitted_block_count == 2 && outputs.size() == 2 &&
          outputs[0].first_pcm_sample_index == 0 &&
          outputs[1].first_pcm_sample_index ==
              MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES,
      __LINE__);
}

/**
 * @brief Exercise payload, logical-row, and sequence metadata conflicts.
 *
 * @return Zero on success or a failing source line.
 */
int test_conflicts() {
  const auto block = build_block(0, 10, 20, 4);
  if (const int failure = require(block_is_valid(block), __LINE__)) {
    return failure;
  }
  using artemis::quic::audio_receive_status_e;

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure =
            require(receiver->consume(block.datagrams[0]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
    auto conflicting_coding = block.coding_shards[0];
    conflicting_coding[2] ^= 0x5aU;
    const auto conflicting =
        encode_datagram(TEST_CONTEXT, 0, 0, conflicting_coding, 10);
    const auto result = receiver->consume(conflicting);
    if (const int failure = require(
            result.status == audio_receive_status_e::pcm_emitted &&
                result.concealed_packet_count == 4 && outputs.size() == 1 &&
                outputs[0].concealed_packet_count == 4,
            __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure =
            require(receiver->consume(block.datagrams[0]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
    std::vector<std::uint8_t> differently_shaped(block.coding_shard_bytes +
                                                 16U);
    if (const int failure = require(
            MoonlightProtocolV1BuildDataCodingShard(
                block.opus_packets[1].data(), block.opus_packets[1].size(),
                differently_shaped.data(),
                differently_shaped.size()) == MOONLIGHT_PROTOCOL_RESULT_OK,
            __LINE__)) {
      return failure;
    }
    const auto metadata_conflict =
        encode_datagram(TEST_CONTEXT, 0, 1, differently_shaped, 50);
    const auto result = receiver->consume(metadata_conflict);
    if (const int failure =
            require(result.status == audio_receive_status_e::pcm_emitted &&
                        result.concealed_packet_count == 4,
                    __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    const auto later =
        build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 100, 200, 8);
    static_cast<void>(receiver->consume(block.datagrams[0]));
    static_cast<void>(receiver->consume(later.datagrams[0]));
    const auto repeated_row =
        encode_datagram(TEST_CONTEXT, MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES,
                        0, later.coding_shards[0], 150);
    if (const int failure = require(receiver->consume(repeated_row).status ==
                                        audio_receive_status_e::accepted,
                                    __LINE__)) {
      return failure;
    }
    if (const int failure =
            require(receiver->consume(later.datagrams[1]).status ==
                            audio_receive_status_e::accepted &&
                        outputs.empty(),
                    __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure =
            require(receiver->consume(block.datagrams[0]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
    std::vector<std::uint8_t> differently_shaped(block.coding_shard_bytes +
                                                 16U);
    if (const int failure = require(
            MoonlightProtocolV1BuildDataCodingShard(
                block.opus_packets[0].data(), block.opus_packets[0].size(),
                differently_shaped.data(),
                differently_shaped.size()) == MOONLIGHT_PROTOCOL_RESULT_OK,
            __LINE__)) {
      return failure;
    }
    const auto metadata_conflict =
        encode_datagram(TEST_CONTEXT, 0, 0, differently_shaped, 10);
    const auto result = receiver->consume(metadata_conflict);
    if (const int failure =
            require(result.status == audio_receive_status_e::pcm_emitted &&
                        result.concealed_packet_count == 4,
                    __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure =
            require(receiver->consume(block.datagrams[0]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
    const auto repeated_row =
        encode_datagram(TEST_CONTEXT, 0, 0, block.coding_shards[0], 11);
    const auto result = receiver->consume(repeated_row);
    if (const int failure =
            require(result.status == audio_receive_status_e::pcm_emitted &&
                        result.concealed_packet_count == 4,
                    __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure =
            require(receiver->consume(block.datagrams[0]).status ==
                        audio_receive_status_e::accepted,
                    __LINE__)) {
      return failure;
    }
    const auto later =
        build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 10, 30, 8);
    return require(receiver->consume(later.datagrams[0]).status ==
                       audio_receive_status_e::protocol_failure,
                   __LINE__);
  }
}

/**
 * @brief Exercise two-block pressure, partial PLC, and a fresh late shard.
 *
 * @return Zero on success or a failing source line.
 */
int test_window_pressure() {
  const auto first = build_block(0, 1, 1, 1);
  const auto second =
      build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 10, 10, 2);
  const auto third =
      build_block(2U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 20, 20, 3);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  static_cast<void>(receiver->consume(first.datagrams[0]));
  static_cast<void>(receiver->consume(second.datagrams[0]));
  const auto pressure_result = receiver->consume(third.datagrams[0]);
  if (const int failure = require(
          pressure_result.status ==
                  artemis::quic::audio_receive_status_e::pcm_emitted &&
              pressure_result.emitted_block_count == 1 &&
              pressure_result.concealed_packet_count == 3 &&
              outputs.size() == 1 && outputs[0].first_pcm_sample_index == 0,
          __LINE__)) {
    return failure;
  }
  return require(receiver->consume(first.datagrams[1]).status ==
                     artemis::quic::audio_receive_status_e::dropped,
                 __LINE__);
}

/**
 * @brief Exercise partial and wholly absent packet-loss concealment deadlines.
 *
 * @return Zero on success or a failing source line.
 */
int test_playout_expiry_and_bounded_gap() {
  const auto block = build_block(0, 1, 1, 3);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure = require(
          receiver != nullptr && block_is_valid(block) &&
              receiver->expire_through(1).status ==
                  artemis::quic::audio_receive_status_e::invalid_argument &&
              receiver->consume(block.datagrams[0]).status ==
                  artemis::quic::audio_receive_status_e::accepted,
          __LINE__)) {
    return failure;
  }

  auto result = receiver->expire_through(0);
  if (const int failure = require(
          result.status == artemis::quic::audio_receive_status_e::pcm_emitted &&
              result.emitted_block_count == 1 &&
              result.concealed_packet_count == 3 && outputs.size() == 1,
          __LINE__)) {
    return failure;
  }
  result = receiver->expire_through(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES);
  if (const int failure =
          require(result.emitted_block_count == 1 &&
                      result.concealed_packet_count == 4 && outputs.size() == 2,
                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->expire_through(0).status ==
                      artemis::quic::audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  result =
      receiver->expire_through(10U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES);
  return require(result.status ==
                         artemis::quic::audio_receive_status_e::pcm_emitted &&
                     result.emitted_block_count ==
                         artemis::quic::MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS &&
                     result.concealed_packet_count ==
                         4U * artemis::quic::MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS &&
                     result.decoder_reset && outputs.size() == 4,
                 __LINE__);
}

/**
 * @brief Exercise consume-driven large-gap bounding and decoder re-anchoring.
 *
 * @return Zero on success or a failing source line.
 */
int test_consume_driven_large_gap() {
  const auto first = build_block(0, 1, 1, 6);
  const std::uint64_t newer_index =
      100U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES;
  const auto newer = build_block(newer_index, 5, 3, 7);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure = require(
          receiver != nullptr && block_is_valid(first) && block_is_valid(newer),
          __LINE__)) {
    return failure;
  }
  for (std::size_t index = 0; index < 4; ++index) {
    static_cast<void>(receiver->consume(first.datagrams[index]));
  }
  const auto gap_result = receiver->consume(newer.datagrams[0]);
  if (const int failure =
          require(gap_result.status ==
                          artemis::quic::audio_receive_status_e::pcm_emitted &&
                      gap_result.emitted_block_count ==
                          artemis::quic::MAX_SYNTHESIZED_AUDIO_GAP_BLOCKS &&
                      gap_result.decoder_reset && outputs.size() == 3,
                  __LINE__)) {
    return failure;
  }
  artemis::quic::audio_receive_result_t final_result;
  for (std::size_t index = 1; index < 4; ++index) {
    final_result = receiver->consume(newer.datagrams[index]);
  }
  return require(final_result.status ==
                         artemis::quic::audio_receive_status_e::pcm_emitted &&
                     outputs.size() == 4 &&
                     outputs[0].first_pcm_sample_index == 0 &&
                     outputs[1].first_pcm_sample_index ==
                         MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES &&
                     outputs[2].first_pcm_sample_index ==
                         2U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES &&
                     outputs[3].first_pcm_sample_index == newer_index,
                 __LINE__);
}

/**
 * @brief Exercise independent per-channel sequence wrap and expiry.
 *
 * @return Zero on success or a failing source line.
 */
int test_sequence_wrap_and_expiry() {
  constexpr std::uint32_t near_wrap =
      std::numeric_limits<std::uint32_t>::max() - 1U;
  const auto block = build_block(0, near_wrap, near_wrap, 2);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure =
          require(receiver != nullptr && block_is_valid(block), __LINE__)) {
    return failure;
  }
  for (std::size_t index = 0; index < 4; ++index) {
    const auto result = receiver->consume(block.datagrams[index]);
    if (index + 1U == 4U) {
      if (const int failure =
              require(result.status ==
                          artemis::quic::audio_receive_status_e::pcm_emitted,
                      __LINE__)) {
        return failure;
      }
    }
  }

  const auto parity_block =
      build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 10, near_wrap, 5);
  constexpr std::array<std::size_t, 4> survivor_rows{0, 1, 4, 5};
  for (const std::size_t index : survivor_rows) {
    static_cast<void>(receiver->consume(parity_block.datagrams[index]));
  }
  if (const int failure = require(outputs.size() == 2, __LINE__)) {
    return failure;
  }

  const auto expired_block =
      build_block(2U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES,
                  static_cast<std::uint32_t>(1U - 256U), 20, 8);
  return require(receiver->consume(expired_block.datagrams[0]).status ==
                     artemis::quic::audio_receive_status_e::dropped,
                 __LINE__);
}

/**
 * @brief Prove stale timeline data cannot poison the sequence replay window.
 *
 * @return Zero on success or a failing source line.
 */
int test_stale_timeline_precedes_sequence_admission() {
  const auto first = build_block(0, 1, 1, 2);
  const auto stale = build_block(0, 1'000, 1'000, 2);
  const auto next =
      build_block(MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 5, 5, 3);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure =
          require(receiver != nullptr && block_is_valid(first) &&
                      block_is_valid(stale) && block_is_valid(next),
                  __LINE__)) {
    return failure;
  }
  for (std::size_t index = 0; index < 4; ++index) {
    static_cast<void>(receiver->consume(first.datagrams[index]));
  }
  if (const int failure =
          require(outputs.size() == 1 &&
                      receiver->consume(stale.datagrams[0]).status ==
                          artemis::quic::audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }

  artemis::quic::audio_receive_result_t result;
  for (std::size_t index = 0; index < 4; ++index) {
    result = receiver->consume(next.datagrams[index]);
  }
  return require(result.status ==
                         artemis::quic::audio_receive_status_e::pcm_emitted &&
                     outputs.size() == 2 &&
                     outputs[1].first_pcm_sample_index ==
                         MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES,
                 __LINE__);
}

/**
 * @brief Exercise session, epoch, channel, length, and timeline validation.
 *
 * @return Zero on success or a failing source line.
 */
int test_protocol_validation() {
  const auto valid = build_block(0, 1, 1, 1);
  auto other_context = TEST_CONTEXT;
  ++other_context.session_wire_id;
  const auto stale = build_block(
      0, 1, 1, 1, artemis::quic::AUDIO_PACKET_SAMPLES, other_context);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure = require(
          receiver != nullptr && block_is_valid(valid) && block_is_valid(stale),
          __LINE__)) {
    return failure;
  }
  using artemis::quic::audio_receive_status_e;
  if (const int failure = require(receiver->consume({}).status ==
                                      audio_receive_status_e::protocol_failure,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(stale.datagrams[0]).status ==
                      audio_receive_status_e::dropped,
                  __LINE__)) {
    return failure;
  }
  auto invalid_epoch = valid.datagrams[0];
  invalid_epoch[11] = 1;
  if (const int failure = require(receiver->consume(invalid_epoch).status ==
                                      audio_receive_status_e::protocol_failure,
                                  __LINE__)) {
    return failure;
  }
  auto invalid_channel = valid.datagrams[0];
  invalid_channel[0] = MOONLIGHT_PROTOCOL_V1_CHANNEL_VIDEO_DATA;
  if (const int failure = require(receiver->consume(invalid_channel).status ==
                                      audio_receive_status_e::protocol_failure,
                                  __LINE__)) {
    return failure;
  }
  if (const int failure =
          require(receiver->consume(std::span<const std::uint8_t>{
                                        valid.datagrams[0].data(),
                                        valid.datagrams[0].size() - 1U})
                          .status == audio_receive_status_e::protocol_failure,
                  __LINE__)) {
    return failure;
  }

  const std::uint64_t final_aligned =
      std::numeric_limits<std::uint64_t>::max() -
      std::numeric_limits<std::uint64_t>::max() %
          MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES;
  const auto overflowing = build_block(final_aligned, 100, 100, 9);
  return require(block_is_valid(overflowing) &&
                     receiver->consume(overflowing.datagrams[0]).status ==
                         audio_receive_status_e::protocol_failure,
                 __LINE__);
}

/**
 * @brief Exercise wrong-duration Opus rejection and callback failure reset.
 *
 * @return Zero on success or a failing source line.
 */
int test_codec_and_output_failures() {
  using artemis::quic::audio_receive_status_e;
  const auto wrong_duration =
      build_block(0, 1, 1, 3, MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES);
  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs);
    if (const int failure = require(
            receiver != nullptr && block_is_valid(wrong_duration), __LINE__)) {
      return failure;
    }
    artemis::quic::audio_receive_result_t result;
    for (std::size_t index = 0; index < 4; ++index) {
      result = receiver->consume(wrong_duration.datagrams[index]);
    }
    if (const int failure =
            require(result.status == audio_receive_status_e::codec_failure &&
                        outputs.empty(),
                    __LINE__)) {
      return failure;
    }
  }

  const auto valid = build_block(0, 1, 1, 2);
  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs, false);
    artemis::quic::audio_receive_result_t result;
    for (std::size_t index = 0; index < 4; ++index) {
      result = receiver->consume(valid.datagrams[index]);
    }
    if (const int failure =
            require(result.status == audio_receive_status_e::output_rejected &&
                        result.emitted_block_count == 0 && outputs.size() == 1,
                    __LINE__)) {
      return failure;
    }
  }

  {
    const auto future =
        build_block(2U * MOONLIGHT_PROTOCOL_V1_AUDIO_BLOCK_SAMPLES, 20, 20, 4);
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs, false);
    const auto result = receiver->consume(future.datagrams[0]);
    if (const int failure =
            require(result.status == audio_receive_status_e::output_rejected &&
                        outputs.size() == 1,
                    __LINE__)) {
      return failure;
    }
  }

  {
    std::vector<captured_audio_block_t> outputs;
    auto receiver = make_receiver(outputs, false);
    const auto result = receiver->expire_through(0);
    if (const int failure =
            require(result.status == audio_receive_status_e::output_rejected &&
                        outputs.size() == 1,
                    __LINE__)) {
      return failure;
    }
  }

  {
    auto receiver = artemis::quic::audio_receiver_t::create(
        {.context = TEST_CONTEXT}, [](const auto &) -> bool {
          throw std::runtime_error{"test callback failure"};
        });
    artemis::quic::audio_receive_result_t result;
    for (std::size_t index = 0; index < 4; ++index) {
      result = receiver->consume(valid.datagrams[index]);
    }
    return require(result.status == audio_receive_status_e::resource_failure,
                   __LINE__);
  }
}

/**
 * @brief Exercise explicit receiver reset of blocks, sequences, and decoder.
 *
 * @return Zero on success or a failing source line.
 */
int test_explicit_reset() {
  const auto block = build_block(0, 1, 1, 4);
  std::vector<captured_audio_block_t> outputs;
  auto receiver = make_receiver(outputs);
  if (const int failure =
          require(receiver->consume(block.datagrams[0]).status ==
                      artemis::quic::audio_receive_status_e::accepted,
                  __LINE__)) {
    return failure;
  }
  receiver->reset();
  for (std::size_t index = 1; index < 4; ++index) {
    static_cast<void>(receiver->consume(block.datagrams[index]));
  }
  const auto result = receiver->expire_through(0);
  return require(result.status ==
                         artemis::quic::audio_receive_status_e::pcm_emitted &&
                     result.concealed_packet_count == 1 && outputs.size() == 1,
                 __LINE__);
}

} // namespace

/**
 * @brief Run every native Audio receiver test.
 *
 * @return Zero when every test passes or the first failing source line.
 */
int main() {
  if (const int failure = test_configuration()) {
    return failure;
  }
  if (const int failure = test_all_four_shard_recovery_sets()) {
    return failure;
  }
  if (const int failure = test_invalid_reconstructed_shard_conceals_block()) {
    return failure;
  }
  if (const int failure = test_ordering_and_duplicates()) {
    return failure;
  }
  if (const int failure = test_conflicts()) {
    return failure;
  }
  if (const int failure = test_window_pressure()) {
    return failure;
  }
  if (const int failure = test_playout_expiry_and_bounded_gap()) {
    return failure;
  }
  if (const int failure = test_consume_driven_large_gap()) {
    return failure;
  }
  if (const int failure = test_sequence_wrap_and_expiry()) {
    return failure;
  }
  if (const int failure = test_stale_timeline_precedes_sequence_admission()) {
    return failure;
  }
  if (const int failure = test_protocol_validation()) {
    return failure;
  }
  if (const int failure = test_codec_and_output_failures()) {
    return failure;
  }
  return test_explicit_reset();
}
