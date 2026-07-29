/**
 * @file native_quic_send_budget.h
 * @brief Bounded ownership accounting for Artemis QUIC stream sends.
 */

#pragma once

#include <cstddef>

namespace artemis::quic {

  inline constexpr std::size_t MAX_CONTROL_PAYLOAD_BYTES =
    64 * 1024;  ///< Maximum protocol-v1 Control payload bytes.
  inline constexpr std::size_t CONTROL_MESSAGE_ENVELOPE_BYTES =
    24;  ///< Canonical protocol-v1 reliable-message envelope bytes.
  inline constexpr std::size_t MAX_STREAM_RECEIVE_CALLBACK_BYTES =
    MAX_CONTROL_PAYLOAD_BYTES;  ///< Maximum bytes copied by one receive callback.
  inline constexpr std::size_t MAX_STREAM_SEND_CHUNK_BYTES =
    MAX_CONTROL_PAYLOAD_BYTES +
    CONTROL_MESSAGE_ENVELOPE_BYTES;  ///< Maximum complete Control message bytes.
  inline constexpr std::size_t MAX_OUTSTANDING_STREAM_SENDS =
    64;  ///< Maximum sends concurrently owned by MsQuic.
  inline constexpr std::size_t MAX_OUTSTANDING_STREAM_SEND_BYTES =
    1024 * 1024;  ///< Maximum aggregate bytes concurrently owned by MsQuic.

  /**
   * @brief Test whether one native send can contain a complete Control message.
   *
   * @param bytes Bytes proposed for one stream send.
   * @return Whether the size fits one maximum-payload message and its canonical envelope.
   */
  [[nodiscard]] constexpr bool valid_stream_send_chunk_size(
    std::size_t bytes
  ) noexcept {
    return bytes <= MAX_STREAM_SEND_CHUNK_BYTES;
  }

  /**
   * @brief Non-thread-safe bounded counter for accepted asynchronous sends.
   *
   * Callers must serialize access. A successful reservation must have exactly one matching
   * release, whether submission fails synchronously or MsQuic later returns ownership through
   * `QUIC_STREAM_EVENT_SEND_COMPLETE`.
   */
  class send_budget_t {
  public:
    /**
     * @brief Configure fixed count and aggregate-byte limits.
     *
     * @param max_count Maximum simultaneous reservations.
     * @param max_bytes Maximum aggregate reserved bytes.
     */
    constexpr send_budget_t(
      std::size_t max_count,
      std::size_t max_bytes
    ) noexcept:
        max_count_ {max_count},
        max_bytes_ {max_bytes} {
    }

    /**
     * @brief Attempt to reserve ownership for one asynchronous send.
     *
     * Zero-byte FIN sends still consume one count slot. Addition is performed only after
     * subtraction-based bounds checks, so neither counter can overflow.
     *
     * @param bytes Bytes whose ownership would transfer to MsQuic.
     * @return Whether both limits admitted the reservation.
     */
    constexpr bool reserve(std::size_t bytes) noexcept {
      if (
        count_ >= max_count_ ||
        bytes > max_bytes_ ||
        used_bytes_ > max_bytes_ - bytes
      ) {
        return false;
      }
      ++count_;
      used_bytes_ += bytes;
      return true;
    }

    /**
     * @brief Return one previously reserved send.
     *
     * State remains unchanged when the release would underflow. The final release must return
     * every remaining byte, which detects a mismatched terminal reservation.
     *
     * @param bytes Exact byte count supplied to the matching successful reservation.
     * @return Whether the reservation was returned without underflow or mismatch.
     */
    constexpr bool release(std::size_t bytes) noexcept {
      if (
        count_ == 0 ||
        bytes > used_bytes_ ||
        (count_ == 1 && bytes != used_bytes_)
      ) {
        return false;
      }
      --count_;
      used_bytes_ -= bytes;
      return true;
    }

    /**
     * @brief Return the current number of outstanding sends.
     *
     * @return Reserved send count.
     */
    [[nodiscard]] constexpr std::size_t count() const noexcept {
      return count_;
    }

    /**
     * @brief Return aggregate outstanding payload ownership.
     *
     * @return Reserved byte count.
     */
    [[nodiscard]] constexpr std::size_t used_bytes() const noexcept {
      return used_bytes_;
    }

    /**
     * @brief Determine whether every reservation was returned.
     *
     * @return Whether count and byte ownership are both zero.
     */
    [[nodiscard]] constexpr bool empty() const noexcept {
      return count_ == 0 && used_bytes_ == 0;
    }

  private:
    const std::size_t max_count_ {};  ///< Immutable simultaneous-send limit.
    const std::size_t max_bytes_ {};  ///< Immutable aggregate-byte limit.
    std::size_t count_ {};  ///< Current outstanding send count.
    std::size_t used_bytes_ {};  ///< Current outstanding payload bytes.
  };

}  // namespace artemis::quic
