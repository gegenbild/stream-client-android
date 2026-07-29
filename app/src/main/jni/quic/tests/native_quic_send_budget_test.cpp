/**
 * @file native_quic_send_budget_test.cpp
 * @brief Host white-box tests for bounded QUIC send ownership accounting.
 */

#include "native_quic_send_budget.h"

#include <cstddef>
#include <limits>

static_assert(artemis::quic::MAX_CONTROL_PAYLOAD_BYTES == 64 * 1024);
static_assert(artemis::quic::CONTROL_MESSAGE_ENVELOPE_BYTES == 24);
static_assert(artemis::quic::MAX_STREAM_RECEIVE_CALLBACK_BYTES == 65536);
static_assert(artemis::quic::MAX_STREAM_SEND_CHUNK_BYTES == 65560);
static_assert(artemis::quic::MAX_OUTSTANDING_STREAM_SENDS == 64);
static_assert(artemis::quic::MAX_OUTSTANDING_STREAM_SEND_BYTES == 1024 * 1024);

namespace {

  /**
   * @brief Require a condition without depending on assertions being enabled.
   *
   * @param condition Condition that must hold.
   * @param line Source line returned on failure.
   * @return Zero on success or the failing source line.
   */
  int require(bool condition, int line) noexcept {
    return condition ? 0 : line;
  }

  /**
   * @brief Exercise independent count and aggregate-byte ceilings.
   *
   * @return Zero on success or a failing source line.
   */
  int test_limits() noexcept {
    artemis::quic::send_budget_t budget {2, 10};
    if (const int failure = require(budget.reserve(6), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!budget.reserve(5), __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.count() == 1, __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.used_bytes() == 6, __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.reserve(4), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!budget.reserve(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.release(6), __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.release(4), __LINE__)) {
      return failure;
    }
    return require(budget.empty(), __LINE__);
  }

  /**
   * @brief Verify the complete-message send bound.
   *
   * @return Zero on success or a failing source line.
   */
  int test_stream_send_chunk_boundary() noexcept {
    if (
      const int failure =
        require(artemis::quic::valid_stream_send_chunk_size(65560), __LINE__)
    ) {
      return failure;
    }
    return require(
      !artemis::quic::valid_stream_send_chunk_size(65561),
      __LINE__
    );
  }

  /**
   * @brief Verify failed releases cannot underflow or corrupt state.
   *
   * @return Zero on success or a failing source line.
   */
  int test_release_validation() noexcept {
    artemis::quic::send_budget_t budget {3, 10};
    if (const int failure = require(!budget.release(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.reserve(3), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!budget.release(4), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!budget.release(2), __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.count() == 1, __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.used_bytes() == 3, __LINE__)) {
      return failure;
    }
    if (const int failure = require(budget.release(3), __LINE__)) {
      return failure;
    }
    return require(budget.empty(), __LINE__);
  }

  /**
   * @brief Verify zero-byte sends consume count slots and arithmetic cannot wrap.
   *
   * @return Zero on success or a failing source line.
   */
  int test_zero_and_extreme_reservations() noexcept {
    artemis::quic::send_budget_t zero_budget {2, 0};
    if (const int failure = require(zero_budget.reserve(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(zero_budget.reserve(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!zero_budget.reserve(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(zero_budget.release(0), __LINE__)) {
      return failure;
    }
    if (const int failure = require(zero_budget.release(0), __LINE__)) {
      return failure;
    }

    constexpr std::size_t maximum = std::numeric_limits<std::size_t>::max();
    artemis::quic::send_budget_t extreme_budget {maximum, maximum};
    if (const int failure = require(extreme_budget.reserve(maximum), __LINE__)) {
      return failure;
    }
    if (const int failure = require(!extreme_budget.reserve(1), __LINE__)) {
      return failure;
    }
    if (const int failure = require(extreme_budget.release(maximum), __LINE__)) {
      return failure;
    }
    return require(extreme_budget.empty(), __LINE__);
  }

}  // namespace

/**
 * @brief Run the host send-budget white-box tests.
 *
 * @return Zero when every test passes or a failing source line.
 */
int main() {
  if (const int failure = test_stream_send_chunk_boundary()) {
    return failure;
  }
  if (const int failure = test_limits()) {
    return failure;
  }
  if (const int failure = test_release_validation()) {
    return failure;
  }
  return test_zero_and_extreme_reservations();
}
