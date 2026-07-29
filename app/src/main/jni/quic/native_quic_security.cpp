/**
 * @file native_quic_security.cpp
 * @brief Fixed-size identity and secure-memory helpers for Artemis QUIC.
 */

#include "native_quic_security.h"

namespace artemis::quic {

  void secure_erase(std::span<std::uint8_t> bytes) noexcept {
    volatile std::uint8_t *cursor = bytes.data();
    for (std::size_t index = 0; index < bytes.size(); ++index) {
      cursor[index] = 0;
    }
  }

  bool constant_time_identity_equal(
    const spki_sha256_t &lhs,
    const spki_sha256_t &rhs
  ) noexcept {
    std::uint8_t difference = 0;
    for (std::size_t index = 0; index < lhs.size(); ++index) {
      difference |= lhs[index] ^ rhs[index];
    }
    return difference == 0;
  }

}  // namespace artemis::quic
