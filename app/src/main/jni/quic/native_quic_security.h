/**
 * @file native_quic_security.h
 * @brief Fixed-size identity and secure-memory helpers for Artemis QUIC.
 */

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace artemis::quic {

  /**
   * @brief Size of a SHA-256 Host SubjectPublicKeyInfo identity.
   */
  inline constexpr std::size_t SPKI_SHA256_SIZE = 32;

  /**
   * @brief SHA-256 digest used as a pinned Host identity.
   */
  using spki_sha256_t = std::array<std::uint8_t, SPKI_SHA256_SIZE>;

  /**
   * @brief Overwrite a mutable byte range through volatile stores.
   *
   * @param bytes Bytes to erase.
   */
  void secure_erase(std::span<std::uint8_t> bytes) noexcept;

  /**
   * @brief Compare two fixed-size identities without a data-dependent early exit.
   *
   * @param lhs First identity.
   * @param rhs Second identity.
   * @return Whether both identities contain exactly the same bytes.
   */
  bool constant_time_identity_equal(
    const spki_sha256_t &lhs,
    const spki_sha256_t &rhs
  ) noexcept;

}  // namespace artemis::quic
