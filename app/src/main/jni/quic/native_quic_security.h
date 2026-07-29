/**
 * @file native_quic_security.h
 * @brief Certificate identity helpers for the Artemis QUIC client.
 */

#pragma once

#include <array>
#include <cstdint>
#include <optional>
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
   * @brief Parse exactly one DER certificate and hash its canonical SubjectPublicKeyInfo.
   *
   * The parser rejects empty, oversized, malformed, truncated, and trailing-byte inputs. The
   * certificate is used only to extract its public-key identity; PKI chain validation is not an
   * authorization input for the pinned Sunshine protocol.
   *
   * @param certificate_der Complete DER encoding of the portable leaf certificate.
   * @return The SHA-256 SPKI identity, or no value when the input is not one complete certificate.
   */
  std::optional<spki_sha256_t> certificate_spki_sha256(
    std::span<const std::uint8_t> certificate_der
  ) noexcept;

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
