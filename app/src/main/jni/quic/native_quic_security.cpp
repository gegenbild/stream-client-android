/**
 * @file native_quic_security.cpp
 * @brief Certificate identity implementation for the Artemis QUIC client.
 */

#include "native_quic_security.h"

#include <climits>
#include <limits>
#include <vector>

#include <openssl/crypto.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

namespace artemis::quic {

  std::optional<spki_sha256_t> certificate_spki_sha256(
    std::span<const std::uint8_t> certificate_der
  ) noexcept {
    if (
      certificate_der.empty() ||
      certificate_der.size() > static_cast<std::size_t>(std::numeric_limits<long>::max())
    ) {
      return std::nullopt;
    }

    const unsigned char *cursor = certificate_der.data();
    const unsigned char *const end = cursor + certificate_der.size();
    X509 *certificate =
      d2i_X509(nullptr, &cursor, static_cast<long>(certificate_der.size()));
    if (!certificate || cursor != end) {
      X509_free(certificate);
      return std::nullopt;
    }

    std::optional<spki_sha256_t> result;
    X509_PUBKEY *const public_key = X509_get_X509_PUBKEY(certificate);
    const int encoded_size = public_key ? i2d_X509_PUBKEY(public_key, nullptr) : -1;
    if (encoded_size > 0) {
      try {
        std::vector<unsigned char> encoded(static_cast<std::size_t>(encoded_size));
        unsigned char *encoded_cursor = encoded.data();
        if (
          i2d_X509_PUBKEY(public_key, &encoded_cursor) == encoded_size &&
          encoded_cursor == encoded.data() + encoded.size()
        ) {
          spki_sha256_t digest {};
          if (SHA256(encoded.data(), encoded.size(), digest.data())) {
            result = digest;
          }
        }
        OPENSSL_cleanse(encoded.data(), encoded.size());
      } catch (...) {
        result.reset();
      }
    }

    X509_free(certificate);
    return result;
  }

  bool constant_time_identity_equal(
    const spki_sha256_t &lhs,
    const spki_sha256_t &rhs
  ) noexcept {
    return CRYPTO_memcmp(lhs.data(), rhs.data(), lhs.size()) == 0;
  }

}  // namespace artemis::quic
