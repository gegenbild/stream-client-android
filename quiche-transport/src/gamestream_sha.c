#include "../include/artemis_gamestream_sha.h"
#include <openssl/sha.h>

bool artemis_gamestream_sha256(const uint8_t *input, size_t len,
                               uint8_t output[32]) {
  return SHA256(input, len, output) != NULL;
}
