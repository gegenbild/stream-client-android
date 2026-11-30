#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif
bool artemis_gamestream_sha256(const uint8_t *input, size_t len,
                               uint8_t output[32]);
#ifdef __cplusplus
}
#endif
