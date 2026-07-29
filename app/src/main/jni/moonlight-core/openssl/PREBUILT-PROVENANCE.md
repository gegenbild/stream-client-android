# Artemis OpenSSL libcrypto provenance

- Source: `https://github.com/openssl/openssl/releases/download/openssl-3.5.7/openssl-3.5.7.tar.gz`
- Version: OpenSSL 3.5.7 LTS
- Source SHA-256:
  `a8c0d28a529ca480f9f36cf5792e2cd21984552a3c8e4aa11a24aa31aeac98e8`
- License: Apache License 2.0; see `LICENSE.txt`
- Toolchain: Android NDK r27d (`27.3.13750724`)
- Targets: Android API 21 for `armeabi-v7a`, `arm64-v8a`,
  `x86`, and `x86_64`
- Configuration: static libcrypto, OpenSSL API 3.5, shared libraries, modules,
  DSO loading, engines, deprecated APIs, the legacy provider, tests,
  applications, and documentation disabled
- Runtime provider model: the default provider is compiled into libcrypto;
  no provider module or libssl artifact is shipped

Each ABI directory contains the generated public headers from that exact
configuration. `SHA256SUMS` covers every promoted library, header, and
provenance file.
