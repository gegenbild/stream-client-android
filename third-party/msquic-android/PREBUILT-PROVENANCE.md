# MsQuic Android prebuilt provenance

Artifact:
`app/src/nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so`

- SHA-256:
  `06618f3d273d2c584c6cc75cd89a61f5e067b85fdf5543a95e44c62c10b66c12`
- GNU build ID: `92084eec21da6f675a60823faf94599cd7eefee8`
- Source: `https://github.com/microsoft/msquic.git`
- Source commit: `1739655ec833da2f338b61b8c904e147699246ab`
- OpenSSL commit: `1d6826bf9fd513d1e277f76633401395a6a1cada`
- CLOG commit: `6a08c15cccbd9129d64732cd017828c5715825f7`
- Toolchain: Android NDK r27d (`27.3.13750724`)
- Target: Android API 21, `arm64-v8a`
- Configuration: Release, shared MsQuic, bundled OpenSSL, tests/perf/tools
  disabled
- Linker page settings: maximum and common page size both 16 KiB
- Artemis patches: both files under `patches/`

The artifact was promoted from the already-validated local Sunshine MsQuic
Android build using the same source pins and recipe. It is unstripped and
contains debug information so crash addresses remain symbolizable.

`verify-prebuilt.sh` independently checks the digest, ELF architecture, API
and NDK notes, all load-segment alignments, dynamic dependencies, and public
MsQuic entry points. The verified runtime dependencies are Android system
libraries only: `libc.so`, `libdl.so`, and `libm.so`.

The checked-in recipe was independently exercised from a fresh temporary
worktree on 2026-07-29. It produced a second valid artifact with SHA-256
`1d42320ec0ffde476edcfe052a8d55a87e6f0414ea5ad1d9588a7b1fdc775230`
and GNU build ID `59c50e08b369f6cad7415e88bfbc1b5bd8847885`. The digest differs from the
promoted artifact because this unstripped build embeds its absolute build
path; the ABI, API floor, NDK revision, load alignment, dependencies, and
exported entry points all passed the same verifier.
