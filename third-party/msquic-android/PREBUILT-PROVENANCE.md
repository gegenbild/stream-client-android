# MsQuic Android prebuilt provenance

Artifact:
`app/src/nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so`

- SHA-256:
  `26bd13aa2153c563193e54f4223fb2e4248a92edd929e73e996219b263b19705`
- GNU build ID: `32abc826315d579acb73b2ae3f21ac5ce375fa97`
- Source: `https://github.com/0WD0/msquic.git`, branch `sunshine-psk-dhe`
- Source commit: `5895bf3e1bc35a4f0701b4054b7bc3369ca4dd95`
- OpenSSL commit: `1d6826bf9fd513d1e277f76633401395a6a1cada`
- CLOG commit: `6a08c15cccbd9129d64732cd017828c5715825f7`
- Toolchain: Android NDK r27d (`27.3.13750724`)
- Target: Android API 21, `arm64-v8a`
- Configuration: Release, shared MsQuic, bundled OpenSSL, tests/perf/tools
  disabled
- Linker page settings: maximum and common page size both 16 KiB
- Artemis patches: both files under `patches/`
- TLS resumption policy: OpenSSL TLS 1.3 PSK-DHE is required; the source
  commit clears and verifies `SSL_OP_ALLOW_NO_DHE_KEX` and
  `SSL_OP_PREFER_NO_DHE_KEX`. This protects the resumed 1-RTT session and
  connection promotion; 0-RTT Early Data remains PSK-only and has no forward
  secrecy, so Artemis restricts it to a non-secret, replay-safe,
  side-effect-free Early Hello.

The artifact was rebuilt from a fresh temporary detached worktree on
2026-08-01 by `build-arm64-api21.sh` using the exact pins above. It is
unstripped and contains debug information so crash addresses remain
symbolizable. The resulting DSO embeds the exact 40-byte source hash
`5895bf3e1bc35a4f0701b4054b7bc3369ca4dd95` used by Artemis' runtime identity
check.

`verify-prebuilt.sh` independently checks the digest, ELF architecture, API
and NDK notes, all load-segment alignments, dynamic dependencies, and public
MsQuic entry points. The verified runtime dependencies are Android system
libraries only: `libc.so`, `libdl.so`, and `libm.so`.

The verifier confirmed Android API 21, NDK r27d, AArch64, 16 KiB alignment for
all three load segments, system-only dependencies (`libc.so`, `libdl.so`, and
`libm.so`), and both public MsQuic entry points. The unstripped binary embeds
its absolute temporary build path, so rebuilding under another path is not
expected to be byte-for-byte reproducible; all security and packaging
properties remain independently checkable.
