# MsQuic for Artemis Android

This directory defines the auditable Android MsQuic input used by the single
Artemis QUIC screen-streaming product.

## Pinned inputs

- MsQuic source: `0WD0/msquic` branch `sunshine-psk-dhe`, commit
  `5895bf3e1bc35a4f0701b4054b7bc3369ca4dd95`
- CLOG submodule: `6a08c15cccbd9129d64732cd017828c5715825f7`
- OpenSSL submodule: `1d6826bf9fd513d1e277f76633401395a6a1cada`
- Android NDK: `27.3.13750724` (r27d)
- Android ABI and API floor: `arm64-v8a`, API 21
- ELF maximum/common page size: 16 KiB
- TLS provider: bundled OpenSSL

The pinned source commit is the audited `1739655e` upstream snapshot plus the
fork's PSK-DHE hardening commit. It clears and verifies both OpenSSL TLS 1.3
no-DHE options, so every resumed connection combines its PSK with a fresh
(EC)DHE exchange before Artemis promotes the connection for normal 1-RTT use.
TLS 1.3 Early Data itself does not gain forward secrecy from that later
exchange. Artemis therefore limits Streaming 0-RTT to a non-secret,
replay-safe, side-effect-free Early Hello and keeps admission provisional until
the resumed handshake and regular exporter-bound Client Proof both succeed.

The two patches in `patches/` are intentionally kept outside the MsQuic
submodule. The build script applies them to a temporary detached worktree:

1. omit the development-only self-signed certificate helper on Android;
2. pass the configured Android API level to the bundled OpenSSL build.

## Rebuild

Initialize the pinned source and run:

```sh
git submodule update --init third-party/msquic
ANDROID_NDK_HOME=/path/to/android-ndk-r27d \
  third-party/msquic-android/build-arm64-api21.sh
```

The script initializes only the CLOG and OpenSSL MsQuic submodules, checks all
pins, applies both patches without modifying the checked-out submodule, and
writes its default output to
`third-party/msquic-android/cmake-build-arm64-api21/libmsquic.so`.

To replace the reviewed prebuilt, pass its path explicitly, verify it, and
update `SHA256SUMS` plus `PREBUILT-PROVENANCE.md` in the same change:

```sh
ANDROID_NDK_HOME=/path/to/android-ndk-r27d \
  third-party/msquic-android/build-arm64-api21.sh \
  app/src/nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so
third-party/msquic-android/verify-prebuilt.sh
```

## Packaging boundary

The reviewed library lives only in:

```text
app/src/nonRoot_quic/jniLibs/arm64-v8a/libmsquic.so
```

Build it with `assembleDebug` or `assembleRelease`. The application NDK filter
admits only `arm64-v8a`, so no x86, x86_64, or armeabi-v7a APK can be emitted.
The historical `nonRoot_quic` directory name remains only as the reviewed
prebuilt's source location; it is not a product flavor.
