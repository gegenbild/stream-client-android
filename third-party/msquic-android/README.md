# MsQuic for Artemis Android

This directory defines the auditable Android MsQuic input used by the
`nonRoot_quic` Artemis product flavor. It does not change or replace the
legacy `root` and `nonRoot_game` four-ABI variants.

## Pinned inputs

- MsQuic source: `microsoft/msquic` commit
  `1739655ec833da2f338b61b8c904e147699246ab`
- CLOG submodule: `6a08c15cccbd9129d64732cd017828c5715825f7`
- OpenSSL submodule: `1d6826bf9fd513d1e277f76633401395a6a1cada`
- Android NDK: `27.3.13750724` (r27d)
- Android ABI and API floor: `arm64-v8a`, API 21
- ELF maximum/common page size: 16 KiB
- TLS provider: bundled OpenSSL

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

Build it with `assembleNonRoot_quicDebug` or
`assembleNonRoot_quicRelease`. The flavor's `abiFilters` also prevents native
outputs for x86, x86_64, and armeabi-v7a. No MsQuic library is added to
legacy APKs.
