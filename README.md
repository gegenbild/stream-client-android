# Artemis for Android

Artemis streams a Wayland display from the monorepo's [stream-host](../../desktop/stream-host/README.org) over QUIC. Pair by scanning or pasting a host invitation, pick a display, and start streaming. The paired host list also lets you manage routes and select another display.

The Android application owns pairing credentials, MediaCodec presentation, audio playback, and input. The native library links the Rust [quiche transport](quiche-transport) and the shared [stream wire format](../../network/stream-wire).

Build the arm64 JNI library from the repository root with `bazel build --config=artemis-android -c opt //android/artemis:libartemis-quic.so`. Set `ANDROID_NDK_HOME` to the r27d NDK for a standalone Bazel build. To package the Android application, run `./gradlew :app:assembleDebug` from this directory. Gradle supplies its configured NDK and packages the same Bazel target.
