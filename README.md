# Artemis for Android

Artemis streams a Wayland display from the monorepo's [stream-host](../../desktop/stream-host/README.org) over QUIC. Pair by scanning or pasting a host invitation, pick a display, and start streaming. The paired host list also lets you manage routes and select another display.

The Android application owns pairing credentials, MediaCodec presentation, audio playback, and input. The native library links the Rust [quiche transport](quiche-transport) and the shared [stream wire format](../../network/stream-wire).
