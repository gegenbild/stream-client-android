# ADR 0004: Bound settings to Direct Display inputs

- Status: Accepted
- Date: 2026-08-02

## Context

Artemis launches one selected Host Display directly. The stream consumes only a requested
resolution, frame rate, bitrate ceiling in kbps, and the Android Audio FX choice. The inherited
Moonlight settings screen exposed unrelated application, gamepad, mouse, virtual-display,
picture-in-picture, overlay, and profile controls that cannot affect this product path.

The old launch path also parsed the complete legacy `PreferenceConfiguration`. Consequently, a
malformed value in an unrelated retired option could reject an otherwise valid Direct Display
launch. Profile overlays could make the values shown by settings differ from the values used by a
stream.

## Decision

1. A Kotlin `DirectDisplayPreferenceStore` is the only reader for Direct Display launch settings.
2. It reads the base default `SharedPreferences`, never the retired profile overlay.
3. Each of the four fields is parsed and validated independently. A malformed field falls back to
   its safe default without invalidating the other fields or the stream launch.
4. Bitrate values remain kbps end to end. Resolution or frame-rate changes reset the bitrate to the
   shared recommendation; a subsequent slider change is an explicit manual override.
5. The Kotlin settings Activity hosts a no-argument, framework-recreatable Fragment. Its XML is an
   exact allowlist of the four consumed settings.
6. Device-specific resolution discovery is deferred until it can query the exact H.264 decoder
   used by the Direct Display pipeline. The legacy combined H.264/HEVC heuristic is not retained.

## Consequences

- Corrupt retired preferences can no longer prevent streaming.
- Every visible setting changes the next Direct Display session.
- Settings survive Activity recreation without custom constructors or delayed fragment commits.
- Existing nonstandard custom resolution and frame-rate values fall back to the bounded product
  catalog; backward compatibility is intentionally not provided.
- A future capability catalog can be added behind the typed store without widening the UI or
  reintroducing profile state.
