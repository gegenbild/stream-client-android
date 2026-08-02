---
status: accepted
---

# Use one invitation-only QR ingress

Artemis presents QR scanning as the primary way to add a Sunshine Host and keeps a pasted
invitation URI as the explicit fallback. Both sources and the exported Android deep-link
trampoline call the same `PairingInvitationIntake`, which delegates all URI validation to the
canonical protocol-v1 parser in `QuicSecurityRuntime.openInvitation`. Only an opaque,
process-local review session identifier leaves that boundary. No scanner or Activity parses Host
fields, derives a PIN, or starts network pairing directly.

Only canonical `sunshine://pair/v1` invitations are supported. In particular,
`moonlight://pair?...&pin=...`, arbitrary web links, and compatibility fallbacks are rejected. The
complete QR or pasted bearer is never placed into a saved-state Bundle or forwarded to the review
Activity. The paste dialog disables view-state retention, uses a secure window, and clears its
field on dismissal.

QR decoding is local and offline through the latest JourneyApps wrapper,
`zxing-android-embedded` 4.3.0. That wrapper's metadata still requests ZXing Core 3.4.1, so Artemis
pins the independently maintained parser/decoder core to 3.5.4 instead of accepting the stale
transitive version. The scan contract accepts only QR codes, disables beeps and barcode-image
capture, and permits orientation changes. It launches the app-owned, non-exported
`SecurePairingCaptureActivity`, which applies `FLAG_SECURE` before creating any camera UI so the
bearer and surrounding camera frame cannot enter screenshots or ordinary screen recordings.
Its decorated barcode view intercepts decoded text before JourneyApps constructs its generic raw
barcode result. The Activity runs `PairingInvitationIntake` in-process and returns only a sanitized
error or opaque review session ID through the Android Activity-result contract; generic ZXing
result Intents are rejected.

Camera hardware is optional. Artemis requests runtime camera permission only after the scan action
and shows explicit camera-denied, camera-unavailable, scan-cancelled, invalid-invitation, and
runtime-unavailable outcomes with the paste fallback kept visible.
