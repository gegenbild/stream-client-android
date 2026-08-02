# ADR 0008: Prefer real-time hardware video decoders

## Status

Accepted

## Context

Direct-display streaming originally delegated H.264 selection to
`MediaCodecList.findDecoderForFormat()`. That API returns the first matching decoder rather than
the best real-time decoder. On a Kirin 985 device, Android selected `c2.android.avc.decoder` for
2160×3840 at 60 FPS even though `OMX.hisi.video.decoder.avc` exposes a 3840×2160 at 60 FPS
performance point and width/height swapping.

The vendor capability table also contradicts itself: its generic block-rate limit describes only
4K30 while its more specific performance point describes 4K60. Treating the generic limit as the
sole authority silently moved a real-time workload to software. The software decoder saturated a
CPU core, overflowed the intentionally shallow three-frame pipeline, and caused repeated decoder
flush and IDR recovery.

## Decision

Direct-display Video will enumerate H.264 decoders and apply a deterministic, testable policy:

1. Hardware-accelerated decoders are attempted before unknown or software-only implementations.
2. Exact format support is preferred, while a covering API 29+ performance point is accepted when
   it contradicts a generic aggregate limit. Width/height-swapped capability declarations remain
   valid for portrait streams.
3. Candidate creation, configuration, and startup are attempted in rank order. A rejected
   candidate is fully retired before the next candidate is tried.
4. Software fallback is permitted only through the H.264 macroblock rate of 1080p30, which also
   admits common 720p60 streams. Higher-rate streams fail explicitly instead of appearing to work
   with unacceptable and growing latency.
5. Android's standard low-latency feature and the proven HiSilicon vendor low-latency controls are
   applied only to matching decoders.

The product continues to use a shallow, bounded encoded-frame pipeline. Increasing that queue is
not an acceptable workaround for an unsuitable decoder.

## Consequences

- 4K60 uses the SoC decoder on devices whose specific performance points cover the workload,
  including portrait streams with asymmetric vendor metadata.
- Devices without a viable real-time hardware decoder receive an explicit decoder failure at high
  sample rates instead of a misleading high-latency stream.
- Low-resolution emulator and compatibility environments retain a bounded software fallback.
- Codec choice is logged so field latency reports can distinguish selection, transport pressure,
  and decoder recovery without exposing pairing or host identity material.
