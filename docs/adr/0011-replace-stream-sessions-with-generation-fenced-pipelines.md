---
status: proposed
---

# Replace Stream Sessions with generation-fenced media pipelines

In-stream display changes keep one authenticated Client Connection and Android Activity alive, but they do not mutate
the current Stream Session or reuse its media/input state. Artemis prepares a Successor Session and independent Media
Pipeline Generation while the Predecessor Session continues, commits the Host's Stream Session Replacement only after
bounded Client preparation succeeds, and promotes the successor generation on the correlated success.

## Consequences

The connection actor outlives sequential Stream Sessions. Video reassembly, deferred access units, decoder recovery,
Audio FEC/Opus state, input sequence numbers, and native Reliable Input senders become session-generation-owned rather
than connection singletons. Delayed predecessor packets and callbacks are dropped against a bounded retirement fence
and cannot reach the successor.

The required handoff uses at most one hardware decoder and AudioTrack at a time: the Surface retains its last frame
while the old media generation retires and the successor is configured. A second 4K decoder may reduce the visible
freeze on capable devices, but it is only an optional warm-path optimization. Failure to allocate it must fall back to
the bounded cold handoff rather than fail the replacement.

Screen selection remains explicit behind the in-stream controls opened with System Back. Artemis never consumes normal
video taps or swipes for local screen switching, and every prepare/cancel failure before the Host's Replacement Commit
Point leaves the current stream usable.
