# ADR 0010: Race authenticated Streaming Routes behind one Host session

## Status

Accepted

## Context

A Paired Host may be reachable through several Routes whose latency and availability change with
the Client's current network. Trying only the first Route makes every stale LAN address or failed
tunnel a full connection timeout. Starting every Route simultaneously would waste network and
cryptographic resources, could consume a one-use TLS Early Admission ticket on the wrong path, and
would expose several independently active transports to one logical Stream Session.

A successful socket or TLS connection is not sufficient to select a Route. The Route Attempt must
authenticate the durable Host Identity pin, complete the exporter-bound Client Proof, validate the
admission response, and publish READY before application control or media may use it.

## Decision

Artemis races enabled Routes inside the existing single Host-ID reservation and exposes one
`StreamingSessionHandle`. Disabled Routes are never attempted. Candidate order is deterministic:
the Route with the greatest positive Host-local `ReadySequence`, when present, is preferred; every
remaining Route retains its durable priority and stable Route-ID order. The READY wall-clock epoch
is presentation metadata only and never controls preference because device time can move backward.

The preferred Route Attempt starts immediately. A second slot opens after a fixed 150 ms monotonic
stagger. No more than two Route Attempts may be active concurrently. Once a slot is open, a
terminal failure fills it immediately from the remaining ordered Routes.

The first Route Attempt to finish Host Identity pinning, regular Client Proof, admission validation,
and transport promotion and then publish READY becomes the sole winner. Winner selection is atomic.
All losers are closed outside the selection lock, and late loser READY, failure, control, and media
callbacks are discarded. Every later control, media, and input operation is pinned to the winner
for the lifetime of the Stream Session.

Only the initially preferred Route Attempt may consume the Host's current single-use Early
Admission ticket. Every fallback is forced through one-RTT TLS and regular Client Proof. Any
candidate that independently completes lower-level authenticated READY may write a valid
Host-tuple-bound replacement ticket before the race callback selects its winner; the replacement
does not grant session authority and is not Route identity. Only the outer race winner receives
application control, media, and input authority.

After publishing the winner's READY event in strict event order, Artemis best-effort records that
Route's READY time. Failures and unauthenticated results never update durable preference, and a
history-write failure cannot invalidate an already authenticated live session. History writes use
a bounded, independent serial worker so slow durable storage cannot delay another Host's 150 ms
Route stagger. Runtime shutdown gracefully drains accepted history writes before closing the Host
store. If a writer ignores bounded interruption, Artemis discards and clears queued Host IDs and
leaves the Host store open until process death instead of closing it beneath an active writer.

Every history write carries the stable Route ID, positive coordinate generation, exact canonical
locator, and UDP port captured by its authenticated Route Attempt. The Host store compares all four
in the same synchronized transaction as the READY write. Every actual locator or port change
increments the coordinate generation, including an A-to-B-to-A edit, atomically clears its previous
READY epoch and sequence, and marks the replacement coordinates as manual provenance. A late
observation is therefore ignored and cannot attach old-coordinate success to the replacement Route.

Every actual address, port, label, or enabled-state edit increments a separate positive
`EditRevision`. Full edits and deletes use compare-and-set against the revision displayed to the
caller. Status toggles use a column-level compare-and-set that can update only `Enabled` and
`EditRevision`; a stale UI snapshot cannot overwrite newer coordinates, labels, provenance, or
READY history. A stale mutation reloads the authoritative Route snapshot for the user. Label-only
and enabled-only changes preserve READY history, source, and coordinate generation.

Schema version four imports version-three READY rows by assigning each Host an independent sequence
ordered by `(LastReadyAtEpochMillis ASC, RouteId ASC)`. Rows without READY history remain unsequenced,
and version-two Routes start with both revisions at one and no READY history.

## Consequences

- A stale preferred Route adds at most 150 ms before a second path begins, while fan-out remains
  bounded to two transports and one public Host session.
- Route history improves future path choice without turning an address or connection outcome into
  Host identity, and clock rollback cannot invert authenticated Route preference.
- In-flight success from an edited locator cannot bias the replacement coordinates, and a Route
  edit cannot visually inherit authentication or provenance that belongs to its old address.
- Concurrent Route editors fail with an explicit stale result instead of silently overwriting one
  another.
- 0-RTT remains single-consumer and deterministic even when several Routes are available.
- Connection orchestration, winner pinning, and loser cleanup live below UI and controller code.
- A Route that becomes preferable only after network changes may wait for the current preferred
  attempt's 150 ms stagger or failure before it starts.
