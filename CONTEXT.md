# Artemis Screen Streaming

Artemis lets a person select and stream one current screen from a paired Sunshine Host.

## Language

**Paired Host**:
A Sunshine Host with a durable cryptographic trust binding. A Paired Host may have multiple Routes, but none of those Routes identifies it.
_Avoid_: PC, computer, server

**Host Identity**:
The stable cryptographic identity that a Paired Host's trust binding authenticates. A DNS name, IP address, port, or connection outcome is never a Host Identity.
_Avoid_: Host address, endpoint identity

**Route**:
One mutable way to reach a Paired Host, consisting of a canonical DNS name or numeric IP address and that Route's UDP port.
_Avoid_: Host identity, IP binding, endpoint

**Route Set**:
The bounded collection of at most eight Routes associated with one Paired Host.
_Avoid_: Host list, endpoint identity

**Route Attempt**:
One ephemeral attempt to reach a Paired Host through one Route. Its success or failure does not create, replace, or remove the Host Identity.
_Avoid_: Pairing attempt, Host

**Selected Route**:
The Route chosen for one current Picker Connection or Stream Session. Selection is a connection outcome, not a change to the Paired Host's identity.
_Avoid_: Active Host, paired endpoint

**Screen Picker**:
The user-facing flow that connects to a Paired Host, loads its current Display Catalog, and produces one Screen Selection.
_Avoid_: Connection test, app browser, desktop launcher

**Picker Connection**:
The authenticated connection temporarily owned by the Screen Picker while it loads and validates current screens.
_Avoid_: Test connection, probe session

**Display Catalog**:
An authenticated, revisioned snapshot of the screens currently offered by a Paired Host.
_Avoid_: Desktop list, monitor names

**Screen Selection**:
The exact Paired Host, opaque Display ID, and Display Catalog revision chosen by the person. A display label is never its identity.
_Avoid_: Desktop, primary monitor, app selection

**Direct Display Stream**:
A Stream Session that carries the video, audio, and input for one Screen Selection.
_Avoid_: Game stream, application stream, Desktop stream

**Stream Session**:
A connection-scoped Host resource that owns one selected screen and its media and input lanes.
_Avoid_: Application session, game session

**Stream Session Replacement**:
A connection-scoped transaction that prepares one Successor Session while its Predecessor Session continues streaming,
then commits exactly one as the connection's active Stream Session. Cancellation, expiry, or any failure before the
Replacement Commit Point leaves the predecessor unchanged.
_Avoid_: Retarget session, switch a session's screen, reconnect

**Predecessor Session**:
The active Stream Session and Direct Display Stream retained while another explicitly selected screen is prepared.
_Avoid_: Old screen, fallback stream

**Successor Session**:
The dormant Stream Session and independent media/input generation prepared for a new Screen Selection. It becomes
active only at the Replacement Commit Point and never changes its selected screen.
_Avoid_: New screen, pending retarget

**Replacement Commit Point**:
The serialized, irreversible promotion of a prepared Successor Session that retires the Predecessor Session. Failures
before this point preserve the predecessor; failures after it recover or end the successor without reviving the old
session.
_Avoid_: Screen tap, request submission, first decoded frame

**Media Pipeline Generation**:
The session-bound video receiver, decoder, Audio receiver, renderer, recovery, and bounded-buffer ownership used by one
Stream Session. Generations never combine packets, frames, PCM, or callbacks from different session wire IDs.
_Avoid_: Connection decoder, reusable stream state
