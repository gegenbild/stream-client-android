# Artemis Screen Streaming

Artemis lets a person select and stream one current screen from a paired Sunshine Host.

## Language

**Paired Host**:
A Sunshine Host with a durable cryptographic trust binding and a reconnect route.
_Avoid_: PC, computer, server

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
