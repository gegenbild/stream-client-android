---
status: accepted
---

# Retain Picker Connections in a screen-level state owner

The Screen Picker Activity owns only its ViewBinding, navigation, and lifecycle-aware rendering.
A screen-level ViewModel owns the Android-free controller and exposes immutable models through a
StateFlow. Configuration replacement retains that owner and its current Picker Connection, so
rotation neither reconnects nor loses the authenticated Display Catalog. A real background
transition synchronously stops every Picker Connection, and clearing the ViewModel permanently
closes its controller. Protocol serialization, StreamingSessionHandle ownership, and synchronous
Screen Selection handoff remain inside the existing controller rather than moving into coroutines.
Artemis consequently requires Android 6.0 (API 23), the minimum supported by the selected current
AndroidX Lifecycle generation; maintaining an API 21 compatibility layer is outside this product.
