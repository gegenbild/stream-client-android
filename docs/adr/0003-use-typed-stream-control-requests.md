---
status: accepted
---

# Expose only typed Stream Control requests

Artemis does not expose a caller-supplied protocol message type or payload after Streaming
admission. Every supported Control request has a typed method whose codec fixes its wire message
type and validates its complete schema. The Screen Picker can request Host information and a
Display Catalog, while the Direct Display Stream can perform its typed session, recovery, ping,
media, and input operations. Application launch and other Moonlight-lineage messages therefore
cannot be reached through a generic Java, runtime, actor, or JNI escape hatch. The shared wire
registry may still recognize those values for protocol source compatibility, but the Artemis
product cannot construct or send them.

Artemis also does not expose `GET_APP_LIST`. The single-product flow selects an authenticated Host
and one of its Displays; it does not browse or launch a Host application catalog. Consequently no
application-page model, catalog request/response codec, session event, smoke-test gate, or catalog
ACL requirement belongs in the Artemis product boundary. The shared protocol library may retain
the wire schema for Sunshine and other protocol implementations without making it reachable from
Artemis Java or JNI code.
