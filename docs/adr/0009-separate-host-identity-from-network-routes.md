# ADR 0009: Separate Host identity from network Routes

## Status

Accepted

## Context

A Sunshine Host can be reachable through several changing network locators at once, such as a LAN
address, a tunnel address, and a public IPv6 address. Artemis previously persisted one reconnect
address inside the trust binding, which made replacing that address look like replacing part of the
paired identity. That model cannot represent several valid paths without either duplicating the
pairing or treating an IP address as security identity.

IPv6 link-local addresses add a separate ambiguity: they require a client-local interface scope,
so the address text alone is not a portable reconnect locator.

## Decision

Artemis identifies and trusts a Paired Host only through its cryptographic Host Identity. Each
Paired Host owns a Route Set containing at most eight Routes, and each Route independently owns a
canonical DNS name or numeric IP address and UDP port.

Adding, removing, selecting, or failing a Route never creates a new pairing or changes the trusted
Host Identity. Every Route Attempt must authenticate the same pinned Host Identity before it may
become the Selected Route. The Selected Route is valid only for its current connection; an address
or successful network connection alone never establishes trust.

The first multi-Route version accepts DNS, IPv4, and non-link-local IPv6 Routes, including public
IPv6. It rejects IPv6 link-local Routes until Artemis has an explicit, portable model for interface
scope.

## Consequences

- One pairing can reconnect through LAN, tunnel, public IPv4, public IPv6, or DNS Routes without
  weakening certificate pinning.
- Trust storage and Route storage become separate relationships, so changing network topology does
  not rewrite authorization state.
- Connection orchestration must bound candidate fan-out, authenticate every winner against the
  same Host Identity, and treat route preference as mutable connection history.
- Supporting link-local IPv6 later requires a deliberate scoped-Route design and migration rather
  than accepting ambiguous zone identifiers now.
