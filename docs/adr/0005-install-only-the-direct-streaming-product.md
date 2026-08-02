---
status: accepted
---

# Install only the Direct Streaming product

Artemis installs one Android product: accept a Sunshine pairing invitation, select an
authenticated Host Display, configure its bounded media preferences, and stream that Display.
The manifest therefore registers only those five Activities and requests only `INTERNET` from
the platform. It declares no discovery, notification, task-reordering, vibration, wake-lock,
gamepad, USB, sensor, graphics, vendor multi-window, or game-mode contract. AndroidX may add its
package-scoped dynamic-receiver guard permission during manifest merging.

Some Moonlight-lineage Java classes remain in the transitional source set while their tests and
dependencies are separated for deletion. They are not registered or reachable from the installed
application. File-scoped lint exclusions prevent those dead classes from forcing their historical
permissions back into the product manifest; the exclusions must be deleted with the corresponding
sources. Product-boundary tests reject reintroduction of legacy components, permissions, or
hardware requirements.
