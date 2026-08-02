---
status: accepted
---

# Separate the host directory from explicit display selection

Artemis uses the launcher Activity as a focused host directory. Pairing is a toolbar action when
hosts exist and a complete empty-state action when none exist. The directory renders stable
Material host cards through `ListAdapter` and `DiffUtil`; protocol correlations, cryptographic
identifiers, authorization generations, port numbers, and transport enum names are not primary
product content.

Selecting a host opens an Activity-owned Material bottom sheet and establishes one authenticated
Picker Connection retained by `PairedQuicHostsViewModel`. It does not start media. The sheet
renders the authenticated Display Catalog through a second diff-backed adapter. A stream can begin
only after the user clicks one exact display card, including when the catalog contains one display
or marks a display as primary. The opaque display ID remains the sole selection value.

The ViewModel retains the selected Host ID across configuration replacement, while every View and
dialog is recreated. A user dismissal synchronously releases the Picker Connection and invalidates
late callbacks. A successful display handoff clears only presentation selection because the
controller has already detached and closed that exact handle. Connection, authorization, empty
catalog, and retry states are rendered inline instead of as transient Toast diagnostics.

An authenticated Host display name may be cached for the controller lifetime to avoid replacing a
friendly name with an IP address after the picker closes. That name is presentation-only: it never
identifies a Host, selects a display, changes a route, or weakens the cryptographic Host binding.

The product continues to use Kotlin, View Binding, XML, and Material 3 for this surface. Introducing
Compose is a separate migration decision; it is not required to obtain stable state ownership,
responsive hierarchy, or modern components, and mixing toolkits here would add lifecycle risk to
the now-working streaming path.
