package com.limelight.nvstream.quic

import java.security.MessageDigest

/**
 * Immutable reconnect endpoint durably associated with one paired Host.
 *
 * <p>The cryptographic Host ID remains the primary key. [routeHost] and [quicPort] are routing
 * values only. They are activated or refreshed atomically with an exact Host security binding
 * after either a successful Pair response or pinned Host-identity TLS authentication authorizes
 * the selected route.
 *
 * @property routeHost Canonical DNS name or numeric IP address.
 * @property quicPort Host QUIC UDP port.
 * @constructor Validate and defensively retain one paired endpoint.
 * @param hostId Exact 16-byte cryptographic Host ID.
 * @param routeHost Candidate DNS name or numeric IP address.
 * @param quicPort Host QUIC UDP port.
 */
class PairedHostEndpoint(
    hostId: ByteArray,
    routeHost: String,
    val quicPort: Int,
) {
    private val retainedHostId = hostId.clone()

    /** Canonical route suitable for native name resolution. */
    val routeHost: String = PairingRouteResolver.validateHost(routeHost)

    /** Defensive copy of the cryptographic Host ID. */
    val hostId: ByteArray
        get() = retainedHostId.clone()

    init {
        ClientProofTranscript.requireLength(retainedHostId, HOST_ID_BYTES, "hostId")
        require(quicPort in MINIMUM_PORT..MAXIMUM_PORT) {
            "quicPort must be between $MINIMUM_PORT and $MAXIMUM_PORT"
        }
    }

    /**
     * Compare exact endpoint content without exposing retained Host ID bytes.
     *
     * @param other Candidate endpoint.
     * @return Whether Host ID, canonical route, and port are identical.
     */
    fun contentEquals(other: PairedHostEndpoint?): Boolean =
        other != null &&
            MessageDigest.isEqual(retainedHostId, other.retainedHostId) &&
            routeHost == other.routeHost &&
            quicPort == other.quicPort

    private companion object {
        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
    }
}
