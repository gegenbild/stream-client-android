package com.limelight.nvstream.quic

import java.security.MessageDigest

/**
 * Non-secret directory summary for one cryptographically Paired Host.
 *
 * <p>A Host remains present when it owns no enabled Route. The optional preferred coordinates are
 * routing state only and never identify the Host. Security pins, Principal IDs, credentials, and
 * authorization state remain inside [HostSecurityStore].
 *
 * @property routeCount Number of durable Routes owned by the Host.
 * @property enabledRouteCount Number of Routes eligible for new connection attempts.
 * @property routeHost Canonical preferred enabled Route locator, or `null`. The most recently
 * authenticated Route is preferred; priority is the fallback when no READY history exists.
 * @property quicPort Port belonging to [routeHost], or `null`.
 * @constructor Validate and defensively retain one directory summary.
 * @param hostId Exact 16-byte cryptographic Host ID.
 */
class PairedHostSummary(
    hostId: ByteArray,
    val routeCount: Int,
    val enabledRouteCount: Int,
    routeHost: String?,
    val quicPort: Int?,
) {
    private val retainedHostId = hostId.clone()
    private val locator = routeHost?.let(HostRouteLocator::parse)

    /** Canonical preferred enabled Route locator, or `null` when none is enabled. */
    val routeHost: String? = locator?.value

    /** Defensive copy of the cryptographic identity used for runtime admission. */
    val hostId: ByteArray
        get() = retainedHostId.clone()

    init {
        ClientProofTranscript.requireLength(retainedHostId, HOST_ID_BYTES, "hostId")
        require(routeCount in 0..HostSecurityStore.MAXIMUM_ROUTES_PER_HOST) {
            "routeCount is outside the fixed Route Set bound"
        }
        require(enabledRouteCount in 0..routeCount) {
            "enabledRouteCount must be between zero and routeCount"
        }
        require((locator == null) == (quicPort == null)) {
            "preferred Route locator and port must both be present or absent"
        }
        require((enabledRouteCount == 0) == (locator == null)) {
            "preferred Route coordinates must match enabledRouteCount"
        }
        require(quicPort == null || quicPort in MINIMUM_PORT..MAXIMUM_PORT) {
            "quicPort must be between $MINIMUM_PORT and $MAXIMUM_PORT"
        }
    }

    /**
     * Compare exact directory content without exposing retained Host ID bytes.
     *
     * @param other Candidate summary.
     * @return Whether identity, counts, and preferred routing coordinates are identical.
     */
    fun contentEquals(other: PairedHostSummary?): Boolean =
        other != null &&
            MessageDigest.isEqual(retainedHostId, other.retainedHostId) &&
            routeCount == other.routeCount &&
            enabledRouteCount == other.enabledRouteCount &&
            routeHost == other.routeHost &&
            quicPort == other.quicPort

    private companion object {
        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
    }
}
