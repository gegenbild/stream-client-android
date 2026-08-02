package com.limelight.nvstream.quic

/**
 * Exact non-secret network coordinates used by one authenticated Streaming transport.
 *
 * <p>This value never identifies a Host. The cryptographic Host ID and certificate pin remain the
 * security identity; these coordinates only report which candidate Route actually reached it.
 *
 * @property routeHost Canonical DNS name or numeric IP address.
 * @property quicPort Exact QUIC UDP port.
 * @constructor Validate and canonicalize one Route coordinate pair.
 * @param routeHost Candidate DNS name or numeric IP address.
 */
class StreamingRouteCoordinates(
    routeHost: String,
    val quicPort: Int,
) {
    /** Canonical network locator used by the authenticated transport. */
    val routeHost: String = HostRouteLocator.parse(routeHost).value

    init {
        require(quicPort in MINIMUM_PORT..MAXIMUM_PORT) {
            "quicPort must be between $MINIMUM_PORT and $MAXIMUM_PORT"
        }
    }

    /**
     * Compare exact canonical Route coordinates.
     *
     * @param other Candidate coordinate pair.
     * @return Whether locator and UDP port are identical.
     */
    fun contentEquals(other: StreamingRouteCoordinates?): Boolean =
        other != null && routeHost == other.routeHost && quicPort == other.quicPort

    override fun equals(other: Any?): Boolean = other is StreamingRouteCoordinates && contentEquals(other)

    override fun hashCode(): Int = 31 * routeHost.hashCode() + quicPort

    private companion object {
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
    }
}
