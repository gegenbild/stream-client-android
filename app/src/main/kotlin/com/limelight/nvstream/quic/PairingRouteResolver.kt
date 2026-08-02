package com.limelight.nvstream.quic

/**
 * Provenance of the network route selected for a pairing invitation.
 */
enum class PairingRouteSource {
    /** The durable endpoint atomically activated with an existing paired Host binding. */
    PAIRED_ENDPOINT,

    /** A route supplied explicitly by an already-trusted in-app Host record. */
    EXPLICIT,

    /** The untrusted routing hint carried by the authenticated invitation. */
    INVITATION_HINT,

    /** A route typed by the user because the invitation had no routing hint. */
    MANUAL,
}

/**
 * A validated network route and the source that supplied it.
 *
 * @property host Canonical DNS name or numeric IP address suitable for native resolution.
 * @property source Route selection provenance.
 */
data class PairingRoute(
    val host: String,
    val source: PairingRouteSource,
)

/**
 * Strict, side-effect-free route selection for pairing invitations.
 *
 * <p>The `sunshine://pair` URI authority is a protocol discriminator and is never a network
 * address. A caller may supply an explicit route from an already-trusted Host record, otherwise
 * the invitation hint wins, and a user-entered route is considered only when both are absent.
 */
object PairingRouteResolver {
    /**
     * Select and validate a pairing network route.
     *
     * @param explicitRoute Optional route from a trusted in-app Host record.
     * @param invitationHint Optional untrusted invitation routing hint.
     * @param manualRoute Optional user-entered route.
     * @return Selected canonical route, or `null` when a manual route is required.
     * @throws IllegalArgumentException If the selected route is malformed or unsafe.
     */
    fun resolve(
        explicitRoute: String?,
        invitationHint: String?,
        manualRoute: String?,
    ): PairingRoute? {
        val selected =
            when {
                explicitRoute != null -> explicitRoute to PairingRouteSource.EXPLICIT
                invitationHint != null -> invitationHint to PairingRouteSource.INVITATION_HINT
                manualRoute != null -> manualRoute to PairingRouteSource.MANUAL
                else -> return null
            }
        return PairingRoute(validateHost(selected.first), selected.second)
    }

    /**
     * Validate and canonicalize one DNS name, IPv4 address, or IPv6 address without resolving it.
     *
     * @param candidate Candidate route text.
     * @return Canonical route text. Brackets around an IPv6 literal are removed.
     * @throws IllegalArgumentException If the route is empty, ambiguous, or outside the strict
     * host syntax accepted by pairing.
     */
    fun validateHost(candidate: String): String = HostRouteLocator.parse(candidate).value
}
