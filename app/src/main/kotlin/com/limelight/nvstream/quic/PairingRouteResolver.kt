package com.limelight.nvstream.quic

import java.net.IDN
import java.util.Locale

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
    fun validateHost(candidate: String): String {
        require(candidate.isNotEmpty() && candidate.length <= MAX_INPUT_CHARACTERS) {
            "Pairing route must contain between 1 and $MAX_INPUT_CHARACTERS characters"
        }
        require(candidate == candidate.trim()) {
            "Pairing route must not contain surrounding whitespace"
        }
        require(candidate.none { it == '\u0000' || it.isISOControl() || it.isWhitespace() }) {
            "Pairing route must not contain whitespace or control characters"
        }

        val unwrapped =
            if (candidate.startsWith('[') || candidate.endsWith(']')) {
                require(candidate.startsWith('[') && candidate.endsWith(']')) {
                    "Pairing IPv6 brackets must be balanced"
                }
                candidate.substring(1, candidate.length - 1)
            } else {
                candidate
            }
        require(unwrapped.isNotEmpty() && unwrapped.length <= MAX_HOST_CHARACTERS) {
            "Pairing route is outside the supported host length"
        }

        if (':' in unwrapped) {
            require(isIpv6Literal(unwrapped)) {
                "Pairing route is not a valid IPv6 address"
            }
            return unwrapped.lowercase(Locale.ROOT)
        }

        val ipv4 = parseIpv4(unwrapped)
        if (ipv4 != null) {
            return ipv4
        }
        require(!unwrapped.all { it.isDigit() || it == '.' }) {
            "Pairing route resembles an invalid IPv4 address"
        }

        val ascii =
            try {
                IDN.toASCII(unwrapped, IDN.USE_STD3_ASCII_RULES)
            } catch (failure: IllegalArgumentException) {
                throw IllegalArgumentException("Pairing route is not a valid DNS name", failure)
            }.lowercase(Locale.ROOT)
        require(ascii.isNotEmpty() && ascii.length <= MAX_HOST_CHARACTERS) {
            "Pairing DNS name is outside the supported host length"
        }
        require(!ascii.endsWith('.')) {
            "Pairing DNS name must not end with a root label"
        }
        val labels = ascii.split('.')
        require(
            labels.all { label ->
                label.isNotEmpty() &&
                    label.length <= MAX_DNS_LABEL_CHARACTERS &&
                    label.first().isLetterOrDigit() &&
                    label.last().isLetterOrDigit() &&
                    label.all { it.isLetterOrDigit() || it == '-' }
            },
        ) {
            "Pairing route is not a valid DNS name"
        }
        return ascii
    }

    /**
     * Parse canonical dotted-decimal IPv4 without accepting octal-like leading zeroes.
     *
     * @param candidate Candidate route.
     * @return Canonical IPv4 text, or `null` when the candidate is not dotted-decimal syntax.
     */
    private fun parseIpv4(candidate: String): String? {
        if (candidate.any { !it.isDigit() && it != '.' }) {
            return null
        }
        val components = candidate.split('.')
        if (components.size != IPV4_COMPONENTS) {
            return null
        }
        val canonical = ArrayList<String>(IPV4_COMPONENTS)
        for (component in components) {
            if (component.isEmpty() ||
                component.length > MAX_IPV4_COMPONENT_CHARACTERS ||
                (component.length > 1 && component[0] == '0')
            ) {
                return null
            }
            val value = component.toIntOrNull() ?: return null
            if (value !in 0..MAX_IPV4_COMPONENT) {
                return null
            }
            canonical.add(value.toString())
        }
        return canonical.joinToString(".")
    }

    /**
     * Validate an IPv6 literal, including a final embedded IPv4 address, without DNS or I/O.
     *
     * @param candidate Unbracketed candidate.
     * @return Whether the candidate is an exact IPv6 literal.
     */
    private fun isIpv6Literal(candidate: String): Boolean {
        if ('%' in candidate || candidate.count { it == ':' } < 2) {
            return false
        }
        val compression = candidate.indexOf("::")
        if (compression >= 0 && candidate.indexOf("::", compression + 2) >= 0) {
            return false
        }

        val groups =
            if (compression >= 0) {
                val left = candidate.substring(0, compression)
                val right = candidate.substring(compression + 2)
                val leftGroups = if (left.isEmpty()) emptyList() else left.split(':')
                val rightGroups = if (right.isEmpty()) emptyList() else right.split(':')
                leftGroups + rightGroups
            } else {
                candidate.split(':')
            }
        if (groups.any { it.isEmpty() }) {
            return false
        }

        var units = 0
        for ((index, group) in groups.withIndex()) {
            if ('.' in group) {
                if (index != groups.lastIndex || parseIpv4(group) == null) {
                    return false
                }
                units += 2
            } else {
                if (group.length !in 1..4 || group.any { it.digitToIntOrNull(16) == null }) {
                    return false
                }
                units++
            }
        }
        return if (compression >= 0) {
            units < IPV6_UNITS
        } else {
            units == IPV6_UNITS
        }
    }

    private const val MAX_INPUT_CHARACTERS = 255
    private const val MAX_HOST_CHARACTERS = 253
    private const val MAX_DNS_LABEL_CHARACTERS = 63
    private const val IPV4_COMPONENTS = 4
    private const val MAX_IPV4_COMPONENT_CHARACTERS = 3
    private const val MAX_IPV4_COMPONENT = 255
    private const val IPV6_UNITS = 8
}
