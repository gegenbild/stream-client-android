package com.limelight.nvstream.quic

import java.net.IDN
import java.util.Locale

/**
 * Syntax family of one canonical Host Route locator.
 *
 * @property storageValue Stable value used by [HostSecurityStore].
 */
enum class HostRouteLocatorKind(
    val storageValue: Int,
) {
    /** Internationalized DNS name converted to lower-case ASCII. */
    DNS(1),

    /** Canonical dotted-decimal permitted IPv4 destination. */
    IPV4(2),

    /** Canonical RFC 5952-style permitted IPv6 destination. */
    IPV6(3),
    ;

    companion object {
        /**
         * Decode one persisted locator kind.
         *
         * @param storageValue Stable database value.
         * @return Decoded kind.
         * @throws IllegalArgumentException If the value is unknown.
         */
        @JvmStatic
        fun fromStorageValue(storageValue: Int): HostRouteLocatorKind =
            entries.firstOrNull { it.storageValue == storageValue }
                ?: throw IllegalArgumentException("Unknown Host Route locator kind")
    }
}

/**
 * One side-effect-free canonical DNS, IPv4, or IPv6 Host Route locator.
 *
 * <p>Parsing never performs name resolution. Literal unspecified, multicast, and IPv4 limited
 * broadcast destinations are rejected. IPv4-mapped IPv6 literals inherit the same IPv4
 * destination restrictions. IPv6 zone identifiers and link-local addresses are deliberately
 * rejected because they cannot be persisted as portable reconnect Routes without an explicit
 * interface-scope model.
 *
 * @property value Canonical locator text suitable for native resolution.
 * @property kind Syntactic locator family.
 */
class HostRouteLocator private constructor(
    val value: String,
    val kind: HostRouteLocatorKind,
) {
    /**
     * Compare canonical locator content.
     *
     * @param other Candidate locator.
     * @return Whether kind and canonical value are identical.
     */
    fun contentEquals(other: HostRouteLocator?): Boolean = other != null && kind == other.kind && value == other.value

    override fun equals(other: Any?): Boolean = other is HostRouteLocator && contentEquals(other)

    override fun hashCode(): Int = 31 * kind.hashCode() + value.hashCode()

    override fun toString(): String = value

    companion object {
        /**
         * Parse and canonicalize a network-free Host Route locator.
         *
         * @param candidate Candidate DNS name, IPv4 address, or IPv6 address.
         * @return Canonical typed locator.
         * @throws IllegalArgumentException If the locator is ambiguous, malformed, scoped, or a
         * disallowed literal destination.
         */
        @JvmStatic
        fun parse(candidate: String): HostRouteLocator {
            require(candidate.isNotEmpty() && candidate.length <= MAX_INPUT_CHARACTERS) {
                "Host Route must contain between 1 and $MAX_INPUT_CHARACTERS characters"
            }
            require(candidate == candidate.trim()) {
                "Host Route must not contain surrounding whitespace"
            }
            require(candidate.none { it == '\u0000' || it.isISOControl() || it.isWhitespace() }) {
                "Host Route must not contain whitespace or control characters"
            }

            val bracketed = candidate.startsWith('[') || candidate.endsWith(']')
            val unwrapped = unwrapIpv6Brackets(candidate)
            require(unwrapped.isNotEmpty() && unwrapped.length <= MAX_HOST_CHARACTERS) {
                "Host Route is outside the supported locator length"
            }
            require(!bracketed || ':' in unwrapped) {
                "Host Route brackets are valid only around IPv6 literals"
            }

            if (':' in unwrapped) {
                val units = parseIpv6(unwrapped)
                requirePermittedIpv6Destination(units)
                return HostRouteLocator(formatIpv6(units), HostRouteLocatorKind.IPV6)
            }

            val ipv4 = parseIpv4(unwrapped)
            if (ipv4 != null) {
                requirePermittedIpv4Destination(ipv4)
                return HostRouteLocator(formatIpv4(ipv4), HostRouteLocatorKind.IPV4)
            }
            require(!unwrapped.all { it.isDigit() || it == '.' }) {
                "Host Route resembles an invalid IPv4 address"
            }

            val ascii =
                try {
                    IDN.toASCII(unwrapped, IDN.USE_STD3_ASCII_RULES)
                } catch (failure: IllegalArgumentException) {
                    throw IllegalArgumentException("Host Route is not a valid DNS name", failure)
                }.lowercase(Locale.ROOT)
            require(ascii.isNotEmpty() && ascii.length <= MAX_HOST_CHARACTERS) {
                "Host Route DNS name is outside the supported length"
            }
            require(!ascii.endsWith('.')) {
                "Host Route DNS name must not end with a root label"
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
                "Host Route is not a valid DNS name"
            }
            return HostRouteLocator(ascii, HostRouteLocatorKind.DNS)
        }

        private fun unwrapIpv6Brackets(candidate: String): String {
            if (!candidate.startsWith('[') && !candidate.endsWith(']')) {
                return candidate
            }
            require(candidate.startsWith('[') && candidate.endsWith(']')) {
                "Host Route IPv6 brackets must be balanced"
            }
            return candidate.substring(1, candidate.length - 1)
        }

        private fun parseIpv4(candidate: String): IntArray? {
            if (candidate.any { !it.isDigit() && it != '.' }) {
                return null
            }
            val components = candidate.split('.')
            if (components.size != IPV4_COMPONENTS) {
                return null
            }
            val parsed = IntArray(IPV4_COMPONENTS)
            for ((index, component) in components.withIndex()) {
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
                parsed[index] = value
            }
            return parsed
        }

        private fun parseIpv6(candidate: String): IntArray {
            require('%' !in candidate && candidate.count { it == ':' } >= 2) {
                "Host Route is not a portable IPv6 address"
            }
            val compression = candidate.indexOf("::")
            require(compression < 0 || candidate.indexOf("::", compression + 2) < 0) {
                "Host Route is not a valid IPv6 address"
            }

            val leftText = if (compression < 0) candidate else candidate.substring(0, compression)
            val rightText = if (compression < 0) "" else candidate.substring(compression + 2)
            val left = parseIpv6Side(leftText, allowIpv4 = compression < 0)
            val right = parseIpv6Side(rightText, allowIpv4 = true)
            val explicitUnits = left.size + right.size
            if (compression < 0) {
                require(explicitUnits == IPV6_UNITS) {
                    "Host Route is not a complete IPv6 address"
                }
                return left
            }
            require(explicitUnits < IPV6_UNITS) {
                "Host Route IPv6 compression does not omit any units"
            }
            return IntArray(IPV6_UNITS).also { result ->
                left.copyInto(result)
                right.copyInto(result, IPV6_UNITS - right.size)
            }
        }

        private fun parseIpv6Side(
            side: String,
            allowIpv4: Boolean,
        ): IntArray {
            if (side.isEmpty()) {
                return IntArray(0)
            }
            val groups = side.split(':')
            require(groups.none { it.isEmpty() }) {
                "Host Route is not a valid IPv6 address"
            }
            val units = ArrayList<Int>(groups.size)
            for ((index, group) in groups.withIndex()) {
                if ('.' in group) {
                    require(allowIpv4 && index == groups.lastIndex) {
                        "Embedded IPv4 must terminate an IPv6 address"
                    }
                    val ipv4 =
                        parseIpv4(group)
                            ?: throw IllegalArgumentException("Embedded IPv4 address is invalid")
                    units.add((ipv4[0] shl 8) or ipv4[1])
                    units.add((ipv4[2] shl 8) or ipv4[3])
                } else {
                    require(group.length in 1..IPV6_HEXTET_CHARACTERS) {
                        "Host Route IPv6 unit has an invalid length"
                    }
                    val unit =
                        group.toIntOrNull(16)
                            ?: throw IllegalArgumentException("Host Route IPv6 unit is not hexadecimal")
                    units.add(unit)
                }
            }
            return units.toIntArray()
        }

        /**
         * Reject literal IPv4 destinations that cannot identify one connectable Host endpoint.
         *
         * @param components Four validated unsigned IPv4 components.
         */
        private fun requirePermittedIpv4Destination(components: IntArray) {
            require(components.any { it != 0 }) {
                "IPv4 unspecified Host Route is not a connectable destination"
            }
            require(components[0] !in IPV4_MULTICAST_FIRST_COMPONENT..IPV4_MULTICAST_LAST_COMPONENT) {
                "IPv4 multicast Host Route is not a unicast destination"
            }
            require(components.any { it != MAX_IPV4_COMPONENT }) {
                "IPv4 limited broadcast Host Route is not a unicast destination"
            }
        }

        /**
         * Reject unsafe IPv6 literals and apply IPv4 policy to mapped IPv6 destinations.
         *
         * @param units Eight validated unsigned IPv6 units.
         */
        private fun requirePermittedIpv6Destination(units: IntArray) {
            require(units.any { it != 0 }) {
                "IPv6 unspecified Host Route is not a connectable destination"
            }
            require((units[0] and IPV6_MULTICAST_MASK) != IPV6_MULTICAST_PREFIX) {
                "IPv6 multicast Host Route is not a unicast destination"
            }
            require((units[0] and IPV6_LINK_LOCAL_MASK) != IPV6_LINK_LOCAL_PREFIX) {
                "IPv6 link-local Host Routes require an unsupported interface scope"
            }
            if (isIpv4MappedIpv6(units)) {
                requirePermittedIpv4Destination(
                    intArrayOf(
                        units[IPV4_MAPPED_HIGH_UNIT_INDEX] ushr 8,
                        units[IPV4_MAPPED_HIGH_UNIT_INDEX] and MAX_IPV4_COMPONENT,
                        units[IPV4_MAPPED_LOW_UNIT_INDEX] ushr 8,
                        units[IPV4_MAPPED_LOW_UNIT_INDEX] and MAX_IPV4_COMPONENT,
                    ),
                )
            }
        }

        /**
         * Identify the exact `::ffff:0:0/96` IPv4-mapped IPv6 prefix.
         *
         * @param units Eight validated unsigned IPv6 units.
         * @return Whether the last 32 bits represent an IPv4 destination.
         */
        private fun isIpv4MappedIpv6(units: IntArray): Boolean =
            (0 until IPV4_MAPPED_ZERO_UNITS).all { units[it] == 0 } &&
                units[IPV4_MAPPED_MARKER_INDEX] == IPV4_MAPPED_MARKER

        /**
         * Format four validated IPv4 components as canonical dotted decimal.
         *
         * @param components Four validated unsigned IPv4 components.
         * @return Canonical dotted-decimal text.
         */
        private fun formatIpv4(components: IntArray): String = components.joinToString(".")

        private fun formatIpv6(units: IntArray): String {
            var bestStart = -1
            var bestLength = 0
            var index = 0
            while (index < units.size) {
                if (units[index] != 0) {
                    index++
                    continue
                }
                val start = index
                while (index < units.size && units[index] == 0) {
                    index++
                }
                val length = index - start
                if (length >= MINIMUM_COMPRESSED_UNITS && length > bestLength) {
                    bestStart = start
                    bestLength = length
                }
            }

            val hexadecimal = units.map { it.toString(16) }
            if (bestStart < 0) {
                return hexadecimal.joinToString(":")
            }
            val prefix = hexadecimal.subList(0, bestStart).joinToString(":")
            val suffix =
                hexadecimal
                    .subList(bestStart + bestLength, hexadecimal.size)
                    .joinToString(":")
            return when {
                prefix.isEmpty() && suffix.isEmpty() -> "::"
                prefix.isEmpty() -> "::$suffix"
                suffix.isEmpty() -> "$prefix::"
                else -> "$prefix::$suffix"
            }
        }

        private const val MAX_INPUT_CHARACTERS = 255
        private const val MAX_HOST_CHARACTERS = 253
        private const val MAX_DNS_LABEL_CHARACTERS = 63
        private const val IPV4_COMPONENTS = 4
        private const val MAX_IPV4_COMPONENT_CHARACTERS = 3
        private const val MAX_IPV4_COMPONENT = 255
        private const val IPV4_MULTICAST_FIRST_COMPONENT = 224
        private const val IPV4_MULTICAST_LAST_COMPONENT = 239
        private const val IPV6_UNITS = 8
        private const val IPV6_HEXTET_CHARACTERS = 4
        private const val MINIMUM_COMPRESSED_UNITS = 2
        private const val IPV6_MULTICAST_MASK = 0xff00
        private const val IPV6_MULTICAST_PREFIX = 0xff00
        private const val IPV6_LINK_LOCAL_MASK = 0xffc0
        private const val IPV6_LINK_LOCAL_PREFIX = 0xfe80
        private const val IPV4_MAPPED_ZERO_UNITS = 5
        private const val IPV4_MAPPED_MARKER_INDEX = 5
        private const val IPV4_MAPPED_MARKER = 0xffff
        private const val IPV4_MAPPED_HIGH_UNIT_INDEX = 6
        private const val IPV4_MAPPED_LOW_UNIT_INDEX = 7
    }
}
