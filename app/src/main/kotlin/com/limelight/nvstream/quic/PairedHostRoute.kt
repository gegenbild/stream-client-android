package com.limelight.nvstream.quic

import java.security.MessageDigest

/**
 * Durable provenance of one Paired Host Route.
 *
 * @property storageValue Stable value used by [HostSecurityStore].
 */
enum class HostRouteSource(
    val storageValue: Int,
) {
    /** Route authenticated while establishing or refreshing a pairing. */
    PAIRING(1),

    /** Route entered or edited explicitly by the user. */
    MANUAL(2),

    /** First Route imported from the former single-endpoint schema. */
    MIGRATED(3),
    ;

    companion object {
        /**
         * Decode one persisted source.
         *
         * @param storageValue Stable database value.
         * @return Decoded source.
         * @throws IllegalArgumentException If the value is unknown.
         */
        @JvmStatic
        fun fromStorageValue(storageValue: Int): HostRouteSource =
            entries.firstOrNull { it.storageValue == storageValue }
                ?: throw IllegalArgumentException("Unknown Host Route source")
    }
}

/**
 * Immutable Route owned by one cryptographically identified Paired Host.
 *
 * <p>[routeId] is stable only inside this Artemis installation. [routeHost], [quicPort], and every
 * connection outcome are mutable routing state and never contribute to Host identity.
 *
 * @property routeId Stable positive local Route ID.
 * @property routeHost Canonical DNS name or numeric IP address.
 * @property locatorKind Syntactic locator family.
 * @property quicPort UDP port owned by this Route, including any external port mapping.
 * @property enabled Whether connection orchestration may attempt this Route.
 * @property priority Stable ascending preference rank inside the Host's Route Set.
 * @property label Optional user-facing label.
 * @property source Durable Route provenance.
 * @property lastReadyAtEpochMillis Optional wall-clock time of the latest authenticated READY
 * result.
 * @property readySequence Optional positive Host-local ordering token of the latest authenticated
 * READY result. Connection preference uses this monotonic sequence, never the wall clock.
 * @property coordinateGeneration Positive generation incremented only when [routeHost] or
 * [quicPort] changes. An in-flight attempt must match it before recording READY history.
 * @property editRevision Positive optimistic-concurrency revision incremented by every actual
 * address, port, label, or enabled-state edit.
 * @constructor Validate and defensively retain one persisted Route.
 * @param hostId Exact 16-byte cryptographic Host ID.
 * @param routeHost Candidate locator text.
 */
class PairedHostRoute(
    hostId: ByteArray,
    val routeId: Long,
    routeHost: String,
    val quicPort: Int,
    val enabled: Boolean,
    val priority: Int,
    val label: String?,
    val source: HostRouteSource,
    val lastReadyAtEpochMillis: Long?,
    val readySequence: Long? = null,
    val coordinateGeneration: Long = 1,
    val editRevision: Long = 1,
) {
    private val retainedHostId = hostId.clone()
    private val locator = HostRouteLocator.parse(routeHost)

    /** Canonical locator suitable for native name resolution. */
    val routeHost: String = locator.value

    /** Syntactic family of [routeHost]. */
    val locatorKind: HostRouteLocatorKind = locator.kind

    /** Defensive copy of the cryptographic Host ID that owns this Route. */
    val hostId: ByteArray
        get() = retainedHostId.clone()

    init {
        ClientProofTranscript.requireLength(retainedHostId, HOST_ID_BYTES, "hostId")
        require(routeId > 0) {
            "routeId must be positive"
        }
        require(quicPort in MINIMUM_PORT..MAXIMUM_PORT) {
            "quicPort must be between $MINIMUM_PORT and $MAXIMUM_PORT"
        }
        require(priority in MINIMUM_PRIORITY..MAXIMUM_PRIORITY) {
            "priority must be between $MINIMUM_PRIORITY and $MAXIMUM_PRIORITY"
        }
        require(
            label == null ||
                (
                    label.length in MINIMUM_LABEL_CHARACTERS..MAXIMUM_LABEL_CHARACTERS &&
                        label == label.trim() &&
                        label.none { it == '\u0000' || it.isISOControl() }
                ),
        ) {
            "label must be null or a trimmed printable value"
        }
        require(lastReadyAtEpochMillis == null || lastReadyAtEpochMillis >= 0) {
            "lastReadyAtEpochMillis must be nonnegative"
        }
        require((lastReadyAtEpochMillis == null) == (readySequence == null)) {
            "READY epoch and sequence must either both be absent or both be present"
        }
        require(readySequence == null || readySequence > 0) {
            "readySequence must be positive"
        }
        require(coordinateGeneration > 0) {
            "coordinateGeneration must be positive"
        }
        require(editRevision > 0) {
            "editRevision must be positive"
        }
    }

    /**
     * Compare exact immutable Route content without exposing retained Host ID bytes.
     *
     * @param other Candidate Route.
     * @return Whether all persisted Route fields are identical.
     */
    fun contentEquals(other: PairedHostRoute?): Boolean =
        other != null &&
            MessageDigest.isEqual(retainedHostId, other.retainedHostId) &&
            routeId == other.routeId &&
            routeHost == other.routeHost &&
            locatorKind == other.locatorKind &&
            quicPort == other.quicPort &&
            enabled == other.enabled &&
            priority == other.priority &&
            label == other.label &&
            source == other.source &&
            lastReadyAtEpochMillis == other.lastReadyAtEpochMillis &&
            readySequence == other.readySequence &&
            coordinateGeneration == other.coordinateGeneration &&
            editRevision == other.editRevision

    private companion object {
        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
        const val MINIMUM_PRIORITY = 0
        const val MAXIMUM_PRIORITY = 7
        const val MINIMUM_LABEL_CHARACTERS = 1
        const val MAXIMUM_LABEL_CHARACTERS = 64
    }
}
