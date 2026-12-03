package com.limelight

import com.limelight.nvstream.quic.QuicDisplayTarget
import java.nio.ByteBuffer
import java.util.UUID

/**
 * Minimal immutable handoff from the screen picker to one direct-display stream.
 *
 * <p>The handoff deliberately contains no route, label, geometry, primary flag, or credential.
 * The destination Activity must resolve the current durable endpoint by [hostId], fetch a fresh
 * Display Catalog, and compare [copyDisplayId] exactly before it may negotiate a session.
 *
 * @property hostId Canonical lowercase cryptographic Host UUID.
 * @property catalogRevision Revision observed by the picker, or null to resume by ID in a fresh catalog.
 * @constructor Validate and defensively retain one picker result.
 * @param displayId Exact nonzero opaque Display ID selected by the user.
 */
internal class DirectDisplayLaunchTarget(
    val hostId: String,
    displayId: ByteArray,
    val catalogRevision: Long?,
) {
    private val retainedDisplayId = displayId.clone()

    init {
        require(canonicalHostIdOrNull(hostId) == hostId) {
            "hostId must use canonical lowercase UUID spelling"
        }
        require(
            retainedDisplayId.size == QuicDisplayTarget.DISPLAY_ID_BYTES &&
                retainedDisplayId.any { it != 0.toByte() },
        ) {
            "displayId must be a nonzero ${QuicDisplayTarget.DISPLAY_ID_BYTES}-byte value"
        }
        require(catalogRevision != 0L) {
            "catalogRevision must be nonzero"
        }
    }

    /**
     * Copy the exact opaque Display selector.
     *
     * @return Independently owned Display ID.
     */
    fun copyDisplayId(): ByteArray = retainedDisplayId.clone()

    /** Revalidate this ID against the catalog returned by the next connection. */
    fun forResume(): DirectDisplayLaunchTarget = DirectDisplayLaunchTarget(hostId, retainedDisplayId, null)

    /**
     * Decode the canonical Host UUID into the runtime's exact 16-byte key.
     *
     * @return Independently owned Host ID.
     */
    fun copyHostId(): ByteArray {
        val parsed = UUID.fromString(hostId)
        return ByteBuffer
            .allocate(HOST_ID_BYTES)
            .putLong(parsed.mostSignificantBits)
            .putLong(parsed.leastSignificantBits)
            .array()
    }

    override fun toString(): String =
        "DirectDisplayLaunchTarget(hostId=$hostId, catalogRevision=" +
            (catalogRevision?.let(java.lang.Long::toUnsignedString) ?: "resume") +
            ")"

    private companion object {
        /** Exact cryptographic Host ID byte count. */
        const val HOST_ID_BYTES = 16

        /**
         * Parse a UUID only when its input already uses canonical lowercase spelling.
         *
         * @param value Candidate UUID text.
         * @return Canonical value, or `null` when invalid.
         */
        fun canonicalHostIdOrNull(value: String): String? =
            try {
                UUID.fromString(value).toString()
            } catch (_: IllegalArgumentException) {
                null
            }
    }
}
