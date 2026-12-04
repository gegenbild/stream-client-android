package com.limelight.nvstream.quic

import java.util.Arrays
import java.util.Collections

/**
 * Immutable Host Display returned by protocol-v1 GET_DISPLAY_LIST.
 *
 * <p>The opaque [displayId] is the sole selection value returned to the Host. [label] is
 * presentation-only and is deliberately not a platform capture selector.
 *
 * @constructor Validate and retain one Host Display record.
 * @param displayId Exact opaque 16-byte Host Display ID.
 * @param labelUtf8 Canonical 1-256 byte human-readable UTF-8 label.
 * @param width Unsigned current pixel width, or zero when metadata is unknown.
 * @param height Unsigned current pixel height, or zero when metadata is unknown.
 * @param refreshRateNumerator Unsigned refresh-rate numerator, or zero when unknown.
 * @param refreshRateDenominator Unsigned refresh-rate denominator, or zero when unknown.
 * @param originX Signed virtual-desktop horizontal origin.
 * @param originY Signed virtual-desktop vertical origin.
 * @param flags Defined protocol-v1 Display metadata flags.
 */
class QuicDisplayTarget(
    displayId: ByteArray,
    labelUtf8: ByteArray,
    val width: Long,
    val height: Long,
    val refreshRateNumerator: Long,
    val refreshRateDenominator: Long,
    val originX: Int,
    val originY: Int,
    val flags: Int,
) {
    private val retainedDisplayId = displayId.clone()

    /** Immutable decoded user-visible Display label. */
    val label: String =
        decodeCanonicalUtf8(
            labelUtf8,
            MAXIMUM_LABEL_BYTES,
            "labelUtf8",
        )

    /** Whether geometry and refresh fields are authoritative. */
    val metadataKnown: Boolean
        get() = flags and FLAG_METADATA_KNOWN != 0

    /** An independent output created at the client's requested display mode during START_SESSION. */
    val onDemand: Boolean
        get() = flags and FLAG_VIRTUAL != 0

    /** Whether the operating system reports this as the primary Display. */
    val primary: Boolean
        get() = flags and FLAG_PRIMARY != 0

    /** Whether HDR output is currently enabled. */
    val hdrEnabled: Boolean
        get() = flags and FLAG_HDR_ENABLED != 0

    init {
        require(
            retainedDisplayId.size == DISPLAY_ID_BYTES &&
                retainedDisplayId.any { it != 0.toByte() },
        ) {
            "displayId must be a nonzero $DISPLAY_ID_BYTES-byte value"
        }
        require(width in 0..UNSIGNED_INT_MAX && height in 0..UNSIGNED_INT_MAX) {
            "Display dimensions must be unsigned 32-bit values"
        }
        require(
            refreshRateNumerator in 0..UNSIGNED_INT_MAX &&
                refreshRateDenominator in 0..UNSIGNED_INT_MAX,
        ) {
            "Display refresh rate must use unsigned 32-bit values"
        }
        require(flags and FLAG_MASK.inv() == 0) {
            "Display flags contain undefined bits"
        }
        require(!onDemand || flags == FLAG_VIRTUAL)
        if (metadataKnown) {
            require(
                width > 0 &&
                    height > 0 &&
                    refreshRateNumerator > 0 &&
                    refreshRateDenominator > 0,
            ) {
                "Known Display metadata must contain dimensions and refresh rate"
            }
        } else {
            require(
                width == 0L &&
                    height == 0L &&
                    refreshRateNumerator == 0L &&
                    refreshRateDenominator == 0L &&
                    originX == 0 &&
                    originY == 0 &&
                    (flags == 0 || onDemand),
            ) {
                "Unknown Display metadata must use the canonical zero representation"
            }
        }
    }

    /**
     * Copy the opaque Display ID used by a subsequent START_SESSION request.
     *
     * @return Independently owned exact 16-byte ID.
     */
    fun copyDisplayId(): ByteArray = retainedDisplayId.clone()

    override fun equals(other: Any?): Boolean =
        other is QuicDisplayTarget &&
            Arrays.equals(retainedDisplayId, other.retainedDisplayId) &&
            label == other.label &&
            width == other.width &&
            height == other.height &&
            refreshRateNumerator == other.refreshRateNumerator &&
            refreshRateDenominator == other.refreshRateDenominator &&
            originX == other.originX &&
            originY == other.originY &&
            flags == other.flags

    override fun hashCode(): Int {
        var result = Arrays.hashCode(retainedDisplayId)
        result = 31 * result + label.hashCode()
        result = 31 * result + width.hashCode()
        result = 31 * result + height.hashCode()
        result = 31 * result + refreshRateNumerator.hashCode()
        result = 31 * result + refreshRateDenominator.hashCode()
        result = 31 * result + originX
        result = 31 * result + originY
        result = 31 * result + flags
        return result
    }

    override fun toString(): String =
        "QuicDisplayTarget(label=$label, width=$width, height=$height, " +
            "refreshRateNumerator=$refreshRateNumerator, " +
            "refreshRateDenominator=$refreshRateDenominator, originX=$originX, " +
            "originY=$originY, flags=$flags)"

    companion object {
        /** Exact opaque Display ID byte count. */
        const val DISPLAY_ID_BYTES = 16

        /** Maximum Display label UTF-8 byte count. */
        const val MAXIMUM_LABEL_BYTES = 256

        /** Primary-display flag. */
        const val FLAG_PRIMARY = 0x01

        /** Currently-enabled HDR flag. */
        const val FLAG_HDR_ENABLED = 0x02

        /** Authoritative geometry and refresh metadata flag. */
        const val FLAG_METADATA_KNOWN = 0x04

        const val FLAG_VIRTUAL = 0x08

        /** Mask containing every defined Display flag. */
        const val FLAG_MASK = FLAG_PRIMARY or FLAG_HDR_ENABLED or FLAG_METADATA_KNOWN or FLAG_VIRTUAL

        /** Largest unsigned 32-bit integer represented in a Kotlin Long. */
        private const val UNSIGNED_INT_MAX = 0xffff_ffffL
    }
}

/**
 * Immutable successful protocol-v1 GET_DISPLAY_LIST response.
 *
 * <p>The shared decoder validates the complete frame before constructing this value. This
 * constructor repeats correlation, revision, count, and ordering invariants so alternate codecs
 * cannot inject a weaker snapshot.
 *
 * @constructor Validate and defensively retain one complete Display Catalog snapshot.
 * @param correlationId Echoed positive post-admission Client request correlation.
 * @param catalogRevision Nonzero opaque snapshot revision bits.
 * @param displays Zero to 32 Displays in strict raw Display-ID byte order.
 */
class DisplayCatalogSnapshot @JvmOverloads constructor(
    val correlationId: Long,
    val catalogRevision: Long,
    displays: List<QuicDisplayTarget>,
    val extensionBits: Long = 0,
) {
    private val retainedDisplays: List<QuicDisplayTarget>

    /** Immutable Displays carried by this snapshot. */
    val displays: List<QuicDisplayTarget>
        get() = retainedDisplays

    init {
        require(correlationId >= FIRST_POST_READY_CORRELATION_ID) {
            "correlationId must be greater than reserved IDs 1 and 2"
        }
        require(catalogRevision != 0L) {
            "catalogRevision must be nonzero"
        }
        require(displays.size <= MAXIMUM_DISPLAYS) {
            "displays exceeds the protocol snapshot limit"
        }

        val copied = ArrayList<QuicDisplayTarget>(displays.size)
        var previousId: ByteArray? = null
        for (display in displays) {
            val retained =
                requireNotNull(display) {
                    "displays must not contain null"
                }
            val currentId = retained.copyDisplayId()
            try {
                previousId?.let {
                    require(compareUnsignedBytes(it, currentId) < 0) {
                        "displays must use strict raw Display-ID byte order"
                    }
                }
                copied.add(retained)
            } finally {
                previousId?.let { Arrays.fill(it, 0.toByte()) }
            }
            previousId = currentId
        }
        previousId?.let { Arrays.fill(it, 0.toByte()) }
        retainedDisplays = Collections.unmodifiableList(copied)
    }

    companion object {
        const val EXT_CURSOR = 1L shl 13
        const val EXT_VIRTUAL_DISPLAY = 1L shl 14
        const val EXT_CURSOR_CHANNELS = 1L shl 15
        const val EXT_CAPTURED_POINTER = 1L shl 16
        const val EXT_VIEW_POINTER_DELTA = 1L shl 17
        const val CAPTURE_EXTENSIONS = EXT_CAPTURED_POINTER or EXT_VIEW_POINTER_DELTA
        const val KNOWN_EXTENSIONS = EXT_CURSOR or EXT_VIRTUAL_DISPLAY or EXT_CURSOR_CHANNELS or CAPTURE_EXTENSIONS

        /** First Client request correlation available after proof-first admission. */
        const val FIRST_POST_READY_CORRELATION_ID = 3L

        /** Maximum Displays carried by one snapshot. */
        const val MAXIMUM_DISPLAYS = 32
    }
}
