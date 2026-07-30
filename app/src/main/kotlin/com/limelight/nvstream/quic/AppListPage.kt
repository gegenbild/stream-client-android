package com.limelight.nvstream.quic

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.Collections

/**
 * Defined non-success protocol-v1 status carried by a canonical error response.
 *
 * @property wireValue Exact unsigned status registry value.
 */
enum class ProtocolV1FailureStatus(
    val wireValue: Int,
) {
    /** A complete request failed field validation. */
    INVALID_MESSAGE(1),

    /** The message, field, or required feature is unsupported. */
    UNSUPPORTED_MESSAGE(2),

    /** The operation is invalid in the current Host state. */
    INVALID_STATE(3),

    /** No enabled Principal authenticates the request. */
    UNAUTHENTICATED(4),

    /** The current Principal lacks the required ACL permission. */
    PERMISSION_DENIED(5),

    /** The requested object does not exist. */
    NOT_FOUND(6),

    /** A catalog or application state changed during the operation. */
    CONFLICT(7),

    /** A bounded Host resource is unavailable. */
    RESOURCE_EXHAUSTED(8),

    /** The Host rate-limited the operation. */
    RATE_LIMITED(9),

    /** The requested configuration is unsupported. */
    UNSUPPORTED_CONFIG(10),

    /** The request names an inactive media epoch. */
    STALE_EPOCH(11),

    /** The Host failed without a safe public detail. */
    INTERNAL(12),

    /** The Host or connection is draining. */
    SHUTTING_DOWN(13),
    ;

    internal companion object {
        /**
         * Resolve one already structurally validated nonzero wire status.
         *
         * @param wireValue Candidate protocol status.
         * @return Typed status, or `null` when undefined.
         */
        fun fromWireValue(wireValue: Int): ProtocolV1FailureStatus? = entries.firstOrNull { it.wireValue == wireValue }
    }
}

/**
 * Immutable application record returned by protocol-v1 GET_APP_LIST.
 *
 * <p>Text is accepted as canonical UTF-8 bytes so JNI never relies on modified UTF-8. The
 * optional icon digest is defensively retained and is not an asset download or a legacy
 * Moonlight application record.
 *
 * @constructor Validate and retain one catalog application.
 * @param applicationIdUtf8 Canonical 1-128 byte application identifier.
 * @param displayNameUtf8 Canonical 1-256 byte user-visible name.
 * @param iconAssetSha256 Optional exact 32-byte icon asset digest.
 */
class QuicApplication(
    applicationIdUtf8: ByteArray,
    displayNameUtf8: ByteArray,
    iconAssetSha256: ByteArray?,
) {
    private val retainedApplicationIdUtf8 = applicationIdUtf8.clone()
    private val retainedIconAssetSha256 = iconAssetSha256?.clone()

    /** Immutable decoded application identifier. */
    val applicationId: String =
        decodeCanonicalUtf8(
            retainedApplicationIdUtf8,
            MAXIMUM_APPLICATION_ID_BYTES,
            "applicationIdUtf8",
        )

    /** Immutable decoded user-visible application name. */
    val displayName: String =
        decodeCanonicalUtf8(
            displayNameUtf8,
            MAXIMUM_DISPLAY_NAME_BYTES,
            "displayNameUtf8",
        )

    /** Whether this record contains an icon asset digest. */
    val hasIconAsset: Boolean
        get() = retainedIconAssetSha256 != null

    init {
        require(
            retainedIconAssetSha256 == null ||
                retainedIconAssetSha256.size == ICON_ASSET_SHA256_BYTES,
        ) {
            "iconAssetSha256 must be absent or exactly $ICON_ASSET_SHA256_BYTES bytes"
        }
    }

    /**
     * Copy the optional icon asset digest.
     *
     * @return Independent 32-byte digest, or `null` when the Host omitted it.
     */
    fun copyIconAssetSha256(): ByteArray? = retainedIconAssetSha256?.clone()

    /**
     * Copy the canonical application-ID bytes for protocol ordering checks.
     *
     * @return Independently owned canonical UTF-8 identifier.
     */
    internal fun copyApplicationIdUtf8(): ByteArray = retainedApplicationIdUtf8.clone()

    override fun equals(other: Any?): Boolean =
        other is QuicApplication &&
            applicationId == other.applicationId &&
            displayName == other.displayName &&
            Arrays.equals(retainedIconAssetSha256, other.retainedIconAssetSha256)

    override fun hashCode(): Int {
        var result = applicationId.hashCode()
        result = 31 * result + displayName.hashCode()
        result = 31 * result + Arrays.hashCode(retainedIconAssetSha256)
        return result
    }

    override fun toString(): String =
        "QuicApplication(applicationId=$applicationId, displayName=$displayName, " +
            "hasIconAsset=$hasIconAsset)"

    companion object {
        /** Maximum application-identifier UTF-8 byte count. */
        const val MAXIMUM_APPLICATION_ID_BYTES = 128

        /** Maximum application display-name UTF-8 byte count. */
        const val MAXIMUM_DISPLAY_NAME_BYTES = 256

        /** Exact SHA-256 icon asset digest byte count. */
        const val ICON_ASSET_SHA256_BYTES = 32
    }
}

/**
 * Immutable successful protocol-v1 GET_APP_LIST response page.
 *
 * <p>The shared native decoder validates the complete frame before constructing this value. This
 * constructor repeats correlation, count, ordering, and cursor invariants so test or alternate
 * codec implementations cannot inject a weaker page.
 *
 * @constructor Validate and defensively retain one response page.
 * @param correlationId Echoed positive post-admission Client request correlation.
 * @param applications Zero to 128 applications in strict raw application-ID byte order; an empty
 * list is valid only for a final page.
 * @param nextCursor Optional exact 16-byte opaque continuation cursor.
 */
class AppListPage(
    val correlationId: Long,
    applications: List<QuicApplication>,
    nextCursor: ByteArray?,
) {
    private val retainedApplications: List<QuicApplication>
    private val retainedNextCursor = nextCursor?.clone()

    /** Immutable applications carried by this page. */
    val applications: List<QuicApplication>
        get() = retainedApplications

    /** Whether the Host advertised another catalog page. */
    val hasNextPage: Boolean
        get() = retainedNextCursor != null

    init {
        require(correlationId >= FIRST_POST_READY_CORRELATION_ID) {
            "correlationId must be greater than reserved IDs 1 and 2"
        }
        require(applications.size <= MAXIMUM_APPLICATIONS_PER_PAGE) {
            "applications exceeds the protocol page limit"
        }
        require(retainedNextCursor == null || retainedNextCursor.size == CURSOR_BYTES) {
            "nextCursor must be absent or exactly $CURSOR_BYTES bytes"
        }
        require(retainedNextCursor == null || applications.isNotEmpty()) {
            "a non-final page must contain at least one application"
        }

        val copied = ArrayList<QuicApplication>(applications.size)
        var previousId: ByteArray? = null
        for (application in applications) {
            val retained =
                requireNotNull(application) {
                    "applications must not contain null"
                }
            val currentId = retained.copyApplicationIdUtf8()
            try {
                previousId?.let {
                    require(compareUnsignedBytes(it, currentId) < 0) {
                        "applications must use strict raw application-ID byte order"
                    }
                }
                copied.add(retained)
            } finally {
                previousId?.let { Arrays.fill(it, 0.toByte()) }
            }
            previousId = currentId
        }
        previousId?.let { Arrays.fill(it, 0.toByte()) }
        retainedApplications = Collections.unmodifiableList(copied)
    }

    /**
     * Copy the opaque continuation cursor.
     *
     * @return Independent 16-byte cursor, or `null` on the final page.
     */
    fun copyNextCursor(): ByteArray? = retainedNextCursor?.clone()

    companion object {
        /** First Client request correlation available after proof-first admission. */
        const val FIRST_POST_READY_CORRELATION_ID = 3L

        /** Exact opaque catalog cursor byte count. */
        const val CURSOR_BYTES = 16

        /** Maximum records carried by one protocol-v1 page. */
        const val MAXIMUM_APPLICATIONS_PER_PAGE = 128

        /** Host default page size when the request omits maximum entries. */
        const val DEFAULT_MAXIMUM_ENTRIES = 64
    }
}

/**
 * Decode canonical nonempty UTF-8 without replacement, NUL, or alternate byte spelling.
 *
 * @param encoded Candidate exact bytes.
 * @param maximumBytes Maximum accepted byte count.
 * @param fieldName Stable field name for validation failures.
 * @return Immutable decoded text.
 */
internal fun decodeCanonicalUtf8(
    encoded: ByteArray,
    maximumBytes: Int,
    fieldName: String,
): String {
    require(encoded.isNotEmpty() && encoded.size <= maximumBytes) {
        "$fieldName is outside protocol limits"
    }
    require(encoded.none { it == 0.toByte() }) {
        "$fieldName contains NUL"
    }
    val decoded =
        try {
            StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(encoded))
                .toString()
        } catch (failure: java.nio.charset.CharacterCodingException) {
            throw IllegalArgumentException("$fieldName is not canonical UTF-8", failure)
        }
    require(decoded.toByteArray(StandardCharsets.UTF_8).contentEquals(encoded)) {
        "$fieldName is not canonical UTF-8"
    }
    return decoded
}

/**
 * Compare two raw byte strings lexicographically as unsigned octets.
 *
 * @param left First identifier.
 * @param right Second identifier.
 * @return Negative, zero, or positive according to raw byte order.
 */
internal fun compareUnsignedBytes(
    left: ByteArray,
    right: ByteArray,
): Int {
    val commonSize = minOf(left.size, right.size)
    for (index in 0 until commonSize) {
        val comparison =
            Integer.compare(
                left[index].toInt() and 0xff,
                right[index].toInt() and 0xff,
            )
        if (comparison != 0) {
            return comparison
        }
    }
    return Integer.compare(left.size, right.size)
}
