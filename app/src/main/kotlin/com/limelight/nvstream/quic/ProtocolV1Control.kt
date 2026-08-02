package com.limelight.nvstream.quic

import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets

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

    /** An identified object or Host state changed during the operation. */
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
