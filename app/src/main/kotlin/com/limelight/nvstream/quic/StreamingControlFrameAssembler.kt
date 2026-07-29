package com.limelight.nvstream.quic

import java.util.Arrays

/**
 * Validated protocol-v1 Control envelope retained with one complete frame.
 *
 * @property messageType Exact unsigned 16-bit message registry value.
 * @property flags Canonical request, response, error-response, or notification flags.
 * @property payloadLength Declared payload byte count.
 * @property status Canonical protocol-v1 status value.
 * @property correlationId Positive post-READY request correlation.
 */
internal data class StreamingControlEnvelope(
    val messageType: Int,
    val flags: Int,
    val payloadLength: Int,
    val status: Int,
    val correlationId: Long,
) {
    /** Whether this envelope is a request in the sender's independent correlation namespace. */
    val isRequest: Boolean
        get() = flags == REQUEST_FLAGS

    /** Whether this envelope is one successful response. */
    val isSuccessfulResponse: Boolean
        get() = flags == RESPONSE_FLAGS

    /** Whether this envelope is one canonical non-success response. */
    val isErrorResponse: Boolean
        get() = flags == ERROR_RESPONSE_FLAGS

    private companion object {
        const val REQUEST_FLAGS = 0x0000
        const val RESPONSE_FLAGS = 0x0001
        const val ERROR_RESPONSE_FLAGS = 0x0003
    }
}

/**
 * Bounded incremental assembler for the Host-to-Client side of Streaming Control stream zero.
 *
 * <p>The assembler owns one fixed buffer no larger than the negotiated 24-byte envelope plus
 * payload ceiling. It accepts arbitrary fragmentation and any number of coalesced frames without
 * retaining the complete transport callback. Absolute offsets must remain exactly contiguous.
 * Canonical request, response, error-response, and notification tuples are structurally
 * admitted; the connection actor then applies direction, message-registry, and outstanding
 * correlation policy. Unknown flags, invalid status/flag combinations, and zero correlations for
 * request/response tuples fail before a payload is exposed.
 *
 * @param initialOffset Absolute stream-zero offset immediately after Streaming admission.
 * @param maximumPayload Negotiated Host Control payload ceiling.
 */
internal class StreamingControlFrameAssembler(
    initialOffset: Long,
    private val maximumPayload: Int,
) {
    private val frameBuffer: ByteArray
    private var frameSize = 0
    private var expectedFrameSize = UNKNOWN_FRAME_SIZE
    private var currentEnvelope: StreamingControlEnvelope? = null
    private var currentFrameOffset = initialOffset
    private var nextOffset = initialOffset
    private var finished = false

    init {
        require(initialOffset >= 0) {
            "initialOffset must be non-negative"
        }
        require(maximumPayload in 1..MAXIMUM_CONTROL_PAYLOAD_BYTES) {
            "maximumPayload is outside protocol-v1 Control limits"
        }
        frameBuffer = ByteArray(ENVELOPE_BYTES + maximumPayload)
    }

    /**
     * Consume one exact absolute-offset transport fragment.
     *
     * <p>[onFrame] runs synchronously for each complete frame and must not retain [ByteArray]
     * references. The provided frame is independently owned for the duration of the callback and
     * overwritten immediately after it returns.
     *
     * @param offset Absolute stream-zero offset of [data].
     * @param data Contiguous callback bytes.
     * @param fin Whether the Host closed its sending direction after [data].
     * @param onFrame Complete-frame consumer.
     */
    fun accept(
        offset: Long,
        data: ByteArray,
        fin: Boolean,
        onFrame: (Long, StreamingControlEnvelope, ByteArray) -> Unit,
    ) {
        check(!finished) {
            "Control data arrived after FIN"
        }
        require(offset == nextOffset) {
            "Control stream contains a gap, overlap, or replay"
        }
        require(data.isNotEmpty() || fin) {
            "Empty Control callback without FIN is not canonical"
        }
        require(data.size.toLong() <= Long.MAX_VALUE - nextOffset) {
            "Control stream absolute offset overflow"
        }

        var sourceOffset = 0
        while (sourceOffset < data.size) {
            if (frameSize == 0) {
                currentFrameOffset = nextOffset + sourceOffset
            }

            val targetSize =
                if (expectedFrameSize == UNKNOWN_FRAME_SIZE) {
                    ENVELOPE_BYTES
                } else {
                    expectedFrameSize
                }
            val copied = minOf(data.size - sourceOffset, targetSize - frameSize)
            check(copied > 0) {
                "Control assembler made no progress"
            }
            System.arraycopy(data, sourceOffset, frameBuffer, frameSize, copied)
            frameSize += copied
            sourceOffset += copied

            if (frameSize == ENVELOPE_BYTES &&
                expectedFrameSize == UNKNOWN_FRAME_SIZE
            ) {
                val envelope = decodeEnvelope(frameBuffer, maximumPayload)
                currentEnvelope = envelope
                expectedFrameSize = ENVELOPE_BYTES + envelope.payloadLength
            }

            if (frameSize == expectedFrameSize) {
                val envelope =
                    checkNotNull(currentEnvelope) {
                        "Complete Control frame has no decoded envelope"
                    }
                val completeFrame = frameBuffer.copyOf(expectedFrameSize)
                Arrays.fill(frameBuffer, 0, expectedFrameSize, 0.toByte())
                frameSize = 0
                expectedFrameSize = UNKNOWN_FRAME_SIZE
                currentEnvelope = null
                try {
                    onFrame(currentFrameOffset, envelope, completeFrame)
                } finally {
                    Arrays.fill(completeFrame, 0.toByte())
                }
            }
        }
        nextOffset += data.size

        if (fin) {
            check(frameSize == 0) {
                "Control FIN split an incomplete frame"
            }
            finished = true
        }
    }

    /**
     * Overwrite all retained partial-frame bytes and reject future input.
     */
    fun clear() {
        Arrays.fill(frameBuffer, 0.toByte())
        frameSize = 0
        expectedFrameSize = UNKNOWN_FRAME_SIZE
        currentEnvelope = null
        finished = true
    }

    private companion object {
        const val ENVELOPE_BYTES = 24
        const val MAXIMUM_CONTROL_PAYLOAD_BYTES = 65_536
        const val MESSAGE_MAGIC = 0x53514d31
        const val REQUEST_FLAGS = 0x0000
        const val RESPONSE_FLAGS = 0x0001
        const val ERROR_RESPONSE_FLAGS = 0x0003
        const val NOTIFICATION_FLAGS = 0x0004
        const val STATUS_OK = 0
        const val LAST_ERROR_STATUS = 13
        const val UNKNOWN_FRAME_SIZE = -1

        /**
         * Decode the fixed response header needed to establish one bounded frame.
         *
         * @param header Buffer containing at least one complete envelope.
         * @param maximumPayload Negotiated Control payload ceiling.
         * @return Strict successful-response envelope.
         */
        fun decodeEnvelope(
            header: ByteArray,
            maximumPayload: Int,
        ): StreamingControlEnvelope {
            check(header.size >= ENVELOPE_BYTES) {
                "Control envelope is truncated"
            }
            val magic = readInt(header, 0)
            val messageType = readUnsignedShort(header, 4)
            val flags = readUnsignedShort(header, 6)
            val payloadLength = readInt(header, 8)
            val status = readInt(header, 12)
            val correlationId = readLong(header, 16)
            check(magic == MESSAGE_MAGIC) {
                "Control envelope magic is invalid"
            }
            check(payloadLength in 0..maximumPayload) {
                "Control envelope payload exceeds the negotiated limit"
            }
            val canonicalTuple =
                when (flags) {
                    REQUEST_FLAGS,
                    RESPONSE_FLAGS,
                    -> {
                        status == STATUS_OK && correlationId != 0L
                    }

                    ERROR_RESPONSE_FLAGS -> {
                        status in (STATUS_OK + 1)..LAST_ERROR_STATUS &&
                            correlationId != 0L
                    }

                    NOTIFICATION_FLAGS -> {
                        status == STATUS_OK && correlationId == 0L
                    }

                    else -> {
                        false
                    }
                }
            check(canonicalTuple) {
                "Control envelope flags, status, and correlation are not canonical"
            }
            return StreamingControlEnvelope(
                messageType,
                flags,
                payloadLength,
                status,
                correlationId,
            )
        }

        private fun readUnsignedShort(
            bytes: ByteArray,
            offset: Int,
        ): Int =
            ((bytes[offset].toInt() and 0xff) shl 8) or
                (bytes[offset + 1].toInt() and 0xff)

        private fun readInt(
            bytes: ByteArray,
            offset: Int,
        ): Int =
            ((bytes[offset].toInt() and 0xff) shl 24) or
                ((bytes[offset + 1].toInt() and 0xff) shl 16) or
                ((bytes[offset + 2].toInt() and 0xff) shl 8) or
                (bytes[offset + 3].toInt() and 0xff)

        private fun readLong(
            bytes: ByteArray,
            offset: Int,
        ): Long =
            ((bytes[offset].toLong() and 0xffL) shl 56) or
                ((bytes[offset + 1].toLong() and 0xffL) shl 48) or
                ((bytes[offset + 2].toLong() and 0xffL) shl 40) or
                ((bytes[offset + 3].toLong() and 0xffL) shl 32) or
                ((bytes[offset + 4].toLong() and 0xffL) shl 24) or
                ((bytes[offset + 5].toLong() and 0xffL) shl 16) or
                ((bytes[offset + 6].toLong() and 0xffL) shl 8) or
                (bytes[offset + 7].toLong() and 0xffL)
    }
}
