package com.limelight.nvstream.quic.video

import java.nio.ByteBuffer

/**
 * Stable MediaCodec input categories derived from one complete H.264 access unit.
 */
internal enum class DirectDisplayH264InputKind {
    /**
     * Sequence and picture parameter sets submitted independently with the codec-config flag.
     */
    CODEC_CONFIGURATION,

    /**
     * Complete picture data submitted with the access unit's negotiated key-frame disposition.
     */
    PICTURE,
}

/**
 * One bounded, zero-copy MediaCodec input plan.
 *
 * <p>The byte ranges refer to the pipeline-owned access unit. They retain every Annex-B start
 * code and preserve source order, but do not retain or duplicate the encoded bytes.
 *
 * @property kind MediaCodec input category.
 * @property byteCount Exact number of bytes copied by [copyTo].
 * @param ranges Ordered nonempty source ranges.
 */
internal class DirectDisplayH264InputPlan private constructor(
    val kind: DirectDisplayH264InputKind,
    private val ranges: List<DirectDisplayH264ByteRange>,
    val byteCount: Int,
) {
    /**
     * Copy the planned ranges into one already-cleared MediaCodec input buffer.
     *
     * @param source Pipeline-owned complete Annex-B access unit.
     * @param target MediaCodec-owned input buffer with at least [byteCount] remaining bytes.
     */
    fun copyTo(
        source: ByteArray,
        target: ByteBuffer,
    ) {
        require(target.remaining() >= byteCount) {
            "target cannot hold the planned H.264 input"
        }
        ranges.forEach { range ->
            check(
                range.offset >= 0 &&
                    range.length > 0 &&
                    range.offset <= source.size - range.length,
            ) {
                "planned H.264 range is outside its source access unit"
            }
            target.put(source, range.offset, range.length)
        }
    }

    companion object {
        /**
         * Freeze one validated range set.
         *
         * @param kind MediaCodec input category.
         * @param ranges Ordered validated source ranges.
         * @param byteCount Exact aggregate range size.
         * @return Immutable zero-copy input plan.
         */
        internal fun create(
            kind: DirectDisplayH264InputKind,
            ranges: List<DirectDisplayH264ByteRange>,
            byteCount: Int,
        ): DirectDisplayH264InputPlan {
            require(ranges.isNotEmpty()) {
                "an H.264 input plan requires at least one range"
            }
            require(byteCount > 0) {
                "an H.264 input plan requires bytes"
            }
            return DirectDisplayH264InputPlan(kind, ranges.toList(), byteCount)
        }
    }
}

/**
 * One byte range inside a pipeline-owned H.264 access unit.
 *
 * @property offset Zero-based inclusive source offset.
 * @property length Positive range length.
 */
internal data class DirectDisplayH264ByteRange(
    val offset: Int,
    val length: Int,
)

/**
 * Strict parsed submission plan for one complete H.264 access unit.
 *
 * @property codecConfiguration Parameter-set input required before a key picture, when present.
 * @property picture Complete non-configuration picture input.
 */
internal data class DirectDisplayH264AccessUnitPlan(
    val codecConfiguration: DirectDisplayH264InputPlan?,
    val picture: DirectDisplayH264InputPlan,
)

/**
 * Signals a malformed or self-contradictory direct-display H.264 access unit.
 *
 * @param message Non-sensitive structural failure detail.
 */
internal class DirectDisplayH264AccessUnitException(
    message: String,
) : IllegalArgumentException(message)

/**
 * Bounded Android-free parser for complete H.264 Annex-B access units.
 *
 * <p>Parsing is linear in the already bounded access-unit size and retains at most
 * [maximumNalUnits] small range descriptors. Key frames must contain SPS, PPS, and at least one
 * IDR slice. Prediction frames must contain picture data and cannot smuggle parameter sets or IDR
 * slices under a non-key transport flag. Unsupported or reserved NAL-unit types fail closed.
 *
 * @param maximumNalUnits Maximum NAL units retained in one parse.
 */
internal class DirectDisplayH264AccessUnitParser(
    private val maximumNalUnits: Int = DEFAULT_MAXIMUM_NAL_UNITS,
) {
    init {
        require(maximumNalUnits in 1..HARD_MAXIMUM_NAL_UNITS) {
            "maximumNalUnits must be between 1 and $HARD_MAXIMUM_NAL_UNITS"
        }
    }

    /**
     * Parse one frame into independent codec-configuration and picture inputs.
     *
     * @param frame Pipeline-owned complete access unit and trusted transport metadata.
     * @return Strict bounded submission plan referring to [DirectDisplayVideoFrame.bytes].
     * @throws DirectDisplayH264AccessUnitException When framing or key metadata is malformed.
     */
    fun parse(frame: DirectDisplayVideoFrame): DirectDisplayH264AccessUnitPlan {
        val bytes = frame.bytes
        val firstStartCode =
            startCodeAt(bytes, 0)
                ?: malformed("access unit does not begin with an Annex-B start code")
        val configurationRanges = ArrayList<DirectDisplayH264ByteRange>()
        val pictureRanges = ArrayList<DirectDisplayH264ByteRange>()
        var configurationBytes = 0
        var pictureBytes = 0
        var nalUnitCount = 0
        var sawSequenceParameterSet = false
        var sawPictureParameterSet = false
        var sawIdrSlice = false
        var sawNonIdrSlice = false
        var current = firstStartCode

        while (true) {
            if (nalUnitCount == maximumNalUnits) {
                malformed("access unit exceeds the NAL-unit limit")
            }
            val headerOffset = current.offset + current.length
            if (headerOffset >= bytes.size) {
                malformed("Annex-B start code is not followed by a NAL-unit header")
            }
            val header = bytes[headerOffset].toInt() and 0xff
            if (header and FORBIDDEN_ZERO_BIT != 0) {
                malformed("NAL-unit forbidden_zero_bit is set")
            }
            val nalUnitType = header and NAL_UNIT_TYPE_MASK
            if (nalUnitType !in MINIMUM_SUPPORTED_NAL_UNIT_TYPE..MAXIMUM_SUPPORTED_NAL_UNIT_TYPE) {
                malformed("NAL-unit type is reserved or unsupported")
            }

            val next = findStartCode(bytes, headerOffset + 1)
            val end = next?.offset ?: bytes.size
            val range = DirectDisplayH264ByteRange(current.offset, end - current.offset)
            if (range.length <= current.length) {
                malformed("NAL unit does not contain a header")
            }
            nalUnitCount++

            if (isCodecConfiguration(nalUnitType)) {
                configurationRanges.add(range)
                configurationBytes = checkedAdd(configurationBytes, range.length)
                sawSequenceParameterSet =
                    sawSequenceParameterSet || nalUnitType == NAL_UNIT_TYPE_SPS
                sawPictureParameterSet =
                    sawPictureParameterSet || nalUnitType == NAL_UNIT_TYPE_PPS
            } else {
                pictureRanges.add(range)
                pictureBytes = checkedAdd(pictureBytes, range.length)
                sawIdrSlice = sawIdrSlice || nalUnitType == NAL_UNIT_TYPE_IDR_SLICE
                sawNonIdrSlice =
                    sawNonIdrSlice ||
                    nalUnitType in
                    NAL_UNIT_TYPE_NON_IDR_SLICE..NAL_UNIT_TYPE_DATA_PARTITION_C
            }

            if (next == null) {
                break
            }
            current = next
        }

        if (pictureRanges.isEmpty() || (!sawIdrSlice && !sawNonIdrSlice)) {
            malformed("access unit does not contain picture data")
        }
        if (frame.keyFrame) {
            if (!sawIdrSlice || sawNonIdrSlice) {
                malformed("key-frame flag does not describe an independent IDR picture")
            }
            if (!sawSequenceParameterSet || !sawPictureParameterSet) {
                malformed("IDR access unit does not contain SPS and PPS")
            }
        } else {
            if (sawIdrSlice || configurationRanges.isNotEmpty()) {
                malformed("prediction access unit contradicts its non-key transport flag")
            }
        }

        val codecConfiguration =
            if (configurationRanges.isEmpty()) {
                null
            } else {
                DirectDisplayH264InputPlan.create(
                    DirectDisplayH264InputKind.CODEC_CONFIGURATION,
                    configurationRanges,
                    configurationBytes,
                )
            }
        return DirectDisplayH264AccessUnitPlan(
            codecConfiguration,
            DirectDisplayH264InputPlan.create(
                DirectDisplayH264InputKind.PICTURE,
                pictureRanges,
                pictureBytes,
            ),
        )
    }

    /**
     * Find the next canonical three- or four-byte Annex-B start code.
     *
     * @param bytes Complete source access unit.
     * @param from Inclusive scan offset.
     * @return Next start-code location, or `null`.
     */
    private fun findStartCode(
        bytes: ByteArray,
        from: Int,
    ): DirectDisplayH264StartCode? {
        var offset = from
        while (offset <= bytes.size - THREE_BYTE_START_CODE_BYTES) {
            val found = startCodeAt(bytes, offset)
            if (found != null) {
                return found
            }
            offset++
        }
        return null
    }

    /**
     * Recognize a start code at one exact offset, preferring the four-byte form.
     *
     * @param bytes Complete source access unit.
     * @param offset Exact candidate offset.
     * @return Recognized start code, or `null`.
     */
    private fun startCodeAt(
        bytes: ByteArray,
        offset: Int,
    ): DirectDisplayH264StartCode? {
        if (
            offset < 0 ||
            offset > bytes.size - THREE_BYTE_START_CODE_BYTES ||
            bytes[offset] != 0.toByte() ||
            bytes[offset + 1] != 0.toByte()
        ) {
            return null
        }
        if (
            offset <= bytes.size - FOUR_BYTE_START_CODE_BYTES &&
            bytes[offset + 2] == 0.toByte() &&
            bytes[offset + 3] == 1.toByte()
        ) {
            return DirectDisplayH264StartCode(offset, FOUR_BYTE_START_CODE_BYTES)
        }
        return if (bytes[offset + 2] == 1.toByte()) {
            DirectDisplayH264StartCode(offset, THREE_BYTE_START_CODE_BYTES)
        } else {
            null
        }
    }

    /**
     * Add one bounded byte count without accepting integer overflow.
     *
     * @param current Current aggregate.
     * @param additional Positive range length.
     * @return Exact sum.
     */
    private fun checkedAdd(
        current: Int,
        additional: Int,
    ): Int {
        if (additional <= 0 || current > Int.MAX_VALUE - additional) {
            malformed("access-unit byte accounting overflowed")
        }
        return current + additional
    }

    /**
     * Throw one stable structural exception.
     *
     * @param detail Non-sensitive failure detail.
     * @return Nothing.
     */
    private fun malformed(detail: String): Nothing {
        throw DirectDisplayH264AccessUnitException(detail)
    }

    companion object {
        /** Default retained NAL-unit descriptor limit for one bounded access unit. */
        const val DEFAULT_MAXIMUM_NAL_UNITS = 256

        /** Hard constructor limit preventing a caller from weakening bounded-memory policy. */
        const val HARD_MAXIMUM_NAL_UNITS = 256

        private const val THREE_BYTE_START_CODE_BYTES = 3
        private const val FOUR_BYTE_START_CODE_BYTES = 4
        private const val FORBIDDEN_ZERO_BIT = 0x80
        private const val NAL_UNIT_TYPE_MASK = 0x1f
        private const val MINIMUM_SUPPORTED_NAL_UNIT_TYPE = 1
        private const val MAXIMUM_SUPPORTED_NAL_UNIT_TYPE = 23
        private const val NAL_UNIT_TYPE_NON_IDR_SLICE = 1
        private const val NAL_UNIT_TYPE_DATA_PARTITION_C = 4
        private const val NAL_UNIT_TYPE_IDR_SLICE = 5
        private const val NAL_UNIT_TYPE_SPS = 7
        private const val NAL_UNIT_TYPE_PPS = 8
        private const val NAL_UNIT_TYPE_SPS_EXTENSION = 13
        private const val NAL_UNIT_TYPE_SUBSET_SPS = 15

        /**
         * Return whether one supported NAL unit belongs in the independent codec-config input.
         *
         * @param nalUnitType Valid H.264 NAL-unit type.
         * @return Whether the complete NAL unit is codec configuration.
         */
        private fun isCodecConfiguration(nalUnitType: Int): Boolean =
            nalUnitType == NAL_UNIT_TYPE_SPS ||
                nalUnitType == NAL_UNIT_TYPE_PPS ||
                nalUnitType == NAL_UNIT_TYPE_SPS_EXTENSION ||
                nalUnitType == NAL_UNIT_TYPE_SUBSET_SPS
    }
}

/**
 * One recognized Annex-B start code.
 *
 * @property offset Zero-based start offset.
 * @property length Three or four bytes.
 */
private data class DirectDisplayH264StartCode(
    val offset: Int,
    val length: Int,
)

/**
 * Android-free retry state for a frame that may require two MediaCodec inputs.
 *
 * <p>The planner retains only one pipeline-owned frame reference and its bounded range plan. A
 * codec-input shortage returns the same immutable input on retry. Completion or [reset] releases
 * every reference without clearing bytes owned by the surrounding pipeline.
 *
 * @param parser Strict bounded Annex-B parser.
 */
internal class DirectDisplayH264SubmissionPlanner(
    private val parser: DirectDisplayH264AccessUnitParser =
        DirectDisplayH264AccessUnitParser(),
) {
    private var frame: DirectDisplayVideoFrame? = null
    private var plan: DirectDisplayH264AccessUnitPlan? = null
    private var awaitingPicture = false

    /**
     * Return the exact next MediaCodec input for [candidate].
     *
     * @param candidate Sole pipeline-owned in-flight frame.
     * @return Codec configuration first when present, otherwise picture data.
     * @throws DirectDisplayH264AccessUnitException On malformed bytes or ownership mismatch.
     */
    fun nextInput(candidate: DirectDisplayVideoFrame): DirectDisplayH264InputPlan {
        val currentFrame = frame
        if (currentFrame == null) {
            val parsed = parser.parse(candidate)
            frame = candidate
            plan = parsed
            awaitingPicture = parsed.codecConfiguration == null
        } else if (currentFrame !== candidate) {
            throw DirectDisplayH264AccessUnitException(
                "a different frame replaced an incomplete MediaCodec submission",
            )
        }
        val currentPlan =
            plan
                ?: throw DirectDisplayH264AccessUnitException(
                    "MediaCodec submission plan is unavailable",
                )
        return if (awaitingPicture) {
            currentPlan.picture
        } else {
            currentPlan.codecConfiguration
                ?: throw DirectDisplayH264AccessUnitException(
                    "MediaCodec codec-configuration plan is unavailable",
                )
        }
    }

    /**
     * Commit one successfully queued MediaCodec input.
     *
     * @param candidate Exact in-flight frame supplied to [nextInput].
     * @param input Exact plan returned by [nextInput].
     * @return Whether picture data was queued and the frame is complete.
     */
    fun inputQueued(
        candidate: DirectDisplayVideoFrame,
        input: DirectDisplayH264InputPlan,
    ): Boolean {
        val currentPlan = plan
        if (frame !== candidate || currentPlan == null) {
            throw DirectDisplayH264AccessUnitException(
                "MediaCodec accepted input without a matching frame plan",
            )
        }
        val expected =
            if (awaitingPicture) {
                currentPlan.picture
            } else {
                currentPlan.codecConfiguration
            }
        if (input !== expected) {
            throw DirectDisplayH264AccessUnitException(
                "MediaCodec accepted input outside the active frame plan",
            )
        }
        if (input.kind == DirectDisplayH264InputKind.CODEC_CONFIGURATION) {
            awaitingPicture = true
            return false
        }
        reset()
        return true
    }

    /**
     * Drop retry state after flush, terminal failure, or close.
     */
    fun reset() {
        frame = null
        plan = null
        awaitingPicture = false
    }
}
