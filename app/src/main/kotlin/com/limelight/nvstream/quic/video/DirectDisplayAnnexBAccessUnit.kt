package com.limelight.nvstream.quic.video

import com.limelight.nvstream.quic.QuicVideoCodec
import java.nio.ByteBuffer

/**
 * Stable MediaCodec input categories derived from one complete Annex-B access unit.
 */
internal enum class DirectDisplayAnnexBInputKind {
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
internal class DirectDisplayAnnexBInputPlan private constructor(
    val kind: DirectDisplayAnnexBInputKind,
    private val ranges: List<DirectDisplayAnnexBByteRange>,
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
            kind: DirectDisplayAnnexBInputKind,
            ranges: List<DirectDisplayAnnexBByteRange>,
            byteCount: Int,
        ): DirectDisplayAnnexBInputPlan {
            require(ranges.isNotEmpty()) {
                "an H.264 input plan requires at least one range"
            }
            require(byteCount > 0) {
                "an H.264 input plan requires bytes"
            }
            return DirectDisplayAnnexBInputPlan(kind, ranges.toList(), byteCount)
        }
    }
}

/**
 * One byte range inside a pipeline-owned Annex-B access unit.
 *
 * @property offset Zero-based inclusive source offset.
 * @property length Positive range length.
 */
internal data class DirectDisplayAnnexBByteRange(
    val offset: Int,
    val length: Int,
)

/**
 * Strict parsed submission plan for one complete Annex-B access unit.
 *
 * @property codecConfiguration Parameter-set input required before a key picture, when present.
 * @property picture Complete non-configuration picture input.
 */
internal data class DirectDisplayAnnexBAccessUnitPlan(
    val codecConfiguration: DirectDisplayAnnexBInputPlan?,
    val picture: DirectDisplayAnnexBInputPlan,
)

/**
 * Signals a malformed or self-contradictory direct-display AVC/HEVC access unit.
 *
 * @param message Non-sensitive structural failure detail.
 */
internal class DirectDisplayAnnexBAccessUnitException(
    message: String,
) : IllegalArgumentException(message)

/**
 * Bounded Android-free parser for complete AVC or HEVC Annex-B access units.
 *
 * <p>Parsing is linear in the already bounded access-unit size and retains at most
 * [maximumNalUnits] small range descriptors. Key frames must contain SPS, PPS, and at least one
 * IDR slice. Prediction frames must contain picture data and cannot smuggle parameter sets or IDR
 * slices under a non-key transport flag. Unsupported or reserved NAL-unit types fail closed.
 *
 * @param maximumNalUnits Maximum NAL units retained in one parse.
 */
internal class DirectDisplayAnnexBAccessUnitParser(
    private val maximumNalUnits: Int = DEFAULT_MAXIMUM_NAL_UNITS,
    private val codec: QuicVideoCodec = QuicVideoCodec.H264,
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
     * @throws DirectDisplayAnnexBAccessUnitException When framing or key metadata is malformed.
     */
    fun parse(frame: DirectDisplayVideoFrame): DirectDisplayAnnexBAccessUnitPlan {
        val bytes = frame.bytes
        val firstStartCode =
            startCodeAt(bytes, 0)
                ?: malformed("access unit does not begin with an Annex-B start code")
        val configurationRanges = ArrayList<DirectDisplayAnnexBByteRange>()
        val pictureRanges = ArrayList<DirectDisplayAnnexBByteRange>()
        var configurationBytes = 0
        var pictureBytes = 0
        var nalUnitCount = 0
        var sawVideoParameterSet = false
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
            val next = findStartCode(bytes, headerOffset + 1)
            val end = next?.offset ?: bytes.size
            val kind = classifyNal(bytes, headerOffset, end)
            val range = DirectDisplayAnnexBByteRange(current.offset, end - current.offset)
            nalUnitCount++

            if (kind.isConfiguration) {
                configurationRanges.add(range)
                configurationBytes = checkedAdd(configurationBytes, range.length)
                sawVideoParameterSet = sawVideoParameterSet || kind == NalKind.VPS
                sawSequenceParameterSet = sawSequenceParameterSet || kind == NalKind.SPS
                sawPictureParameterSet = sawPictureParameterSet || kind == NalKind.PPS
            } else {
                pictureRanges.add(range)
                pictureBytes = checkedAdd(pictureBytes, range.length)
                sawIdrSlice = sawIdrSlice || kind == NalKind.IDR
                sawNonIdrSlice = sawNonIdrSlice || kind == NalKind.PREDICTION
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
            if (codec == QuicVideoCodec.HEVC && !sawVideoParameterSet) {
                malformed("HEVC IDR access unit does not contain VPS")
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
                DirectDisplayAnnexBInputPlan.create(
                    DirectDisplayAnnexBInputKind.CODEC_CONFIGURATION,
                    configurationRanges,
                    configurationBytes,
                )
            }
        return DirectDisplayAnnexBAccessUnitPlan(
            codecConfiguration,
            DirectDisplayAnnexBInputPlan.create(
                DirectDisplayAnnexBInputKind.PICTURE,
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
    ): DirectDisplayAnnexBStartCode? {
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
    ): DirectDisplayAnnexBStartCode? {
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
            return DirectDisplayAnnexBStartCode(offset, FOUR_BYTE_START_CODE_BYTES)
        }
        return if (bytes[offset + 2] == 1.toByte()) {
            DirectDisplayAnnexBStartCode(offset, THREE_BYTE_START_CODE_BYTES)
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
        throw DirectDisplayAnnexBAccessUnitException(detail)
    }

    private enum class NalKind(val isConfiguration: Boolean = false) {
        VPS(true), SPS(true), PPS(true), CONFIG_EXTENSION(true), IDR, PREDICTION, AUXILIARY,
    }

    private fun classifyNal(bytes: ByteArray, header: Int, end: Int): NalKind {
        val first = bytes[header].toInt() and 0xff
        if (first and 0x80 != 0) malformed("NAL-unit forbidden_zero_bit is set")
        return when (codec) {
            QuicVideoCodec.H264 -> when (first and 0x1f) {
                in 1..4 -> NalKind.PREDICTION
                5 -> NalKind.IDR
                7 -> NalKind.SPS
                8 -> NalKind.PPS
                13, 15 -> NalKind.CONFIG_EXTENSION
                in 6..23 -> NalKind.AUXILIARY
                else -> malformed("reserved or unsupported AVC NAL-unit type")
            }
            QuicVideoCodec.HEVC -> {
                if (end - header <= 2) malformed("truncated HEVC NAL unit")
                val second = bytes[header + 1].toInt() and 0xff
                if (first and 1 != 0 || second and 0xf8 != 0 || second and 7 == 0) {
                    malformed("invalid HEVC layer or temporal ID")
                }
                when (first shr 1) {
                    in 0..9 -> NalKind.PREDICTION
                    19, 20 -> NalKind.IDR // IDR_W_RADL and IDR_N_LP
                    32 -> NalKind.VPS
                    33 -> NalKind.SPS
                    34 -> NalKind.PPS
                    in 35..40 -> NalKind.AUXILIARY // AUD, EOS, EOB, filler and SEI
                    else -> malformed("unsupported HEVC NAL-unit type")
                }
            }
            else -> malformed("unsupported Annex-B codec")
        }
    }

    companion object {
        const val DEFAULT_MAXIMUM_NAL_UNITS = 256
        const val HARD_MAXIMUM_NAL_UNITS = 256
        private const val THREE_BYTE_START_CODE_BYTES = 3
        private const val FOUR_BYTE_START_CODE_BYTES = 4
    }
}

/**
 * One recognized Annex-B start code.
 *
 * @property offset Zero-based start offset.
 * @property length Three or four bytes.
 */
private data class DirectDisplayAnnexBStartCode(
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
internal class DirectDisplayAnnexBSubmissionPlanner(
    private val parser: DirectDisplayAnnexBAccessUnitParser =
        DirectDisplayAnnexBAccessUnitParser(),
) {
    private var frame: DirectDisplayVideoFrame? = null
    private var plan: DirectDisplayAnnexBAccessUnitPlan? = null
    private var awaitingPicture = false

    /**
     * Return the exact next MediaCodec input for [candidate].
     *
     * @param candidate Sole pipeline-owned in-flight frame.
     * @return Codec configuration first when present, otherwise picture data.
     * @throws DirectDisplayAnnexBAccessUnitException On malformed bytes or ownership mismatch.
     */
    fun nextInput(candidate: DirectDisplayVideoFrame): DirectDisplayAnnexBInputPlan {
        val currentFrame = frame
        if (currentFrame == null) {
            val parsed = parser.parse(candidate)
            frame = candidate
            plan = parsed
            awaitingPicture = parsed.codecConfiguration == null
        } else if (currentFrame !== candidate) {
            throw DirectDisplayAnnexBAccessUnitException(
                "a different frame replaced an incomplete MediaCodec submission",
            )
        }
        val currentPlan =
            plan
                ?: throw DirectDisplayAnnexBAccessUnitException(
                    "MediaCodec submission plan is unavailable",
                )
        return if (awaitingPicture) {
            currentPlan.picture
        } else {
            currentPlan.codecConfiguration
                ?: throw DirectDisplayAnnexBAccessUnitException(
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
        input: DirectDisplayAnnexBInputPlan,
    ): Boolean {
        val currentPlan = plan
        if (frame !== candidate || currentPlan == null) {
            throw DirectDisplayAnnexBAccessUnitException(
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
            throw DirectDisplayAnnexBAccessUnitException(
                "MediaCodec accepted input outside the active frame plan",
            )
        }
        if (input.kind == DirectDisplayAnnexBInputKind.CODEC_CONFIGURATION) {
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
