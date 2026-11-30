package com.limelight.nvstream.quic

import java.security.MessageDigest
import java.util.Collections

/**
 * Canonical protocol-v1 and production-selected complete Video access-unit limits.
 *
 * <p>Transport, runtime, negotiation, and decoder defaults alias these constants so the
 * SESSION_READY claim cannot drift from the receiving pipeline.
 */
internal object ProtocolV1VideoAccessUnitLimits {
    /** Smallest Client-selectable complete Video access-unit ceiling. */
    const val MINIMUM_BYTES = 64 * 1024

    /** Production Client-selected complete Video access-unit ceiling. */
    const val DEFAULT_CLIENT_BYTES = 8 * 1024 * 1024

    /** Largest Client-selectable complete Video access-unit ceiling. */
    const val MAXIMUM_BYTES = 32 * 1024 * 1024
}

/**
 * Protocol-v1 Video codec registry used by direct-display session negotiation.
 *
 * @property wireValue Exact unsigned protocol registry value.
 */
enum class QuicVideoCodec(
    val wireValue: Int,
) {
    /** H.264/AVC. */
    H264(1),

    /** H.265/HEVC. */
    HEVC(2),

    /** AV1. */
    AV1(3),
    ;

    /** Codec/profile pairs the Direct Display decoder can consume. */
    internal fun supportsDirectDisplayProfile(profile: Int): Boolean =
        when (this) {
            H264 -> profile == 66 || profile == 77 || profile == 88 || profile == 100
            HEVC -> profile == 1 || profile == 2 // Main and Main 10
            AV1 -> false
        }

    internal companion object {
        /**
         * Resolve one decoded protocol registry value.
         *
         * @param wireValue Candidate unsigned registry value.
         * @return Matching codec, or `null` when undefined.
         */
        fun fromWireValue(wireValue: Int): QuicVideoCodec? =
            entries.firstOrNull { it.wireValue == wireValue }
    }
}

/**
 * Protocol-v1 Video dynamic-range registry.
 *
 * @property wireValue Exact unsigned protocol registry value.
 */
enum class QuicVideoDynamicRange(
    val wireValue: Int,
) {
    /** Standard dynamic range. */
    SDR(0),

    /** HDR10 dynamic range. */
    HDR10(1),
    ;

    internal companion object {
        /**
         * Resolve one decoded protocol registry value.
         *
         * @param wireValue Candidate unsigned registry value.
         * @return Matching dynamic range, or `null` when undefined.
         */
        fun fromWireValue(wireValue: Int): QuicVideoDynamicRange? =
            entries.firstOrNull { it.wireValue == wireValue }
    }
}

/**
 * Protocol-v1 Video chroma-sampling registry.
 *
 * @property wireValue Exact unsigned protocol registry value.
 */
enum class QuicVideoChroma(
    val wireValue: Int,
) {
    /** 4:2:0 chroma sampling. */
    YUV420(0),

    /** 4:4:4 chroma sampling. */
    YUV444(1),
    ;

    internal companion object {
        /**
         * Resolve one decoded protocol registry value.
         *
         * @param wireValue Candidate unsigned registry value.
         * @return Matching chroma mode, or `null` when undefined.
         */
        fun fromWireValue(wireValue: Int): QuicVideoChroma? =
            entries.firstOrNull { it.wireValue == wireValue }
    }
}

/**
 * Immutable direct-display START_SESSION request.
 *
 * <p>The opaque Display ID is retained privately and never rendered by [toString]. Codec
 * preferences remain in exact Client preference order.
 *
 * @property catalogRevision Exact nonzero opaque Display Catalog revision bits.
 * @property width Requested Video width.
 * @property height Requested Video height.
 * @property frameRateNumerator Nonzero reduced frame-rate numerator.
 * @property frameRateDenominator Nonzero reduced frame-rate denominator.
 * @property bitrateKbps Nonzero unsigned Client Video bitrate ceiling.
 * @property codecPreferences Ordered unique codec preferences.
 * @property dynamicRange Requested dynamic range.
 * @property chroma Requested chroma sampling.
 * @constructor Validate and defensively retain one START_SESSION request.
 * @param displayId Exact nonzero 16-byte opaque Host Display ID.
 */
class StartSessionRequest(
    displayId: ByteArray,
    val catalogRevision: Long,
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val bitrateKbps: Long,
    codecPreferences: List<QuicVideoCodec>,
    val dynamicRange: QuicVideoDynamicRange,
    val chroma: QuicVideoChroma,
) {
    private val retainedDisplayId = displayId.clone()
    private val retainedCodecPreferences: List<QuicVideoCodec>

    /** Immutable ordered codec preferences. */
    val codecPreferences: List<QuicVideoCodec>
        get() = retainedCodecPreferences

    init {
        require(
            retainedDisplayId.size == DISPLAY_ID_BYTES &&
                retainedDisplayId.any { it != 0.toByte() },
        ) {
            "displayId must be a nonzero $DISPLAY_ID_BYTES-byte value"
        }
        require(catalogRevision != 0L) {
            "catalogRevision must be nonzero"
        }
        require(width in VIDEO_WIDTH_MIN..VIDEO_WIDTH_MAX) {
            "width must be between $VIDEO_WIDTH_MIN and $VIDEO_WIDTH_MAX"
        }
        require(height in VIDEO_HEIGHT_MIN..VIDEO_HEIGHT_MAX) {
            "height must be between $VIDEO_HEIGHT_MIN and $VIDEO_HEIGHT_MAX"
        }
        require(
            frameRateNumerator in 1..UNSIGNED_INT_MAX &&
                frameRateDenominator in 1..UNSIGNED_INT_MAX &&
                greatestCommonDivisor(frameRateNumerator, frameRateDenominator) == 1L,
        ) {
            "frame rate must be a reduced positive unsigned 32-bit rational"
        }
        require(bitrateKbps in 1..UNSIGNED_INT_MAX) {
            "bitrateKbps must be a nonzero unsigned 32-bit value"
        }
        require(codecPreferences.size in 1..MAXIMUM_CODEC_PREFERENCES) {
            "codecPreferences must contain between 1 and $MAXIMUM_CODEC_PREFERENCES entries"
        }
        val copied = ArrayList<QuicVideoCodec>(codecPreferences.size)
        for (codec in codecPreferences) {
            val retained =
                requireNotNull(codec) {
                    "codecPreferences must not contain null"
                }
            require(!copied.contains(retained)) {
                "codecPreferences must be unique"
            }
            copied.add(retained)
        }
        retainedCodecPreferences = Collections.unmodifiableList(copied)
    }

    /**
     * Copy the opaque Display selector.
     *
     * @return Independently owned exact 16-byte Display ID.
     */
    fun copyDisplayId(): ByteArray = retainedDisplayId.clone()

    /**
     * Validate response fields whose meaning is constrained by this request.
     *
     * <p>The shared payload codec validates the response's standalone schema. The transaction
     * additionally requires the Host-selected codec to have been offered and the initial target
     * bitrate not to exceed the Client ceiling.
     *
     * @param response Strict standalone START_SESSION response.
     * @return Whether the response is compatible with this exact request.
     */
    fun accepts(response: StartSessionResponse): Boolean =
        retainedCodecPreferences.contains(response.video.codec) &&
            response.video.bitrateKbps <= bitrateKbps &&
            response.video.dynamicRange == dynamicRange && response.video.chroma == chroma

    override fun toString(): String =
        "StartSessionRequest(width=$width, height=$height, " +
            "frameRateNumerator=$frameRateNumerator, " +
            "frameRateDenominator=$frameRateDenominator, bitrateKbps=$bitrateKbps, " +
            "codecPreferences=$retainedCodecPreferences, dynamicRange=$dynamicRange, " +
            "chroma=$chroma)"

    companion object {
        /** Exact opaque Display ID byte count. */
        const val DISPLAY_ID_BYTES = 16

        /** Smallest protocol-v1 Video width. */
        const val VIDEO_WIDTH_MIN = 320

        /** Largest protocol-v1 Video width. */
        const val VIDEO_WIDTH_MAX = 16_384

        /** Smallest protocol-v1 Video height. */
        const val VIDEO_HEIGHT_MIN = 240

        /** Largest protocol-v1 Video height. */
        const val VIDEO_HEIGHT_MAX = 16_384

        /** Maximum ordered codec preference count. */
        const val MAXIMUM_CODEC_PREFERENCES = 3

        /** Largest unsigned 32-bit integer represented in a Kotlin Long. */
        const val UNSIGNED_INT_MAX = 0xffff_ffffL
    }
}

/**
 * Immutable accepted Video configuration nested in a successful START_SESSION response.
 *
 * @property codec Host-selected Video codec.
 * @property profile Codec-specific profile registry value.
 * @property bitDepth Accepted bit depth.
 * @property chroma Accepted chroma sampling.
 * @property dynamicRange Accepted dynamic range.
 * @property width Accepted Video width.
 * @property height Accepted Video height.
 * @property frameRateNumerator Nonzero reduced frame-rate numerator.
 * @property frameRateDenominator Nonzero reduced frame-rate denominator.
 * @property bitrateKbps Nonzero initial Video target.
 * @property initialFecPercentage Initial predicted-frame FEC percentage.
 * @property codecConfigurationGeneration Nonzero unsigned configuration generation.
 * @property minimumFecPercentage Minimum predicted-frame FEC percentage.
 * @property maximumFecPercentage Maximum predicted-frame FEC percentage.
 */
class AcceptedVideoConfiguration(
    val codec: QuicVideoCodec,
    val profile: Int,
    val bitDepth: Int,
    val chroma: QuicVideoChroma,
    val dynamicRange: QuicVideoDynamicRange,
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val bitrateKbps: Long,
    val initialFecPercentage: Int,
    val codecConfigurationGeneration: Long,
    val minimumFecPercentage: Int,
    val maximumFecPercentage: Int,
) {
    /**
     * Construct a decoded configuration from strict native registry values.
     *
     * @param codecWireValue Defined codec registry value.
     * @param chromaWireValue Defined chroma registry value.
     * @param dynamicRangeWireValue Defined dynamic-range registry value.
     */
    internal constructor(
        codecWireValue: Int,
        profile: Int,
        bitDepth: Int,
        chromaWireValue: Int,
        dynamicRangeWireValue: Int,
        width: Int,
        height: Int,
        frameRateNumerator: Long,
        frameRateDenominator: Long,
        bitrateKbps: Long,
        initialFecPercentage: Int,
        codecConfigurationGeneration: Long,
        minimumFecPercentage: Int,
        maximumFecPercentage: Int,
    ) : this(
        requireNotNull(QuicVideoCodec.fromWireValue(codecWireValue)) {
            "codec is undefined"
        },
        profile,
        bitDepth,
        requireNotNull(QuicVideoChroma.fromWireValue(chromaWireValue)) {
            "chroma is undefined"
        },
        requireNotNull(QuicVideoDynamicRange.fromWireValue(dynamicRangeWireValue)) {
            "dynamicRange is undefined"
        },
        width,
        height,
        frameRateNumerator,
        frameRateDenominator,
        bitrateKbps,
        initialFecPercentage,
        codecConfigurationGeneration,
        minimumFecPercentage,
        maximumFecPercentage,
    )

    init {
        require(profile in 0..UNSIGNED_SHORT_MAX) {
            "profile must be an unsigned 16-bit value"
        }
        require(bitDepth == 8 || bitDepth == 10) {
            "bitDepth must be 8 or 10"
        }
        require(width in StartSessionRequest.VIDEO_WIDTH_MIN..StartSessionRequest.VIDEO_WIDTH_MAX) {
            "width is outside the protocol range"
        }
        require(height in StartSessionRequest.VIDEO_HEIGHT_MIN..StartSessionRequest.VIDEO_HEIGHT_MAX) {
            "height is outside the protocol range"
        }
        require(
            frameRateNumerator in 1..StartSessionRequest.UNSIGNED_INT_MAX &&
                frameRateDenominator in 1..StartSessionRequest.UNSIGNED_INT_MAX &&
                greatestCommonDivisor(frameRateNumerator, frameRateDenominator) == 1L,
        ) {
            "frame rate must be a reduced positive unsigned 32-bit rational"
        }
        require(bitrateKbps in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "bitrateKbps must be a nonzero unsigned 32-bit value"
        }
        require(codecConfigurationGeneration in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "codecConfigurationGeneration must be nonzero"
        }
        require(
            minimumFecPercentage in 0..VIDEO_FEC_MAX &&
                maximumFecPercentage in minimumFecPercentage..VIDEO_FEC_MAX &&
                initialFecPercentage in
                minimumFecPercentage..minOf(maximumFecPercentage, VIDEO_INITIAL_FEC_MAX),
        ) {
            "FEC percentages violate protocol bounds"
        }
    }

    override fun toString(): String =
        "AcceptedVideoConfiguration(codec=$codec, profile=$profile, bitDepth=$bitDepth, " +
            "chroma=$chroma, dynamicRange=$dynamicRange, width=$width, height=$height, " +
            "frameRateNumerator=$frameRateNumerator, " +
            "frameRateDenominator=$frameRateDenominator, bitrateKbps=$bitrateKbps, " +
            "initialFecPercentage=$initialFecPercentage, " +
            "codecConfigurationGeneration=$codecConfigurationGeneration, " +
            "minimumFecPercentage=$minimumFecPercentage, " +
            "maximumFecPercentage=$maximumFecPercentage)"

    private companion object {
        const val UNSIGNED_SHORT_MAX = 0xffff
        const val VIDEO_FEC_MAX = 40
        const val VIDEO_INITIAL_FEC_MAX = 25
    }
}

/**
 * Immutable successful direct-display START_SESSION response.
 *
 * <p>Opaque session identifiers are retained privately and never rendered by [toString].
 *
 * @property correlationId Echoed positive post-admission Client request correlation.
 * @property sessionWireId Nonzero unsigned compact session identifier represented in a Long.
 * @property mediaEpoch Initial Media Epoch, exactly one.
 * @property maximumCompleteDatagram Host complete-DATAGRAM proposal.
 * @property maximumVideoShard Host Video coding-shard proposal.
 * @property video Strict accepted Video configuration.
 * @constructor Validate and defensively retain one decoded START_SESSION response.
 * @param sessionId Exact nonzero 16-byte Stream Session UUID.
 */
class StartSessionResponse(
    val correlationId: Long,
    sessionId: ByteArray,
    val sessionWireId: Long,
    val mediaEpoch: Long,
    val maximumCompleteDatagram: Int,
    val maximumVideoShard: Int,
    val video: AcceptedVideoConfiguration,
) {
    private val retainedSessionId = sessionId.clone()

    init {
        require(correlationId >= FIRST_POST_READY_CORRELATION_ID) {
            "correlationId must be greater than reserved IDs 1 and 2"
        }
        require(
            retainedSessionId.size == SESSION_ID_BYTES &&
                retainedSessionId.any { it != 0.toByte() },
        ) {
            "sessionId must be a nonzero $SESSION_ID_BYTES-byte value"
        }
        require(sessionWireId in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "sessionWireId must be nonzero"
        }
        require(mediaEpoch == INITIAL_MEDIA_EPOCH) {
            "mediaEpoch must be the initial epoch"
        }
        requireSessionPacketLimits(maximumCompleteDatagram, maximumVideoShard)
    }

    /**
     * Copy the opaque Stream Session UUID.
     *
     * @return Independently owned exact 16-byte session ID.
     */
    fun copySessionId(): ByteArray = retainedSessionId.clone()

    override fun toString(): String =
        "StartSessionResponse(maximumCompleteDatagram=$maximumCompleteDatagram, " +
            "maximumVideoShard=$maximumVideoShard, video=$video)"

    companion object {
        /** First Client request correlation after proof-first admission. */
        const val FIRST_POST_READY_CORRELATION_ID = 3L

        /** Exact Stream Session UUID byte count. */
        const val SESSION_ID_BYTES = 16

        /** Initial protocol-v1 Media Epoch. */
        const val INITIAL_MEDIA_EPOCH = 1L
    }
}

/**
 * Immutable SESSION_READY request for one successful START_SESSION proposal.
 *
 * <p>Opaque session identifiers are retained privately and never rendered by [toString].
 *
 * @property sessionWireId Nonzero unsigned compact session identifier represented in a Long.
 * @property mediaEpoch Initial Media Epoch, exactly one.
 * @property completeDatagram Client-selected complete-DATAGRAM limit.
 * @property videoShard Client-selected exact Video coding-shard size.
 * @property maximumVideoAccessUnitBytes Client-owned complete Video access-unit ceiling.
 * @constructor Validate and defensively retain one standalone SESSION_READY request.
 * @param sessionId Exact nonzero 16-byte Stream Session UUID.
 */
class SessionReadyRequest(
    sessionId: ByteArray,
    val sessionWireId: Long,
    val mediaEpoch: Long,
    val completeDatagram: Int,
    val videoShard: Int,
    val maximumVideoAccessUnitBytes: Int,
) {
    private val retainedSessionId = sessionId.clone()

    init {
        require(
            retainedSessionId.size == StartSessionResponse.SESSION_ID_BYTES &&
                retainedSessionId.any { it != 0.toByte() },
        ) {
            "sessionId must be a nonzero ${StartSessionResponse.SESSION_ID_BYTES}-byte value"
        }
        require(sessionWireId in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "sessionWireId must be nonzero"
        }
        require(mediaEpoch == StartSessionResponse.INITIAL_MEDIA_EPOCH) {
            "mediaEpoch must be the initial epoch"
        }
        requireSessionPacketLimits(completeDatagram, videoShard)
        require(
            maximumVideoAccessUnitBytes in
                MINIMUM_VIDEO_ACCESS_UNIT_BYTES..MAXIMUM_VIDEO_ACCESS_UNIT_BYTES,
        ) {
            "maximumVideoAccessUnitBytes is outside the protocol range"
        }
    }

    /**
     * Copy the opaque Stream Session UUID.
     *
     * @return Independently owned exact 16-byte session ID.
     */
    fun copySessionId(): ByteArray = retainedSessionId.clone()

    /**
     * Validate identifier equality and Client-selected limits against one Host proposal.
     *
     * @param response Exact successful START_SESSION proposal.
     * @return Whether this request may advance that session to Streaming.
     */
    fun matches(response: StartSessionResponse): Boolean {
        val responseSessionId = response.copySessionId()
        return try {
            MessageDigest.isEqual(retainedSessionId, responseSessionId) &&
                sessionWireId == response.sessionWireId &&
                mediaEpoch == response.mediaEpoch &&
                completeDatagram <= response.maximumCompleteDatagram &&
                videoShard <= response.maximumVideoShard
        } finally {
            responseSessionId.fill(0)
        }
    }

    /**
     * Compare every value that is serialized into SESSION_READY.
     *
     * <p>This supports an exact retry after a Host error without reconfiguring the native Media
     * receiver. A request selecting different packet limits belongs to a new transport session.
     *
     * @param other Candidate retry request.
     * @return Whether both requests encode the same Stream Session and packet selection.
     */
    internal fun hasSameWireSelection(other: SessionReadyRequest): Boolean =
        MessageDigest.isEqual(retainedSessionId, other.retainedSessionId) &&
            sessionWireId == other.sessionWireId &&
            mediaEpoch == other.mediaEpoch &&
            completeDatagram == other.completeDatagram &&
            videoShard == other.videoShard &&
            maximumVideoAccessUnitBytes == other.maximumVideoAccessUnitBytes

    override fun toString(): String =
        "SessionReadyRequest(completeDatagram=$completeDatagram, videoShard=$videoShard, " +
            "maximumVideoAccessUnitBytes=$maximumVideoAccessUnitBytes)"

    companion object {
        /** Smallest protocol-v1 complete Video access-unit ceiling. */
        const val MINIMUM_VIDEO_ACCESS_UNIT_BYTES =
            ProtocolV1VideoAccessUnitLimits.MINIMUM_BYTES

        /** Largest protocol-v1 complete Video access-unit ceiling. */
        const val MAXIMUM_VIDEO_ACCESS_UNIT_BYTES =
            ProtocolV1VideoAccessUnitLimits.MAXIMUM_BYTES
    }
}

/**
 * Protocol-v1 Video repair registry.
 *
 * @property wireValue Exact unsigned protocol registry value.
 */
enum class QuicVideoRepair(
    val wireValue: Int,
) {
    /** Request one independently decodable refresh frame. */
    IDR(1),

    /** Request reference-frame invalidation recovery. */
    REFERENCE_INVALIDATION(2),
    ;

    internal companion object {
        /**
         * Resolve one decoded protocol registry value.
         *
         * @param wireValue Candidate unsigned protocol value.
         * @return Matching repair mode, or `null` when undefined.
         */
        fun fromWireValue(wireValue: Int): QuicVideoRepair? =
            entries.firstOrNull { it.wireValue == wireValue }
    }
}

/**
 * Immutable REQUEST_IDR request for one active Stream Session.
 *
 * <p>The opaque session identifier is retained privately and never rendered by [toString].
 *
 * @property highestCompleteVideoFrame Zero when no decoder-accepted frame is claimed, otherwise
 * the latest positive protocol-v1 Video frame identifier.
 * @property preferredRepair Client-preferred repair operation.
 * @constructor Validate and defensively retain one REQUEST_IDR request.
 * @param sessionId Exact nonzero 16-byte Stream Session UUID.
 */
class RequestIdrRequest(
    sessionId: ByteArray,
    val highestCompleteVideoFrame: Long,
    val preferredRepair: QuicVideoRepair,
) {
    private val retainedSessionId = sessionId.clone()

    init {
        require(
            retainedSessionId.size == StartSessionResponse.SESSION_ID_BYTES &&
                retainedSessionId.any { it != 0.toByte() },
        ) {
            "sessionId must be a nonzero ${StartSessionResponse.SESSION_ID_BYTES}-byte value"
        }
        require(highestCompleteVideoFrame in 0..MAXIMUM_VIDEO_FRAME_ID) {
            "highestCompleteVideoFrame must be zero or a positive 31-bit value"
        }
    }

    /**
     * Copy the opaque Stream Session UUID.
     *
     * @return Independently owned exact 16-byte session ID.
     */
    fun copySessionId(): ByteArray = retainedSessionId.clone()

    /**
     * Test whether this repair names the exact ready Stream Session.
     *
     * @param ready Active immutable SESSION_READY selection.
     * @return Whether both opaque session identifiers are equal.
     */
    internal fun matches(ready: SessionReadyRequest): Boolean {
        val readySessionId = ready.copySessionId()
        return try {
            MessageDigest.isEqual(retainedSessionId, readySessionId)
        } finally {
            readySessionId.fill(0)
        }
    }

    override fun toString(): String =
        "RequestIdrRequest(highestCompleteVideoFrame=$highestCompleteVideoFrame, " +
            "preferredRepair=$preferredRepair)"

    companion object {
        /** Largest positive protocol-v1 Video frame identifier. */
        const val MAXIMUM_VIDEO_FRAME_ID = Int.MAX_VALUE.toLong()
    }
}

/**
 * Immutable successful REQUEST_IDR response.
 *
 * @property correlationId Echoed positive post-admission Client request correlation.
 * @property selectedRepair Host-selected repair operation.
 */
class RequestIdrResponse(
    val correlationId: Long,
    val selectedRepair: QuicVideoRepair,
) {
    /**
     * Construct a decoded response from one strict native registry value.
     *
     * @param selectedRepairWireValue Defined Video repair registry value.
     */
    internal constructor(
        correlationId: Long,
        selectedRepairWireValue: Int,
    ) : this(
        correlationId,
        requireNotNull(QuicVideoRepair.fromWireValue(selectedRepairWireValue)) {
            "selectedRepair is undefined"
        },
    )

    init {
        require(correlationId >= StartSessionResponse.FIRST_POST_READY_CORRELATION_ID) {
            "correlationId must be greater than reserved IDs 1 and 2"
        }
    }
}

/**
 * Require standalone protocol-v1 complete-DATAGRAM and Video-shard invariants.
 *
 * @param completeDatagram Complete QUIC DATAGRAM payload limit.
 * @param videoShard Exact aligned Video coding-shard size.
 */
private fun requireSessionPacketLimits(
    completeDatagram: Int,
    videoShard: Int,
) {
    require(completeDatagram in SESSION_DATAGRAM_MIN..UNSIGNED_SHORT_MAX) {
        "completeDatagram is outside the protocol range"
    }
    require(videoShard in SESSION_VIDEO_SHARD_MIN..SESSION_VIDEO_SHARD_MAX) {
        "videoShard is outside the protocol range"
    }
    require(videoShard % SESSION_VIDEO_SHARD_ALIGNMENT == 0) {
        "videoShard must be a multiple of $SESSION_VIDEO_SHARD_ALIGNMENT"
    }
    require(videoShard + SESSION_VIDEO_HEADER_BYTES <= completeDatagram) {
        "videoShard does not fit the completeDatagram limit"
    }
}

/**
 * Compute the greatest common divisor of two positive values.
 *
 * @param left First positive value.
 * @param right Second positive value.
 * @return Positive greatest common divisor.
 */
private fun greatestCommonDivisor(
    left: Long,
    right: Long,
): Long {
    var a = left
    var b = right
    while (b != 0L) {
        val remainder = a % b
        a = b
        b = remainder
    }
    return a
}

private const val UNSIGNED_SHORT_MAX = 0xffff
private const val SESSION_DATAGRAM_MIN = 552
private const val SESSION_VIDEO_SHARD_MIN = 512
private const val SESSION_VIDEO_SHARD_MAX = 65_488
private const val SESSION_VIDEO_SHARD_ALIGNMENT = 16
private const val SESSION_VIDEO_HEADER_BYTES = 40
