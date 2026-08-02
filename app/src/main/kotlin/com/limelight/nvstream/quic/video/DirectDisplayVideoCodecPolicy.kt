package com.limelight.nvstream.quic.video

import java.util.Locale

/**
 * Truthfulness of one platform decoder's advertised support for the negotiated Video format.
 */
internal enum class DirectDisplayVideoCodecSupport {
    /** Android reports support for the exact encoded width, height, profile, and frame rate. */
    EXACT,

    /** A modern decoder performance point covers the format despite a contradictory base limit. */
    PERFORMANCE_POINT,

    /** Android reports only the width/height-swapped form supported by a rotatable decoder. */
    ROTATED,

    /** The platform did not expose usable capabilities, so configuration must decide. */
    UNVERIFIED,

    /** Android explicitly reports that the decoder cannot consume the negotiated format. */
    UNSUPPORTED,
}

/**
 * Android-independent facts used to rank one H.264 decoder.
 *
 * @property name Stable platform codec name.
 * @property hardwareAccelerated Whether Android identifies the codec as hardware accelerated.
 * @property softwareOnly Whether Android identifies the codec as software-only.
 * @property alias Whether the entry is a compatibility alias of another codec.
 * @property lowLatency Whether the codec advertises Android's standard low-latency feature.
 * @property support Advertised support for the negotiated format.
 * @property discoveryOrder Original stable MediaCodecList position.
 */
internal data class DirectDisplayVideoCodecCandidate(
    val name: String,
    val hardwareAccelerated: Boolean,
    val softwareOnly: Boolean,
    val alias: Boolean,
    val lowLatency: Boolean,
    val support: DirectDisplayVideoCodecSupport,
    val discoveryOrder: Int,
)

/**
 * Deterministic low-latency decoder selection independent of Android framework objects.
 *
 * <p>MediaCodecList.findDecoderForFormat() returns the first matching entry. Some Android builds
 * place the portable C2 software decoder before the SoC decoder, which is unusable for real-time
 * 4K. This policy instead tries genuine hardware first while retaining a software fallback for
 * correctness on devices that expose no hardware implementation.
 */
internal object DirectDisplayVideoCodecPolicy {
    private const val H264_MACROBLOCK_PIXELS = 16L
    private const val MAXIMUM_SOFTWARE_MACROBLOCKS_PER_SECOND = 244_800L
    private val softwareCodecPrefixes =
        listOf(
            "c2.android.",
            "c2.google.",
            "omx.google.",
            "omx.ffmpeg.",
            "avcdecoder",
        )

    /**
     * Return usable candidates in deterministic attempt order.
     *
     * <p>Hardware preference dominates optional feature hints and exact-vs-rotated capability
     * reporting. This prevents an exact-match software decoder from winning over a hardware codec
     * whose vendor capability table correctly advertises width/height swapping.
     *
     * @param candidates Discovered H.264 decoder entries.
     * @return Non-alias, non-unsupported candidates ordered from best to safest fallback.
     */
    fun orderCandidates(
        candidates: List<DirectDisplayVideoCodecCandidate>,
    ): List<DirectDisplayVideoCodecCandidate> =
        candidates
            .asSequence()
            .filter { !it.alias && it.support != DirectDisplayVideoCodecSupport.UNSUPPORTED }
            .sortedWith(
                compareByDescending<DirectDisplayVideoCodecCandidate> {
                    hardwareRank(it)
                }.thenByDescending {
                    it.lowLatency
                }.thenByDescending {
                    supportRank(it.support)
                }.thenBy {
                    it.discoveryOrder
                }.thenBy {
                    it.name
                },
            ).toList()

    /**
     * Recognize portable software codecs on Android versions without codec acceleration flags.
     *
     * @param codecName Platform codec name.
     * @return Whether the name is a known software implementation.
     */
    fun isKnownSoftwareCodec(codecName: String): Boolean {
        val normalized = codecName.lowercase(Locale.US)
        return softwareCodecPrefixes.any(normalized::startsWith)
    }

    /**
     * Recognize Huawei HiSilicon decoders with the documented vendor low-latency mode.
     *
     * @param codecName Platform codec name.
     * @return Whether HiSilicon's low-latency MediaFormat extensions apply.
     */
    fun isHiSiliconCodec(codecName: String): Boolean {
        val normalized = codecName.lowercase(Locale.US)
        return normalized.startsWith("omx.hisi.") || normalized.startsWith("c2.hisi.")
    }

    /**
     * Decide whether a portable software decoder is a bounded real-time fallback.
     *
     * <p>The ceiling is the H.264 macroblock rate of 1080p30. It also admits common 720p60
     * streams, but rejects workloads such as 1080p60 and 4K where silently selecting software
     * produces an apparently connected stream with unboundedly poor interaction latency.
     *
     * @param width Positive encoded width.
     * @param height Positive encoded height.
     * @param frameRateNumerator Positive reduced frame-rate numerator.
     * @param frameRateDenominator Positive reduced frame-rate denominator.
     * @return Whether software decoding may remain as the final candidate.
     */
    fun allowsSoftwareFallback(
        width: Int,
        height: Int,
        frameRateNumerator: Long,
        frameRateDenominator: Long,
    ): Boolean {
        require(width > 0 && height > 0) {
            "encoded dimensions must be positive"
        }
        require(frameRateNumerator > 0L && frameRateDenominator > 0L) {
            "frame rate must be positive"
        }
        val macroblockWidth =
            (width.toLong() + H264_MACROBLOCK_PIXELS - 1L) /
                H264_MACROBLOCK_PIXELS
        val macroblockHeight =
            (height.toLong() + H264_MACROBLOCK_PIXELS - 1L) /
                H264_MACROBLOCK_PIXELS
        val scaledMacroblockRate =
            Math.multiplyExact(
                Math.multiplyExact(macroblockWidth, macroblockHeight),
                frameRateNumerator,
            )
        return scaledMacroblockRate <=
            Math.multiplyExact(
                MAXIMUM_SOFTWARE_MACROBLOCKS_PER_SECOND,
                frameRateDenominator,
            )
    }

    /**
     * Rank trusted hardware above unknown legacy entries and software-only implementations.
     */
    private fun hardwareRank(candidate: DirectDisplayVideoCodecCandidate): Int =
        when {
            candidate.softwareOnly -> 0
            candidate.hardwareAccelerated -> 2
            else -> 1
        }

    /**
     * Prefer exact declarations, then the standard rotatable-decoder declaration, then a bounded
     * configure-time probe when platform capability discovery failed.
     */
    private fun supportRank(support: DirectDisplayVideoCodecSupport): Int =
        when (support) {
            DirectDisplayVideoCodecSupport.EXACT -> 3
            DirectDisplayVideoCodecSupport.PERFORMANCE_POINT -> 2
            DirectDisplayVideoCodecSupport.ROTATED -> 1
            DirectDisplayVideoCodecSupport.UNVERIFIED -> 0
            DirectDisplayVideoCodecSupport.UNSUPPORTED -> 0
        }
}
