package com.limelight.preferences

import android.content.Context
import android.content.SharedPreferences
import androidx.preference.PreferenceManager
import kotlin.math.roundToInt
import kotlin.math.sqrt

/**
 * Validated settings consumed when one Direct Display stream is created.
 *
 * <p>The frame rate is represented as a reduced rational so no locale-sensitive preference text
 * crosses the protocol boundary. Bitrate is always expressed in kilobits per second.
 *
 * @property width Requested encoded width in pixels.
 * @property height Requested encoded height in pixels.
 * @property frameRateNumerator Reduced positive frame-rate numerator.
 * @property frameRateDenominator Reduced positive frame-rate denominator.
 * @property bitrateKbps Requested bitrate ceiling in kilobits per second.
 * @property enableAudioFx Whether Android's effect-capable audio path is required.
 * @property enableMicrophone Whether the client microphone stream is enabled.
 * @property microphoneBitrateKbps Opus bitrate for the microphone stream.
 */
internal data class DirectDisplaySettings(
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val bitrateKbps: Int,
    val enableAudioFx: Boolean,
    val enableMicrophone: Boolean,
    val microphoneBitrateKbps: Int,
    val immediateVideoPresentation: Boolean = false,
    val preferHevc: Boolean = false,
    val enableHdr: Boolean = false,
) {
    init {
        require(isSupportedResolution(width, height)) {
            "resolution is outside the Direct Display product allowlist"
        }
        require(isSupportedFrameRate(frameRateNumerator, frameRateDenominator)) {
            "frame rate is outside the Direct Display product allowlist"
        }
        require(bitrateKbps in DirectDisplayBitratePolicy.BITRATE_KBPS_RANGE) {
            "bitrateKbps is outside the Direct Display product range"
        }
        require(isSupportedMicrophoneBitrateKbps(microphoneBitrateKbps)) {
            "microphoneBitrateKbps is outside the Direct Display product allowlist"
        }
    }
}

/** Return whether a microphone bitrate is one of the exact values exposed by the product UI. */
private fun isSupportedMicrophoneBitrateKbps(value: Int): Boolean =
    value == 32 || value == 64 || value == 96 || value == 128

/**
 * Pure recommendation policy for the Direct Display bitrate slider.
 *
 * <p>The curve retains Artemis' established resolution interpolation and sub-linear scaling above
 * 60 fps, while bounding every recommendation to the range exposed by the product UI.
 */
internal object DirectDisplayBitratePolicy {
    /** Inclusive product range persisted by the bitrate preference. */
    val BITRATE_KBPS_RANGE: IntRange = 500..300_000

    /**
     * Calculate a recommended bitrate for one validated media shape.
     *
     * @param width Encoded width in pixels.
     * @param height Encoded height in pixels.
     * @param frameRateNumerator Positive frame-rate numerator.
     * @param frameRateDenominator Positive frame-rate denominator.
     * @return Recommended bitrate in kilobits per second.
     */
    fun recommendedBitrateKbps(
        width: Int,
        height: Int,
        frameRateNumerator: Long,
        frameRateDenominator: Long,
    ): Int {
        require(width > 0 && height > 0) {
            "dimensions must be positive"
        }
        require(frameRateNumerator > 0L && frameRateDenominator > 0L) {
            "frame rate must be positive"
        }

        val pixels = width.toLong() * height.toLong()
        val resolutionFactor = interpolateResolutionFactor(pixels)
        val roundedFramesPerSecond =
            (frameRateNumerator.toDouble() / frameRateDenominator.toDouble())
                .roundToInt()
                .coerceAtLeast(1)
        val frameRateFactor =
            if (roundedFramesPerSecond <= 60) {
                roundedFramesPerSecond / 30.0
            } else {
                sqrt(roundedFramesPerSecond / 60.0) * 2.0
            }
        val recommendation =
            (resolutionFactor * frameRateFactor)
                .roundToInt()
                .toLong() *
                KILOBITS_PER_FACTOR
        return recommendation
            .coerceIn(
                BITRATE_KBPS_RANGE.first.toLong(),
                BITRATE_KBPS_RANGE.last.toLong(),
            ).toInt()
    }

    /** Interpolate the established bitrate factor for a pixel count. */
    private fun interpolateResolutionFactor(pixels: Long): Double {
        if (pixels <= PIXEL_ANCHORS.first()) {
            return RESOLUTION_FACTORS.first()
        }
        for (index in 1 until PIXEL_ANCHORS.size) {
            val upperPixels = PIXEL_ANCHORS[index]
            if (pixels <= upperPixels) {
                val lowerPixels = PIXEL_ANCHORS[index - 1]
                val lowerFactor = RESOLUTION_FACTORS[index - 1]
                val upperFactor = RESOLUTION_FACTORS[index]
                val position =
                    (pixels - lowerPixels).toDouble() /
                        (upperPixels - lowerPixels).toDouble()
                return lowerFactor + position * (upperFactor - lowerFactor)
            }
        }
        return RESOLUTION_FACTORS.last()
    }

    private const val KILOBITS_PER_FACTOR = 1_000L

    private val PIXEL_ANCHORS =
        longArrayOf(
            640L * 360L,
            854L * 480L,
            1280L * 720L,
            1920L * 1080L,
            2560L * 1440L,
            3840L * 2160L,
        )

    private val RESOLUTION_FACTORS =
        doubleArrayOf(
            1.0,
            2.0,
            5.0,
            10.0,
            20.0,
            40.0,
        )
}

/**
 * Reads and updates only the base Direct Display preferences.
 *
 * <p>[from] deliberately uses AndroidX's default [SharedPreferences] directly. It never asks the
 * legacy profile manager for an overlay, so the values shown by the settings screen are the exact
 * values consumed by a new stream. Every field is decoded independently; a malformed field falls
 * back without discarding other valid settings.
 *
 * @param preferences Base default SharedPreferences owned by the application.
 */
internal class DirectDisplayPreferenceStore private constructor(
    private val preferences: SharedPreferences,
) {
    /**
     * Read one fully validated Direct Display snapshot.
     *
     * @return Immutable settings safe to pass to the protocol boundary.
     */
    fun read(): DirectDisplaySettings {
        val resolution = readResolution(null)
        val frameRate = readFrameRate(null)
        val recommendedBitrate =
            DirectDisplayBitratePolicy.recommendedBitrateKbps(
                resolution.width,
                resolution.height,
                frameRate.numerator,
                frameRate.denominator,
            )
        val bitrateKbps =
            readInt(BITRATE_KBPS_KEY)
                ?.takeIf { it in DirectDisplayBitratePolicy.BITRATE_KBPS_RANGE }
                ?: recommendedBitrate
        val enableAudioFx = readBoolean(AUDIO_FX_KEY) ?: DEFAULT_AUDIO_FX
        val enableMicrophone = readBoolean(MIC_ENABLED_KEY) ?: DEFAULT_MIC_ENABLED
        val microphoneBitrateKbps =
            readString(MIC_BITRATE_KEY)
                ?.toIntOrNull()
                ?.takeIf(::isSupportedMicrophoneBitrateKbps)
                ?: DEFAULT_MIC_BITRATE
        return DirectDisplaySettings(
            resolution.width,
            resolution.height,
            frameRate.numerator,
            frameRate.denominator,
            bitrateKbps,
            enableAudioFx,
            enableMicrophone,
            microphoneBitrateKbps,
            immediateVideoPresentation = readBoolean(IMMEDIATE_VIDEO_KEY) ?: false,
            preferHevc = readString(VIDEO_FORMAT_KEY) == "forceh265",
            enableHdr = readBoolean(HDR_KEY) ?: false,
        )
    }

    /**
     * Recalculate and persist the bitrate for a pending resolution or frame-rate selection.
     *
     * <p>A non-null candidate takes precedence because a Preference listener runs before AndroidX
     * persists the new ListPreference value. A malformed candidate falls back independently to the
     * product default rather than poisoning the other dimension.
     *
     * @param resolution Pending allowlisted `widthxheight` value, or `null` to read the stored value.
     * @param fps Pending allowlisted frames-per-second value, or `null` to read the stored value.
     * @return Persisted recommendation in kilobits per second.
     */
    fun updateRecommendedBitrate(
        resolution: String? = null,
        fps: String? = null,
    ): Int {
        val selectedResolution = readResolution(resolution)
        val selectedFrameRate = readFrameRate(fps)
        val bitrateKbps =
            DirectDisplayBitratePolicy.recommendedBitrateKbps(
                selectedResolution.width,
                selectedResolution.height,
                selectedFrameRate.numerator,
                selectedFrameRate.denominator,
            )
        preferences
            .edit()
            .putInt(BITRATE_KBPS_KEY, bitrateKbps)
            .apply()
        return bitrateKbps
    }

    /** Decode a candidate or stored resolution, falling back as one independent field. */
    private fun readResolution(candidate: String?): Resolution {
        val rawValue = candidate ?: readString(RESOLUTION_KEY)
        return parseResolution(rawValue) ?: DEFAULT_PARSED_RESOLUTION
    }

    /** Decode a candidate or stored frame rate, falling back as one independent field. */
    private fun readFrameRate(candidate: String?): FrameRate {
        val rawValue = candidate ?: readString(FPS_KEY)
        return parseFrameRate(rawValue) ?: DEFAULT_PARSED_FRAME_RATE
    }

    /** Read one String without allowing a wrong stored type to invalidate the full snapshot. */
    private fun readString(key: String): String? =
        try {
            preferences.getString(key, null)
        } catch (_: ClassCastException) {
            null
        }

    /** Read one Int without allowing a wrong stored type to invalidate the full snapshot. */
    private fun readInt(key: String): Int? =
        try {
            if (preferences.contains(key)) preferences.getInt(key, 0) else null
        } catch (_: ClassCastException) {
            null
        }

    /** Read one Boolean without allowing a wrong stored type to invalidate the full snapshot. */
    private fun readBoolean(key: String): Boolean? =
        try {
            if (preferences.contains(key)) preferences.getBoolean(key, false) else null
        } catch (_: ClassCastException) {
            null
        }

    companion object {
        /** Base preference key containing canonical `widthxheight` text. */
        const val RESOLUTION_KEY = "list_resolution"

        /** Base preference key containing decimal frames-per-second text. */
        const val FPS_KEY = "list_fps"

        /** Base preference key containing an integer bitrate in kilobits per second. */
        const val BITRATE_KBPS_KEY = "seekbar_bitrate_kbps"

        /** Base preference key selecting Android's effect-capable audio path. */
        const val AUDIO_FX_KEY = "checkbox_enable_audiofx"
        const val HDR_KEY = "checkbox_enable_hdr"
        const val VIDEO_FORMAT_KEY = "video_format"
        const val IMMEDIATE_VIDEO_KEY = "checkbox_direct_display_immediate_video"
        const val MIC_ENABLED_KEY = "checkbox_enable_microphone"
        const val MIC_BITRATE_KEY = "list_mic_bitrate"

        /**
         * Open the sole base preference store used by the Direct Display product path.
         *
         * @param context Context used to resolve AndroidX's default SharedPreferences file.
         * @return Typed Direct Display store without a legacy profile overlay.
         */
        fun from(context: Context): DirectDisplayPreferenceStore =
            DirectDisplayPreferenceStore(
                PreferenceManager.getDefaultSharedPreferences(
                    context.applicationContext ?: context,
                ),
            )

        private const val DEFAULT_RESOLUTION = "1280x720"
        private const val DEFAULT_FPS = "60"
        private const val DEFAULT_AUDIO_FX = false
        private const val DEFAULT_MIC_ENABLED = false
        private const val DEFAULT_MIC_BITRATE = 64

        private val SUPPORTED_RESOLUTIONS =
            mapOf(
                "640x360" to Resolution(640, 360),
                "854x480" to Resolution(854, 480),
                "1280x720" to Resolution(1280, 720),
                "1920x1080" to Resolution(1920, 1080),
                "2560x1440" to Resolution(2560, 1440),
                "3840x2160" to Resolution(3840, 2160),
            )

        private val SUPPORTED_FRAME_RATES =
            mapOf(
                "30" to FrameRate(30, 1),
                "60" to FrameRate(60, 1),
                "90" to FrameRate(90, 1),
                "120" to FrameRate(120, 1),
            )

        private val DEFAULT_PARSED_RESOLUTION = requireNotNull(parseResolution(DEFAULT_RESOLUTION))
        private val DEFAULT_PARSED_FRAME_RATE = requireNotNull(parseFrameRate(DEFAULT_FPS))

        /** Resolve only a resolution exposed by the exact product allowlist. */
        private fun parseResolution(value: String?): Resolution? = SUPPORTED_RESOLUTIONS[value]

        /** Resolve only a frame rate exposed by the exact product allowlist. */
        private fun parseFrameRate(value: String?): FrameRate? = SUPPORTED_FRAME_RATES[value]
    }
}

/** Parsed encoded dimensions before construction of the public typed snapshot. */
private data class Resolution(
    val width: Int,
    val height: Int,
)

/** Parsed reduced frame rate before construction of the public typed snapshot. */
private data class FrameRate(
    val numerator: Long,
    val denominator: Long,
)

/** Return whether dimensions are one exact value shown by the product settings UI. */
private fun isSupportedResolution(
    width: Int,
    height: Int,
): Boolean =
    when (width) {
        640 -> height == 360
        854 -> height == 480
        1280 -> height == 720
        1920 -> height == 1080
        2560 -> height == 1440
        3840 -> height == 2160
        else -> false
    }

/** Return whether a rational is one exact value shown by the product settings UI. */
private fun isSupportedFrameRate(
    numerator: Long,
    denominator: Long,
): Boolean =
    denominator == 1L &&
        (numerator == 30L || numerator == 60L || numerator == 90L || numerator == 120L)
