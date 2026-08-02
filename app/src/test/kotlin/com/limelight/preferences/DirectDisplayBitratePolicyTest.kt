package com.limelight.preferences

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

/** Exercises the Android-free Direct Display bitrate recommendation curve. */
class DirectDisplayBitratePolicyTest {
    /** Established resolution anchors retain their historical 30 and 60 fps recommendations. */
    @Test
    fun establishedAnchorsRetainExpectedRecommendations() {
        assertEquals(1_000, recommendation(640, 360, 30))
        assertEquals(5_000, recommendation(1280, 720, 30))
        assertEquals(10_000, recommendation(1280, 720, 60))
        assertEquals(20_000, recommendation(1920, 1080, 60))
        assertEquals(80_000, recommendation(3840, 2160, 60))
    }

    /** Fractional refresh rates round consistently and high FPS grows sub-linearly. */
    @Test
    fun fractionalAndHighFrameRatesFollowStablePolicy() {
        assertEquals(
            10_000,
            DirectDisplayBitratePolicy.recommendedBitrateKbps(
                1280,
                720,
                2_997,
                50,
            ),
        )
        assertEquals(14_000, recommendation(1280, 720, 120))
    }

    /** Non-anchor resolutions interpolate by pixel count rather than jumping between presets. */
    @Test
    fun intermediateResolutionIsInterpolated() {
        assertEquals(15_000, recommendation(1600, 900, 60))
    }

    /** Recommendations remain representable by the sole product bitrate control. */
    @Test
    fun recommendationsAreClampedToProductRange() {
        assertEquals(500, recommendation(320, 240, 1))
        assertEquals(300_000, recommendation(16_384, 16_384, 1_000))
    }

    /** Invalid media shapes are rejected at the pure policy boundary. */
    @Test
    fun invalidMediaShapeIsRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayBitratePolicy.recommendedBitrateKbps(0, 720, 60, 1)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DirectDisplayBitratePolicy.recommendedBitrateKbps(1280, 720, 60, 0)
        }
    }

    /** Return one integer-FPS recommendation. */
    private fun recommendation(
        width: Int,
        height: Int,
        framesPerSecond: Long,
    ): Int =
        DirectDisplayBitratePolicy.recommendedBitrateKbps(
            width,
            height,
            framesPerSecond,
            1,
        )
}
