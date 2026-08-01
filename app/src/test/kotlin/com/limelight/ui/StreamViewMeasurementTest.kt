package com.limelight.ui

import android.content.Context
import android.view.View
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * Verifies [StreamView] preserves encoded-video aspect ratio in FIT presentation mode.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class StreamViewMeasurementTest {
    /**
     * Verifies portrait video is fitted inside a landscape viewport without stretching.
     */
    @Test
    fun portraitVideoFitsInsideLandscapeViewport() {
        val view = streamView()
        view.setDesiredAspectRatio(720.0 / 1280.0)

        view.measure(exactly(1920), exactly(1080))

        assertEquals(607, view.measuredWidth)
        assertEquals(1080, view.measuredHeight)
    }

    /**
     * Verifies landscape video is fitted inside a portrait viewport without stretching.
     */
    @Test
    fun landscapeVideoFitsInsidePortraitViewport() {
        val view = streamView()
        view.setDesiredAspectRatio(1280.0 / 720.0)

        view.measure(exactly(1080), exactly(1920))

        assertEquals(1080, view.measuredWidth)
        assertEquals(607, view.measuredHeight)
    }

    /**
     * Verifies a changed negotiated aspect ratio is applied to the next measurement.
     */
    @Test
    fun changedAspectRatioRequestsNewMeasurement() {
        val view = streamView()
        view.setDesiredAspectRatio(16.0 / 9.0)
        view.measure(exactly(1600), exactly(1200))
        assertEquals(1600, view.measuredWidth)
        assertEquals(900, view.measuredHeight)

        view.setDesiredAspectRatio(4.0 / 3.0)
        view.measure(exactly(1600), exactly(1200))

        assertEquals(1600, view.measuredWidth)
        assertEquals(1200, view.measuredHeight)
    }

    /**
     * Verifies zero clears aspect fitting and occupies the complete viewport.
     */
    @Test
    fun zeroAspectRatioUsesCompleteViewport() {
        val view = streamView()
        view.setDesiredAspectRatio(0.0)

        view.measure(exactly(1920), exactly(1080))

        assertEquals(1920, view.measuredWidth)
        assertEquals(1080, view.measuredHeight)
    }

    /**
     * Verifies malformed aspect ratios cannot reach measurement arithmetic.
     */
    @Test
    fun malformedAspectRatiosAreRejected() {
        val view = streamView()

        assertThrows(IllegalArgumentException::class.java) {
            view.setDesiredAspectRatio(-1.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            view.setDesiredAspectRatio(Double.NaN)
        }
        assertThrows(IllegalArgumentException::class.java) {
            view.setDesiredAspectRatio(Double.POSITIVE_INFINITY)
        }
    }

    /**
     * Construct one unattached presentation Surface.
     *
     * @return Fresh StreamView.
     */
    private fun streamView(): StreamView =
        StreamView(ApplicationProvider.getApplicationContext<Context>())

    private companion object {
        /**
         * Build an exact Android measurement constraint.
         *
         * @param size Required pixel size.
         * @return Exact measure specification.
         */
        fun exactly(size: Int): Int =
            View.MeasureSpec.makeMeasureSpec(size, View.MeasureSpec.EXACTLY)
    }
}
