package com.limelight

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.RemoteCursorUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate.ViewDelta
import java.nio.ByteBuffer
import java.time.Duration
import kotlin.math.roundToInt
import org.robolectric.shadows.ShadowSystemClock
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class DirectDisplayCursorViewTest {
    @Test
    fun drawsNegotiatedShapeAtHotspotAndPredictsLocalMotion() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val video = View(context).apply { layout(20, 10, 220, 210) }
        val view = DirectDisplayCursorView(context, null).apply { layout(0, 0, 240, 220); bind(video) }
        // Source 400x200 is letterboxed inside the 200x200 encoding.
        view.configure(7, 200, 200)
        val frame = ByteBuffer.allocate(24 + 20 + 16 + 12 * 8 * 4)
        frame.position(24)
        frame.putInt(7).putInt(400).putInt(200).putInt(100).putInt(50)
        frame.putShort(12).putShort(8).putInt(4).putInt(2).putShort(12).putShort(8)
        repeat(12 * 8) { frame.put(byteArrayOf(0, 0, -1, -1)) }
        view.update(RemoteCursorUpdate.decode(frame.array()))
        fun pixels(): Bitmap {
            val b = Bitmap.createBitmap(240, 220, Bitmap.Config.ARGB_8888)
            view.draw(Canvas(b))
            return b
        }
        assertNotNull(video.pointerIcon)
        val original = pixels()
        assertEquals(Color.TRANSPARENT, original.getPixel(67, 84))
        assertEquals(Color.RED, original.getPixel(68, 84))
        assertEquals(Color.TRANSPARENT, original.getPixel(74, 84))
        view.predict(140f, 130f)
        val predicted = pixels()
        assertEquals(Color.TRANSPARENT, predicted.getPixel(68, 84))
        assertEquals(Color.RED, predicted.getPixel(158, 139))
        // Captured mouse input leaves the compositor free to warp a stationary cursor.
        view.configure(7, 200, 200, hostOwnsPosition = true)
        assertNull(video.pointerIcon)
        val warp = ByteBuffer.allocate(24 + 20).apply {
            position(24)
            putInt(7).putInt(400).putInt(200).putInt(200).putInt(100)
        }
        view.update(RemoteCursorUpdate.decode(warp.array()))
        view.predict(140f, 130f)
        val warped = pixels()
        assertEquals(Color.TRANSPARENT, warped.getPixel(158, 139))
        assertEquals(Color.RED, warped.getPixel(118, 109))
        view.configure(8, 200, 200)
        assertEquals(Color.TRANSPARENT, pixels().getPixel(158, 139))
    }

    @Test
    fun fastSweepDrawsBeforeFeedbackAndDelayedEchoDoesNotRewindOrDoubleCount() {
        val surface = Surface()
        surface.host(32, 64, shape = true)
        // 8 reports over 32 ms, each moving the pointer by 8 source px.
        repeat(8) {
            surface.cursor.predictRelative(ViewDelta(2056, 0))
            advance(4)
        }
        surface.pixel(96, 64, Color.RED)
        surface.pixel(32, 64, Color.TRANSPARENT)
        advance(196) // feedback for the third report is delayed 220 ms
        surface.pixel(96, 64, Color.RED)
        surface.host(56, 64)
        surface.pixel(96, 64, Color.RED)
        surface.pixel(56, 64, Color.TRANSPARENT)
        surface.host(56, 64, shape = true) // shape-only notification at the same anchor
        surface.pixel(96, 64, Color.RED)
        advance(150) // feedback for the eighth report is delayed 350 ms
        surface.pixel(96, 64, Color.RED)
        surface.host(96, 64)
        surface.pixel(96, 64, Color.RED)
        surface.cursor.predictRelative(ViewDelta(2056, 0))
        surface.pixel(104, 64, Color.RED)

        // A compositor window switch reanchors immediately even during our movement.
        surface.host(151, 180)
        surface.pixel(151, 180, Color.RED)
        surface.pixel(104, 64, Color.TRANSPARENT)
        surface.cursor.predictRelative(ViewDelta(2056, 0))
        surface.pixel(159, 180, Color.RED)
        advance(190)
        surface.host(151, 180) // heartbeat already in flight when the user moved
        surface.pixel(159, 180, Color.RED)
        advance(810)
        surface.host(151, 180) // stationary heartbeat confirms a constrained cursor
        surface.pixel(151, 180, Color.RED)
        surface.pixel(159, 180, Color.TRANSPARENT)
        surface.host(160, 180)
        surface.cursor.predictRelative(ViewDelta(2056, 0))
        surface.pixel(168, 180, Color.RED)
    }

    @Test
    fun reversalKeepsLaterStepsUntilTheHostReportsTheTurn() {
        val surface = Surface()
        surface.host(90, 80, shape = true)
        for (dx in listOf(10.4, 3.6, -3.95, 11.95)) surface.move(dx)
        // Both visits to 100 match. The report for the first visit arrives before the turn.
        surface.host(100, 80)
        surface.host(104, 80)
        surface.pixel(112, 80, Color.RED)
        surface.pixel(104, 80, Color.TRANSPARENT)
        surface.host(100, 80)
        surface.host(112, 80)
        surface.pixel(112, 80, Color.RED)
    }

    @Test
    fun onePassUsesClosestValidSampleEvenWhenOtherSamplesWereCoalesced() {
        val surface = Surface()
        surface.host(90, 80, shape = true)
        for (dx in listOf(9.0, 1.0, 4.0)) surface.move(dx)
        surface.host(100, 80)
        surface.pixel(102, 80, Color.RED)
        surface.pixel(107, 80, Color.TRANSPARENT)
    }

    @Test
    fun diagonalMatchSurvivesACloserPointOutsideOneAxisTolerance() {
        val surface = Surface()
        surface.host(90, 90, shape = true)
        surface.move(11.4, 11.4)
        surface.move(0.2, -1.4)
        surface.move(15.0)
        surface.host(100, 100)
        surface.pixel(115, 99, Color.RED)
        surface.pixel(100, 100, Color.TRANSPARENT)
    }

    @Test
    fun hidingAndWarpingAnchorsTheNextVisibleCursorAtTheHostPosition() {
        val surface = Surface()
        surface.host(40, 64, shape = true)
        surface.move(8.0)
        val hidden = RemoteCursorUpdate.Shape(1, 1, 0, 0, 1, 1, ByteArray(4))
        surface.cursor.update(RemoteCursorUpdate(7, 256, 256, 48, 64, hidden))
        surface.host(130, 64)
        surface.move(12.0)
        surface.pixel(142, 64, Color.TRANSPARENT)
        surface.host(130, 64, shape = true)
        surface.pixel(130, 64, Color.RED)
        surface.pixel(142, 64, Color.TRANSPARENT)

        surface.cursor.configure(7, 256, 256, hostOwnsPosition = false)
        surface.cursor.update(RemoteCursorUpdate(7, 256, 256, 130, 64, hidden))
        assertNotNull(surface.video.pointerIcon)
    }

    @Test
    fun stalledFeedbackFreezesTheLatestEndpointAndKeepsMatchingDelayedPositions() {
        val surface = Surface()
        surface.host(32, 64, shape = true)
        repeat(70) {
            surface.cursor.predictRelative(ViewDelta(514, 0)) // approximately two source px
            advance(2)
        }
        surface.pixel(160, 64, Color.RED)
        surface.cursor.previewRelative(ViewDelta(2056, 0)) // preview obeys the existing freeze
        surface.pixel(168, 64, Color.TRANSPARENT)
        advance(180)
        surface.host(92, 64) // ack report 30 after history filled at 64
        surface.pixel(160, 64, Color.RED)
        surface.host(172, 64) // compositor passed the frozen endpoint
        surface.pixel(172, 64, Color.RED)

        surface.cursor.predictRelative(ViewDelta(2056, 0))
        advance(1600)
        surface.pixel(180, 64, Color.RED)
        advance(401) // two missed heartbeats after input stopped
        surface.pixel(172, 64, Color.RED)
    }

    @Test
    fun continuousMotionShowsBeforeSendAndOnlyAcceptedBatchesEnterEchoHistory() {
        val surface = Surface()
        surface.host(32, 64, shape = true)
        var accepted = true
        var sent = 0
        val mouse = DirectDisplayCapturedPointer(surface.video, surface.cursor::previewRelative) { delta ->
            sent++
            if (accepted) surface.cursor.predictRelative(delta)
        }
        fun move(dx: Float) {
            val event = MotionEvent.obtain(10L, 10L, MotionEvent.ACTION_MOVE, dx, 0f, 0)
            event.source = InputDevice.SOURCE_MOUSE_RELATIVE
            try {
                mouse.move(event)
            } finally {
                event.recycle()
            }
        }
        move(8f)
        move(8f)
        surface.pixel(48, 64, Color.RED)
        assertEquals(1, sent)
        move(-8f) // reversing before send removes the preview
        surface.pixel(40, 64, Color.RED)
        surface.pixel(48, 64, Color.TRANSPARENT)
        move(4f)
        surface.host(40, 64) // first accepted batch is acknowledged while 4px are still local
        surface.pixel(44, 64, Color.RED)
        accepted = false
        mouse.flush()
        assertEquals(2, sent)
        surface.pixel(40, 64, Color.RED)
        surface.pixel(44, 64, Color.TRANSPARENT)

        accepted = true
        move(8f)
        surface.pixel(48, 64, Color.RED)
        surface.host(179, 180) // a warp overrides even a preview with no accepted batch pending
        surface.pixel(179, 180, Color.RED)
        surface.pixel(187, 180, Color.TRANSPARENT)
        mouse.flush()
        surface.pixel(187, 180, Color.RED)
        surface.pixel(195, 180, Color.TRANSPARENT)
        move(8f)
        surface.pixel(195, 180, Color.RED)
        mouse.reset()
        surface.pixel(187, 180, Color.RED)

        surface.host(250, 100)
        move(2f)
        move(32f)
        surface.pixel(255, 100, Color.RED)
        move(-40f) // apply the whole unsent batch from its original base, even after clamping
        surface.pixel(244, 100, Color.RED)
        mouse.flush()
        surface.pixel(244, 100, Color.RED)
    }

    @Test
    fun clampResizeFocusAndNewWireDiscardThePreviousPrediction() {
        val surface = Surface()
        surface.host(243, 100, shape = true)
        surface.cursor.predictRelative(ViewDelta(32768, 0))
        surface.pixel(255, 100, Color.RED)
        surface.host(255, 100)
        surface.cursor.predictRelative(ViewDelta(-2056, 0))
        surface.pixel(247, 100, Color.RED)
        surface.video.layout(0, 0, 128, 128)
        surface.pixel(127, 50, Color.RED)
        surface.cursor.predictRelative(ViewDelta(-8224, 0))
        surface.pixel(111, 50, Color.RED)
        surface.cursor.clearRelativePrediction()
        surface.pixel(127, 50, Color.RED)
        surface.cursor.configure(8, 256, 256, hostOwnsPosition = true)
        surface.host(127, 50) // delayed old-wire sample
        surface.pixel(127, 50, Color.TRANSPARENT)
    }

    private class Surface {
        private val context = ApplicationProvider.getApplicationContext<Context>()
        val video = View(context).apply { layout(0, 0, 256, 256) }
        val cursor = DirectDisplayCursorView(context, null).apply {
            layout(0, 0, 256, 256)
            bind(video)
            configure(7, 256, 256, hostOwnsPosition = true)
        }

        fun host(x: Int, y: Int, shape: Boolean = false) {
            val red = if (shape) RemoteCursorUpdate.Shape(5, 5, 2, 2, 5, 5,
                ByteArray(5 * 5 * 4) { if (it % 4 >= 2) -1 else 0 }) else null
            cursor.update(RemoteCursorUpdate(7, 256, 256, x, y, red))
        }

        fun move(dx: Double, dy: Double = 0.0) {
            val unitsPerPixel = POINTER_VIEW_UNITS / 255
            cursor.predictRelative(ViewDelta((dx * unitsPerPixel).roundToInt(), (dy * unitsPerPixel).roundToInt()))
        }

        fun pixel(x: Int, y: Int, expected: Int) {
            val bitmap = Bitmap.createBitmap(256, 256, Bitmap.Config.ARGB_8888)
            cursor.draw(Canvas(bitmap))
            assertEquals("pixel ($x, $y)", expected, bitmap.getPixel(x, y))
        }
    }

    private fun advance(ms: Long) = ShadowSystemClock.advanceBy(Duration.ofMillis(ms))
}
