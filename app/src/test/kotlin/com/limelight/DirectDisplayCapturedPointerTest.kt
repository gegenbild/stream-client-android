package com.limelight

import android.content.Context
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate.Delta
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DirectDisplayCapturedPointerTest {
    private val view = object : View(ApplicationProvider.getApplicationContext<Context>()) {
        var nextFrame: Runnable? = null
        var grants = 0
        var releases = 0
        var captured = false
        init {
            isFocusableInTouchMode = true
        }
        override fun hasPointerCapture() = captured
        override fun requestPointerCapture() { grants++ }
        override fun releasePointerCapture() { releases++ }
        override fun postOnAnimation(action: Runnable) {
            check(nextFrame == null)
            nextFrame = action
        }
        override fun removeCallbacks(action: Runnable): Boolean {
            if (nextFrame !== action) return false
            nextFrame = null
            return true
        }
    }
    private val sent = mutableListOf<Delta>()
    private val mouse = DirectDisplayCapturedPointer(view) { sent.add(it) }

    @Test
    fun focusOrMenuReleaseCancelsPendingCaptureAndRejectsItsLateGrant() {
        mouse.setCapture(true)
        mouse.setCapture(true)
        assertEquals(1, view.grants)
        mouse.setCapture(false)
        assertEquals(1, view.releases)

        view.captured = true
        mouse.captureChanged(captured = true, eligible = false)
        assertEquals(2, view.releases)
        view.captured = false
        mouse.captureChanged(captured = false, eligible = false)
        mouse.setCapture(true)
        assertEquals(2, view.grants)
    }

    @Test
    fun batchesRelativeSamplesAndFlushesOnceBeforeAnEdge() {
        move(InputDevice.SOURCE_MOUSE_RELATIVE, coords(4.5f, -3.25f), coords(-1.25f, 2f))
        move(InputDevice.SOURCE_MOUSE_RELATIVE, coords(2f, .5f))
        assertEquals(emptyList<Delta>(), sent)
        mouse.flush()
        assertNull(view.nextFrame)
        assertEquals(listOf(Delta(5, 0)), sent)

        // The fractional remainder belongs to the same capture until a focus or wire change.
        move(InputDevice.SOURCE_MOUSE_RELATIVE, coords(.75f, -.25f))
        requireNotNull(view.nextFrame).also { view.nextFrame = null }.run()
        assertEquals(listOf(Delta(5, 0), Delta(1, -1)), sent)
    }

    @Test
    fun touchscreenMouseStartsAtHostPositionAndRetainsOnlyLocalDisplacements() {
        val source = InputDevice.SOURCE_TOUCHSCREEN
        move(source, coords(900f, 700f), action = MotionEvent.ACTION_HOVER_ENTER)
        move(source, coords(900f, 700f), action = MotionEvent.ACTION_BUTTON_PRESS)
        mouse.flush()
        assertEquals(emptyList<Delta>(), sent)
        move(source, coords(901f, 697f), coords(907f, 694f))
        mouse.flush()
        assertEquals(listOf(Delta(7, -6)), sent)
        move(source, coords(907f, 694f), action = MotionEvent.ACTION_HOVER_EXIT)
        move(source, coords(300f, 120f))
        mouse.flush()
        assertEquals(listOf(Delta(7, -6)), sent)

        // New session/device/focus. The first historical sample is the new reference.
        mouse.reset()
        move(source, coords(29f, 70f), coords(32f, 66f))
        mouse.flush()
        assertEquals(listOf(Delta(7, -6), Delta(3, -4)), sent)
    }

    @Test
    fun touchpadUsesRelativeAxesAndCaptureLossDropsQueuedMotion() {
        move(InputDevice.SOURCE_TOUCHPAD, coords(890f, 620f, -2.5f, 3.25f))
        mouse.flush()
        assertEquals(listOf(Delta(-2, 3)), sent)
        move(InputDevice.SOURCE_TOUCHPAD, coords(900f, 610f, -1f, 1f))
        mouse.reset()
        assertNull(view.nextFrame)
        move(InputDevice.SOURCE_TOUCHPAD, coords(899f, 611f, -.5f, .75f))
        mouse.flush()
        move(InputDevice.SOURCE_MOUSE, coords(999f, 777f))
        mouse.flush()
        assertEquals(listOf(Delta(-2, 3)), sent)
    }

    private fun move(source: Int, vararg samples: MotionEvent.PointerCoords, action: Int = MotionEvent.ACTION_MOVE) {
        val props = MotionEvent.PointerProperties().apply {
            id = 0
            toolType = if (source == InputDevice.SOURCE_TOUCHPAD) MotionEvent.TOOL_TYPE_FINGER else MotionEvent.TOOL_TYPE_MOUSE
        }
        val event = MotionEvent.obtain(1L, 1L, action, 1, arrayOf(props),
            arrayOf(samples.first()), 0, 0, 1f, 1f, 1, 0, source, 0)
        try {
            for (i in 1 until samples.size) event.addBatch(1L + i, arrayOf(samples[i]), 0)
            if (directDisplayTouchscreenMouse(event)) mouse.moveFromTouchscreenMouse(event) else mouse.move(event)
        } finally {
            event.recycle()
        }
    }

    private fun coords(x: Float, y: Float, dx: Float = 0f, dy: Float = 0f) =
        MotionEvent.PointerCoords().apply {
            this.x = x
            this.y = y
            setAxisValue(MotionEvent.AXIS_RELATIVE_X, dx)
            setAxisValue(MotionEvent.AXIS_RELATIVE_Y, dy)
        }
}
