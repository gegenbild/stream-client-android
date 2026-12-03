package com.limelight

import android.view.InputDevice
import android.view.MotionEvent
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate.Scroll
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DirectDisplayCapturedTouchpadTest {
    private var moves = 0
    private var taps = 0
    private val rolls = mutableListOf<Scroll>()
    private val pad = DirectDisplayCapturedTouchpad(254, { moves++ }, { taps++ }, { rolls.add(it) })
    private val finger = Contact(7, 100f, 110f)

    @Test
    fun singleTapClicksOnceAndPhysicalClickDragLongPressOrCancellationNeverTap() {
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_UP, finger.copy(y = 111f), time = 100)
        assertEquals(1, taps)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_BUTTON_PRESS, finger, buttons = MotionEvent.BUTTON_PRIMARY)
        event(MotionEvent.ACTION_BUTTON_RELEASE, finger)
        event(MotionEvent.ACTION_UP, finger)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_MOVE, finger.copy(x = 145f))
        event(MotionEvent.ACTION_UP, finger)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_UP, finger, time = 700)
        event(MotionEvent.ACTION_DOWN, finger)
        pad.reset()
        event(MotionEvent.ACTION_UP, finger)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_UP, finger.copy(id = 1))
        assertEquals(1, taps)
        assertEquals(1, moves)
    }

    @Test
    fun twoFingerNaturalScrollTracksIdsAndDoesNotMoveOrClickAfterLifting() {
        val second = Contact(3, 140f, 150f)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_POINTER_DOWN or (1 shl MotionEvent.ACTION_POINTER_INDEX_SHIFT), finger, second)
        val f = finger.copy(x = finger.x + 10f, y = finger.y - 60f)
        val s = second.copy(x = second.x + 10f, y = second.y - 60f)
        event(MotionEvent.ACTION_MOVE, s, f)
        assertEquals(listOf(Scroll(null, -120, -20)), rolls)
        event(MotionEvent.ACTION_POINTER_UP, s, f)
        event(MotionEvent.ACTION_MOVE, f.copy(x = 33f, y = 180f))
        event(MotionEvent.ACTION_UP, f)
        assertEquals(0, taps)
        assertEquals(0, moves)
        event(MotionEvent.ACTION_DOWN, finger)
        event(MotionEvent.ACTION_MOVE, finger.copy(x = 190f))
        event(MotionEvent.ACTION_UP, finger.copy(x = 191f))
        assertEquals(1, moves)
        assertEquals(0, taps)
    }

    private data class Contact(val id: Int, val x: Float, val y: Float)

    private fun event(action: Int, vararg fingers: Contact, time: Long = 10, buttons: Int = 0) {
        val props = fingers.map {
            MotionEvent.PointerProperties().apply { id = it.id; toolType = MotionEvent.TOOL_TYPE_FINGER }
        }.toTypedArray()
        val coords = fingers.map {
            MotionEvent.PointerCoords().apply { x = it.x; y = it.y }
        }.toTypedArray()
        val event = MotionEvent.obtain(10L, time, action, fingers.size, props, coords, 0, buttons,
            1f, 1f, 3, 0, InputDevice.SOURCE_TOUCHPAD, 0)
        try {
            pad.accept(event)
        } finally {
            event.recycle()
        }
    }
}
