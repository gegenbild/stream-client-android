package com.limelight

import android.os.Build
import android.view.InputDevice
import android.view.MotionEvent
import android.view.View
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate.ViewDelta

internal const val POINTER_VIEW_UNITS = 65536.0

/** Manage Android pointer capture and batch its relative motion until the next frame or input edge. */
internal class DirectDisplayCapturedPointer(
    private val view: View,
    private val preview: (ViewDelta?) -> Unit,
    private val send: (ViewDelta) -> Unit,
) {
    private var captureRequested = false
    private var x = 0.0
    private var y = 0.0
    private var touchscreenMouseX = Float.NaN
    private var touchscreenMouseY = Float.NaN
    val hasTouchscreenMouseSample: Boolean get() = touchscreenMouseX.isFinite()
    private var scheduled = false
    private val frame = Runnable { nextFrame() }

    init {
        view.addOnLayoutChangeListener { _, l, t, r, b, oldL, oldT, oldR, oldB ->
            if (l != oldL || r != oldR || t != oldT || b != oldB) {
                // Pending deltas were already converted using the old size. Rebase OEM samples.
                flush()
                reset()
            }
        }
    }

    private fun nextFrame() {
        if (hasMovement()) {
            drain()
            if (scheduled) view.postOnAnimation(frame)
        } else {
            scheduled = false
        }
    }

    fun setCapture(enabled: Boolean) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        if (!enabled) {
            if (captureRequested || view.hasPointerCapture()) view.releasePointerCapture()
            captureRequested = false
        } else if (!captureRequested && !view.hasPointerCapture() && view.requestFocus()) {
            captureRequested = true
            view.requestPointerCapture()
        }
    }

    fun captureChanged(captured: Boolean, eligible: Boolean) {
        captureRequested = captured
        // A pending grant can arrive after the menu opened or window focus changed.
        if (captured && !eligible) setCapture(false)
    }

    fun move(event: MotionEvent) {
        val touchpad = event.isFromSource(InputDevice.SOURCE_TOUCHPAD)
        if (!touchpad && !event.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)) return
        if (event.pointerCount != 1) return
        // Android exposes absolute finger locations in X/Y on a captured touchpad.
        val axisX = if (touchpad) MotionEvent.AXIS_RELATIVE_X else MotionEvent.AXIS_X
        val axisY = if (touchpad) MotionEvent.AXIS_RELATIVE_Y else MotionEvent.AXIS_Y
        for (h in 0 until event.historySize) {
            add(event.getHistoricalAxisValue(axisX, h), event.getHistoricalAxisValue(axisY, h))
        }
        add(event.getAxisValue(axisX), event.getAxisValue(axisY))
        schedule()
    }

    /** Some OEM mice retain local screen coordinates. Only send their displacement. */
    fun moveFromTouchscreenMouse(event: MotionEvent) {
        if (event.actionMasked == MotionEvent.ACTION_HOVER_EXIT) {
            flush()
            touchscreenMouseX = Float.NaN
            return
        }
        if (!event.x.isFinite() || !event.y.isFinite()) return
        if (event.actionMasked == MotionEvent.ACTION_MOVE || event.actionMasked == MotionEvent.ACTION_HOVER_MOVE) {
            // Absolute samples telescope: the displacement of a whole batch is last minus first.
            val firstX = if (event.historySize == 0) event.x else event.getHistoricalX(0)
            val firstY = if (event.historySize == 0) event.y else event.getHistoricalY(0)
            add(event.x - if (hasTouchscreenMouseSample) touchscreenMouseX else firstX,
                event.y - if (hasTouchscreenMouseSample) touchscreenMouseY else firstY)
        }
        touchscreenMouseX = event.x
        touchscreenMouseY = event.y
        schedule()
    }

    private fun hasMovement() = x.toInt() != 0 || y.toInt() != 0

    private fun schedule() {
        if (scheduled) {
            // Preview the whole unsent batch, including reversal to zero within a frame.
            preview(currentBatch())
        } else if (hasMovement()) {
            scheduled = true
            // Start immediately after an idle frame, then send at most once per vsync until idle.
            drain()
            if (scheduled) view.postOnAnimation(frame)
        }
    }

    private fun add(dx: Float, dy: Float) {
        if (dx.isFinite() && dy.isFinite() && view.width > 0 && view.height > 0) {
            x += dx * POINTER_VIEW_UNITS / view.width
            y += dy * POINTER_VIEW_UNITS / view.height
        }
    }

    fun flush() {
        drain()
    }

    private fun currentBatch(): ViewDelta? = if (hasMovement()) ViewDelta(x.toInt(), y.toInt()) else null

    private fun drain() {
        val batch = currentBatch()
        // Keep subpixel precision but discard excess if a driver exceeds the wire range.
        x %= 1.0
        y %= 1.0
        preview(null)
        if (batch != null) send(batch)
    }

    fun reset() {
        view.removeCallbacks(frame)
        scheduled = false
        x = 0.0
        y = 0.0
        touchscreenMouseX = Float.NaN
        preview(null)
    }
}
