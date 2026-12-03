package com.limelight

import android.view.MotionEvent
import android.view.ViewConfiguration
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import kotlin.math.hypot

/** Android's raw captured touchpads expose contacts and button state, without platform gestures. */
internal class DirectDisplayCapturedTouchpad(
    densityDpi: Int,
    private val move: (MotionEvent) -> Unit,
    private val tap: () -> Unit,
    private val scroll: (DirectDisplayPointerUpdate.Scroll) -> Unit,
) {
    private val fallbackUnitsPerMm = densityDpi.coerceAtLeast(1) / 25.4f
    private var xUnitsPerMm = fallbackUnitsPerMm
    private var yUnitsPerMm = fallbackUnitsPerMm
    private var singleId = -1
    private var tapEligible = false
    private var startTime = 0L
    private var startX = 0f
    private var startY = 0f
    private var scrollIdA = -1
    private var scrollIdB = -1
    private var centerX = 0f
    private var centerY = 0f
    private var verticalRemainder = 0.0
    private var horizontalRemainder = 0.0

    fun reset() {
        singleId = -1
        tapEligible = false
        scrollIdA = -1
        scrollIdB = -1
        verticalRemainder = 0.0
        horizontalRemainder = 0.0
    }

    fun accept(event: MotionEvent) {
        if (event.buttonState != 0 || event.actionButton != 0) tapEligible = false
        when (event.actionMasked) {
            MotionEvent.ACTION_DOWN -> {
                reset()
                singleId = event.getPointerId(0)
                startTime = event.eventTime
                startX = event.x
                startY = event.y
                tapEligible = event.buttonState == 0 && event.actionButton == 0
                xUnitsPerMm = resolution(event, MotionEvent.AXIS_X)
                yUnitsPerMm = resolution(event, MotionEvent.AXIS_Y)
            }
            MotionEvent.ACTION_POINTER_DOWN, MotionEvent.ACTION_POINTER_UP -> {
                // A remaining finger after scrolling must not move the pointer or generate a tap.
                reset()
                val lifted = if (event.actionMasked == MotionEvent.ACTION_POINTER_UP) event.actionIndex else -1
                val remaining = (0 until event.pointerCount).filter { it != lifted }
                if (remaining.size != 2) return
                val (a, b) = remaining
                scrollIdA = event.getPointerId(a)
                scrollIdB = event.getPointerId(b)
                centerX = (event.getX(a) + event.getX(b)) * .5f
                centerY = (event.getY(a) + event.getY(b)) * .5f
            }
            MotionEvent.ACTION_MOVE -> {
                if (event.pointerCount == 1 && event.getPointerId(0) == singleId) {
                    for (i in 0 until event.historySize) checkTapSlop(event.getHistoricalX(i), event.getHistoricalY(i))
                    checkTapSlop(event.x, event.y)
                    move(event)
                } else if (event.pointerCount == 2) {
                    scrollContacts(event)
                }
            }
            MotionEvent.ACTION_UP -> {
                checkTapSlop(event.x, event.y)
                val clicked = tapEligible && event.getPointerId(0) == singleId &&
                    event.eventTime - startTime in 0L..ViewConfiguration.getDoubleTapTimeout().toLong()
                reset()
                if (clicked) tap()
            }
            MotionEvent.ACTION_CANCEL -> reset()
            MotionEvent.ACTION_BUTTON_PRESS, MotionEvent.ACTION_BUTTON_RELEASE -> tapEligible = false
        }
    }

    private fun resolution(event: MotionEvent, axis: Int): Float =
        event.device?.getMotionRange(axis, event.source)?.resolution?.takeIf { it.isFinite() && it > 0f }
            ?: fallbackUnitsPerMm

    private fun checkTapSlop(x: Float, y: Float) {
        if (tapEligible) tapEligible = hypot((x - startX) / xUnitsPerMm, (y - startY) / yUnitsPerMm) <= 2f
    }

    private fun scrollContacts(event: MotionEvent) {
        if (scrollIdA < 0 || scrollIdB < 0) return
        val a = event.findPointerIndex(scrollIdA)
        val b = event.findPointerIndex(scrollIdB)
        if (a < 0 || b < 0) return
        val x = (event.getX(a) + event.getX(b)) * .5f
        val y = (event.getY(a) + event.getY(b)) * .5f
        // Natural scrolling. Six mm of travel corresponds to one 120-unit wheel detent.
        val horizontal = horizontalRemainder + (centerX - x) / xUnitsPerMm * 20.0
        val vertical = verticalRemainder + (y - centerY) / yUnitsPerMm * 20.0
        centerX = x
        centerY = y
        if (!vertical.isFinite() || !horizontal.isFinite()) return
        val v = vertical.toInt().coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
        val h = horizontal.toInt().coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
        horizontalRemainder = horizontal % 1.0
        verticalRemainder = vertical % 1.0
        if (v != 0 || h != 0) scroll(DirectDisplayPointerUpdate.Scroll(null, v, h))
    }
}
