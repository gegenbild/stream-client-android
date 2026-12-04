package com.limelight

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.RectF
import android.os.Build
import android.os.SystemClock
import android.util.AttributeSet
import android.view.PointerIcon
import android.view.View
import com.limelight.nvstream.quic.RemoteCursorUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate.ViewDelta
import kotlin.math.abs
import kotlin.math.roundToInt

/** Local cursor plane clipped to the same fitted video SurfaceView as the decoder. */
class DirectDisplayCursorView(context: Context, attrs: AttributeSet?) : View(context, attrs) {
    private val paint = Paint(Paint.FILTER_BITMAP_FLAG)
    private val rect = RectF()
    private var image: Bitmap? = null
    private var shape: RemoteCursorUpdate.Shape? = null
    private var position: RemoteCursorUpdate? = null
    private var streamId = 0L
    private var video: View? = null
    private var encodedWidth = 0
    private var encodedHeight = 0
    private var localX = 0f
    private var localY = 0f
    private var predictedUntil = 0L
    private var hostOwnsPosition = false
    private val viewport = Rect()
    private data class Step(val dx: Double, val dy: Double, var x: Double, var y: Double, val sentAt: Long)
    private val pending = ArrayDeque<Step>()
    private var unsent: ViewDelta? = null
    private var sourceUnitsX = 0.0
    private var sourceUnitsY = 0.0
    private var lastRelativeInput = 0L
    private var frozen = false
    private var waitingForAnchor = false
    private val expire = Runnable { expirePrediction() }

    fun bind(surface: View) {
        video = surface
        surface.addOnLayoutChangeListener { _, l, t, r, b, oldL, oldT, oldR, oldB ->
            if (l != oldL || t != oldT || r != oldR || b != oldB) clearRelativePrediction()
        }
    }

    fun configure(id: Long, width: Int, height: Int, hostOwnsPosition: Boolean = false) {
        val transportChanged = this.hostOwnsPosition != hostOwnsPosition
        this.hostOwnsPosition = hostOwnsPosition
        if (hostOwnsPosition) predictedUntil = 0
        if (id != streamId) {
            image = null
            shape = null
            position = null
            predictedUntil = 0
        }
        if (id != streamId || transportChanged || width != encodedWidth || height != encodedHeight) {
            clearRelativePrediction()
        }
        if (id != streamId || transportChanged) updatePointerIcon()
        streamId = id
        encodedWidth = width
        encodedHeight = height
        updateViewport()
        invalidate()
    }

    fun update(event: RemoteCursorUpdate) {
        if (event.wireId != streamId) return
        reconcilePrediction(event)
        position = event
        updateViewport()
        event.shape?.let { s ->
            // Bitmap.setPixels takes straight ARGB colors independent of native Skia byte order.
            val argb = IntArray(s.bitmapWidth * s.bitmapHeight) { i ->
                val offset = 4 * i
                val alpha = s.bgra[offset + 3].toInt() and 255
                if (alpha == 0) 0 else {
                    fun straight(channel: Int): Int = minOf(255,
                        ((s.bgra[offset + channel].toInt() and 255) * 255 + alpha / 2) / alpha)
                    (alpha shl 24) or (straight(2) shl 16) or (straight(1) shl 8) or straight(0)
                }
            }
            val wasVisible = image != null
            image = if (argb.any { it != 0 }) {
                Bitmap.createBitmap(argb, s.bitmapWidth, s.bitmapHeight, Bitmap.Config.ARGB_8888)
            } else null
            shape = s
            if (wasVisible != (image != null)) {
                clearRelativePrediction()
                predictedUntil = 0
            }
            updatePointerIcon()
        }
        invalidate()
    }

    /** Even NV12 content dimensions and chroma-aligned origin inside the encoded frame. */
    private fun updateViewport() {
        val cursor = position
        if (cursor == null || encodedWidth <= 0 || encodedHeight <= 0) {
            viewport.setEmpty()
            return
        }
        val fit = minOf(encodedWidth.toDouble() / cursor.sourceWidth, encodedHeight.toDouble() / cursor.sourceHeight)
        val w = maxOf(2, (cursor.sourceWidth * fit / 2).roundToInt() * 2)
        val h = maxOf(2, (cursor.sourceHeight * fit / 2).roundToInt() * 2)
        val l = (encodedWidth - w) / 4 * 2
        val t = (encodedHeight - h) / 4 * 2
        viewport.set(l, t, l + w, t + h)
        // Derivative of the host's absolute mapping, from fractional view units to source pixels.
        sourceUnitsX = (encodedWidth - 1) / POINTER_VIEW_UNITS / (w - 1) * (cursor.sourceWidth - 1)
        sourceUnitsY = (encodedHeight - 1) / POINTER_VIEW_UNITS / (h - 1) * (cursor.sourceHeight - 1)
    }

    private fun hasAnchor(cursor: RemoteCursorUpdate) = hostOwnsPosition && !viewport.isEmpty &&
        !waitingForAnchor && image != null && cursor.x in 0 until cursor.sourceWidth && cursor.y in 0 until cursor.sourceHeight

    private fun reachedHistoryLimit(now: Long) = pending.size >= MAX_PENDING_MOVES ||
        (pending.isNotEmpty() && now - pending.first().sentAt >= STALL_MS)

    /** The latest batch is displayed immediately and never participates in host echo matching. */
    internal fun previewRelative(delta: ViewDelta?) {
        val cursor = position
        val preview = if (delta != null && cursor != null && hasAnchor(cursor) && !frozen &&
            !reachedHistoryLimit(SystemClock.uptimeMillis())) delta else null
        if (preview != unsent) {
            unsent = preview
            invalidate()
        }
    }

    /** Track accepted batches until the compositor confirms their endpoints. */
    internal fun predictRelative(delta: ViewDelta) {
        val cursor = position ?: return
        if (!hasAnchor(cursor)) return
        val now = SystemClock.uptimeMillis()
        lastRelativeInput = now
        if (frozen) return
        if (reachedHistoryLimit(now)) {
            // Keep displaying the last endpoint and its history until the compositor catches up.
            frozen = true
            return
        }
        val dx = delta.dx * sourceUnitsX
        val dy = delta.dy * sourceUnitsY
        val baseX = pending.lastOrNull()?.x ?: cursor.x.toDouble()
        val baseY = pending.lastOrNull()?.y ?: cursor.y.toDouble()
        val x = (baseX + dx).coerceIn(0.0, cursor.sourceWidth - 1.0)
        val y = (baseY + dy).coerceIn(0.0, cursor.sourceHeight - 1.0)
        if (x == baseX && y == baseY) return
        if (pending.isEmpty()) postDelayed(expire, HARD_IDLE_MS)
        pending.addLast(Step(dx, dy, x, y, now))
        invalidate()
    }

    private fun reconcilePrediction(host: RemoteCursorUpdate) {
        waitingForAnchor = false
        val old = position
        if (old == null || host.sourceWidth != old.sourceWidth || host.sourceHeight != old.sourceHeight) {
            clearRelativePrediction()
            return
        }
        if (pending.isEmpty()) {
            if (host.x != old.x || host.y != old.y) previewRelative(null)
            return
        }
        if (host.x == old.x && host.y == old.y) {
            // A fresh position heartbeat settles a constrained cursor. A shape-only echo or
            // a heartbeat already in flight before the move must not undo a recent prediction.
            val now = SystemClock.uptimeMillis()
            if (host.shape == null && (now - lastRelativeInput >= STALL_MS ||
                    (frozen && now - pending.first().sentAt >= HEARTBEAT_MS))) {
                clearRelativePrediction()
            }
            return
        }
        val match = matchingStep(host)
        if (match == null) {
            clearRelativePrediction()
            return
        }
        while (pending.removeFirst() !== match) { /* discard through the acknowledged endpoint */ }
        if (pending.isEmpty()) {
            frozen = false
            removeCallbacks(expire)
            return
        }
        var x = host.x.toDouble()
        var y = host.y.toDouble()
        for (step in pending) {
            x = (x + step.dx).coerceIn(0.0, host.sourceWidth - 1.0)
            y = (y + step.dy).coerceIn(0.0, host.sourceHeight - 1.0)
            step.x = x
            step.y = y
        }
    }

    private fun matchingStep(host: RemoteCursorUpdate): Step? {
        var closest: Step? = null
        var distanceSquared = Double.POSITIVE_INFINITY
        for (step in pending) {
            val dx = step.x - host.x
            val dy = step.y - host.y
            if (abs(dx) > 1.5 || abs(dy) > 1.5) {
                // A later visit to this location may be a reversal still in flight.
                if (closest != null) break
                continue
            }
            // Multiple subpixel steps in a single pass can coalesce into one host report.
            val distance = dx * dx + dy * dy
            if (distance < distanceSquared) {
                closest = step
                distanceSquared = distance
            }
        }
        return closest
    }

    private fun expirePrediction() {
        if (pending.isEmpty()) return
        val remaining = HARD_IDLE_MS - (SystemClock.uptimeMillis() - lastRelativeInput)
        if (remaining > 0) {
            postDelayed(expire, remaining)
        } else {
            clearRelativePrediction()
            waitingForAnchor = true
        }
    }

    internal fun clearRelativePrediction() {
        removeCallbacks(expire)
        pending.clear()
        unsent = null
        frozen = false
        waitingForAnchor = false
        invalidate()
    }

    override fun onDetachedFromWindow() {
        clearRelativePrediction()
        super.onDetachedFromWindow()
    }

    private fun updatePointerIcon() {
        if (Build.VERSION.SDK_INT >= 24) {
            video?.pointerIcon = if (shape != null && !hostOwnsPosition) {
                PointerIcon.getSystemIcon(context, PointerIcon.TYPE_NULL)
            } else {
                null
            }
        }
    }

    /** Draw at Android's latest absolute mouse sample while its network echo is in flight. */
    fun predict(x: Float, y: Float) {
        if (image == null || hostOwnsPosition) return
        localX = x
        localY = y
        predictedUntil = SystemClock.uptimeMillis() + 120
        postInvalidateOnAnimation()
        postInvalidateDelayed(121)
    }

    override fun onDraw(canvas: Canvas) {
        val bmp = image ?: return
        val s = shape ?: return
        val cursor = position ?: return
        val v = video ?: return
        if (encodedWidth <= 0 || encodedHeight <= 0 || v.width <= 0 || v.height <= 0) return
        val vx = v.width.toFloat() / encodedWidth
        val vy = v.height.toFloat() / encodedHeight
        val sx = viewport.width() * vx / cursor.sourceWidth
        val sy = viewport.height() * vy / cursor.sourceHeight
        if (pending.isNotEmpty() && SystemClock.uptimeMillis() - lastRelativeInput >= HARD_IDLE_MS) expirePrediction()
        val latest = pending.lastOrNull()
        var sourceX = latest?.x ?: cursor.x.toDouble()
        var sourceY = latest?.y ?: cursor.y.toDouble()
        unsent?.let { batch ->
            sourceX = (sourceX + batch.dx * sourceUnitsX).coerceIn(0.0, cursor.sourceWidth - 1.0)
            sourceY = (sourceY + batch.dy * sourceUnitsY).coerceIn(0.0, cursor.sourceHeight - 1.0)
        }
        var x = viewport.left * vx + sourceX.toFloat() * sx
        var y = viewport.top * vy + sourceY.toFloat() * sy
        if (predictedUntil > SystemClock.uptimeMillis()) {
            if (abs(x - localX) <= 1.5f && abs(y - localY) <= 1.5f) {
                predictedUntil = 0
            } else {
                x = localX
                y = localY
            }
        }
        val left = v.left + x - s.hotspotX * sx
        val top = v.top + y - s.hotspotY * sy
        rect.set(left, top, left + s.width * sx, top + s.height * sy)
        canvas.save()
        canvas.clipRect(v.left, v.top, v.right, v.bottom)
        canvas.drawBitmap(bmp, null, rect, paint)
        canvas.restore()
    }
}

private const val MAX_PENDING_MOVES = 64
private const val STALL_MS = 500L
private const val HEARTBEAT_MS = 1000L
private const val HARD_IDLE_MS = 2000L
