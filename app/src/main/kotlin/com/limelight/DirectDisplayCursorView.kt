package com.limelight

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.RectF
import android.os.Build
import android.os.SystemClock
import android.util.AttributeSet
import android.view.PointerIcon
import android.view.View
import com.limelight.nvstream.quic.RemoteCursorUpdate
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

    fun bind(surface: View) {
        video = surface
        surface.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> invalidate() }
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
        if (id != streamId || transportChanged) updatePointerIcon()
        streamId = id
        encodedWidth = width
        encodedHeight = height
        invalidate()
    }

    fun update(event: RemoteCursorUpdate) {
        if (event.wireId != streamId) return
        position = event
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
            image = Bitmap.createBitmap(argb, s.bitmapWidth, s.bitmapHeight, Bitmap.Config.ARGB_8888)
            shape = s
            updatePointerIcon()
        }
        invalidate()
    }

    private fun updatePointerIcon() {
        if (Build.VERSION.SDK_INT >= 24) {
            video?.pointerIcon = if (image != null && !hostOwnsPosition) {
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
        // Match the encoder's even NV12 viewport and its even chroma-aligned origin.
        val fit = minOf(encodedWidth.toDouble() / cursor.sourceWidth, encodedHeight.toDouble() / cursor.sourceHeight)
        val fw = maxOf(2, (cursor.sourceWidth * fit / 2).roundToInt() * 2)
        val fh = maxOf(2, (cursor.sourceHeight * fit / 2).roundToInt() * 2)
        val vx = v.width.toFloat() / encodedWidth
        val vy = v.height.toFloat() / encodedHeight
        val sx = fw * vx / cursor.sourceWidth
        val sy = fh * vy / cursor.sourceHeight
        var x = (encodedWidth - fw) / 4 * 2 * vx + cursor.x * sx
        var y = (encodedHeight - fh) / 4 * 2 * vy + cursor.y * sy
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
