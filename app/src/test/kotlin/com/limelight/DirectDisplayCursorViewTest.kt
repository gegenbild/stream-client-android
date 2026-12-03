package com.limelight

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.view.View
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.RemoteCursorUpdate
import java.nio.ByteBuffer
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
}
