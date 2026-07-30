package com.limelight.nvstream.quic.video

import android.app.Activity
import android.os.Bundle
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Debug-only Activity exposing a physically composited SurfaceView to device tests.
 *
 * <p>A detached SurfaceTexture can accept codec buffers without presenting them. This Activity
 * keeps the validation target visible so MediaCodec's frame-render callback proves actual Surface
 * presentation.
 */
class DirectDisplayVideoSurfaceTestActivity : Activity(), SurfaceHolder.Callback {
    private val surfaceCreated = CountDownLatch(1)

    @Volatile
    private var renderSurface: Surface? = null

    /**
     * Create and display the SurfaceView used by the codec test.
     *
     * @param savedInstanceState Previous Activity state, when restored.
     */
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val surfaceView =
            SurfaceView(this).apply {
                keepScreenOn = true
                holder.addCallback(this@DirectDisplayVideoSurfaceTestActivity)
            }
        setContentView(surfaceView)
    }

    /**
     * Publish the valid visible Surface.
     *
     * @param holder SurfaceView holder whose Surface was created.
     */
    override fun surfaceCreated(holder: SurfaceHolder) {
        renderSurface = holder.surface
        surfaceCreated.countDown()
    }

    /**
     * Ignore visible-surface size changes.
     *
     * @param holder SurfaceView holder.
     * @param format Native pixel format.
     * @param width Surface width in pixels.
     * @param height Surface height in pixels.
     */
    override fun surfaceChanged(
        holder: SurfaceHolder,
        format: Int,
        width: Int,
        height: Int,
    ) = Unit

    /**
     * Stop publishing a Surface after its window is removed.
     *
     * @param holder SurfaceView holder whose Surface was destroyed.
     */
    override fun surfaceDestroyed(holder: SurfaceHolder) {
        renderSurface = null
    }

    /**
     * Wait until the Activity owns a valid visible Surface.
     *
     * @param timeout Maximum wait duration.
     * @param unit Timeout unit.
     * @return Caller-borrowed Surface valid until this Activity closes.
     */
    fun awaitSurface(
        timeout: Long,
        unit: TimeUnit,
    ): Surface {
        check(surfaceCreated.await(timeout, unit)) {
            "visible SurfaceView was not created"
        }
        return checkNotNull(renderSurface).also {
            check(it.isValid) {
                "visible SurfaceView created an invalid Surface"
            }
        }
    }
}
