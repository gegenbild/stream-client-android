package com.limelight.nvstream.quic.video

import android.content.Intent
import android.util.Base64
import android.view.Surface
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Physical-codec coverage for complete Annex-B direct-display access units.
 */
@RunWith(AndroidJUnit4::class)
@SdkSuppress(minSdkVersion = 26)
class DirectDisplayVideoDecoderInstrumentedTest {
    @Test
    fun highProfileLiveSequenceConfirmsAnActuallyRenderedFrame() {
        val scenario = launchSurfaceActivity()
        lateinit var activity: DirectDisplayVideoSurfaceTestActivity
        scenario.onActivity {
            activity = it
        }
        val surface = activity.awaitSurface(5, TimeUnit.SECONDS)
        val configurationReady = CountDownLatch(1)
        val keyFrameSubmitted = CountDownLatch(1)
        val firstSurfaceRelease = CountDownLatch(1)
        val firstFrame = CountDownLatch(1)
        val readyConfiguration = AtomicReference<AcceptedVideoConfiguration>()
        val submittedKeyFrameId = AtomicLong()
        val releasedToSurfaceFrameId = AtomicLong()
        val renderedFrameId = AtomicLong()
        val failures: MutableList<DirectDisplayVideoDecoderFailure> =
            Collections.synchronizedList(ArrayList())
        val decoder =
            DirectDisplayVideoDecoder(
                surface,
                object : DirectDisplayVideoDecoderListener {
                    override fun onConfigurationReady(
                        configuration: AcceptedVideoConfiguration,
                    ) {
                        readyConfiguration.set(configuration)
                        configurationReady.countDown()
                    }

                    override fun onFirstFrameRendered(frameId: Long) {
                        if (renderedFrameId.compareAndSet(0L, frameId)) {
                            firstFrame.countDown()
                        }
                    }

                    override fun onFirstFrameReleasedToSurface(frameId: Long) {
                        if (releasedToSurfaceFrameId.compareAndSet(0L, frameId)) {
                            firstSurfaceRelease.countDown()
                        }
                    }

                    override fun onKeyFrameSubmitted(frameId: Long) {
                        if (submittedKeyFrameId.compareAndSet(0L, frameId)) {
                            keyFrameSubmitted.countDown()
                        }
                    }

                    override fun onTerminalFailure(
                        failure: DirectDisplayVideoDecoderFailure,
                    ) {
                        failures.add(failure)
                        configurationReady.countDown()
                        firstFrame.countDown()
                    }
                },
                Executor(Runnable::run),
                DirectDisplayVideoDecoderLimits(maximumOwnedFrames = LIVE_SEQUENCE_FRAME_COUNT),
            )
        val encodedSequence =
            Base64.decode(HIGH_PROFILE_LIVE_SEQUENCE_BASE64, Base64.DEFAULT)
        val accessUnits = splitAudDelimitedAccessUnits(encodedSequence)
        encodedSequence.fill(0)
        val acceptedConfiguration = acceptedVideo()
        try {
            assertEquals(LIVE_SEQUENCE_FRAME_COUNT, accessUnits.size)
            assertEquals(
                DirectDisplayVideoConfigureResult.ACCEPTED,
                decoder.configure(acceptedConfiguration),
            )
            assertTrue(
                "MediaCodec backend did not become ready",
                configurationReady.await(5, TimeUnit.SECONDS),
            )
            assertSame(acceptedConfiguration, readyConfiguration.get())
            accessUnits.forEachIndexed { index, accessUnit ->
                assertEquals(
                    DirectDisplayVideoSubmitResult.ACCEPTED,
                    decoder.submitAccessUnit(
                        accessUnit,
                        FRAME_ID + index,
                        index == 0,
                        CODEC_CONFIGURATION_GENERATION,
                    ),
                )
            }
            assertTrue(
                "MediaCodec did not consume the complete IDR access unit",
                keyFrameSubmitted.await(5, TimeUnit.SECONDS),
            )
            assertEquals(FRAME_ID, submittedKeyFrameId.get())
            assertTrue(
                "MediaCodec did not release any decoded frame to the Surface",
                firstSurfaceRelease.await(5, TimeUnit.SECONDS),
            )
            assertTrue(
                releasedToSurfaceFrameId.get() in
                    FRAME_ID until FRAME_ID + LIVE_SEQUENCE_FRAME_COUNT,
            )
            assertTrue(
                "MediaCodec did not confirm any submitted frame as actually rendered",
                firstFrame.await(5, TimeUnit.SECONDS),
            )
            assertNull(failures.firstOrNull())
            assertTrue(
                renderedFrameId.get() in
                    FRAME_ID until FRAME_ID + LIVE_SEQUENCE_FRAME_COUNT,
            )
        } finally {
            decoder.close()
            try {
                assertTrue(
                    "MediaCodec frame-render callback thread did not exit",
                    awaitThreadExit(
                        DIRECT_DISPLAY_CALLBACK_THREAD_NAME,
                        2,
                        TimeUnit.SECONDS,
                    ),
                )
            } finally {
                scenario.close()
            }
        }
        assertTrue(accessUnits.all { accessUnit -> accessUnit.all { it == 0.toByte() } })
    }

    companion object {
        private const val WIDTH = 320
        private const val HEIGHT = 240
        private const val FRAME_ID = 1L
        private const val CODEC_CONFIGURATION_GENERATION = 7L
        private const val LIVE_SEQUENCE_FRAME_COUNT = 24

        /**
         * Launch the test-APK Activity that presents a real SurfaceView on the physical display.
         *
         * @return Resumed Activity scenario owning the visible Surface.
         */
        private fun launchSurfaceActivity():
            ActivityScenario<DirectDisplayVideoSurfaceTestActivity> {
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            val intent =
                Intent(
                    instrumentation.targetContext,
                    DirectDisplayVideoSurfaceTestActivity::class.java,
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            return ActivityScenario.launch(intent)
        }

        /**
         * Wait until no live thread retains the supplied diagnostic name.
         *
         * @param name Exact owned thread name.
         * @param timeout Maximum wait duration.
         * @param unit Timeout unit.
         * @return Whether every matching thread exited before the deadline.
         */
        private fun awaitThreadExit(
            name: String,
            timeout: Long,
            unit: TimeUnit,
        ): Boolean {
            val deadline = System.nanoTime() + unit.toNanos(timeout)
            do {
                if (Thread.getAllStackTraces().keys.none { it.isAlive && it.name == name }) {
                    return true
                }
                Thread.sleep(10L)
            } while (System.nanoTime() < deadline)
            return Thread.getAllStackTraces().keys.none { it.isAlive && it.name == name }
        }

        /**
         * Split a test stream at its four-byte Annex-B AUD start codes.
         *
         * @param encodedSequence Generated stream containing one AUD before every access unit.
         * @return Independently owned complete access units.
         */
        private fun splitAudDelimitedAccessUnits(
            encodedSequence: ByteArray,
        ): List<ByteArray> {
            val boundaries = ArrayList<Int>()
            for (index in 0..encodedSequence.size - AUD_PREFIX.size) {
                if (
                    AUD_PREFIX.indices.all { offset ->
                        encodedSequence[index + offset] == AUD_PREFIX[offset]
                    }
                ) {
                    boundaries.add(index)
                }
            }
            require(boundaries.firstOrNull() == 0) {
                "test stream must begin with an AUD"
            }
            return boundaries.mapIndexed { index, start ->
                val end = boundaries.getOrElse(index + 1) { encodedSequence.size }
                encodedSequence.copyOfRange(start, end)
            }
        }

        /**
         * Return the strict configuration encoded by [HIGH_PROFILE_LIVE_SEQUENCE_BASE64].
         */
        private fun acceptedVideo(): AcceptedVideoConfiguration =
            AcceptedVideoConfiguration(
                QuicVideoCodec.H264,
                100,
                8,
                QuicVideoChroma.YUV420,
                QuicVideoDynamicRange.SDR,
                WIDTH,
                HEIGHT,
                30,
                1,
                2_000,
                0,
                CODEC_CONFIGURATION_GENERATION,
                0,
                0,
            )

        /**
         * Generated 320x240 black H.264 High-profile Annex-B live sequence.
         *
         * <p>The first complete access unit contains AUD, SPS, PPS, SEI, and a three-slice IDR.
         * It is followed by 23 distinct three-slice prediction access units so codecs with a
         * startup output-buffer delay can reach actual Surface presentation without an artificial
         * end-of-stream signal.
         */
        private const val HIGH_PROFILE_LIVE_SEQUENCE_BASE64 =
            "AAAAAQkQAAAAAWdkAA2stAoP2AiAAAADAIAAAB5HihVQAAAAAWjvD8sAAAEGBf//Y9xF6b3m2Ui3lizYINkj7u94" +
                "MjY0IC0gY29yZSAxNjUgcjMyMjIgYjM1NjA1YSAtIEguMjY0L01QRUctNCBBVkMgY29kZWMgLSBDb3B5bGVmdCAy" +
                "MDAzLTIwMjUgLSBodHRwOi8vd3d3LnZpZGVvbGFuLm9yZy94MjY0Lmh0bWwgLSBvcHRpb25zOiBjYWJhYz0xIHJl" +
                "Zj0xIGRlYmxvY2s9MTowOjAgYW5hbHlzZT0weDM6MHgxMTMgbWU9aGV4IHN1Ym1lPTIgcHN5PTEgcHN5X3JkPTEu" +
                "MDA6MC4wMCBtaXhlZF9yZWY9MCBtZV9yYW5nZT0xNiBjaHJvbWFfbWU9MSB0cmVsbGlzPTAgOHg4ZGN0PTEgY3Ft" +
                "PTAgZGVhZHpvbmU9MjEsMTEgZmFzdF9wc2tpcD0xIGNocm9tYV9xcF9vZmZzZXQ9MCB0aHJlYWRzPTMgbG9va2Fo" +
                "ZWFkX3RocmVhZHM9MyBzbGljZWRfdGhyZWFkcz0xIHNsaWNlcz0zIG5yPTAgZGVjaW1hdGU9MSBpbnRlcmxhY2Vk" +
                "PTAgYmx1cmF5X2NvbXBhdD0wIGNvbnN0cmFpbmVkX2ludHJhPTAgYmZyYW1lcz0wIHdlaWdodHA9MSBrZXlpbnQ9" +
                "NjAga2V5aW50X21pbj0zMSBzY2VuZWN1dD0wIGludHJhX3JlZnJlc2g9MCByYz1jcmYgbWJ0cmVlPTAgY3JmPTIz" +
                "LjAgcWNvbXA9MC42MCBxcG1pbj0wIHFwbWF4PTY5IHFwc3RlcD00IGlwX3JhdGlvPTEuNDAgYXE9MToxLjAwAIAA" +
                "AAFliIQEr+T/BeD+9Dtfd7P++8d+aZVCc9ku/HVvkO5ex13CAAWD5klc8w80nrD9PAzAAAElDscRAAABZQMoiEBK" +
                "/+T/BeD+9Dtfd7P++8d+aZVCc9ku/HVvkO5ex13CAAWD5klc8w80nrD9PAzAAAElDscRAAABZQGSIhASv+T/BeD+" +
                "9Dtfd7P++8d+aZVCc9ku/HVvkO5ex13CAAWD5klc8w80nrD9PAzAAAElDscRAAAAAQkwAAABQZomIJX//rUqgAmY" +
                "AAABQQMpomIJX/61KoAJmAAAAUEBkmiYglf//rUqgAmYAAAAAQkwAAABQZpGIJ3//rUqgAmZAAABQQMppGIJ3/61" +
                "KoAJmQAAAUEBkmkYgnf//rUqgAmZAAAAAQkwAAABQZpmIJ3//rUqgAmYAAABQQMppmIJ3/61KoAJmAAAAUEBkmmY" +
                "gnf//rUqgAmYAAAAAQkwAAABQZqGIJ3//rUqgAmZAAABQQMpqGIJ3/61KoAJmQAAAUEBkmoYgnf//rUqgAmZAAAA" +
                "AQkwAAABQZqmIJ3//rUqgAmZAAABQQMpqmIJ3/61KoAJmQAAAUEBkmqYgnf//rUqgAmZAAAAAQkwAAABQZrGIKX/" +
                "/taMsAJ3AAABQQMprGIKX/7WjLACdwAAAUEBkmsYgpf//taMsAJ3AAAAAQkwAAABQZrmIKX//taMsAJ3AAABQQMp" +
                "rmIKX/7WjLACdwAAAUEBkmuYgpf//taMsAJ3AAAAAQkwAAABQZsGIKX//taMsAJ2AAABQQMpsGIKX/7WjLACdgAA" +
                "AUEBkmwYgpf//taMsAJ2AAAAAQkwAAABQZsmIKX//taMsAJ2AAABQQMpsmIKX/7WjLACdgAAAUEBkmyYgpf//taM" +
                "sAJ2AAAAAQkwAAABQZtGIKX//taMsAJ3AAABQQMptGIKX/7WjLACdwAAAUEBkm0Ygpf//taMsAJ3AAAAAQkwAAAB" +
                "QZtmIKX//taMsAJ2AAABQQMptmIKX/7WjLACdgAAAUEBkm2Ygpf//taMsAJ2AAAAAQkwAAABQZuGIKX//taMsAJ2" +
                "AAABQQMpuGIKX/7WjLACdgAAAUEBkm4Ygpf//taMsAJ2AAAAAQkwAAABQZumIKX//taMsAJ3AAABQQMpumIKX/7W" +
                "jLACdwAAAUEBkm6Ygpf//taMsAJ3AAAAAQkwAAABQZvGIKX//taMsAJ3AAABQQMpvGIKX/7WjLACdwAAAUEBkm8Y" +
                "gpf//taMsAJ3AAAAAQkwAAABQZvmIKX//taMsAJ3AAABQQMpvmIKX/7WjLACdwAAAUEBkm+Ygpf//taMsAJ3AAAA" +
                "AQkwAAABQZoGIKX//taMsAJ2AAABQQMpoGIKX/7WjLACdgAAAUEBkmgYgpf//taMsAJ2AAAAAQkwAAABQZomIKX/" +
                "/taMsAJ2AAABQQMpomIKX/7WjLACdgAAAUEBkmiYgpf//taMsAJ2AAAAAQkwAAABQZpGIKX//taMsAJ3AAABQQMp" +
                "pGIKX/7WjLACdwAAAUEBkmkYgpf//taMsAJ3AAAAAQkwAAABQZpmIKX//taMsAJ2AAABQQMppmIKX/7WjLACdgAA" +
                "AUEBkmmYgpf//taMsAJ2AAAAAQkwAAABQZqGIKX//taMsAJ2AAABQQMpqGIKX/7WjLACdgAAAUEBkmoYgpf//taM" +
                "sAJ2AAAAAQkwAAABQZqmIKX//taMsAJ3AAABQQMpqmIKX/7WjLACdwAAAUEBkmqYgpf//taMsAJ3AAAAAQkwAAAB" +
                "QZrGIKX//taMsAJ2AAABQQMprGIKX/7WjLACdgAAAUEBkmsYgpf//taMsAJ2AAAAAQkwAAABQZrmIKX//taMsAJ3" +
                "AAABQQMprmIKX/7WjLACdwAAAUEBkmuYgpf//taMsAJ3"

        private val AUD_PREFIX =
            byteArrayOf(0, 0, 0, 1, 9)
    }
}
