package com.limelight

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.os.Bundle
import android.os.Looper
import android.content.pm.ActivityInfo
import android.view.Gravity
import android.view.InputDevice
import android.view.KeyEvent
import android.view.LayoutInflater
import android.view.MotionEvent
import android.view.View
import android.widget.Button
import android.widget.FrameLayout
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.test.core.app.ApplicationProvider
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.input.DirectDisplayPointerButton
import com.limelight.preferences.DirectDisplaySettings
import com.limelight.ui.StreamView
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowToast
import java.util.concurrent.TimeUnit

/**
 * Exercises the internal direct-stream Activity's minimal exact-selection boundary.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
class DirectDisplayStreamActivityTest {
    /** The typed store snapshot maps every media field without changing bitrate units. */
    @Test
    fun typedSettingsMapExactlyToActivityMediaPreferences() {
        val selected =
            DirectDisplaySettings(
                2560,
                1440,
                90,
                1,
                19_999,
                true,
                false,
                64,
            ).toDirectDisplayMediaPreferences()

        assertEquals(2560, selected.video.width)
        assertEquals(1440, selected.video.height)
        assertEquals(90L, selected.video.frameRateNumerator)
        assertEquals(1L, selected.video.frameRateDenominator)
        assertEquals(19_999L, selected.video.bitrateKbps)
        assertTrue(selected.enableAudioFx)
    }

    @Test
    fun hevcPreferenceRequiresAMatchingDeviceAndRetainsTheH264Fallback() {
        val target = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION)
        val settings = DirectDisplaySettings(1280, 720, 60, 1, 10_000, false, false, 64, preferHevc = true)
        fun codecs(prefer: Boolean, supported: Boolean) = settings.copy(preferHevc = prefer)
            .toDirectDisplayMediaPreferences(supported).video.createStartRequest(target).codecPreferences
        val h264 = com.limelight.nvstream.quic.QuicVideoCodec.H264
        val hevc = com.limelight.nvstream.quic.QuicVideoCodec.HEVC
        assertEquals(listOf(hevc, h264), codecs(true, true))
        assertEquals(listOf(h264), codecs(true, false))
        assertEquals(listOf(h264), codecs(false, true))
    }

    /**
     * Verifies the explicit Intent carries exactly Host ID, Display ID, and catalog revision.
     */
    @Test
    fun intentCarriesOnlyCanonicalSelectionIdentity() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val target =
            DirectDisplayLaunchTarget(
                HOST_ID_TEXT,
                DISPLAY_ID,
                CATALOG_REVISION,
            )

        val intent = DirectDisplayStreamActivity.createIntent(context, target)

        assertEquals(
            DirectDisplayStreamActivity::class.java.name,
            intent.component?.className,
        )
        assertEquals(3, requireNotNull(intent.extras).keySet().size)
        val decoded =
            requireNotNull(
                DirectDisplayStreamActivity.decodeLaunchTarget(intent),
            )
        assertEquals(HOST_ID_TEXT, decoded.hostId)
        assertEquals(CATALOG_REVISION, decoded.catalogRevision)
        assertArrayEquals(DISPLAY_ID, decoded.copyDisplayId())
        assertArrayEquals(
            DISPLAY_ID,
            requireNotNull(
                DirectDisplayStreamActivity.decodeLaunchTarget(intent),
            ).copyDisplayId(),
        )
    }

    @Test
    fun aFreshActivityCanResumeOnlyTheDisplaySavedForItsHost() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val otherHost = "10020304-0506-0708-090a-0b0c0d0e0f10"
        val last = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION).forResume()
        LastStreamedDisplay(context).remember(last)
        val history = LastStreamedDisplay(context)
        assertNull(history.displayId(otherHost))
        assertArrayEquals(DISPLAY_ID, history.displayId(HOST_ID_TEXT))
        val intent = DirectDisplayStreamActivity.createIntent(context, last)
        val resumed = requireNotNull(DirectDisplayStreamActivity.decodeLaunchTarget(intent))
        assertEquals(HOST_ID_TEXT, resumed.hostId)
        assertArrayEquals(DISPLAY_ID, resumed.copyDisplayId())
        assertNull(resumed.catalogRevision)
    }

    @Test
    fun activityRecreationRestoresThePresentedScreenOverTheOriginalPickerIntent() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val initial = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION)
        val otherId = DISPLAY_ID.clone().also { it[0] = (it[0] + 1).toByte() }
        val resumed = DirectDisplayLaunchTarget(HOST_ID_TEXT, otherId, null)
        val state = Bundle()
        val previous = Robolectric.buildActivity(DirectDisplayStreamActivity::class.java,
            DirectDisplayStreamActivity.createIntent(context, resumed)).create()
        previous.saveInstanceState(state).destroy()
        val restored = Robolectric.buildActivity(DirectDisplayStreamActivity::class.java,
            DirectDisplayStreamActivity.createIntent(context, initial)).create(state)
        try {
            val savedAgain = Bundle()
            restored.saveInstanceState(savedAgain)
            assertArrayEquals(otherId, savedAgain.getByteArray("presentedDisplay"))
        } finally {
            restored.destroy()
        }
    }

    @Test
    fun aResumedStreamRetriesAClosedConnectionAndLeavesOnAuthenticationFailure() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val target = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, null)
        val intent = DirectDisplayStreamActivity.createIntent(context, target)
        val activity = Robolectric.buildActivity(DirectDisplayStreamActivity::class.java, intent).create().start()
        try {
            val render = DirectDisplayStreamActivity::class.java.getDeclaredMethod("render", DirectDisplayStreamModel::class.java)
            render.isAccessible = true
            render.invoke(activity.get(), DirectDisplayStreamModel(DirectDisplayStreamState.FAILED,
                failure = DirectDisplayStreamFailure.CONNECTION_CLOSED))
            assertFalse(activity.get().isFinishing)
            activity.stop().restart().start()
            render.invoke(activity.get(), DirectDisplayStreamModel(DirectDisplayStreamState.FAILED,
                failure = DirectDisplayStreamFailure.CONNECTION_FAILED,
                transportFailure = com.limelight.nvstream.quic.StreamingConnectionFailure.CLIENT_PROOF_FAILED))
            assertTrue(activity.get().isFinishing)
        } finally {
            activity.stop().destroy()
        }
    }

    @Test
    fun firstFrameTimeoutOnReconnectUsesTheRemainingAttempts() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val target = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, null)
        val activity = Robolectric.buildActivity(
            DirectDisplayStreamActivity::class.java,
            DirectDisplayStreamActivity.createIntent(context, target),
        ).create().start()
        val render = DirectDisplayStreamActivity::class.java
            .getDeclaredMethod("render", DirectDisplayStreamModel::class.java).apply { isAccessible = true }
        val closed = DirectDisplayStreamModel(
            DirectDisplayStreamState.FAILED,
            failure = DirectDisplayStreamFailure.CONNECTION_CLOSED,
        )
        val timeout = closed.copy(failure = DirectDisplayStreamFailure.VIDEO_START_TIMEOUT)
        try {
            render.invoke(activity.get(), closed)
            for (delayMs in listOf(500L, 1_000L, 2_000L)) {
                assertFalse(activity.get().isFinishing)
                shadowOf(Looper.getMainLooper()).idleFor(delayMs, TimeUnit.MILLISECONDS)
                render.invoke(activity.get(), timeout)
            }
            assertTrue(activity.get().isFinishing)
        } finally {
            activity.stop().destroy()
        }
    }

    @Test
    fun firstFrameTimeoutOnPickerLaunchAndDecoderFailureOnResumeFinishImmediately() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val picked = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION)
        val render = DirectDisplayStreamActivity::class.java
            .getDeclaredMethod("render", DirectDisplayStreamModel::class.java).apply { isAccessible = true }
        for ((target, failure) in listOf(
            picked to DirectDisplayStreamFailure.VIDEO_START_TIMEOUT,
            picked.forResume() to DirectDisplayStreamFailure.VIDEO_DECODER_FAILED,
        )) {
            val activity = Robolectric.buildActivity(
                DirectDisplayStreamActivity::class.java,
                DirectDisplayStreamActivity.createIntent(context, target),
            ).create().start()
            try {
                render.invoke(activity.get(), DirectDisplayStreamModel(DirectDisplayStreamState.FAILED, failure = failure))
                assertTrue(activity.get().isFinishing)
            } finally {
                activity.stop().destroy()
            }
        }
    }

    /** Verifies missing or malformed fields fail without choosing any alternative screen. */
    @Test
    fun malformedIntentNeverCreatesFallbackTarget() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        assertNull(
            DirectDisplayStreamActivity.decodeLaunchTarget(
                Intent(context, DirectDisplayStreamActivity::class.java),
            ),
        )

        val zeroDisplayIntent =
            DirectDisplayStreamActivity
                .createIntent(
                    context,
                    DirectDisplayLaunchTarget(
                        HOST_ID_TEXT,
                        DISPLAY_ID,
                        CATALOG_REVISION,
                    ),
                ).also {
                    val displayKey =
                        requireNotNull(it.extras)
                            .keySet()
                            .first { key -> it.getByteArrayExtra(key) != null }
                    it.putExtra(
                        displayKey,
                        ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES),
                    )
                }
        assertNull(
            DirectDisplayStreamActivity.decodeLaunchTarget(zeroDisplayIntent),
        )
    }

    /**
     * Verifies an invalid Activity handoff informs the user and finishes immediately.
     */
    @Test
    fun invalidHandoffFinishesWithVisibleMessage() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val controller =
            Robolectric
                .buildActivity(
                    DirectDisplayStreamActivity::class.java,
                    Intent(context, DirectDisplayStreamActivity::class.java),
                ).create()
        try {
            val activity = controller.get()

            assertTrue(activity.isFinishing)
            assertEquals(
                context.getString(R.string.direct_display_stream_invalid_selection),
                ShadowToast.getTextOfLatestToast(),
            )
        } finally {
            controller.destroy()
        }
    }

    @Test
    @Config(qualifiers = "keyshidden-nokeys-navhidden-nonav")
    fun keyboardReconnectKeepsThePlayerAndVideoSurfaceStarted() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val target = DirectDisplayLaunchTarget(HOST_ID_TEXT, DISPLAY_ID, CATALOG_REVISION)
        val player = Robolectric.buildActivity(
            DirectDisplayStreamActivity::class.java, DirectDisplayStreamActivity.createIntent(context, target),
        ).create().start().resume()
        try {
            val activity = player.get()
            val video = activity.findViewById<StreamView>(R.id.direct_display_stream_video)
            var stops = 0
            activity.lifecycle.addObserver(LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_STOP) stops++
            })
            val disconnected = Configuration(activity.resources.configuration)
            val keyboard = Configuration(disconnected).apply {
                this.keyboard = Configuration.KEYBOARD_QWERTY
                keyboardHidden = Configuration.KEYBOARDHIDDEN_NO
                hardKeyboardHidden = Configuration.HARDKEYBOARDHIDDEN_NO
            }
            val withDpad = Configuration(keyboard).apply {
                navigation = Configuration.NAVIGATION_DPAD
                navigationHidden = Configuration.NAVIGATIONHIDDEN_NO
            }
            for (config in listOf(keyboard, withDpad, disconnected, withDpad)) {
                player.configurationChange(config)
                assertEquals("Keyboard hotplug stopped the streaming Activity", 0, stops)
                assertSame(activity, player.get())
                assertSame(video, player.get().findViewById<StreamView>(R.id.direct_display_stream_video))
            }
        } finally {
            player.pause().stop().destroy()
        }
    }

    /** Verifies the direct stream shell remains internal to the single product. */
    @Test
    fun manifestKeepsDirectStreamInternal() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val info =
            context.packageManager.getActivityInfo(
                ComponentName(context, DirectDisplayStreamActivity::class.java),
                0,
            )

        assertFalse(info.exported)
        assertEquals(
            ActivityInfo.CONFIG_ORIENTATION,
            info.configChanges and ActivityInfo.CONFIG_ORIENTATION,
        )
        assertEquals(
            ActivityInfo.CONFIG_SCREEN_SIZE,
            info.configChanges and ActivityInfo.CONFIG_SCREEN_SIZE,
        )
        assertEquals(
            ActivityInfo.CONFIG_SMALLEST_SCREEN_SIZE,
            info.configChanges and ActivityInfo.CONFIG_SMALLEST_SCREEN_SIZE,
        )
        assertEquals(
            context.getString(R.string.direct_display_stream_title),
            info.loadLabel(context.packageManager).toString(),
        )
    }

    /** Verifies the stream layout keeps a centered Surface and explicit overlay actions. */
    @Test
    fun streamLayoutProvidesCenteredFitSurfaceAndRotateControl() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val root =
            LayoutInflater
                .from(context)
                .inflate(R.layout.activity_direct_display_stream, null)
        val surface = root.findViewById<StreamView>(R.id.direct_display_stream_video)
        val surfaceLayout = surface.layoutParams as FrameLayout.LayoutParams
        val rotate = root.findViewById<Button>(R.id.direct_display_stream_rotate)
        val switchScreen =
            root.findViewById<Button>(R.id.direct_display_stream_switch_screen)

        assertEquals(Gravity.CENTER, surfaceLayout.gravity)
        assertEquals(
            context.getString(R.string.game_menu_rotate_screen),
            rotate.text.toString(),
        )
        assertEquals(
            context.getString(R.string.direct_display_stream_switch_screen),
            switchScreen.text.toString(),
        )
    }

    /**
     * Verifies system Back is the only streaming-menu gesture and toggles the explicit overlay.
     */
    @Test
    fun backActionTogglesOverlayOnlyWhileStreaming() {
        assertEquals(
            DirectDisplayStreamBackAction.SHOW_OVERLAY,
            directDisplayStreamBackAction(
                DirectDisplayStreamState.STREAMING,
                overlayVisible = false,
            ),
        )
        assertEquals(
            DirectDisplayStreamBackAction.HIDE_OVERLAY,
            directDisplayStreamBackAction(
                DirectDisplayStreamState.STREAMING,
                overlayVisible = true,
            ),
        )
        assertEquals(
            DirectDisplayStreamBackAction.FINISH,
            directDisplayStreamBackAction(
                DirectDisplayStreamState.WAITING_FOR_VIDEO,
                overlayVisible = true,
            ),
        )
        assertEquals(
            DirectDisplayStreamBackAction.FINISH,
            directDisplayStreamBackAction(
                null,
                overlayVisible = false,
            ),
        )
    }

    /**
     * Verifies Surface taps are consumed as Host touch input without revealing local controls.
     */
    @Test
    fun videoSurfaceTouchNeverRevealsOverlay() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val activityController =
            Robolectric
                .buildActivity(
                    DirectDisplayStreamActivity::class.java,
                    Intent(context, DirectDisplayStreamActivity::class.java),
                ).create()
        try {
            val activity = activityController.get()
            val surface =
                activity.findViewById<StreamView>(R.id.direct_display_stream_video)
            val overlay = activity.findViewById<View>(R.id.direct_display_stream_overlay)
            surface.layout(0, 0, 200, 100)
            overlay.visibility = View.GONE
            val down =
                MotionEvent.obtain(
                    1L,
                    2L,
                    MotionEvent.ACTION_DOWN,
                    100.0f,
                    50.0f,
                    0,
                )
            val up =
                MotionEvent.obtain(
                    1L,
                    3L,
                    MotionEvent.ACTION_UP,
                    100.0f,
                    50.0f,
                    0,
                )
            try {
                assertTrue(surface.dispatchTouchEvent(down))
                assertEquals(View.GONE, overlay.visibility)
                assertTrue(surface.dispatchTouchEvent(up))
                assertEquals(View.GONE, overlay.visibility)
            } finally {
                down.recycle()
                up.recycle()
            }
        } finally {
            activityController.destroy()
        }
    }

    /** Verifies mouse hover motion is owned by the direct-display Surface. */
    @Test
    fun videoSurfaceClaimsPointerHoverMotion() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val activityController =
            Robolectric
                .buildActivity(
                    DirectDisplayStreamActivity::class.java,
                    Intent(context, DirectDisplayStreamActivity::class.java),
                ).create()
        try {
            val surface =
                activityController
                    .get()
                    .findViewById<StreamView>(R.id.direct_display_stream_video)
            val properties =
                arrayOf(
                    MotionEvent.PointerProperties().apply {
                        id = 0
                        toolType = MotionEvent.TOOL_TYPE_MOUSE
                    },
                )
            val coordinates =
                arrayOf(
                    MotionEvent.PointerCoords().apply {
                        x = 75.0f
                        y = 25.0f
                    },
                )
            val hover =
                MotionEvent.obtain(
                    1L,
                    2L,
                    MotionEvent.ACTION_HOVER_MOVE,
                    1,
                    properties,
                    coordinates,
                    0,
                    0,
                    1.0f,
                    1.0f,
                    1,
                    0,
                    InputDevice.SOURCE_MOUSE,
                    0,
                )
            try {
                assertTrue(surface.dispatchGenericMotionEvent(hover))
            } finally {
                hover.recycle()
            }
        } finally {
            activityController.destroy()
        }
    }

    /** Verifies pointer wheel motion is owned by the direct-display Surface instead of disappearing. */
    @Test
    fun videoSurfaceClaimsPointerWheelMotion() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val activityController =
            Robolectric
                .buildActivity(
                    DirectDisplayStreamActivity::class.java,
                    Intent(context, DirectDisplayStreamActivity::class.java),
                ).create()
        try {
            val surface =
                activityController
                    .get()
                    .findViewById<StreamView>(R.id.direct_display_stream_video)
            val properties =
                arrayOf(
                    MotionEvent.PointerProperties().apply {
                        id = 0
                        toolType = MotionEvent.TOOL_TYPE_MOUSE
                    },
                )
            val coordinates =
                arrayOf(
                    MotionEvent.PointerCoords().apply {
                        setAxisValue(MotionEvent.AXIS_VSCROLL, 1.0f)
                    },
                )
            val scroll =
                MotionEvent.obtain(
                    1L,
                    2L,
                    MotionEvent.ACTION_SCROLL,
                    1,
                    properties,
                    coordinates,
                    0,
                    0,
                    1.0f,
                    1.0f,
                    1,
                    0,
                    InputDevice.SOURCE_MOUSE,
                    0,
                )
            try {
                assertTrue(surface.dispatchGenericMotionEvent(scroll))
            } finally {
                scroll.recycle()
            }
        } finally {
            activityController.destroy()
        }
    }

    /** Finger contacts stay on the touch protocol; physical mice do not. */
    @Test
    fun mouseClassificationKeepsFingersOnTouch() {
        val finger =
            pointerEvent(
                MotionEvent.ACTION_DOWN,
                InputDevice.SOURCE_TOUCHSCREEN,
                MotionEvent.TOOL_TYPE_FINGER,
            )
        val mouseOnTouchscreen =
            pointerEvent(
                MotionEvent.ACTION_DOWN,
                InputDevice.SOURCE_TOUCHSCREEN,
                MotionEvent.TOOL_TYPE_MOUSE,
            )
        val mouse =
            pointerEvent(
                MotionEvent.ACTION_HOVER_MOVE,
                InputDevice.SOURCE_MOUSE,
                MotionEvent.TOOL_TYPE_MOUSE,
            )
        val relative =
            pointerEvent(
                MotionEvent.ACTION_MOVE,
                InputDevice.SOURCE_MOUSE_RELATIVE,
                MotionEvent.TOOL_TYPE_MOUSE,
            )
        val touchpad =
            pointerEvent(
                MotionEvent.ACTION_DOWN,
                InputDevice.SOURCE_TOUCHPAD,
                MotionEvent.TOOL_TYPE_FINGER,
            )
        try {
            assertFalse(directDisplayIsMouseEvent(finger))
            assertTrue(directDisplayIsMouseEvent(mouseOnTouchscreen))
            assertTrue(directDisplayIsMouseEvent(mouse))
            assertTrue(directDisplayIsMouseEvent(relative))
            assertTrue(directDisplayIsMouseEvent(touchpad))
        } finally {
            finger.recycle()
            mouseOnTouchscreen.recycle()
            mouse.recycle()
            relative.recycle()
            touchpad.recycle()
        }
    }

    /** Middle and right mouse keys keep their evdev identity instead of becoming system Back. */
    @Test
    fun mouseNavigationKeysKeepHardwareButtonIdentity() {
        val middleBack =
            KeyEvent(
                1L,
                2L,
                KeyEvent.ACTION_DOWN,
                KeyEvent.KEYCODE_BACK,
                0,
                0,
                0,
                0x112,
                0,
                InputDevice.SOURCE_MOUSE,
            )
        val synthesizedBack =
            KeyEvent(
                1L,
                2L,
                KeyEvent.ACTION_DOWN,
                KeyEvent.KEYCODE_BACK,
                0,
                0,
                0,
                0,
                0,
                InputDevice.SOURCE_MOUSE,
            )
        val keyboardBack =
            KeyEvent(
                1L,
                2L,
                KeyEvent.ACTION_DOWN,
                KeyEvent.KEYCODE_BACK,
                0,
                0,
                0,
                0,
                0,
                InputDevice.SOURCE_KEYBOARD,
            )
        assertTrue(directDisplayIsMouseKeyEvent(middleBack))
        assertEquals(DirectDisplayPointerButton.MIDDLE, directDisplayMouseKeyButton(0x112))
        assertEquals(DirectDisplayPointerButton.RIGHT, directDisplayMouseKeyButton(0x111))
        assertNull(directDisplayMouseKeyButton(synthesizedBack.scanCode))
        assertFalse(directDisplayIsMouseKeyEvent(keyboardBack))
    }

    /** Recent mouse hover or a held middle/right button marks Back as synthesized. */
    @Test
    fun mouseSynthesizedBackIsIgnoredAroundNavigationButtons() {
        assertTrue(
            directDisplayIsMouseSynthesizedBack(
                1_000L,
                900L,
                0,
            ),
        )
        assertTrue(
            directDisplayIsMouseSynthesizedBack(
                1_000L,
                0L,
                MotionEvent.BUTTON_TERTIARY,
            ),
        )
        assertFalse(
            directDisplayIsMouseSynthesizedBack(
                1_000L,
                0L,
                MotionEvent.BUTTON_PRIMARY,
            ),
        )
        assertFalse(
            directDisplayIsMouseSynthesizedBack(
                1_000L,
                700L,
                0,
            ),
        )
    }

    /** A middle-button ACTION_DOWN must not be rewritten into a left click. */
    @Test
    fun middleButtonDownKeepsTertiaryMask() {
        assertEquals(
            MotionEvent.BUTTON_TERTIARY,
            directDisplayPointerButtonStateAfter(
                MotionEvent.ACTION_DOWN,
                MotionEvent.BUTTON_TERTIARY,
                0,
            ),
        )
        assertEquals(
            MotionEvent.BUTTON_PRIMARY,
            directDisplayPointerButtonStateAfter(
                MotionEvent.ACTION_DOWN,
                0,
                0,
            ),
        )
    }

    /** Verifies local cursor geometry and wheel axes map to positioned protocol units. */
    @Test
    fun absolutePointerAndWheelMapToCanonicalUnits() {
        val position = requireNotNull(directDisplayPointerPosition(25.0f, 75.0f, 100, 100))
        assertEquals(16384, position.normalizedX)
        assertEquals(49151, position.normalizedY)
        assertEquals(
            0xffff,
            requireNotNull(directDisplayPointerPosition(120.0f, 100.0f, 100, 100)).normalizedX,
        )
        assertNull(directDisplayPointerPosition(Float.NaN, 1.0f, 100, 100))
        assertNull(directDisplayPointerPosition(1.0f, 1.0f, 0, 100))

        val combined = requireNotNull(directDisplayScrollUpdate(position, 0.5f, -0.25f))
        assertEquals(position, combined.position)
        assertEquals(60, combined.vertical)
        assertEquals(-30, combined.horizontal)
        assertEquals(
            Short.MAX_VALUE.toInt(),
            requireNotNull(directDisplayScrollUpdate(position, Float.MAX_VALUE, 0.0f)).vertical,
        )
        assertNull(directDisplayScrollUpdate(position, 0.0f, 0.0f))
        assertNull(directDisplayScrollUpdate(position, Float.NaN, 1.0f))
    }

    /**
     * Verifies delayed decoder and model work from a stopped attempt cannot reach a later one.
     */
    @Test
    fun detachedAttemptGateRejectsDelayedCallbacks() {
        val oldAttempt = DirectDisplayStreamAttemptGate()
        val newAttempt = DirectDisplayStreamAttemptGate()
        val delivered = ArrayList<String>()
        val delayedOldCallback = {
            oldAttempt.dispatch {
                delivered.add("old")
            }
        }

        oldAttempt.dispatch {
            delivered.add("old-before-stop")
        }
        oldAttempt.detach()
        delayedOldCallback()
        newAttempt.dispatch {
            delivered.add("new")
        }

        assertEquals(listOf("old-before-stop", "new"), delivered)
    }

    private fun pointerEvent(
        action: Int,
        source: Int,
        toolType: Int,
    ): MotionEvent {
        val properties =
            arrayOf(
                MotionEvent.PointerProperties().apply {
                    id = 0
                    this.toolType = toolType
                },
            )
        val coordinates =
            arrayOf(
                MotionEvent.PointerCoords().apply {
                    x = 40.0f
                    y = 20.0f
                },
            )
        return MotionEvent.obtain(
            1L,
            2L,
            action,
            1,
            properties,
            coordinates,
            0,
            0,
            1.0f,
            1.0f,
            1,
            0,
            source,
            0,
        )
    }

    private companion object {
        const val HOST_ID_TEXT = "01020304-0506-0708-090a-0b0c0d0e0f10"
        val DISPLAY_ID =
            ByteArray(QuicDisplayTarget.DISPLAY_ID_BYTES).also {
                it[0] = 1
            }
        const val CATALOG_REVISION = 9L
    }
}
