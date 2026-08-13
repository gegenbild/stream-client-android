package com.limelight

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.hardware.input.InputManager
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.audio.DirectDisplayAudioFailure
import com.limelight.nvstream.quic.audio.DirectDisplayAudioListener
import com.limelight.nvstream.quic.audio.DirectDisplayAudioRenderer
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyboardMapper
import com.limelight.nvstream.quic.input.DirectDisplayScrollUpdate
import com.limelight.nvstream.quic.input.DirectDisplayKeyMappingResult
import com.limelight.nvstream.quic.input.DirectDisplayTouchBatch
import com.limelight.nvstream.quic.input.DirectDisplayTouchMapper
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoder
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderFailure
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderLimits
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderListener
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementCommitResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementPrepareResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoSubmitResult
import com.limelight.preferences.DirectDisplayPreferenceStore
import com.limelight.preferences.DirectDisplaySettings
import com.limelight.ui.StreamView
import java.io.Closeable
import java.util.Arrays
import kotlin.math.roundToInt

/**
 * Exact media preferences prepared for one Direct Display Activity instance.
 *
 * @property video Validated protocol-facing Video preferences.
 * @property enableAudioFx Whether the effect-capable AudioTrack path is required.
 */
internal data class DirectDisplayMediaPreferences(
    val video: DirectDisplayVideoPreferences,
    val enableAudioFx: Boolean,
)

/**
 * Map the typed persistent snapshot to the exact session media boundary.
 *
 * @return Video and Audio preferences with bitrate retained in kilobits per second.
 */
internal fun DirectDisplaySettings.toDirectDisplayMediaPreferences(): DirectDisplayMediaPreferences =
    DirectDisplayMediaPreferences(
        DirectDisplayVideoPreferences(
            width,
            height,
            frameRateNumerator,
            frameRateDenominator,
            bitrateKbps.toLong(),
        ),
        enableAudioFx,
    )

/**
 * Owns one direct stream for the exact opaque screen selected in the paired-Host picker.
 *
 * <p>This Activity never trusts picker metadata. It reconnects through the durable Host ID,
 * retrieves a fresh Display Catalog, and lets [DirectDisplayStreamController] require exact
 * revision and opaque-ID equality before START_SESSION. There is no application launch RPC and
 * no Desktop, primary, label, ordinal, geometry, or index fallback.
 */
class DirectDisplayStreamActivity :
    AppCompatActivity(),
    InputManager.InputDeviceListener,
    DirectDisplayKeyboardAccessibilityBridge.Receiver {
    private val timeoutHandler = Handler(Looper.getMainLooper())
    private val timeoutScheduler =
        DirectDisplayStreamTimeoutScheduler { delayMillis, action ->
            val runnable = Runnable(action)
            if (timeoutHandler.postDelayed(runnable, delayMillis)) {
                Closeable {
                    timeoutHandler.removeCallbacks(runnable)
                }
            } else {
                null
            }
        }
    private lateinit var statusView: TextView
    private lateinit var screenView: TextView
    private lateinit var videoSurface: StreamView
    private lateinit var overlayView: View
    private lateinit var switchScreenButton: Button
    private val orientationPolicy = DirectDisplayStreamOrientationPolicy()
    private val touchMapper = DirectDisplayTouchMapper()
    private val keyboardMapper = DirectDisplayKeyboardMapper()
    private var gateway: PairedQuicHostsGateway? = null
    private var launchTarget: DirectDisplayLaunchTarget? = null
    private var videoPreferences: DirectDisplayVideoPreferences? = null
    private var enableAudioFx = false
    private var inputManager: InputManager? = null
    private var inputDeviceListenerRegistered = false
    private var controller: DirectDisplayStreamController? = null
    private var decoder: DirectDisplayVideoDecoder? = null
    private var audioRenderer: DirectDisplayAudioRenderer? = null
    private var attemptGate: DirectDisplayStreamAttemptGate? = null
    private val mediaRetirementCoordinator = DirectDisplayMediaRetirementCoordinator()
    private var activityStarted = false
    private var surfaceReady = false
    private var failureShown = false
    private var screenPickerDialog: AlertDialog? = null
    private var suppressScreenPickerDismiss = false
    private var lastRenderedState: DirectDisplayStreamState? = null
    private var lastReplacementFailure: DirectDisplayReplacementFailure? = null

    @Volatile
    private var activityDestroyed = false

    private val surfaceCallback =
        object : SurfaceHolder.Callback {
            override fun surfaceCreated(holder: SurfaceHolder) {
                surfaceReady = holder.surface.isValid
                startStreamIfReady()
            }

            override fun surfaceChanged(
                holder: SurfaceHolder,
                format: Int,
                width: Int,
                height: Int,
            ) {
                surfaceReady = holder.surface.isValid
                startStreamIfReady()
            }

            override fun surfaceDestroyed(holder: SurfaceHolder) {
                surfaceReady = false
                stopActiveStream()
            }
        }

    /**
     * Decode the minimal launch target, bind the runtime, and prepare the stream shell.
     *
     * @param savedInstanceState Framework state bundle.
     */
    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_direct_display_stream)
        statusView = findViewById(R.id.direct_display_stream_status)
        screenView = findViewById(R.id.direct_display_stream_screen)
        videoSurface = findViewById(R.id.direct_display_stream_video)
        overlayView = findViewById(R.id.direct_display_stream_overlay)
        switchScreenButton = findViewById(R.id.direct_display_stream_switch_screen)
        videoSurface.holder.addCallback(surfaceCallback)
        inputManager = getSystemService(InputManager::class.java)
        videoSurface.setOnTouchListener(::onVideoSurfaceTouch)
        videoSurface.setOnGenericMotionListener(::onVideoSurfaceGenericMotion)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            videoSurface.requestUnbufferedDispatch(InputDevice.SOURCE_CLASS_POINTER)
        }
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    handleStreamBack()
                }
            },
        )
        findViewById<Button>(R.id.direct_display_stream_close).setOnClickListener {
            finish()
        }
        findViewById<Button>(R.id.direct_display_stream_rotate).setOnClickListener {
            applyPresentationOrientation(
                orientationPolicy.rotate(currentPresentationOrientation()),
            )
            if (controller?.model?.state == DirectDisplayStreamState.STREAMING) {
                overlayView.visibility = View.GONE
            }
        }
        switchScreenButton.setOnClickListener {
            releaseActiveInput()
            if (controller?.loadReplacementScreens() != true) {
                Toast
                    .makeText(
                        this,
                        R.string.direct_display_stream_switch_screen_failed_local,
                        Toast.LENGTH_SHORT,
                    ).show()
            }
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        val target = decodeLaunchTarget(intent)
        if (target == null) {
            failCreation(R.string.direct_display_stream_invalid_selection)
            return
        }
        val runtime =
            try {
                (application as ArtemisApplication).quicSecurityRuntime
            } catch (_: RuntimeException) {
                failCreation(R.string.direct_display_stream_unavailable)
                return
            }
        val selectedSettings =
            try {
                DirectDisplayPreferenceStore
                    .from(this)
                    .read()
            } catch (_: RuntimeException) {
                failCreation(R.string.direct_display_stream_invalid_preferences)
                return
            }
        val selectedMediaPreferences =
            selectedSettings.toDirectDisplayMediaPreferences()
        // Snapshot the microphone settings for the QUIC streaming actor.
        com.limelight.binding.audio.MicrophoneConfig.enabled =
            selectedSettings.enableMicrophone
        com.limelight.binding.audio.MicrophoneConfig.opusBitrate =
            selectedSettings.microphoneBitrateKbps * 1000
        gateway = RuntimePairedQuicHostsGateway(runtime)
        launchTarget = target
        videoPreferences = selectedMediaPreferences.video
        enableAudioFx = selectedMediaPreferences.enableAudioFx
    }

    /**
     * Reconnect whenever this Activity becomes visible.
     */
    override fun onStart() {
        super.onStart()
        if (!inputDeviceListenerRegistered) {
            inputManager?.registerInputDeviceListener(this, timeoutHandler)
            inputDeviceListenerRegistered = inputManager != null
        }
        DirectDisplayKeyboardAccessibilityBridge.attach(this)
        activityStarted = true
        startStreamIfReady()
    }

    /**
     * Remeasure the FIT presentation Surface after an in-place window orientation change.
     *
     * @param newConfig Updated Android resource configuration.
     */
    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        videoSurface.requestLayout()
    }

    /**
     * Reliably cancel every locally active contact before this window loses input focus.
     *
     * @param hasFocus Whether this Activity window now owns input focus.
     */
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        if (!hasFocus) {
            releaseActiveInput()
        }
        super.onWindowFocusChanged(hasFocus)
    }

    /**
     * Synchronously release the exact Host reservation before leaving the foreground.
     */
    override fun onStop() {
        DirectDisplayKeyboardAccessibilityBridge.detach(this)
        activityStarted = false
        stopActiveStream()
        unregisterInputDeviceListener()
        super.onStop()
    }

    /**
     * Permanently release controller ownership.
     */
    override fun onDestroy() {
        activityStarted = false
        activityDestroyed = true
        unregisterInputDeviceListener()
        mediaRetirementCoordinator.close()
        timeoutHandler.removeCallbacksAndMessages(null)
        videoSurface.holder.removeCallback(surfaceCallback)
        gateway = null
        launchTarget = null
        videoPreferences = null
        super.onDestroy()
    }

    /**
     * Construct one connection and one decoder only while a valid Surface is visible.
     */
    private fun startStreamIfReady() {
        if (!activityStarted ||
            activityDestroyed ||
            isFinishing ||
            mediaRetirementCoordinator.isRetirementInProgress ||
            controller != null ||
            decoder != null ||
            audioRenderer != null
        ) {
            return
        }
        val surface = videoSurface.holder.surface
        surfaceReady = surfaceReady || surface.isValid
        if (!surfaceReady || !surface.isValid) {
            return
        }
        val currentGateway = gateway ?: return
        val currentTarget = launchTarget ?: return
        val currentPreferences = videoPreferences ?: return
        val createdAttemptGate = DirectDisplayStreamAttemptGate()
        var attemptController: DirectDisplayStreamController? = null
        val decoderLimits = DirectDisplayVideoDecoderLimits()
        val createdDecoder =
            try {
                DirectDisplayVideoDecoder(
                    surface,
                    object : DirectDisplayVideoDecoderListener {
                        override fun onConfigurationReady(configuration: AcceptedVideoConfiguration) {
                            createdAttemptGate.dispatch {
                                attemptController?.onVideoConfigurationReady(configuration)
                            }
                        }

                        override fun onFirstFrameRendered(frameId: Long) {
                            createdAttemptGate.dispatch {
                                attemptController?.onFirstFrameRendered(frameId)
                            }
                        }

                        override fun onFirstFrameReleasedToSurface(frameId: Long) {
                            createdAttemptGate.dispatch {
                                attemptController?.onFirstFrameReleasedToSurface(frameId)
                            }
                        }

                        override fun onKeyFrameSubmitted(frameId: Long) {
                            createdAttemptGate.dispatch {
                                attemptController?.onKeyFrameSubmitted(frameId)
                            }
                        }

                        override fun onTerminalFailure(failure: DirectDisplayVideoDecoderFailure) {
                            LimeLog.warning(
                                "Direct display decoder failed: reason=${failure.reason}, " +
                                    "cause=${failure.cause?.javaClass?.simpleName ?: "none"}",
                            )
                            createdAttemptGate.dispatch {
                                attemptController?.onVideoDecoderFailure()
                            }
                        }
                    },
                    limits = decoderLimits,
                )
            } catch (failure: Throwable) {
                createdAttemptGate.detach()
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                failCreation(R.string.direct_display_stream_unavailable)
                return
            }
        val videoConsumer =
            object : DirectDisplayVideoConsumer {
                override val maximumAccessUnitBytes: Int =
                    decoderLimits.maximumAccessUnitBytes

                override fun configure(configuration: AcceptedVideoConfiguration): DirectDisplayVideoConfigureResult =
                    createdDecoder.configure(configuration)

                override fun prepareReplacement(configuration: AcceptedVideoConfiguration): DirectDisplayVideoReplacementPrepareResult =
                    createdDecoder.prepareReplacement(configuration)

                override fun commitReplacement(): DirectDisplayVideoReplacementCommitResult = createdDecoder.commitReplacement()

                override fun cancelReplacement(): Boolean = createdDecoder.cancelReplacement()

                override fun submitAccessUnit(
                    accessUnit: ByteArray,
                    frameId: Long,
                    keyFrame: Boolean,
                    codecConfigurationGeneration: Long,
                ): DirectDisplayVideoSubmitResult =
                    createdDecoder.submitAccessUnit(
                        accessUnit,
                        frameId,
                        keyFrame,
                        codecConfigurationGeneration,
                    )
            }
        val createdAudioRenderer =
            try {
                DirectDisplayAudioRenderer(
                    this,
                    enableAudioFx,
                    object : DirectDisplayAudioListener {
                        override fun onPlaybackReady() {
                            createdAttemptGate.dispatch {
                                attemptController?.onAudioPlaybackReady()
                            }
                        }

                        override fun onTerminalFailure(failure: DirectDisplayAudioFailure) {
                            LimeLog.warning(
                                "Direct display audio failed: reason=${failure.reason}, " +
                                    "cause=${failure.cause?.javaClass?.simpleName ?: "none"}",
                            )
                            createdAttemptGate.dispatch {
                                attemptController?.onAudioPlaybackFailure()
                            }
                        }
                    },
                )
            } catch (failure: Throwable) {
                createdAttemptGate.detach()
                retireMedia(null, createdDecoder)
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                failCreation(R.string.direct_display_stream_unavailable)
                return
            }
        val createdController =
            try {
                DirectDisplayStreamController(
                    currentGateway,
                    currentTarget,
                    currentPreferences,
                    videoConsumer,
                    createdAudioRenderer,
                    timeoutScheduler,
                ) { model ->
                    publishModel(createdAttemptGate, model)
                }
            } catch (failure: Throwable) {
                createdAttemptGate.detach()
                retireMedia(createdAudioRenderer, createdDecoder)
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                failCreation(R.string.direct_display_stream_unavailable)
                return
            }
        attemptController = createdController
        attemptGate = createdAttemptGate
        decoder = createdDecoder
        audioRenderer = createdAudioRenderer
        controller = createdController
        if (!createdController.start()) {
            stopActiveStream()
            failCreation(R.string.direct_display_stream_unavailable)
        }
    }

    /**
     * Stop network publication, then retire AudioTrack and MediaCodec away from the main thread.
     *
     * <p>Audio and Video close concurrently on a fixed two-thread coordinator. No later attempt
     * starts until both underlying workers actually terminate, so repeated Surface transitions
     * cannot accumulate stale vendor calls or race new media ownership.
     */
    private fun stopActiveStream() {
        releaseActiveInput()
        suppressScreenPickerDismiss = true
        screenPickerDialog?.dismiss()
        screenPickerDialog = null
        suppressScreenPickerDismiss = false
        val activeAttemptGate = attemptGate
        attemptGate = null
        activeAttemptGate?.detach()
        val activeController = controller
        controller = null
        val activeAudioRenderer = audioRenderer
        audioRenderer = null
        val activeDecoder = decoder
        decoder = null
        try {
            activeController?.close()
        } finally {
            retireMedia(activeAudioRenderer, activeDecoder)
        }
    }

    /**
     * Transfer old media resources to the bounded retirement coordinator.
     *
     * @param renderer Attempt-owned AudioTrack renderer, when one was constructed.
     * @param videoDecoder Attempt-owned MediaCodec decoder, when one was constructed.
     */
    private fun retireMedia(
        renderer: DirectDisplayAudioRenderer?,
        videoDecoder: DirectDisplayVideoDecoder?,
    ) {
        val targets = ArrayList<DirectDisplayMediaRetirementTarget>(2)
        renderer?.let { ownedRenderer ->
            targets.add(
                DirectDisplayMediaRetirementTarget(
                    description = "AudioTrack",
                    requestClose = ownedRenderer::close,
                    shutdownComplete = { ownedRenderer.isShutdownComplete },
                ),
            )
        }
        videoDecoder?.let { ownedDecoder ->
            targets.add(
                DirectDisplayMediaRetirementTarget(
                    description = "MediaCodec",
                    requestClose = ownedDecoder::close,
                    shutdownComplete = { ownedDecoder.isShutdownComplete },
                ),
            )
        }
        if (targets.isEmpty()) {
            return
        }
        mediaRetirementCoordinator.retire(targets, ::onMediaRetirementComplete)
    }

    /**
     * Resume lifecycle evaluation after every old media worker has terminated.
     */
    private fun onMediaRetirementComplete() {
        if (activityDestroyed) {
            return
        }
        if (
            !timeoutHandler.post {
                if (!activityDestroyed) {
                    startStreamIfReady()
                }
            }
        ) {
            LimeLog.warning("Direct display main looper rejected media-retirement completion")
        }
    }

    /**
     * Map one Surface-local Android event and forward every canonical contact update.
     *
     * <p>The video Surface consumes touch gestures exclusively for Host input. It never interprets
     * a tap as a menu gesture. System Back is the explicit menu entry point.
     *
     * @param touchedView Direct video Surface receiving local coordinates.
     * @param event Android pointer event.
     * @return Whether this is a supported touch lifecycle action.
     */
    private fun onVideoSurfaceTouch(
        touchedView: View,
        event: MotionEvent,
    ): Boolean {
        val supported =
            when (event.actionMasked) {
                MotionEvent.ACTION_DOWN,
                MotionEvent.ACTION_POINTER_DOWN,
                MotionEvent.ACTION_MOVE,
                MotionEvent.ACTION_UP,
                MotionEvent.ACTION_POINTER_UP,
                MotionEvent.ACTION_CANCEL,
                -> true

                else -> false
            }
        if (!supported) {
            return false
        }
        if (event.actionMasked == MotionEvent.ACTION_DOWN) {
            touchedView.requestUnbufferedDispatch(event)
        }
        touchMapper
            .mapMotionEvent(touchedView, event)
            ?.let(::submitTouchBatch)
        return true
    }

    /**
     * Consume pointer-wheel motion on the video Surface and preserve every batched delta in order.
     */
    private fun onVideoSurfaceGenericMotion(
        sourceView: View,
        event: MotionEvent,
    ): Boolean {
        if (event.actionMasked != MotionEvent.ACTION_SCROLL ||
            !event.isFromSource(InputDevice.SOURCE_CLASS_POINTER)
        ) {
            return false
        }
        for (historyIndex in 0 until event.historySize) {
            submitScrollAxes(
                event.getHistoricalAxisValue(MotionEvent.AXIS_VSCROLL, historyIndex),
                event.getHistoricalAxisValue(MotionEvent.AXIS_HSCROLL, historyIndex),
            )
        }
        submitScrollAxes(
            event.getAxisValue(MotionEvent.AXIS_VSCROLL),
            event.getAxisValue(MotionEvent.AXIS_HSCROLL),
        )
        sourceView.requestUnbufferedDispatch(event)
        return true
    }

    /** Convert and submit one Android pointer-wheel sample without coalescing it. */
    private fun submitScrollAxes(
        verticalAxis: Float,
        horizontalAxis: Float,
    ) {
        val update =
            directDisplayScrollUpdate(verticalAxis, horizontalAxis) ?: return
        controller?.submitScrollUpdate(update)
    }

    /**
     * Submit an ordered mapper batch without turning coalescible MOVE loss into stream failure.
     *
     * @param batch Immutable touch updates from one Android event.
     */
    private fun submitTouchBatch(batch: DirectDisplayTouchBatch) {
        val activeController = controller ?: return
        for (update in batch.updates) {
            when (activeController.submitTouchUpdate(update)) {
                DirectDisplayInputSubmitResult.ACCEPTED,
                DirectDisplayInputSubmitResult.DROPPED,
                -> {
                    Unit
                }

                DirectDisplayInputSubmitResult.NOT_READY,
                DirectDisplayInputSubmitResult.FAILED,
                -> {
                    touchMapper.cancelActiveContacts()
                    return
                }
            }
        }
    }

    /**
     * Route a normally dispatched physical-keyboard event to the active Direct Display Stream.
     *
     * <p>Unsupported and non-alphabetic-device keys retain normal Android behavior. Supported
     * physical keys are consumed even while input is not ready so a streamed key cannot also
     * activate local Activity UI.
     *
     * @param event Android physical-keyboard event.
     * @return Whether this Activity or Android consumed the event.
     */
    override fun dispatchKeyEvent(event: KeyEvent): Boolean =
        routePhysicalKeyboardEvent(event) || super.dispatchKeyEvent(event)

    /**
     * Own a key intercepted by the optional accessibility service through the same mapper.
     *
     * Returning false lets Android continue normal delivery, including this Activity's
     * [dispatchKeyEvent] fallback. Returning true prevents a second local or streamed action.
     */
    override fun onAccessibilityKeyEvent(event: KeyEvent): Boolean =
        routePhysicalKeyboardEvent(event)

    /** Map and submit one physical key without creating a second accessibility-specific path. */
    private fun routePhysicalKeyboardEvent(event: KeyEvent): Boolean {
        val device = event.device ?: inputManager?.getInputDevice(event.deviceId)
        if (device?.keyboardType != InputDevice.KEYBOARD_TYPE_ALPHABETIC ||
            overlayView.visibility == View.VISIBLE
        ) {
            return false
        }
        return when (val mapping = keyboardMapper.map(event)) {
            DirectDisplayKeyMappingResult.Unsupported -> false
            DirectDisplayKeyMappingResult.Consumed -> true
            is DirectDisplayKeyMappingResult.Update -> {
                if (controller?.submitKeyUpdate(mapping.value) !=
                    DirectDisplayInputSubmitResult.ACCEPTED
                ) {
                    keyboardMapper.clear()
                }
                true
            }
        }
    }

    /** Observe a newly attached input device. No state exists until its first accepted key down. */
    override fun onInputDeviceAdded(deviceId: Int) = Unit

    /** Release owned keys when a device ceases to be an alphabetic keyboard. */
    override fun onInputDeviceChanged(deviceId: Int) {
        val device = inputManager?.getInputDevice(deviceId)
        if (device?.keyboardType != InputDevice.KEYBOARD_TYPE_ALPHABETIC) {
            releaseKeyboardUpdates(keyboardMapper.releaseDevice(deviceId))
        }
    }

    /** Release every key owned by a detached physical keyboard. */
    override fun onInputDeviceRemoved(deviceId: Int) {
        releaseKeyboardUpdates(keyboardMapper.releaseDevice(deviceId))
    }

    /** Release touch and keyboard ownership before local UI or lifecycle state takes focus. */
    private fun releaseActiveInput() {
        releaseKeyboardUpdates(keyboardMapper.releaseAll())
        cancelActiveTouches()
    }

    /** Submit reliable key releases until the exact input sender stops accepting them. */
    private fun releaseKeyboardUpdates(updates: List<com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate>) {
        val activeController = controller
        for (update in updates) {
            if (activeController?.submitKeyUpdate(update) !=
                DirectDisplayInputSubmitResult.ACCEPTED
            ) {
                keyboardMapper.clear()
                return
            }
        }
    }

    /** Remove this Activity from process-wide input-device callbacks exactly once. */
    private fun unregisterInputDeviceListener() {
        if (inputDeviceListenerRegistered) {
            inputManager?.unregisterInputDeviceListener(this)
            inputDeviceListenerRegistered = false
        }
    }

    /**
     * Emit reliable per-contact cancellation before local input ownership disappears.
     */
    private fun cancelActiveTouches() {
        touchMapper.cancelActiveContacts()?.let(::submitTouchBatch)
    }

    /**
     * Use system Back as the explicit streaming-menu entry point.
     *
     * <p>While streaming, Back toggles only the overlay. During setup or failure it retains normal
     * Activity-exit behavior.
     */
    private fun handleStreamBack() {
        when (
            directDisplayStreamBackAction(
                controller?.model?.state,
                overlayView.visibility == View.VISIBLE,
            )
        ) {
            DirectDisplayStreamBackAction.SHOW_OVERLAY -> {
                releaseActiveInput()
                overlayView.visibility = View.VISIBLE
            }

            DirectDisplayStreamBackAction.HIDE_OVERLAY -> {
                overlayView.visibility = View.GONE
            }

            DirectDisplayStreamBackAction.FINISH -> {
                finish()
            }
        }
    }

    /**
     * Render one immutable controller model on the main thread.
     *
     * @param gate Exact Activity attempt that produced the model.
     * @param model Current direct-stream model.
     */
    private fun publishModel(
        gate: DirectDisplayStreamAttemptGate,
        model: DirectDisplayStreamModel,
    ) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            gate.dispatch {
                render(model)
            }
        } else {
            runOnUiThread {
                gate.dispatch {
                    render(model)
                }
            }
        }
    }

    /**
     * Render stream progress without displaying opaque identifiers.
     *
     * @param model Current direct-stream model.
     */
    private fun render(model: DirectDisplayStreamModel) {
        if (isDestroyed) {
            return
        }
        model.acceptedVideo?.let(::applyAcceptedVideoPresentation)
        statusView.text = replacementStatusText(model) ?: run {
            when (model.state) {
                DirectDisplayStreamState.STOPPED -> {
                    getString(R.string.direct_display_stream_status_stopped)
                }

                DirectDisplayStreamState.CONNECTING -> {
                    getString(R.string.direct_display_stream_status_connecting)
                }

                DirectDisplayStreamState.VERIFYING_SCREEN -> {
                    getString(R.string.direct_display_stream_status_verifying)
                }

                DirectDisplayStreamState.NEGOTIATING_SESSION -> {
                    getString(R.string.direct_display_stream_status_negotiating)
                }

                DirectDisplayStreamState.INITIALIZING_MEDIA -> {
                    getString(R.string.direct_display_stream_status_initializing_media)
                }

                DirectDisplayStreamState.CONFIRMING_SESSION -> {
                    getString(R.string.direct_display_stream_status_confirming)
                }

                DirectDisplayStreamState.WAITING_FOR_VIDEO -> {
                    getString(R.string.direct_display_stream_status_waiting_for_video)
                }

                DirectDisplayStreamState.STREAMING -> {
                    getString(R.string.direct_display_stream_status_streaming)
                }

                DirectDisplayStreamState.FAILED -> {
                    getString(
                        R.string.direct_display_stream_status_failed,
                        failureText(model),
                    )
                }
            }
        }
        screenView.visibility =
            if (model.screenLabel == null) {
                View.GONE
            } else {
                View.VISIBLE
            }
        model.screenLabel?.let {
            screenView.text =
                getString(
                    R.string.direct_display_stream_verified_screen,
                    it,
                )
        }
        if (model.state != DirectDisplayStreamState.STREAMING) {
            overlayView.visibility = View.VISIBLE
        } else if (lastRenderedState != DirectDisplayStreamState.STREAMING) {
            overlayView.visibility = View.GONE
        }
        switchScreenButton.isEnabled =
            model.state == DirectDisplayStreamState.STREAMING &&
            model.replacementState == DirectDisplayReplacementState.IDLE
        if (
            model.replacementState == DirectDisplayReplacementState.CHOOSING_SCREEN
        ) {
            showReplacementScreenPicker(model)
        }
        if (model.replacementFailure == null) {
            lastReplacementFailure = null
        } else if (lastReplacementFailure != model.replacementFailure) {
            lastReplacementFailure = model.replacementFailure
            Toast
                .makeText(
                    this,
                    getString(
                        R.string.direct_display_stream_switch_screen_failed,
                        replacementFailureText(model.replacementFailure),
                    ),
                    Toast.LENGTH_LONG,
                ).show()
        }
        lastRenderedState = model.state
        if (model.state == DirectDisplayStreamState.FAILED && !failureShown) {
            failureShown = true
            LimeLog.warning(
                "Direct display stream failed: failure=${model.failure}, " +
                    "protocolStatus=${model.protocolStatus}, " +
                    "transportFailure=${model.transportFailure}",
            )
            Toast
                .makeText(
                    this,
                    getString(
                        R.string.direct_display_stream_launch_failed,
                        failureText(model),
                    ),
                    Toast.LENGTH_LONG,
                ).show()
            finish()
        }
    }

    /**
     * Present a fresh in-stream screen catalog without assigning any video-surface gesture.
     *
     * @param model Immutable choosing state containing the exact fresh catalog.
     */
    private fun showReplacementScreenPicker(model: DirectDisplayStreamModel) {
        if (screenPickerDialog != null || isFinishing || isDestroyed) {
            return
        }
        val activeController = controller ?: return
        val screens = model.replacementScreens
        val labels =
            screens
                .map { screen ->
                    val baseLabel =
                        if (screen.metadataKnown) {
                            getString(
                                R.string.direct_display_stream_switch_screen_metadata,
                                screen.label,
                                screen.width,
                                screen.height,
                            )
                        } else {
                            screen.label
                        }
                    val displayId = screen.copyDisplayId()
                    val active =
                        try {
                            activeController.isActiveScreen(displayId)
                        } finally {
                            Arrays.fill(displayId, 0.toByte())
                        }
                    if (active) {
                        getString(
                            R.string.direct_display_stream_switch_screen_current,
                            baseLabel,
                        )
                    } else {
                        baseLabel
                    }
                }.toTypedArray()
        val builder =
            MaterialAlertDialogBuilder(this)
                .setTitle(R.string.direct_display_stream_switch_screen_title)
                .setNegativeButton(android.R.string.cancel, null)
        if (screens.isEmpty()) {
            builder.setMessage(R.string.direct_display_stream_switch_screen_empty)
        } else {
            builder.setItems(labels) { _, which ->
                val selected = screens.getOrNull(which) ?: return@setItems
                val displayId = selected.copyDisplayId()
                val accepted =
                    try {
                        activeController.replaceScreen(displayId)
                    } finally {
                        Arrays.fill(displayId, 0.toByte())
                    }
                if (accepted) {
                    suppressScreenPickerDismiss = true
                    overlayView.visibility = View.GONE
                }
            }
        }
        val dialog = builder.create()
        dialog.setOnDismissListener {
            screenPickerDialog = null
            if (!suppressScreenPickerDismiss) {
                controller?.dismissReplacementScreens()
            }
            suppressScreenPickerDismiss = false
        }
        screenPickerDialog = dialog
        dialog.show()
    }

    /** Return replacement progress text while the predecessor remains available. */
    private fun replacementStatusText(model: DirectDisplayStreamModel): String? =
        when (model.replacementState) {
            DirectDisplayReplacementState.IDLE,
            DirectDisplayReplacementState.CHOOSING_SCREEN,
            -> {
                null
            }

            DirectDisplayReplacementState.LOADING_SCREENS -> {
                getString(R.string.direct_display_stream_switch_screen_loading)
            }

            DirectDisplayReplacementState.PREPARING_SESSION -> {
                getString(
                    R.string.direct_display_stream_switch_screen_preparing,
                    model.replacementScreenLabel
                        ?: getString(R.string.direct_display_stream_title),
                )
            }

            DirectDisplayReplacementState.COMMITTING_SESSION -> {
                getString(
                    R.string.direct_display_stream_switch_screen_committing,
                    model.replacementScreenLabel
                        ?: getString(R.string.direct_display_stream_title),
                )
            }

            DirectDisplayReplacementState.CANCELLING_SESSION -> {
                getString(R.string.direct_display_stream_switch_screen_cancelling)
            }
        }

    /** Convert one nonterminal replacement failure to localized presentation text. */
    private fun replacementFailureText(failure: DirectDisplayReplacementFailure): String =
        when (failure) {
            DirectDisplayReplacementFailure.DISPLAY_CATALOG_REJECTED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_catalog)
            }

            DirectDisplayReplacementFailure.SCREEN_UNAVAILABLE -> {
                getString(R.string.direct_display_stream_switch_screen_failed_missing)
            }

            DirectDisplayReplacementFailure.PREPARE_REJECTED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_prepare)
            }

            DirectDisplayReplacementFailure.VIDEO_UNSUPPORTED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_video)
            }

            DirectDisplayReplacementFailure.COMMIT_REJECTED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_commit)
            }

            DirectDisplayReplacementFailure.EXPIRED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_expired)
            }

            DirectDisplayReplacementFailure.LOCAL_REQUEST_REJECTED,
            DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED,
            -> {
                getString(R.string.direct_display_stream_switch_screen_failed_local)
            }

            DirectDisplayReplacementFailure.PROTOCOL_FAILED -> {
                getString(R.string.direct_display_stream_switch_screen_failed_protocol)
            }
        }

    /**
     * Apply authenticated encoded dimensions only to local FIT layout and orientation policy.
     *
     * <p>The accepted object remains the immutable decoder and protocol contract. This method does
     * not rewrite it, the request preferences, or the exact Display target.
     *
     * @param configuration Authenticated Host Video configuration.
     */
    private fun applyAcceptedVideoPresentation(configuration: AcceptedVideoConfiguration) {
        videoSurface.setDesiredAspectRatio(
            configuration.width.toDouble() / configuration.height.toDouble(),
        )
        applyPresentationOrientation(
            orientationPolicy.onAcceptedVideoDimensions(
                configuration.width,
                configuration.height,
                currentPresentationOrientation(),
            ),
        )
    }

    /**
     * Return the current local window orientation without consulting encoded Video state.
     *
     * @return Current local presentation orientation.
     */
    private fun currentPresentationOrientation(): DirectDisplayPresentationOrientation =
        when (resources.configuration.orientation) {
            Configuration.ORIENTATION_PORTRAIT -> {
                DirectDisplayPresentationOrientation.PORTRAIT
            }

            Configuration.ORIENTATION_LANDSCAPE -> {
                DirectDisplayPresentationOrientation.LANDSCAPE
            }

            else -> {
                if (videoSurface.height > videoSurface.width) {
                    DirectDisplayPresentationOrientation.PORTRAIT
                } else {
                    DirectDisplayPresentationOrientation.LANDSCAPE
                }
            }
        }

    /**
     * Request one local Activity orientation without changing stream or decoder dimensions.
     *
     * @param orientation Desired local presentation orientation.
     */
    private fun applyPresentationOrientation(orientation: DirectDisplayPresentationOrientation) {
        val activityOrientation =
            when (orientation) {
                DirectDisplayPresentationOrientation.LANDSCAPE -> {
                    ActivityInfo.SCREEN_ORIENTATION_USER_LANDSCAPE
                }

                DirectDisplayPresentationOrientation.PORTRAIT -> {
                    ActivityInfo.SCREEN_ORIENTATION_USER_PORTRAIT
                }
            }
        if (requestedOrientation != activityOrientation) {
            requestedOrientation = activityOrientation
        }
    }

    /**
     * Convert one stable controller failure to localized presentation text.
     *
     * @param model Failed direct-stream model.
     * @return Localized failure detail.
     */
    private fun failureText(model: DirectDisplayStreamModel): String =
        when (model.failure) {
            DirectDisplayStreamFailure.UNKNOWN_HOST -> {
                getString(R.string.direct_display_stream_failure_unknown_host)
            }

            DirectDisplayStreamFailure.ALREADY_ACTIVE -> {
                getString(R.string.direct_display_stream_failure_already_active)
            }

            DirectDisplayStreamFailure.AT_CAPACITY -> {
                getString(R.string.direct_display_stream_failure_at_capacity)
            }

            DirectDisplayStreamFailure.FAILED_TO_START -> {
                getString(R.string.direct_display_stream_failure_start)
            }

            DirectDisplayStreamFailure.CONNECTION_FAILED -> {
                model.transportFailure?.name
                    ?: getString(R.string.direct_display_stream_failure_connection)
            }

            DirectDisplayStreamFailure.CONNECTION_CLOSED -> {
                getString(R.string.direct_display_stream_failure_closed)
            }

            DirectDisplayStreamFailure.SCREEN_CATALOG_CHANGED -> {
                getString(R.string.direct_display_stream_failure_catalog_changed)
            }

            DirectDisplayStreamFailure.SCREEN_UNAVAILABLE -> {
                getString(R.string.direct_display_stream_failure_screen_missing)
            }

            DirectDisplayStreamFailure.DISPLAY_CATALOG_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_catalog_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.START_SESSION_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_start_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.SESSION_READY_REJECTED -> {
                getString(
                    R.string.direct_display_stream_failure_ready_rejected,
                    model.protocolStatus?.name ?: "PROTOCOL",
                )
            }

            DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED -> {
                getString(R.string.direct_display_stream_failure_local_queue)
            }

            DirectDisplayStreamFailure.VIDEO_DECODER_FAILED -> {
                getString(R.string.direct_display_stream_failure_video_decoder)
            }

            DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED -> {
                getString(R.string.direct_display_stream_failure_video_pipeline)
            }

            DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED -> {
                getString(R.string.direct_display_stream_failure_audio_playback)
            }

            DirectDisplayStreamFailure.AUDIO_PIPELINE_FAILED -> {
                getString(R.string.direct_display_stream_failure_audio_pipeline)
            }

            DirectDisplayStreamFailure.VIDEO_START_TIMEOUT -> {
                getString(R.string.direct_display_stream_failure_video_start_timeout)
            }

            DirectDisplayStreamFailure.PROTOCOL_FAILED,
            null,
            -> {
                getString(R.string.direct_display_stream_failure_protocol)
            }
        }

    /**
     * Show an Activity-construction failure and return to the picker.
     *
     * @param messageRes Localized failure resource.
     */
    private fun failCreation(messageRes: Int) {
        Toast.makeText(this, messageRes, Toast.LENGTH_LONG).show()
        finish()
    }

    companion object {
        private const val EXTRA_HOST_ID = "com.limelight.direct_stream.HOST_ID"
        private const val EXTRA_DISPLAY_ID = "com.limelight.direct_stream.DISPLAY_ID"
        private const val EXTRA_CATALOG_REVISION =
            "com.limelight.direct_stream.CATALOG_REVISION"

        /**
         * Build an explicit internal Intent containing only canonical selection identity.
         *
         * @param context Launching context.
         * @param target Minimal exact-screen picker handoff.
         * @return Explicit internal Activity Intent.
         */
        internal fun createIntent(
            context: Context,
            target: DirectDisplayLaunchTarget,
        ): Intent =
            Intent(context, DirectDisplayStreamActivity::class.java)
                .putExtra(EXTRA_HOST_ID, target.hostId)
                .putExtra(EXTRA_DISPLAY_ID, target.copyDisplayId())
                .putExtra(EXTRA_CATALOG_REVISION, target.catalogRevision)

        /**
         * Strictly decode the three-field internal handoff.
         *
         * @param intent Activity Intent.
         * @return Validated target, or `null` without any fallback.
         */
        internal fun decodeLaunchTarget(intent: Intent): DirectDisplayLaunchTarget? {
            val hostId = intent.getStringExtra(EXTRA_HOST_ID) ?: return null
            val displayId = intent.getByteArrayExtra(EXTRA_DISPLAY_ID) ?: return null
            val revision =
                if (intent.hasExtra(EXTRA_CATALOG_REVISION)) {
                    intent.getLongExtra(EXTRA_CATALOG_REVISION, 0L)
                } else {
                    return null
                }
            return try {
                DirectDisplayLaunchTarget(hostId, displayId, revision)
            } catch (_: IllegalArgumentException) {
                null
            }
        }
    }
}

/**
 * Convert Android pointer-wheel axes to protocol high-resolution units.
 *
 * <p>Android reports one conventional detent as one axis unit; protocol-v1 uses 120 units.
 * Direction is preserved unchanged on both axes.
 */
internal fun directDisplayScrollUpdate(
    verticalAxis: Float,
    horizontalAxis: Float,
): DirectDisplayScrollUpdate? {
    if (!verticalAxis.isFinite() || !horizontalAxis.isFinite()) {
        return null
    }
    val vertical =
        (verticalAxis.toDouble() * WHEEL_UNITS_PER_DETENT)
            .roundToInt()
            .coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
    val horizontal =
        (horizontalAxis.toDouble() * WHEEL_UNITS_PER_DETENT)
            .roundToInt()
            .coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt())
    return if (vertical == 0 && horizontal == 0) {
        null
    } else {
        DirectDisplayScrollUpdate(vertical, horizontal)
    }
}

private const val WHEEL_UNITS_PER_DETENT = 120.0

/**
 * Explicit result of pressing system Back from the direct-display Activity.
 */
internal enum class DirectDisplayStreamBackAction {
    /** Reveal the rotation and close controls over an active stream. */
    SHOW_OVERLAY,

    /** Return from the explicit controls to unobstructed touch streaming. */
    HIDE_OVERLAY,

    /** Leave an Activity that has not reached active streaming. */
    FINISH,
}

/**
 * Resolve system Back without assigning any gesture on the video Surface to local UI.
 *
 * @param streamState Current controller state, or `null` before controller construction.
 * @param overlayVisible Whether the explicit stream controls are currently visible.
 * @return Deterministic Back action.
 */
internal fun directDisplayStreamBackAction(
    streamState: DirectDisplayStreamState?,
    overlayVisible: Boolean,
): DirectDisplayStreamBackAction =
    if (streamState != DirectDisplayStreamState.STREAMING) {
        DirectDisplayStreamBackAction.FINISH
    } else if (overlayVisible) {
        DirectDisplayStreamBackAction.HIDE_OVERLAY
    } else {
        DirectDisplayStreamBackAction.SHOW_OVERLAY
    }

/**
 * Fences every decoder and presentation callback to one Activity-owned stream attempt.
 *
 * <p>Each start receives a fresh gate. [detach] synchronizes with an in-progress callback and
 * permanently rejects queued work, so an old decoder or controller can never update a later
 * attempt after a Surface or Activity lifecycle restart.
 */
internal class DirectDisplayStreamAttemptGate {
    private val lock = Any()
    private var active = true

    /**
     * Run one callback only while this exact attempt remains attached.
     *
     * @param callback Attempt-local work.
     */
    fun dispatch(callback: () -> Unit) {
        synchronized(lock) {
            if (active) {
                callback()
            }
        }
    }

    /**
     * Permanently reject future callbacks and wait for any in-progress callback to finish.
     */
    fun detach() {
        synchronized(lock) {
            active = false
        }
    }
}
