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
import android.os.SystemClock
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.limelight.nvstream.quic.RemoteCursorUpdate
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.audio.DirectDisplayAudioFailure
import com.limelight.nvstream.quic.audio.DirectDisplayAudioListener
import com.limelight.nvstream.quic.audio.DirectDisplayAudioRenderer
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyboardMapper
import com.limelight.nvstream.quic.input.DirectDisplayPointerButton
import com.limelight.nvstream.quic.input.DirectDisplayPointerPosition
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayKeyMappingResult
import com.limelight.nvstream.quic.input.DirectDisplayTouchBatch
import com.limelight.nvstream.quic.input.DirectDisplayTouchMapper
import com.limelight.nvstream.quic.input.DirectDisplayTouchPhase
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoder
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderFailure
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderLimits
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderListener
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementCommitResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementPrepareResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoSubmitResult
import com.limelight.nvstream.quic.video.supportsDirectDisplayHevc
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
internal fun DirectDisplaySettings.toDirectDisplayMediaPreferences(hevcSupported: Boolean = false, hdr10Supported: Boolean = false): DirectDisplayMediaPreferences =
    DirectDisplayMediaPreferences(
        DirectDisplayVideoPreferences(
            width,
            height,
            frameRateNumerator,
            frameRateDenominator,
            bitrateKbps.toLong(),
            preferHevc = preferHevc && hevcSupported,
            hdr10Supported = enableHdr && hdr10Supported,
        ),
        enableAudioFx,
    )

/**
 * Owns one direct stream for the exact opaque screen selected in the paired-Host picker.
 *
 * <p>This Activity never trusts picker metadata. It reconnects through the durable Host ID,
 * retrieves a fresh Display Catalog, and lets [DirectDisplayStreamController] verify the selected
 * display before START_SESSION. A resumed Activity returns to its last presented display.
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
    private lateinit var cursorView: DirectDisplayCursorView
    private lateinit var videoSurface: StreamView
    private lateinit var overlayView: View
    private var virtualFullscreen = false
    private lateinit var switchScreenButton: Button
    private val orientationPolicy = DirectDisplayStreamOrientationPolicy()
    private val touchMapper = DirectDisplayTouchMapper()
    private val keyboardMapper = DirectDisplayKeyboardMapper()
    private var buttonWire = 0L
    private var activePointerButtonMask = 0
    private var lastPointerPosition: DirectDisplayPointerPosition? = null
    private var lastMousePointerUptime = 0L
    private lateinit var capturedPointer: DirectDisplayCapturedPointer
    private lateinit var capturedTouchpad: DirectDisplayCapturedTouchpad
    private var relativePointerWire = 0L
    private var capturedDeviceId: Int? = null
    private var gateway: PairedQuicHostsGateway? = null
    private val displayHistory by lazy { LastStreamedDisplay(this) }
    @Volatile
    private var launchTarget: DirectDisplayLaunchTarget? = null
    private var reconnectAttempts = 0
    private var reconnectPending = false
    private val reconnect = Runnable {
        reconnectPending = false
        stopActiveStream()
        startStreamIfReady()
    }
    private var videoPreferences: DirectDisplayVideoPreferences? = null
    private var immediateVideoPresentation = false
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
                // On Android 11–13 this request only takes effect after window attachment.
                updateUnbufferedPointerSources()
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
        cursorView = findViewById(R.id.direct_display_cursor)
        cursorView.bind(videoSurface)
        overlayView = findViewById(R.id.direct_display_stream_overlay)
        val padding = Insets.of(
            overlayView.paddingLeft, overlayView.paddingTop, overlayView.paddingRight, overlayView.paddingBottom,
        )
        ViewCompat.setOnApplyWindowInsetsListener(videoSurface.parent as View) { _, insets ->
            val safe = if (virtualFullscreen) {
                insets.getInsets(WindowInsetsCompat.Type.displayCutout() or WindowInsetsCompat.Type.systemBars())
            } else {
                Insets.NONE
            }
            overlayView.setPadding(
                padding.left + safe.left, padding.top + safe.top,
                padding.right + safe.right, padding.bottom + safe.bottom,
            )
            insets
        }
        switchScreenButton = findViewById(R.id.direct_display_stream_switch_screen)
        videoSurface.holder.addCallback(surfaceCallback)
        inputManager = getSystemService(InputManager::class.java)
        capturedPointer = DirectDisplayCapturedPointer(videoSurface, cursorView::previewRelative) { delta ->
            if (ownsCapturedInput() && controller?.submitPointerUpdate(delta) == DirectDisplayInputSubmitResult.ACCEPTED) {
                cursorView.predictRelative(delta)
            }
        }
        capturedTouchpad = DirectDisplayCapturedTouchpad(resources.displayMetrics.densityDpi, capturedPointer::move,
            tap = {
                applyPointerButton(null, DirectDisplayPointerButton.LEFT, true)
                applyPointerButton(null, DirectDisplayPointerButton.LEFT, false)
            },
            scroll = {
                capturedPointer.flush()
                controller?.submitPointerUpdate(it)
            },
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            videoSurface.isFocusableInTouchMode = true
            videoSurface.setOnCapturedPointerListener { _, event -> onCapturedPointer(event) }
            videoSurface.setPointerCaptureChangeListener { captured ->
                updateUnbufferedPointerSources()
                capturedPointer.captureChanged(captured, wantsPointerCapture())
                if (!captured) resetCapturedInput()
            }
        }
        videoSurface.setOnTouchListener(::onVideoSurfaceTouch)
        videoSurface.setOnHoverListener(::onVideoSurfaceGenericMotion)
        videoSurface.setOnGenericMotionListener(::onVideoSurfaceGenericMotion)
        onBackPressedDispatcher.addCallback(
            this,
            object : OnBackPressedCallback(true) {
                override fun handleOnBackPressed() {
                    if (consumeSynthesizedMouseBack()) {
                        return
                    }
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
                updatePointerCapture()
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
            selectedSettings.toDirectDisplayMediaPreferences(
                hdr10Supported = selectedSettings.enableHdr &&
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.N &&
                    windowManager.defaultDisplay.hdrCapabilities.supportedHdrTypes.contains(android.view.Display.HdrCapabilities.HDR_TYPE_HDR10) &&
                    supportsDirectDisplayHevc(selectedSettings.width, selectedSettings.height,
                        selectedSettings.frameRateNumerator, selectedSettings.frameRateDenominator, hdr10 = true),
                hevcSupported = selectedSettings.preferHevc && supportsDirectDisplayHevc(
                    selectedSettings.width, selectedSettings.height,
                    selectedSettings.frameRateNumerator, selectedSettings.frameRateDenominator,
                ),
            )
        // Snapshot the microphone settings for the QUIC streaming actor.
        com.limelight.binding.audio.MicrophoneConfig.enabled =
            selectedSettings.enableMicrophone
        com.limelight.binding.audio.MicrophoneConfig.opusBitrate =
            selectedSettings.microphoneBitrateKbps * 1000
        gateway = RuntimePairedQuicHostsGateway(runtime)
        val presented = savedInstanceState?.getByteArray(STATE_PRESENTED_DISPLAY)
        launchTarget = if (presented == null) target else DirectDisplayLaunchTarget(target.hostId, presented, null)
        videoPreferences = selectedMediaPreferences.video
        immediateVideoPresentation = selectedSettings.immediateVideoPresentation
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
        if (hasFocus) updatePointerCapture() else releaseCapture()
    }

    /**
     * Synchronously release the exact Host reservation before leaving the foreground.
     */
    override fun onStop() {
        DirectDisplayKeyboardAccessibilityBridge.detach(this)
        activityStarted = false
        timeoutHandler.removeCallbacks(reconnect)
        reconnectPending = false
        reconnectAttempts = 0
        stopActiveStream()
        unregisterInputDeviceListener()
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        launchTarget?.takeIf { it.catalogRevision == null }?.let {
            outState.putByteArray(STATE_PRESENTED_DISPLAY, it.copyDisplayId())
        }
        super.onSaveInstanceState(outState)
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
        if (!activityStarted || !surfaceReady || reconnectPending ||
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
        if (!surface.isValid) {
            return
        }
        val currentGateway = gateway ?: return
        val currentTarget = launchTarget ?: return
        val currentPreferences = videoPreferences?.copy(clientMode = clientDisplayMode()) ?: return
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
                    immediatePresentation = immediateVideoPresentation,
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
                override fun cursorUpdated(update: RemoteCursorUpdate) {
                    runOnUiThread { createdAttemptGate.dispatch { cursorView.update(update) } }
                }

                override val maximumAccessUnitBytes: Int =
                    decoderLimits.maximumAccessUnitBytes

                override fun bindFrameTrace(generation: Long, wireId: Long) {
                    createdDecoder.bindFrameTrace(filesDir, generation, wireId)
                }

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
                    onDisplayPresented = { presented ->
                        createdAttemptGate.dispatch {
                            displayHistory.remember(presented)
                            launchTarget = presented
                        }
                    },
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
        cursorView.configure(0, 0, 0)
        releaseActiveInput()
        relativePointerWire = 0L
        buttonWire = 0L
        releaseCapture()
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
     * Route Surface-local touch contacts and physical-mouse events through distinct protocols.
     *
     * <p>Finger contacts stay on the touch protocol so TouchDeck can own them. Physical mice,
     * including devices Android mislabels as a touchscreen, stay on the pointer protocol.
     */
    private fun onVideoSurfaceTouch(
        touchedView: View,
        event: MotionEvent,
    ): Boolean {
        val trace = if (BuildConfig.DEBUG && event.actionMasked == MotionEvent.ACTION_DOWN) decoder?.frameTrace else null
        val callbackNs = if (trace != null) System.nanoTime() else 0L
        if (directDisplayIsMouseEvent(event)) {
            if (consumeUncapturedMouse(event)) return true
            return routePointerMotionEvent(touchedView, event)
        }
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
        touchMapper.mapMotionEvent(touchedView, event)?.let { batch ->
            if (submitTouchBatch(batch) && trace != null) {
                // Reliable input acceptance returns synchronously after native StreamSend.
                val submitReturnedNs = System.nanoTime()
                val eventNs =
                    if (Build.VERSION.SDK_INT >= 34) event.eventTimeNanos else event.eventTime * 1_000_000L
                trace.recordTouchDown(eventNs, callbackNs, submitReturnedNs)
            }
        }
        return true
    }

    /** Route mouse hover, buttons, and wheel updates from the Surface's generic-motion path. */
    private fun onVideoSurfaceGenericMotion(
        sourceView: View,
        event: MotionEvent,
    ): Boolean {
        if (directDisplayIsMouseEvent(event) && consumeUncapturedMouse(event)) return true
        if (event.actionMasked == MotionEvent.ACTION_SCROLL &&
            event.isFromSource(InputDevice.SOURCE_CLASS_POINTER)
        ) {
            return routePointerScrollEvent(sourceView, event)
        }
        if (!directDisplayIsMouseEvent(event)) {
            return false
        }
        return routePointerMotionEvent(sourceView, event)
    }

    // Only the focused stream owns the mouse. Android restores its system pointer for local UI.
    private fun wantsPointerCapture(): Boolean =
        relativePointerWire != 0L && activityStarted && surfaceReady && hasWindowFocus() &&
            overlayView.visibility != View.VISIBLE && screenPickerDialog == null &&
            controller?.model?.state == DirectDisplayStreamState.STREAMING &&
            controller?.model?.sessionReady?.sessionWireId == relativePointerWire

    private fun ownsCapturedInput(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && wantsPointerCapture() &&
            (videoSurface.hasPointerCapture() || capturedPointer.hasTouchscreenMouseSample)

    private fun updatePointerCapture() {
        if (::capturedPointer.isInitialized) capturedPointer.setCapture(wantsPointerCapture())
    }

    private fun updateUnbufferedPointerSources() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        var sources = InputDevice.SOURCE_CLASS_POINTER
        if (videoSurface.hasPointerCapture()) {
            // Android assigns captured mice to TRACKBALL and captured touchpads to POSITION.
            sources = sources or InputDevice.SOURCE_CLASS_TRACKBALL or InputDevice.SOURCE_CLASS_POSITION
        }
        videoSurface.requestUnbufferedDispatch(sources)
    }

    private fun releaseCapture() {
        if (::capturedPointer.isInitialized) capturedPointer.setCapture(false)
    }

    private fun resetCapturedInput() {
        capturedPointer.reset()
        capturedTouchpad.reset()
        cursorView.clearRelativePrediction()
        capturedDeviceId = null
        if (relativePointerWire != 0L && controller?.model?.sessionReady?.sessionWireId == relativePointerWire) {
            releasePointerButtons()
        }
    }

    // A hover can arrive at the old Android cursor while capture is being acquired or revoked.
    // Its absolute coordinates have no relation to the current compositor pointer.
    private fun consumeUncapturedMouse(event: MotionEvent): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O ||
            (relativePointerWire == 0L && controller?.model?.viewPointerSupported != true)
        ) return false
        updatePointerCapture()
        // Some Bluetooth/DeX mice are dispatched on the touchscreen source even during
        // capture. Use changes since the last sample from that device, including after a warp.
        if (wantsPointerCapture() && directDisplayTouchscreenMouse(event)) {
            routeRelativePointer(event, touchscreenMouse = true)
        }
        return true
    }

    private fun onCapturedPointer(event: MotionEvent): Boolean {
        if (!videoSurface.hasPointerCapture() || !wantsPointerCapture()) return true
        return routeRelativePointer(event, touchscreenMouse = false)
    }

    private fun routeRelativePointer(event: MotionEvent, touchscreenMouse: Boolean): Boolean {
        val touchpad = event.isFromSource(InputDevice.SOURCE_TOUCHPAD)
        if (!touchscreenMouse && !touchpad && !event.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)) return false
        if (capturedDeviceId != null && (capturedDeviceId != event.deviceId ||
                (!touchscreenMouse && capturedPointer.hasTouchscreenMouseSample))) {
            resetCapturedInput()
        }
        capturedDeviceId = event.deviceId
        lastMousePointerUptime = event.eventTime
        if (event.actionMasked == MotionEvent.ACTION_CANCEL) {
            resetCapturedInput()
            return true
        }
        if (touchscreenMouse) {
            capturedPointer.moveFromTouchscreenMouse(event)
        } else if (touchpad) {
            capturedTouchpad.accept(event)
        } else if (event.actionMasked == MotionEvent.ACTION_MOVE || event.actionMasked == MotionEvent.ACTION_HOVER_MOVE ||
            event.actionMasked == MotionEvent.ACTION_DOWN || event.actionMasked == MotionEvent.ACTION_UP
        ) {
            // DOWN/UP can carry this report's motion; the companion BUTTON event repeats its axes.
            capturedPointer.move(event)
        }
        // Android reports raw touchpad finger contact as ACTION_DOWN even without a physical click.
        val buttons = if (touchpad && event.actionMasked == MotionEvent.ACTION_DOWN) {
            event.buttonState
        } else {
            pointerButtonStateAfter(event)
        }
        reconcilePointerButtons(null, buttons)
        if (event.actionMasked == MotionEvent.ACTION_SCROLL) {
            capturedPointer.flush()
            for (h in 0 until event.historySize) {
                submitPointerScroll(
                    null,
                    event.getHistoricalAxisValue(MotionEvent.AXIS_VSCROLL, h),
                    event.getHistoricalAxisValue(MotionEvent.AXIS_HSCROLL, h),
                )
            }
            submitPointerScroll(
                null,
                event.getAxisValue(MotionEvent.AXIS_VSCROLL),
                event.getAxisValue(MotionEvent.AXIS_HSCROLL),
            )
        }
        return true
    }

    /** Preserve every historical cursor sample, then reconcile the current physical button set. */
    private fun routePointerMotionEvent(
        sourceView: View,
        event: MotionEvent,
    ): Boolean {
        val action = event.actionMasked
        if (action == MotionEvent.ACTION_CANCEL) {
            releasePointerButtons()
            return true
        }
        if (action != MotionEvent.ACTION_DOWN &&
            action != MotionEvent.ACTION_MOVE &&
            action != MotionEvent.ACTION_UP &&
            action != MotionEvent.ACTION_HOVER_ENTER &&
            action != MotionEvent.ACTION_HOVER_MOVE &&
            action != MotionEvent.ACTION_HOVER_EXIT &&
            action != MotionEvent.ACTION_BUTTON_PRESS &&
            action != MotionEvent.ACTION_BUTTON_RELEASE
        ) {
            return false
        }
        if (event.pointerCount <= 0) {
            return true
        }
        if (action == MotionEvent.ACTION_MOVE || action == MotionEvent.ACTION_HOVER_MOVE) {
            for (historyIndex in 0 until event.historySize) {
                directDisplayPointerPosition(
                    event.getHistoricalX(0, historyIndex),
                    event.getHistoricalY(0, historyIndex),
                    sourceView.width,
                    sourceView.height,
                )?.let(::submitPointerMove)
            }
        }
        val position =
            directDisplayPointerPosition(
                event.getX(0),
                event.getY(0),
                sourceView.width,
                sourceView.height,
            ) ?: return true
        cursorView.predict(event.getX(0), event.getY(0))
        submitPointerMove(position)
        lastMousePointerUptime = event.eventTime
        val buttonState = pointerButtonStateAfter(event)
        reconcilePointerButtons(position, buttonState)
        sourceView.requestUnbufferedDispatch(event)
        return true
    }

    /** Submit positioned wheel deltas in Android's historical sample order. */
    private fun routePointerScrollEvent(
        sourceView: View,
        event: MotionEvent,
    ): Boolean {
        if (event.pointerCount <= 0) {
            return true
        }
        for (historyIndex in 0 until event.historySize) {
            val position =
                directDisplayPointerPosition(
                    event.getHistoricalX(0, historyIndex),
                    event.getHistoricalY(0, historyIndex),
                    sourceView.width,
                    sourceView.height,
                ) ?: continue
            submitPointerScroll(
                position,
                event.getHistoricalAxisValue(MotionEvent.AXIS_VSCROLL, historyIndex),
                event.getHistoricalAxisValue(MotionEvent.AXIS_HSCROLL, historyIndex),
            )
        }
        val position =
            directDisplayPointerPosition(
                event.getX(0),
                event.getY(0),
                sourceView.width,
                sourceView.height,
            )
        if (position != null) {
            lastMousePointerUptime = event.eventTime
            val buttonState = pointerButtonStateAfter(event)
            reconcilePointerButtons(position, buttonState)
            submitPointerScroll(
                position,
                event.getAxisValue(MotionEvent.AXIS_VSCROLL),
                event.getAxisValue(MotionEvent.AXIS_HSCROLL),
            )
        }
        sourceView.requestUnbufferedDispatch(event)
        return true
    }

    /** Submit one coalescible current cursor position and retain it for later reliable edges. */
    private fun submitPointerMove(position: DirectDisplayPointerPosition) {
        lastPointerPosition = position
        controller?.submitPointerUpdate(DirectDisplayPointerUpdate.Move(position))
    }

    /** Convert and submit one positioned Android pointer-wheel sample without coalescing it. */
    private fun submitPointerScroll(
        position: DirectDisplayPointerPosition?,
        verticalAxis: Float,
        horizontalAxis: Float,
    ) {
        lastPointerPosition = position
        val update =
            directDisplayScrollUpdate(position, verticalAxis, horizontalAxis) ?: return
        controller?.submitPointerUpdate(update)
    }

    /** Emit exactly the button edges needed to match Android's current supported button snapshot. */
    private fun reconcilePointerButtons(
        position: DirectDisplayPointerPosition?,
        targetButtonMask: Int,
    ) {
        val target = targetButtonMask and POINTER_BUTTON_MASK
        if (target != activePointerButtonMask) capturedPointer.flush()
        for (mask in POINTER_BUTTON_MASKS) {
            val pressed = target and mask != 0
            if (pressed == (activePointerButtonMask and mask != 0)) {
                continue
            }
            val result =
                controller?.submitPointerUpdate(
                    DirectDisplayPointerUpdate.Button(
                        position,
                        pointerButton(mask),
                        pressed,
                        sessionWireId = buttonWire,
                    ),
                ) ?: DirectDisplayInputSubmitResult.NOT_READY
            if (result != DirectDisplayInputSubmitResult.ACCEPTED && result != DirectDisplayInputSubmitResult.DEFERRED_BUTTON) {
                activePointerButtonMask = 0
                return
            }
            activePointerButtonMask =
                if (pressed) {
                    activePointerButtonMask or mask
                } else {
                    activePointerButtonMask and mask.inv()
                }
        }
    }
    /** Map one protocol button back to the Android button bit used for edge reconciliation. */
    private fun androidPointerButtonMask(button: DirectDisplayPointerButton): Int =
        when (button) {
            DirectDisplayPointerButton.LEFT -> MotionEvent.BUTTON_PRIMARY
            DirectDisplayPointerButton.MIDDLE -> MotionEvent.BUTTON_TERTIARY
            DirectDisplayPointerButton.RIGHT -> MotionEvent.BUTTON_SECONDARY
            DirectDisplayPointerButton.X1 -> MotionEvent.BUTTON_BACK
            DirectDisplayPointerButton.X2 -> MotionEvent.BUTTON_FORWARD
        }

    /** Map one supported Android button bit to the canonical protocol button. */
    private fun pointerButton(mask: Int): DirectDisplayPointerButton =
        when (mask) {
            MotionEvent.BUTTON_PRIMARY -> DirectDisplayPointerButton.LEFT
            MotionEvent.BUTTON_TERTIARY -> DirectDisplayPointerButton.MIDDLE
            MotionEvent.BUTTON_SECONDARY -> DirectDisplayPointerButton.RIGHT
            MotionEvent.BUTTON_BACK -> DirectDisplayPointerButton.X1
            MotionEvent.BUTTON_FORWARD -> DirectDisplayPointerButton.X2
            else -> throw IllegalArgumentException("unsupported pointer button mask")
        }


    /** Derive a stable post-event button snapshot even on Android edge actions with stale state. */
    private fun pointerButtonStateAfter(event: MotionEvent): Int =
        directDisplayPointerButtonStateAfter(
            event.actionMasked,
            event.buttonState,
            event.actionButton,
        )

    /**
     * Submit an ordered mapper batch without turning coalescible MOVE loss into stream failure.
     *
     * @param batch Immutable touch updates from one Android event.
     * @return Whether the input actor accepted a DOWN in this batch.
     */
    private fun submitTouchBatch(batch: DirectDisplayTouchBatch): Boolean {
        val activeController = controller ?: return false
        if (batch.updates.any { it.phase != DirectDisplayTouchPhase.MOVE }) capturedPointer.flush()
        var acceptedDown = false
        for (update in batch.updates) {
            when (activeController.submitTouchUpdate(update)) {
                DirectDisplayInputSubmitResult.ACCEPTED -> if (update.phase == DirectDisplayTouchPhase.DOWN) acceptedDown = true
                DirectDisplayInputSubmitResult.DROPPED -> Unit
                DirectDisplayInputSubmitResult.DEFERRED_BUTTON,
                DirectDisplayInputSubmitResult.NOT_READY,
                DirectDisplayInputSubmitResult.FAILED,
                -> {
                    touchMapper.cancelActiveContacts()
                    return false
                }
            }
        }
        return acceptedDown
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
        routeMouseNavigationKey(event) ||
            routePhysicalKeyboardEvent(event) ||
            super.dispatchKeyEvent(event)

    /**
     * Own a key intercepted by the optional accessibility service through the same mapper.
     *
     * Returning false lets Android continue normal delivery, including this Activity's
     * [dispatchKeyEvent] fallback. Returning true prevents a second local or streamed action.
     */
    override fun onAccessibilityKeyEvent(event: KeyEvent): Boolean =
        routePhysicalKeyboardEvent(event)

    /**
     * Eat a Back that Android synthesized from a mouse, before
     * [OnBackPressedDispatcher] can open the overlay.
     *
     * <p>Right-click Back usually has [InputDevice.SOURCE_MOUSE]. Middle-click Back on several
     * devices, including Huawei, arrives as [InputDevice.SOURCE_KEYBOARD] shortly after hover,
     * matching moonlight-vplus.
     */
    private fun routeMouseNavigationKey(event: KeyEvent): Boolean {
        if (
            event.keyCode != KeyEvent.KEYCODE_BACK &&
            event.keyCode != KeyEvent.KEYCODE_FORWARD
        ) {
            return false
        }
        if (overlayView.visibility == View.VISIBLE) {
            return false
        }
        val fromScan = directDisplayMouseKeyButton(event.scanCode)
        val synthesized =
            directDisplayIsMouseSynthesizedBack(
                SystemClock.uptimeMillis(),
                lastMousePointerUptime,
                activePointerButtonMask,
            )
        if (
            fromScan == null &&
            !synthesized &&
            !directDisplayIsMouseKeyEvent(event)
        ) {
            return false
        }
        val button =
            fromScan
                ?: if (synthesized) {
                    DirectDisplayPointerButton.MIDDLE
                } else {
                    null
                }
        if (button == null) {
            return true
        }
        if (relativePointerWire != 0L && !ownsCapturedInput()) return true
        val position = if (relativePointerWire != 0L) null else lastPointerPosition ?: return true
        val pressed =
            event.action == KeyEvent.ACTION_DOWN && event.repeatCount == 0
        if (!pressed && event.action != KeyEvent.ACTION_UP) {
            return true
        }
        applyPointerButton(position, button, pressed)
        return true
    }

    /**
     * Drop a Dispatcher-only Back that followed recent mouse motion, and emit a middle click
     * when no mouse key event will do it.
     */
    private fun consumeSynthesizedMouseBack(): Boolean {
        if (overlayView.visibility == View.VISIBLE ||
            !directDisplayIsMouseSynthesizedBack(
                SystemClock.uptimeMillis(),
                lastMousePointerUptime,
                activePointerButtonMask,
            )
        ) {
            return false
        }
        if (activePointerButtonMask and MotionEvent.BUTTON_TERTIARY == 0) {
            if (relativePointerWire != 0L && !ownsCapturedInput()) return true
            val position = if (relativePointerWire != 0L) null else lastPointerPosition ?: return true
            applyPointerButton(position, DirectDisplayPointerButton.MIDDLE, true)
            applyPointerButton(position, DirectDisplayPointerButton.MIDDLE, false)
        }
        return true
    }

    private fun applyPointerButton(
        position: DirectDisplayPointerPosition?,
        button: DirectDisplayPointerButton,
        pressed: Boolean,
    ) {
        val mask = androidPointerButtonMask(button)
        reconcilePointerButtons(
            position,
            if (pressed) {
                activePointerButtonMask or mask
            } else {
                activePointerButtonMask and mask.inv()
            },
        )
    }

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
                capturedPointer.flush()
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
        if (capturedDeviceId == deviceId) resetCapturedInput()
        releaseKeyboardUpdates(keyboardMapper.releaseDevice(deviceId))
    }

    /** Release pointer, touch, and keyboard ownership before local UI or lifecycle state takes focus. */
    private fun releaseActiveInput() {
        capturedPointer.flush()
        capturedPointer.reset()
        capturedTouchpad.reset()
        cursorView.clearRelativePrediction()
        capturedDeviceId = null
        lastMousePointerUptime = 0L
        releaseKeyboardUpdates(keyboardMapper.releaseAll())
        releasePointerButtons()
        cancelActiveTouches()
    }

    /** Captured releases apply at the compositor's current position, including after a warp. */
    private fun releasePointerButtons() {
        reconcilePointerButtons(if (relativePointerWire != 0L) null else lastPointerPosition, 0)
        activePointerButtonMask = 0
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
                updatePointerCapture()
            }

            DirectDisplayStreamBackAction.HIDE_OVERLAY -> {
                overlayView.visibility = View.GONE
                updatePointerCapture()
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
        setVirtualFullscreen(model.onDemandDisplay)
        model.acceptedVideo?.let(::applyAcceptedVideoPresentation)
        val wire = model.sessionReady?.sessionWireId ?: 0L
        val relativeWire = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && model.viewPointerSupported) wire else 0L
        if (wire != buttonWire || relativeWire != relativePointerWire) {
            // The previous host input session owns its own releases.
            capturedPointer.reset()
            capturedTouchpad.reset()
            lastPointerPosition = null
            capturedDeviceId = null
            activePointerButtonMask = 0
            lastMousePointerUptime = 0L
            buttonWire = wire
            relativePointerWire = relativeWire
        }
        cursorView.configure(wire, model.acceptedVideo?.width ?: 0, model.acceptedVideo?.height ?: 0,
            hostOwnsPosition = relativeWire != 0L)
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
        updatePointerCapture()
        if (model.state == DirectDisplayStreamState.STREAMING) reconnectAttempts = 0
        if (model.state == DirectDisplayStreamState.FAILED && !failureShown && !reconnectPending) {
            if (launchTarget?.catalogRevision == null && activityStarted &&
                model.canRetryConnection() && reconnectAttempts < RECONNECT_DELAYS_MS.size
            ) {
                reconnectPending = true
                statusView.setText(R.string.direct_display_stream_status_connecting)
                timeoutHandler.postDelayed(reconnect, RECONNECT_DELAYS_MS[reconnectAttempts++])
                return
            }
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
                        activeController.replaceScreen(displayId, clientDisplayMode())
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
            updatePointerCapture()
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

    private fun setVirtualFullscreen(enabled: Boolean) {
        if (virtualFullscreen == enabled) return
        virtualFullscreen = enabled
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            window.attributes = window.attributes.apply {
                layoutInDisplayCutoutMode = when {
                    !enabled -> WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_DEFAULT
                    Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_ALWAYS
                    else -> WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES
                }
            }
        }
        WindowCompat.setDecorFitsSystemWindows(window, !enabled)
        val bars = WindowCompat.getInsetsController(window, window.decorView)
        if (enabled) {
            bars.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
            bars.hide(WindowInsetsCompat.Type.systemBars())
        } else {
            bars.show(WindowInsetsCompat.Type.systemBars())
        }
        ViewCompat.requestApplyInsets(videoSurface.parent as View)
    }

    private fun clientDisplayMode(): ClientDisplayMode? {
        val display = videoSurface.display ?: return null
        val mode = display.mode
        val quarterTurn = display.rotation == Surface.ROTATION_90 || display.rotation == Surface.ROTATION_270
        val width = (if (quarterTurn) mode.physicalHeight else mode.physicalWidth).coerceAtMost(8192) and -2
        val height = (if (quarterTurn) mode.physicalWidth else mode.physicalHeight).coerceAtMost(8192) and -2
        val refresh = mode.refreshRate
        if (width < 320 || height < 240 || !refresh.isFinite() || refresh !in 10f..240f) return null
        return ClientDisplayMode(width, height, refresh)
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
        private val RECONNECT_DELAYS_MS = longArrayOf(500, 1_000, 2_000)
        private const val STATE_PRESENTED_DISPLAY = "presentedDisplay"
        private const val ACTION_RESUME_DISPLAY = "com.limelight.direct_stream.RESUME_DISPLAY"
        private const val EXTRA_HOST_ID = "com.limelight.direct_stream.HOST_ID"
        private const val EXTRA_DISPLAY_ID = "com.limelight.direct_stream.DISPLAY_ID"
        private const val EXTRA_CATALOG_REVISION =
            "com.limelight.direct_stream.CATALOG_REVISION"
        private val POINTER_BUTTON_MASKS =
            intArrayOf(
                MotionEvent.BUTTON_PRIMARY,
                MotionEvent.BUTTON_TERTIARY,
                MotionEvent.BUTTON_SECONDARY,
                MotionEvent.BUTTON_BACK,
                MotionEvent.BUTTON_FORWARD,
            )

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
                .apply {
                    if (target.catalogRevision == null) action = ACTION_RESUME_DISPLAY
                    else putExtra(EXTRA_CATALOG_REVISION, target.catalogRevision)
                }

        /**
         * Decode a picker handoff or a previously presented display to revalidate.
         *
         * @param intent Activity Intent.
         * @return Validated target, or `null` without any fallback.
         */
        internal fun decodeLaunchTarget(intent: Intent): DirectDisplayLaunchTarget? {
            val hostId = intent.getStringExtra(EXTRA_HOST_ID) ?: return null
            val displayId = intent.getByteArrayExtra(EXTRA_DISPLAY_ID) ?: return null
            val revision =
                if (intent.action == ACTION_RESUME_DISPLAY) {
                    null
                } else if (intent.hasExtra(EXTRA_CATALOG_REVISION)) {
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

internal fun DirectDisplayStreamModel.canRetryConnection(): Boolean =
    when (failure) {
        DirectDisplayStreamFailure.CONNECTION_CLOSED,
        DirectDisplayStreamFailure.VIDEO_START_TIMEOUT -> true
        DirectDisplayStreamFailure.CONNECTION_FAILED -> when (transportFailure) {
            StreamingConnectionFailure.START_FAILED,
            StreamingConnectionFailure.TRANSPORT_CLOSED,
            StreamingConnectionFailure.CONNECTION_TIMED_OUT,
            StreamingConnectionFailure.CONTROL_TIMED_OUT,
            StreamingConnectionFailure.ADMISSION_TIMED_OUT -> true
            else -> false
        }
        else -> false
    }

/**
 * True only for a physical mouse or touchpad, never a finger contact.
 *
 * <p>Android commonly reports a Bluetooth or DeX mouse as [InputDevice.SOURCE_TOUCHSCREEN]
 * with [MotionEvent.TOOL_TYPE_MOUSE]. Those events must stay on the pointer protocol so
 * TouchDeck continues to own real touchscreen contacts.
 */
internal fun directDisplayIsMouseEvent(event: MotionEvent): Boolean {
    if (event.isFromSource(InputDevice.SOURCE_MOUSE) ||
        event.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE) ||
        event.isFromSource(InputDevice.SOURCE_CLASS_POSITION)
    ) {
        return true
    }
    return event.pointerCount > 0 &&
        event.getToolType(0) == MotionEvent.TOOL_TYPE_MOUSE
}

internal fun directDisplayTouchscreenMouse(event: MotionEvent): Boolean =
    event.isFromSource(InputDevice.SOURCE_TOUCHSCREEN) && !event.isFromSource(InputDevice.SOURCE_MOUSE) &&
        event.pointerCount == 1 && event.getToolType(0) == MotionEvent.TOOL_TYPE_MOUSE

/** True when a key originated from a physical mouse or relative mouse. */
internal fun directDisplayIsMouseKeyEvent(event: KeyEvent): Boolean =
    event.isFromSource(InputDevice.SOURCE_MOUSE) ||
        event.isFromSource(InputDevice.SOURCE_MOUSE_RELATIVE)

/**
 * Map a Linux evdev mouse scan code to the protocol button, or null for a synthesized key.
 *
 * @param scanCode Hardware scan code from the mouse key event.
 * @return The real mouse button, or `null` when Android synthesized Back/Forward.
 */
/**
 * True when [androidx.activity.OnBackPressedDispatcher] is echoing a recent mouse button.
 *
 * @param nowUptimeMillis Current [android.os.SystemClock.uptimeMillis].
 * @param lastMousePointerUptime Last mouse hover, move, button, or wheel sample.
 * @param heldButtonMask Currently held supported mouse buttons.
 * @return Whether this Back should be dropped instead of toggling the overlay.
 */
internal fun directDisplayIsMouseSynthesizedBack(
    nowUptimeMillis: Long,
    lastMousePointerUptime: Long,
    heldButtonMask: Int,
): Boolean {
    if (heldButtonMask and NAVIGATION_POINTER_BUTTON_MASK != 0) {
        return true
    }
    if (lastMousePointerUptime <= 0L) {
        return false
    }
    val elapsed = nowUptimeMillis - lastMousePointerUptime
    return elapsed in 0..MOUSE_SYNTHESIZED_BACK_WINDOW_MS
}

/**
 * Reconstruct the post-event mouse button mask without turning a middle or right
 * [MotionEvent.ACTION_DOWN] into a left click.
 */
internal fun directDisplayPointerButtonStateAfter(
    actionMasked: Int,
    buttonState: Int,
    actionButton: Int,
): Int {
    val state = buttonState and POINTER_BUTTON_MASK
    val action = actionButton and POINTER_BUTTON_MASK
    return when (actionMasked) {
        MotionEvent.ACTION_DOWN ->
            when {
                action != 0 -> state or action
                state != 0 -> state
                else -> MotionEvent.BUTTON_PRIMARY
            }

        MotionEvent.ACTION_UP ->
            if (action != 0) {
                state and action.inv()
            } else {
                state
            }

        MotionEvent.ACTION_BUTTON_PRESS -> state or action
        MotionEvent.ACTION_BUTTON_RELEASE -> state and action.inv()
        else -> state
    } and POINTER_BUTTON_MASK
}

internal fun directDisplayMouseKeyButton(scanCode: Int): DirectDisplayPointerButton? =
    when (scanCode) {
        EVDEV_BTN_RIGHT -> DirectDisplayPointerButton.RIGHT
        EVDEV_BTN_MIDDLE -> DirectDisplayPointerButton.MIDDLE
        EVDEV_BTN_SIDE -> DirectDisplayPointerButton.X1
        EVDEV_BTN_EXTRA -> DirectDisplayPointerButton.X2
        else -> null
    }

private const val EVDEV_BTN_RIGHT = 0x111
private const val EVDEV_BTN_MIDDLE = 0x112
private const val EVDEV_BTN_SIDE = 0x113
private const val EVDEV_BTN_EXTRA = 0x114
private const val MOUSE_SYNTHESIZED_BACK_WINDOW_MS = 250L
internal const val NAVIGATION_POINTER_BUTTON_MASK =
    MotionEvent.BUTTON_TERTIARY or
        MotionEvent.BUTTON_SECONDARY or
        MotionEvent.BUTTON_BACK or
        MotionEvent.BUTTON_FORWARD
private const val POINTER_BUTTON_MASK =
    MotionEvent.BUTTON_PRIMARY or NAVIGATION_POINTER_BUTTON_MASK

/**
 * Normalize one Surface-local absolute pointer coordinate to canonical wire units.
 */
internal fun directDisplayPointerPosition(
    x: Float,
    y: Float,
    width: Int,
    height: Int,
): DirectDisplayPointerPosition? {
    if (!x.isFinite() || !y.isFinite() || width <= 0 || height <= 0) {
        return null
    }
    return DirectDisplayPointerPosition(
        ((x.toDouble() / width.toDouble()).coerceIn(0.0, 1.0) * 0xffff).roundToInt(),
        ((y.toDouble() / height.toDouble()).coerceIn(0.0, 1.0) * 0xffff).roundToInt(),
    )
}

/**
 * Convert Android pointer-wheel axes to one positioned protocol high-resolution update.
 *
 * <p>Android reports one conventional detent as one axis unit; protocol-v1 uses 120 units.
 * Direction is preserved unchanged on both axes.
 */
internal fun directDisplayScrollUpdate(
    position: DirectDisplayPointerPosition?,
    verticalAxis: Float,
    horizontalAxis: Float,
): DirectDisplayPointerUpdate.Scroll? {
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
        DirectDisplayPointerUpdate.Scroll(position, vertical, horizontal)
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
