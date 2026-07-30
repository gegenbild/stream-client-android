package com.limelight

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoder
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderFailure
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderLimits
import com.limelight.nvstream.quic.video.DirectDisplayVideoDecoderListener
import com.limelight.nvstream.quic.video.DirectDisplayVideoSubmitResult
import com.limelight.preferences.PreferenceConfiguration
import java.io.Closeable

/**
 * Owns one direct stream for the exact opaque screen selected in the paired-Host picker.
 *
 * <p>This Activity never trusts picker metadata. It reconnects through the durable Host ID,
 * retrieves a fresh Display Catalog, and lets [DirectDisplayStreamController] require exact
 * revision and opaque-ID equality before START_SESSION. There is no application launch RPC and
 * no Desktop, primary, label, ordinal, geometry, or index fallback.
 */
class DirectDisplayStreamActivity : AppCompatActivity() {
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
    private lateinit var videoSurface: SurfaceView
    private lateinit var overlayView: View
    private var gateway: PairedQuicHostsGateway? = null
    private var launchTarget: DirectDisplayLaunchTarget? = null
    private var videoPreferences: DirectDisplayVideoPreferences? = null
    private var controller: DirectDisplayStreamController? = null
    private var decoder: DirectDisplayVideoDecoder? = null
    private var attemptGate: DirectDisplayStreamAttemptGate? = null
    private var activityStarted = false
    private var surfaceReady = false
    private var failureShown = false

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
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_direct_display_stream)
        statusView = findViewById(R.id.direct_display_stream_status)
        screenView = findViewById(R.id.direct_display_stream_screen)
        videoSurface = findViewById(R.id.direct_display_stream_video)
        overlayView = findViewById(R.id.direct_display_stream_overlay)
        videoSurface.holder.addCallback(surfaceCallback)
        videoSurface.setOnClickListener {
            overlayView.visibility =
                if (overlayView.visibility == View.VISIBLE) {
                    View.GONE
                } else {
                    View.VISIBLE
                }
        }
        findViewById<Button>(R.id.direct_display_stream_close).setOnClickListener {
            finish()
        }
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        if (!BuildConfig.QUIC_TRANSPORT) {
            failCreation(R.string.direct_display_stream_unavailable)
            return
        }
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
        val selectedVideoPreferences =
            try {
                val preferences = PreferenceConfiguration.readPreferences(this)
                val frameRate =
                    DirectDisplayVideoPreferences.frameRateRational(
                        preferences.fps,
                    )
                DirectDisplayVideoPreferences(
                    preferences.width,
                    preferences.height,
                    frameRate.first,
                    frameRate.second,
                    preferences.bitrate.toLong(),
                )
            } catch (_: RuntimeException) {
                failCreation(R.string.direct_display_stream_invalid_preferences)
                return
            }
        gateway = RuntimePairedQuicHostsGateway(runtime)
        launchTarget = target
        videoPreferences = selectedVideoPreferences
    }

    /**
     * Reconnect whenever this Activity becomes visible.
     */
    override fun onStart() {
        super.onStart()
        activityStarted = true
        startStreamIfReady()
    }

    /**
     * Synchronously release the exact Host reservation before leaving the foreground.
     */
    override fun onStop() {
        activityStarted = false
        stopActiveStream()
        super.onStop()
    }

    /**
     * Permanently release controller ownership.
     */
    override fun onDestroy() {
        activityStarted = false
        stopActiveStream()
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
        if (!activityStarted || controller != null || decoder != null) {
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
                        override fun onConfigurationReady(
                            configuration:
                                com.limelight.nvstream.quic.AcceptedVideoConfiguration,
                        ) {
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

                        override fun onTerminalFailure(
                            failure: DirectDisplayVideoDecoderFailure,
                        ) {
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

                override fun configure(
                    configuration:
                        com.limelight.nvstream.quic.AcceptedVideoConfiguration,
                ): DirectDisplayVideoConfigureResult =
                    createdDecoder.configure(configuration)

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
        val createdController =
            DirectDisplayStreamController(
                currentGateway,
                currentTarget,
                currentPreferences,
                videoConsumer,
                timeoutScheduler,
            ) { model ->
                publishModel(createdAttemptGate, model)
            }
        attemptController = createdController
        attemptGate = createdAttemptGate
        decoder = createdDecoder
        controller = createdController
        if (!createdController.start()) {
            stopActiveStream()
            failCreation(R.string.direct_display_stream_unavailable)
        }
    }

    /**
     * Synchronously stop network publication before releasing the render Surface decoder.
     */
    private fun stopActiveStream() {
        val activeAttemptGate = attemptGate
        attemptGate = null
        activeAttemptGate?.detach()
        val activeController = controller
        controller = null
        activeController?.close()
        val activeDecoder = decoder
        decoder = null
        activeDecoder?.close()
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
        statusView.text =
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

                DirectDisplayStreamState.INITIALIZING_DECODER -> {
                    getString(R.string.direct_display_stream_status_initializing_decoder)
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
        overlayView.visibility =
            if (model.state == DirectDisplayStreamState.STREAMING) {
                View.GONE
            } else {
                View.VISIBLE
            }
        if (model.state == DirectDisplayStreamState.FAILED && !failureShown) {
            failureShown = true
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
