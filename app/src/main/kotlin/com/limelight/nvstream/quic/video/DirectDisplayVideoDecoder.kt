package com.limelight.nvstream.quic.video

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.view.Surface
import androidx.annotation.RequiresApi
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import java.io.Closeable
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/** Diagnostic name of the owned MediaCodec frame-render callback thread. */
internal const val DIRECT_DISPLAY_CALLBACK_THREAD_NAME =
    "Artemis-DirectDisplay-CodecCallback"

/**
 * Instance-owned asynchronous H.264 decoder for one direct-display Surface.
 *
 * <p>This component consumes complete Annex-B access units directly; it does not start an
 * application, construct a legacy GameStream session, or depend on legacy launch state. Codec
 * work is confined to a dedicated worker, while submission performs only bounded queue work.
 *
 * <p>Android 6.0 (API 23) or newer is required because older MediaCodec releases cannot
 * distinguish an output buffer queued to a Surface from a frame actually rendered by it.
 *
 * <p>The supplied Surface remains caller-owned and is never released by this class. MediaCodec
 * retains its own native-window reference while configured, so the caller may allow the original
 * Surface to become invalid after bounded [close] returns.
 *
 * @param surface Valid Surface receiving decoded frames.
 * @param listener Decoder lifecycle listener.
 * @param callbackExecutor Executor receiving listener callbacks.
 * @param limits Hard encoded-frame ownership limits.
 */
class DirectDisplayVideoDecoder @JvmOverloads constructor(
    surface: Surface,
    listener: DirectDisplayVideoDecoderListener,
    callbackExecutor: Executor = AndroidMainThreadExecutor(),
    limits: DirectDisplayVideoDecoderLimits = DirectDisplayVideoDecoderLimits(),
) : Closeable {
    private val pipeline: DirectDisplayVideoPipeline

    init {
        if (!DirectDisplayVideoPlatform.isSupported(Build.VERSION.SDK_INT)) {
            throw UnsupportedOperationException(
                "direct-display decoding requires Android API " +
                    DirectDisplayVideoPlatform.MINIMUM_API_LEVEL +
                    " or newer",
            )
        }
        require(surface.isValid) {
            "surface must be valid"
        }
        pipeline =
            DirectDisplayVideoPipeline(
                limits,
                callbackExecutor,
                listener,
                AndroidMediaCodecVideoBackendFactory(surface),
            )
    }

    /**
     * Validate and asynchronously create the immutable decoder configuration.
     *
     * <p>The initial direct-display profile accepts only H.264 Baseline, Main, Extended, or High
     * profile with SDR, 8-bit, 4:2:0 output. An exact duplicate is idempotent; any different
     * configuration after acceptance is terminal. [DirectDisplayVideoConfigureResult.ACCEPTED]
     * means validation and queueing only; wait for
     * [DirectDisplayVideoDecoderListener.onConfigurationReady] before advertising session
     * readiness.
     *
     * @param configuration Successful START_SESSION Video proposal.
     * @return Exact configuration outcome.
     */
    fun configure(
        configuration: AcceptedVideoConfiguration,
    ): DirectDisplayVideoConfigureResult = pipeline.configure(configuration)

    /**
     * Transfer one complete Annex-B access unit to the asynchronous decoder.
     *
     * <p>Ownership is transferred for every result. The caller must not read or mutate
     * [accessUnit] after this call. Rejected bytes are overwritten before return; accepted bytes
     * are overwritten after codec submission or later discard.
     *
     * @param accessUnit Complete H.264 Annex-B access unit.
     * @param frameId Nonzero protocol frame identifier in `[1, 2^31 - 1]`.
     * @param keyFrame Whether the Host marked this access unit independently decodable.
     * @param codecConfigurationGeneration Exact generation accepted by [configure].
     * @return Exact bounded admission or discard result.
     */
    fun submitAccessUnit(
        accessUnit: ByteArray,
        frameId: Long,
        keyFrame: Boolean,
        codecConfigurationGeneration: Long,
    ): DirectDisplayVideoSubmitResult =
        pipeline.submitAccessUnit(
            accessUnit,
            frameId,
            keyFrame,
            codecConfigurationGeneration,
        )

    /**
     * Request shutdown and wait up to the pipeline's bounded cleanup interval.
     *
     * <p>This operation is idempotent. Queued bytes are overwritten before return. If one vendor
     * codec call is still in progress at the deadline, the sole worker finishes that call,
     * overwrites its in-flight bytes, and releases the codec later without emitting callbacks or
     * starting new codec work.
     */
    override fun close() {
        pipeline.close()
    }

    /**
     * Return whether asynchronous codec release and encoded-byte cleanup have completed.
     *
     * @return `true` only after the decoder worker has terminated.
     */
    val isShutdownComplete: Boolean
        get() = pipeline.isShutdownComplete()
}

/**
 * Requests shutdown of one owned thread and waits for a bounded interval.
 */
internal object DirectDisplayBoundedThreadShutdown {
    /**
     * Request thread shutdown, avoid self-join, and preserve the caller's interrupt status.
     *
     * <p>A pre-existing interrupt is cleared only while joining so an interrupted decoder worker
     * still performs the intended bounded wait. An interrupt received during the wait ends it
     * early. Either kind of interrupt is restored before return.
     *
     * @param thread Owned thread to stop.
     * @param maximumWaitMillis Positive upper bound for the join.
     * @param requestShutdown Nonblocking shutdown request for [thread].
     * @return `true` when the thread has exited before return.
     */
    fun requestAndJoin(
        thread: Thread,
        maximumWaitMillis: Long,
        requestShutdown: () -> Unit,
    ): Boolean {
        require(maximumWaitMillis > 0L) {
            "maximumWaitMillis must be positive"
        }
        try {
            requestShutdown()
        } finally {
            val currentThread = Thread.currentThread()
            if (currentThread !== thread) {
                val restoreInterrupt = Thread.interrupted()
                var interruptedWhileJoining = false
                try {
                    thread.join(maximumWaitMillis)
                } catch (_: InterruptedException) {
                    interruptedWhileJoining = true
                } finally {
                    if (restoreInterrupt || interruptedWhileJoining) {
                        currentThread.interrupt()
                    }
                }
            }
        }
        return !thread.isAlive
    }
}

/**
 * Creates one MediaCodec backend bound to a caller-owned Surface.
 *
 * @param surface Valid render target.
 */
private class AndroidMediaCodecVideoBackendFactory(
    private val surface: Surface,
) : DirectDisplayVideoBackendFactory {
    override fun create(
        format: DirectDisplayVideoFormat,
        onFrameReleasedToSurface: (Long) -> Unit,
        onFrameRendered: (Long) -> Unit,
    ): DirectDisplayVideoBackend {
        if (Build.VERSION.SDK_INT < DirectDisplayVideoPlatform.MINIMUM_API_LEVEL) {
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.UNSUPPORTED_PLATFORM,
            )
        }
        if (!surface.isValid) {
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.BACKEND_INITIALIZATION,
                IllegalStateException("surface became invalid before decoder configuration"),
            )
        }
        return AndroidMediaCodecVideoBackend(
            surface,
            format,
            onFrameReleasedToSurface,
            onFrameRendered,
        )
    }
}

/**
 * Synchronous low-latency MediaCodec backend confined to the pipeline worker.
 *
 * @param surface Caller-owned render Surface.
 * @param format Strict supported H.264 format.
 * @param onFrameReleasedToSurface Successful rendered output-buffer release callback.
 * @param onFrameRendered Actual frame-render callback.
 */
private class AndroidMediaCodecVideoBackend(
    private val surface: Surface,
    private val format: DirectDisplayVideoFormat,
    private val onFrameReleasedToSurface: (Long) -> Unit,
    private val onFrameRendered: (Long) -> Unit,
) : DirectDisplayVideoBackend {
    private val closed = AtomicBoolean(false)
    private val firstSurfaceReleaseReported = AtomicBoolean(false)
    private val firstRenderReported = AtomicBoolean(false)
    private val bufferInfo = MediaCodec.BufferInfo()
    private val submissionPlanner = DirectDisplayH264SubmissionPlanner()
    private var codec: MediaCodec? = null
    private var started = false
    private var renderCallbackThread: HandlerThread? = null

    init {
        initialize()
    }

    override fun flush() {
        try {
            codecCall {
                requireCodec().flush()
            }
        } finally {
            submissionPlanner.reset()
        }
    }

    override fun submit(
        frame: DirectDisplayVideoFrame,
    ): DirectDisplayVideoBackendSubmitResult =
        codecCall {
            val activeCodec = requireCodec()
            while (true) {
                val inputPlan =
                    try {
                        submissionPlanner.nextInput(frame)
                    } catch (failure: DirectDisplayH264AccessUnitException) {
                        throw DirectDisplayVideoBackendException(
                            DirectDisplayVideoDecoderFailureReason.MALFORMED_ACCESS_UNIT,
                            failure,
                        )
                    }
                val inputIndex = activeCodec.dequeueInputBuffer(0L)
                if (inputIndex == MediaCodec.INFO_TRY_AGAIN_LATER) {
                    return@codecCall DirectDisplayVideoBackendSubmitResult.TRY_AGAIN
                }
                if (inputIndex < 0) {
                    throw DirectDisplayVideoBackendException(
                        DirectDisplayVideoDecoderFailureReason.CODEC_FAILURE,
                        IllegalStateException("unexpected MediaCodec input result $inputIndex"),
                    )
                }
                val inputBuffer =
                    activeCodec.getInputBuffer(inputIndex)
                        ?: throw DirectDisplayVideoBackendException(
                            DirectDisplayVideoDecoderFailureReason.CODEC_FAILURE,
                            IllegalStateException("MediaCodec returned a null input buffer"),
                        )
                prepareInputBuffer(inputBuffer, inputPlan.byteCount)
                inputPlan.copyTo(frame.bytes, inputBuffer)
                val codecConfiguration =
                    inputPlan.kind ==
                        DirectDisplayH264InputKind.CODEC_CONFIGURATION
                val presentationTimeUs =
                    if (codecConfiguration) {
                        0L
                    } else {
                        DirectDisplayPresentationTime.fromFrameId(frame.frameId)
                    }
                val flags =
                    when {
                        codecConfiguration -> MediaCodec.BUFFER_FLAG_CODEC_CONFIG
                        frame.keyFrame -> MediaCodec.BUFFER_FLAG_KEY_FRAME
                        else -> 0
                    }
                activeCodec.queueInputBuffer(
                    inputIndex,
                    0,
                    inputPlan.byteCount,
                    presentationTimeUs,
                    flags,
                )
                val completed =
                    try {
                        submissionPlanner.inputQueued(frame, inputPlan)
                    } catch (failure: DirectDisplayH264AccessUnitException) {
                        throw DirectDisplayVideoBackendException(
                            DirectDisplayVideoDecoderFailureReason.MALFORMED_ACCESS_UNIT,
                            failure,
                        )
                    }
                if (completed) {
                    break
                }
            }
            DirectDisplayVideoBackendSubmitResult.SUBMITTED
        }

    override fun drainOutput() {
        codecCall {
            val activeCodec = requireCodec()
            while (true) {
                when (
                    val outputIndex =
                        activeCodec.dequeueOutputBuffer(bufferInfo, 0L)
                ) {
                    MediaCodec.INFO_TRY_AGAIN_LATER -> return@codecCall
                    MediaCodec.INFO_OUTPUT_FORMAT_CHANGED -> {
                        validateOutputFormat(activeCodec.outputFormat)
                    }

                    LEGACY_INFO_OUTPUT_BUFFERS_CHANGED -> {
                        // Deprecated buffer-array replacement; no action is needed with accessors.
                    }

                    else -> {
                        if (outputIndex < 0) {
                            throw DirectDisplayVideoBackendException(
                                DirectDisplayVideoDecoderFailureReason.CODEC_FAILURE,
                                IllegalStateException(
                                    "unexpected MediaCodec output result $outputIndex",
                                ),
                            )
                        }
                        releaseOutput(activeCodec, outputIndex)
                    }
                }
            }
        }
    }

    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        submissionPlanner.reset()
        val activeCodec = codec
        codec = null
        var fatalCleanupFailure = stopRenderCallbackThread()
        if (activeCodec != null) {
            if (started) {
                try {
                    activeCodec.stop()
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        fatalCleanupFailure = failure
                    }
                }
            }
            try {
                activeCodec.release()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    val current = fatalCleanupFailure
                    if (current == null) {
                        fatalCleanupFailure = failure
                    } else if (current !== failure) {
                        try {
                            current.addSuppressed(failure)
                        } catch (_: Throwable) {
                            // Preserve the first fatal failure through best-effort cleanup.
                        }
                    }
                }
            }
        }
        started = false
        fatalCleanupFailure?.let { throw it }
    }

    /**
     * Create, configure, and start the H.264 decoder.
     */
    private fun initialize() {
        var createdCodec: MediaCodec? = null
        try {
            val mediaFormat =
                MediaFormat.createVideoFormat(
                    MIME_TYPE_H264,
                    format.width,
                    format.height,
                )
            mediaFormat.setInteger(MediaFormat.KEY_PROFILE, androidProfile(format.profile))
            mediaFormat.setInteger(
                MediaFormat.KEY_MAX_INPUT_SIZE,
                format.maximumAccessUnitBytes,
            )
            mediaFormat.setFloat(
                MediaFormat.KEY_FRAME_RATE,
                format.frameRateNumerator.toFloat() /
                    format.frameRateDenominator.toFloat(),
            )
            val decoderName =
                MediaCodecList(MediaCodecList.REGULAR_CODECS)
                    .findDecoderForFormat(mediaFormat)
                    ?: throw IllegalStateException(
                        "no H.264 decoder supports the negotiated profile and dimensions",
                    )
            createdCodec = MediaCodec.createByCodecName(decoderName)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                mediaFormat.setInteger(MediaFormat.KEY_PRIORITY, 0)
                mediaFormat.setFloat(
                    MediaFormat.KEY_OPERATING_RATE,
                    format.frameRateNumerator.toFloat() /
                        format.frameRateDenominator.toFloat(),
                )
            }
            if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                createdCodec.codecInfo
                    .getCapabilitiesForType(MIME_TYPE_H264)
                    .isFeatureSupported(
                        MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency,
                    )
            ) {
                mediaFormat.setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                mediaFormat.setFeatureEnabled(
                    MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency,
                    true,
                )
            }
            createdCodec.configure(mediaFormat, surface, null, 0)
            val callbackThread =
                HandlerThread(DIRECT_DISPLAY_CALLBACK_THREAD_NAME).apply {
                    start()
                }
            renderCallbackThread = callbackThread
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) {
                throw DirectDisplayVideoBackendException(
                    DirectDisplayVideoDecoderFailureReason.UNSUPPORTED_PLATFORM,
                )
            }
            registerFrameRenderedListener(createdCodec, callbackThread)
            createdCodec.start()
            codec = createdCodec
            started = true
        } catch (failure: Throwable) {
            closed.set(true)
            var releaseFatalFailure: Throwable? = null
            try {
                createdCodec?.release()
            } catch (releaseFailure: Throwable) {
                if (
                    releaseFailure is VirtualMachineError ||
                    releaseFailure is ThreadDeath
                ) {
                    releaseFatalFailure = releaseFailure
                }
            }
            val callbackFailure = stopRenderCallbackThread()
            if (callbackFailure != null) {
                val current = releaseFatalFailure
                if (current == null) {
                    releaseFatalFailure = callbackFailure
                } else if (current !== callbackFailure) {
                    try {
                        current.addSuppressed(callbackFailure)
                    } catch (_: Throwable) {
                        // Preserve the codec-release failure through best-effort cleanup.
                    }
                }
            }
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                if (releaseFatalFailure != null && releaseFatalFailure !== failure) {
                    try {
                        failure.addSuppressed(releaseFatalFailure)
                    } catch (_: Throwable) {
                        // Preserve the initiating fatal failure.
                    }
                }
                throw failure
            }
            releaseFatalFailure?.let { throw it }
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.BACKEND_INITIALIZATION,
                failure,
            )
        }
    }

    /**
     * Stop and briefly join the frame-render callback thread.
     *
     * @return A fatal cleanup failure, or `null` after ordinary best-effort cleanup.
     */
    private fun stopRenderCallbackThread(): Throwable? {
        val callbackThread = renderCallbackThread ?: return null
        renderCallbackThread = null
        return try {
            DirectDisplayBoundedThreadShutdown.requestAndJoin(
                callbackThread,
                CALLBACK_THREAD_CLOSE_WAIT_MILLIS,
            ) {
                callbackThread.quitSafely()
            }
            null
        } catch (failure: Throwable) {
            failure.takeIf {
                it is VirtualMachineError || it is ThreadDeath
            }
        }
    }

    /**
     * Register the callback that distinguishes actual presentation from output-buffer queuing.
     *
     * @param activeCodec Configured decoder receiving the callback.
     * @param callbackThread Started thread owning callback delivery.
     */
    @RequiresApi(Build.VERSION_CODES.M)
    private fun registerFrameRenderedListener(
        activeCodec: MediaCodec,
        callbackThread: HandlerThread,
    ) {
        activeCodec.setOnFrameRenderedListener(
            { _, presentationTimeUs, _ ->
                handleFrameRendered(presentationTimeUs)
            },
            Handler(callbackThread.looper),
        )
    }

    /**
     * Clear one codec input buffer and verify it can hold the complete access unit.
     */
    private fun prepareInputBuffer(
        inputBuffer: ByteBuffer,
        requiredBytes: Int,
    ) {
        inputBuffer.clear()
        if (inputBuffer.remaining() < requiredBytes) {
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.INPUT_BUFFER_TOO_SMALL,
                IllegalStateException(
                    "MediaCodec input capacity ${inputBuffer.remaining()} is below " +
                        "$requiredBytes bytes",
                ),
            )
        }
    }

    /**
     * Release one decoded output buffer to the Surface.
     */
    private fun releaseOutput(
        activeCodec: MediaCodec,
        outputIndex: Int,
    ) {
        val codecConfiguration =
            bufferInfo.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG != 0
        val emptyEndOfStream =
            bufferInfo.size == 0 &&
                bufferInfo.flags and MediaCodec.BUFFER_FLAG_END_OF_STREAM != 0
        val render =
            !codecConfiguration && !emptyEndOfStream
        val presentationTimeUs = bufferInfo.presentationTimeUs
        activeCodec.releaseOutputBuffer(outputIndex, render)
        if (render) {
            handleFrameReleasedToSurface(presentationTimeUs)
        }
    }

    /**
     * Decode one released output timestamp and report successful Surface handoff at most once.
     */
    private fun handleFrameReleasedToSurface(presentationTimeUs: Long) {
        val frameId =
            DirectDisplayPresentationTime.frameIdFrom(presentationTimeUs)
                ?: return
        if (closed.get() || !firstSurfaceReleaseReported.compareAndSet(false, true)) {
            return
        }
        try {
            onFrameReleasedToSurface(frameId)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        }
    }

    /**
     * Decode one presentation timestamp and report actual rendering at most once upstream.
     */
    private fun handleFrameRendered(presentationTimeUs: Long) {
        val frameId =
            DirectDisplayPresentationTime.frameIdFrom(presentationTimeUs)
                ?: return
        if (closed.get() || !firstRenderReported.compareAndSet(false, true)) {
            return
        }
        try {
            onFrameRendered(frameId)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        }
    }

    /**
     * Validate the visible dimensions announced after codec startup.
     */
    private fun validateOutputFormat(outputFormat: MediaFormat) {
        val visibleWidth: Int
        val visibleHeight: Int
        if (
            outputFormat.containsKey(CROP_LEFT_KEY) &&
            outputFormat.containsKey(CROP_RIGHT_KEY) &&
            outputFormat.containsKey(CROP_TOP_KEY) &&
            outputFormat.containsKey(CROP_BOTTOM_KEY)
        ) {
            visibleWidth =
                outputFormat.getInteger(CROP_RIGHT_KEY) -
                    outputFormat.getInteger(CROP_LEFT_KEY) +
                    1
            visibleHeight =
                outputFormat.getInteger(CROP_BOTTOM_KEY) -
                    outputFormat.getInteger(CROP_TOP_KEY) +
                    1
        } else {
            visibleWidth = outputFormat.getInteger(MediaFormat.KEY_WIDTH)
            visibleHeight = outputFormat.getInteger(MediaFormat.KEY_HEIGHT)
        }
        val exactVisibleSize =
            visibleWidth == format.width && visibleHeight == format.height
        val uncroppedMacroblockSize =
            !outputFormat.containsKey(CROP_LEFT_KEY) &&
                visibleWidth in format.width..alignToH264Macroblock(format.width) &&
                visibleHeight in format.height..alignToH264Macroblock(format.height)
        if (!exactVisibleSize && !uncroppedMacroblockSize) {
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.OUTPUT_FORMAT_MISMATCH,
                IllegalStateException(
                    "MediaCodec visible output ${visibleWidth}x$visibleHeight differs from " +
                        "${format.width}x${format.height}",
                ),
            )
        }
    }

    /**
     * Execute one running-codec operation and classify ordinary platform failures.
     */
    private fun <T> codecCall(operation: () -> T): T {
        try {
            check(!closed.get()) {
                "decoder backend is closed"
            }
            return operation()
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            throw if (failure is DirectDisplayVideoBackendException) {
                failure
            } else {
                DirectDisplayVideoBackendException(
                    DirectDisplayVideoDecoderFailureReason.CODEC_FAILURE,
                    failure,
                )
            }
        }
    }

    /**
     * Return the active codec.
     */
    private fun requireCodec(): MediaCodec =
        codec
            ?: throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.CODEC_FAILURE,
                IllegalStateException("MediaCodec is unavailable"),
            )

    companion object {
        private const val MIME_TYPE_H264 = "video/avc"
        private const val LEGACY_INFO_OUTPUT_BUFFERS_CHANGED = -3
        private const val H264_MACROBLOCK_PIXELS = 16
        private const val CALLBACK_THREAD_CLOSE_WAIT_MILLIS = 100L
        private const val CROP_LEFT_KEY = "crop-left"
        private const val CROP_RIGHT_KEY = "crop-right"
        private const val CROP_TOP_KEY = "crop-top"
        private const val CROP_BOTTOM_KEY = "crop-bottom"

        /**
         * Return the smallest complete H.264 macroblock dimension containing [pixels].
         */
        private fun alignToH264Macroblock(pixels: Int): Int =
            (pixels + H264_MACROBLOCK_PIXELS - 1) /
                H264_MACROBLOCK_PIXELS *
                H264_MACROBLOCK_PIXELS

        /**
         * Map protocol `profile_idc` to Android's H.264 profile constants.
         */
        private fun androidProfile(profile: Int): Int =
            when (profile) {
                66 -> MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline
                77 -> MediaCodecInfo.CodecProfileLevel.AVCProfileMain
                88 -> MediaCodecInfo.CodecProfileLevel.AVCProfileExtended
                100 -> MediaCodecInfo.CodecProfileLevel.AVCProfileHigh
                else -> {
                    throw DirectDisplayVideoBackendException(
                        DirectDisplayVideoDecoderFailureReason
                            .UNSUPPORTED_CONFIGURATION,
                        IllegalArgumentException("unsupported H.264 profile_idc"),
                    )
                }
            }
    }
}

/**
 * Main-looper executor used by the production decoder API.
 */
private class AndroidMainThreadExecutor : Executor {
    private val handler = Handler(Looper.getMainLooper())

    override fun execute(command: Runnable) {
        if (!handler.post(command)) {
            throw RejectedExecutionException("Android main looper rejected decoder callback")
        }
    }
}
