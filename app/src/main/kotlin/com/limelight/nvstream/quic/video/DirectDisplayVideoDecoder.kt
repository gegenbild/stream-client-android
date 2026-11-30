package com.limelight.nvstream.quic.video

import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaCodecList
import android.media.MediaFormat
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.Looper
import android.util.Log
import android.view.Surface
import androidx.annotation.RequiresApi
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.QuicVideoCodec
import java.io.Closeable
import java.io.File
import java.nio.ByteBuffer
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.ceil

/** Opt in to Main only if Android lists a decoder for the requested picture and rate. */
internal fun supportsDirectDisplayHevc(width: Int, height: Int, rateNumerator: Long, rateDenominator: Long, hdr10: Boolean = false): Boolean =
    try {
        val query = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_HEVC, width, height).apply {
            setInteger(MediaFormat.KEY_PROFILE, if (hdr10) MediaCodecInfo.CodecProfileLevel.HEVCProfileMain10HDR10 else MediaCodecInfo.CodecProfileLevel.HEVCProfileMain)
            setFloat(MediaFormat.KEY_FRAME_RATE, rateNumerator.toFloat() / rateDenominator)
        }
        val codecs = MediaCodecList(MediaCodecList.REGULAR_CODECS)
        if (hdr10) {
            codecs.codecInfos.any { codec ->
                !codec.isEncoder &&
                    (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) codec.isHardwareAccelerated
                     else !DirectDisplayVideoCodecPolicy.isKnownSoftwareCodec(codec.name)) &&
                    codec.supportedTypes.any { it.equals(MediaFormat.MIMETYPE_VIDEO_HEVC, ignoreCase = true) } &&
                    runCatching {
                        val caps = codec.getCapabilitiesForType(MediaFormat.MIMETYPE_VIDEO_HEVC)
                        caps.profileLevels.any { it.profile == MediaCodecInfo.CodecProfileLevel.HEVCProfileMain10HDR10 } &&
                            caps.isFormatSupported(query)
                    }.getOrDefault(false)
            }
        } else {
            codecs.findDecoderForFormat(query) != null
        }
    } catch (_: RuntimeException) {
        false
    }

/** Diagnostic name of the owned MediaCodec frame-render callback thread. */
internal const val DIRECT_DISPLAY_CALLBACK_THREAD_NAME =
    "Artemis-DirectDisplay-CodecCallback"

/**
 * Instance-owned asynchronous AVC/HEVC decoder for one direct-display Surface.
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
 * @param immediatePresentation Present decoded frames as soon as the Surface can latch them.
 */
class DirectDisplayVideoDecoder
    @JvmOverloads
    constructor(
        surface: Surface,
        listener: DirectDisplayVideoDecoderListener,
        callbackExecutor: Executor = AndroidMainThreadExecutor(),
        limits: DirectDisplayVideoDecoderLimits = DirectDisplayVideoDecoderLimits(),
        immediatePresentation: Boolean = false,
    ) : Closeable {
        private val pipeline: DirectDisplayVideoPipeline
        @Volatile internal var frameTrace: DirectDisplayFrameTrace? = null
            private set
        private var traceRetired = false

        @Synchronized
        internal fun bindFrameTrace(directory: File, generation: Long, wireId: Long) {
            if (traceRetired) return
            frameTrace?.close()
            frameTrace = DirectDisplayFrameTrace.open(directory, generation, wireId)
        }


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
                    AndroidMediaCodecVideoBackendFactory(surface, immediatePresentation) { frameTrace },
                )
        }

        /**
         * Validate and asynchronously create the initial decoder configuration.
         *
         * <p>The initial direct-display profile accepts H.264 Baseline, Main, Extended or High and HEVC Main
         * with SDR, 8-bit, 4:2:0 output. An exact duplicate is idempotent; passing a
         * different configuration through this initial-only method is terminal. In-connection
         * changes must use [prepareReplacement] and [commitReplacement].
         * [DirectDisplayVideoConfigureResult.ACCEPTED] means validation and queueing only; wait for
         * [DirectDisplayVideoDecoderListener.onConfigurationReady] before advertising session
         * readiness.
         *
         * @param configuration Successful START_SESSION Video proposal.
         * @return Exact configuration outcome.
         */
        fun configure(configuration: AcceptedVideoConfiguration): DirectDisplayVideoConfigureResult = pipeline.configure(configuration)

        /**
         * Validate and retain a dormant successor configuration without disturbing current playback.
         *
         * <p>This must complete before the session-replacement commit is submitted to the Host. A
         * successful preparation owns no additional MediaCodec instance.
         *
         * @param configuration Successful replacement preparation Video proposal.
         * @return Exact preparation outcome.
         */
        fun prepareReplacement(configuration: AcceptedVideoConfiguration): DirectDisplayVideoReplacementPrepareResult =
            pipeline.prepareReplacement(configuration)

        /**
         * Irreversibly switch the worker from the active configuration to its prepared successor.
         *
         * <p>The worker releases the predecessor MediaCodec before creating the successor. The output
         * Surface remains attached and naturally retains the last predecessor frame during this cold
         * handoff.
         *
         * @return Exact commit outcome.
         */
        fun commitReplacement(): DirectDisplayVideoReplacementCommitResult = pipeline.commitReplacement()

        /**
         * Forget a dormant successor after the Host rejects, cancels, or expires the transaction.
         *
         * @return Whether a prepared successor was removed.
         */
        fun cancelReplacement(): Boolean = pipeline.cancelReplacement()

        /**
         * Transfer one complete Annex-B access unit to the asynchronous decoder.
         *
         * <p>Ownership is transferred for every result. The caller must not read or mutate
         * [accessUnit] after this call. Rejected bytes are overwritten before return; accepted bytes
         * are overwritten after codec submission or later discard.
         *
         * @param accessUnit Complete Annex-B access unit.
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
        ): DirectDisplayVideoSubmitResult {
            val result = pipeline.submitAccessUnit(accessUnit, frameId, keyFrame, codecConfigurationGeneration)
            if (result == DirectDisplayVideoSubmitResult.ACCEPTED) {
                frameTrace?.record("admit", frameId, if (keyFrame) 1 else 0)
            } else {
                frameTrace?.record("reject", frameId, result.ordinal.toLong())
            }
            return result
        }

        /**
         * Request shutdown and wait up to the pipeline's bounded cleanup interval.
         *
         * <p>This operation is idempotent. Queued bytes are overwritten before return. If one vendor
         * codec call is still in progress at the deadline, the sole worker finishes that call,
         * overwrites its in-flight bytes, and releases the codec later without emitting callbacks or
         * starting new codec work.
         */
        override fun close() {
            synchronized(this) {
                traceRetired = true
                frameTrace?.close()
                frameTrace = null
            }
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
    private val immediatePresentation: Boolean,
    private val frameTrace: () -> DirectDisplayFrameTrace?,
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
            immediatePresentation,
            frameTrace(),
            onFrameReleasedToSurface,
            onFrameRendered,
        )
    }
}

/**
 * Android codec object paired with its platform-independent ranking facts and capabilities.
 *
 * @property codecInfo Platform codec descriptor.
 * @property capabilities Negotiated codec capabilities, or `null` when a vendor query failed.
 * @property policyCandidate Stable ranking facts.
 */
private data class AndroidMediaCodecVideoCandidate(
    val codecInfo: MediaCodecInfo,
    val capabilities: MediaCodecInfo.CodecCapabilities?,
    val policyCandidate: DirectDisplayVideoCodecCandidate,
)

/**
 * Synchronous low-latency MediaCodec backend confined to the pipeline worker.
 *
 * @param surface Caller-owned render Surface.
 * @param format Negotiated video format.
 * @param onFrameReleasedToSurface Successful rendered output-buffer release callback.
 * @param onFrameRendered Actual frame-render callback.
 */
private class AndroidMediaCodecVideoBackend(
    private val surface: Surface,
    private val format: DirectDisplayVideoFormat,
    immediatePresentation: Boolean,
    private val frameTrace: DirectDisplayFrameTrace?,
    private val onFrameReleasedToSurface: (Long) -> Unit,
    private val onFrameRendered: (Long) -> Unit,
) : DirectDisplayVideoBackend {
    private val closed = AtomicBoolean(false)
    private val firstSurfaceReleaseReported = AtomicBoolean(false)
    private val firstRenderReported = AtomicBoolean(false)
    private val bufferInfo = MediaCodec.BufferInfo()
    private val mimeType =
        if (format.codec == QuicVideoCodec.HEVC) MediaFormat.MIMETYPE_VIDEO_HEVC else MediaFormat.MIMETYPE_VIDEO_AVC
    private val requiredProfile =
        if (format.hdr10) {
            MediaCodecInfo.CodecProfileLevel.HEVCProfileMain10HDR10
        } else if (format.codec == QuicVideoCodec.HEVC) {
            MediaCodecInfo.CodecProfileLevel.HEVCProfileMain
        } else {
            androidProfile(format.profile)
        }
    private val submissionPlanner =
        DirectDisplayAnnexBSubmissionPlanner(DirectDisplayAnnexBAccessUnitParser(codec = format.codec))
    private val surfacePacer = DirectDisplaySurfacePacer(
        format.frameRateNumerator, format.frameRateDenominator, immediatePresentation,
    )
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
            surfacePacer.reset()
        }
    }

    override fun submit(frame: DirectDisplayVideoFrame): DirectDisplayVideoBackendSubmitResult =
        codecCall {
            val activeCodec = requireCodec()
            while (true) {
                val inputPlan =
                    try {
                        submissionPlanner.nextInput(frame)
                    } catch (failure: DirectDisplayAnnexBAccessUnitException) {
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
                        DirectDisplayAnnexBInputKind.CODEC_CONFIGURATION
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
                    } catch (failure: DirectDisplayAnnexBAccessUnitException) {
                        throw DirectDisplayVideoBackendException(
                            DirectDisplayVideoDecoderFailureReason.MALFORMED_ACCESS_UNIT,
                            failure,
                        )
                    }
                if (completed) {
                    frameTrace?.record("submit", frame.frameId)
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
                    MediaCodec.INFO_TRY_AGAIN_LATER -> {
                        return@codecCall
                    }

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
     * Discover, configure, and start the best usable decoder for the negotiated codec.
     *
     * <p>Android's first-match helper is intentionally not used. Several vendor builds place a
     * software decoder first or publish a generic block-rate limit that contradicts a more exact
     * hardware performance point. Each ranked hardware candidate is therefore attempted before a
     * bounded software fallback.
     */
    private fun initialize() {
        try {
            initializeRankedDecoder()
        } catch (failure: Throwable) {
            closed.set(true)
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            throw DirectDisplayVideoBackendException(
                DirectDisplayVideoDecoderFailureReason.BACKEND_INITIALIZATION,
                failure,
            )
        }
    }

    /**
     * Attempt ranked decoders until one owns a running codec and callback thread.
     */
    private fun initializeRankedDecoder() {
        val candidates = discoverDecoderCandidates()
        val allowSoftware =
            DirectDisplayVideoCodecPolicy.allowsSoftwareFallback(
                format.width,
                format.height,
                format.frameRateNumerator,
                format.frameRateDenominator,
            )
        val eligible =
            candidates.filter {
                allowSoftware ||
                    (
                        it.policyCandidate.hardwareAccelerated &&
                            !it.policyCandidate.softwareOnly
                    )
            }
        if (eligible.isEmpty()) {
            throw IllegalStateException(
                "no hardware $mimeType decoder supports the negotiated real-time format",
            )
        }

        var firstFailure: Throwable? = null
        for (candidate in eligible) {
            val failure = tryStartCandidate(candidate) ?: return
            val currentFirst = firstFailure
            if (currentFirst == null) {
                firstFailure = failure
            } else if (currentFirst !== failure) {
                try {
                    currentFirst.addSuppressed(failure)
                } catch (_: Throwable) {
                    // Preserve the first candidate failure if suppression itself is unavailable.
                }
            }
        }
        throw IllegalStateException(
            "all eligible $mimeType decoders rejected the negotiated real-time format",
            firstFailure,
        )
    }

    /**
     * Create and start one candidate without leaking partial platform resources on rejection.
     *
     * @param candidate Ranked decoder candidate.
     * @return `null` after success, or the ordinary failure after complete cleanup.
     */
    private fun tryStartCandidate(candidate: AndroidMediaCodecVideoCandidate): Throwable? {
        var candidateCodec: MediaCodec? = null
        var candidateStarted = false
        var callbackThread: HandlerThread? = null
        try {
            val mediaFormat = createConfiguredMediaFormat(candidate)
            candidateCodec = MediaCodec.createByCodecName(candidate.codecInfo.name)
            candidateCodec.configure(mediaFormat, surface, null, 0)
            callbackThread =
                HandlerThread(DIRECT_DISPLAY_CALLBACK_THREAD_NAME).apply {
                    start()
                }
            registerFrameRenderedListener(candidateCodec, callbackThread)
            candidateCodec.start()
            candidateStarted = true

            codec = candidateCodec
            renderCallbackThread = callbackThread
            started = true
            Log.i(
                LOG_TAG,
                "Selected $mimeType decoder ${candidate.codecInfo.name}; " +
                    "hardware=${candidate.policyCandidate.hardwareAccelerated}, " +
                    "support=${candidate.policyCandidate.support}, " +
                    "format=${format.width}x${format.height}@${frameRate()}",
            )
            return null
        } catch (failure: Throwable) {
            val cleanupFailure =
                cleanupRejectedCandidate(
                    candidateCodec,
                    candidateStarted,
                    callbackThread,
                )
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                cleanupFailure?.let {
                    if (it !== failure) {
                        try {
                            failure.addSuppressed(it)
                        } catch (_: Throwable) {
                            // Preserve the initiating fatal failure.
                        }
                    }
                }
                throw failure
            }
            cleanupFailure?.let { throw it }
            Log.w(
                LOG_TAG,
                "$mimeType decoder ${candidate.codecInfo.name} rejected " +
                    "${format.width}x${format.height}@${frameRate()}; trying fallback",
                failure,
            )
            return failure
        }
    }

    /**
     * Release all resources created by one rejected candidate.
     *
     * @param candidateCodec Partially initialized codec, when one exists.
     * @param candidateStarted Whether codec start completed.
     * @param callbackThread Partially initialized render-callback thread, when one exists.
     * @return A fatal cleanup failure, or `null` after ordinary best-effort cleanup.
     */
    private fun cleanupRejectedCandidate(
        candidateCodec: MediaCodec?,
        candidateStarted: Boolean,
        callbackThread: HandlerThread?,
    ): Throwable? {
        var fatalFailure = stopCallbackThread(callbackThread)
        if (candidateCodec != null) {
            if (candidateStarted) {
                try {
                    candidateCodec.stop()
                } catch (failure: Throwable) {
                    if (
                        failure is VirtualMachineError ||
                        failure is ThreadDeath
                    ) {
                        fatalFailure = combineFatalFailures(fatalFailure, failure)
                    }
                }
            }
            try {
                candidateCodec.release()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    fatalFailure = combineFatalFailures(fatalFailure, failure)
                }
            }
        }
        return fatalFailure
    }

    /**
     * Discover decoders for the negotiated MIME type and order them through the Android-independent policy.
     *
     * @return Ranked candidate list, including a bounded software fallback when present.
     */
    private fun discoverDecoderCandidates(): List<AndroidMediaCodecVideoCandidate> {
        val queryFormat = createSelectionMediaFormat()
        val discovered =
            MediaCodecList(MediaCodecList.REGULAR_CODECS)
                .codecInfos
                .mapIndexedNotNull { index, codecInfo ->
                    discoverDecoderCandidate(codecInfo, index, queryFormat)
                }
        val byOrder = discovered.associateBy { it.policyCandidate.discoveryOrder }
        return DirectDisplayVideoCodecPolicy
            .orderCandidates(discovered.map { it.policyCandidate })
            .map { ordered -> checkNotNull(byOrder[ordered.discoveryOrder]) }
    }

    /**
     * Read one matching decoder's capabilities without trusting contradictory aggregate limits.
     *
     * @param codecInfo Platform codec descriptor.
     * @param discoveryOrder Stable MediaCodecList position.
     * @param queryFormat Untuned negotiated video format.
     * @return Candidate facts, or `null` for an encoder or unrelated codec.
     */
    private fun discoverDecoderCandidate(
        codecInfo: MediaCodecInfo,
        discoveryOrder: Int,
        queryFormat: MediaFormat,
    ): AndroidMediaCodecVideoCandidate? {
        if (codecInfo.isEncoder || !supportsCodec(codecInfo)) {
            return null
        }
        val softwareOnly =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                codecInfo.isSoftwareOnly
            } else {
                DirectDisplayVideoCodecPolicy.isKnownSoftwareCodec(codecInfo.name)
            }
        val hardwareAccelerated =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                codecInfo.isHardwareAccelerated
            } else {
                !softwareOnly
            }
        if (format.hdr10 && !hardwareAccelerated) return null
        val alias =
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && codecInfo.isAlias
        val capabilities =
            try {
                codecInfo.getCapabilitiesForType(mimeType)
            } catch (_: RuntimeException) {
                null
            }
        val lowLatency =
            capabilities != null &&
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                try {
                    capabilities.isFeatureSupported(
                        MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency,
                    )
                } catch (_: RuntimeException) {
                    false
                }
        val facts =
            DirectDisplayVideoCodecCandidate(
                codecInfo.name,
                hardwareAccelerated,
                softwareOnly,
                alias,
                lowLatency,
                advertisedSupport(capabilities, queryFormat),
                discoveryOrder,
            )
        return AndroidMediaCodecVideoCandidate(codecInfo, capabilities, facts)
    }

    /**
     * Resolve exact, performance-point, and width/height-swapped capability evidence.
     */
    private fun advertisedSupport(
        capabilities: MediaCodecInfo.CodecCapabilities?,
        queryFormat: MediaFormat,
    ): DirectDisplayVideoCodecSupport {
        capabilities ?: return DirectDisplayVideoCodecSupport.UNVERIFIED
        val exact =
            try {
                capabilities.isFormatSupported(queryFormat)
            } catch (_: RuntimeException) {
                false
            }
        if (exact) {
            return DirectDisplayVideoCodecSupport.EXACT
        }
        val profileLevels = capabilities.profileLevels
        if (
            profileLevels.isNotEmpty() &&
            profileLevels.none { it.profile == requiredProfile }
        ) {
            return DirectDisplayVideoCodecSupport.UNSUPPORTED
        }
        if (performancePointCovers(capabilities)) {
            return DirectDisplayVideoCodecSupport.PERFORMANCE_POINT
        }
        val videoCapabilities =
            capabilities.videoCapabilities
                ?: return DirectDisplayVideoCodecSupport.UNSUPPORTED
        val rotated =
            try {
                format.width != format.height &&
                    videoCapabilities.areSizeAndRateSupported(
                        format.height,
                        format.width,
                        frameRate(),
                    )
            } catch (_: RuntimeException) {
                false
            }
        return if (rotated) {
            DirectDisplayVideoCodecSupport.ROTATED
        } else {
            DirectDisplayVideoCodecSupport.UNSUPPORTED
        }
    }

    /**
     * Trust an API 29+ performance point when it covers either encoded orientation.
     */
    private fun performancePointCovers(capabilities: MediaCodecInfo.CodecCapabilities): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            return false
        }
        val videoCapabilities = capabilities.videoCapabilities ?: return false
        val requestedFrameRate = ceil(frameRate()).toInt()
        val exact =
            MediaCodecInfo.VideoCapabilities.PerformancePoint(
                format.width,
                format.height,
                requestedFrameRate,
            )
        val rotated =
            MediaCodecInfo.VideoCapabilities.PerformancePoint(
                format.height,
                format.width,
                requestedFrameRate,
            )
        return try {
            videoCapabilities.supportedPerformancePoints
                ?.any { it.covers(exact) || it.covers(rotated) } == true
        } catch (_: RuntimeException) {
            false
        }
    }

    /**
     * Build the minimal format used only for capability discovery.
     */
    private fun createSelectionMediaFormat(): MediaFormat =
        MediaFormat
            .createVideoFormat(
                mimeType,
                format.width,
                format.height,
            ).apply {
                setInteger(MediaFormat.KEY_PROFILE, requiredProfile)
                setFloat(MediaFormat.KEY_FRAME_RATE, frameRate().toFloat())
            }

    /**
     * Build the exact decoder configuration with standard and proven vendor latency hints.
     *
     * @param candidate Candidate receiving the configuration.
     * @return Fresh mutable MediaFormat for the sole configure attempt.
     */
    private fun createConfiguredMediaFormat(candidate: AndroidMediaCodecVideoCandidate): MediaFormat =
        createSelectionMediaFormat().apply {
            if (format.hdr10) {
                setInteger(MediaFormat.KEY_COLOR_STANDARD, MediaFormat.COLOR_STANDARD_BT2020)
                setInteger(MediaFormat.KEY_COLOR_TRANSFER, MediaFormat.COLOR_TRANSFER_ST2084)
                setInteger(MediaFormat.KEY_COLOR_RANGE, MediaFormat.COLOR_RANGE_LIMITED)
            }
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, format.maximumAccessUnitBytes)
            setInteger(MediaFormat.KEY_PRIORITY, 0)
            setFloat(MediaFormat.KEY_OPERATING_RATE, frameRate().toFloat())
            if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                candidate.policyCandidate.lowLatency
            ) {
                setInteger(MediaFormat.KEY_LOW_LATENCY, 1)
                setFeatureEnabled(
                    MediaCodecInfo.CodecCapabilities.FEATURE_LowLatency,
                    true,
                )
            }
            if (
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                DirectDisplayVideoCodecPolicy.isHiSiliconCodec(
                    candidate.codecInfo.name,
                )
            ) {
                setInteger(HISILICON_LOW_LATENCY_REQUEST_KEY, 1)
                setInteger(HISILICON_LOW_LATENCY_READY_KEY, -1)
            }
        }

    /**
     * Return whether one decoder descriptor exposes the negotiated MIME type.
     */
    private fun supportsCodec(codecInfo: MediaCodecInfo): Boolean =
        try {
            codecInfo.supportedTypes.any { it.equals(mimeType, ignoreCase = true) }
        } catch (_: RuntimeException) {
            false
        }

    /**
     * Return the negotiated frame rate as a positive finite value.
     */
    private fun frameRate(): Double =
        format.frameRateNumerator.toDouble() /
            format.frameRateDenominator.toDouble()

    /**
     * Stop one candidate-local callback thread without mutating the active backend field.
     */
    private fun stopCallbackThread(callbackThread: HandlerThread?): Throwable? {
        callbackThread ?: return null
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
     * Preserve both fatal cleanup failures without losing the first one.
     */
    private fun combineFatalFailures(
        first: Throwable?,
        next: Throwable,
    ): Throwable {
        if (first == null) {
            return next
        }
        if (first !== next) {
            try {
                first.addSuppressed(next)
            } catch (_: Throwable) {
                // Preserve the first fatal cleanup failure.
            }
        }
        return first
    }

    /**
     * Stop and briefly join the frame-render callback thread.
     *
     * @return A fatal cleanup failure, or `null` after ordinary best-effort cleanup.
     */
    private fun stopRenderCallbackThread(): Throwable? {
        val callbackThread = renderCallbackThread ?: return null
        renderCallbackThread = null
        return stopCallbackThread(callbackThread)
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
            { _, presentationTimeUs, nanoTime ->
                handleFrameRendered(presentationTimeUs, nanoTime)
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
        val frameId = DirectDisplayPresentationTime.frameIdFrom(bufferInfo.presentationTimeUs)
        if (render && frameId != null) {
            val targetNs = surfacePacer.targetNs(frameId, System.nanoTime())
            activeCodec.releaseOutputBuffer(outputIndex, targetNs)
            handleFrameReleasedToSurface(frameId, targetNs)
        } else {
            activeCodec.releaseOutputBuffer(outputIndex, render)
        }
    }

    /**
     * Decode one released output timestamp and report successful Surface handoff at most once.
     */
    private fun handleFrameReleasedToSurface(frameId: Long, targetNs: Long) {
        if (closed.get()) return
        frameTrace?.record("release", frameId, targetNs)
        if (!firstSurfaceReleaseReported.compareAndSet(false, true)) {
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
    private fun handleFrameRendered(presentationTimeUs: Long, nanoTime: Long) {
        val frameId =
            DirectDisplayPresentationTime.frameIdFrom(presentationTimeUs)
                ?: return
        if (closed.get()) return
        frameTrace?.record("render", frameId, time = nanoTime)
        if (!firstRenderReported.compareAndSet(false, true)) {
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
        val codingBlockSize = if (format.codec == QuicVideoCodec.HEVC) 64 else 16
        val uncroppedBlockSize =
            !outputFormat.containsKey(CROP_LEFT_KEY) &&
                visibleWidth in format.width..alignToBlock(format.width, codingBlockSize) &&
                visibleHeight in format.height..alignToBlock(format.height, codingBlockSize)
        if (!exactVisibleSize && !uncroppedBlockSize) {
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
        private const val LOG_TAG = "Artemis-DirectVideo"
        private const val LEGACY_INFO_OUTPUT_BUFFERS_CHANGED = -3
        private const val CALLBACK_THREAD_CLOSE_WAIT_MILLIS = 100L
        private const val CROP_LEFT_KEY = "crop-left"
        private const val CROP_RIGHT_KEY = "crop-right"
        private const val CROP_TOP_KEY = "crop-top"
        private const val CROP_BOTTOM_KEY = "crop-bottom"
        private const val HISILICON_LOW_LATENCY_REQUEST_KEY =
            "vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-req"
        private const val HISILICON_LOW_LATENCY_READY_KEY =
            "vendor.hisi-ext-low-latency-video-dec.video-scene-for-low-latency-rdy"

        /**
         * Align uncropped coded dimensions to an AVC macroblock or HEVC coding tree unit.
         */
        private fun alignToBlock(pixels: Int, blockSize: Int): Int =
            (pixels + blockSize - 1) / blockSize * blockSize

        /**
         * Map protocol `profile_idc` to Android's H.264 profile constants.
         */
        private fun androidProfile(profile: Int): Int =
            when (profile) {
                66 -> {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileBaseline
                }

                77 -> {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileMain
                }

                88 -> {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileExtended
                }

                100 -> {
                    MediaCodecInfo.CodecProfileLevel.AVCProfileHigh
                }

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
