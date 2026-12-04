package com.limelight.nvstream.quic.video

import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.ProtocolV1VideoAccessUnitLimits
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import java.io.Closeable
import java.util.ArrayDeque
import java.util.Arrays
import java.util.concurrent.Executor
import java.util.concurrent.ThreadFactory

/**
 * Hard ownership limits for one direct-display decoder.
 *
 * <p>The frame and byte budgets include the access unit currently being offered to the codec.
 * They therefore bound every encoded byte owned by the pipeline, rather than only the waiting
 * queue.
 *
 * @property maximumOwnedFrames Maximum queued plus in-flight access units.
 * @property maximumOwnedBytes Maximum queued plus in-flight encoded bytes.
 * @property maximumAccessUnitBytes Maximum size of one complete Annex-B access unit.
 */
data class DirectDisplayVideoDecoderLimits(
    val maximumOwnedFrames: Int = DEFAULT_MAXIMUM_OWNED_FRAMES,
    val maximumOwnedBytes: Int = DEFAULT_MAXIMUM_OWNED_BYTES,
    val maximumAccessUnitBytes: Int = DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES,
) {
    init {
        require(maximumOwnedFrames in 1..MAXIMUM_PERMITTED_FRAMES) {
            "maximumOwnedFrames must be between 1 and $MAXIMUM_PERMITTED_FRAMES"
        }
        require(maximumOwnedBytes in MINIMUM_PERMITTED_BYTES..MAXIMUM_PERMITTED_BYTES) {
            "maximumOwnedBytes must be between $MINIMUM_PERMITTED_BYTES and " +
                "$MAXIMUM_PERMITTED_BYTES"
        }
        require(maximumAccessUnitBytes in MINIMUM_ACCESS_UNIT_BYTES..maximumOwnedBytes) {
            "maximumAccessUnitBytes must be between $MINIMUM_ACCESS_UNIT_BYTES and " +
                "maximumOwnedBytes"
        }
    }

    companion object {
        /**
         * Default in-flight plus queued access-unit count retained by the low-latency pipeline.
         *
         * <p>One worker-owned frame plus at most two queued frames absorbs the bounded decoder
         * warm-up handoff without turning temporary codec backpressure into a deep latency queue.
         * The independent byte budget remains the authoritative encoded-memory ceiling.
         */
        const val DEFAULT_MAXIMUM_OWNED_FRAMES = 3

        /** Default aggregate encoded-byte budget independent of the access-unit count ceiling. */
        const val DEFAULT_MAXIMUM_OWNED_BYTES = 16 * 1024 * 1024

        /** Default negotiated single-access-unit byte ceiling. */
        const val DEFAULT_MAXIMUM_ACCESS_UNIT_BYTES =
            ProtocolV1VideoAccessUnitLimits.DEFAULT_CLIENT_BYTES

        private const val MAXIMUM_PERMITTED_FRAMES = 32
        private const val MINIMUM_PERMITTED_BYTES = 64 * 1024
        private const val MAXIMUM_PERMITTED_BYTES = 32 * 1024 * 1024
        private const val MINIMUM_ACCESS_UNIT_BYTES =
            ProtocolV1VideoAccessUnitLimits.MINIMUM_BYTES
    }
}

/**
 * Outcome of one direct-display decoder configuration attempt.
 */
enum class DirectDisplayVideoConfigureResult {
    /** The initial configuration was validated and queued for codec creation. */
    ACCEPTED,

    /** The exact same initial configuration was already accepted. */
    UNCHANGED,

    /** The accepted Host configuration is outside the current decoder profile. */
    UNSUPPORTED,

    /** A different configuration was supplied through the initial-only configuration API. */
    CONFLICT,

    /** The decoder has already failed or closed. */
    CLOSED,
}

/**
 * Outcome of reserving a validated successor decoder configuration.
 *
 * <p>Preparation never changes the running backend. It lets the controller reject an unsupported
 * Host proposal before the irreversible session-replacement commit.
 */
enum class DirectDisplayVideoReplacementPrepareResult {
    /** The successor was validated and retained while the predecessor keeps decoding. */
    PREPARED,

    /** The exact same successor instance was already prepared. */
    UNCHANGED,

    /** The proposed successor is outside the supported decoder profile. */
    UNSUPPORTED,

    /** A different successor is already prepared. */
    CONFLICT,

    /** The decoder has already failed or closed, or has no active configuration. */
    CLOSED,
}

/**
 * Outcome of committing the one prepared successor decoder configuration.
 */
enum class DirectDisplayVideoReplacementCommitResult {
    /** The predecessor was retired and asynchronous successor backend creation was queued. */
    COMMITTED,

    /** No successor configuration is currently prepared. */
    NOT_PREPARED,

    /** The decoder has already failed or closed. */
    CLOSED,
}

/**
 * Outcome of transferring one complete encoded access unit to the decoder.
 *
 * <p>Every result transfers ownership of the supplied byte array. A rejected array is overwritten
 * before [DirectDisplayVideoPipeline.submitAccessUnit] returns. An accepted array is overwritten
 * after the codec consumes it or when the pipeline drops or closes it.
 */
enum class DirectDisplayVideoSubmitResult {
    /** The access unit entered the bounded decoder pipeline. */
    ACCEPTED,

    /** No supported current configuration has been accepted yet. */
    NOT_CONFIGURED,

    /** The access unit was empty or did not begin with an Annex-B start code. */
    INVALID_ACCESS_UNIT,

    /** The access unit exceeded the configured per-frame byte ceiling. */
    ACCESS_UNIT_TOO_LARGE,

    /**
     * The frame or aggregate byte budget was exhausted.
     *
     * <p>This is a recoverable Video drop. The pipeline clears queued prediction state and waits
     * for a later independently decodable frame without requiring the transport session to close.
     */
    OVERFLOW,

    /** A prediction frame was discarded while the decoder was waiting for an IDR. */
    AWAITING_KEY_FRAME,

    /** New prediction frames continue to arrive after the requested key frame was due. */
    RETRY_KEY_FRAME,

    /** The access unit carried a codec-configuration generation other than the negotiated one. */
    GENERATION_MISMATCH,

    /** The frame identifier was duplicate, stale, or outside the protocol range. */
    STALE_FRAME,

    /**
     * The decoder has already entered a terminal failure state.
     *
     * <p>The corresponding terminal listener callback may still be queued. This result preserves
     * the decoder-failure disposition across that asynchronous callback boundary.
     */
    DECODER_FAILED,

    /** The decoder was explicitly closed. */
    CLOSED,
}

/**
 * Stable terminal decoder-failure categories.
 */
enum class DirectDisplayVideoDecoderFailureReason {
    /** The Android release cannot confirm actual Surface presentation. */
    UNSUPPORTED_PLATFORM,

    /** The negotiated codec, profile, bit depth, chroma, or dynamic range is unsupported. */
    UNSUPPORTED_CONFIGURATION,

    /** The caller bypassed the explicit prepare/commit replacement transaction. */
    CONFIGURATION_CONFLICT,

    /** Android could not create, configure, or start a decoder. */
    BACKEND_INITIALIZATION,

    /** A codec input buffer was smaller than the access unit being submitted. */
    INPUT_BUFFER_TOO_SMALL,

    /** A complete access unit contradicted Annex-B framing or its key-frame metadata. */
    MALFORMED_ACCESS_UNIT,

    /** The codec announced visible dimensions other than those negotiated. */
    OUTPUT_FORMAT_MISMATCH,

    /** A running codec operation failed. */
    CODEC_FAILURE,

    /** The decoder worker failed outside a classified codec operation. */
    WORKER_FAILURE,
}

/**
 * Platform policy for truthful Surface-render confirmation.
 */
internal object DirectDisplayVideoPlatform {
    /** First Android API exposing MediaCodec's actual frame-render listener. */
    const val MINIMUM_API_LEVEL = 23

    /**
     * Return whether an Android API can confirm actual Surface presentation.
     *
     * @param apiLevel Candidate Android API level.
     * @return Whether direct-display decoding is supported.
     */
    fun isSupported(apiLevel: Int): Boolean = apiLevel >= MINIMUM_API_LEVEL
}

/**
 * One terminal direct-display decoder failure.
 *
 * @property reason Stable failure category suitable for connection policy.
 * @property cause Original local failure, when one exists.
 */
class DirectDisplayVideoDecoderFailure internal constructor(
    val reason: DirectDisplayVideoDecoderFailureReason,
    val cause: Throwable? = null,
) {
    override fun toString(): String = "DirectDisplayVideoDecoderFailure(reason=$reason)"
}

/**
 * Receives direct-display decoder lifecycle events.
 *
 * <p>Events are dispatched through the caller-selected executor. Each committed decoder
 * generation emits at most one configuration-ready, first Surface-release, and first-frame-rendered
 * event, plus one key-frame-submitted event per decoder-consumed key frame. At most one terminal
 * failure is emitted for the whole pipeline. Listener exceptions never corrupt codec ownership.
 */
interface DirectDisplayVideoDecoderListener {
    /**
     * Report that the validated configuration has been created and started by the platform codec.
     *
     * <p>The exact instance passed to the successful initial configuration or replacement
     * preparation is returned. An initial session must not advertise itself ready to receive Video
     * before this callback.
     *
     * @param configuration Exact accepted configuration whose backend is running.
     */
    fun onConfigurationReady(configuration: AcceptedVideoConfiguration)

    /**
     * Report that one key frame was copied into a platform codec input buffer.
     *
     * <p>This is stronger than [DirectDisplayVideoSubmitResult.ACCEPTED], which only transfers the
     * access unit into the bounded pipeline. Recovery state may be cleared after this callback
     * because the codec has consumed the independently decodable access unit.
     *
     * @param frameId Nonzero protocol identifier of the submitted key frame.
     */
    fun onKeyFrameSubmitted(frameId: Long) = Unit

    /**
     * Report the first decoded frame successfully released to the output Surface.
     *
     * <p>This callback follows a successful `MediaCodec.releaseOutputBuffer(index, true)` call.
     * It proves that the decoder produced output and handed it to the Surface, but it does not
     * prove display composition. Android may omit [onFirstFrameRendered], so stream-liveness
     * policy should use this event while treating the render callback as stronger telemetry.
     *
     * @param frameId Nonzero protocol identifier recovered from the output-buffer timestamp.
     */
    fun onFirstFrameReleasedToSurface(frameId: Long) = Unit

    /**
     * Report the first access unit for which the platform confirmed Surface presentation.
     *
     * <p>Android may omit callbacks for rendered or dropped frames. Consequently, this is the
     * first frame whose presentation was confirmed, not necessarily the first submitted frame.
     *
     * @param frameId Nonzero protocol frame identifier.
     */
    fun onFirstFrameRendered(frameId: Long)

    /**
     * Report the sole terminal decoder failure.
     *
     * @param failure Stable failure and optional local cause.
     */
    fun onTerminalFailure(failure: DirectDisplayVideoDecoderFailure)
}

/**
 * Android-independent immutable codec configuration consumed by a decoder backend.
 *
 * @property profile Negotiated AVC or HEVC `profile_idc`.
 * @property width Exact negotiated visible width.
 * @property height Exact negotiated visible height.
 * @property frameRateNumerator Reduced frame-rate numerator.
 * @property frameRateDenominator Reduced frame-rate denominator.
 * @property codecConfigurationGeneration Nonzero negotiated generation.
 * @property maximumAccessUnitBytes Configured codec input ceiling.
 */
internal data class DirectDisplayVideoFormat(
    val profile: Int,
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val codecConfigurationGeneration: Long,
    val maximumAccessUnitBytes: Int,
    val codec: QuicVideoCodec = QuicVideoCodec.H264,
    val hdr10: Boolean = false,
)

/**
 * An owned complete access unit offered to a decoder backend.
 *
 * @property bytes Mutable Annex-B bytes owned by the pipeline.
 * @property frameId Nonzero protocol frame identifier.
 * @property keyFrame Whether the Host marked this access unit independently decodable.
 */
internal class DirectDisplayVideoFrame(
    val bytes: ByteArray,
    val frameId: Long,
    val keyFrame: Boolean,
) {
    /**
     * Overwrite the encoded access unit after its final use.
     */
    fun clear() {
        Arrays.fill(bytes, 0.toByte())
    }
}

/**
 * Stateless correlation between protocol frame identifiers and MediaCodec timestamps.
 *
 * <p>A direct-display session ends before frame ID `0x80000000`; identifiers never wrap.
 * Therefore the frame ID itself is a strictly increasing presentation timestamp and any callback
 * remains exactly decodable after arbitrarily many omitted callbacks with constant memory.
 */
internal object DirectDisplayPresentationTime {
    private const val MINIMUM_FRAME_ID = 1L
    private const val MAXIMUM_FRAME_ID = Int.MAX_VALUE.toLong()

    /**
     * Validate and return a protocol frame identifier as a codec timestamp.
     *
     * @param frameId Protocol identifier in `[1, 2^31 - 1]`.
     * @return The identical presentation timestamp in microseconds.
     */
    fun fromFrameId(frameId: Long): Long {
        require(frameId in MINIMUM_FRAME_ID..MAXIMUM_FRAME_ID) {
            "frameId is outside the protocol range"
        }
        return frameId
    }

    /**
     * Recover a protocol frame identifier from a codec callback timestamp.
     *
     * @param presentationTimeUs Exact timestamp returned by MediaCodec.
     * @return The identical nonzero frame identifier, or `null` for an invalid timestamp.
     */
    fun frameIdFrom(presentationTimeUs: Long): Long? = presentationTimeUs.takeIf { it in MINIMUM_FRAME_ID..MAXIMUM_FRAME_ID }
}

/**
 * Result of a nonblocking codec-input attempt.
 */
internal enum class DirectDisplayVideoBackendSubmitResult {
    /** The backend copied the entire access unit into a codec-owned input buffer. */
    SUBMITTED,

    /** No input buffer is currently available and the exact frame must be retried. */
    TRY_AGAIN,
}

/**
 * Platform decoder boundary used by the Android-free queue worker.
 */
internal interface DirectDisplayVideoBackend : Closeable {
    /**
     * Drop decoder reference state before the next independently decodable frame.
     */
    fun flush()

    /**
     * Try to copy one complete access unit into the decoder without waiting.
     *
     * @param frame Exact frame whose bytes remain pipeline-owned during this call.
     * @return Whether the frame was consumed or must be retried unchanged.
     */
    fun submit(frame: DirectDisplayVideoFrame): DirectDisplayVideoBackendSubmitResult

    /**
     * Release every currently available output buffer without waiting.
     */
    fun drainOutput()
}

/**
 * Creates a configured and started backend for one immutable format.
 */
internal fun interface DirectDisplayVideoBackendFactory {
    /**
     * Create a backend or throw a classified initialization failure.
     *
     * @param format Strict supported format.
     * @param onFrameReleasedToSurface Callback after successful rendered output-buffer release.
     * @param onFrameRendered Callback for actual Surface presentation.
     * @return Configured and started backend.
     */
    fun create(
        format: DirectDisplayVideoFormat,
        onFrameReleasedToSurface: (Long) -> Unit,
        onFrameRendered: (Long) -> Unit,
    ): DirectDisplayVideoBackend
}

/**
 * Internal exception used to preserve stable decoder-failure policy across backend implementations.
 *
 * @property reason Stable decoder-failure category.
 * @param cause Original backend failure.
 */
internal class DirectDisplayVideoBackendException(
    val reason: DirectDisplayVideoDecoderFailureReason,
    cause: Throwable? = null,
) : RuntimeException(cause)

/**
 * Android-free bounded queue, generation gate, and single-codec worker for direct-display video.
 *
 * <p>Submission performs only bounded validation, constant-time accounting, queue mutation, and a
 * worker wake-up. Codec creation, input polling, and output release happen exclusively on one
 * daemon worker. Overflow or a frame-ID gap discards queued prediction state and waits for a new
 * key frame; a new key frame may replace stale queued work. Replacement preparation validates
 * without creating a second backend. Commit clears predecessor work, releases its backend on the
 * sole worker, and creates the successor while the caller-owned Surface retains its last frame.
 *
 * @param limits Hard encoded-frame ownership limits.
 * @param callbackExecutor Executor receiving lifecycle events.
 * @param listener Lifecycle event listener.
 * @param backendFactory Platform backend factory.
 * @param threadFactory Factory for the sole codec worker.
 * @param closeWaitMillis Maximum time one [close] invocation waits for worker cleanup.
 */
internal class DirectDisplayVideoPipeline(
    private val limits: DirectDisplayVideoDecoderLimits,
    private val callbackExecutor: Executor,
    private val listener: DirectDisplayVideoDecoderListener,
    private val backendFactory: DirectDisplayVideoBackendFactory,
    threadFactory: ThreadFactory = DirectDisplayVideoThreadFactory(),
    private val closeWaitMillis: Long = DEFAULT_CLOSE_WAIT_MILLIS,
    private val nanoTime: () -> Long = System::nanoTime,
) : Closeable {
    private val lock = Object()
    private val queuedFrames = ArrayDeque<DirectDisplayVideoFrame>()
    private val worker: Thread

    private var configuration: SupportedConfiguration? = null
    private var acceptedConfigurationInstance: AcceptedVideoConfiguration? = null
    private var preparedConfiguration: SupportedConfiguration? = null
    private var preparedConfigurationInstance: AcceptedVideoConfiguration? = null
    private var backend: DirectDisplayVideoBackend? = null
    private var backendConfiguration: SupportedConfiguration? = null
    private var inFlightFrame: DirectDisplayVideoFrame? = null
    private var ownedFrameCount = 0
    private var ownedByteCount = 0L
    private var lastSeenFrameId = 0L
    private var awaitingKeyFrame = true
    private var lastKeyFrameRequestNanos: Long? = null
    private var keyFrameRetryDelayNanos = INITIAL_KEY_FRAME_RETRY_NANOS
    private var flushBeforeNextFrame = false
    private var closed = false
    private var terminalFailure: DirectDisplayVideoDecoderFailure? = null
    private var configurationReadyReported = false
    private var firstSurfaceReleaseReported = false
    private var firstFrameRenderedReported = false

    init {
        require(closeWaitMillis > 0L) {
            "closeWaitMillis must be positive"
        }
        worker = threadFactory.newThread(::runWorker)
        require(!worker.isAlive) {
            "threadFactory must return an unstarted thread"
        }
        worker.start()
    }

    /**
     * Validate and freeze the initial direct-display Video configuration.
     *
     * @param acceptedConfiguration Successful START_SESSION Video proposal.
     * <p>[DirectDisplayVideoConfigureResult.ACCEPTED] means only that validation succeeded and
     * asynchronous backend creation was queued. The backend is usable only after
     * [DirectDisplayVideoDecoderListener.onConfigurationReady].
     *
     * @return Exact validation and queue-admission result.
     */
    fun configure(acceptedConfiguration: AcceptedVideoConfiguration): DirectDisplayVideoConfigureResult {
        val supported = SupportedConfiguration.from(acceptedConfiguration, limits)
        var failureToDispatch: DirectDisplayVideoDecoderFailure? = null
        val result =
            synchronized(lock) {
                if (closed || terminalFailure != null) {
                    DirectDisplayVideoConfigureResult.CLOSED
                } else if (supported == null) {
                    failureToDispatch =
                        failLocked(
                            DirectDisplayVideoDecoderFailureReason.UNSUPPORTED_CONFIGURATION,
                        )
                    DirectDisplayVideoConfigureResult.UNSUPPORTED
                } else {
                    val current = configuration
                    when {
                        current == null -> {
                            configuration = supported
                            acceptedConfigurationInstance = acceptedConfiguration
                            lock.notifyAll()
                            DirectDisplayVideoConfigureResult.ACCEPTED
                        }

                        current == supported -> {
                            DirectDisplayVideoConfigureResult.UNCHANGED
                        }

                        else -> {
                            failureToDispatch =
                                failLocked(
                                    DirectDisplayVideoDecoderFailureReason.CONFIGURATION_CONFLICT,
                                )
                            DirectDisplayVideoConfigureResult.CONFLICT
                        }
                    }
                }
            }
        failureToDispatch?.let(::dispatchFailure)
        return result
    }

    /**
     * Validate and retain one dormant successor without changing the running backend.
     *
     * @param acceptedConfiguration Successful replacement preparation Video proposal.
     * @return Exact bounded preparation outcome.
     */
    fun prepareReplacement(acceptedConfiguration: AcceptedVideoConfiguration): DirectDisplayVideoReplacementPrepareResult {
        val supported = SupportedConfiguration.from(acceptedConfiguration, limits)
        return synchronized(lock) {
            when {
                closed || terminalFailure != null || configuration == null -> {
                    DirectDisplayVideoReplacementPrepareResult.CLOSED
                }

                supported == null -> {
                    DirectDisplayVideoReplacementPrepareResult.UNSUPPORTED
                }

                preparedConfiguration == null -> {
                    preparedConfiguration = supported
                    preparedConfigurationInstance = acceptedConfiguration
                    DirectDisplayVideoReplacementPrepareResult.PREPARED
                }

                preparedConfiguration == supported &&
                    preparedConfigurationInstance === acceptedConfiguration -> {
                    DirectDisplayVideoReplacementPrepareResult.UNCHANGED
                }

                else -> {
                    DirectDisplayVideoReplacementPrepareResult.CONFLICT
                }
            }
        }
    }

    /**
     * Promote the prepared successor and queue a single-backend cold handoff.
     *
     * <p>All waiting predecessor access units are overwritten synchronously. A predecessor frame
     * already inside one vendor codec call remains worker-owned until that call returns, after
     * which the worker releases the predecessor backend without draining more output.
     *
     * @return Exact commit outcome.
     */
    fun commitReplacement(): DirectDisplayVideoReplacementCommitResult =
        synchronized(lock) {
            when {
                closed || terminalFailure != null -> {
                    DirectDisplayVideoReplacementCommitResult.CLOSED
                }

                preparedConfiguration == null || preparedConfigurationInstance == null -> {
                    DirectDisplayVideoReplacementCommitResult.NOT_PREPARED
                }

                else -> {
                    configuration = preparedConfiguration
                    acceptedConfigurationInstance = preparedConfigurationInstance
                    preparedConfiguration = null
                    preparedConfigurationInstance = null
                    discardQueuedLocked()
                    lastSeenFrameId = 0L
                    awaitingKeyFrame = true
                    lastKeyFrameRequestNanos = null
                    flushBeforeNextFrame = false
                    configurationReadyReported = false
                    firstSurfaceReleaseReported = false
                    firstFrameRenderedReported = false
                    lock.notifyAll()
                    DirectDisplayVideoReplacementCommitResult.COMMITTED
                }
            }
        }

    /**
     * Forget a dormant successor while leaving predecessor decoding untouched.
     *
     * @return Whether a prepared successor was removed.
     */
    fun cancelReplacement(): Boolean =
        synchronized(lock) {
            if (preparedConfiguration == null) {
                false
            } else {
                preparedConfiguration = null
                preparedConfigurationInstance = null
                true
            }
        }

    /**
     * Transfer one complete Annex-B access unit into the bounded asynchronous pipeline.
     *
     * <p>The caller must not read or mutate [accessUnit] after invoking this method. Ownership is
     * transferred for every return value, including rejection.
     *
     * @param accessUnit Complete Annex-B access unit.
     * @param frameId Nonzero protocol frame identifier in `[1, 2^31 - 1]`.
     * @param keyFrame Whether this access unit is independently decodable.
     * @param codecConfigurationGeneration Exact negotiated generation.
     * @return Exact admission or discard reason.
     */
    fun submitAccessUnit(
        accessUnit: ByteArray,
        frameId: Long,
        keyFrame: Boolean,
        codecConfigurationGeneration: Long,
    ): DirectDisplayVideoSubmitResult {
        val frame = DirectDisplayVideoFrame(accessUnit, frameId, keyFrame)
        val result =
            synchronized(lock) {
                val current = configuration
                when {
                    closed -> {
                        DirectDisplayVideoSubmitResult.CLOSED
                    }

                    terminalFailure != null -> {
                        DirectDisplayVideoSubmitResult.DECODER_FAILED
                    }

                    current == null -> {
                        DirectDisplayVideoSubmitResult.NOT_CONFIGURED
                    }

                    !isAnnexBAccessUnit(accessUnit) -> {
                        DirectDisplayVideoSubmitResult.INVALID_ACCESS_UNIT
                    }

                    accessUnit.size > limits.maximumAccessUnitBytes -> {
                        discardQueuedLocked()
                        awaitingKeyFrame = true
                        flushBeforeNextFrame = true
                        DirectDisplayVideoSubmitResult.ACCESS_UNIT_TOO_LARGE
                    }

                    codecConfigurationGeneration !=
                        current.format.codecConfigurationGeneration -> {
                        discardQueuedLocked()
                        awaitingKeyFrame = true
                        flushBeforeNextFrame = true
                        DirectDisplayVideoSubmitResult.GENERATION_MISMATCH
                    }

                    frameId !in MINIMUM_FRAME_ID..MAXIMUM_FRAME_ID ||
                        !isNewFrameIdLocked(frameId) -> {
                        DirectDisplayVideoSubmitResult.STALE_FRAME
                    }

                    else -> {
                        admitSequencedFrameLocked(frame)
                    }
                }
            }
        if (result != DirectDisplayVideoSubmitResult.ACCEPTED) {
            frame.clear()
        }
        return result
    }

    /**
     * Request shutdown and wait for bounded codec rundown.
     *
     * <p>The operation is idempotent and never reports success as proof that a misbehaving vendor
     * call returned. Queued arrays are overwritten synchronously. The worker remains the unique
     * backend owner and, after a timeout, continues only long enough to finish the single in-flight
     * call, overwrite its bytes, and release the backend exactly once. No listener callbacks or new
     * codec operations begin after shutdown is requested.
     *
     * <p>MediaCodec retains its own native-window reference while configured. Therefore a caller
     * may allow the original Surface to become invalid after this bounded method returns, even when
     * vendor cleanup finishes later.
     */
    override fun close() {
        var requestInterrupt = false
        synchronized(lock) {
            if (!closed) {
                closed = true
                discardQueuedLocked()
                lock.notifyAll()
                requestInterrupt = true
            }
        }
        if (requestInterrupt || worker.isAlive) {
            worker.interrupt()
        }
        if (Thread.currentThread() !== worker) {
            try {
                worker.join(closeWaitMillis)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
            }
        }
    }

    /**
     * Return whether the worker has completed backend release and byte cleanup.
     *
     * @return `true` only after no decoder-owned work remains.
     */
    fun isShutdownComplete(): Boolean = !worker.isAlive

    /**
     * Admit one already validated frame and enforce ordering, key-frame, and ownership policy.
     */
    private fun admitSequencedFrameLocked(frame: DirectDisplayVideoFrame): DirectDisplayVideoSubmitResult {
        val expected =
            if (lastSeenFrameId == 0L) {
                frame.frameId
            } else {
                lastSeenFrameId + 1L
            }
        val sequenceGap = lastSeenFrameId != 0L && frame.frameId != expected
        lastSeenFrameId = frame.frameId
        if (sequenceGap) {
            discardQueuedLocked()
            awaitingKeyFrame = true
            flushBeforeNextFrame = true
        }
        if (awaitingKeyFrame && !frame.keyFrame) {
            return waitingForKeyFrameLocked()
        }

        val exceedsBudget =
            ownedFrameCount >= limits.maximumOwnedFrames ||
                frame.bytes.size.toLong() >
                limits.maximumOwnedBytes.toLong() - ownedByteCount
        if (exceedsBudget) {
            discardQueuedLocked()
            awaitingKeyFrame = true
            flushBeforeNextFrame = true
            if (!frame.keyFrame || inFlightFrame != null) {
                return DirectDisplayVideoSubmitResult.OVERFLOW
            }
        }

        if (frame.keyFrame && (awaitingKeyFrame || flushBeforeNextFrame)) {
            discardQueuedLocked()
            awaitingKeyFrame = false
        }
        if (
            ownedFrameCount >= limits.maximumOwnedFrames ||
            frame.bytes.size.toLong() >
            limits.maximumOwnedBytes.toLong() - ownedByteCount
        ) {
            awaitingKeyFrame = true
            flushBeforeNextFrame = true
            return DirectDisplayVideoSubmitResult.OVERFLOW
        }

        queuedFrames.addLast(frame)
        if (frame.keyFrame) lastKeyFrameRequestNanos = null
        ownedFrameCount++
        ownedByteCount += frame.bytes.size.toLong()
        lock.notifyAll()
        return DirectDisplayVideoSubmitResult.ACCEPTED
    }

    /** Called only for a new, complete prediction frame the decoder cannot use. */
    private fun waitingForKeyFrameLocked(): DirectDisplayVideoSubmitResult {
        val now = nanoTime()
        val previous = lastKeyFrameRequestNanos
        if (previous == null) {
            lastKeyFrameRequestNanos = now
            keyFrameRetryDelayNanos = INITIAL_KEY_FRAME_RETRY_NANOS
        } else if (now - previous >= keyFrameRetryDelayNanos) {
            lastKeyFrameRequestNanos = now
            keyFrameRetryDelayNanos = (keyFrameRetryDelayNanos * 2).coerceAtMost(MAX_KEY_FRAME_RETRY_NANOS)
            return DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME
        }
        return DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME
    }

    /**
     * Return whether [candidate] is the next forward frame rather than duplicate or stale.
     */
    private fun isNewFrameIdLocked(candidate: Long): Boolean = lastSeenFrameId == 0L || candidate > lastSeenFrameId

    /**
     * Own all codec calls and frame consumption on one worker.
     */
    private fun runWorker() {
        var currentFrame: DirectDisplayVideoFrame? = null
        try {
            while (true) {
                val binding = requireCurrentBackend() ?: break
                val work =
                    synchronized(lock) {
                        if (closed || terminalFailure != null) {
                            null
                        } else if (configuration !== binding.configuration) {
                            WorkerFrame(null, false)
                        } else if (queuedFrames.isEmpty()) {
                            try {
                                lock.wait(OUTPUT_POLL_INTERVAL_MILLIS)
                            } catch (_: InterruptedException) {
                                if (!closed && terminalFailure == null) {
                                    Thread.currentThread().interrupt()
                                }
                            }
                            WorkerFrame(null, false)
                        } else {
                            val frame = queuedFrames.removeFirst()
                            inFlightFrame = frame
                            val shouldFlush = flushBeforeNextFrame && frame.keyFrame
                            if (shouldFlush) {
                                flushBeforeNextFrame = false
                            }
                            WorkerFrame(frame, shouldFlush)
                        }
                    } ?: break

                currentFrame = work.frame
                if (!isBackendCurrent(binding)) {
                    currentFrame?.let(::releaseInFlight)
                    currentFrame = null
                    if (isStopping()) {
                        break
                    }
                    continue
                }
                if (work.flushBeforeSubmit) {
                    binding.backend.flush()
                    if (!isBackendCurrent(binding)) {
                        currentFrame?.let(::releaseInFlight)
                        currentFrame = null
                        if (isStopping()) {
                            break
                        }
                        continue
                    }
                }
                val frame = work.frame
                if (frame != null) {
                    submitFrameUntilConsumed(binding, frame)
                    releaseInFlight(frame)
                    currentFrame = null
                }
                if (isStopping()) {
                    break
                }
                if (isBackendCurrent(binding)) {
                    binding.backend.drainOutput()
                }
            }
        } catch (failure: Throwable) {
            val classified =
                if (failure is DirectDisplayVideoBackendException) {
                    DirectDisplayVideoDecoderFailure(failure.reason, failure.cause)
                } else {
                    DirectDisplayVideoDecoderFailure(
                        DirectDisplayVideoDecoderFailureReason.WORKER_FAILURE,
                        failure,
                    )
                }
            val won =
                synchronized(lock) {
                    if (closed || terminalFailure != null) {
                        false
                    } else {
                        terminalFailure = classified
                        discardQueuedLocked()
                        true
                    }
                }
            if (won) {
                dispatchFailure(classified)
            }
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        } finally {
            currentFrame?.let(::releaseInFlight)
            try {
                backend?.close()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
            } finally {
                backend = null
                backendConfiguration = null
                synchronized(lock) {
                    discardQueuedLocked()
                }
            }
        }
    }

    /**
     * Wait for a configuration and create its platform backend.
     */
    private fun requireCurrentBackend(): BackendBinding? {
        while (true) {
            val selected = awaitConfiguration() ?: return null
            val activeBackend = backend
            if (activeBackend != null && backendConfiguration === selected) {
                return BackendBinding(activeBackend, selected)
            }

            if (activeBackend != null) {
                backend = null
                backendConfiguration = null
                activeBackend.close()
            }
            if (isStopping()) {
                return null
            }

            val exactConfiguration =
                synchronized(lock) {
                    if (configuration === selected) {
                        acceptedConfigurationInstance
                    } else {
                        null
                    }
                } ?: continue
            val created = createBackend(selected)
            val installed =
                synchronized(lock) {
                    if (
                        !closed &&
                        terminalFailure == null &&
                        configuration === selected
                    ) {
                        backend = created
                        backendConfiguration = selected
                        true
                    } else {
                        false
                    }
                }
            if (!installed) {
                created.close()
                continue
            }
            onBackendConfigurationReady(selected, exactConfiguration)
            return BackendBinding(created, selected)
        }
    }

    /** Wait until one current configuration is available or the worker must stop. */
    private fun awaitConfiguration(): SupportedConfiguration? =
        synchronized(lock) {
            while (
                configuration == null &&
                !closed &&
                terminalFailure == null
            ) {
                try {
                    lock.wait()
                } catch (_: InterruptedException) {
                    if (!closed && terminalFailure == null) {
                        Thread.currentThread().interrupt()
                        return@synchronized null
                    }
                }
            }
            if (closed || terminalFailure != null) {
                null
            } else {
                configuration
            }
        }

    /** Create one backend whose callbacks remain scoped to [selected]. */
    private fun createBackend(selected: SupportedConfiguration): DirectDisplayVideoBackend =
        try {
            backendFactory.create(
                selected.format,
                { frameId -> onBackendFrameReleasedToSurface(selected, frameId) },
                { frameId -> onBackendFrameRendered(selected, frameId) },
            )
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            throw if (failure is DirectDisplayVideoBackendException) {
                failure
            } else {
                DirectDisplayVideoBackendException(
                    DirectDisplayVideoDecoderFailureReason.BACKEND_INITIALIZATION,
                    failure,
                )
            }
        }

    /**
     * Emit backend readiness once, suppressing a callback queued across close or failure.
     */
    private fun onBackendConfigurationReady(
        selected: SupportedConfiguration,
        exactConfiguration: AcceptedVideoConfiguration,
    ) {
        val shouldDispatch =
            synchronized(lock) {
                if (
                    closed ||
                    terminalFailure != null ||
                    configurationReadyReported ||
                    configuration !== selected
                ) {
                    false
                } else {
                    configurationReadyReported = true
                    true
                }
            }
        if (shouldDispatch) {
            dispatch {
                val stillReady =
                    synchronized(lock) {
                        !closed &&
                            terminalFailure == null &&
                            configuration === selected &&
                            backendConfiguration === selected
                    }
                if (stillReady) {
                    listener.onConfigurationReady(exactConfiguration)
                }
            }
        }
    }

    /**
     * Return whether shutdown or terminal failure forbids another backend operation.
     */
    private fun isStopping(): Boolean =
        synchronized(lock) {
            closed || terminalFailure != null
        }

    /** Return whether [binding] is still the sole backend for the current configuration. */
    private fun isBackendCurrent(binding: BackendBinding): Boolean =
        synchronized(lock) {
            !closed &&
                terminalFailure == null &&
                configuration === binding.configuration &&
                backend === binding.backend &&
                backendConfiguration === binding.configuration
        }

    /**
     * Retry one exact frame until the backend consumes it or the pipeline terminates.
     */
    private fun submitFrameUntilConsumed(
        binding: BackendBinding,
        frame: DirectDisplayVideoFrame,
    ) {
        while (true) {
            if (!isBackendCurrent(binding)) {
                return
            }
            when (binding.backend.submit(frame)) {
                DirectDisplayVideoBackendSubmitResult.SUBMITTED -> {
                    if (frame.keyFrame && isBackendCurrent(binding)) {
                        onBackendKeyFrameSubmitted(binding.configuration, frame.frameId)
                    }
                    return
                }

                DirectDisplayVideoBackendSubmitResult.TRY_AGAIN -> {
                    if (!isBackendCurrent(binding)) {
                        return
                    }
                    binding.backend.drainOutput()
                    synchronized(lock) {
                        if (
                            !closed &&
                            terminalFailure == null &&
                            configuration === binding.configuration &&
                            backendConfiguration === binding.configuration
                        ) {
                            try {
                                lock.wait(INPUT_RETRY_INTERVAL_MILLIS)
                            } catch (_: InterruptedException) {
                                if (
                                    !closed &&
                                    terminalFailure == null &&
                                    configuration === binding.configuration
                                ) {
                                    Thread.currentThread().interrupt()
                                    return
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Emit one codec-consumed key-frame event unless shutdown or failure won the race.
     */
    private fun onBackendKeyFrameSubmitted(
        selected: SupportedConfiguration,
        frameId: Long,
    ) {
        val shouldDispatch =
            synchronized(lock) {
                !closed &&
                    terminalFailure == null &&
                    configuration === selected &&
                    backendConfiguration === selected
            }
        if (shouldDispatch) {
            dispatch {
                val stillActive =
                    synchronized(lock) {
                        !closed &&
                            terminalFailure == null &&
                            configuration === selected &&
                            backendConfiguration === selected
                    }
                if (stillActive) {
                    listener.onKeyFrameSubmitted(frameId)
                }
            }
        }
    }

    /**
     * Emit the first successful decoded output-buffer release to the Surface.
     */
    private fun onBackendFrameReleasedToSurface(
        selected: SupportedConfiguration,
        frameId: Long,
    ) {
        val shouldDispatch =
            synchronized(lock) {
                if (
                    closed ||
                    terminalFailure != null ||
                    configuration !== selected ||
                    backendConfiguration !== selected ||
                    firstSurfaceReleaseReported
                ) {
                    false
                } else {
                    firstSurfaceReleaseReported = true
                    true
                }
            }
        if (shouldDispatch) {
            dispatch {
                val stillActive =
                    synchronized(lock) {
                        !closed &&
                            terminalFailure == null &&
                            configuration === selected &&
                            backendConfiguration === selected &&
                            firstSurfaceReleaseReported
                    }
                if (stillActive) {
                    listener.onFirstFrameReleasedToSurface(frameId)
                }
            }
        }
    }

    /**
     * Overwrite and release accounting for the sole in-flight frame.
     */
    private fun releaseInFlight(frame: DirectDisplayVideoFrame) {
        frame.clear()
        synchronized(lock) {
            if (inFlightFrame === frame) {
                inFlightFrame = null
                ownedFrameCount--
                ownedByteCount -= frame.bytes.size.toLong()
                check(ownedFrameCount >= 0 && ownedByteCount >= 0L) {
                    "decoder ownership accounting became negative"
                }
                lock.notifyAll()
            }
        }
    }

    /**
     * Emit the first actual Surface presentation once.
     */
    private fun onBackendFrameRendered(
        selected: SupportedConfiguration,
        frameId: Long,
    ) {
        val shouldDispatch =
            synchronized(lock) {
                if (
                    closed ||
                    terminalFailure != null ||
                    configuration !== selected ||
                    backendConfiguration !== selected ||
                    firstFrameRenderedReported
                ) {
                    false
                } else {
                    firstFrameRenderedReported = true
                    true
                }
            }
        if (shouldDispatch) {
            dispatch {
                val stillActive =
                    synchronized(lock) {
                        !closed &&
                            terminalFailure == null &&
                            configuration === selected &&
                            backendConfiguration === selected &&
                            firstFrameRenderedReported
                    }
                if (stillActive) {
                    listener.onFirstFrameRendered(frameId)
                }
            }
        }
    }

    /**
     * Enter a terminal failure state and clear queued ownership.
     */
    private fun failLocked(reason: DirectDisplayVideoDecoderFailureReason): DirectDisplayVideoDecoderFailure {
        val failure = DirectDisplayVideoDecoderFailure(reason)
        terminalFailure = failure
        discardQueuedLocked()
        lock.notifyAll()
        return failure
    }

    /**
     * Overwrite and remove all queued frames without touching the worker-owned in-flight frame.
     */
    private fun discardQueuedLocked() {
        while (queuedFrames.isNotEmpty()) {
            val frame = queuedFrames.removeFirst()
            frame.clear()
            ownedFrameCount--
            ownedByteCount -= frame.bytes.size.toLong()
        }
        check(ownedFrameCount >= 0 && ownedByteCount >= 0L) {
            "decoder ownership accounting became negative"
        }
    }

    /**
     * Dispatch one terminal failure.
     */
    private fun dispatchFailure(failure: DirectDisplayVideoDecoderFailure) {
        dispatch {
            val stillActive =
                synchronized(lock) {
                    !closed && terminalFailure === failure
                }
            if (stillActive) {
                listener.onTerminalFailure(failure)
            }
        }
    }

    /**
     * Submit a listener callback while containing ordinary listener and executor failures.
     */
    private fun dispatch(callback: () -> Unit) {
        try {
            callbackExecutor.execute {
                try {
                    callback()
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                }
            }
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            // A failed caller-owned callback executor is a terminal consumer.
        }
    }

    /**
     * Immutable supported subset retained for exact duplicate detection.
     */
    private data class SupportedConfiguration(
        val codec: QuicVideoCodec,
        val profile: Int,
        val bitDepth: Int,
        val chroma: QuicVideoChroma,
        val dynamicRange: QuicVideoDynamicRange,
        val width: Int,
        val height: Int,
        val frameRateNumerator: Long,
        val frameRateDenominator: Long,
        val bitrateKbps: Long,
        val initialFecPercentage: Int,
        val minimumFecPercentage: Int,
        val maximumFecPercentage: Int,
        val codecConfigurationGeneration: Long,
        val format: DirectDisplayVideoFormat,
    ) {
        companion object {
            /**
             * Validate the negotiated SDR or HDR10 4:2:0 profile.
             */
            fun from(
                candidate: AcceptedVideoConfiguration,
                limits: DirectDisplayVideoDecoderLimits,
            ): SupportedConfiguration? {
                val main10 = candidate.codec == QuicVideoCodec.HEVC && candidate.profile == 2
                val hdr10 = candidate.dynamicRange == QuicVideoDynamicRange.HDR10
                if (
                    !candidate.codec.supportsDirectDisplayProfile(candidate.profile) ||
                    candidate.chroma != QuicVideoChroma.YUV420 || main10 != hdr10 ||
                    candidate.bitDepth != (if (hdr10) 10 else 8)
                ) {
                    return null
                }
                val format =
                    DirectDisplayVideoFormat(
                        candidate.profile,
                        candidate.width,
                        candidate.height,
                        candidate.frameRateNumerator,
                        candidate.frameRateDenominator,
                        candidate.codecConfigurationGeneration,
                        limits.maximumAccessUnitBytes,
                        candidate.codec,
                        hdr10,
                    )
                return SupportedConfiguration(
                    candidate.codec,
                    candidate.profile,
                    candidate.bitDepth,
                    candidate.chroma,
                    candidate.dynamicRange,
                    candidate.width,
                    candidate.height,
                    candidate.frameRateNumerator,
                    candidate.frameRateDenominator,
                    candidate.bitrateKbps,
                    candidate.initialFecPercentage,
                    candidate.minimumFecPercentage,
                    candidate.maximumFecPercentage,
                    candidate.codecConfigurationGeneration,
                    format,
                )
            }
        }
    }

    /**
     * One optional frame selected by the worker and its recovery action.
     */
    private data class WorkerFrame(
        val frame: DirectDisplayVideoFrame?,
        val flushBeforeSubmit: Boolean,
    )

    /** One worker-owned backend paired with the exact configuration that created it. */
    private data class BackendBinding(
        val backend: DirectDisplayVideoBackend,
        val configuration: SupportedConfiguration,
    )

    private companion object {
        const val INITIAL_KEY_FRAME_RETRY_NANOS = 500_000_000L
        const val MAX_KEY_FRAME_RETRY_NANOS = 2_000_000_000L
        const val MINIMUM_FRAME_ID = 1L
        const val MAXIMUM_FRAME_ID = Int.MAX_VALUE.toLong()
        const val INPUT_RETRY_INTERVAL_MILLIS = 2L
        const val OUTPUT_POLL_INTERVAL_MILLIS = 4L
        const val DEFAULT_CLOSE_WAIT_MILLIS = 2_000L

        /**
         * Check the canonical three- or four-byte Annex-B prefix.
         */
        fun isAnnexBAccessUnit(bytes: ByteArray): Boolean =
            bytes.size >= 4 &&
                bytes[0] == 0.toByte() &&
                bytes[1] == 0.toByte() &&
                (
                    bytes[2] == 1.toByte() ||
                        (
                            bytes.size >= 5 &&
                                bytes[2] == 0.toByte() &&
                                bytes[3] == 1.toByte()
                        )
                )
    }
}

/**
 * Creates the sole named daemon codec worker.
 */
private class DirectDisplayVideoThreadFactory : ThreadFactory {
    override fun newThread(runnable: Runnable): Thread =
        Thread(runnable, "Artemis-DirectDisplay-Video").apply {
            isDaemon = true
        }
}
