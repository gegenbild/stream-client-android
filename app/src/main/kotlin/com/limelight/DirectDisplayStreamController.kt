package com.limelight

import com.limelight.nvstream.quic.DisplayCatalogSnapshot
import com.limelight.nvstream.quic.AcceptedVideoConfiguration
import com.limelight.nvstream.quic.PrepareSessionReplacementResponse
import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import com.limelight.nvstream.quic.QuicVideoRepair
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.SessionReplacementLocalFailureReason
import com.limelight.nvstream.quic.SessionReplacementStage
import com.limelight.nvstream.quic.StartSessionRequest
import com.limelight.nvstream.quic.StartSessionResponse
import com.limelight.nvstream.quic.StreamingAdmissionResponse
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.RemoteCursorUpdate
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
import com.limelight.nvstream.quic.audio.DirectDisplayAudioReplacementResult
import com.limelight.nvstream.quic.audio.DirectDisplayAudioSink
import com.limelight.nvstream.quic.audio.DirectDisplayAudioStartResult
import com.limelight.nvstream.quic.audio.DirectDisplayAudioSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.video.DirectDisplayVideoConfigureResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementCommitResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoReplacementPrepareResult
import com.limelight.nvstream.quic.video.DirectDisplayVideoSubmitResult
import java.io.Closeable
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Arrays
import kotlin.math.roundToLong

/**
 * Direct-display launch lifecycle exposed to the streaming Activity.
 */
internal enum class DirectDisplayStreamState {
    /** No connection is owned because the Activity is stopped. */
    STOPPED,

    /** The selected durable Host is reconnecting by cryptographic Host ID. */
    CONNECTING,

    /** A fresh Display Catalog is being retrieved and checked exactly. */
    VERIFYING_SCREEN,

    /** The exact current screen is being proposed in START_SESSION. */
    NEGOTIATING_SESSION,

    /** The negotiated Video decoder and optional Audio sink are being prepared. */
    INITIALIZING_MEDIA,

    /** The accepted packet limits are being confirmed in SESSION_READY. */
    CONFIRMING_SESSION,

    /** SESSION_READY succeeded and the decoder is waiting to release decoded output to Surface. */
    WAITING_FOR_VIDEO,

    /** MediaCodec released at least one decoded selected-screen frame to the Surface. */
    STREAMING,

    /** The attempt failed closed and no runtime handle remains owned. */
    FAILED,
}

/**
 * Nonterminal in-connection screen-replacement lifecycle.
 */
internal enum class DirectDisplayReplacementState {
    /** No picker or replacement transaction is active. */
    IDLE,

    /** A fresh Display Catalog is being loaded on the streaming connection. */
    LOADING_SCREENS,

    /** Fresh screen choices are available for explicit user selection. */
    CHOOSING_SCREEN,

    /** The Host is preparing a dormant successor session. */
    PREPARING_SESSION,

    /** A dormant successor is being cancelled, or is awaiting actor-owned expiry. */
    CANCELLING_SESSION,

    /** The validated successor is crossing the irreversible Host commit boundary. */
    COMMITTING_SESSION,
}

/**
 * Stable nonterminal screen-replacement failure categories.
 */
internal enum class DirectDisplayReplacementFailure {
    /** The fresh Display Catalog request was locally rejected. */
    LOCAL_REQUEST_REJECTED,

    /** The Host rejected the fresh Display Catalog request. */
    DISPLAY_CATALOG_REJECTED,

    /** The selected opaque Display ID was not in the retained fresh catalog. */
    SCREEN_UNAVAILABLE,

    /** The Host rejected dormant successor preparation. */
    PREPARE_REJECTED,

    /** The prepared successor Video configuration cannot be decoded locally. */
    VIDEO_UNSUPPORTED,

    /** The Host rejected the irreversible successor commit. */
    COMMIT_REJECTED,

    /** The prepared successor expired before commit completed. */
    EXPIRED,

    /** A local replacement receiver or control send rejected bounded ownership. */
    LOCAL_TRANSACTION_REJECTED,

    /** A replacement event contradicted current transaction ownership. */
    PROTOCOL_FAILED,
}

/**
 * Stable failure categories for an explicit direct-display launch.
 */
internal enum class DirectDisplayStreamFailure {
    /** The paired Host disappeared from durable security state. */
    UNKNOWN_HOST,

    /** Another owner still reserves this Host. */
    ALREADY_ACTIVE,

    /** The process-wide Streaming-session budget is exhausted. */
    AT_CAPACITY,

    /** Runtime construction or connection start failed. */
    FAILED_TO_START,

    /** The promoted authenticated connection failed. */
    CONNECTION_FAILED,

    /** The promoted authenticated connection closed unexpectedly. */
    CONNECTION_CLOSED,

    /** The exact picker revision is no longer current. */
    SCREEN_CATALOG_CHANGED,

    /** The exact opaque Display ID no longer exists. */
    SCREEN_UNAVAILABLE,

    /** The Host rejected GET_DISPLAY_LIST. */
    DISPLAY_CATALOG_REJECTED,

    /** The Host rejected START_SESSION. */
    START_SESSION_REJECTED,

    /** The Host rejected SESSION_READY. */
    SESSION_READY_REJECTED,

    /** A required request could not enter the bounded local send queue. */
    LOCAL_REQUEST_REJECTED,

    /** A typed event violated attempt, generation, or correlation ownership. */
    PROTOCOL_FAILED,

    /** The negotiated video configuration could not initialize the decoder. */
    VIDEO_DECODER_FAILED,

    /** The bounded Video pipeline rejected a complete access unit. */
    VIDEO_PIPELINE_FAILED,

    /** Android could not initialize or continue the negotiated AudioTrack. */
    AUDIO_PLAYBACK_FAILED,

    /** The bounded Audio pipeline rejected a negotiated PCM block. */
    AUDIO_PIPELINE_FAILED,

    /** No decoded selected-screen frame reached the Surface queue after one fresh-IDR attempt. */
    VIDEO_START_TIMEOUT,
}

/**
 * Schedules one non-inline direct-stream timeout and returns its cancellation owner.
 *
 * <p>Implementations must never invoke [action] before [schedule] returns. Closing the returned
 * owner must be non-blocking, idempotent, and must not invoke [action].
 */
internal fun interface DirectDisplayStreamTimeoutScheduler {
    /**
     * Schedule one action.
     *
     * @param delayMillis Positive delay in milliseconds.
     * @param action Action invoked at most once after the delay.
     * @return Cancellation owner, or `null` when the action could not be scheduled.
     */
    fun schedule(
        delayMillis: Long,
        action: () -> Unit,
    ): Closeable?
}

/**
 * Android-free ownership boundary from the direct-session controller to one decoder pipeline.
 *
 * <p>[submitAccessUnit] takes ownership for every return value. Implementations must overwrite a
 * rejected array before returning and an accepted array after its final codec use.
 */
internal interface DirectDisplayVideoConsumer {
    fun cursorUpdated(update: RemoteCursorUpdate) {}

    /**
     * Largest complete encoded access unit this exact consumer can retain.
     *
     * <p>This is the single source for the SESSION_READY receive ceiling.
     */
    val maximumAccessUnitBytes: Int

    /** Identify the receive epoch for optional frame diagnostics before the codec starts. */
    fun bindFrameTrace(generation: Long, wireId: Long) {}

    /**
     * Freeze the exact accepted Host Video configuration before SESSION_READY is sent.
     *
     * @param configuration Strict successful START_SESSION proposal.
     * @return Exact decoder configuration result.
     */
    fun configure(configuration: AcceptedVideoConfiguration): DirectDisplayVideoConfigureResult

    /**
     * Validate and retain a dormant successor without disturbing active decoding.
     *
     * @param configuration Successful replacement preparation Video proposal.
     * @return Exact preparation outcome.
     */
    fun prepareReplacement(configuration: AcceptedVideoConfiguration): DirectDisplayVideoReplacementPrepareResult

    /**
     * Queue the single-decoder cold handoff after the Host commits the successor.
     *
     * @return Exact local commit outcome.
     */
    fun commitReplacement(): DirectDisplayVideoReplacementCommitResult

    /**
     * Forget a dormant successor after replacement rollback.
     *
     * @return Whether a successor was prepared.
     */
    fun cancelReplacement(): Boolean

    /**
     * Transfer one complete Annex-B access unit.
     *
     * @param accessUnit Independently owned complete access unit.
     * @param frameId Nonzero protocol frame identifier.
     * @param keyFrame Whether the frame is independently decodable.
     * @param codecConfigurationGeneration Exact active configuration generation.
     * @return Exact bounded admission result.
     */
    fun submitAccessUnit(
        accessUnit: ByteArray,
        frameId: Long,
        keyFrame: Boolean,
        codecConfigurationGeneration: Long,
    ): DirectDisplayVideoSubmitResult
}

/**
 * Immutable Activity presentation for one direct-display attempt.
 *
 * @property state Current lifecycle state.
 * @property screenLabel Presentation-only label from the newly verified catalog.
 * @property onDemandDisplay Whether the active screen uses the client's native display mode.
 * @property failure Stable failure when [state] is [DirectDisplayStreamState.FAILED].
 * @property protocolStatus Defined Host status for a rejected request.
 * @property transportFailure Sanitized runtime failure for a failed connection.
 * @property acceptedVideo Successful Host proposal retained after START_SESSION.
 * @property sessionReady Exact confirmed identifiers and packet limits after SESSION_READY.
 * @property replacementState Current nonterminal in-connection replacement state.
 * @property replacementScreens Fresh explicit screen choices retained only for this connection.
 * @property replacementScreenLabel Presentation label of the selected successor, when any.
 * @property replacementFailure Last nonterminal replacement failure, when one occurred.
 * @property replacementProtocolStatus Defined Host status for a rejected replacement request.
 */
internal data class DirectDisplayStreamModel(
    val state: DirectDisplayStreamState,
    val screenLabel: String? = null,
    val onDemandDisplay: Boolean = false,
    val failure: DirectDisplayStreamFailure? = null,
    val protocolStatus: ProtocolV1FailureStatus? = null,
    val transportFailure: StreamingConnectionFailure? = null,
    val acceptedVideo: AcceptedVideoConfiguration? = null,
    val sessionReady: SessionReadyRequest? = null,
    val replacementState: DirectDisplayReplacementState =
        DirectDisplayReplacementState.IDLE,
    val replacementScreens: List<QuicDisplayTarget> = emptyList(),
    val replacementScreenLabel: String? = null,
    val replacementFailure: DirectDisplayReplacementFailure? = null,
    val replacementProtocolStatus: ProtocolV1FailureStatus? = null,
    val viewPointerSupported: Boolean = false,
)

/**
 * User Video preferences for the direct-session media profile.
 *
 * HEVC-capable clients can request Main before H.264. Both use SDR 4:2:0.
 *
 * @property width Requested encoded width.
 * @property height Requested encoded height.
 * @property frameRateNumerator Reduced positive frame-rate numerator.
 * @property frameRateDenominator Reduced positive frame-rate denominator.
 * @property bitrateKbps Requested Video bitrate ceiling.
 */
internal data class ClientDisplayMode(val width: Int, val height: Int, val refreshHz: Float)

internal data class DirectDisplayVideoPreferences(
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val bitrateKbps: Long,
    val preferHevc: Boolean = false,
    val clientMode: ClientDisplayMode? = null,
    val hdr10Supported: Boolean = false,
) {
    init {
        require(width in StartSessionRequest.VIDEO_WIDTH_MIN..StartSessionRequest.VIDEO_WIDTH_MAX) {
            "width is outside the direct-session protocol range"
        }
        require(height in StartSessionRequest.VIDEO_HEIGHT_MIN..StartSessionRequest.VIDEO_HEIGHT_MAX) {
            "height is outside the direct-session protocol range"
        }
        require(
            frameRateNumerator in 1..StartSessionRequest.UNSIGNED_INT_MAX &&
                frameRateDenominator in 1..StartSessionRequest.UNSIGNED_INT_MAX &&
                directGreatestCommonDivisor(
                    frameRateNumerator,
                    frameRateDenominator,
                ) == 1L,
        ) {
            "frame rate must be a reduced positive unsigned 32-bit rational"
        }
        require(bitrateKbps in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
            "bitrateKbps must be a nonzero unsigned 32-bit value"
        }
    }

    /**
     * Construct the strict Video selection in START_SESSION for one exact launch target.
     *
     * @param target Exact picker handoff whose identity was freshly revalidated.
     * @return Immutable typed request.
     */
    fun createStartRequest(target: DirectDisplayLaunchTarget, onDemand: Boolean = false, hdrEnabled: Boolean = false): StartSessionRequest {
        val useHdr = hdr10Supported && hdrEnabled
        val mode = if (onDemand) requireNotNull(clientMode) { "Virtual display needs the client display mode" } else null
        val rate = mode?.let { frameRateRational(it.refreshHz) }
        val displayId = target.copyDisplayId()
        return try {
            StartSessionRequest(
                displayId,
                requireNotNull(target.catalogRevision),
                mode?.width ?: width,
                mode?.height ?: height,
                rate?.first ?: frameRateNumerator,
                rate?.second ?: frameRateDenominator,
                bitrateKbps,
                when {
                    useHdr -> listOf(QuicVideoCodec.HEVC)
                    preferHevc -> listOf(QuicVideoCodec.HEVC, QuicVideoCodec.H264)
                    else -> listOf(QuicVideoCodec.H264)
                },
                if (useHdr) QuicVideoDynamicRange.HDR10 else QuicVideoDynamicRange.SDR,
                QuicVideoChroma.YUV420,
            )
        } finally {
            Arrays.fill(displayId, 0.toByte())
        }
    }

    companion object {
        /**
         * Convert a finite positive frames-per-second preference to a reduced milliframe rational.
         *
         * @param framesPerSecond User preference.
         * @return Reduced numerator and denominator.
         */
        fun frameRateRational(framesPerSecond: Float): Pair<Long, Long> {
            require(framesPerSecond.isFinite() && framesPerSecond > 0.0f) {
                "framesPerSecond must be finite and positive"
            }
            val scaled = (framesPerSecond.toDouble() * FRAME_RATE_SCALE).roundToLong()
            require(scaled in 1..StartSessionRequest.UNSIGNED_INT_MAX) {
                "framesPerSecond is outside the protocol range"
            }
            val divisor = directGreatestCommonDivisor(scaled, FRAME_RATE_SCALE)
            return Pair(scaled / divisor, FRAME_RATE_SCALE / divisor)
        }

        /** Milliframe precision retained from the existing Artemis preference model. */
        private const val FRAME_RATE_SCALE = 1_000L
    }
}

/**
 * Android-free state machine for reconnecting and starting one explicitly selected screen.
 *
 * <p>The picker connection is never reused. This controller resolves the Host again by its
 * durable cryptographic ID and matches the display ID in a fresh catalog. An explicit picker
 * handoff also checks its revision. A reconnect uses the fresh revision of the last presented display.
 *
 * @param gateway Runtime boundary that resolves only durable Host IDs.
 * @param target Minimal picker handoff.
 * @param videoPreferences Validated user Video preferences.
 * @param videoConsumer Bounded decoder pipeline owned by the Activity.
 * @param timeoutScheduler Lifecycle-bound scheduler for first-frame recovery and failure.
 * @param onDisplayPresented Receives the resume target after the first frame of each display.
 * @param onModelChanged Observer for immutable state transitions.
 */
internal class DirectDisplayStreamController(
    private val gateway: PairedQuicHostsGateway,
    private val target: DirectDisplayLaunchTarget,
    private val videoPreferences: DirectDisplayVideoPreferences,
    private val videoConsumer: DirectDisplayVideoConsumer,
    private val audioConsumer: DirectDisplayAudioSink,
    private val timeoutScheduler: DirectDisplayStreamTimeoutScheduler,
    private val onDisplayPresented: (DirectDisplayLaunchTarget) -> Unit = {},
    private val onModelChanged: (DirectDisplayStreamModel) -> Unit,
) : Closeable {
    private val lock = Any()
    private val publicationLock = Any()
    private var activeTarget = target
    private var reconnectTarget = target
    private var closed = false
    private var attempt = 0L
    private var nextAttempt = 1L
    private var handle: StreamingSessionHandle? = null
    private var readyGeneration: Long? = null
    private var negotiatedCapabilityBits: Long? = null
    private var catalogRequestPending = false
    private var catalogCorrelationId: Long? = null
    private var deferredCatalogEvent: StreamingSessionEvent? = null
    private var startRequestPending = false
    private var startCorrelationId: Long? = null
    private var activeStartRequest: StartSessionRequest? = null
    private var deferredStartEvent: StreamingSessionEvent? = null
    private var decoderConfigurationPending = false
    private var deferredDecoderConfiguration: AcceptedVideoConfiguration? = null
    private var decoderConfigurationReady = false
    private var audioNegotiated = false
    private var audioStartPending = false
    private var audioSinkStartAccepted = false
    private var audioSinkPlaybackReady = false
    private var sessionReadyPending = false
    private var sessionReadyCorrelationId: Long? = null
    private var pendingCursor: RemoteCursorUpdate? = null
    private var publishedCursorWire = 0L
    private var activeSessionReadyRequest: SessionReadyRequest? = null
    private var deferredSessionReadyEvent: StreamingSessionEvent? = null
    private var replacementCatalogRequestPending = false
    private var replacementCatalogCorrelationId: Long? = null
    private var deferredReplacementCatalogEvent: StreamingSessionEvent? = null
    private var replacementCatalogRevision: Long? = null
    private var replacementPrepareRequestPending = false
    private var replacementPrepareCorrelationId: Long? = null
    private var replacementStartRequest: StartSessionRequest? = null
    private var deferredReplacementPrepareEvent: StreamingSessionEvent? = null
    private var replacementPreparation: PrepareSessionReplacementResponse? = null
    private var replacementReadyRequest: SessionReadyRequest? = null
    private var replacementCommitRequestPending = false
    private var replacementCommitCorrelationId: Long? = null
    private var deferredReplacementCommitEvent: StreamingSessionEvent? = null
    private var replacementCancelRequestPending = false
    private var replacementCancelCorrelationId: Long? = null
    private var deferredReplacementCancelEvent: StreamingSessionEvent? = null
    private var replacementVideoPrepared = false
    private var replacementMediaCommitPending = false
    private var deferredReplacementDecoderConfiguration: AcceptedVideoConfiguration? = null
    private var replacementDisplay: QuicDisplayTarget? = null
    private var replacementTarget: DirectDisplayLaunchTarget? = null
    private var replacementRollbackFailure: DirectDisplayReplacementFailure? = null
    private var replacementRollbackStatus: ProtocolV1FailureStatus? = null
    private var firstFrameWatchdogToken = 0L
    private var nextFirstFrameWatchdogToken = 1L
    private var firstFrameWatchdogStage = FirstFrameWatchdogStage.NONE
    private var firstFrameWatchdogTask: Closeable? = null
    private val deferredHostPings = ArrayDeque<StreamingSessionEvent.HostPingRequest>()
    private var currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)

    init {
        require(
            videoConsumer.maximumAccessUnitBytes in
                SessionReadyRequest.MINIMUM_VIDEO_ACCESS_UNIT_BYTES..SessionReadyRequest.MAXIMUM_VIDEO_ACCESS_UNIT_BYTES,
        ) {
            "videoConsumer maximumAccessUnitBytes is outside the protocol range"
        }
    }

    /**
     * Return the most recent immutable state.
     */
    val model: DirectDisplayStreamModel
        get() =
            synchronized(lock) {
                currentModel
            }

    /**
     * Load a fresh Display Catalog without interrupting the active stream.
     *
     * <p>The predecessor remains fully active while the user chooses a screen. Repeated requests
     * refresh an already visible picker only when no replacement transaction is in flight.
     *
     * @return Whether one bounded catalog request was reserved.
     */
    fun loadReplacementScreens(): Boolean {
        val send: ReplacementCatalogSend
        val published: DirectDisplayStreamModel
        synchronized(lock) {
            val currentHandle = handle
            val generation = readyGeneration
            if (
                closed ||
                currentModel.state != DirectDisplayStreamState.STREAMING ||
                currentHandle == null ||
                generation == null ||
                currentModel.replacementState !in
                setOf(
                    DirectDisplayReplacementState.IDLE,
                    DirectDisplayReplacementState.CHOOSING_SCREEN,
                )
            ) {
                return false
            }
            clearReplacementTransactionLocked(clearCatalog = true)
            replacementCatalogRequestPending = true
            currentModel =
                currentModel.copy(
                    replacementState = DirectDisplayReplacementState.LOADING_SCREENS,
                    replacementScreens = emptyList(),
                    replacementScreenLabel = null,
                    replacementFailure = null,
                    replacementProtocolStatus = null,
                )
            published = currentModel
            send = ReplacementCatalogSend(attempt, currentHandle, generation)
        }
        publishIfCurrent(published)
        queueReplacementCatalogRequest(send)
        return true
    }

    /**
     * Close the in-stream picker without changing the active screen.
     *
     * @return Whether visible fresh choices were dismissed.
     */
    fun dismissReplacementScreens(): Boolean {
        val published: DirectDisplayStreamModel
        synchronized(lock) {
            if (
                closed ||
                currentModel.state != DirectDisplayStreamState.STREAMING ||
                currentModel.replacementState != DirectDisplayReplacementState.CHOOSING_SCREEN
            ) {
                return false
            }
            clearReplacementTransactionLocked(clearCatalog = true)
            currentModel =
                currentModel.copy(
                    replacementState = DirectDisplayReplacementState.IDLE,
                    replacementScreens = emptyList(),
                    replacementScreenLabel = null,
                )
            published = currentModel
        }
        publishIfCurrent(published)
        return true
    }

    /**
     * Return whether one opaque Display ID identifies the currently streaming screen.
     *
     * @param displayId Candidate exact Display ID.
     * @return Constant-time identity result while a direct session is active.
     */
    fun isActiveScreen(displayId: ByteArray): Boolean =
        synchronized(lock) {
            if (
                closed ||
                currentModel.state !in
                setOf(
                    DirectDisplayStreamState.WAITING_FOR_VIDEO,
                    DirectDisplayStreamState.STREAMING,
                )
            ) {
                false
            } else {
                val activeId = activeTarget.copyDisplayId()
                try {
                    MessageDigest.isEqual(activeId, displayId)
                } finally {
                    Arrays.fill(activeId, 0.toByte())
                }
            }
        }

    /**
     * Prepare the exact screen selected from the most recent in-connection catalog.
     *
     * @param displayId Exact opaque ID copied from one [DirectDisplayStreamModel.replacementScreens]
     * choice.
     * @param clientMode Oriented physical display mode at the time of selection.
     * @return Whether dormant successor preparation was reserved.
     */
    fun replaceScreen(displayId: ByteArray, clientMode: ClientDisplayMode? = null): Boolean {
        val send: ReplacementPrepareSend
        val published: DirectDisplayStreamModel
        synchronized(lock) {
            val currentHandle = handle
            val generation = readyGeneration
            val revision = replacementCatalogRevision
            if (
                closed ||
                currentModel.state != DirectDisplayStreamState.STREAMING ||
                currentModel.replacementState != DirectDisplayReplacementState.CHOOSING_SCREEN ||
                currentHandle == null ||
                generation == null ||
                revision == null
            ) {
                return false
            }
            val selected =
                currentModel.replacementScreens.firstOrNull { screen ->
                    exactDisplayIdMatches(screen, displayId)
                } ?: return false
            if (exactDisplayMatches(activeTarget, selected) || (selected.onDemand && clientMode == null)) {
                return false
            }
            val selectedId = selected.copyDisplayId()
            val successorTarget =
                try {
                    DirectDisplayLaunchTarget(target.hostId, selectedId, revision)
                } finally {
                    Arrays.fill(selectedId, 0.toByte())
                }
            val request = videoPreferences.copy(clientMode = clientMode)
                .createStartRequest(successorTarget, selected.onDemand, selected.hdrEnabled)
            replacementStartRequest = request
            replacementTarget = successorTarget
            replacementDisplay = selected
            replacementPrepareRequestPending = true
            currentModel =
                currentModel.copy(
                    replacementState = DirectDisplayReplacementState.PREPARING_SESSION,
                    replacementScreens = emptyList(),
                    replacementScreenLabel = selected.label,
                    replacementFailure = null,
                    replacementProtocolStatus = null,
                )
            published = currentModel
            send = ReplacementPrepareSend(attempt, currentHandle, generation, request)
        }
        publishIfCurrent(published)
        queueReplacementPreparation(send)
        return true
    }

    /**
     * Start a new exact-screen attempt.
     *
     * <p>Any stopped or failed attempt may be retried. An already active attempt is left intact.
     *
     * @return Whether a new attempt was started.
     */
    fun start(): Boolean {
        val oldHandle: StreamingSessionHandle?
        val startAttempt: Long
        val connecting: DirectDisplayStreamModel
        synchronized(lock) {
            if (closed ||
                currentModel.state !in
                setOf(
                    DirectDisplayStreamState.STOPPED,
                    DirectDisplayStreamState.FAILED,
                )
            ) {
                return false
            }
            oldHandle = handle
            handle = null
            clearTransactionStateLocked()
            activeTarget = reconnectTarget
            startAttempt = allocateAttemptLocked()
            attempt = startAttempt
            currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.CONNECTING)
            connecting = currentModel
        }
        closeHandle(oldHandle)
        publishIfCurrent(connecting)

        val hostId = target.copyHostId()
        val result =
            try {
                gateway.startStreamingSessionForPairedHost(
                    hostId,
                    StreamingSessionListener { event ->
                        onStreamingEvent(startAttempt, event)
                    },
                )
            } catch (_: RuntimeException) {
                StreamingSessionStartResult.FailedToStart
            } finally {
                Arrays.fill(hostId, 0.toByte())
            }
        acceptStartResult(startAttempt, result)
        return true
    }

    /**
     * Stop the current attempt and synchronously release its Host reservation.
     */
    fun stop() {
        val detached: StreamingSessionHandle?
        val stopped: DirectDisplayStreamModel
        val cancelPreparedVideo: Boolean
        synchronized(lock) {
            if (closed || currentModel.state == DirectDisplayStreamState.STOPPED) {
                return
            }
            attempt = allocateAttemptLocked()
            detached = handle
            handle = null
            cancelPreparedVideo = replacementVideoPrepared
            clearTransactionStateLocked()
            currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)
            stopped = currentModel
        }
        if (cancelPreparedVideo) {
            videoConsumer.cancelReplacement()
        }
        closeHandle(detached)
        publishIfCurrent(stopped)
    }

    /**
     * Permanently stop this controller and synchronously release its runtime handle.
     */
    override fun close() {
        val detached: StreamingSessionHandle?
        val cancelPreparedVideo: Boolean
        synchronized(lock) {
            if (closed) {
                return
            }
            closed = true
            attempt = allocateAttemptLocked()
            detached = handle
            handle = null
            cancelPreparedVideo = replacementVideoPrepared
            clearTransactionStateLocked()
            currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)
        }
        if (cancelPreparedVideo) {
            videoConsumer.cancelReplacement()
        }
        closeHandle(detached)
    }

    /**
     * Retain a started handle and continue a READY event that raced the synchronous start return.
     *
     * @param startAttempt Exact attempt passed to the runtime listener.
     * @param result Typed synchronous runtime disposition.
     */
    private fun acceptStartResult(
        startAttempt: Long,
        result: StreamingSessionStartResult,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var catalogSend: CatalogSend? = null
        var pings: List<StreamingSessionEvent.HostPingRequest> = emptyList()
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(startAttempt)) {
                if (result is StreamingSessionStartResult.Started) {
                    handleToClose = result.handle
                }
            } else {
                when (result) {
                    is StreamingSessionStartResult.Started -> {
                        handle = result.handle
                        catalogSend = reserveCatalogSendLocked(startAttempt)
                        pings = deferredHostPings.toList()
                        deferredHostPings.clear()
                    }

                    StreamingSessionStartResult.UnknownHost -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.UNKNOWN_HOST,
                            )
                        published = currentModel
                    }

                    StreamingSessionStartResult.AlreadyActive -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.ALREADY_ACTIVE,
                            )
                        published = currentModel
                    }

                    StreamingSessionStartResult.AtCapacity -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.AT_CAPACITY,
                            )
                        published = currentModel
                    }

                    StreamingSessionStartResult.FailedToStart -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.FAILED_TO_START,
                            )
                        published = currentModel
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        catalogSend?.let(::queueCatalogRequest)
        for (ping in pings) {
            echoHostPing(startAttempt, ping)
        }
    }

    /**
     * Process one ordered event from the exact runtime listener.
     *
     * @param eventAttempt Attempt captured when the listener was created.
     * @param event Typed runtime event.
     */
    private fun onStreamingEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        when (event) {
            is StreamingSessionEvent.StateChanged -> {
                handleStateChanged(eventAttempt, event)
            }

            is StreamingSessionEvent.DisplayCatalogReceived,
            is StreamingSessionEvent.DisplayCatalogRequestFailed,
            -> {
                handleAnyCatalogEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.StartSessionSucceeded,
            is StreamingSessionEvent.StartSessionRequestFailed,
            -> {
                handleStartSessionEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReadySucceeded,
            is StreamingSessionEvent.SessionReadyRequestFailed,
            -> {
                handleSessionReadyEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReplacementPrepared,
            is StreamingSessionEvent.SessionReplacementPrepareRequestFailed,
            -> {
                handleReplacementPreparationEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReplacementCommitted,
            is StreamingSessionEvent.SessionReplacementCommitRequestFailed,
            -> {
                handleReplacementCommitEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReplacementCancelled,
            is StreamingSessionEvent.SessionReplacementCancelRequestFailed,
            -> {
                handleReplacementCancelEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReplacementFailedLocally,
            is StreamingSessionEvent.SessionReplacementExpired,
            -> {
                handleReplacementRollbackEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.SessionReplacementInputReady,
            -> {
                handleReplacementInputReady(eventAttempt, event)
            }

            is StreamingSessionEvent.RequestIdrSucceeded,
            is StreamingSessionEvent.RequestIdrRequestFailed,
            -> {
                handleVideoRecoveryEvent(eventAttempt, event)
            }

            is StreamingSessionEvent.HostPingRequest -> {
                handleHostPing(eventAttempt, event)
            }

            is StreamingSessionEvent.CursorUpdated -> {
                synchronized(publicationLock) {
                    val cursor = event.cursor
                    val forward = synchronized(lock) {
                        if (closed || eventAttempt != attempt || event.generation != readyGeneration) return
                        val active = cursor.wireId == currentModel.sessionReady?.sessionWireId
                        if (active && publishedCursorWire == cursor.wireId) {
                            true
                        } else {
                            if (active || cursor.wireId == activeSessionReadyRequest?.sessionWireId ||
                                cursor.wireId == replacementReadyRequest?.sessionWireId
                            ) {
                                val earlier = pendingCursor?.takeIf { it.wireId == cursor.wireId }
                                pendingCursor = cursor.withShape(cursor.shape ?: earlier?.shape)
                            }
                            false
                        }
                    }
                    if (forward) videoConsumer.cursorUpdated(cursor)
                }
            }

            is StreamingSessionEvent.VideoAccessUnit -> {
                handleVideoAccessUnit(eventAttempt, event)
            }

            is StreamingSessionEvent.AudioPcmBlock -> {
                handleAudioPcmBlock(eventAttempt, event)
            }

            is StreamingSessionEvent.HostInfoUpdated,
            is StreamingSessionEvent.ControlData,
            -> {
                Unit
            }
        }
    }

    /** Route a Display Catalog result to initial launch or the in-stream picker owner. */
    private fun handleAnyCatalogEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        val replacementOwnsEvent =
            synchronized(lock) {
                isCurrentLocked(eventAttempt) &&
                    currentModel.replacementState ==
                    DirectDisplayReplacementState.LOADING_SCREENS &&
                    (
                        replacementCatalogRequestPending ||
                            replacementCatalogCorrelationId != null
                    )
            }
        if (replacementOwnsEvent) {
            handleReplacementCatalogEvent(eventAttempt, event)
        } else {
            handleCatalogEvent(eventAttempt, event)
        }
    }

    /** Send the in-stream GET_DISPLAY_LIST and reconcile a response racing the return. */
    private fun queueReplacementCatalogRequest(send: ReplacementCatalogSend) {
        val correlationId =
            try {
                send.handle.sendGetDisplayListRequest()
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !replacementCatalogRequestPending ||
                currentModel.replacementState !=
                DirectDisplayReplacementState.LOADING_SCREENS
            ) {
                return
            }
            replacementCatalogRequestPending = false
            if (correlationId == null) {
                finishReplacementFailureLocked(
                    DirectDisplayReplacementFailure.LOCAL_REQUEST_REJECTED,
                )
                published = currentModel
            } else {
                replacementCatalogCorrelationId = correlationId
                val deferred = deferredReplacementCatalogEvent
                deferredReplacementCatalogEvent = null
                if (deferred != null) {
                    handleToClose = processReplacementCatalogEventLocked(deferred)
                    published = currentModel
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /** Defer or apply one correlated in-stream Display Catalog result. */
    private fun handleReplacementCatalogEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (replacementCatalogRequestPending &&
                replacementCatalogCorrelationId == null
            ) {
                if (deferredReplacementCatalogEvent == null) {
                    deferredReplacementCatalogEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                handleToClose = processReplacementCatalogEventLocked(event)
                published = currentModel
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /** Validate and retain one fresh in-stream Display Catalog. */
    private fun processReplacementCatalogEventLocked(event: StreamingSessionEvent): StreamingSessionHandle? {
        val generation = readyGeneration
        val correlationId = replacementCatalogCorrelationId
        if (
            generation == null ||
            correlationId == null ||
            handle == null ||
            currentModel.state != DirectDisplayStreamState.STREAMING ||
            currentModel.replacementState != DirectDisplayReplacementState.LOADING_SCREENS
        ) {
            return failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
        }
        return when (event) {
            is StreamingSessionEvent.DisplayCatalogRequestFailed -> {
                if (
                    event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.correlationId != correlationId
                ) {
                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    finishReplacementFailureLocked(
                        DirectDisplayReplacementFailure.DISPLAY_CATALOG_REJECTED,
                        event.status,
                    )
                    null
                }
            }

            is StreamingSessionEvent.DisplayCatalogReceived -> {
                if (
                    event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.snapshot.correlationId != correlationId
                ) {
                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    replacementCatalogRequestPending = false
                    replacementCatalogCorrelationId = null
                    replacementCatalogRevision = event.snapshot.catalogRevision
                    currentModel =
                        currentModel.copy(
                            replacementState =
                                DirectDisplayReplacementState.CHOOSING_SCREEN,
                            replacementScreens = event.snapshot.displays,
                            replacementFailure = null,
                            replacementProtocolStatus = null,
                        )
                    null
                }
            }

            else -> {
                failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            }
        }
    }

    /** Submit PREPARE_SESSION_REPLACEMENT and reconcile an inline result. */
    private fun queueReplacementPreparation(send: ReplacementPrepareSend) {
        val correlationId =
            try {
                send.handle.prepareSessionReplacement(send.request)
            } catch (_: RuntimeException) {
                null
            }
        var deferred: StreamingSessionEvent? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !replacementPrepareRequestPending ||
                replacementStartRequest !== send.request ||
                currentModel.replacementState !=
                DirectDisplayReplacementState.PREPARING_SESSION
            ) {
                return
            }
            replacementPrepareRequestPending = false
            if (correlationId == null) {
                finishReplacementFailureLocked(
                    DirectDisplayReplacementFailure.LOCAL_REQUEST_REJECTED,
                )
                published = currentModel
            } else {
                replacementPrepareCorrelationId = correlationId
                deferred = deferredReplacementPrepareEvent
                deferredReplacementPrepareEvent = null
            }
        }
        published?.let(::publishIfCurrent)
        deferred?.let {
            if (it is StreamingSessionEvent.SessionReplacementFailedLocally) {
                handleReplacementRollbackEvent(send.attempt, it)
            } else {
                handleReplacementPreparationEvent(send.attempt, it)
            }
        }
    }

    /** Validate PREPARE_SESSION_REPLACEMENT and reserve local decoder preparation. */
    private fun handleReplacementPreparationEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var reservation: ReplacementMediaPrepare? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (replacementPrepareRequestPending &&
                replacementPrepareCorrelationId == null
            ) {
                if (deferredReplacementPrepareEvent == null) {
                    deferredReplacementPrepareEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                val generation = readyGeneration
                val correlationId = replacementPrepareCorrelationId
                val request = replacementStartRequest
                val currentHandle = handle
                if (
                    generation == null ||
                    correlationId == null ||
                    request == null ||
                    currentHandle == null ||
                    currentModel.state != DirectDisplayStreamState.STREAMING ||
                    currentModel.replacementState !=
                    DirectDisplayReplacementState.PREPARING_SESSION
                ) {
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                } else {
                    when (event) {
                        is StreamingSessionEvent.SessionReplacementPrepareRequestFailed -> {
                            if (
                                event.hostId != target.hostId ||
                                event.generation != generation ||
                                event.request !== request ||
                                event.correlationId != correlationId
                            ) {
                                handleToClose =
                                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                            } else {
                                finishReplacementFailureLocked(
                                    DirectDisplayReplacementFailure.PREPARE_REJECTED,
                                    event.status,
                                )
                            }
                            published = currentModel
                        }

                        is StreamingSessionEvent.SessionReplacementPrepared -> {
                            if (
                                event.hostId != target.hostId ||
                                event.generation != generation ||
                                event.request !== request ||
                                event.response.correlationId != correlationId ||
                                !request.accepts(event.response.successor)
                            ) {
                                handleToClose =
                                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                                published = currentModel
                            } else {
                                replacementPrepareCorrelationId = null
                                replacementPreparation = event.response
                                val ready = createReadyRequest(event.response.successor)
                                replacementReadyRequest = ready
                                reservation =
                                    ReplacementMediaPrepare(
                                        eventAttempt,
                                        currentHandle,
                                        generation,
                                        event.response,
                                        ready,
                                    )
                            }
                        }

                        else -> {
                            handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                            published = currentModel
                        }
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        reservation?.let(::prepareReplacementMedia)
    }

    /** Validate the prepared Video proposal locally before crossing the Host commit boundary. */
    private fun prepareReplacementMedia(reservation: ReplacementMediaPrepare) {
        val result =
            try {
                videoConsumer.prepareReplacement(reservation.preparation.successor.video)
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                DirectDisplayVideoReplacementPrepareResult.CLOSED
            }
        var handleToClose: StreamingSessionHandle? = null
        var commit: ReplacementCommitSend? = null
        var cancel: ReplacementCancelSend? = null
        var published: DirectDisplayStreamModel? = null
        var cancelStalePreparation = false
        var reservationCurrent = true
        synchronized(lock) {
            if (!matchesLocked(
                    reservation.attempt,
                    reservation.handle,
                    reservation.generation,
                ) ||
                replacementPreparation !== reservation.preparation ||
                replacementReadyRequest !== reservation.ready ||
                currentModel.replacementState !=
                DirectDisplayReplacementState.PREPARING_SESSION
            ) {
                cancelStalePreparation =
                    result == DirectDisplayVideoReplacementPrepareResult.PREPARED ||
                    result == DirectDisplayVideoReplacementPrepareResult.UNCHANGED
                reservationCurrent = false
            } else {
                when (result) {
                    DirectDisplayVideoReplacementPrepareResult.PREPARED,
                    DirectDisplayVideoReplacementPrepareResult.UNCHANGED,
                    -> {
                        replacementVideoPrepared = true
                        replacementCommitRequestPending = true
                        currentModel =
                            currentModel.copy(
                                replacementState =
                                    DirectDisplayReplacementState.COMMITTING_SESSION,
                            )
                        published = currentModel
                        commit =
                            ReplacementCommitSend(
                                reservation.attempt,
                                reservation.handle,
                                reservation.generation,
                                reservation.preparation,
                                reservation.ready,
                            )
                    }

                    DirectDisplayVideoReplacementPrepareResult.UNSUPPORTED -> {
                        replacementRollbackFailure =
                            DirectDisplayReplacementFailure.VIDEO_UNSUPPORTED
                        replacementCancelRequestPending = true
                        currentModel =
                            currentModel.copy(
                                replacementState =
                                    DirectDisplayReplacementState.CANCELLING_SESSION,
                            )
                        published = currentModel
                        cancel =
                            ReplacementCancelSend(
                                reservation.attempt,
                                reservation.handle,
                                reservation.generation,
                                reservation.preparation,
                            )
                    }

                    DirectDisplayVideoReplacementPrepareResult.CONFLICT,
                    DirectDisplayVideoReplacementPrepareResult.CLOSED,
                    -> {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.VIDEO_DECODER_FAILED)
                        published = currentModel
                    }
                }
            }
        }
        if (cancelStalePreparation) {
            videoConsumer.cancelReplacement()
        }
        if (!reservationCurrent) {
            return
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        commit?.let(::queueReplacementCommit)
        cancel?.let(::queueReplacementCancellation)
    }

    /** Submit COMMIT_SESSION_REPLACEMENT after local decoder validation. */
    private fun queueReplacementCommit(send: ReplacementCommitSend) {
        val correlationId =
            try {
                send.handle.commitSessionReplacement(send.ready)
            } catch (_: RuntimeException) {
                null
            }
        var deferred: StreamingSessionEvent? = null
        var cancel: ReplacementCancelSend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !replacementCommitRequestPending ||
                replacementPreparation !== send.preparation ||
                replacementReadyRequest !== send.ready ||
                currentModel.replacementState !=
                DirectDisplayReplacementState.COMMITTING_SESSION
            ) {
                return
            }
            replacementCommitRequestPending = false
            if (correlationId == null) {
                replacementRollbackFailure =
                    DirectDisplayReplacementFailure.LOCAL_REQUEST_REJECTED
                replacementCancelRequestPending = true
                currentModel =
                    currentModel.copy(
                        replacementState =
                            DirectDisplayReplacementState.CANCELLING_SESSION,
                    )
                published = currentModel
                cancel =
                    ReplacementCancelSend(
                        send.attempt,
                        send.handle,
                        send.generation,
                        send.preparation,
                    )
            } else {
                replacementCommitCorrelationId = correlationId
                deferred = deferredReplacementCommitEvent
                deferredReplacementCommitEvent = null
            }
        }
        published?.let(::publishIfCurrent)
        cancel?.let(::queueReplacementCancellation)
        deferred?.let {
            if (it is StreamingSessionEvent.SessionReplacementFailedLocally) {
                handleReplacementRollbackEvent(send.attempt, it)
            } else {
                handleReplacementCommitEvent(send.attempt, it)
            }
        }
    }

    /** Validate the Host commit result or begin predecessor-preserving rollback. */
    private fun handleReplacementCommitEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var localCommit: ReplacementMediaCommit? = null
        var cancel: ReplacementCancelSend? = null
        var cancelLocalVideo = false
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (replacementCommitRequestPending &&
                replacementCommitCorrelationId == null
            ) {
                if (deferredReplacementCommitEvent == null) {
                    deferredReplacementCommitEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                val generation = readyGeneration
                val preparation = replacementPreparation
                val ready = replacementReadyRequest
                val correlationId = replacementCommitCorrelationId
                val currentHandle = handle
                if (
                    generation == null ||
                    preparation == null ||
                    ready == null ||
                    correlationId == null ||
                    currentHandle == null ||
                    !replacementVideoPrepared ||
                    currentModel.state != DirectDisplayStreamState.STREAMING ||
                    currentModel.replacementState !=
                    DirectDisplayReplacementState.COMMITTING_SESSION
                ) {
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                } else {
                    when (event) {
                        is StreamingSessionEvent.SessionReplacementCommitRequestFailed -> {
                            if (
                                event.hostId != target.hostId ||
                                event.generation != generation ||
                                event.preparation !== preparation ||
                                event.request !== ready ||
                                event.correlationId != correlationId
                            ) {
                                handleToClose =
                                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                            } else {
                                replacementCommitCorrelationId = null
                                if (event.status == ProtocolV1FailureStatus.CONFLICT) {
                                    cancelLocalVideo = replacementVideoPrepared
                                    finishReplacementFailureLocked(
                                        DirectDisplayReplacementFailure.COMMIT_REJECTED,
                                        event.status,
                                    )
                                } else {
                                    replacementRollbackFailure =
                                        DirectDisplayReplacementFailure.COMMIT_REJECTED
                                    replacementRollbackStatus = event.status
                                    replacementCancelRequestPending = true
                                    currentModel =
                                        currentModel.copy(
                                            replacementState =
                                                DirectDisplayReplacementState.CANCELLING_SESSION,
                                        )
                                    cancel =
                                        ReplacementCancelSend(
                                            eventAttempt,
                                            currentHandle,
                                            generation,
                                            preparation,
                                        )
                                }
                            }
                            published = currentModel
                        }

                        is StreamingSessionEvent.SessionReplacementCommitted -> {
                            val activeReady = currentModel.sessionReady
                            if (
                                event.hostId != target.hostId ||
                                event.generation != generation ||
                                event.preparation !== preparation ||
                                event.request !== ready ||
                                event.correlationId != correlationId ||
                                activeReady == null ||
                                !activeReady.matches(event.predecessor) ||
                                currentModel.acceptedVideo !== event.predecessor.video
                            ) {
                                handleToClose =
                                    failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                                published = currentModel
                            } else {
                                replacementCommitCorrelationId = null
                                replacementMediaCommitPending = true
                                localCommit =
                                    ReplacementMediaCommit(
                                        eventAttempt,
                                        currentHandle,
                                        generation,
                                        preparation,
                                        ready,
                                    )
                            }
                        }

                        else -> {
                            handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                            published = currentModel
                        }
                    }
                }
            }
        }
        if (cancelLocalVideo) {
            videoConsumer.cancelReplacement()
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        cancel?.let(::queueReplacementCancellation)
        localCommit?.let(::commitReplacementMedia)
    }

    /** Install the successor decoder/audio boundary before allowing queued successor media. */
    private fun commitReplacementMedia(reservation: ReplacementMediaCommit) {
        val resetAudio =
            synchronized(lock) {
                if (!matchesLocked(
                        reservation.attempt,
                        reservation.handle,
                        reservation.generation,
                    ) ||
                    replacementPreparation !== reservation.preparation ||
                    replacementReadyRequest !== reservation.ready ||
                    !replacementMediaCommitPending
                ) {
                    return
                }
                audioNegotiated
            }
        val videoResult =
            try {
                videoConsumer.bindFrameTrace(reservation.generation, reservation.preparation.successor.sessionWireId)
                videoConsumer.commitReplacement()
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                DirectDisplayVideoReplacementCommitResult.CLOSED
            }
        val audioResult =
            if (resetAudio &&
                videoResult == DirectDisplayVideoReplacementCommitResult.COMMITTED
            ) {
                try {
                    audioConsumer.resetForSessionReplacement()
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    DirectDisplayAudioReplacementResult.PLAYBACK_FAILED
                }
            } else {
                DirectDisplayAudioReplacementResult.RESET
            }
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        var watchdog: FirstFrameWatchdogReservation? = null
        synchronized(lock) {
            if (!matchesLocked(
                    reservation.attempt,
                    reservation.handle,
                    reservation.generation,
                ) ||
                replacementPreparation !== reservation.preparation ||
                replacementReadyRequest !== reservation.ready ||
                !replacementMediaCommitPending
            ) {
                return
            }
            replacementMediaCommitPending = false
            val validVideo =
                videoResult == DirectDisplayVideoReplacementCommitResult.COMMITTED
            val validAudio =
                !resetAudio ||
                    audioResult == DirectDisplayAudioReplacementResult.RESET
            if (!validVideo || !validAudio) {
                handleToClose =
                    failLocked(
                        if (!validVideo) {
                            DirectDisplayStreamFailure.VIDEO_DECODER_FAILED
                        } else {
                            DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED
                        },
                    )
                published = currentModel
            } else {
                val nextTarget = checkNotNull(replacementTarget)
                val nextDisplay = checkNotNull(replacementDisplay)
                val deferredConfiguration = deferredReplacementDecoderConfiguration
                if (
                    deferredConfiguration != null &&
                    deferredConfiguration !== reservation.preparation.successor.video
                ) {
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                } else {
                    activeTarget = nextTarget
                    clearReplacementTransactionLocked(clearCatalog = true)
                    currentModel =
                        currentModel.copy(
                            state = DirectDisplayStreamState.WAITING_FOR_VIDEO,
                            screenLabel = nextDisplay.label,
                            onDemandDisplay = nextDisplay.onDemand,
                            acceptedVideo = reservation.preparation.successor.video,
                            sessionReady = reservation.ready,
                            replacementState = DirectDisplayReplacementState.IDLE,
                            replacementScreens = emptyList(),
                            replacementScreenLabel = null,
                            replacementFailure = null,
                            replacementProtocolStatus = null,
                        )
                    published = currentModel
                    watchdog = reserveFirstFrameWatchdogLocked()
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        watchdog?.let(::armFirstFrameRecoveryWatchdog)
    }

    /** Submit CANCEL_SESSION_REPLACEMENT and reconcile an inline result. */
    private fun queueReplacementCancellation(send: ReplacementCancelSend) {
        val correlationId =
            try {
                send.handle.cancelSessionReplacement()
            } catch (_: RuntimeException) {
                null
            }
        var deferred: StreamingSessionEvent? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !replacementCancelRequestPending ||
                replacementPreparation !== send.preparation ||
                currentModel.replacementState !=
                DirectDisplayReplacementState.CANCELLING_SESSION
            ) {
                return
            }
            replacementCancelRequestPending = false
            if (correlationId != null) {
                replacementCancelCorrelationId = correlationId
                deferred = deferredReplacementCancelEvent
                deferredReplacementCancelEvent = null
            }
        }
        deferred?.let {
            if (it is StreamingSessionEvent.SessionReplacementFailedLocally) {
                handleReplacementRollbackEvent(send.attempt, it)
            } else {
                handleReplacementCancelEvent(send.attempt, it)
            }
        }
    }

    /** Complete predecessor-preserving rollback after the Host resolves cancellation. */
    private fun handleReplacementCancelEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var cancelLocalVideo = false
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (replacementCancelRequestPending &&
                replacementCancelCorrelationId == null
            ) {
                if (deferredReplacementCancelEvent == null) {
                    deferredReplacementCancelEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                val generation = readyGeneration
                val preparation = replacementPreparation
                val correlationId = replacementCancelCorrelationId
                if (
                    generation == null ||
                    preparation == null ||
                    correlationId == null ||
                    currentModel.state != DirectDisplayStreamState.STREAMING ||
                    currentModel.replacementState !=
                    DirectDisplayReplacementState.CANCELLING_SESSION
                ) {
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    val valid =
                        when (event) {
                            is StreamingSessionEvent.SessionReplacementCancelled -> {
                                event.hostId == target.hostId &&
                                    event.generation == generation &&
                                    event.preparation === preparation &&
                                    event.correlationId == correlationId
                            }

                            is StreamingSessionEvent.SessionReplacementCancelRequestFailed -> {
                                event.hostId == target.hostId &&
                                    event.generation == generation &&
                                    event.preparation === preparation &&
                                    event.correlationId == correlationId
                            }

                            else -> {
                                false
                            }
                        }
                    if (!valid) {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    } else {
                        cancelLocalVideo = replacementVideoPrepared
                        val failure =
                            replacementRollbackFailure
                                ?: DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED
                        val status = replacementRollbackStatus
                        finishReplacementFailureLocked(failure, status)
                    }
                }
                published = currentModel
            }
        }
        if (cancelLocalVideo) {
            videoConsumer.cancelReplacement()
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /** Apply actor-owned expiry or local rollback while keeping the predecessor active. */
    private fun handleReplacementRollbackEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var cancelLocalVideo = false
        var cancel: ReplacementCancelSend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (event is StreamingSessionEvent.SessionReplacementFailedLocally) {
                val awaitingCorrelation =
                    when (event.stage) {
                        SessionReplacementStage.PREPARE -> {
                            replacementPrepareRequestPending &&
                                replacementPrepareCorrelationId == null
                        }

                        SessionReplacementStage.COMMIT -> {
                            replacementCommitRequestPending &&
                                replacementCommitCorrelationId == null
                        }

                        SessionReplacementStage.CANCEL -> {
                            replacementCancelRequestPending &&
                                replacementCancelCorrelationId == null
                        }
                    }
                if (awaitingCorrelation) {
                    val existing =
                        when (event.stage) {
                            SessionReplacementStage.PREPARE -> deferredReplacementPrepareEvent
                            SessionReplacementStage.COMMIT -> deferredReplacementCommitEvent
                            SessionReplacementStage.CANCEL -> deferredReplacementCancelEvent
                        }
                    if (existing == null) {
                        when (event.stage) {
                            SessionReplacementStage.PREPARE -> {
                                deferredReplacementPrepareEvent = event
                            }

                            SessionReplacementStage.COMMIT -> {
                                deferredReplacementCommitEvent = event
                            }

                            SessionReplacementStage.CANCEL -> {
                                deferredReplacementCancelEvent = event
                            }
                        }
                        return
                    }
                    cancelLocalVideo = replacementVideoPrepared
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                }
            }
            val generation = readyGeneration
            val request = replacementStartRequest
            if (handleToClose == null) {
                val valid =
                    generation != null &&
                        request != null &&
                        when (event) {
                            is StreamingSessionEvent.SessionReplacementFailedLocally -> {
                                event.hostId == target.hostId &&
                                    event.generation == generation &&
                                    event.request === request &&
                                    when (event.stage) {
                                        SessionReplacementStage.PREPARE -> {
                                            currentModel.replacementState ==
                                                DirectDisplayReplacementState.PREPARING_SESSION &&
                                                replacementPrepareCorrelationId ==
                                                event.correlationId &&
                                                event.reason ==
                                                SessionReplacementLocalFailureReason.CONTROL_SEND_REJECTED
                                        }

                                        SessionReplacementStage.COMMIT -> {
                                            currentModel.replacementState ==
                                                DirectDisplayReplacementState.COMMITTING_SESSION &&
                                                replacementPreparation != null &&
                                                replacementVideoPrepared &&
                                                replacementCommitCorrelationId ==
                                                event.correlationId
                                        }

                                        SessionReplacementStage.CANCEL -> {
                                            currentModel.replacementState ==
                                                DirectDisplayReplacementState.CANCELLING_SESSION &&
                                                replacementPreparation != null &&
                                                replacementCancelCorrelationId ==
                                                event.correlationId &&
                                                event.reason ==
                                                SessionReplacementLocalFailureReason.CONTROL_SEND_REJECTED
                                        }
                                    }
                            }

                            is StreamingSessionEvent.SessionReplacementExpired -> {
                                event.hostId == target.hostId &&
                                    event.generation == generation &&
                                    event.request === request &&
                                    event.preparation === replacementPreparation
                            }

                            else -> {
                                false
                            }
                        }
                if (!valid) {
                    cancelLocalVideo = replacementVideoPrepared
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    when (event) {
                        is StreamingSessionEvent.SessionReplacementFailedLocally -> {
                            when (event.stage) {
                                SessionReplacementStage.PREPARE -> {
                                    replacementPrepareCorrelationId = null
                                    finishReplacementFailureLocked(
                                        DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED,
                                    )
                                    published = currentModel
                                }

                                SessionReplacementStage.COMMIT -> {
                                    replacementCommitCorrelationId = null
                                    replacementRollbackFailure =
                                        DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED
                                    replacementRollbackStatus = null
                                    replacementCancelRequestPending = true
                                    currentModel =
                                        currentModel.copy(
                                            replacementState =
                                                DirectDisplayReplacementState.CANCELLING_SESSION,
                                        )
                                    published = currentModel
                                    cancel =
                                        ReplacementCancelSend(
                                            eventAttempt,
                                            checkNotNull(handle),
                                            generation,
                                            checkNotNull(replacementPreparation),
                                        )
                                }

                                SessionReplacementStage.CANCEL -> {
                                    replacementCancelCorrelationId = null
                                    if (replacementRollbackFailure == null) {
                                        replacementRollbackFailure =
                                            DirectDisplayReplacementFailure.LOCAL_TRANSACTION_REJECTED
                                    }
                                }
                            }
                        }

                        is StreamingSessionEvent.SessionReplacementExpired -> {
                            cancelLocalVideo = replacementVideoPrepared
                            val failure =
                                replacementRollbackFailure
                                    ?: DirectDisplayReplacementFailure.EXPIRED
                            val status = replacementRollbackStatus
                            finishReplacementFailureLocked(failure, status)
                            published = currentModel
                        }

                        else -> {
                            error("Validated an unsupported replacement rollback event")
                        }
                    }
                }
            }
        }
        if (cancelLocalVideo) {
            videoConsumer.cancelReplacement()
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        cancel?.let(::queueReplacementCancellation)
    }

    /** Validate the native successor input-lane readiness notification. */
    private fun handleReplacementInputReady(
        eventAttempt: Long,
        event: StreamingSessionEvent.SessionReplacementInputReady,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            val activeReady = currentModel.sessionReady
            if (
                isCurrentLocked(eventAttempt) &&
                event.hostId == target.hostId &&
                event.generation == readyGeneration &&
                activeReady != null &&
                event.sessionWireId == activeReady.sessionWireId &&
                currentModel.state in
                setOf(
                    DirectDisplayStreamState.WAITING_FOR_VIDEO,
                    DirectDisplayStreamState.STREAMING,
                )
            ) {
                return
            }
            if (isCurrentLocked(eventAttempt)) {
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Advance connection lifecycle and reserve the fresh Display request on READY.
     *
     * @param eventAttempt Exact listener attempt.
     * @param event Runtime state transition.
     */
    private fun handleStateChanged(
        eventAttempt: Long,
        event: StreamingSessionEvent.StateChanged,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var catalogSend: CatalogSend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            val snapshot = event.snapshot
            if (snapshot.hostId != target.hostId) {
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                when (snapshot.state) {
                    StreamingSessionState.STARTING -> {
                        Unit
                    }

                    StreamingSessionState.READY -> {
                        val generation = snapshot.generation
                        val capabilities = snapshot.negotiatedCapabilityBits
                        val response = snapshot.response
                        if (generation == null ||
                            response == null ||
                            capabilities and
                            StreamingAdmissionResponse.CAPABILITY_MASK.inv() != 0L ||
                            capabilities and response.capabilityBits != capabilities ||
                            (readyGeneration != null && readyGeneration != generation) ||
                            (
                                negotiatedCapabilityBits != null &&
                                    negotiatedCapabilityBits != capabilities
                            )
                        ) {
                            handleToClose =
                                failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        } else {
                            readyGeneration = generation
                            negotiatedCapabilityBits = capabilities
                            audioNegotiated =
                                capabilities and
                                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM != 0L
                            if (currentModel.state == DirectDisplayStreamState.CONNECTING) {
                                currentModel =
                                    DirectDisplayStreamModel(
                                        DirectDisplayStreamState.VERIFYING_SCREEN,
                                    )
                                published = currentModel
                            }
                            catalogSend = reserveCatalogSendLocked(eventAttempt)
                        }
                    }

                    StreamingSessionState.FAILED -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.CONNECTION_FAILED,
                                transportFailure = snapshot.failure,
                            )
                        published = currentModel
                    }

                    StreamingSessionState.CLOSED -> {
                        handleToClose =
                            failLocked(
                                DirectDisplayStreamFailure.CONNECTION_CLOSED,
                            )
                        published = currentModel
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        catalogSend?.let(::queueCatalogRequest)
    }

    /**
     * Reserve exactly one GET_DISPLAY_LIST send after both READY and handle ownership exist.
     *
     * @param eventAttempt Current attempt.
     * @return Immutable send reservation, or `null` until the synchronous start returns.
     */
    private fun reserveCatalogSendLocked(eventAttempt: Long): CatalogSend? {
        val currentHandle = handle ?: return null
        val generation = readyGeneration ?: return null
        if (catalogRequestPending || catalogCorrelationId != null ||
            currentModel.state != DirectDisplayStreamState.VERIFYING_SCREEN
        ) {
            return null
        }
        catalogRequestPending = true
        return CatalogSend(eventAttempt, currentHandle, generation)
    }

    /**
     * Send GET_DISPLAY_LIST and reconcile a response delivered before the send returns.
     *
     * @param send Exact reserved request.
     */
    private fun queueCatalogRequest(send: CatalogSend) {
        val correlationId =
            try {
                send.handle.sendGetDisplayListRequest()
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        var startSend: StartSend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !catalogRequestPending
            ) {
                return
            }
            catalogRequestPending = false
            if (correlationId == null) {
                handleToClose =
                    failLocked(DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED)
                published = currentModel
            } else {
                catalogCorrelationId = correlationId
                val deferred = deferredCatalogEvent
                deferredCatalogEvent = null
                if (deferred != null) {
                    startSend =
                        processCatalogEventLocked(
                            send.attempt,
                            deferred,
                        )
                    published = currentModel
                    if (currentModel.state == DirectDisplayStreamState.FAILED) {
                        handleToClose = detachedFailureHandle
                        detachedFailureHandle = null
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        startSend?.let(::queueStartSession)
    }

    /**
     * Defer or apply one correlated fresh Display Catalog result.
     *
     * @param eventAttempt Exact listener attempt.
     * @param event Display result.
     */
    private fun handleCatalogEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var startSend: StartSend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (catalogRequestPending && catalogCorrelationId == null) {
                if (deferredCatalogEvent == null) {
                    deferredCatalogEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                startSend = processCatalogEventLocked(eventAttempt, event)
                published = currentModel
                if (currentModel.state == DirectDisplayStreamState.FAILED) {
                    handleToClose = detachedFailureHandle
                    detachedFailureHandle = null
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        startSend?.let(::queueStartSession)
    }

    /**
     * Validate one fresh catalog result and reserve START_SESSION for the exact opaque ID.
     *
     * @param eventAttempt Current attempt.
     * @param event Typed Display success or failure.
     * @return START_SESSION send reservation after exact validation.
     */
    private fun processCatalogEventLocked(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ): StartSend? {
        val generation = readyGeneration
        val correlationId = catalogCorrelationId
        val validCommon =
            generation != null &&
                correlationId != null &&
                currentModel.state == DirectDisplayStreamState.VERIFYING_SCREEN
        if (!validCommon) {
            detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            return null
        }
        when (event) {
            is StreamingSessionEvent.DisplayCatalogRequestFailed -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    detachedFailureHandle =
                        failLocked(
                            DirectDisplayStreamFailure.DISPLAY_CATALOG_REJECTED,
                            protocolStatus = event.status,
                        )
                }
                return null
            }

            is StreamingSessionEvent.DisplayCatalogReceived -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.snapshot.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                val expectedRevision = activeTarget.catalogRevision
                if (expectedRevision != null && event.snapshot.catalogRevision != expectedRevision) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.SCREEN_CATALOG_CHANGED)
                    return null
                }
                val exactDisplay =
                    event.snapshot.displays.firstOrNull { display ->
                        exactDisplayMatches(activeTarget, display)
                    }
                if (exactDisplay == null) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.SCREEN_UNAVAILABLE)
                    return null
                }
                catalogCorrelationId = null
                activeTarget = DirectDisplayLaunchTarget(
                    target.hostId, exactDisplay.copyDisplayId(), event.snapshot.catalogRevision,
                )
                val request =
                    try {
                        videoPreferences.createStartRequest(activeTarget, exactDisplay.onDemand, exactDisplay.hdrEnabled)
                    } catch (_: IllegalArgumentException) {
                        detachedFailureHandle =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        return null
                    }
                currentModel =
                    DirectDisplayStreamModel(
                        state = DirectDisplayStreamState.NEGOTIATING_SESSION,
                        screenLabel = exactDisplay.label,
                        onDemandDisplay = exactDisplay.onDemand,
                        viewPointerSupported = event.snapshot.extensionBits and
                            DisplayCatalogSnapshot.EXT_VIEW_POINTER_DELTA != 0L,
                    )
                startRequestPending = true
                activeStartRequest = request
                val currentHandle = handle
                if (currentHandle == null) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                return StartSend(eventAttempt, currentHandle, generation, request)
            }

            else -> {
                detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                return null
            }
        }
    }

    /**
     * Send START_SESSION and reconcile a coalesced response.
     *
     * @param send Exact typed request reservation.
     */
    private fun queueStartSession(send: StartSend) {
        val correlationId =
            try {
                send.handle.sendStartSessionRequest(send.request)
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        var decoderConfigure: DecoderConfigure? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !startRequestPending ||
                activeStartRequest !== send.request
            ) {
                return
            }
            startRequestPending = false
            if (correlationId == null) {
                handleToClose =
                    failLocked(DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED)
                published = currentModel
            } else {
                startCorrelationId = correlationId
                val deferred = deferredStartEvent
                deferredStartEvent = null
                if (deferred != null) {
                    decoderConfigure =
                        processStartSessionEventLocked(send.attempt, deferred)
                    published = currentModel
                    if (currentModel.state == DirectDisplayStreamState.FAILED) {
                        handleToClose = detachedFailureHandle
                        detachedFailureHandle = null
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        decoderConfigure?.let(::queueDecoderConfiguration)
    }

    /**
     * Defer or apply one correlated START_SESSION result.
     *
     * @param eventAttempt Exact listener attempt.
     * @param event START_SESSION result.
     */
    private fun handleStartSessionEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var decoderConfigure: DecoderConfigure? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (startRequestPending && startCorrelationId == null) {
                if (deferredStartEvent == null) {
                    deferredStartEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                decoderConfigure = processStartSessionEventLocked(eventAttempt, event)
                published = currentModel
                if (currentModel.state == DirectDisplayStreamState.FAILED) {
                    handleToClose = detachedFailureHandle
                    detachedFailureHandle = null
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        decoderConfigure?.let(::queueDecoderConfiguration)
    }

    /**
     * Validate START_SESSION ownership and reserve decoder initialization.
     *
     * @param eventAttempt Current attempt.
     * @param event Typed START_SESSION success or failure.
     * @return Exact decoder-configuration reservation.
     */
    private fun processStartSessionEventLocked(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ): DecoderConfigure? {
        val generation = readyGeneration
        val correlationId = startCorrelationId
        val request = activeStartRequest
        val validCommon =
            generation != null &&
                correlationId != null &&
                request != null &&
                currentModel.state == DirectDisplayStreamState.NEGOTIATING_SESSION
        if (!validCommon) {
            detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            return null
        }
        when (event) {
            is StreamingSessionEvent.StartSessionRequestFailed -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.request !== request ||
                    event.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    detachedFailureHandle =
                        failLocked(
                            DirectDisplayStreamFailure.START_SESSION_REJECTED,
                            protocolStatus = event.status,
                        )
                }
                return null
            }

            is StreamingSessionEvent.StartSessionSucceeded -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.request !== request ||
                    event.response.correlationId != correlationId ||
                    !request.accepts(event.response)
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                val readyRequest = createReadyRequest(event.response)
                startCorrelationId = null
                activeStartRequest = null
                currentModel =
                    currentModel.copy(
                        state = DirectDisplayStreamState.INITIALIZING_MEDIA,
                        acceptedVideo = event.response.video,
                    )
                decoderConfigurationPending = true
                decoderConfigurationReady = false
                audioStartPending = audioNegotiated && !audioSinkStartAccepted
                activeSessionReadyRequest = readyRequest
                val currentHandle = handle
                if (currentHandle == null) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                return DecoderConfigure(
                    eventAttempt,
                    currentHandle,
                    generation,
                    readyRequest,
                    event.response.video,
                    audioStartPending,
                )
            }

            else -> {
                detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                return null
            }
        }
    }

    /**
     * Build readiness for the exact Host proposal without increasing either packet limit.
     *
     * @param response Validated START_SESSION response.
     * @return Strict typed SESSION_READY request.
     */
    private fun createReadyRequest(response: StartSessionResponse): SessionReadyRequest {
        val sessionId = response.copySessionId()
        return try {
            SessionReadyRequest(
                sessionId,
                response.sessionWireId,
                response.mediaEpoch,
                response.maximumCompleteDatagram,
                response.maximumVideoShard,
                videoConsumer.maximumAccessUnitBytes,
            )
        } finally {
            Arrays.fill(sessionId, 0.toByte())
        }
    }

    /**
     * Validate and queue asynchronous platform media initialization.
     *
     * @param configure Exact media-configuration reservation.
     */
    private fun queueDecoderConfiguration(configure: DecoderConfigure) {
        val audioResult =
            if (configure.startAudio) {
                try {
                    audioConsumer.start()
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    DirectDisplayAudioStartResult.PLAYBACK_FAILED
                }
            } else {
                null
            }
        val audioStartSucceeded =
            audioResult == null ||
                audioResult == DirectDisplayAudioStartResult.STARTED ||
                audioResult == DirectDisplayAudioStartResult.UNCHANGED
        val videoResult =
            if (audioStartSucceeded) {
                try {
                    videoConsumer.bindFrameTrace(configure.generation, configure.request.sessionWireId)
                    videoConsumer.configure(configure.video)
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    DirectDisplayVideoConfigureResult.CLOSED
                }
            } else {
                DirectDisplayVideoConfigureResult.CLOSED
            }
        var handleToClose: StreamingSessionHandle? = null
        var readySend: ReadySend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesLocked(configure.attempt, configure.handle, configure.generation) ||
                !decoderConfigurationPending ||
                audioStartPending != configure.startAudio ||
                activeSessionReadyRequest !== configure.request ||
                currentModel.acceptedVideo !== configure.video ||
                currentModel.state != DirectDisplayStreamState.INITIALIZING_MEDIA
            ) {
                return
            }
            audioStartPending = false
            decoderConfigurationPending = false
            if (!audioStartSucceeded) {
                deferredDecoderConfiguration = null
                handleToClose =
                    failLocked(DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED)
                published = currentModel
            } else if (videoResult != DirectDisplayVideoConfigureResult.ACCEPTED) {
                deferredDecoderConfiguration = null
                handleToClose =
                    failLocked(DirectDisplayStreamFailure.VIDEO_DECODER_FAILED)
                published = currentModel
            } else {
                if (configure.startAudio) {
                    audioSinkStartAccepted = true
                }
                val deferred = deferredDecoderConfiguration
                deferredDecoderConfiguration = null
                if (deferred != null) {
                    if (deferred !== configure.video) {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        published = currentModel
                    } else {
                        decoderConfigurationReady = true
                    }
                }
                if (handleToClose == null && decoderConfigurationReady) {
                    readySend =
                        reserveSessionReadyLocked(
                            configure.attempt,
                            configure.handle,
                            configure.generation,
                            configure.video,
                        )
                    published = currentModel
                    if (currentModel.state == DirectDisplayStreamState.FAILED) {
                        handleToClose = detachedFailureHandle
                        detachedFailureHandle = null
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        readySend?.let(::queueSessionReady)
    }

    /**
     * Send SESSION_READY after the platform decoder reported itself running.
     *
     * @param send Exact readiness reservation.
     */
    private fun queueSessionReady(send: ReadySend) {
        val correlationId =
            try {
                send.handle.sendSessionReadyRequest(send.request)
            } catch (_: RuntimeException) {
                null
            }
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        var watchdog: FirstFrameWatchdogReservation? = null
        synchronized(lock) {
            if (!matchesLocked(send.attempt, send.handle, send.generation) ||
                !sessionReadyPending ||
                activeSessionReadyRequest !== send.request
            ) {
                return
            }
            sessionReadyPending = false
            if (correlationId == null) {
                handleToClose =
                    failLocked(DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED)
                published = currentModel
            } else {
                sessionReadyCorrelationId = correlationId
                val deferred = deferredSessionReadyEvent
                deferredSessionReadyEvent = null
                if (deferred != null) {
                    watchdog = processSessionReadyEventLocked(deferred)
                    published = currentModel
                    if (currentModel.state == DirectDisplayStreamState.FAILED) {
                        handleToClose = detachedFailureHandle
                        detachedFailureHandle = null
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        watchdog?.let(::armFirstFrameRecoveryWatchdog)
    }

    /**
     * Continue one exact attempt after MediaCodec configure/start has completed.
     *
     * <p>A callback racing the return of [DirectDisplayVideoConsumer.configure] is retained once
     * and reconciled only after that call reports successful admission.
     *
     * @param configuration Exact immutable accepted Host Video proposal.
     */
    fun onVideoConfigurationReady(configuration: AcceptedVideoConfiguration) {
        var handleToClose: StreamingSessionHandle? = null
        var readySend: ReadySend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (closed ||
                currentModel.state in
                setOf(
                    DirectDisplayStreamState.STOPPED,
                    DirectDisplayStreamState.FAILED,
                )
            ) {
                return
            }
            val replacementVideo = replacementPreparation?.successor?.video
            if (replacementMediaCommitPending && replacementVideo === configuration) {
                if (deferredReplacementDecoderConfiguration == null) {
                    deferredReplacementDecoderConfiguration = configuration
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else if (
                currentModel.state in
                setOf(
                    DirectDisplayStreamState.WAITING_FOR_VIDEO,
                    DirectDisplayStreamState.STREAMING,
                ) &&
                currentModel.acceptedVideo === configuration
            ) {
                return
            }
            if (handleToClose != null) {
                // The duplicate replacement callback already failed this attempt.
            } else {
                val currentHandle = handle
                val generation = readyGeneration
                if (currentHandle == null ||
                    generation == null ||
                    currentModel.state != DirectDisplayStreamState.INITIALIZING_MEDIA ||
                    currentModel.acceptedVideo !== configuration ||
                    activeSessionReadyRequest == null
                ) {
                    handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                } else if (decoderConfigurationPending) {
                    if (deferredDecoderConfiguration == null) {
                        deferredDecoderConfiguration = configuration
                    } else {
                        handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        published = currentModel
                    }
                } else {
                    if (decoderConfigurationReady) {
                        return
                    }
                    decoderConfigurationReady = true
                    readySend =
                        reserveSessionReadyLocked(
                            attempt,
                            currentHandle,
                            generation,
                            configuration,
                        )
                    if (readySend != null ||
                        currentModel.state == DirectDisplayStreamState.FAILED
                    ) {
                        published = currentModel
                    }
                    if (currentModel.state == DirectDisplayStreamState.FAILED) {
                        handleToClose = detachedFailureHandle
                        detachedFailureHandle = null
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        readySend?.let(::queueSessionReady)
    }

    /**
     * Continue one exact attempt after the session-owned AudioTrack started playback.
     *
     * <p>A callback racing the return of [DirectDisplayAudioSink.start] is retained by the
     * persistent sink-readiness flag; SESSION_READY remains gated until both media calls have
     * returned successfully.
     */
    fun onAudioPlaybackReady() {
        var handleToClose: StreamingSessionHandle? = null
        var readySend: ReadySend? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (closed) {
                return
            }
            if (currentModel.state in
                setOf(
                    DirectDisplayStreamState.STOPPED,
                    DirectDisplayStreamState.FAILED,
                )
            ) {
                audioSinkStartAccepted = true
                audioSinkPlaybackReady = true
                return
            }
            val currentHandle = handle
            val generation = readyGeneration
            val configuration = currentModel.acceptedVideo
            if (!audioNegotiated ||
                currentHandle == null ||
                generation == null ||
                configuration == null ||
                currentModel.state != DirectDisplayStreamState.INITIALIZING_MEDIA ||
                activeSessionReadyRequest == null
            ) {
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else if (!audioSinkPlaybackReady) {
                audioSinkPlaybackReady = true
                readySend =
                    reserveSessionReadyLocked(
                        attempt,
                        currentHandle,
                        generation,
                        configuration,
                    )
                if (readySend != null ||
                    currentModel.state == DirectDisplayStreamState.FAILED
                ) {
                    published = currentModel
                }
                if (currentModel.state == DirectDisplayStreamState.FAILED) {
                    handleToClose = detachedFailureHandle
                    detachedFailureHandle = null
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        readySend?.let(::queueSessionReady)
    }

    /** Fail the current negotiated stream after a terminal AudioTrack failure. */
    fun onAudioPlaybackFailure() {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (closed ||
                currentModel.state in
                setOf(
                    DirectDisplayStreamState.STOPPED,
                    DirectDisplayStreamState.FAILED,
                )
            ) {
                return
            }
            if (!audioNegotiated) {
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            } else {
                handleToClose = failLocked(DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED)
            }
            published = currentModel
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Reserve the sole SESSION_READY send after exact decoder-readiness validation.
     *
     * @param eventAttempt Exact current attempt.
     * @param currentHandle Exact current Streaming handle.
     * @param generation Exact authenticated generation.
     * @param configuration Decoder-ready configuration callback value.
     * @return Readiness send reservation, or `null` after a protocol failure.
     */
    private fun reserveSessionReadyLocked(
        eventAttempt: Long,
        currentHandle: StreamingSessionHandle,
        generation: Long,
        configuration: AcceptedVideoConfiguration,
    ): ReadySend? {
        val request = activeSessionReadyRequest
        if (!isCurrentLocked(eventAttempt) ||
            handle !== currentHandle ||
            readyGeneration != generation ||
            currentModel.state != DirectDisplayStreamState.INITIALIZING_MEDIA ||
            currentModel.acceptedVideo !== configuration ||
            request == null
        ) {
            detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            return null
        }
        if (decoderConfigurationPending ||
            !decoderConfigurationReady ||
            audioStartPending ||
            (
                audioNegotiated &&
                    (!audioSinkStartAccepted || !audioSinkPlaybackReady)
            ) ||
            sessionReadyPending ||
            sessionReadyCorrelationId != null
        ) {
            return null
        }
        sessionReadyPending = true
        currentModel =
            currentModel.copy(state = DirectDisplayStreamState.CONFIRMING_SESSION)
        return ReadySend(
            eventAttempt,
            currentHandle,
            generation,
            request,
        )
    }

    /**
     * Defer or apply one correlated SESSION_READY result.
     *
     * @param eventAttempt Exact listener attempt.
     * @param event SESSION_READY result.
     */
    private fun handleSessionReadyEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        var watchdog: FirstFrameWatchdogReservation? = null
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (sessionReadyPending && sessionReadyCorrelationId == null) {
                if (deferredSessionReadyEvent == null) {
                    deferredSessionReadyEvent = event
                    return
                }
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else {
                watchdog = processSessionReadyEventLocked(event)
                published = currentModel
                if (currentModel.state == DirectDisplayStreamState.FAILED) {
                    handleToClose = detachedFailureHandle
                    detachedFailureHandle = null
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        watchdog?.let(::armFirstFrameRecoveryWatchdog)
    }

    /**
     * Validate SESSION_READY ownership and enter Streaming.
     *
     * @param event Typed SESSION_READY success or failure.
     */
    private fun processSessionReadyEventLocked(event: StreamingSessionEvent): FirstFrameWatchdogReservation? {
        val generation = readyGeneration
        val correlationId = sessionReadyCorrelationId
        val request = activeSessionReadyRequest
        val validCommon =
            generation != null &&
                correlationId != null &&
                request != null &&
                handle != null &&
                currentModel.state == DirectDisplayStreamState.CONFIRMING_SESSION
        if (!validCommon) {
            detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            return null
        }
        return when (event) {
            is StreamingSessionEvent.SessionReadyRequestFailed -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.request !== request ||
                    event.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                } else {
                    detachedFailureHandle =
                        failLocked(
                            DirectDisplayStreamFailure.SESSION_READY_REJECTED,
                            protocolStatus = event.status,
                        )
                }
                null
            }

            is StreamingSessionEvent.SessionReadySucceeded -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.request !== request ||
                    event.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                sessionReadyCorrelationId = null
                activeSessionReadyRequest = null
                currentModel =
                    currentModel.copy(
                        state = DirectDisplayStreamState.WAITING_FOR_VIDEO,
                        sessionReady = request,
                    )
                reserveFirstFrameWatchdogLocked()
            }

            else -> {
                detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                null
            }
        }
    }

    /**
     * Reserve one first-frame watchdog for the exact current READY attempt.
     *
     * @return Exact watchdog reservation, or `null` after an internal ownership failure.
     */
    private fun reserveFirstFrameWatchdogLocked(): FirstFrameWatchdogReservation {
        val currentHandle = checkNotNull(handle)
        val generation = checkNotNull(readyGeneration)
        cancelFirstFrameWatchdogLocked()
        check(nextFirstFrameWatchdogToken in 1 until Long.MAX_VALUE) {
            "First-frame watchdog token space exhausted"
        }
        val token = nextFirstFrameWatchdogToken++
        firstFrameWatchdogToken = token
        firstFrameWatchdogStage = FirstFrameWatchdogStage.RECOVERY
        return FirstFrameWatchdogReservation(
            attempt,
            currentHandle,
            generation,
            token,
        )
    }

    /**
     * Arm the fresh-IDR recovery deadline after SESSION_READY succeeds.
     *
     * @param reservation Exact current first-frame reservation.
     */
    private fun armFirstFrameRecoveryWatchdog(reservation: FirstFrameWatchdogReservation) {
        installFirstFrameWatchdog(
            reservation,
            FirstFrameWatchdogStage.RECOVERY,
            FIRST_FRAME_RECOVERY_DELAY_MILLIS,
        ) {
            onFirstFrameRecoveryTimeout(reservation)
        }
    }

    /**
     * Request one explicitly fresh IDR, then arm the terminal presentation deadline.
     *
     * @param reservation Exact current first-frame reservation.
     */
    private fun onFirstFrameRecoveryTimeout(reservation: FirstFrameWatchdogReservation) {
        val currentHandle =
            synchronized(lock) {
                if (!matchesFirstFrameWatchdogLocked(
                        reservation,
                        FirstFrameWatchdogStage.RECOVERY,
                    )
                ) {
                    null
                } else {
                    firstFrameWatchdogTask = null
                    firstFrameWatchdogStage = FirstFrameWatchdogStage.NONE
                    handle
                }
            } ?: return
        val accepted =
            try {
                currentHandle.requestFreshIdr() != null
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                false
            }
        if (!accepted) {
            failFirstFrameWatchdog(
                reservation,
                DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED,
            )
            return
        }

        val shouldArm =
            synchronized(lock) {
                if (!matchesFirstFrameWatchdogLocked(
                        reservation,
                        FirstFrameWatchdogStage.NONE,
                    )
                ) {
                    false
                } else {
                    firstFrameWatchdogStage = FirstFrameWatchdogStage.TERMINAL
                    true
                }
            }
        if (!shouldArm) {
            return
        }
        installFirstFrameWatchdog(
            reservation,
            FirstFrameWatchdogStage.TERMINAL,
            FIRST_FRAME_TERMINAL_DELAY_MILLIS,
        ) {
            failFirstFrameWatchdog(
                reservation,
                DirectDisplayStreamFailure.VIDEO_START_TIMEOUT,
            )
        }
    }

    /**
     * Schedule and adopt one exact watchdog stage.
     *
     * @param reservation Exact current first-frame reservation.
     * @param stage Expected watchdog stage.
     * @param delayMillis Positive timeout delay.
     * @param action Stage action.
     */
    private fun installFirstFrameWatchdog(
        reservation: FirstFrameWatchdogReservation,
        stage: FirstFrameWatchdogStage,
        delayMillis: Long,
        action: () -> Unit,
    ) {
        val scheduled =
            try {
                timeoutScheduler.schedule(delayMillis, action)
            } catch (failure: Throwable) {
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                null
            }
        if (scheduled == null) {
            failFirstFrameWatchdog(
                reservation,
                DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED,
            )
            return
        }
        val adopted =
            synchronized(lock) {
                if (matchesFirstFrameWatchdogLocked(reservation, stage)) {
                    firstFrameWatchdogTask = scheduled
                    true
                } else {
                    false
                }
            }
        if (!adopted) {
            closeScheduledTask(scheduled)
        }
    }

    /**
     * Fail one still-current waiting attempt from its watchdog.
     *
     * @param reservation Exact current first-frame reservation.
     * @param failure Stable timeout or local scheduling failure.
     */
    private fun failFirstFrameWatchdog(
        reservation: FirstFrameWatchdogReservation,
        failure: DirectDisplayStreamFailure,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (!matchesFirstFrameWatchdogTokenLocked(reservation)) {
                return
            }
            handleToClose = failLocked(failure)
            published = currentModel
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Match one exact watchdog reservation and stage.
     *
     * @param reservation Candidate watchdog reservation.
     * @param stage Required stage.
     * @return Whether the reservation still owns the waiting attempt.
     */
    private fun matchesFirstFrameWatchdogLocked(
        reservation: FirstFrameWatchdogReservation,
        stage: FirstFrameWatchdogStage,
    ): Boolean =
        matchesFirstFrameWatchdogTokenLocked(reservation) &&
            firstFrameWatchdogStage == stage

    /**
     * Match one exact watchdog reservation without constraining its stage.
     *
     * @param reservation Candidate watchdog reservation.
     * @return Whether the reservation still owns the waiting attempt.
     */
    private fun matchesFirstFrameWatchdogTokenLocked(reservation: FirstFrameWatchdogReservation): Boolean =
        !closed &&
            currentModel.state == DirectDisplayStreamState.WAITING_FOR_VIDEO &&
            attempt == reservation.attempt &&
            handle === reservation.handle &&
            readyGeneration == reservation.generation &&
            firstFrameWatchdogToken == reservation.token

    /**
     * Validate one typed REQUEST_IDR result for the exact active Stream Session.
     *
     * <p>A successful response leaves decoder confirmation outstanding in the actor. Any defined
     * Host rejection is terminal because none of the legal REQUEST_IDR errors is transient.
     *
     * @param eventAttempt Attempt captured by the runtime listener.
     * @param event Typed REQUEST_IDR success or failure.
     */
    private fun handleVideoRecoveryEvent(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            val ready = currentModel.sessionReady
            val current =
                isCurrentLocked(eventAttempt) &&
                    ready != null &&
                    (
                        currentModel.state == DirectDisplayStreamState.WAITING_FOR_VIDEO ||
                            currentModel.state == DirectDisplayStreamState.STREAMING
                    )
            if (!current) {
                if (isCurrentLocked(eventAttempt)) {
                    handleToClose =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                }
            } else {
                when (event) {
                    is StreamingSessionEvent.RequestIdrSucceeded -> {
                        if (event.hostId != target.hostId ||
                            event.generation != readyGeneration ||
                            !event.request.matches(checkNotNull(ready)) ||
                            event.request.highestCompleteVideoFrame != 0L ||
                            event.request.preferredRepair != QuicVideoRepair.IDR ||
                            event.response.selectedRepair != QuicVideoRepair.IDR
                        ) {
                            handleToClose =
                                failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                            published = currentModel
                        }
                    }

                    is StreamingSessionEvent.RequestIdrRequestFailed -> {
                        if (event.hostId != target.hostId ||
                            event.generation != readyGeneration ||
                            !event.request.matches(checkNotNull(ready)) ||
                            event.request.highestCompleteVideoFrame != 0L ||
                            event.request.preferredRepair != QuicVideoRepair.IDR
                        ) {
                            handleToClose =
                                failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        } else {
                            handleToClose =
                                failLocked(
                                    DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED,
                                    protocolStatus = event.status,
                                )
                        }
                        published = currentModel
                    }

                    else -> {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        published = currentModel
                    }
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Validate and echo a Host PING through the exact current handle.
     *
     * @param eventAttempt Exact listener attempt.
     * @param event Host PING request.
     */
    private fun handleHostPing(
        eventAttempt: Long,
        event: StreamingSessionEvent.HostPingRequest,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        var shouldEcho = false
        synchronized(lock) {
            if (!isCurrentLocked(eventAttempt)) {
                return
            }
            if (event.hostId != target.hostId ||
                event.generation != readyGeneration
            ) {
                handleToClose = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                published = currentModel
            } else if (handle == null) {
                if (deferredHostPings.size >= MAXIMUM_DEFERRED_HOST_PINGS) {
                    handleToClose =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                } else {
                    deferredHostPings.addLast(event)
                }
            } else {
                shouldEcho = true
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        if (shouldEcho) {
            echoHostPing(eventAttempt, event)
        }
    }

    /**
     * Echo one already validated PING without retaining its token.
     *
     * @param eventAttempt Exact current attempt.
     * @param event Validated PING.
     */
    private fun echoHostPing(
        eventAttempt: Long,
        event: StreamingSessionEvent.HostPingRequest,
    ) {
        val currentHandle =
            synchronized(lock) {
                if (!isCurrentLocked(eventAttempt) ||
                    event.hostId != target.hostId ||
                    event.generation != readyGeneration
                ) {
                    null
                } else {
                    handle
                }
            } ?: return
        val token = event.copyToken()
        val accepted =
            try {
                currentHandle.sendPingResponse(event.correlationId, token)
            } catch (_: RuntimeException) {
                false
            } finally {
                Arrays.fill(token, 0.toByte())
            }
        if (!accepted) {
            var detached: StreamingSessionHandle? = null
            var failed: DirectDisplayStreamModel? = null
            synchronized(lock) {
                if (matchesLocked(eventAttempt, currentHandle, event.generation)) {
                    detached =
                        failLocked(DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED)
                    failed = currentModel
                }
            }
            closeHandle(detached)
            failed?.let(::publishIfCurrent)
        }
    }

    /**
     * Transfer one exact current-generation access unit to the bounded decoder.
     *
     * @param eventAttempt Attempt captured by the runtime listener.
     * @param event Complete native-reassembled video access unit.
     */
    private fun handleVideoAccessUnit(
        eventAttempt: Long,
        event: StreamingSessionEvent.VideoAccessUnit,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        val maySubmit =
            synchronized(lock) {
                val acceptedVideo = currentModel.acceptedVideo
                if (!isCurrentLocked(eventAttempt) ||
                    event.hostId != target.hostId ||
                    event.generation != readyGeneration ||
                    acceptedVideo == null ||
                    event.codecConfigurationGeneration !=
                    acceptedVideo.codecConfigurationGeneration ||
                    (
                        currentModel.state != DirectDisplayStreamState.WAITING_FOR_VIDEO &&
                            currentModel.state != DirectDisplayStreamState.STREAMING
                    )
                ) {
                    if (isCurrentLocked(eventAttempt)) {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        published = currentModel
                    }
                    false
                } else {
                    true
                }
            }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        if (!maySubmit) {
            return
        }

        val accessUnit = event.takeAccessUnit()
        val result =
            try {
                videoConsumer.submitAccessUnit(
                    accessUnit,
                    event.frameId,
                    event.keyFrame,
                    event.codecConfigurationGeneration,
                )
            } catch (failure: Throwable) {
                Arrays.fill(accessUnit, 0.toByte())
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                DirectDisplayVideoSubmitResult.CLOSED
            }
        if (result == DirectDisplayVideoSubmitResult.ACCEPTED) {
            return
        }
        if (
            result == DirectDisplayVideoSubmitResult.OVERFLOW ||
            result == DirectDisplayVideoSubmitResult.AWAITING_KEY_FRAME ||
            result == DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME ||
            result == DirectDisplayVideoSubmitResult.STALE_FRAME
        ) {
            val recoveryHandle =
                synchronized(lock) {
                    if (isCurrentLocked(eventAttempt) &&
                        event.generation == readyGeneration &&
                        currentModel.replacementState != DirectDisplayReplacementState.COMMITTING_SESSION &&
                        (
                            currentModel.state ==
                                DirectDisplayStreamState.WAITING_FOR_VIDEO ||
                                currentModel.state ==
                                DirectDisplayStreamState.STREAMING
                        )
                    ) {
                        handle
                    } else {
                        null
                    }
                } ?: return
            val accepted =
                try {
                    if (
                        result == DirectDisplayVideoSubmitResult.RETRY_KEY_FRAME ||
                        (result == DirectDisplayVideoSubmitResult.OVERFLOW && event.keyFrame)
                    ) {
                        recoveryHandle.requestFreshIdr() != null
                    } else {
                        recoveryHandle.requestIdr() != null
                    }
                } catch (failure: Throwable) {
                    if (failure is VirtualMachineError || failure is ThreadDeath) {
                        throw failure
                    }
                    false
                }
            if (accepted) {
                return
            }
            synchronized(lock) {
                if (isCurrentLocked(eventAttempt) &&
                    event.generation == readyGeneration &&
                    currentModel.replacementState != DirectDisplayReplacementState.COMMITTING_SESSION &&
                    handle === recoveryHandle
                ) {
                    handleToClose =
                        failLocked(DirectDisplayStreamFailure.LOCAL_REQUEST_REJECTED)
                    published = currentModel
                } else {
                    handleToClose = null
                    published = null
                }
            }
            closeHandle(handleToClose)
            published?.let(::publishIfCurrent)
            return
        }

        synchronized(lock) {
            if (isCurrentLocked(eventAttempt) &&
                event.generation == readyGeneration
            ) {
                handleToClose =
                    failLocked(
                        if (result == DirectDisplayVideoSubmitResult.DECODER_FAILED) {
                            DirectDisplayStreamFailure.VIDEO_DECODER_FAILED
                        } else {
                            DirectDisplayStreamFailure.VIDEO_PIPELINE_FAILED
                        },
                    )
                published = currentModel
            } else {
                handleToClose = null
                published = null
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Transfer one exact current-generation PCM block to bounded session playback.
     *
     * @param eventAttempt Attempt captured by the runtime listener.
     * @param event Complete native-decoded fixed-profile PCM block.
     */
    private fun handleAudioPcmBlock(
        eventAttempt: Long,
        event: StreamingSessionEvent.AudioPcmBlock,
    ) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        val maySubmit =
            synchronized(lock) {
                if (!isCurrentLocked(eventAttempt) ||
                    event.hostId != target.hostId ||
                    event.generation != readyGeneration ||
                    !audioNegotiated ||
                    !audioSinkPlaybackReady ||
                    (
                        currentModel.state != DirectDisplayStreamState.WAITING_FOR_VIDEO &&
                            currentModel.state != DirectDisplayStreamState.STREAMING
                    )
                ) {
                    if (isCurrentLocked(eventAttempt)) {
                        handleToClose =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        published = currentModel
                    }
                    false
                } else {
                    true
                }
            }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
        if (!maySubmit) {
            return
        }

        val pcm = event.takeInterleavedPcm()
        val result =
            try {
                audioConsumer.submitPcmBlock(pcm, event.firstPcmSampleIndex)
            } catch (failure: Throwable) {
                Arrays.fill(pcm, 0.toShort())
                if (failure is VirtualMachineError || failure is ThreadDeath) {
                    throw failure
                }
                DirectDisplayAudioSubmitResult.PLAYBACK_FAILED
            }
        if (result == DirectDisplayAudioSubmitResult.ACCEPTED ||
            result == DirectDisplayAudioSubmitResult.ACCEPTED_AFTER_REANCHOR
        ) {
            return
        }
        synchronized(lock) {
            if (isCurrentLocked(eventAttempt) &&
                event.generation == readyGeneration
            ) {
                handleToClose =
                    failLocked(
                        if (result == DirectDisplayAudioSubmitResult.PLAYBACK_FAILED) {
                            DirectDisplayStreamFailure.AUDIO_PLAYBACK_FAILED
                        } else {
                            DirectDisplayStreamFailure.AUDIO_PIPELINE_FAILED
                        },
                    )
                published = currentModel
            } else {
                handleToClose = null
                published = null
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Confirm one key frame only after MediaCodec accepted its input buffer.
     *
     * <p>A false actor result is the normal outcome for an initial or periodic key frame when no
     * recovery is outstanding.
     *
     * @param frameId Positive protocol-v1 key-frame identifier submitted to MediaCodec.
     */
    fun onKeyFrameSubmitted(frameId: Long) {
        if (frameId !in 1..Int.MAX_VALUE.toLong()) {
            return
        }
        val currentHandle =
            synchronized(lock) {
                if (!closed &&
                    (
                        currentModel.state == DirectDisplayStreamState.WAITING_FOR_VIDEO ||
                            currentModel.state == DirectDisplayStreamState.STREAMING
                    )
                ) {
                    handle
                } else {
                    null
                }
            } ?: return
        try {
            currentHandle.confirmVideoRecovery(frameId)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        }
    }

    /** Snapshot the exact active input handle without extending controller-lock ownership. */
    private fun activeInputHandle(): StreamingSessionHandle? =
        synchronized(lock) {
            if (!closed &&
                (
                    currentModel.state == DirectDisplayStreamState.WAITING_FOR_VIDEO ||
                        currentModel.state == DirectDisplayStreamState.STREAMING
                )
            ) {
                handle
            } else {
                null
            }
        }

    /**
     * Submit one physical-keyboard edge only to the exact active direct-display session.
     *
     * @param update Immutable USB HID edge and post-edge modifier snapshot.
     * @return Exact actor disposition, or NOT_READY outside the active direct session.
     */
    fun submitKeyUpdate(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult {
        val currentHandle =
            activeInputHandle() ?: return DirectDisplayInputSubmitResult.NOT_READY
        return try {
            currentHandle.sendDirectDisplayKey(update)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            DirectDisplayInputSubmitResult.FAILED
        }
    }

    /**
     * Submit one absolute-pointer update only to the exact active direct-display session.
     *
     * @param update Immutable normalized pointer update.
     * @return Exact actor disposition, or NOT_READY outside the active direct session.
     */
    fun submitPointerUpdate(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult {
        val currentHandle =
            activeInputHandle() ?: return DirectDisplayInputSubmitResult.NOT_READY
        return try {
            currentHandle.sendDirectDisplayPointer(update)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            DirectDisplayInputSubmitResult.FAILED
        }
    }

    /**
     * Submit one canonical touch update only to the exact active direct-display session.
     *
     * <p>Input becomes eligible after SESSION_READY activates the direct session, including the
     * short interval while the decoder is waiting for its first Surface frame. A concurrent stop
     * or replacement cannot redirect this update to another Host or stream.
     *
     * @param update Immutable normalized touch update.
     * @return Exact actor disposition, or NOT_READY outside the active direct session.
     */
    fun submitTouchUpdate(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult {
        val currentHandle =
            activeInputHandle() ?: return DirectDisplayInputSubmitResult.NOT_READY
        return try {
            currentHandle.sendDirectDisplayTouch(update)
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
            DirectDisplayInputSubmitResult.FAILED
        }
    }

    /**
     * Publish STREAMING after MediaCodec successfully releases decoded output to the Surface.
     *
     * <p>This is the portable lifecycle gate because Android may omit actual frame-render
     * callbacks. The stronger [onFirstFrameRendered] signal remains accepted as a fallback.
     *
     * @param frameId Nonzero protocol identifier released for Surface presentation.
     */
    fun onFirstFrameReleasedToSurface(frameId: Long) {
        acceptFirstSurfaceFrame(frameId)
    }

    /**
     * Accept Android's stronger actual-render callback when the release callback raced or was lost.
     *
     * @param frameId Nonzero rendered protocol frame identifier.
     */
    fun onFirstFrameRendered(frameId: Long) {
        acceptFirstSurfaceFrame(frameId)
    }

    /**
     * Complete the first-frame lifecycle gate exactly once.
     *
     * @param frameId Nonzero released or rendered protocol frame identifier.
     */
    private fun acceptFirstSurfaceFrame(frameId: Long) {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        var presented: DirectDisplayLaunchTarget? = null
        synchronized(lock) {
            if (closed || currentModel.state == DirectDisplayStreamState.STREAMING) {
                return
            }
            if (currentModel.state != DirectDisplayStreamState.WAITING_FOR_VIDEO ||
                frameId !in 1..Int.MAX_VALUE.toLong()
            ) {
                if (currentModel.state != DirectDisplayStreamState.FAILED &&
                    currentModel.state != DirectDisplayStreamState.STOPPED
                ) {
                    handleToClose =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    published = currentModel
                }
            } else {
                cancelFirstFrameWatchdogLocked()
                reconnectTarget = activeTarget.forResume()
                presented = reconnectTarget
                currentModel =
                    currentModel.copy(state = DirectDisplayStreamState.STREAMING)
                published = currentModel
            }
        }
        presented?.let(onDisplayPresented)
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Fail the current attempt after a terminal local MediaCodec error.
     */
    fun onVideoDecoderFailure() {
        var handleToClose: StreamingSessionHandle? = null
        var published: DirectDisplayStreamModel? = null
        synchronized(lock) {
            if (closed ||
                currentModel.state in
                setOf(
                    DirectDisplayStreamState.STOPPED,
                    DirectDisplayStreamState.FAILED,
                )
            ) {
                return
            }
            handleToClose =
                failLocked(DirectDisplayStreamFailure.VIDEO_DECODER_FAILED)
            published = currentModel
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Compare one catalog record with the exact picker ID and immediately clear both copies.
     *
     * @param display Candidate fresh Display.
     * @return Whether its opaque ID is exactly equal.
     */
    private fun exactDisplayMatches(
        launchTarget: DirectDisplayLaunchTarget,
        display: QuicDisplayTarget,
    ): Boolean {
        val candidate = display.copyDisplayId()
        val expected = launchTarget.copyDisplayId()
        return try {
            MessageDigest.isEqual(candidate, expected)
        } finally {
            Arrays.fill(candidate, 0.toByte())
            Arrays.fill(expected, 0.toByte())
        }
    }

    /** Compare one catalog record with a caller-provided opaque ID without retaining either copy. */
    private fun exactDisplayIdMatches(
        display: QuicDisplayTarget,
        displayId: ByteArray,
    ): Boolean {
        val candidate = display.copyDisplayId()
        return try {
            MessageDigest.isEqual(candidate, displayId)
        } finally {
            Arrays.fill(candidate, 0.toByte())
        }
    }

    /** Finish one nonterminal replacement attempt while the predecessor keeps streaming. */
    private fun finishReplacementFailureLocked(
        failure: DirectDisplayReplacementFailure,
        protocolStatus: ProtocolV1FailureStatus? = null,
    ) {
        clearReplacementTransactionLocked(clearCatalog = true)
        currentModel =
            currentModel.copy(
                replacementState = DirectDisplayReplacementState.IDLE,
                replacementScreens = emptyList(),
                replacementScreenLabel = null,
                replacementFailure = failure,
                replacementProtocolStatus = protocolStatus,
            )
    }

    /** Clear in-connection replacement ownership without touching the active stream. */
    private fun clearReplacementTransactionLocked(clearCatalog: Boolean) {
        replacementCatalogRequestPending = false
        replacementCatalogCorrelationId = null
        deferredReplacementCatalogEvent = null
        if (clearCatalog) {
            replacementCatalogRevision = null
        }
        replacementPrepareRequestPending = false
        replacementPrepareCorrelationId = null
        replacementStartRequest = null
        deferredReplacementPrepareEvent = null
        replacementPreparation = null
        replacementReadyRequest = null
        replacementCommitRequestPending = false
        replacementCommitCorrelationId = null
        deferredReplacementCommitEvent = null
        replacementCancelRequestPending = false
        replacementCancelCorrelationId = null
        deferredReplacementCancelEvent = null
        replacementVideoPrepared = false
        replacementMediaCommitPending = false
        deferredReplacementDecoderConfiguration = null
        replacementDisplay = null
        replacementTarget = null
        replacementRollbackFailure = null
        replacementRollbackStatus = null
    }

    /**
     * Fail the current attempt and detach its runtime handle.
     *
     * @param failure Stable failure category.
     * @param protocolStatus Optional defined Host response status.
     * @param transportFailure Optional sanitized runtime failure.
     * @return Detached handle to close outside [lock].
     */
    private fun failLocked(
        failure: DirectDisplayStreamFailure,
        protocolStatus: ProtocolV1FailureStatus? = null,
        transportFailure: StreamingConnectionFailure? = null,
    ): StreamingSessionHandle? {
        val detached = handle
        handle = null
        attempt = allocateAttemptLocked()
        clearTransactionStateLocked()
        currentModel =
            DirectDisplayStreamModel(
                state = DirectDisplayStreamState.FAILED,
                screenLabel = currentModel.screenLabel,
                failure = failure,
                protocolStatus = protocolStatus,
                transportFailure = transportFailure,
                acceptedVideo = currentModel.acceptedVideo,
                sessionReady = currentModel.sessionReady,
            )
        return detached
    }

    /**
     * Clear all per-attempt request ownership and deferred events.
     */
    private fun clearTransactionStateLocked() {
        cancelFirstFrameWatchdogLocked()
        clearReplacementTransactionLocked(clearCatalog = true)
        pendingCursor = null
        publishedCursorWire = 0L
        readyGeneration = null
        negotiatedCapabilityBits = null
        catalogRequestPending = false
        catalogCorrelationId = null
        deferredCatalogEvent = null
        startRequestPending = false
        startCorrelationId = null
        activeStartRequest = null
        deferredStartEvent = null
        decoderConfigurationPending = false
        deferredDecoderConfiguration = null
        decoderConfigurationReady = false
        audioNegotiated = false
        audioStartPending = false
        sessionReadyPending = false
        sessionReadyCorrelationId = null
        activeSessionReadyRequest = null
        deferredSessionReadyEvent = null
        deferredHostPings.clear()
        detachedFailureHandle = null
    }

    /**
     * Cancel and invalidate any first-frame timeout owned by the current attempt.
     */
    private fun cancelFirstFrameWatchdogLocked() {
        val scheduled = firstFrameWatchdogTask
        firstFrameWatchdogTask = null
        firstFrameWatchdogStage = FirstFrameWatchdogStage.NONE
        firstFrameWatchdogToken = 0L
        closeScheduledTask(scheduled)
    }

    /**
     * Cancel one scheduler owner without allowing cleanup failures to escape lifecycle code.
     *
     * @param scheduled Optional cancellation owner.
     */
    private fun closeScheduledTask(scheduled: Closeable?) {
        try {
            scheduled?.close()
        } catch (failure: Throwable) {
            if (failure is VirtualMachineError || failure is ThreadDeath) {
                throw failure
            }
        }
    }

    /**
     * Allocate a never-reused positive attempt number.
     *
     * @return Fresh attempt number.
     */
    private fun allocateAttemptLocked(): Long {
        check(nextAttempt > 0 && nextAttempt < Long.MAX_VALUE) {
            "Direct-display attempt space exhausted"
        }
        return nextAttempt++
    }

    /**
     * Check exact listener ownership.
     *
     * @param candidate Attempt captured by a listener.
     * @return Whether the attempt remains active.
     */
    private fun isCurrentLocked(candidate: Long): Boolean =
        !closed &&
            attempt == candidate &&
            currentModel.state !in
            setOf(
                DirectDisplayStreamState.STOPPED,
                DirectDisplayStreamState.FAILED,
            )

    /**
     * Check exact attempt, handle, and READY generation ownership.
     *
     * @param candidateAttempt Candidate attempt.
     * @param candidateHandle Candidate handle.
     * @param candidateGeneration Candidate generation.
     * @return Whether every owner remains current.
     */
    private fun matchesLocked(
        candidateAttempt: Long,
        candidateHandle: StreamingSessionHandle,
        candidateGeneration: Long,
    ): Boolean =
        isCurrentLocked(candidateAttempt) &&
            handle === candidateHandle &&
            readyGeneration == candidateGeneration

    /**
     * Publish only if no concurrent transition replaced this exact model.
     *
     * @param candidate Candidate immutable model.
     */
    private fun publishIfCurrent(candidate: DirectDisplayStreamModel) {
        synchronized(publicationLock) {
            val current =
                synchronized(lock) {
                    currentModel === candidate
                }
            if (current) {
                onModelChanged(candidate)
                val cursor = synchronized(lock) {
                    publishedCursorWire = candidate.sessionReady?.sessionWireId ?: 0L
                    pendingCursor?.takeIf { it.wireId == publishedCursorWire }?.also { pendingCursor = null }
                }
                if (cursor != null) videoConsumer.cursorUpdated(cursor)
            }
        }
    }

    /**
     * Close a detached handle while containing extension runtime failures.
     *
     * @param detached Detached caller handle.
     */
    private fun closeHandle(detached: StreamingSessionHandle?) {
        try {
            detached?.close()
        } catch (_: RuntimeException) {
            // Ownership was already detached; lifecycle close remains best effort.
        }
    }

    /**
     * Exact GET_DISPLAY_LIST send reservation.
     *
     * @property attempt Current controller attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY generation.
     */
    private data class CatalogSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
    )

    /**
     * Exact START_SESSION send reservation.
     *
     * @property attempt Current controller attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY generation.
     * @property request Immutable exact-screen request.
     */
    private data class StartSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val request: StartSessionRequest,
    )

    /**
     * Exact asynchronous decoder-configuration reservation.
     *
     * @property attempt Current controller attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY generation.
     * @property request Immutable exact-session readiness request.
     * @property video Exact accepted video configuration.
     * @property startAudio Whether this reservation owns the first AudioTrack start call.
     */
    private data class DecoderConfigure(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val request: SessionReadyRequest,
        val video: AcceptedVideoConfiguration,
        val startAudio: Boolean,
    )

    /**
     * Exact SESSION_READY send reservation.
     *
     * @property attempt Current controller attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY generation.
     * @property request Immutable exact-session readiness request.
     */
    private data class ReadySend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val request: SessionReadyRequest,
    )

    /** Exact in-stream Display Catalog send ownership. */
    private data class ReplacementCatalogSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
    )

    /** Exact dormant-successor preparation send ownership. */
    private data class ReplacementPrepareSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val request: StartSessionRequest,
    )

    /** Exact local decoder validation reserved by a successful Host preparation. */
    private data class ReplacementMediaPrepare(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val ready: SessionReadyRequest,
    )

    /** Exact irreversible replacement commit send ownership. */
    private data class ReplacementCommitSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val ready: SessionReadyRequest,
    )

    /** Exact local media handoff reserved by a successful Host commit. */
    private data class ReplacementMediaCommit(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val ready: SessionReadyRequest,
    )

    /** Exact predecessor-preserving Host cancellation send ownership. */
    private data class ReplacementCancelSend(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
    )

    /**
     * Exact ownership captured for one two-stage first-frame watchdog.
     *
     * @property attempt Current controller attempt.
     * @property handle Exact READY handle.
     * @property generation Exact READY generation.
     * @property token Never-reused watchdog token.
     */
    private data class FirstFrameWatchdogReservation(
        val attempt: Long,
        val handle: StreamingSessionHandle,
        val generation: Long,
        val token: Long,
    )

    /**
     * Current first-frame watchdog stage.
     */
    private enum class FirstFrameWatchdogStage {
        /** No timeout is reserved. */
        NONE,

        /** Waiting to request one fresh Host IDR. */
        RECOVERY,

        /** Waiting for decoded output to be released to the Surface after fresh-IDR recovery. */
        TERMINAL,
    }

    /**
     * Temporary carrier for a handle detached by a locked typed-event processor.
     *
     * <p>Processors return their next send reservation directly, so this field carries the
     * mutually exclusive close side effect back to the caller while still under [lock].
     */
    private var detachedFailureHandle: StreamingSessionHandle? = null

    private companion object {
        /** Maximum Host PINGs coalesced before synchronous start returns its handle. */
        const val MAXIMUM_DEFERRED_HOST_PINGS = 8

        /** Delay before requesting one fresh IDR when no selected-screen frame is rendered. */
        const val FIRST_FRAME_RECOVERY_DELAY_MILLIS = 2_000L

        /** Additional delay before failing a still-unrendered stream attempt. */
        const val FIRST_FRAME_TERMINAL_DELAY_MILLIS = 6_000L
    }
}

/**
 * Calculate a nonnegative greatest common divisor for direct-session rational validation.
 *
 * @param left Positive first value.
 * @param right Positive second value.
 * @return Positive greatest common divisor.
 */
private fun directGreatestCommonDivisor(
    left: Long,
    right: Long,
): Long {
    var first = left
    var second = right
    while (second != 0L) {
        val remainder = first % second
        first = second
        second = remainder
    }
    return first
}
