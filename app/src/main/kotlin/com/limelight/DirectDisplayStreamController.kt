package com.limelight

import com.limelight.nvstream.quic.ProtocolV1FailureStatus
import com.limelight.nvstream.quic.QuicDisplayTarget
import com.limelight.nvstream.quic.QuicVideoChroma
import com.limelight.nvstream.quic.QuicVideoCodec
import com.limelight.nvstream.quic.QuicVideoDynamicRange
import com.limelight.nvstream.quic.SessionReadyRequest
import com.limelight.nvstream.quic.StartSessionRequest
import com.limelight.nvstream.quic.StartSessionResponse
import com.limelight.nvstream.quic.StreamingConnectionFailure
import com.limelight.nvstream.quic.StreamingSessionEvent
import com.limelight.nvstream.quic.StreamingSessionHandle
import com.limelight.nvstream.quic.StreamingSessionListener
import com.limelight.nvstream.quic.StreamingSessionStartResult
import com.limelight.nvstream.quic.StreamingSessionState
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

    /** The accepted packet limits are being confirmed in SESSION_READY. */
    CONFIRMING_SESSION,

    /** SESSION_READY succeeded and the connection is ready for Media DATAGRAMs. */
    STREAMING,

    /** The attempt failed closed and no runtime handle remains owned. */
    FAILED,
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
}

/**
 * Immutable Activity presentation for one direct-display attempt.
 *
 * @property state Current lifecycle state.
 * @property screenLabel Presentation-only label from the newly verified catalog.
 * @property failure Stable failure when [state] is [DirectDisplayStreamState.FAILED].
 * @property protocolStatus Defined Host status for a rejected request.
 * @property transportFailure Sanitized runtime failure for a failed connection.
 * @property acceptedVideo Successful Host proposal retained after START_SESSION.
 * @property sessionReady Exact confirmed identifiers and packet limits after SESSION_READY.
 */
internal data class DirectDisplayStreamModel(
    val state: DirectDisplayStreamState,
    val screenLabel: String? = null,
    val failure: DirectDisplayStreamFailure? = null,
    val protocolStatus: ProtocolV1FailureStatus? = null,
    val transportFailure: StreamingConnectionFailure? = null,
    val acceptedVideo: com.limelight.nvstream.quic.AcceptedVideoConfiguration? = null,
    val sessionReady: SessionReadyRequest? = null,
)

/**
 * User Video preferences used by the first video-only direct-session profile.
 *
 * <p>The current Sunshine profile intentionally offers only H.264, SDR, and 4:2:0. Codec
 * expansion belongs in this policy object rather than in screen identity or Intent extras.
 *
 * @property width Requested encoded width.
 * @property height Requested encoded height.
 * @property frameRateNumerator Reduced positive frame-rate numerator.
 * @property frameRateDenominator Reduced positive frame-rate denominator.
 * @property bitrateKbps Requested Video bitrate ceiling.
 */
internal data class DirectDisplayVideoPreferences(
    val width: Int,
    val height: Int,
    val frameRateNumerator: Long,
    val frameRateDenominator: Long,
    val bitrateKbps: Long,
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
     * Construct the strict video-only START_SESSION request for one exact launch target.
     *
     * @param target Exact picker handoff whose identity was freshly revalidated.
     * @return Immutable typed request.
     */
    fun createStartRequest(target: DirectDisplayLaunchTarget): StartSessionRequest {
        val displayId = target.copyDisplayId()
        return try {
            StartSessionRequest(
                displayId,
                target.catalogRevision,
                width,
                height,
                frameRateNumerator,
                frameRateDenominator,
                bitrateKbps,
                listOf(QuicVideoCodec.H264),
                QuicVideoDynamicRange.SDR,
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
 * durable cryptographic ID, retrieves a fresh catalog, requires both the exact picker revision
 * and an exact constant-time opaque-ID match, then performs typed START_SESSION and SESSION_READY.
 * No route, label, primary flag, geometry, ordinal, or application RPC participates in identity.
 *
 * @param gateway Runtime boundary that resolves only durable Host IDs.
 * @param target Minimal picker handoff.
 * @param videoPreferences Validated user Video preferences.
 * @param onModelChanged Observer for immutable state transitions.
 */
internal class DirectDisplayStreamController(
    private val gateway: PairedQuicHostsGateway,
    private val target: DirectDisplayLaunchTarget,
    private val videoPreferences: DirectDisplayVideoPreferences,
    private val onModelChanged: (DirectDisplayStreamModel) -> Unit,
) : Closeable {
    private val lock = Any()
    private val publicationLock = Any()
    private var closed = false
    private var attempt = 0L
    private var nextAttempt = 1L
    private var handle: StreamingSessionHandle? = null
    private var readyGeneration: Long? = null
    private var catalogRequestPending = false
    private var catalogCorrelationId: Long? = null
    private var deferredCatalogEvent: StreamingSessionEvent? = null
    private var startRequestPending = false
    private var startCorrelationId: Long? = null
    private var activeStartRequest: StartSessionRequest? = null
    private var deferredStartEvent: StreamingSessionEvent? = null
    private var sessionReadyPending = false
    private var sessionReadyCorrelationId: Long? = null
    private var activeSessionReadyRequest: SessionReadyRequest? = null
    private var deferredSessionReadyEvent: StreamingSessionEvent? = null
    private val deferredHostPings = ArrayDeque<StreamingSessionEvent.HostPingRequest>()
    private var currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)

    /**
     * Return the most recent immutable state.
     */
    val model: DirectDisplayStreamModel
        get() =
            synchronized(lock) {
                currentModel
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
        synchronized(lock) {
            if (closed || currentModel.state == DirectDisplayStreamState.STOPPED) {
                return
            }
            attempt = allocateAttemptLocked()
            detached = handle
            handle = null
            clearTransactionStateLocked()
            currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)
            stopped = currentModel
        }
        closeHandle(detached)
        publishIfCurrent(stopped)
    }

    /**
     * Permanently stop this controller and synchronously release its runtime handle.
     */
    override fun close() {
        val detached: StreamingSessionHandle?
        synchronized(lock) {
            if (closed) {
                return
            }
            closed = true
            attempt = allocateAttemptLocked()
            detached = handle
            handle = null
            clearTransactionStateLocked()
            currentModel = DirectDisplayStreamModel(DirectDisplayStreamState.STOPPED)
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
            -> handleCatalogEvent(eventAttempt, event)

            is StreamingSessionEvent.StartSessionSucceeded,
            is StreamingSessionEvent.StartSessionRequestFailed,
            -> handleStartSessionEvent(eventAttempt, event)

            is StreamingSessionEvent.SessionReadySucceeded,
            is StreamingSessionEvent.SessionReadyRequestFailed,
            -> handleSessionReadyEvent(eventAttempt, event)

            is StreamingSessionEvent.HostPingRequest -> {
                handleHostPing(eventAttempt, event)
            }

            is StreamingSessionEvent.HostInfoUpdated,
            is StreamingSessionEvent.AppListPageReceived,
            is StreamingSessionEvent.AppListRequestFailed,
            is StreamingSessionEvent.ControlData,
            -> Unit
        }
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
                    StreamingSessionState.STARTING -> Unit

                    StreamingSessionState.READY -> {
                        val generation = snapshot.generation
                        if (generation == null ||
                            (readyGeneration != null && readyGeneration != generation)
                        ) {
                            handleToClose =
                                failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        } else {
                            readyGeneration = generation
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
                if (event.snapshot.catalogRevision != target.catalogRevision) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.SCREEN_CATALOG_CHANGED)
                    return null
                }
                val exactDisplay =
                    event.snapshot.displays.firstOrNull { display ->
                        exactDisplayMatches(display)
                    }
                if (exactDisplay == null) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.SCREEN_UNAVAILABLE)
                    return null
                }
                catalogCorrelationId = null
                val request =
                    try {
                        videoPreferences.createStartRequest(target)
                    } catch (_: IllegalArgumentException) {
                        detachedFailureHandle =
                            failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                        return null
                    }
                currentModel =
                    DirectDisplayStreamModel(
                        state = DirectDisplayStreamState.NEGOTIATING_SESSION,
                        screenLabel = exactDisplay.label,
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
        var readySend: ReadySend? = null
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
                    readySend = processStartSessionEventLocked(send.attempt, deferred)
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
        var readySend: ReadySend? = null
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
                readySend = processStartSessionEventLocked(eventAttempt, event)
                published = currentModel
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

    /**
     * Validate START_SESSION ownership and reserve SESSION_READY.
     *
     * @param eventAttempt Current attempt.
     * @param event Typed START_SESSION success or failure.
     * @return SESSION_READY send reservation.
     */
    private fun processStartSessionEventLocked(
        eventAttempt: Long,
        event: StreamingSessionEvent,
    ): ReadySend? {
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
                        state = DirectDisplayStreamState.CONFIRMING_SESSION,
                        acceptedVideo = event.response.video,
                    )
                sessionReadyPending = true
                activeSessionReadyRequest = readyRequest
                val currentHandle = handle
                if (currentHandle == null) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return null
                }
                return ReadySend(
                    eventAttempt,
                    currentHandle,
                    generation,
                    readyRequest,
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
            )
        } finally {
            Arrays.fill(sessionId, 0.toByte())
        }
    }

    /**
     * Send SESSION_READY and reconcile a coalesced response.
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
                    processSessionReadyEventLocked(deferred)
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
                processSessionReadyEventLocked(event)
                published = currentModel
                if (currentModel.state == DirectDisplayStreamState.FAILED) {
                    handleToClose = detachedFailureHandle
                    detachedFailureHandle = null
                }
            }
        }
        closeHandle(handleToClose)
        published?.let(::publishIfCurrent)
    }

    /**
     * Validate SESSION_READY ownership and enter Streaming.
     *
     * @param event Typed SESSION_READY success or failure.
     */
    private fun processSessionReadyEventLocked(event: StreamingSessionEvent) {
        val generation = readyGeneration
        val correlationId = sessionReadyCorrelationId
        val request = activeSessionReadyRequest
        val validCommon =
            generation != null &&
                correlationId != null &&
                request != null &&
                currentModel.state == DirectDisplayStreamState.CONFIRMING_SESSION
        if (!validCommon) {
            detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            return
        }
        when (event) {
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
            }

            is StreamingSessionEvent.SessionReadySucceeded -> {
                if (event.hostId != target.hostId ||
                    event.generation != generation ||
                    event.request !== request ||
                    event.correlationId != correlationId
                ) {
                    detachedFailureHandle =
                        failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
                    return
                }
                sessionReadyCorrelationId = null
                activeSessionReadyRequest = null
                currentModel =
                    currentModel.copy(
                        state = DirectDisplayStreamState.STREAMING,
                        sessionReady = request,
                    )
            }

            else -> {
                detachedFailureHandle = failLocked(DirectDisplayStreamFailure.PROTOCOL_FAILED)
            }
        }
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
     * Compare one catalog record with the exact picker ID and immediately clear both copies.
     *
     * @param display Candidate fresh Display.
     * @return Whether its opaque ID is exactly equal.
     */
    private fun exactDisplayMatches(display: QuicDisplayTarget): Boolean {
        val candidate = display.copyDisplayId()
        val expected = target.copyDisplayId()
        return try {
            MessageDigest.isEqual(candidate, expected)
        } finally {
            Arrays.fill(candidate, 0.toByte())
            Arrays.fill(expected, 0.toByte())
        }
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
        readyGeneration = null
        catalogRequestPending = false
        catalogCorrelationId = null
        deferredCatalogEvent = null
        startRequestPending = false
        startCorrelationId = null
        activeStartRequest = null
        deferredStartEvent = null
        sessionReadyPending = false
        sessionReadyCorrelationId = null
        activeSessionReadyRequest = null
        deferredSessionReadyEvent = null
        deferredHostPings.clear()
        detachedFailureHandle = null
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
