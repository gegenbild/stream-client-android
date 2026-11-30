package com.limelight.nvstream.quic

import com.limelight.nvstream.quic.input.DirectDisplayInputSubmitResult
import com.limelight.nvstream.quic.input.DirectDisplayKeyUpdate
import com.limelight.nvstream.quic.input.DirectDisplayPointerUpdate
import com.limelight.nvstream.quic.input.DirectDisplayTouchUpdate
import com.limelight.nvstream.quic.transport.OpusAudioReceiveLimits
import com.limelight.nvstream.quic.transport.VideoReceiveLimits
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.ArrayDeque
import java.util.Arrays
import java.util.IdentityHashMap
import java.util.LinkedHashMap
import java.util.Locale
import java.util.concurrent.Executor
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Immutable input required to start one authenticated protocol-v1 Streaming session.
 *
 * <p>The Host ID selects a durable cryptographic binding. [routeHost] is used only for network
 * routing and can never replace the Host ID or the binding's Host Identity pin.
 *
 * @property routeHost Canonical DNS name or numeric address.
 * @property port Host QUIC UDP port.
 * @property capabilityBits Defined protocol-v1 Client capability bits.
 * @constructor Validate and defensively copy one Streaming request.
 * @param hostId Exact 16-byte cryptographic Host ID.
 * @param routeHost Candidate DNS name or numeric address.
 * @param port Host QUIC UDP port.
 * @param capabilityBits Defined protocol-v1 Client capability bits.
 * @param softwareVersionUtf8 Canonical Artemis software-version UTF-8 bytes.
 */
class StreamingSessionRequest(
    hostId: ByteArray,
    routeHost: String,
    val port: Int,
    val capabilityBits: Long,
    softwareVersionUtf8: ByteArray,
) {
    private val retainedHostId = hostId.clone()
    private val retainedSoftwareVersion = softwareVersionUtf8.clone()

    /** Canonical DNS name or numeric address used only for routing. */
    val routeHost: String = PairingRouteResolver.validateHost(routeHost)

    /** Defensive copy of the exact cryptographic Host ID. */
    val hostId: ByteArray
        get() = retainedHostId.clone()

    /** Defensive copy of the canonical software-version UTF-8 bytes. */
    val softwareVersionUtf8: ByteArray
        get() = retainedSoftwareVersion.clone()

    init {
        ClientProofTranscript.requireLength(retainedHostId, HOST_ID_BYTES, "hostId")
        require(port in MINIMUM_PORT..MAXIMUM_PORT) {
            "port must be between $MINIMUM_PORT and $MAXIMUM_PORT"
        }
        require(capabilityBits and StreamingAdmissionResponse.CAPABILITY_MASK.inv() == 0L) {
            "capabilityBits contains undefined protocol-v1 bits"
        }
        requireCanonicalSoftwareVersion(retainedSoftwareVersion)
    }

    private companion object {
        const val HOST_ID_BYTES = 16
        const val MINIMUM_PORT = 1
        const val MAXIMUM_PORT = 65_535
    }
}

/**
 * Process-local lifecycle state for one runtime-owned Streaming actor.
 */
enum class StreamingSessionState {
    /** The actor is constructed and its start command is being submitted. */
    STARTING,

    /** Streaming admission succeeded and the promoted transport remains runtime-owned. */
    READY,

    /** The actor failed closed and was removed from the runtime. */
    FAILED,

    /** The caller, process runtime, or complete bidirectional stream shutdown closed the actor. */
    CLOSED,
}

/**
 * Sanitized read-only state for one Streaming session handle.
 *
 * @property hostId Canonical Host UUID text.
 * @property state Current lifecycle state.
 * @property generation Transport generation after the actor publishes an event, otherwise `null`.
 * @property response Validated admission response only while [state] is [StreamingSessionState.READY].
 * @property authenticatedRoute Exact Route used by the authenticated READY transport, otherwise
 * `null`.
 * @property negotiatedCapabilityBits Exact Client/Host capability intersection while READY,
 * otherwise zero.
 * @property failure Stable terminal category only while [state] is [StreamingSessionState.FAILED].
 */
class StreamingSessionSnapshot internal constructor(
    val hostId: String,
    val state: StreamingSessionState,
    val generation: Long?,
    val response: StreamingAdmissionResponse?,
    val failure: StreamingConnectionFailure?,
    val authenticatedRoute: StreamingRouteCoordinates?,
    val negotiatedCapabilityBits: Long = 0L,
) {
    init {
        require((state == StreamingSessionState.READY) == (authenticatedRoute != null)) {
            "authenticatedRoute must be present only while READY"
        }
    }
}

/**
 * Sanitized event published by one runtime-owned Streaming session.
 */
sealed class StreamingSessionEvent {
    class CursorUpdated(val generation: Long, val cursor: RemoteCursorUpdate) : StreamingSessionEvent()

    /**
     * One immutable lifecycle transition.
     *
     * @property snapshot Current non-sensitive session state.
     */
    class StateChanged(
        val snapshot: StreamingSessionSnapshot,
    ) : StreamingSessionEvent()

    /**
     * Ordered application bytes from the promoted reliable control stream.
     *
     * <p>[offset] is the absolute stream-zero offset, including the 122-byte admission response.
     * Event bytes are privately retained; [copyData] returns a new array on every call.
     *
     * @property hostId Canonical Host UUID text.
     * @property generation Process-local transport generation.
     * @property offset Absolute stream-zero offset of the first retained byte.
     * @property fin Whether the Host closed its sending side after these bytes.
     * @constructor Defensively retain one promoted control-stream event.
     * @param data Contiguous bytes beginning at [offset].
     */
    class ControlData internal constructor(
        val hostId: String,
        val generation: Long,
        val offset: Long,
        data: ByteArray,
        val fin: Boolean,
    ) : StreamingSessionEvent() {
        private val retainedData = data.clone()

        /** Number of retained control-stream bytes. */
        val size: Int
            get() = retainedData.size

        /**
         * Copy the promoted control-stream bytes.
         *
         * @return Independently owned data at [offset].
         */
        fun copyData(): ByteArray = retainedData.clone()

        /**
         * Overwrite payload bytes when the runtime discards this event before delivery.
         */
        internal fun clearForDiscard() {
            Arrays.fill(retainedData, 0.toByte())
        }
    }

    /**
     * Authenticated GET_HOST_INFO metadata whose authorization observation is durably committed.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property response Strict Host response including the echoed request correlation.
     */
    class HostInfoUpdated(
        val hostId: String,
        val generation: Long,
        val response: HostInfoResponse,
    ) : StreamingSessionEvent()

    /**
     * Strict successful GET_DISPLAY_LIST response for one current READY generation.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property snapshot Immutable correlated Display Catalog snapshot.
     */
    class DisplayCatalogReceived(
        val hostId: String,
        val generation: Long,
        val snapshot: DisplayCatalogSnapshot,
    ) : StreamingSessionEvent()

    /**
     * Canonical empty non-success response to one current GET_DISPLAY_LIST request.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class DisplayCatalogRequestFailed(
        val hostId: String,
        val generation: Long,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /**
     * Strict successful START_SESSION response for one current READY generation.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact opaque Display selection and catalog revision sent to the Host.
     * @property response Immutable correlated Host session proposal.
     */
    class StartSessionSucceeded(
        val hostId: String,
        val generation: Long,
        val request: StartSessionRequest,
        val response: StartSessionResponse,
    ) : StreamingSessionEvent()

    /**
     * Canonical empty non-success response to one current START_SESSION request.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact opaque Display selection and catalog revision sent to the Host.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class StartSessionRequestFailed(
        val hostId: String,
        val generation: Long,
        val request: StartSessionRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /**
     * Strict successful empty SESSION_READY response for one current READY generation.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact session identifiers and packet limits accepted by the Host.
     * @property correlationId Exact successful Client request correlation.
     */
    class SessionReadySucceeded(
        val hostId: String,
        val generation: Long,
        val request: SessionReadyRequest,
        val correlationId: Long,
    ) : StreamingSessionEvent()

    /**
     * Canonical empty non-success response to one current SESSION_READY request.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact session identifiers and packet limits rejected by the Host.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class SessionReadyRequestFailed(
        val hostId: String,
        val generation: Long,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /**
     * The Host retained one dormant successor while the predecessor keeps streaming.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact explicit successor request.
     * @property response Exact prepared transaction and successor proposal.
     */
    class SessionReplacementPrepared(
        val hostId: String,
        val generation: Long,
        val request: StartSessionRequest,
        val response: PrepareSessionReplacementResponse,
    ) : StreamingSessionEvent()

    /** One non-success replacement preparation that left the predecessor active. */
    class SessionReplacementPrepareRequestFailed(
        val hostId: String,
        val generation: Long,
        val request: StartSessionRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /**
     * The Host irreversibly promoted a prepared successor.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property predecessor Exact retired proposal.
     * @property preparation Exact promoted transaction.
     * @property request Exact accepted successor receive selection.
     * @property correlationId Exact successful commit correlation.
     * @property directInputReady Whether negotiated successor input is immediately usable.
     */
    class SessionReplacementCommitted(
        val hostId: String,
        val generation: Long,
        val predecessor: StartSessionResponse,
        val preparation: PrepareSessionReplacementResponse,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val directInputReady: Boolean,
    ) : StreamingSessionEvent()

    /** One non-success commit that retained the active predecessor. */
    class SessionReplacementCommitRequestFailed(
        val hostId: String,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val request: SessionReadyRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /** One prepared successor cancelled without changing the predecessor. */
    class SessionReplacementCancelled(
        val hostId: String,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val correlationId: Long,
    ) : StreamingSessionEvent()

    /** One rejected cancellation after which the predecessor remains active. */
    class SessionReplacementCancelRequestFailed(
        val hostId: String,
        val generation: Long,
        val preparation: PrepareSessionReplacementResponse,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /** One local pre-commit rejection that did not interrupt the predecessor. */
    class SessionReplacementFailedLocally(
        val hostId: String,
        val generation: Long,
        val stage: SessionReplacementStage,
        val request: StartSessionRequest,
        val correlationId: Long,
        val reason: SessionReplacementLocalFailureReason,
    ) : StreamingSessionEvent()

    /** One dormant successor whose Client commit-submission lifetime elapsed. */
    class SessionReplacementExpired(
        val hostId: String,
        val generation: Long,
        val request: StartSessionRequest,
        val preparation: PrepareSessionReplacementResponse,
    ) : StreamingSessionEvent()

    /** Native Reliable Input Lane retirement exposed the committed successor sender. */
    class SessionReplacementInputReady(
        val hostId: String,
        val generation: Long,
        val sessionWireId: Long,
    ) : StreamingSessionEvent()

    /**
     * Strict successful REQUEST_IDR response for one current READY generation.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact active-session repair request.
     * @property response Strict Host repair selection.
     */
    class RequestIdrSucceeded(
        val hostId: String,
        val generation: Long,
        val request: RequestIdrRequest,
        val response: RequestIdrResponse,
    ) : StreamingSessionEvent()

    /**
     * Canonical empty non-success response to one REQUEST_IDR request.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property request Exact active-session repair request.
     * @property correlationId Exact failed Client request correlation.
     * @property status Defined protocol-v1 failure status.
     */
    class RequestIdrRequestFailed(
        val hostId: String,
        val generation: Long,
        val request: RequestIdrRequest,
        val correlationId: Long,
        val status: ProtocolV1FailureStatus,
    ) : StreamingSessionEvent()

    /**
     * One complete native-reassembled H.264 Annex-B access unit.
     *
     * <p>The bytes are privately retained until the serialized listener returns. The in-module
     * decoder transfers their sole ownership immediately into its bounded queue; external callers
     * may instead copy them during the callback and must not retain this event.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property keyFrame Whether the complete frame is independently decodable.
     * @property frameId Nonzero Stream-Session-wide encoder-submission identifier.
     * @property codecConfigurationGeneration Exact active codec configuration generation.
     * @constructor Adopt one in-module, independently owned complete access unit.
     * @param accessUnit Nonempty H.264 Annex-B bytes.
     */
    class VideoAccessUnit internal constructor(
        val hostId: String,
        val generation: Long,
        accessUnit: ByteArray,
        val keyFrame: Boolean,
        val frameId: Long,
        val codecConfigurationGeneration: Long,
    ) : StreamingSessionEvent() {
        private var retainedAccessUnit = accessUnit

        /** Exact immutable byte-budget charge retained across an ownership transfer. */
        internal val reservedByteCount = accessUnit.size

        /** Number of privately retained Annex-B bytes. */
        val size: Int
            get() =
                synchronized(this) {
                    retainedAccessUnit.size
                }

        /**
         * Copy the complete H.264 Annex-B access unit.
         *
         * @return Independently owned access-unit bytes.
         */
        fun copyAccessUnit(): ByteArray =
            synchronized(this) {
                retainedAccessUnit.clone()
            }

        /**
         * Transfer the sole access-unit owner to an in-module decoder consumer.
         *
         * @return Original access-unit array, or empty after a prior transfer.
         */
        internal fun takeAccessUnit(): ByteArray =
            synchronized(this) {
                val owned = retainedAccessUnit
                retainedAccessUnit = ByteArray(0)
                owned
            }

        /**
         * Overwrite payload bytes when the runtime discards this event.
         */
        internal fun clearForDiscard() {
            synchronized(this) {
                Arrays.fill(retainedAccessUnit, 0.toByte())
            }
        }
    }

    /**
     * One ordered 20 ms fixed-profile Opus decode result.
     *
     * <p>The signed PCM values remain valid only for the serialized listener callback unless the
     * in-module playback consumer takes their sole ownership immediately.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property firstPcmSampleIndex First per-channel sample represented by this block.
     * @property recoveredPacketCount Number of packets reconstructed from parity.
     * @property concealedPacketCount Number of 5 ms intervals decoded with Opus PLC.
     * @constructor Adopt one in-module, independently owned fixed-profile PCM block.
     * @param interleavedPcm Exact 48 kHz signed stereo PCM values.
     */
    class AudioPcmBlock internal constructor(
        val hostId: String,
        val generation: Long,
        interleavedPcm: ShortArray,
        val firstPcmSampleIndex: Long,
        val recoveredPacketCount: Int,
        val concealedPacketCount: Int,
    ) : StreamingSessionEvent() {
        private var retainedPcm = interleavedPcm

        /** Exact immutable byte-budget charge retained across an ownership transfer. */
        internal val reservedByteCount = Math.multiplyExact(interleavedPcm.size, Short.SIZE_BYTES)

        /** Number of privately retained signed PCM values. */
        val size: Int
            get() =
                synchronized(this) {
                    retainedPcm.size
                }

        /**
         * Copy the complete interleaved PCM block.
         *
         * @return Independently owned signed stereo PCM values.
         */
        fun copyInterleavedPcm(): ShortArray =
            synchronized(this) {
                retainedPcm.clone()
            }

        /**
         * Transfer the sole PCM owner to an in-module playback consumer.
         *
         * @return Original PCM array, or empty after a prior transfer.
         */
        internal fun takeInterleavedPcm(): ShortArray =
            synchronized(this) {
                val owned = retainedPcm
                retainedPcm = ShortArray(0)
                owned
            }

        /** Overwrite PCM values after delivery or discard. */
        internal fun clearForDiscard() {
            synchronized(this) {
                Arrays.fill(retainedPcm, 0.toShort())
            }
        }
    }

    /**
     * Canonical Host-initiated PING request awaiting an application echo response.
     *
     * @property hostId Canonical cryptographic Host UUID text.
     * @property generation Process-local transport generation.
     * @property correlationId Nonzero Host request correlation.
     * @constructor Defensively retain the optional token.
     * @param token Empty or 1-32 byte token.
     */
    class HostPingRequest internal constructor(
        val hostId: String,
        val generation: Long,
        val correlationId: Long,
        token: ByteArray,
    ) : StreamingSessionEvent() {
        private val retainedToken = token.clone()

        /**
         * Copy the token to echo through [StreamingSessionHandle.sendPingResponse].
         *
         * @return Independently owned token.
         */
        fun copyToken(): ByteArray = retainedToken.clone()
    }
}

/**
 * Receives ordered Streaming lifecycle and control-data events on the runtime callback executor.
 *
 * <p>If that executor rejects the sole terminal callback, the runtime invokes that terminal
 * synchronously on the rejecting producer thread after releasing all runtime and session locks.
 */
fun interface StreamingSessionListener {
    /**
     * Observe one immutable session event.
     *
     * <p>Events for one session are serialized in actor publication order, including READY before
     * control data coalesced with the admission response.
     *
     * @param event Current state or promoted control-stream data.
     */
    fun onEvent(event: StreamingSessionEvent)
}

/**
 * Caller ownership boundary for one runtime-owned Streaming session.
 */
interface StreamingSessionHandle : Closeable {
    /**
     * Read the latest immutable session state without blocking.
     */
    val snapshot: StreamingSessionSnapshot

    /**
     * Queue one strict empty GET_HOST_INFO request on the exact current READY session.
     *
     * @return Newly allocated correlation ID, or `null` on stale/lifecycle/budget rejection.
     */
    fun sendGetHostInfoRequest(): Long?

    /**
     * Queue one strict empty GET_DISPLAY_LIST request on the exact current READY session.
     *
     * @return Newly allocated correlation ID, or `null` on stale/lifecycle/budget rejection.
     */
    fun sendGetDisplayListRequest(): Long?

    /**
     * Queue one strict START_SESSION request on the exact current READY connection.
     *
     * @param request Immutable exact Display ID, catalog revision, and Video request.
     * @return Newly allocated correlation ID, or `null` on stale/lifecycle/state/budget rejection.
     */
    fun sendStartSessionRequest(request: StartSessionRequest): Long?

    /**
     * Queue one strict SESSION_READY request for the accepted Host proposal.
     *
     * @param request Immutable exact session identifiers and lowered packet limits.
     * @return Newly allocated correlation ID, or `null` on stale/lifecycle/state/budget rejection.
     */
    fun sendSessionReadyRequest(request: SessionReadyRequest): Long?

    /**
     * Prepare an explicit dormant successor on this same authenticated connection.
     *
     * @param successor Exact successor Display and Video request.
     * @return Allocated correlation ID, or `null` on stale, lifecycle, state, or budget rejection.
     */
    fun prepareSessionReplacement(successor: StartSessionRequest): Long?

    /**
     * Commit the current prepared successor with an exact receive selection.
     *
     * @param successor Exact readiness selection matching the prepared proposal.
     * @return Allocated correlation ID, or `null` on stale, expiry, state, or budget rejection.
     */
    fun commitSessionReplacement(successor: SessionReadyRequest): Long?

    /**
     * Cancel the current dormant successor while retaining the predecessor.
     *
     * @return Allocated correlation ID, or `null` when no cancellable transaction exists.
     */
    fun cancelSessionReplacement(): Long?

    /**
     * Queue or join the coalesced IDR request for the exact current direct-display session.
     *
     * @return New or already-outstanding correlation ID, or `null` on stale, lifecycle, state, or
     * bounded-send rejection.
     */
    fun requestIdr(): Long?

    /**
     * Queue one fresh IDR after independently proving a prior promise insufficient.
     *
     * @return New or queued correlation ID, or `null` on stale, lifecycle, state, or bounded-send
     * rejection.
     */
    fun requestFreshIdr(): Long?

    /**
     * Confirm successful decoder submission of an independently decodable repair frame.
     *
     * @param frameId Positive protocol-v1 frame identifier submitted to the decoder.
     * @return Whether the exact current session consumed this confirmation.
     */
    fun confirmVideoRecovery(frameId: Long): Boolean

    /**
     * Submit one reliable physical-keyboard edge to the authenticated direct-display input sender.
     *
     * @param update Immutable USB HID edge and post-edge modifier snapshot.
     * @return Exact input-sender disposition.
     */
    fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult

    /**
     * Submit one absolute-pointer move, positioned button edge, or positioned scroll update.
     *
     * @param update Immutable normalized pointer state.
     * @return Exact input-sender disposition.
     */
    fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult

    /**
     * Submit one canonical touch update to the authenticated direct-display input sender.
     *
     * <p>This method is non-blocking. Reliable lifecycle edges are either retained or fail the
     * connection closed; a coalescible MOVE may be dropped under bounded transport pressure.
     *
     * @param update Immutable normalized touch update.
     * @return Exact input-sender disposition.
     */
    fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult

    /**
     * Queue one successful response to a peer PING request.
     *
     * @param correlationId Correlation ID copied from the peer request.
     * @param token Raw 0-32 byte PING token.
     * @return Whether the response fit the negotiated Host payload maximum and was accepted
     * without waiting for native completion.
     */
    fun sendPingResponse(
        correlationId: Long,
        token: ByteArray,
    ): Boolean

    /**
     * Queue local Control-stream FIN and permanently reject later sends.
     *
     * @return Whether this exact READY handle uniquely accepted FIN.
     */
    fun finishControlStream(): Boolean

    /**
     * Close the actor and remove this Host from the active-session map.
     *
     * <p>This operation is idempotent. A previously published failure remains the terminal state.
     */
    override fun close()
}

/**
 * Result of asking the process runtime to start one Streaming session.
 */
sealed class StreamingSessionStartResult {
    /**
     * The actor accepted its start command.
     *
     * @property handle Runtime-backed caller ownership boundary.
     */
    class Started(
        val handle: StreamingSessionHandle,
    ) : StreamingSessionStartResult()

    /** No durable security binding exists for the requested Host ID. */
    data object UnknownHost : StreamingSessionStartResult()

    /** This Host already has a starting, ready, or closing session. */
    data object AlreadyActive : StreamingSessionStartResult()

    /** The process-wide active Streaming-session budget is exhausted. */
    data object AtCapacity : StreamingSessionStartResult()

    /** Binding lookup, actor construction, or actor start failed closed. */
    data object FailedToStart : StreamingSessionStartResult()
}

/**
 * Minimal ownership boundary around one Streaming connection actor.
 */
internal interface StreamingSessionActor : Closeable {
    /**
     * Begin connection processing exactly once.
     *
     * @return Whether the actor accepted its start command.
     */
    fun start(): Boolean

    /**
     * Queue one strict empty GET_HOST_INFO request.
     *
     * @return Allocated correlation ID, or `null` on bounded or lifecycle rejection.
     */
    fun sendGetHostInfoRequest(): Long?

    /**
     * Queue one strict empty Display Catalog request.
     *
     * @return Allocated correlation ID, or `null` on bounded or lifecycle rejection.
     */
    fun sendGetDisplayListRequest(): Long?

    /**
     * Queue one strict direct-display session request.
     *
     * @param request Immutable exact Display ID, catalog revision, and Video request.
     * @return Allocated correlation ID, or `null` on bounded, state, or lifecycle rejection.
     */
    fun sendStartSessionRequest(request: StartSessionRequest): Long?

    /**
     * Queue readiness for the exact accepted direct-display session.
     *
     * @param request Immutable exact session identifiers and lowered packet limits.
     * @return Allocated correlation ID, or `null` on bounded, state, or lifecycle rejection.
     */
    fun sendSessionReadyRequest(request: SessionReadyRequest): Long?

    /** Queue preparation of one explicit dormant successor. */
    fun prepareSessionReplacement(successor: StartSessionRequest): Long?

    /** Queue commit of the current prepared successor. */
    fun commitSessionReplacement(successor: SessionReadyRequest): Long?

    /** Queue cancellation of the current dormant successor. */
    fun cancelSessionReplacement(): Long?

    /**
     * Queue or join one coalesced IDR request.
     *
     * @return New or already-outstanding correlation ID, or `null` on rejection.
     */
    fun requestIdr(): Long?

    /**
     * Queue one fresh IDR after proven new loss or rejected key-frame input.
     *
     * @return New or queued correlation ID, or `null` on rejection.
     */
    fun requestFreshIdr(): Long?

    /**
     * Confirm successful decoder submission of one repair frame.
     *
     * @param frameId Positive protocol-v1 frame identifier.
     * @return Whether an outstanding recovery consumed the confirmation.
     */
    fun confirmVideoRecovery(frameId: Long): Boolean

    /**
     * Submit one canonical direct-display physical-keyboard edge.
     *
     * @param update Immutable USB HID edge and post-edge modifier snapshot.
     * @return Exact actor disposition.
     */
    fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult

    /**
     * Submit one canonical direct-display absolute-pointer update.
     *
     * @param update Immutable normalized pointer state.
     * @return Exact actor disposition.
     */
    fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult

    /**
     * Submit one canonical direct-display touch update.
     *
     * @param update Immutable normalized touch update.
     * @return Exact actor disposition.
     */
    fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult

    /**
     * Queue one canonical PING response and synchronously copy [token].
     *
     * @param correlationId Peer request correlation ID.
     * @param token Raw PING token.
     * @return Whether the response was accepted.
     */
    fun sendPingResponse(
        correlationId: Long,
        token: ByteArray,
    ): Boolean

    /**
     * Queue local Control-stream FIN.
     *
     * @return Whether FIN was uniquely accepted.
     */
    fun finishControlStream(): Boolean

    /**
     * Fail closed with the fixed protocol-v1 RESOURCE_LIMIT application code.
     */
    fun closeForResourceLimit()

    /**
     * Destroy actor-owned state and close the transport.
     */
    override fun close()
}

/**
 * Constructs an unstarted Streaming actor using an already-loaded Host security binding.
 */
internal fun interface StreamingSessionActorFactory {
    /**
     * Create one actor whose arguments exactly match [StreamingQuicConnectionActor].
     *
     * <p>The factory must not retain [softwareVersionUtf8]. The runtime overwrites that temporary
     * copy after this method returns.
     *
     * @param routeHost Validated canonical network route.
     * @param port Host QUIC UDP port.
     * @param binding Exact durable binding loaded by cryptographic Host ID.
     * @param capabilityBits Defined Client capability bits.
     * @param softwareVersionUtf8 Canonical Client software-version bytes.
     * @param earlyAdmissionPolicy Whether this Route Attempt may consume the Host's sole current
     * Early Admission ticket.
     * @param listener Ready, ordered control-data, or terminal actor event.
     * @return Unstarted actor owner.
     */
    fun create(
        routeHost: String,
        port: Int,
        binding: HostSecurityBinding,
        capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
        earlyAdmissionPolicy: StreamingEarlyAdmissionPolicy,
        listener: StreamingConnectionListener,
    ): StreamingSessionActor
}

/**
 * Read-only durable Host binding lookup used by the Streaming session owner.
 */
internal fun interface HostSecurityBindingLookup {
    /**
     * Load one exact durable binding.
     *
     * @param hostId Exact 16-byte Host ID. The implementation must not retain this array.
     * @return Complete immutable binding, or `null` when the Host is not paired.
     */
    fun loadByHostId(hostId: ByteArray): HostSecurityBinding?
}

/**
 * Process-owned lifecycle manager for authenticated Streaming connection actors.
 *
 * <p>A Host-ID reservation is installed before durable lookup, so concurrent callers cannot race
 * two transports for one Host. Ready actors remain strongly owned until caller close, process
 * close, or a later actor failure. Closing keeps the reservation until the old actor has received
 * its close command.
 *
 * @param bindingLookup Durable security binding lookup.
 * @param actorFactory Unstarted Streaming actor factory.
 * @param callbackExecutor Sanitized state, Control, and Media callback executor.
 * @param maximumSessions Maximum simultaneous starting, ready, or closing sessions.
 * @param maximumPendingCallbackEvents Per-session queued and executing callback-event budget.
 * @param maximumPendingControlBytes Per-session hard ceiling for queued and executing Control plus
 * negotiated Media payload bytes. SESSION_READY selects the active budget from its access-unit
 * ceiling and fixed Audio profile.
 */
internal class StreamingSessionRuntime(
    private val bindingLookup: HostSecurityBindingLookup,
    private val actorFactory: StreamingSessionActorFactory,
    private val callbackExecutor: Executor,
    private val maximumSessions: Int,
    private val routeDirectory: PairedHostRouteDirectory? = null,
    private val routeRaceScheduler: RouteRaceScheduler =
        RouteRaceScheduler { _, command ->
            command()
            Closeable {}
        },
    private val wallClockEpochMillis: () -> Long = System::currentTimeMillis,
    private val maximumPendingCallbackEvents: Int = DEFAULT_MAXIMUM_PENDING_CALLBACK_EVENTS,
    private val maximumPendingControlBytes: Int = DEFAULT_MAXIMUM_PENDING_CONTROL_BYTES,
) : Closeable {
    private enum class MailboxEnqueueResult {
        /** The callback entered the serialized per-session mailbox. */
        ACCEPTED,

        /** Session termination fenced this callback before admission. */
        TERMINAL,

        /** A non-droppable callback exceeded an event or byte budget. */
        OVERFLOW,

        /** A droppable Audio callback could not displace an older queued Audio block. */
        AUDIO_DROPPED,
    }

    private enum class CallbackDrainScheduleResult {
        ACCEPTED,
        NON_TERMINAL_REJECTED,
        TERMINAL_FALLBACK_DELIVERED,
    }

    private class Session(
        val key: String,
        val listener: StreamingSessionListener,
        initialMaximumPendingPayloadBytes: Int,
    ) {
        @Volatile
        var snapshot =
            StreamingSessionSnapshot(
                key,
                StreamingSessionState.STARTING,
                null,
                null,
                null,
                null,
            )
        var actor: StreamingSessionActor? = null
        val callbackQueue = ArrayDeque<StreamingSessionEvent>()
        val sessionReadySendLock = Any()
        val replacementSendLock = Any()
        var callbackDrainScheduled = false
        var pendingCallbackEvents = 0
        var pendingControlBytes = 0
        var pendingAudioPcmBlocks = 0
        var maximumPendingPayloadBytes = initialMaximumPendingPayloadBytes
        var selectedMediaPipelineBytes: Int? = null
        var preparedMediaPipelineBytes: Int? = null
        var budgetReductionEvent: StreamingSessionEvent? = null
        var budgetReductionBytes: Int? = null
        var postReductionPayloadBytes = 0
        val postReductionPayloadCharges =
            IdentityHashMap<StreamingSessionEvent, Int>()
        var acceptingCallbacks = true
    }

    private inner class Handle(
        private val session: Session,
    ) : StreamingSessionHandle {
        override val snapshot: StreamingSessionSnapshot
            get() = session.snapshot

        override fun sendGetHostInfoRequest(): Long? = sendGetHostInfoRequestFromHandle(session)

        override fun sendGetDisplayListRequest(): Long? = sendGetDisplayListRequestFromHandle(session)

        override fun sendStartSessionRequest(request: StartSessionRequest): Long? = sendStartSessionRequestFromHandle(session, request)

        override fun sendSessionReadyRequest(request: SessionReadyRequest): Long? = sendSessionReadyRequestFromHandle(session, request)

        override fun prepareSessionReplacement(successor: StartSessionRequest): Long? =
            prepareSessionReplacementFromHandle(session, successor)

        override fun commitSessionReplacement(successor: SessionReadyRequest): Long? =
            commitSessionReplacementFromHandle(session, successor)

        override fun cancelSessionReplacement(): Long? = cancelSessionReplacementFromHandle(session)

        override fun requestIdr(): Long? = requestIdrFromHandle(session)

        override fun requestFreshIdr(): Long? = requestFreshIdrFromHandle(session)

        override fun confirmVideoRecovery(frameId: Long): Boolean = confirmVideoRecoveryFromHandle(session, frameId)

        override fun sendDirectDisplayKey(update: DirectDisplayKeyUpdate): DirectDisplayInputSubmitResult =
            sendDirectDisplayKeyFromHandle(session, update)

        override fun sendDirectDisplayPointer(update: DirectDisplayPointerUpdate): DirectDisplayInputSubmitResult =
            sendDirectDisplayPointerFromHandle(session, update)

        override fun sendDirectDisplayTouch(update: DirectDisplayTouchUpdate): DirectDisplayInputSubmitResult =
            sendDirectDisplayTouchFromHandle(session, update)

        override fun sendPingResponse(
            correlationId: Long,
            token: ByteArray,
        ): Boolean = sendPingResponseFromHandle(session, correlationId, token)

        override fun finishControlStream(): Boolean = finishControlStreamFromHandle(session)

        override fun close() {
            closeSession(session)
        }
    }

    private val closed = AtomicBoolean(false)
    private val sessions = LinkedHashMap<String, Session>()

    init {
        require(maximumSessions in 1..MAXIMUM_SESSIONS) {
            "maximumSessions must be between 1 and $MAXIMUM_SESSIONS"
        }
        require(maximumPendingCallbackEvents in 2..MAXIMUM_PENDING_CALLBACK_EVENTS) {
            "maximumPendingCallbackEvents must be between 2 and " +
                "$MAXIMUM_PENDING_CALLBACK_EVENTS"
        }
        require(maximumPendingControlBytes in 1..MAXIMUM_PENDING_CONTROL_BYTES) {
            "maximumPendingControlBytes must be between 1 and " +
                "$MAXIMUM_PENDING_CONTROL_BYTES"
        }
    }

    /**
     * Load the Host binding, create one actor, and transfer it to runtime ownership.
     *
     * @param request Validated immutable connection request.
     * @param listener Ordered state and control-data listener.
     * @return Typed start disposition.
     */
    fun start(
        request: StreamingSessionRequest,
        listener: StreamingSessionListener,
    ): StreamingSessionStartResult {
        val softwareVersion = request.softwareVersionUtf8
        return try {
            startOwned(request.hostId, listener) { binding, actorListener ->
                actorFactory.create(
                    request.routeHost,
                    request.port,
                    binding,
                    request.capabilityBits,
                    softwareVersion,
                    StreamingEarlyAdmissionPolicy.ALLOW,
                    actorListener,
                )
            }
        } finally {
            Arrays.fill(softwareVersion, 0.toByte())
        }
    }

    /**
     * Reserve one Host and race its current enabled Routes behind a single public Handle.
     *
     * <p>Route lookup happens only after the Host-ID reservation and binding lookup succeed. Every
     * candidate authenticates the same binding, and a Route result never changes Host identity.
     *
     * @param hostId Exact 16-byte cryptographic Host ID.
     * @param capabilityBits Defined protocol-v1 Client capability bits.
     * @param softwareVersionUtf8 Canonical Artemis software-version bytes.
     * @param listener Ordered state and promoted winner events.
     * @return Typed start disposition.
     */
    fun startPairedHost(
        hostId: ByteArray,
        capabilityBits: Long,
        softwareVersionUtf8: ByteArray,
        listener: StreamingSessionListener,
    ): StreamingSessionStartResult {
        ClientProofTranscript.requireLength(hostId, HOST_ID_BYTES, "hostId")
        require(capabilityBits and StreamingAdmissionResponse.CAPABILITY_MASK.inv() == 0L) {
            "capabilityBits contains undefined protocol-v1 bits"
        }
        requireCanonicalSoftwareVersion(softwareVersionUtf8)
        val retainedSoftwareVersion = softwareVersionUtf8.clone()
        return try {
            startOwned(hostId.clone(), listener) { binding, actorListener ->
                val directory =
                    checkNotNull(routeDirectory) {
                        "Paired Host Route directory is unavailable"
                    }
                val lookupHostId = binding.hostId
                val routes =
                    try {
                        directory.loadRoutes(lookupHostId)
                    } finally {
                        Arrays.fill(lookupHostId, 0.toByte())
                    }
                RouteRacingStreamingSessionActor(
                    routes,
                    binding,
                    capabilityBits,
                    retainedSoftwareVersion,
                    actorFactory,
                    routeRaceScheduler,
                    {
                        readyHostId,
                        routeId,
                        coordinateGeneration,
                        routeHost,
                        quicPort,
                        readyAtEpochMillis,
                        ->
                        directory.recordRouteReady(
                            readyHostId,
                            routeId,
                            coordinateGeneration,
                            routeHost,
                            quicPort,
                            readyAtEpochMillis,
                        )
                    },
                    wallClockEpochMillis,
                    actorListener,
                )
            }
        } finally {
            Arrays.fill(retainedSoftwareVersion, 0.toByte())
        }
    }

    /**
     * Install one Host reservation, load its exact binding, and retain one actor owner.
     *
     * @param hostId Runtime-owned Host ID copy, overwritten before return.
     * @param listener Ordered public listener.
     * @param createActor Actor constructor invoked after identity validation.
     * @return Typed start disposition.
     */
    private fun startOwned(
        hostId: ByteArray,
        listener: StreamingSessionListener,
        createActor: (HostSecurityBinding, StreamingConnectionListener) -> StreamingSessionActor,
    ): StreamingSessionStartResult {
        if (closed.get()) {
            Arrays.fill(hostId, 0.toByte())
            throw IllegalStateException("Streaming session runtime is closed")
        }
        val key = formatHostId(hostId)
        val session =
            Session(
                key,
                listener,
                maximumPendingControlBytes,
            )
        synchronized(this) {
            if (closed.get()) {
                Arrays.fill(hostId, 0.toByte())
                throw IllegalStateException("Streaming session runtime is closed")
            }
            if (sessions.containsKey(key)) {
                Arrays.fill(hostId, 0.toByte())
                return StreamingSessionStartResult.AlreadyActive
            }
            if (sessions.size >= maximumSessions) {
                Arrays.fill(hostId, 0.toByte())
                return StreamingSessionStartResult.AtCapacity
            }
            sessions[key] = session
        }

        val binding =
            try {
                bindingLookup.loadByHostId(hostId)
            } catch (failure: Throwable) {
                removeReservation(session)
                Arrays.fill(hostId, 0.toByte())
                if (isStreamingFatal(failure)) {
                    throw failure
                }
                return StreamingSessionStartResult.FailedToStart
            }
        val bindingHostId = binding?.hostId
        try {
            if (binding == null) {
                removeReservation(session)
                return StreamingSessionStartResult.UnknownHost
            }
            if (bindingHostId == null || !MessageDigest.isEqual(hostId, bindingHostId)) {
                removeReservation(session)
                return StreamingSessionStartResult.FailedToStart
            }
        } finally {
            Arrays.fill(hostId, 0.toByte())
            bindingHostId?.let { Arrays.fill(it, 0.toByte()) }
        }

        val actor =
            try {
                createActor(
                    binding,
                    StreamingConnectionListener { event ->
                        completeFromActor(session, event)
                    },
                )
            } catch (failure: Throwable) {
                removeReservation(session)
                if (isStreamingFatal(failure)) {
                    throw failure
                }
                return StreamingSessionStartResult.FailedToStart
            }

        val retained =
            synchronized(this) {
                if (!closed.get() && sessions[key] === session) {
                    session.actor = actor
                    true
                } else {
                    false
                }
            }
        if (!retained) {
            closeActor(actor)
            return StreamingSessionStartResult.FailedToStart
        }

        dispatchNonTerminal(
            session,
            StreamingSessionEvent.StateChanged(session.snapshot),
        )
        if (!isCurrent(session)) {
            return StreamingSessionStartResult.FailedToStart
        }

        val accepted =
            try {
                actor.start()
            } catch (failure: Throwable) {
                if (isStreamingFatal(failure)) {
                    failStart(session)
                    throw failure
                }
                false
            }
        if (!accepted) {
            failStart(session)
            return StreamingSessionStartResult.FailedToStart
        }
        if (!isCurrent(session)) {
            closeActor(actor)
            return StreamingSessionStartResult.FailedToStart
        }
        return StreamingSessionStartResult.Started(Handle(session))
    }

    /**
     * Close every active actor before the shared proof worker and Host store are closed.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) {
            return
        }
        val ownedSessions: List<Session>
        synchronized(this) {
            ownedSessions = sessions.values.toList()
            for (session in ownedSessions) {
                session.snapshot =
                    StreamingSessionSnapshot(
                        session.key,
                        StreamingSessionState.CLOSED,
                        session.snapshot.generation,
                        null,
                        null,
                        null,
                    )
            }
        }

        var fatalFailure: Throwable? = null
        for (session in ownedSessions) {
            val actor =
                synchronized(this) {
                    val owned = session.actor
                    session.actor = null
                    owned
                }
            if (actor != null) {
                try {
                    actor.close()
                } catch (failure: Throwable) {
                    if (isStreamingFatal(failure)) {
                        fatalFailure = appendStreamingFailure(fatalFailure, failure)
                    }
                }
            }
            synchronized(this) {
                if (sessions[session.key] === session) {
                    sessions.remove(session.key)
                }
            }
            dispatchTerminal(
                session,
                StreamingSessionEvent.StateChanged(session.snapshot),
            )
        }
        fatalFailure?.let { throw it }
    }

    /**
     * Apply one actor event only while this exact session remains runtime-owned.
     *
     * @param session Session captured by the actor listener.
     * @param event Ready, ordered control-data, graceful-close, or failed actor event.
     */
    private fun completeFromActor(
        session: Session,
        event: StreamingConnectionEvent,
    ) {
        val publication: StreamingSessionEvent
        synchronized(this) {
            if (sessions[session.key] !== session ||
                session.snapshot.state == StreamingSessionState.CLOSED ||
                session.snapshot.state == StreamingSessionState.FAILED
            ) {
                return
            }
            publication =
                when (event) {
                    is StreamingConnectionEvent.Ready -> {
                        val snapshot =
                            StreamingSessionSnapshot(
                                session.key,
                                StreamingSessionState.READY,
                                event.generation,
                                event.response,
                                null,
                                event.authenticatedRoute,
                                event.negotiatedCapabilityBits,
                            )
                        session.snapshot = snapshot
                        StreamingSessionEvent.StateChanged(snapshot)
                    }

                    is StreamingConnectionEvent.ControlData -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val data = event.copyData()
                        try {
                            StreamingSessionEvent.ControlData(
                                session.key,
                                event.generation,
                                event.offset,
                                data,
                                event.fin,
                            )
                        } finally {
                            Arrays.fill(data, 0.toByte())
                        }
                    }

                    is StreamingConnectionEvent.HostInfoUpdated -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.HostInfoUpdated(
                            session.key,
                            event.generation,
                            event.response,
                        )
                    }

                    is StreamingConnectionEvent.DisplayCatalogReceived -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.DisplayCatalogReceived(
                            session.key,
                            event.generation,
                            event.snapshot,
                        )
                    }

                    is StreamingConnectionEvent.DisplayCatalogRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.DisplayCatalogRequestFailed(
                            session.key,
                            event.generation,
                            event.correlationId,
                            event.status,
                        )
                    }

                    is StreamingConnectionEvent.StartSessionSucceeded -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.StartSessionSucceeded(
                            session.key,
                            event.generation,
                            event.request,
                            event.response,
                        )
                    }

                    is StreamingConnectionEvent.StartSessionRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.StartSessionRequestFailed(
                            session.key,
                            event.generation,
                            event.request,
                            event.correlationId,
                            event.status,
                        )
                    }

                    is StreamingConnectionEvent.SessionReadySucceeded -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.SessionReadySucceeded(
                            session.key,
                            event.generation,
                            event.request,
                            event.correlationId,
                        )
                    }

                    is StreamingConnectionEvent.SessionReadyRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.SessionReadyRequestFailed(
                            session.key,
                            event.generation,
                            event.request,
                            event.correlationId,
                            event.status,
                        )
                    }

                    is StreamingConnectionEvent.SessionReplacementPrepared -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.SessionReplacementPrepared(
                            session.key,
                            event.generation,
                            event.request,
                            event.response,
                        )
                    }

                    is StreamingConnectionEvent.SessionReplacementPrepareRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.SessionReplacementPrepareRequestFailed(
                            session.key,
                            event.generation,
                            event.request,
                            event.correlationId,
                            event.status,
                        )
                    }

                    is StreamingConnectionEvent.SessionReplacementCommitted -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val committed =
                            StreamingSessionEvent.SessionReplacementCommitted(
                                session.key,
                                event.generation,
                                event.predecessor,
                                event.preparation,
                                event.request,
                                event.correlationId,
                                event.directInputReady,
                            )
                        stageCommittedMediaBudgetReduction(session, committed)
                        committed
                    }

                    is StreamingConnectionEvent.SessionReplacementCommitRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val failed =
                            StreamingSessionEvent.SessionReplacementCommitRequestFailed(
                                session.key,
                                event.generation,
                                event.preparation,
                                event.request,
                                event.correlationId,
                                event.status,
                            )
                        stagePredecessorMediaBudgetReduction(session, failed)
                        failed
                    }

                    is StreamingConnectionEvent.SessionReplacementCancelled -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val cancelled =
                            StreamingSessionEvent.SessionReplacementCancelled(
                                session.key,
                                event.generation,
                                event.preparation,
                                event.correlationId,
                            )
                        stagePredecessorMediaBudgetReduction(session, cancelled)
                        cancelled
                    }

                    is StreamingConnectionEvent.SessionReplacementCancelRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val failed =
                            StreamingSessionEvent.SessionReplacementCancelRequestFailed(
                                session.key,
                                event.generation,
                                event.preparation,
                                event.correlationId,
                                event.status,
                            )
                        stagePredecessorMediaBudgetReduction(session, failed)
                        failed
                    }

                    is StreamingConnectionEvent.SessionReplacementFailedLocally -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val failed =
                            StreamingSessionEvent.SessionReplacementFailedLocally(
                                session.key,
                                event.generation,
                                event.stage,
                                event.request,
                                event.correlationId,
                                event.reason,
                            )
                        if (event.stage == SessionReplacementStage.COMMIT) {
                            stagePredecessorMediaBudgetReduction(session, failed)
                        }
                        failed
                    }

                    is StreamingConnectionEvent.SessionReplacementExpired -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val expired =
                            StreamingSessionEvent.SessionReplacementExpired(
                                session.key,
                                event.generation,
                                event.request,
                                event.preparation,
                            )
                        stagePredecessorMediaBudgetReduction(session, expired)
                        expired
                    }

                    is StreamingConnectionEvent.SessionReplacementInputReady -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.SessionReplacementInputReady(
                            session.key,
                            event.generation,
                            event.sessionWireId,
                        )
                    }

                    is StreamingConnectionEvent.RequestIdrSucceeded -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.RequestIdrSucceeded(
                            session.key,
                            event.generation,
                            event.request,
                            event.response,
                        )
                    }

                    is StreamingConnectionEvent.RequestIdrRequestFailed -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.RequestIdrRequestFailed(
                            session.key,
                            event.generation,
                            event.request,
                            event.correlationId,
                            event.status,
                        )
                    }

                    is StreamingConnectionEvent.CursorUpdated -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) return
                        StreamingSessionEvent.CursorUpdated(event.generation, event.cursor)
                    }

                    is StreamingConnectionEvent.VideoAccessUnit -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        StreamingSessionEvent.VideoAccessUnit(
                            session.key,
                            event.generation,
                            event.takeAccessUnit(),
                            event.keyFrame,
                            event.frameId,
                            event.codecConfigurationGeneration,
                        )
                    }

                    is StreamingConnectionEvent.AudioPcmBlock -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation ||
                            session.snapshot.negotiatedCapabilityBits and
                            StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM == 0L
                        ) {
                            return
                        }
                        StreamingSessionEvent.AudioPcmBlock(
                            session.key,
                            event.generation,
                            event.takeInterleavedPcm(),
                            event.firstPcmSampleIndex,
                            event.recoveredPacketCount,
                            event.concealedPacketCount,
                        )
                    }

                    is StreamingConnectionEvent.HostPingRequest -> {
                        if (session.snapshot.state != StreamingSessionState.READY ||
                            session.snapshot.generation != event.generation
                        ) {
                            return
                        }
                        val token = event.copyToken()
                        try {
                            StreamingSessionEvent.HostPingRequest(
                                session.key,
                                event.generation,
                                event.correlationId,
                                token,
                            )
                        } finally {
                            Arrays.fill(token, 0.toByte())
                        }
                    }

                    is StreamingConnectionEvent.Closed -> {
                        val snapshot =
                            StreamingSessionSnapshot(
                                session.key,
                                StreamingSessionState.CLOSED,
                                event.generation,
                                null,
                                null,
                                null,
                            )
                        session.snapshot = snapshot
                        session.actor = null
                        sessions.remove(session.key)
                        StreamingSessionEvent.StateChanged(snapshot)
                    }

                    is StreamingConnectionEvent.Failed -> {
                        val snapshot =
                            StreamingSessionSnapshot(
                                session.key,
                                StreamingSessionState.FAILED,
                                event.generation,
                                null,
                                event.reason,
                                null,
                            )
                        session.snapshot = snapshot
                        session.actor = null
                        sessions.remove(session.key)
                        StreamingSessionEvent.StateChanged(snapshot)
                    }
                }
        }
        if (event is StreamingConnectionEvent.Failed ||
            event is StreamingConnectionEvent.Closed
        ) {
            dispatchTerminal(
                session,
                publication as StreamingSessionEvent.StateChanged,
            )
        } else {
            dispatchNonTerminal(session, publication)
        }
    }

    /**
     * Keep the overlap budget until the committed callback has ordered the decoder handoff.
     *
     * @param session Exact runtime session.
     * @param event Exact committed callback used as the reduction fence.
     */
    private fun stageCommittedMediaBudgetReduction(
        session: Session,
        event: StreamingSessionEvent.SessionReplacementCommitted,
    ) {
        synchronized(session) {
            check(session.budgetReductionEvent == null) {
                "Replacement committed before the prior budget fence drained"
            }
            check(
                session.postReductionPayloadBytes == 0 &&
                    session.postReductionPayloadCharges.isEmpty(),
            ) {
                "Replacement committed with stale post-fence accounting"
            }
            val successorPipelineBytes =
                checkNotNull(session.preparedMediaPipelineBytes) {
                    "Committed replacement lost its runtime media budget"
                }
            session.selectedMediaPipelineBytes = successorPipelineBytes
            session.preparedMediaPipelineBytes = null
            session.budgetReductionEvent = event
            session.budgetReductionBytes = successorPipelineBytes
        }
    }

    /**
     * Keep the overlap budget until a pre-commit outcome is visible to the application.
     *
     * @param session Exact runtime session.
     * @param event Exact rollback, cancellation, or expiry callback used as the reduction fence.
     */
    private fun stagePredecessorMediaBudgetReduction(
        session: Session,
        event: StreamingSessionEvent,
    ) {
        synchronized(session) {
            check(session.budgetReductionEvent == null) {
                "Replacement rollback arrived before the prior budget fence drained"
            }
            check(
                session.postReductionPayloadBytes == 0 &&
                    session.postReductionPayloadCharges.isEmpty(),
            ) {
                "Replacement rollback retained stale post-fence accounting"
            }
            val predecessorPipelineBytes =
                checkNotNull(session.selectedMediaPipelineBytes) {
                    "Replacement rollback lost its predecessor media budget"
                }
            session.preparedMediaPipelineBytes = null
            session.budgetReductionEvent = event
            session.budgetReductionBytes = predecessorPipelineBytes
        }
    }

    /**
     * Convert actor start rejection into terminal failure and close before releasing the Host key.
     *
     * @param session Exact reserved session.
     */
    private fun failStart(session: Session) {
        val actor: StreamingSessionActor?
        val snapshot: StreamingSessionSnapshot
        synchronized(this) {
            if (sessions[session.key] !== session) {
                return
            }
            snapshot =
                StreamingSessionSnapshot(
                    session.key,
                    StreamingSessionState.FAILED,
                    session.snapshot.generation,
                    null,
                    StreamingConnectionFailure.START_FAILED,
                    null,
                )
            session.snapshot = snapshot
            actor = session.actor
            session.actor = null
        }
        try {
            actor?.let { closeActor(it) }
        } finally {
            synchronized(this) {
                if (sessions[session.key] === session) {
                    sessions.remove(session.key)
                }
            }
        }
        dispatchTerminal(
            session,
            StreamingSessionEvent.StateChanged(snapshot),
        )
    }

    /**
     * Route one strict Host-information request only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Actor-allocated correlation ID, or `null` on stale/lifecycle rejection.
     */
    private fun sendGetHostInfoRequestFromHandle(session: Session): Long? {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return null
        return actor.sendGetHostInfoRequest()
    }

    /**
     * Route one strict Display Catalog request only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Actor-allocated correlation ID, or `null` on stale/lifecycle rejection.
     */
    private fun sendGetDisplayListRequestFromHandle(session: Session): Long? {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return null
        return actor.sendGetDisplayListRequest()
    }

    /**
     * Route one strict START_SESSION request only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param request Immutable exact Display selector and Video request.
     * @return Actor-allocated correlation ID, or `null` on stale/lifecycle/state rejection.
     */
    private fun sendStartSessionRequestFromHandle(
        session: Session,
        request: StartSessionRequest,
    ): Long? {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return null
        return actor.sendStartSessionRequest(request)
    }

    /**
     * Route one strict SESSION_READY request only through the exact current READY session.
     *
     * <p>The request is rejected locally before transmission when its two-frame Video, negotiated
     * fixed Audio, and Control headroom exceeds this runtime's media-aligned hard ceiling. A
     * successful first submission makes that exact derived budget immutable for the session.
     *
     * @param session Session captured by the public handle.
     * @param request Immutable exact session identifiers and Client packet limits.
     * @return Actor-allocated correlation ID, or `null` on stale/lifecycle/state rejection.
     */
    private fun sendSessionReadyRequestFromHandle(
        session: Session,
        request: SessionReadyRequest,
    ): Long? {
        val selectedPipelineBytes = mediaPipelineBytes(session, request)
        if (selectedPipelineBytes > maximumPendingControlBytes) {
            return null
        }
        return synchronized(session.sessionReadySendLock) {
            val actor =
                synchronized(this) {
                    if (sessions[session.key] !== session ||
                        session.snapshot.state != StreamingSessionState.READY
                    ) {
                        null
                    } else {
                        session.actor
                    }
                } ?: return@synchronized null
            val previousMaximum =
                synchronized(session) {
                    if (!session.acceptingCallbacks ||
                        session.pendingControlBytes > selectedPipelineBytes ||
                        session.selectedMediaPipelineBytes?.let {
                            it != selectedPipelineBytes
                        } == true
                    ) {
                        null
                    } else {
                        session.maximumPendingPayloadBytes.also {
                            session.maximumPendingPayloadBytes = selectedPipelineBytes
                        }
                    }
                } ?: return@synchronized null
            val correlationId = actor.sendSessionReadyRequest(request)
            synchronized(session) {
                if (correlationId == null) {
                    session.maximumPendingPayloadBytes = previousMaximum
                } else {
                    session.selectedMediaPipelineBytes = selectedPipelineBytes
                }
            }
            correlationId
        }
    }

    /**
     * Route one replacement preparation through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param successor Exact explicit successor Display and Video request.
     * @return Actor correlation ID, or `null` on stale, state, or lifecycle rejection.
     */
    private fun prepareSessionReplacementFromHandle(
        session: Session,
        successor: StartSessionRequest,
    ): Long? =
        synchronized(session.replacementSendLock) {
            if (synchronized(session) { session.budgetReductionEvent != null }) {
                return@synchronized null
            }
            val actor = currentReadyActor(session) ?: return@synchronized null
            actor.prepareSessionReplacement(successor)
        }

    /**
     * Raise callback ownership to active-plus-successor before replacement commit submission.
     *
     * <p>The combined budget remains until the committed callback reaches the application. This
     * preserves ordering for successor media that overtakes the reliable commit response. Every
     * pre-commit rejection restores the predecessor-only budget.
     *
     * @param session Session captured by the public handle.
     * @param successor Exact prepared successor receive selection.
     * @return Actor correlation ID, or `null` on stale, state, expiry, or bounded rejection.
     */
    private fun commitSessionReplacementFromHandle(
        session: Session,
        successor: SessionReadyRequest,
    ): Long? {
        val successorPipelineBytes = mediaPipelineBytes(session, successor)
        return synchronized(session.replacementSendLock) replacement@{
            val actor = currentReadyActor(session) ?: return@replacement null
            val previousMaximum: Int
            synchronized(session) {
                val activePipelineBytes =
                    session.selectedMediaPipelineBytes ?: return@replacement null
                val combinedPipelineBytes =
                    try {
                        Math.addExact(activePipelineBytes, successorPipelineBytes)
                    } catch (_: ArithmeticException) {
                        return@replacement null
                    }
                if (!session.acceptingCallbacks ||
                    session.preparedMediaPipelineBytes != null ||
                    session.budgetReductionEvent != null ||
                    combinedPipelineBytes > maximumPendingControlBytes ||
                    session.pendingControlBytes > combinedPipelineBytes
                ) {
                    return@replacement null
                }
                previousMaximum = session.maximumPendingPayloadBytes
                session.maximumPendingPayloadBytes = combinedPipelineBytes
            }
            val correlationId = actor.commitSessionReplacement(successor)
            synchronized(session) {
                if (correlationId == null) {
                    session.maximumPendingPayloadBytes = previousMaximum
                } else {
                    session.preparedMediaPipelineBytes = successorPipelineBytes
                }
            }
            correlationId
        }
    }

    /**
     * Route cancellation through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Actor correlation ID, or `null` on stale, state, or lifecycle rejection.
     */
    private fun cancelSessionReplacementFromHandle(session: Session): Long? =
        synchronized(session.replacementSendLock) {
            if (synchronized(session) { session.budgetReductionEvent != null }) {
                return@synchronized null
            }
            val actor = currentReadyActor(session) ?: return@synchronized null
            actor.cancelSessionReplacement()
        }

    /**
     * Resolve the exact actor only while this handle still owns a READY runtime session.
     *
     * @param session Session captured by the public handle.
     * @return Current actor, or `null` after replacement, terminal state, or close.
     */
    private fun currentReadyActor(session: Session): StreamingSessionActor? =
        synchronized(this) {
            if (sessions[session.key] !== session ||
                session.snapshot.state != StreamingSessionState.READY
            ) {
                null
            } else {
                session.actor
            }
        }

    /**
     * Derive one generation's Video, optional Audio, and Control callback ownership budget.
     *
     * @param session Exact negotiated connection owner.
     * @param request Exact generation receive selection.
     * @return Required bounded callback bytes.
     */
    private fun mediaPipelineBytes(
        session: Session,
        request: SessionReadyRequest,
    ): Int {
        val audioPipelineBytes =
            if (
                session.snapshot.negotiatedCapabilityBits and
                StreamingAdmissionResponse.CAPABILITY_AUDIO_DATAGRAM != 0L
            ) {
                OpusAudioReceiveLimits.PIPELINE_BYTES
            } else {
                0
            }
        return Math.addExact(
            VideoReceiveLimits.requiredPipelineBytes(
                request.maximumVideoAccessUnitBytes,
            ),
            audioPipelineBytes,
        )
    }

    /**
     * Route one coalesced IDR request through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Actor correlation ID, or `null` on stale, state, lifecycle, or budget rejection.
     */
    private fun requestIdrFromHandle(session: Session): Long? {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return null
        return actor.requestIdr()
    }

    /**
     * Route one proven-fresh IDR request through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Actor correlation ID, or `null` on stale, state, lifecycle, or budget rejection.
     */
    private fun requestFreshIdrFromHandle(session: Session): Long? {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return null
        return actor.requestFreshIdr()
    }

    /**
     * Route decoder-confirmed repair through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param frameId Positive protocol-v1 frame identifier accepted by the decoder.
     * @return Whether the current actor consumed the confirmation.
     */
    private fun confirmVideoRecoveryFromHandle(
        session: Session,
        frameId: Long,
    ): Boolean {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return false
        return actor.confirmVideoRecovery(frameId)
    }

    /**
     * Route one physical-keyboard edge only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param update Immutable USB HID edge and post-edge modifier snapshot.
     * @return Exact actor disposition or NOT_READY for a stale handle.
     */
    private fun sendDirectDisplayKeyFromHandle(
        session: Session,
        update: DirectDisplayKeyUpdate,
    ): DirectDisplayInputSubmitResult {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return DirectDisplayInputSubmitResult.NOT_READY
        return actor.sendDirectDisplayKey(update)
    }

    /**
     * Route one absolute-pointer update only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param update Immutable normalized pointer state.
     * @return Exact actor disposition or NOT_READY for a stale handle.
     */
    private fun sendDirectDisplayPointerFromHandle(
        session: Session,
        update: DirectDisplayPointerUpdate,
    ): DirectDisplayInputSubmitResult {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return DirectDisplayInputSubmitResult.NOT_READY
        return actor.sendDirectDisplayPointer(update)
    }

    /**
     * Route one input update only through the exact current READY session.
     *
     * <p>The actor performs the stronger direct-session STREAMING and authenticated-input-sender
     * checks. Runtime ownership rejection is reported as [DirectDisplayInputSubmitResult.NOT_READY]
     * without touching a replacement session.
     *
     * @param session Session captured by the public handle.
     * @param update Immutable normalized touch update.
     * @return Exact actor disposition or NOT_READY for a stale handle.
     */
    private fun sendDirectDisplayTouchFromHandle(
        session: Session,
        update: DirectDisplayTouchUpdate,
    ): DirectDisplayInputSubmitResult {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return DirectDisplayInputSubmitResult.NOT_READY
        return actor.sendDirectDisplayTouch(update)
    }

    /**
     * Route a PING response only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @param correlationId Peer request correlation ID.
     * @param token Raw PING token.
     * @return Whether the exact actor accepted the response.
     */
    private fun sendPingResponseFromHandle(
        session: Session,
        correlationId: Long,
        token: ByteArray,
    ): Boolean {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return false
        val tokenCopy = token.clone()
        return try {
            actor.sendPingResponse(correlationId, tokenCopy)
        } finally {
            Arrays.fill(tokenCopy, 0.toByte())
        }
    }

    /**
     * Route local FIN only through the exact current READY session.
     *
     * @param session Session captured by the public handle.
     * @return Whether the exact actor accepted FIN.
     */
    private fun finishControlStreamFromHandle(session: Session): Boolean {
        val actor =
            synchronized(this) {
                if (sessions[session.key] !== session ||
                    session.snapshot.state != StreamingSessionState.READY
                ) {
                    null
                } else {
                    session.actor
                }
            } ?: return false
        return actor.finishControlStream()
    }

    /**
     * Close a caller-owned handle while retaining its Host reservation until actor close returns.
     *
     * @param session Exact session captured by the handle.
     */
    private fun closeSession(session: Session) {
        val actor: StreamingSessionActor?
        val snapshot: StreamingSessionSnapshot
        synchronized(this) {
            if (sessions[session.key] !== session) {
                return
            }
            snapshot =
                StreamingSessionSnapshot(
                    session.key,
                    StreamingSessionState.CLOSED,
                    session.snapshot.generation,
                    null,
                    null,
                    null,
                )
            session.snapshot = snapshot
            actor = session.actor
            session.actor = null
        }
        try {
            actor?.let { closeActor(it) }
        } finally {
            synchronized(this) {
                if (sessions[session.key] === session) {
                    sessions.remove(session.key)
                }
            }
        }
        dispatchTerminal(
            session,
            StreamingSessionEvent.StateChanged(snapshot),
        )
    }

    /**
     * Remove a pre-actor Host reservation.
     *
     * @param session Exact reservation owner.
     */
    private fun removeReservation(session: Session) {
        synchronized(this) {
            if (sessions[session.key] === session) {
                sessions.remove(session.key)
            }
        }
    }

    /**
     * Test whether this exact session remains active.
     *
     * @param session Candidate session.
     * @return Whether the runtime still owns it.
     */
    private fun isCurrent(session: Session): Boolean =
        synchronized(this) {
            sessions[session.key] === session
        }

    /**
     * Close an actor while containing non-fatal extension failures.
     *
     * @param actor Actor to close.
     */
    private fun closeActor(actor: StreamingSessionActor) {
        try {
            actor.close()
        } catch (failure: Throwable) {
            if (isStreamingFatal(failure)) {
                throw failure
            }
        }
    }

    /**
     * Close an actor through the narrow fixed RESOURCE_LIMIT boundary.
     *
     * @param actor Exact overflowed actor to close.
     */
    private fun closeActorForResourceLimit(actor: StreamingSessionActor) {
        try {
            actor.closeForResourceLimit()
        } catch (failure: Throwable) {
            if (isStreamingFatal(failure)) {
                throw failure
            }
        }
    }

    /**
     * Enqueue one non-terminal callback within both per-session mailbox budgets.
     *
     * <p>The budgets include the callback currently executing. Overflow atomically removes the
     * exact session, requests actor close outside every runtime and mailbox lock, discards queued
     * data, and retains only one bounded FAILED state callback. Fixed-profile Audio is the sole
     * droppable callback type: at most two blocks remain owned, and a new block replaces the newest
     * queued block at the mailbox tail. Its sample-index gap gives the playback pipeline an explicit
     * reanchor signal without growing that pipeline's own two-block queue.
     *
     * @param session Exact callback owner.
     * @param event Immutable state or defensively owned Control or Media data.
     */
    private fun dispatchNonTerminal(
        session: Session,
        event: StreamingSessionEvent,
    ) {
        var scheduleDrain = false
        val result =
            synchronized(session) {
                if (!session.acceptingCallbacks) {
                    MailboxEnqueueResult.TERMINAL
                } else {
                    val payloadBytes = callbackPayloadBytes(event)
                    val audioEvent = event as? StreamingSessionEvent.AudioPcmBlock
                    val isPostReductionPayload =
                        session.budgetReductionEvent != null &&
                            session.budgetReductionEvent !== event &&
                            payloadBytes > 0

                    fun exceedsPostReductionBudget(): Boolean {
                        if (!isPostReductionPayload) {
                            return false
                        }
                        val reducedBytes =
                            checkNotNull(session.budgetReductionBytes) {
                                "Replacement budget fence lost its target"
                            }
                        return payloadBytes >
                            reducedBytes - session.postReductionPayloadBytes
                    }
                    val mustReplaceAudio =
                        audioEvent != null &&
                            (
                                session.pendingAudioPcmBlocks >=
                                    OpusAudioReceiveLimits.MAXIMUM_IN_FLIGHT_BLOCKS ||
                                    session.pendingCallbackEvents >= maximumPendingCallbackEvents ||
                                    payloadBytes >
                                    session.maximumPendingPayloadBytes -
                                    session.pendingControlBytes ||
                                    exceedsPostReductionBudget()
                            )
                    if (mustReplaceAudio) {
                        discardNewestQueuedAudioCallback(session)
                    }
                    val audioWindowStillFull =
                        audioEvent != null &&
                            session.pendingAudioPcmBlocks >=
                            OpusAudioReceiveLimits.MAXIMUM_IN_FLIGHT_BLOCKS
                    if (audioWindowStillFull ||
                        session.pendingCallbackEvents >= maximumPendingCallbackEvents ||
                        payloadBytes >
                        session.maximumPendingPayloadBytes -
                        session.pendingControlBytes ||
                        exceedsPostReductionBudget()
                    ) {
                        if (audioEvent == null) {
                            MailboxEnqueueResult.OVERFLOW
                        } else {
                            MailboxEnqueueResult.AUDIO_DROPPED
                        }
                    } else {
                        session.callbackQueue.addLast(event)
                        session.pendingCallbackEvents += 1
                        session.pendingControlBytes += payloadBytes
                        if (isPostReductionPayload) {
                            check(
                                session.postReductionPayloadCharges.put(
                                    event,
                                    payloadBytes,
                                ) == null,
                            ) {
                                "Replacement post-fence callback was charged twice"
                            }
                            session.postReductionPayloadBytes += payloadBytes
                        }
                        if (audioEvent != null) {
                            session.pendingAudioPcmBlocks += 1
                        }
                        if (!session.callbackDrainScheduled) {
                            session.callbackDrainScheduled = true
                            scheduleDrain = true
                        }
                        MailboxEnqueueResult.ACCEPTED
                    }
                }
            }

        when (result) {
            MailboxEnqueueResult.ACCEPTED -> {
                if (scheduleDrain &&
                    scheduleCallbackDrain(session) ==
                    CallbackDrainScheduleResult.NON_TERMINAL_REJECTED
                ) {
                    failCallbackMailbox(session)
                }
            }

            MailboxEnqueueResult.OVERFLOW -> {
                clearUndeliveredCallback(event)
                failCallbackMailbox(session)
            }

            MailboxEnqueueResult.AUDIO_DROPPED,
            MailboxEnqueueResult.TERMINAL,
            -> {
                clearUndeliveredCallback(event)
            }
        }
    }

    /**
     * Remove and overwrite the newest queued PCM callback while preserving every non-Audio event.
     *
     * <p>The callback currently executing is absent from [Session.callbackQueue] and is never
     * retracted. Removing from the tail and appending the replacement preserves the observable
     * order of surviving Control, Video, and Audio callbacks.
     *
     * @param session Locked callback owner.
     * @return Whether one queued Audio callback was discarded.
     */
    private fun discardNewestQueuedAudioCallback(session: Session): Boolean {
        val iterator = session.callbackQueue.descendingIterator()
        while (iterator.hasNext()) {
            val queued = iterator.next()
            if (queued is StreamingSessionEvent.AudioPcmBlock) {
                iterator.remove()
                clearUndeliveredCallback(queued)
                releaseCallbackBudget(session, queued)
                return true
            }
        }
        return false
    }

    /**
     * Replace every queued callback with one terminal state event.
     *
     * <p>An event already executing cannot be retracted, but remains charged to the mailbox until
     * its listener returns. No listener or actor extension point runs while [session] is locked.
     *
     * @param session Exact callback owner.
     * @param event FAILED or CLOSED state callback.
     */
    private fun dispatchTerminal(
        session: Session,
        event: StreamingSessionEvent.StateChanged,
    ) {
        if (installTerminal(session, event)) {
            scheduleCallbackDrain(session)
        }
    }

    /**
     * Install one terminal callback without invoking the executor or any actor extension point.
     *
     * @param session Exact callback owner.
     * @param event FAILED or CLOSED state callback.
     * @return Whether a new drain task must be scheduled after external cleanup.
     */
    private fun installTerminal(
        session: Session,
        event: StreamingSessionEvent.StateChanged,
    ): Boolean {
        var scheduleDrain = false
        synchronized(session) {
            if (!session.acceptingCallbacks) {
                return false
            }
            session.acceptingCallbacks = false
            clearQueuedCallbacks(session)
            session.preparedMediaPipelineBytes = null
            session.budgetReductionEvent = null
            session.budgetReductionBytes = null
            session.postReductionPayloadBytes = 0
            session.postReductionPayloadCharges.clear()
            check(session.pendingCallbackEvents < maximumPendingCallbackEvents) {
                "terminal callback reservation exceeds the event budget"
            }
            session.callbackQueue.addLast(event)
            session.pendingCallbackEvents += 1
            if (!session.callbackDrainScheduled) {
                session.callbackDrainScheduled = true
                scheduleDrain = true
            }
        }
        return scheduleDrain
    }

    /**
     * Remove one overflowed session and close only its exact actor outside all locks.
     *
     * @param session Session whose mailbox rejected an event.
     */
    private fun failCallbackMailbox(session: Session) {
        val actor: StreamingSessionActor?
        val snapshot: StreamingSessionSnapshot
        synchronized(this) {
            if (sessions[session.key] !== session ||
                session.snapshot.state == StreamingSessionState.CLOSED ||
                session.snapshot.state == StreamingSessionState.FAILED
            ) {
                return
            }
            snapshot =
                StreamingSessionSnapshot(
                    session.key,
                    StreamingSessionState.FAILED,
                    session.snapshot.generation,
                    null,
                    StreamingConnectionFailure.CALLBACK_MAILBOX_OVERFLOW,
                    null,
                )
            session.snapshot = snapshot
            actor = session.actor
            session.actor = null
            sessions.remove(session.key)
        }

        val scheduleDrain =
            installTerminal(
                session,
                StreamingSessionEvent.StateChanged(snapshot),
            )
        var fatalFailure: Throwable? = null
        try {
            if (actor != null) {
                closeActorForResourceLimit(actor)
            }
        } catch (failure: Throwable) {
            fatalFailure = failure
        } finally {
            if (scheduleDrain) {
                scheduleCallbackDrain(session)
            }
            fatalFailure?.let { throw it }
        }
    }

    /**
     * Submit the sole drain task for one session.
     *
     * <p>If the executor rejects a non-terminal drain, the caller converts the session to a
     * resource-limit failure. If it rejects the sole terminal drain, this method removes and
     * accounts that terminal under the mailbox lock, then invokes the listener synchronously after
     * releasing every runtime and mailbox lock. That terminal-only fallback is the documented
     * exception to the configured callback-executor thread.
     *
     * @param session Exact callback owner.
     * @return Executor acceptance, non-terminal rejection, or completed terminal fallback.
     */
    private fun scheduleCallbackDrain(session: Session): CallbackDrainScheduleResult {
        val drainStarted = AtomicBoolean(false)
        return try {
            callbackExecutor.execute {
                drainStarted.set(true)
                drainCallbacks(session)
            }
            CallbackDrainScheduleResult.ACCEPTED
        } catch (failure: Throwable) {
            if (drainStarted.get()) {
                throw failure
            }
            val terminalFallback =
                synchronized(session) {
                    val terminal =
                        if (session.acceptingCallbacks) {
                            clearQueuedCallbacks(session)
                            null
                        } else {
                            check(session.callbackQueue.size == 1) {
                                "terminal callback fallback requires exactly one queued event"
                            }
                            val event = session.callbackQueue.removeFirst()
                            check(event is StreamingSessionEvent.StateChanged) {
                                "terminal callback fallback requires a state event"
                            }
                            releaseCallbackBudget(session, event)
                            event
                        }
                    session.callbackDrainScheduled = false
                    terminal
                }

            var fatalFailure: Throwable? =
                if (isStreamingFatal(failure)) {
                    failure
                } else {
                    null
                }
            if (terminalFallback != null) {
                try {
                    session.listener.onEvent(terminalFallback)
                } catch (listenerFailure: Throwable) {
                    if (isStreamingFatal(listenerFailure)) {
                        fatalFailure =
                            appendStreamingFailure(
                                fatalFailure,
                                listenerFailure,
                            )
                    }
                }
            }
            fatalFailure?.let { throw it }
            if (terminalFallback == null) {
                CallbackDrainScheduleResult.NON_TERMINAL_REJECTED
            } else {
                CallbackDrainScheduleResult.TERMINAL_FALLBACK_DELIVERED
            }
        }
    }

    /**
     * Deliver one session's callbacks serially even when the configured executor is concurrent.
     *
     * @param session Exact callback owner.
     */
    private fun drainCallbacks(session: Session) {
        while (true) {
            val event =
                synchronized(session) {
                    if (session.callbackQueue.isEmpty()) {
                        session.callbackDrainScheduled = false
                        return
                    }
                    session.callbackQueue.removeFirst()
                }
            var fatalFailure: Throwable? = null
            try {
                session.listener.onEvent(event)
            } catch (failure: Throwable) {
                if (isStreamingFatal(failure)) {
                    fatalFailure = failure
                }
            } finally {
                synchronized(session) {
                    clearDeliveredCallback(event)
                    releaseCallbackBudget(session, event)
                    if (session.budgetReductionEvent === event) {
                        val reducedBytes =
                            checkNotNull(session.budgetReductionBytes) {
                                "Replacement budget fence lost its target"
                            }
                        check(session.pendingControlBytes <= reducedBytes) {
                            "Replacement budget fence retained excess payload"
                        }
                        check(
                            session.postReductionPayloadBytes ==
                                session.pendingControlBytes,
                        ) {
                            "Replacement budget fence mixed predecessor and successor payload"
                        }
                        session.maximumPendingPayloadBytes = reducedBytes
                        session.budgetReductionEvent = null
                        session.budgetReductionBytes = null
                        session.postReductionPayloadBytes = 0
                        session.postReductionPayloadCharges.clear()
                    }
                    if (fatalFailure != null) {
                        clearQueuedCallbacks(session)
                        session.callbackDrainScheduled = false
                    }
                }
            }
            fatalFailure?.let { throw it }
        }
    }

    /**
     * Remove queued events while preserving any callback currently executing.
     *
     * @param session Locked session owner.
     */
    private fun clearQueuedCallbacks(session: Session) {
        while (session.callbackQueue.isNotEmpty()) {
            val event = session.callbackQueue.removeFirst()
            clearUndeliveredCallback(event)
            releaseCallbackBudget(session, event)
        }
    }

    /**
     * Overwrite ephemeral payload bytes after one callback reached the listener.
     *
     * <p>Delivered Control data preserves its established immutable-event lifetime. Delivered
     * Media data is deliberately ephemeral and remains valid only during the listener call.
     *
     * @param event Delivered callback event.
     */
    private fun clearDeliveredCallback(event: StreamingSessionEvent) {
        when (event) {
            is StreamingSessionEvent.VideoAccessUnit -> event.clearForDiscard()
            is StreamingSessionEvent.AudioPcmBlock -> event.clearForDiscard()
            else -> Unit
        }
    }

    /**
     * Overwrite retained payload bytes for one callback that will never reach the listener.
     *
     * @param event Undelivered callback event.
     */
    private fun clearUndeliveredCallback(event: StreamingSessionEvent) {
        when (event) {
            is StreamingSessionEvent.ControlData -> event.clearForDiscard()
            is StreamingSessionEvent.VideoAccessUnit -> event.clearForDiscard()
            is StreamingSessionEvent.AudioPcmBlock -> event.clearForDiscard()
            else -> Unit
        }
    }

    /**
     * Release one queued or executing callback from both per-session budgets.
     *
     * @param session Locked callback owner.
     * @param event Event whose budget reservation is being released.
     */
    private fun releaseCallbackBudget(
        session: Session,
        event: StreamingSessionEvent,
    ) {
        session.pendingCallbackEvents -= 1
        session.pendingControlBytes -= callbackPayloadBytes(event)
        session.postReductionPayloadCharges.remove(event)?.let { chargedBytes ->
            session.postReductionPayloadBytes -= chargedBytes
        }
        if (event is StreamingSessionEvent.AudioPcmBlock) {
            session.pendingAudioPcmBlocks -= 1
        }
        check(session.pendingCallbackEvents >= 0) {
            "Streaming callback event budget underflow"
        }
        check(session.pendingControlBytes >= 0) {
            "Streaming callback byte budget underflow"
        }
        check(session.pendingAudioPcmBlocks >= 0) {
            "Streaming callback Audio block budget underflow"
        }
        check(session.postReductionPayloadBytes >= 0) {
            "Streaming replacement post-fence byte budget underflow"
        }
    }

    /**
     * Return the retained payload charged to the per-session byte budget.
     *
     * @param event Candidate state, Control, or Media event.
     * @return Retained payload byte count, or zero for a payload-free event.
     */
    private fun callbackPayloadBytes(event: StreamingSessionEvent): Int =
        when (event) {
            is StreamingSessionEvent.ControlData -> event.size
            is StreamingSessionEvent.VideoAccessUnit -> event.reservedByteCount
            is StreamingSessionEvent.AudioPcmBlock -> event.reservedByteCount
            else -> 0
        }

    companion object {
        private const val HOST_ID_BYTES = 16

        /** Maximum simultaneous runtime-owned Streaming sessions. */
        const val MAXIMUM_SESSIONS = 32

        /** Default queued-plus-executing callback-event budget for one session. */
        const val DEFAULT_MAXIMUM_PENDING_CALLBACK_EVENTS = 64

        /** Hard validation ceiling for a test- or production-selected event budget. */
        const val MAXIMUM_PENDING_CALLBACK_EVENTS = 1_024

        /**
         * Production ceiling for one active and one dormant replacement media generation.
         */
        val DEFAULT_MAXIMUM_PENDING_CONTROL_BYTES =
            Math.multiplyExact(
                Math.addExact(
                    VideoReceiveLimits.requiredPipelineBytes(
                        VideoReceiveLimits.DEFAULT_ACCESS_UNIT_BYTES,
                    ),
                    OpusAudioReceiveLimits.PIPELINE_BYTES,
                ),
                2,
            )

        /** Hard ceiling for two maximum-size media generations during replacement. */
        val MAXIMUM_PENDING_CONTROL_BYTES =
            Math.multiplyExact(
                Math.addExact(
                    VideoReceiveLimits.requiredPipelineBytes(
                        VideoReceiveLimits.MAXIMUM_ACCESS_UNIT_BYTES,
                    ),
                    OpusAudioReceiveLimits.PIPELINE_BYTES,
                ),
                2,
            )
    }
}

/**
 * Require the exact protocol-v1 software-version byte domain before actor construction.
 *
 * @param softwareVersionUtf8 Candidate UTF-8 bytes.
 */
private fun requireCanonicalSoftwareVersion(softwareVersionUtf8: ByteArray) {
    require(softwareVersionUtf8.isNotEmpty() && softwareVersionUtf8.size <= 64) {
        "softwareVersionUtf8 must contain between 1 and 64 bytes"
    }
    require(softwareVersionUtf8.none { it == 0.toByte() }) {
        "softwareVersionUtf8 must not contain NUL"
    }
    try {
        StandardCharsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(softwareVersionUtf8))
    } catch (failure: java.nio.charset.CharacterCodingException) {
        throw IllegalArgumentException("softwareVersionUtf8 must be valid UTF-8", failure)
    }
}

/**
 * Render one exact 16-byte Host ID in canonical UUID spelling.
 *
 * @param hostId Exact Host ID.
 * @return Lowercase UUID text.
 */
private fun formatHostId(hostId: ByteArray): String {
    ClientProofTranscript.requireLength(hostId, 16, "hostId")
    val hex =
        hostId.joinToString("") {
            "%02x".format(Locale.ROOT, it.toInt() and 0xff)
        }
    return "${hex.substring(0, 8)}-${hex.substring(8, 12)}-" +
        "${hex.substring(12, 16)}-${hex.substring(16, 20)}-${hex.substring(20)}"
}

/**
 * Determine whether a failure must escape after fail-closed cleanup.
 *
 * @param failure Candidate failure.
 * @return Whether the VM requires propagation.
 */
private fun isStreamingFatal(failure: Throwable): Boolean = failure is VirtualMachineError || failure is ThreadDeath

/**
 * Retain one fatal cleanup failure and attach any later failure.
 *
 * @param current Previously retained failure.
 * @param additional Newly observed failure.
 * @return Retained primary failure.
 */
private fun appendStreamingFailure(
    current: Throwable?,
    additional: Throwable,
): Throwable {
    if (current == null) {
        return additional
    }
    if (current !== additional) {
        try {
            current.addSuppressed(additional)
        } catch (_: Throwable) {
            // Failure aggregation must never interrupt remaining actor cleanup.
        }
    }
    return current
}
